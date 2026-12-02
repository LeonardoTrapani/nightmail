//! The signed client of `POST /internal/v1/mx`: is a host claimed, would a message be dropped, record a message that
//! is already stored, and the probe of recording.
use super::{
    ready::{Dependency, Ready},
    records::{Count, Records},
};
use crate::admission::network_block;
use anyhow::{Result, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use mailgw_core::reason::Reason;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, sleep_until, timeout_at},
};
use zeroize::Zeroizing;

pub const PATH: &str = "/internal/v1/mx";
/// The scope every pull of the levers' rules is signed for. It has an '@', which no host has (a recipient's host follows
/// its last '@'), so no lookup a sender can cause shares its admission lane.
pub const CONFIG_SCOPE: &str = "@mx-config";
/// The API's signature of its answer to a pull, over the request it answers and the answer's body.
pub const CONFIG_SIGNATURE: &str = "x-bane-config-signature";
const LOOKUP: Duration = Duration::from_secs(2);
/// Lookups in flight at once, and from one client address. One more waits its turn for at most WAIT, then is answered
/// "unknown".
const LOOKUPS: usize = 64;
const PER_ADDRESS: usize = 4;
/// And from one network (IPv4 /24, IPv6 /48), so a few of its addresses can't hold every place.
const PER_NETWORK: usize = 16;
const WAIT: Duration = Duration::from_secs(1);
/// How long an answer is reused.
const CLAIMED: Duration = Duration::from_secs(60);
const UNCLAIMED: Duration = Duration::from_secs(2);
/// Hosts remembered at once.
const HOSTS: usize = 10_000;
/// One try to record a message, the last of them, and all of them. The last waits as long as the API may take, and no
/// try starts too late for that: a message recorded after its sender was told to try again arrives twice.
const TRY: Duration = Duration::from_secs(5);
pub const LAST_TRY: Duration = Duration::from_secs(7);
const COMMIT: Duration = Duration::from_secs(17);
const LAST_START: Duration = COMMIT.saturating_sub(LAST_TRY);
/// Between tries, doubling up to the second.
const BACKOFF: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(1);
/// The most of an answer that is read, and of a refusal's.
const ANSWER: usize = 64 << 10;
const ERROR: usize = 4 << 10;
/// How long a commit's refusal (4xx) is waited for, to tell the API's own from a page of something on the way.
const REFUSAL_BODY: Duration = Duration::from_millis(500);
/// The most the API takes.
const BODY: usize = 128 << 10;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Host {
    Claimed {
        /// The API may drop mail for it, and wants to be asked before a message is stored.
        ask: bool,
    },
    /// The only answer that lets the server refuse a recipient for good.
    Unclaimed,
    /// No clear answer, for this reason.
    Unknown(Reason),
}

/// What recording a message came to.
#[derive(Debug, PartialEq)]
pub struct Committed {
    /// Calls made.
    pub tries: u32,
    uncertain: bool,
    /// The receipts and holds that now exist for it, and how many of its recipients they cover when the API says; or why
    /// it isn't known to be recorded, so that the sender keeps it and tries again.
    pub result: Result<(u64, Option<u64>), Reason>,
}
impl Committed {
    /// No submitted try has no state. Only a positive acknowledgement settles an earlier uncertain try as recorded.
    pub fn state(&self) -> Option<&'static str> {
        if self.tries == 0 {
            return None;
        }
        Some(match self.result {
            _ if self.uncertain => "unknown",
            Ok((0, _)) => "zero",
            Ok(_) => "recorded",
            Err(Reason::CommitDenied | Reason::CommitBadRequest) => "refused",
            Err(_) => "unknown",
        })
    }
}

impl Answer {
    /// Read only the bounded code, never the explanatory text of an error.
    fn api_code(&self) -> Option<&str> {
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow)]
            error: Code<'a>,
        }
        #[derive(Deserialize)]
        struct Code<'a> {
            code: &'a str,
        }
        let Answer::Http(400.., body) = self else {
            return None;
        };
        Some(serde_json::from_slice::<Envelope>(body).ok()?.error.code)
    }
    fn code(&self, op: Op) -> Option<Reason> {
        match self.api_code()? {
            "MX_OBJECT_UNAVAILABLE" => Some(Reason::ObjectUnavailable),
            "MX_REGION_UNAVAILABLE" => Some(Reason::RegionUnavailable),
            "MX_DEADLINE" if matches!(op, Op::Commit) => Some(Reason::CommitDeadline),
            "MX_COMMIT_UNKNOWN" if matches!(op, Op::Commit) => Some(Reason::CommitUnknown),
            "MX_OBJECT_MISMATCH" if matches!(op, Op::Probe) => Some(Reason::ObjectMismatch),
            "MX_PROBE_WRITE_FAILED" if matches!(op, Op::Probe) => Some(Reason::DbWriteFailed),
            _ => None,
        }
    }
    /// Evidence that this try was refused before recording or affirmatively aborted. An infrastructure
    /// error, even in an API error envelope, is not a transaction outcome.
    fn refused_commit(&self) -> bool {
        let Answer::Http(status, body) = self else {
            return false;
        };
        if body.is_empty() {
            // Admission/validation headers can arrive without the rest of the refusal body.
            return matches!(status, 401 | 403 | 413 | 422);
        }
        matches!(
            (status, self.api_code()),
            (400, Some("INVALID_JSON" | "SES_INVALID_EVENT"))
                | (401, Some("AUTH_REQUIRED"))
                | (
                    403,
                    Some("PROTOCOL_DENIED" | "MAILBOX_NOTIFICATION_UNTRUSTED")
                )
                | (404, Some("NOT_FOUND"))
                | (409, Some("MX_OBJECT_MISMATCH"))
                | (413, Some("REQUEST_TOO_LARGE"))
                | (422, Some("INVALID_REQUEST"))
                | (
                    503,
                    Some(
                        "MX_DEADLINE"
                            | "MX_DB_UNSUPPORTED"
                            | "MX_OBJECT_UNAVAILABLE"
                            | "MX_REGION_UNAVAILABLE"
                    )
                )
        )
    }
}

/// Why a call has no answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Silence {
    Timeout,
    Transport,
}
/// What a call was for, which its causes are named by.
#[derive(Clone, Copy)]
enum Op {
    Lookup,
    Drops,
    Commit,
    Config,
    Probe,
}
impl Op {
    /// Whether a refusal of this call with this status may name a code the server knows (`Answer::code`): the API's
    /// object, region and deadline answers are a commit's 503s. A commit's other refusals and failures are read too, to
    /// tell the API's own from a page of something on the way.
    /// A recording probe also reads an object mismatch (409) or a write failure (503).
    fn names(self, status: u16) -> bool {
        matches!((self, status), (Op::Commit, 400..) | (Op::Probe, 409 | 503))
    }
    /// The cause of an answer that is no clear one, or of none.
    fn cause(self, answer: &Answer) -> Reason {
        use Reason::*;
        let [
            timeout,
            transport,
            denied,
            throttled,
            bad_request,
            bad_response,
            server_error,
        ] = match self {
            Op::Lookup => [
                LookupTimeout,
                LookupTransport,
                LookupDenied,
                LookupThrottled,
                LookupBadRequest,
                LookupBadResponse,
                LookupServerError,
            ],
            Op::Drops => [
                DropsTimeout,
                DropsTransport,
                DropsDenied,
                DropsThrottled,
                DropsBadRequest,
                DropsBadResponse,
                DropsServerError,
            ],
            Op::Commit => [
                CommitTimeout,
                CommitTransport,
                CommitDenied,
                CommitThrottled,
                CommitBadRequest,
                CommitBadResponse,
                CommitServerError,
            ],
            Op::Config => [
                ConfigTimeout,
                ConfigTransport,
                ConfigDenied,
                ConfigThrottled,
                ConfigBadRequest,
                ConfigBadResponse,
                ConfigServerError,
            ],
            Op::Probe => [
                ProbeTimeout,
                ProbeTransport,
                ProbeDenied,
                ProbeThrottled,
                ProbeBadRequest,
                ProbeBadResponse,
                ProbeServerError,
            ],
        };
        if let Some(reason) = answer.code(self) {
            return reason;
        }
        match answer {
            Answer::Nothing(Silence::Timeout) => timeout,
            Answer::Nothing(Silence::Transport) => transport,
            Answer::Http(401 | 403, _) => denied,
            Answer::Http(429, _) => throttled,
            Answer::Http(400..500, _) => bad_request,
            Answer::Http(500.., _) => server_error,
            // A success that can't be read, or a status that is no answer of this API.
            Answer::Http(..) => bad_response,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Fail,
    Gray,
    ProcessingFailed,
}
#[derive(Debug, Serialize)]
pub struct Verdicts {
    pub spf: Verdict,
    pub dkim: Verdict,
    pub dmarc: Verdict,
    pub spam: Verdict,
    pub virus: Verdict,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Headers {
    /// The raw (unfolded) value of every From field, at most 8.
    pub from: Vec<String>,
    /// Each at most 998 characters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}
/// A message to record.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Commit {
    pub id: String,
    /// Of the stored object.
    pub size: u64,
    #[serde(serialize_with = "hex_digest")]
    pub sha256: [u8; 32],
    /// Of the bytes as sent.
    #[serde(serialize_with = "hex_digest")]
    pub body_sha256: [u8; 32],
    /// Empty for the null sender.
    pub mail_from: String,
    pub recipients: Vec<String>,
    #[serde(serialize_with = "milliseconds")]
    pub received_at: DateTime<Utc>,
    pub verdicts: Verdicts,
    pub headers: Headers,
    pub peer: IpAddr,
    pub helo: String,
    pub tls: bool,
}
impl Commit {
    /// The exact body of its request, made before the message is stored so that the object can name it. Nothing when it
    /// is more than the API takes.
    pub fn request(&self) -> Option<Request> {
        #[derive(Serialize)]
        struct Op<'a> {
            op: &'a str,
            #[serde(flatten)]
            commit: &'a Commit,
        }
        let scope = self.recipients.first()?.rsplit_once('@')?.1;
        let body = serde_json::to_vec(&Op {
            op: "commit",
            commit: self,
        })
        .ok()
        .filter(|body| body.len() <= BODY);
        let body = body?;
        // The gateway's record of this message is (boot_id, seq) in MX_MESSAGE. Sending that beside the ID, so that support
        // can find the record from the API's side, is the API contract's next change (F2), not this one's.
        Some(Request {
            scope: scope.to_ascii_lowercase(),
            sha256: Sha256::digest(&body).into(),
            body,
        })
    }
}
/// A commit as it is sent, the same bytes on every try.
pub struct Request {
    scope: String,
    body: Vec<u8>,
    /// What the stored object names.
    pub sha256: [u8; 32],
}
fn hex_digest<S: Serializer>(digest: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(digest))
}
fn milliseconds<S: Serializer>(date: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&date.to_rfc3339_opts(SecondsFormat::Millis, true))
}

/// What a request's signature covered: its time and the SHA-256 of its body, both as sent.
struct Signed {
    at: String,
    content: String,
}

/// The scope every probe is signed for, so that all of them share one admission lane at the API. It has an `@`, which no
/// host does (a recipient's host is what follows its last `@`), so no lookup a sender can cause shares the lane.
pub const PROBE_SCOPE: &str = "@mx-probe";

/// The recording probe: a small object the store writes as it writes a message (its checksum, the one request that may
/// check it, If-None-Match), and that request, which the API answers only after it checked the object and made the write
/// a commit makes, rolled back. Every probe has a key of its own, lower case so it is never a message's ID, so every probe
/// is a new write as a message's is; the bucket's staging lifecycle removes them after three days.
pub struct Probe {
    /// Under `staging/`.
    pub key: String,
    pub object: Vec<u8>,
    pub sha256: [u8; 32],
    body: Vec<u8>,
    /// What the object names.
    pub request: [u8; 32],
}
impl Probe {
    /// Nothing when no random key can be made.
    pub fn new() -> Option<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).ok()?;
        Some(Self::named(format!("mx-probe-{}", hex::encode(random))))
    }
    fn named(key: String) -> Self {
        #[derive(Serialize)]
        struct Op<'a> {
            op: &'a str,
            key: &'a str,
            size: usize,
            sha256: String,
        }
        let object = format!("Subject: probe\r\n\r\n{key}\r\n").into_bytes();
        let sha256: [u8; 32] = Sha256::digest(&object).into();
        let op = Op {
            op: "probe",
            key: &key,
            size: object.len(),
            sha256: hex::encode(sha256),
        };
        let body = serde_json::to_vec(&op).unwrap_or_default();
        Self {
            request: Sha256::digest(&body).into(),
            key,
            object,
            sha256,
            body,
        }
    }
}

enum Answer {
    /// The status and body of a complete answer. A body past the limit is left out, so it can't parse.
    Http(u16, Vec<u8>),
    /// No connection, no answer in time, or one that broke off.
    Nothing(Silence),
}

pub enum RequestKey {
    Legacy(Zeroizing<String>),
    Slot {
        key: Box<ed25519_dalek::SigningKey>,
        kid: String,
    },
}
impl From<String> for RequestKey {
    fn from(value: String) -> Self {
        Self::Legacy(Zeroizing::new(value))
    }
}
#[cfg(test)]
impl From<&str> for RequestKey {
    fn from(value: &str) -> Self {
        Self::from(value.to_owned())
    }
}
impl RequestKey {
    pub fn seed(value: Zeroizing<String>) -> Result<Self> {
        ensure!(
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid MX signing seed"
        );
        let mut seed = Zeroizing::new([0; 32]);
        hex::decode_to_slice(value.as_bytes(), seed.as_mut_slice())?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let kid = hex::encode(Sha256::digest(key.verifying_key().as_bytes()));
        Ok(Self::Slot {
            key: Box::new(key),
            kid,
        })
    }
}
pub struct Api {
    client: reqwest::Client,
    url: String,
    key: RequestKey,
    audience: String,
    hosts: Mutex<HashMap<String, (Instant, Host)>>,
    lookups: Semaphore,
    /// Each client address's share of them, while it has lookups waiting or in flight.
    addresses: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
    networks: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
    ready: Arc<Ready>,
    records: Arc<Records>,
    /// Once the server is stopping, the moment by which every commit has ended.
    stops: OnceLock<Instant>,
}
impl Api {
    pub fn new(
        origin: &str,
        key: RequestKey,
        ready: Arc<Ready>,
        records: Arc<Records>,
    ) -> Result<Self> {
        let url = reqwest::Url::parse(origin)?;
        ensure!(
            (matches!(key, RequestKey::Legacy(_)) || url.origin().ascii_serialization() == origin)
                && !matches!(&key,RequestKey::Legacy(v) if v.len() < 32)
                && (url.scheme() == "https"
                    || matches!(key, RequestKey::Legacy(_))
                        && url.scheme() == "http"
                        && matches!(url.host_str(), Some("127.0.0.1" | "localhost"))),
            "invalid MX API configuration"
        );
        Ok(Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url: url.join(PATH)?.to_string(),
            key,
            audience: origin.to_owned(),
            hosts: Mutex::default(),
            lookups: Semaphore::new(LOOKUPS),
            addresses: Mutex::default(),
            networks: Mutex::default(),
            ready,
            records,
            stops: OnceLock::new(),
        })
    }
    /// Whether any workspace claims the host, asked for a client at this address. Anything but a clear answer is
    /// `Unknown`, which is never remembered.
    pub async fn host(&self, name: &str, from: IpAddr) -> Host {
        let name = name.to_ascii_lowercase();
        if let Some(host) = self.remembered(&name) {
            self.records.count(Count::LookupHit);
            return host;
        }
        self.records.count(Count::LookupMiss);
        // First come, first served: a waiting lookup gets the next free place, the address's, its network's and then one
        // of all, in the one wait.
        let until = Instant::now() + WAIT;
        let from = from.to_canonical();
        let own = place(&self.addresses, from, PER_ADDRESS);
        let Ok(Ok(_own)) = timeout_at(until, own.acquire_owned()).await else {
            return Host::Unknown(Reason::LookupSlotIp);
        };
        let network = place(&self.networks, network_block(from), PER_NETWORK);
        let Ok(Ok(_network)) = timeout_at(until, network.acquire_owned()).await else {
            return Host::Unknown(Reason::LookupSlotNet);
        };
        let Ok(Ok(_all)) = timeout_at(until, self.lookups.acquire()).await else {
            return Host::Unknown(Reason::LookupSlotGlobal);
        };
        match self.lookup(&name).await {
            Ok(host) => {
                self.remember(name, host);
                host
            }
            Err(reason) => Host::Unknown(reason),
        }
    }
    /// Whether the API drops this message on purpose, for every recipient: `Ok(Some(reason))` only for a clear yes, and
    /// nothing that fails is one. A call that fails is `Err` with its cause, for the record: the message is then stored and
    /// recorded like any other, and refused for now if that fails too.
    pub async fn drops(
        &self,
        recipients: &[String],
        verdicts: &Verdicts,
    ) -> Result<Option<Reason>, Reason> {
        #[derive(Deserialize)]
        struct Drops {
            dropped: bool,
            #[serde(default)]
            reason: Option<String>,
        }
        let Some((_, host)) = recipients.first().and_then(|to| to.rsplit_once('@')) else {
            return Ok(None);
        };
        let (spam, virus) = (verdicts.spam, verdicts.virus);
        let body = json!({"op":"drops","recipients":recipients,"spam":spam,"virus":virus});
        let (host, body) = (host.to_ascii_lowercase(), body.to_string());
        // Reported as nothing: the server takes mail without this answer.
        let answer = self.call(Op::Drops, &host, body.as_bytes(), LOOKUP).await;
        match &answer {
            Answer::Http(200, body) => match serde_json::from_slice(body) {
                Ok(Drops { dropped: false, .. }) => Ok(None),
                Ok(Drops {
                    dropped: true,
                    reason,
                }) => Ok(Some(dropped(reason.as_deref(), verdicts))),
                Err(_) => Err(Op::Drops.cause(&answer)),
            },
            Answer::Http(status, _) => {
                tracing::warn!(status, "MX_API_REFUSED");
                Err(Op::Drops.cause(&answer))
            }
            Answer::Nothing(_) => Err(Op::Drops.cause(&answer)),
        }
    }
    /// A signed lookup of the server's own name, to see whether lookups are answered again. It says nothing about
    /// recording, which only the recording probe and real commits do.
    pub async fn probe(&self, hostname: &str) -> bool {
        self.lookup(&hostname.to_ascii_lowercase()).await.is_ok()
    }
    /// Whether the API recorded the probe as it records a message: it checked the stored object and made a commit's write.
    /// Any other answer, a refusal of the probe itself included, is a failure, with its reason. None is logged: the
    /// caller counts it. It waits as long as a commit's last try.
    pub async fn recorded(&self, probe: &Probe) -> Result<(), Reason> {
        #[derive(Deserialize)]
        struct Probed {
            probed: bool,
        }
        let answer = self
            .call(Op::Probe, PROBE_SCOPE, &probe.body, LAST_TRY)
            .await;
        match &answer {
            Answer::Http(200, body) => match serde_json::from_slice(body) {
                Ok(Probed { probed: true }) => Ok(()),
                _ => Err(Op::Probe.cause(&answer)),
            },
            _ => Err(Op::Probe.cause(&answer)),
        }
    }
    /// The server is stopping: no try of a commit starts from now on that could still run at `at`.
    pub fn stop_by(&self, at: Instant) {
        self.stops.get_or_init(|| at);
    }
    fn ends_in_time(&self, end: Instant) -> bool {
        self.stops.get().is_none_or(|stops| end <= *stops)
    }
    /// Once the server is stopping, the last moment a commit's first try may start.
    pub fn last_commit_start(&self) -> Option<Instant> {
        self.stops
            .get()
            .map(|stops| stops.checked_sub(TRY).unwrap_or(*stops))
    }
    /// The levers' rules (levers.rs): the answer's body, once the API's signature shows it answers this very request. A pull
    /// says nothing about whether the API works for mail, so it never changes readiness.
    pub async fn config(&self, body: &[u8]) -> Result<Vec<u8>, Reason> {
        let cause = |answer| Err(Op::Config.cause(&answer));
        let Some((request, signed)) = self.signed(CONFIG_SCOPE, body, LOOKUP, Utc::now()) else {
            return cause(Answer::Nothing(Silence::Transport));
        };
        let until = Instant::now() + LOOKUP;
        let mut answer = match timeout_at(until, request.send()).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => return cause(Answer::Nothing(Silence::Transport)),
            Err(_) => return cause(Answer::Nothing(Silence::Timeout)),
        };
        let status = answer.status().as_u16();
        if status != 200 {
            return cause(Answer::Http(status, vec![]));
        }
        let signature = answer.headers().get(CONFIG_SIGNATURE);
        let signature = signature.and_then(|value| hex::decode(value.as_bytes()).ok());
        let body = match timeout_at(until, read(&mut answer, ANSWER)).await {
            Ok(Some(body)) => body,
            Ok(None) => return cause(Answer::Nothing(Silence::Transport)),
            Err(_) => return cause(Answer::Nothing(Silence::Timeout)),
        };
        let RequestKey::Legacy(token) = &self.key else {
            return Ok(body);
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(token.as_bytes()) else {
            return Err(Reason::ConfigSignature);
        };
        let answered = hex::encode(Sha256::digest(&body));
        let Signed { at, content } = signed;
        mac.update(format!("MXCONFIG\n{at}\n{content}\n{answered}").as_bytes());
        match signature {
            Some(signature) if mac.verify_slice(&signature).is_ok() => Ok(body),
            _ => Err(Reason::ConfigSignature),
        }
    }
    /// Records a stored message: the number of receipts and holds that now exist for it, which is zero when the API
    /// answered that it recorded nothing. The API repeats its answer for a repeated ID, so a try whose answer was lost is
    /// sent again as it was. Each try tells the API when it is given up, and the API records nothing after that, so a
    /// message the server answers "try again later" is not recorded as well. No try starts that would still run when
    /// the server stops.
    #[cfg(test)]
    pub async fn commit(&self, request: &Request) -> Committed {
        let mut tries = 0;
        self.commit_counting(request, &mut tries).await
    }
    /// The same, counting each try in `tries` as it is sent, so that a caller cut off meanwhile knows one may be durable.
    pub async fn commit_counting(&self, request: &Request, tries: &mut u32) -> Committed {
        #[derive(Deserialize)]
        struct Counted {
            recorded: u64,
            #[serde(default)]
            covered: Option<u64>,
        }
        let start = Instant::now();
        let mut backoff = BACKOFF;
        // The end of the latest try whose answer may not have been the API's last word on it: the API may still record
        // that one until then, so the sender isn't told to try again before.
        let mut unsure = None;
        loop {
            let within = try_length(start.elapsed(), backoff);
            let end = Instant::now() + within;
            if !self.ends_in_time(end) {
                return self.settle(*tries, Err(Reason::DrainBudget), unsure).await;
            }
            *tries += 1;
            let answer = (self.call(Op::Commit, &request.scope, &request.body, within)).await;
            // The last try's cause is the one that counts.
            let cause = Op::Commit.cause(&answer);
            // throttled: a Retry-After made the pause longer.
            let (mut pause, mut throttled) = (backoff, false);
            match &answer {
                Answer::Http(200, body) => {
                    // An answer that can't be read isn't from a working API, whatever its status, and may have come
                    // after the API recorded the message: tried again, as a try whose answer was lost.
                    let counted = serde_json::from_slice(body).ok();
                    self.ready.report(Dependency::Commit, counted.is_some());
                    match counted {
                        Some(Counted {
                            recorded: 0,
                            covered,
                        }) => return self.settle(*tries, Ok((0, covered)), unsure).await,
                        Some(Counted { recorded, covered }) => {
                            return Committed {
                                tries: *tries,
                                uncertain: false,
                                result: Ok((recorded, covered)),
                            };
                        }
                        None => unsure = Some(end),
                    }
                }
                // A throttle of this host's lane, not an outage: tried again after the time it asks for, and reported as
                // nothing. One that asks for more time than the commit has left ends it now.
                Answer::Http(429, after) => match retry_after(after) {
                    After::Wait(after) if after > pause => (pause, throttled) = (after, true),
                    After::Never => return self.settle(*tries, Err(cause), unsure).await,
                    After::Wait(_) | After::Unsaid => (),
                },
                // The API's own refusal of this request, or a refusal whose body never came: the same on every try.
                Answer::Http(status @ 400..500, _) if answer.refused_commit() => {
                    self.refused(Dependency::Commit, *status);
                    return self.settle(*tries, Err(cause), unsure).await;
                }
                // The API's own failure, or an answer from something on the way (a proxy's error page) while the API
                // may still be working on the try, or the API's own word that it doesn't know whether the try was
                // recorded: tried again, and the last two as tries whose answer was lost.
                Answer::Http(..) => {
                    self.ready.report(Dependency::Commit, false);
                    if !answer.refused_commit() {
                        unsure = Some(end);
                    }
                }
                Answer::Nothing(_) => {
                    self.ready.report(Dependency::Commit, false);
                    unsure = Some(end);
                }
            }
            // Nor is a pause begun after which no try could start, or none that fits before the server stops.
            let Some(next) = Instant::now().checked_add(pause) else {
                return self.settle(*tries, Err(cause), unsure).await;
            };
            let next_backoff = (backoff * 2).min(BACKOFF_MAX);
            if next >= start + LAST_START {
                return self.settle(*tries, Err(cause), unsure).await;
            }
            if !self.ends_in_time(next + try_length(next - start, next_backoff)) {
                let why = if throttled {
                    cause
                } else {
                    Reason::DrainBudget
                };
                return self.settle(*tries, Err(why), unsure).await;
            }
            sleep_until(next).await;
            // Also when the pause itself ran late.
            if Instant::now() >= start + LAST_START {
                return self.settle(*tries, Err(cause), unsure).await;
            }
            backoff = next_backoff;
        }
    }
    /// What a commit came to, given once no earlier try of it that may still be recorded can be any more.
    async fn settle(
        &self,
        tries: u32,
        result: Result<(u64, Option<u64>), Reason>,
        unsure: Option<Instant>,
    ) -> Committed {
        if let Some(end) = unsure {
            sleep_until(end).await;
        }
        Committed {
            tries,
            result,
            uncertain: unsure.is_some(),
        }
    }
    pub(super) async fn lookup(&self, name: &str) -> Result<Host, Reason> {
        #[derive(Deserialize)]
        struct Claim {
            claimed: bool,
            #[serde(default)]
            ask: bool,
        }
        let body = json!({"op":"host","host":name}).to_string();
        let answer = self.call(Op::Lookup, name, body.as_bytes(), LOOKUP).await;
        let host = match &answer {
            Answer::Http(200, body) => serde_json::from_slice(body)
                .map(|claim: Claim| match claim {
                    Claim { claimed: true, ask } => Host::Claimed { ask },
                    Claim { claimed: false, .. } => Host::Unclaimed,
                })
                .map_err(|_| Op::Lookup.cause(&answer)),
            Answer::Http(status, _) => {
                self.refused(Dependency::Lookup, *status);
                return Err(Op::Lookup.cause(&answer));
            }
            Answer::Nothing(_) => Err(Op::Lookup.cause(&answer)),
        };
        // Lookups only: they may work while commits don't, and mustn't hide that.
        self.ready.report(Dependency::Lookup, host.is_ok());
        host
    }
    /// A refusal of this one request, or a throttle of its host's lane, says nothing about the API: one message or host
    /// can't turn the server not ready, and can't hide that the rest fail.
    fn refused(&self, dependency: Dependency, status: u16) {
        if !matches!(status, 400 | 409 | 413 | 422 | 429) {
            self.ready.report(dependency, false);
        }
        tracing::warn!(status, "MX_API_REFUSED");
    }
    fn remembered(&self, name: &str) -> Option<Host> {
        let hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        hosts.get(name).filter(|answer| fresh(answer)).map(|a| a.1)
    }
    fn remember(&self, name: String, host: Host) {
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if hosts.len() >= HOSTS {
            hosts.retain(|_, answer| fresh(answer));
        }
        if hosts.len() < HOSTS || hosts.contains_key(&name) {
            hosts.insert(name, (Instant::now(), host));
        }
    }
    /// One signed call. The signature is as `remote.rs` makes it, for this path, and also covers the moment the call is
    /// given up (`x-bane-deadline`, in milliseconds since the epoch) and how long it waits (`x-bane-try-ms`), so the API
    /// can tell a clock that runs ahead: headers, so that every try of a commit sends the same body, which its stored
    /// object names.
    fn signed(
        &self,
        scope: &str,
        body: &[u8],
        within: Duration,
        now: chrono::DateTime<Utc>,
    ) -> Option<(reqwest::RequestBuilder, Signed)> {
        let scope = hex::encode(Sha256::digest(scope));
        let content = hex::encode(Sha256::digest(body));
        let at = now.timestamp().to_string();
        let length = within.as_millis().to_string();
        let deadline = (now.timestamp_millis() + within.as_millis() as i64).to_string();
        let fields = format!("POST\n{PATH}\n{at}\n{content}\n{scope}\n{deadline}\n{length}");
        let signature = match &self.key {
            RequestKey::Legacy(token) => {
                let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).ok()?;
                mac.update(fields.as_bytes());
                hex::encode(mac.finalize().into_bytes())
            }
            RequestKey::Slot { key, kid } => {
                use ed25519_dalek::Signer;
                let bytes = format!(
                    "nightmail-mx-request-v2\n{}\n{kid}\n{fields}",
                    self.audience
                );
                hex::encode(key.sign(bytes.as_bytes()).to_bytes())
            }
        };
        let request = self
            .client
            .post(&self.url)
            .header("content-type", "application/json")
            .header("x-bane-scope", scope)
            .header("x-bane-content", &content)
            .header("x-bane-timestamp", &at)
            .header("x-bane-deadline", deadline)
            .header("x-bane-try-ms", length)
            .header("x-bane-signature", signature)
            .body(body.to_vec());
        let request = match &self.key {
            RequestKey::Slot { kid, .. } => request.header("x-bane-key-id", kid),
            _ => request,
        };
        Some((request, Signed { at, content }))
    }
    /// One signed call.
    async fn call(&self, op: Op, scope: &str, body: &[u8], within: Duration) -> Answer {
        let Some((request, _)) = self.signed(scope, body, within, Utc::now()) else {
            return Answer::Nothing(Silence::Transport);
        };
        let until = Instant::now() + within;
        let mut answer = match timeout_at(until, request.send()).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => return Answer::Nothing(Silence::Transport),
            Err(_) => return Answer::Nothing(Silence::Timeout),
        };
        let status = answer.status().as_u16();
        // A throttle's answer is its Retry-After, when it has one.
        if status == 429 {
            let after = answer.headers().get("retry-after");
            let after = after.map_or(&[][..], |after| after.as_bytes()).trim_ascii();
            return Answer::Http(status, after.to_vec());
        }
        // A refusal is its status once its headers are here. Its body is read only where a code the server knows can be
        // in it, bounded in size and time: one that is slow, breaks off or is longer leaves the status alone. A refusal's
        // (4xx) is waited for only briefly.
        if status != 200 {
            if !op.names(status) {
                return Answer::Http(status, vec![]);
            }
            let by = match status {
                ..500 => until.min(Instant::now() + REFUSAL_BODY),
                _ => until,
            };
            let body = timeout_at(by, read(&mut answer, ERROR)).await;
            return Answer::Http(status, body.ok().flatten().unwrap_or_default());
        }
        match timeout_at(until, read(&mut answer, ANSWER)).await {
            Ok(Some(body)) => Answer::Http(status, body),
            Ok(None) => Answer::Nothing(Silence::Transport),
            Err(_) => Answer::Nothing(Silence::Timeout),
        }
    }
}
/// The body of an answer up to `most` bytes: empty when it is longer, so that it can't parse; nothing when it breaks off.
async fn read(answer: &mut reqwest::Response, most: usize) -> Option<Vec<u8>> {
    let mut body = vec![];
    while let Some(chunk) = answer.chunk().await.ok()? {
        if body.len() + chunk.len() > most {
            return Some(vec![]);
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}
/// Why the API drops a message: the reason it gave when it is one of a dropped message's, or else what the verdicts say
/// (an API that doesn't give one yet drops for content, or for the recipients themselves when the content is clean).
fn dropped(reason: Option<&str>, verdicts: &Verdicts) -> Reason {
    use Reason::{BuiltinMixed, BuiltinNonrole, BuiltinSpam, BuiltinVirus};
    if let Some(given) = [BuiltinSpam, BuiltinVirus, BuiltinNonrole, BuiltinMixed]
        .into_iter()
        .find(|known| reason == Some(known.as_str()))
    {
        return given;
    }
    let bad = |verdict| matches!(verdict, Verdict::Fail | Verdict::Gray);
    match (bad(verdicts.spam), bad(verdicts.virus)) {
        (true, true) => BuiltinMixed,
        (false, true) => BuiltinVirus,
        (true, false) => BuiltinSpam,
        (false, false) => BuiltinNonrole,
    }
}

/// How long a try of a commit waits: the usual time, or the last try's when waiting that would leave none for another.
fn try_length(elapsed: Duration, backoff: Duration) -> Duration {
    if elapsed + TRY + backoff >= LAST_START {
        LAST_TRY
    } else {
        TRY
    }
}
/// What a throttle's Retry-After asks for: seconds, or an HTTP date (one that has passed asks for nothing more).
#[derive(Debug, PartialEq)]
enum After {
    Unsaid,
    Wait(Duration),
    /// Longer than any wait.
    Never,
}
fn retry_after(value: &[u8]) -> After {
    let Ok(value) = std::str::from_utf8(value) else {
        return After::Unsaid;
    };
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value
            .parse()
            .map_or(After::Never, |s| After::Wait(Duration::from_secs(s)));
    }
    match DateTime::parse_from_rfc2822(value) {
        Ok(at) => After::Wait(
            (at.with_timezone(&Utc) - Utc::now())
                .to_std()
                .unwrap_or_default(),
        ),
        Err(_) => After::Unsaid,
    }
}
/// The places of one address or network, while any of them is held or waited for.
pub fn place(
    places: &Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
    key: IpAddr,
    most: usize,
) -> Arc<Semaphore> {
    let mut places = places.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(place) = places.get(&key).and_then(Weak::upgrade) {
        return place;
    }
    places.retain(|_, place| place.strong_count() > 0);
    let place = Arc::new(Semaphore::new(most));
    places.insert(key, Arc::downgrade(&place));
    place
}
fn fresh((at, host): &(Instant, Host)) -> bool {
    at.elapsed()
        < match host {
            Host::Claimed { .. } => CLAIMED,
            Host::Unclaimed | Host::Unknown(_) => UNCLAIMED,
        }
}

#[cfg(test)]
mod tests {
    use super::super::{
        fake::{FakeApi, FakeStore, Fault, KEY, fast, really, still, until, within},
        spool::Spool,
        store,
    };
    use super::*;
    use futures_util::future::join_all;
    use tokio::time::timeout;

    const CLAIMED_HOST: Host = Host::Claimed { ask: false };
    /// The API's answer when it doesn't know whether the try was recorded.
    const UNKNOWN: &[u8] = br#"{"error":{"code":"MX_COMMIT_UNKNOWN","message":"Unknown."}}"#;

    impl Api {
        fn no_place_is_held(&self) -> bool {
            let held = |places: &Mutex<HashMap<IpAddr, Weak<Semaphore>>>| {
                let places = places.lock().unwrap();
                places.values().all(|place| place.strong_count() == 0)
            };
            held(&self.addresses) && held(&self.networks)
        }
    }
    fn client(fake: &FakeApi, ready: &Arc<Ready>) -> Api {
        Api::new(&fake.url, KEY.into(), ready.clone(), Arc::default()).unwrap()
    }
    async fn pass(time: Duration) {
        tokio::time::pause();
        tokio::time::advance(time).await;
        tokio::time::resume();
    }
    fn message() -> Commit {
        Commit {
            id: "mx-01JDK4Z0000000000000000000".into(),
            size: 48_213,
            sha256: [1; 32],
            body_sha256: [2; 32],
            mail_from: String::new(),
            recipients: vec!["a@T1.example.net".into(), "b@t2.example.net".into()],
            received_at: Utc::now(),
            verdicts: Verdicts {
                spf: Verdict::Pass,
                dkim: Verdict::Fail,
                dmarc: Verdict::Gray,
                spam: Verdict::Pass,
                virus: Verdict::ProcessingFailed,
            },
            headers: Headers {
                from: vec!["Sender <sender@example.org>".into()],
                subject: None,
                message_id: Some("<x@example.org>".into()),
            },
            peer: "203.0.113.9".parse().unwrap(),
            helo: "mail.example.org".into(),
            tls: true,
        }
    }
    /// A client address, one of many.
    fn ip(n: u32) -> IpAddr {
        IpAddr::V4((0xc000_0200 + n).into())
    }
    /// An address in one of many /24 networks.
    fn net(network: u32, n: u32) -> IpAddr {
        IpAddr::V4((0xc612_0000 + (network << 8) + n).into())
    }
    fn request() -> Request {
        message().request().unwrap()
    }
    async fn claimed() -> FakeApi {
        let fake = FakeApi::start(None).await;
        fake.claim("t1.example.net");
        fake
    }

    #[test]
    fn the_commit_body_is_the_agreed_json() {
        let mut commit = message();
        commit.received_at = "2026-11-29T18:04:05.000123Z".parse().unwrap();
        assert_eq!(
            serde_json::to_value(&commit).unwrap(),
            json!({
                "id":"mx-01JDK4Z0000000000000000000","size":48213,
                "sha256":"01".repeat(32),"bodySha256":"02".repeat(32),
                "mailFrom":"","recipients":["a@T1.example.net","b@t2.example.net"],
                "receivedAt":"2026-11-29T18:04:05.000Z",
                "verdicts":{"spf":"PASS","dkim":"FAIL","dmarc":"GRAY","spam":"PASS","virus":"PROCESSING_FAILED"},
                "headers":{"from":["Sender <sender@example.org>"],"messageId":"<x@example.org>"},
                "peer":"203.0.113.9","helo":"mail.example.org","tls":true
            })
        );
    }
    #[test]
    fn the_configuration_is_checked() {
        let new = |url: &str, key: &str| Api::new(url, key.into(), Arc::default(), Arc::default());
        assert!(new("https://api.example.net", KEY).is_ok());
        assert!(new("http://api.example.net", KEY).is_err());
        assert!(new("not a url", KEY).is_err());
        assert!(new("https://api.example.net", "short").is_err());
    }
    #[tokio::test]
    async fn a_claimed_host_is_remembered_for_a_minute() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        assert_eq!(api.host("T1.Example.net", ip(1)).await, CLAIMED_HOST);
        pass(Duration::from_secs(59)).await;
        assert_eq!(api.host("t1.example.net", ip(1)).await, CLAIMED_HOST);
        assert_eq!(fake.host.calls(), 1);
        pass(Duration::from_secs(2)).await;
        assert_eq!(api.host("t1.example.net", ip(1)).await, CLAIMED_HOST);
        assert_eq!(fake.host.calls(), 2);
        assert_eq!(fake.refused(), Vec::<String>::new());
    }
    #[tokio::test]
    async fn a_host_that_is_asked_about_is_remembered_as_one() {
        let fake = claimed().await;
        fake.ask("t1.example.net");
        let api = client(&fake, &Arc::default());
        for _ in 0..2 {
            let host = api.host("T1.example.net", ip(1)).await;
            assert_eq!(host, Host::Claimed { ask: true });
        }
        assert_eq!(fake.host.calls(), 1);
    }
    #[tokio::test]
    async fn a_message_is_dropped_only_for_every_recipient() {
        let fake = claimed().await;
        let ready = Arc::new(Ready::default());
        let api = client(&fake, &ready);
        let message = message();
        for (dropped, all) in [("a@T1.example.net", false), ("b@t2.example.net", true)] {
            fake.drop(dropped);
            let drops = api.drops(&message.recipients, &message.verdicts).await;
            assert_eq!(drops.unwrap().is_some(), all);
        }
        assert_eq!(api.drops(&[], &message.verdicts).await, Ok(None));
        assert_eq!((fake.drops.calls(), fake.commit.calls()), (2, 0));
        assert_eq!(fake.refused(), Vec::<String>::new());
        // The server takes mail without an answer, and an answer says nothing about the lookups.
        for fault in [Fault::Status(503), Fault::Close, Fault::Answer(200, vec![])] {
            fake.drops.always(fault);
            for _ in 0..2 {
                assert!(
                    api.drops(&message.recipients, &message.verdicts)
                        .await
                        .is_err()
                );
                pass(Duration::from_secs(30)).await;
            }
            assert!(ready.ready());
        }
        fake.drops.always(Fault::None);
        fake.host.always(Fault::Status(503));
        assert!(matches!(
            api.host("a.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        pass(Duration::from_secs(30)).await;
        let drops = api.drops(&message.recipients, &message.verdicts).await;
        assert_eq!(drops, Ok(Some(Reason::BuiltinNonrole)));
        assert!(matches!(
            api.host("a.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        assert!(!ready.ready());
    }
    #[tokio::test]
    async fn an_unclaimed_host_is_remembered_for_two_seconds() {
        let fake = FakeApi::start(None).await;
        let api = client(&fake, &Arc::default());
        assert_eq!(api.host("t1.example.net", ip(1)).await, Host::Unclaimed);
        fake.claim("t1.example.net");
        assert_eq!(api.host("t1.example.net", ip(1)).await, Host::Unclaimed);
        pass(Duration::from_secs(2)).await;
        assert_eq!(api.host("t1.example.net", ip(1)).await, CLAIMED_HOST);
        assert_eq!(fake.host.calls(), 2);
    }
    #[tokio::test]
    async fn only_a_clear_answer_decides_a_host_and_unknown_is_not_remembered() {
        for fault in [
            Fault::Status(403),
            Fault::Status(404),
            Fault::Status(429),
            Fault::Status(500),
            Fault::Status(302),
            Fault::Status(204),
            Fault::Close,
            Fault::ApplyThenClose,
            Fault::Answer(200, vec![]),
            Fault::Answer(200, b"{}".to_vec()),
            Fault::Answer(200, b"{\"claimed\":0}".to_vec()),
            Fault::Answer(200, b"{\"claimed\":\"false\"}".to_vec()),
            Fault::Answer(200, b"\xff\xfe".to_vec()),
            Fault::Answer(200, vec![b'['; 10 << 20]),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.host.script([fault.clone()]);
            assert!(
                matches!(api.host("t1.example.net", ip(1)).await, Host::Unknown(_)),
                "{fault:?}"
            );
            assert_eq!(
                api.host("t1.example.net", ip(1)).await,
                CLAIMED_HOST,
                "{fault:?}"
            );
            assert_eq!(fake.host.calls(), 2);
        }
    }
    /// A lookup, a question about dropping and a commit that fail each say why, by what the API answered or didn't.
    #[tokio::test]
    async fn a_failed_call_names_its_cause() {
        use Reason::*;
        for (fault, lookup, drops, commit) in [
            (Fault::Status(403), LookupDenied, DropsDenied, CommitDenied),
            (Fault::Status(401), LookupDenied, DropsDenied, CommitDenied),
            (
                Fault::Status(429),
                LookupThrottled,
                DropsThrottled,
                CommitThrottled,
            ),
            (
                Fault::Status(422),
                LookupBadRequest,
                DropsBadRequest,
                CommitBadRequest,
            ),
            (
                Fault::Status(500),
                LookupServerError,
                DropsServerError,
                CommitServerError,
            ),
            (
                Fault::Status(503),
                LookupServerError,
                DropsServerError,
                CommitServerError,
            ),
            (
                Fault::Status(302),
                LookupBadResponse,
                DropsBadResponse,
                CommitBadResponse,
            ),
            (
                Fault::Answer(200, vec![]),
                LookupBadResponse,
                DropsBadResponse,
                CommitBadResponse,
            ),
            (
                Fault::Close,
                LookupTransport,
                DropsTransport,
                CommitTransport,
            ),
            (Fault::Hang, LookupTimeout, DropsTimeout, CommitTimeout),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.host.always(fault.clone());
            fake.drops.always(fault.clone());
            fake.commit.always(fault.clone());
            let message = message();
            let host = fast(api.host("t1.example.net", ip(1))).await;
            assert_eq!(host, Host::Unknown(lookup), "{fault:?}");
            let asked = fast(api.drops(&message.recipients, &message.verdicts)).await;
            assert_eq!(asked, Err(drops), "{fault:?}");
            let committed = fast(api.commit(&request())).await;
            assert_eq!(committed.result, Err(commit), "{fault:?}");
            // The API's refusal ends at once; the rest is tried again (an answer it never gives, or one that can't be
            // read, too), and the last try's cause is the one given.
            let refused = matches!(commit, CommitDenied | CommitBadRequest);
            assert_eq!(committed.tries == 1, refused, "{fault:?}");
            assert_eq!(committed.tries, fake.commit.calls() as u32);
            let state = if refused { "refused" } else { "unknown" };
            assert_eq!(committed.state(), Some(state), "{fault:?}");
        }
        // The places of a lookup that waits too long.
        let fake = claimed().await;
        let api = Arc::new(client(&fake, &Arc::default()));
        fake.host.always(Fault::Hang);
        let _clock = still();
        let held: Vec<_> = (0..PER_ADDRESS)
            .map(|i| {
                let api = api.clone();
                tokio::spawn(async move { api.host(&format!("h{i}.example.net"), ip(1)).await })
            })
            .collect();
        until(|| fake.host.calls() == PER_ADDRESS).await;
        let waited = within(async {
            let waiting = api.host("w.example.net", ip(1));
            let pass = async {
                really(Duration::from_millis(50)).await;
                // Timers are rounded up to the millisecond.
                tokio::time::advance(WAIT + Duration::from_millis(1)).await;
            };
            tokio::join!(waiting, pass).0
        });
        assert_eq!(waited.await, Host::Unknown(LookupSlotIp));
        for task in held {
            task.abort();
        }
    }
    /// A refusal whose body is slow is its status: a known refusal stays one and isn't tried again, and a commit's 503
    /// keeps its status when its body never comes.
    #[tokio::test]
    async fn a_refusal_whose_body_stalls_is_its_status() {
        use Reason::*;
        for (status, reason, once) in [
            (403, CommitDenied, true),
            (422, CommitBadRequest, true),
            (503, CommitServerError, false),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.always(Fault::StallBody(status));
            let start = Instant::now();
            let committed = fast(api.commit(&request())).await;
            assert_eq!(committed.result, Err(reason), "{status}");
            assert_eq!(committed.tries == 1, once, "{status}");
            if once {
                assert!(start.elapsed() < TRY, "{status}");
            }
        }
        // A lookup's refusal too.
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        fake.host.always(Fault::StallBody(403));
        assert_eq!(
            fast(api.host("t1.example.net", ip(1))).await,
            Host::Unknown(LookupDenied)
        );
    }
    /// A refusal the API names by one of the codes the server knows has a reason of its own; any other is its status's,
    /// and so is one whose body is past the limit.
    #[tokio::test]
    async fn a_named_refusal_of_a_commit_has_its_own_reason() {
        use Reason::*;
        let named = |code: &str| {
            format!(r#"{{"error":{{"code":"{code}","message":"x","retryable":true}}}}"#)
        };
        let long = format!(
            r#"{{"error":{{"code":"MX_REGION_UNAVAILABLE","message":"{}"}}}}"#,
            "x".repeat(5_000)
        );
        for (body, reason) in [
            (named("MX_REGION_UNAVAILABLE"), RegionUnavailable),
            (named("MX_OBJECT_UNAVAILABLE"), ObjectUnavailable),
            (named("SOMETHING_ELSE"), CommitServerError),
            ("not json".into(), CommitServerError),
            (long, CommitServerError),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.always(Fault::Answer(503, body.into_bytes()));
            let committed = fast(api.commit(&request())).await;
            assert_eq!(committed.result, Err(reason));
            assert!(committed.tries > 1);
        }
    }
    #[tokio::test]
    async fn a_lookup_is_given_up_after_two_seconds() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        fake.host.script([Fault::Hang]);
        let start = Instant::now();
        assert!(matches!(
            fast(api.host("t1.example.net", ip(1))).await,
            Host::Unknown(_)
        ));
        let took = start.elapsed();
        assert!(
            took >= LOOKUP && took < LOOKUP + Duration::from_secs(1),
            "{took:?}"
        );
    }
    #[tokio::test]
    async fn lookups_in_flight_are_capped() {
        let fake = FakeApi::start(None).await;
        let api = client(&fake, &Arc::default());
        // Longer than a lookup waits for a place, shorter than the lookup's own limit.
        fake.host.always(Fault::Delay(Duration::from_millis(1_500)));
        // From as many addresses, so that only the cap holds them.
        let names: Vec<_> = (0..LOOKUPS + 6)
            .map(|i| format!("h{i}.example.net"))
            .collect();
        let lookups = names.iter().enumerate();
        let lookups = lookups.map(|(i, name)| api.host(name, net(i as u32 / 16, i as u32 % 16)));
        let answers = join_all(lookups).await;
        // The ones that found the cap full waited a second for a place.
        let unknown = answers
            .iter()
            .filter(|a| matches!(a, Host::Unknown(_)))
            .count();
        assert_eq!((unknown, fake.host.calls()), (6, LOOKUPS));
        fake.host.always(Fault::None);
        assert_eq!(api.host("h69.example.net", ip(1)).await, Host::Unclaimed);
    }
    #[tokio::test]
    async fn a_waiting_lookup_gets_the_next_free_place() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        let slow = Fault::Delay(Duration::from_millis(500));
        fake.host.script(vec![slow; LOOKUPS]);
        let _clock = still();
        // The cap held by four lookups from each of four addresses in each of four networks.
        let names: Vec<_> = (0..LOOKUPS).map(|i| format!("h{i}.example.net")).collect();
        let held = names.iter().enumerate();
        let held = held.map(|(i, name)| api.host(name, net(i as u32 / 16, i as u32 % 4)));
        let held = join_all(held);
        let other = async {
            until(|| fake.host.calls() == LOOKUPS).await;
            assert_eq!(api.lookups.available_permits(), 0);
            let start = Instant::now();
            let free = async {
                really(Duration::from_millis(100)).await;
                // Timers are rounded up to the millisecond.
                tokio::time::advance(Duration::from_millis(501)).await;
            };
            let (answer, ()) = tokio::join!(api.host("t1.example.net", ip(99)), free);
            (answer, start.elapsed())
        };
        let (answers, (answer, took)) = within(async { tokio::join!(held, other) }).await;
        assert!(answers.iter().all(|a| *a == Host::Unclaimed));
        assert_eq!(answer, CLAIMED_HOST);
        assert!(took > Duration::from_millis(300) && took < WAIT, "{took:?}");
        assert_eq!(api.lookups.available_permits(), LOOKUPS);
    }
    #[tokio::test]
    async fn one_address_has_four_lookups_in_flight() {
        let fake = FakeApi::start(None).await;
        let api = client(&fake, &Arc::default());
        fake.host.always(Fault::Delay(Duration::from_millis(300)));
        let names: Vec<_> = (0..12).map(|i| format!("h{i}.example.net")).collect();
        let _clock = still();
        let start = Instant::now();
        let lookups = join_all(names.iter().map(|name| api.host(name, ip(1))));
        let watch = async {
            for calls in [PER_ADDRESS, 2 * PER_ADDRESS, 3 * PER_ADDRESS] {
                until(|| fake.host.calls() >= calls).await;
                really(Duration::from_millis(50)).await;
                assert_eq!(fake.host.calls(), calls);
                // Timers are rounded up to the millisecond.
                tokio::time::advance(Duration::from_millis(301)).await;
            }
        };
        let (answers, ()) = within(async { tokio::join!(lookups, watch) }).await;
        // The rest waited their turn, each less than a second.
        assert!(answers.iter().all(|a| *a == Host::Unclaimed));
        assert!(start.elapsed() >= Duration::from_millis(900));
        assert_eq!(fake.host.calls(), 12);
    }
    #[tokio::test]
    async fn lookups_that_are_dropped_or_aborted_give_their_places_back() {
        let fake = FakeApi::start(None).await;
        let api = Arc::new(client(&fake, &Arc::default()));
        fake.host.always(Fault::Hang);
        let names: Vec<_> = (0..8).map(|i| format!("h{i}.example.net")).collect();
        let dropped = join_all(names.iter().map(|name| api.host(name, ip(1))));
        assert!(timeout(Duration::from_millis(200), dropped).await.is_err());
        let _clock = still();
        let mut aborted = vec![];
        for i in 0..8 {
            let api = api.clone();
            aborted.push(tokio::spawn(async move {
                api.host(&format!("a{i}.example.net"), ip(2)).await
            }));
        }
        really(Duration::from_millis(200)).await;
        assert_eq!(api.lookups.available_permits(), LOOKUPS - PER_ADDRESS);
        for task in &aborted {
            task.abort();
        }
        for task in aborted {
            assert!(task.await.is_err());
        }
        assert_eq!(api.lookups.available_permits(), LOOKUPS);
        assert!(api.no_place_is_held());
    }
    #[tokio::test]
    async fn one_network_has_sixteen_lookups_in_flight() {
        let fake = claimed().await;
        let api = Arc::new(client(&fake, &Arc::default()));
        fake.host.always(Fault::Hang);
        let _clock = still();
        let mut tasks = vec![];
        for i in 0..64 {
            let api = api.clone();
            let name = format!("h{i}.example.net");
            // Four from each of sixteen addresses in one /24.
            tasks.push(tokio::spawn(
                async move { api.host(&name, ip(i % 16)).await },
            ));
        }
        until(|| fake.host.calls() >= PER_NETWORK).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(fake.host.calls(), PER_NETWORK);
        assert_eq!(api.lookups.available_permits(), LOOKUPS - PER_NETWORK);
        // Another network is answered at once.
        fake.host.always(Fault::None);
        let answer = within(api.host("t1.example.net", net(1, 1))).await;
        assert_eq!(answer, CLAIMED_HOST);
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            assert!(task.await.is_err());
        }
        assert_eq!(api.lookups.available_permits(), LOOKUPS);
        assert!(api.no_place_is_held());
    }
    #[tokio::test]
    async fn an_answer_that_cannot_be_read_is_no_working_api() {
        for (answer, works) in [
            (&b"{}"[..], false),
            (b"\xff{", false),
            (b"{\"recorded\":0,\"queued\":0}", true),
        ] {
            let fake = claimed().await;
            let ready = Arc::new(Ready::default());
            let api = client(&fake, &ready);
            fake.commit.always(Fault::Answer(200, answer.to_vec()));
            // A readable answer of nothing recorded is a count, not a failure.
            let answered = if works {
                Ok((0, None))
            } else {
                Err(Reason::CommitBadResponse)
            };
            // One that can't be read is tried again until no try is left.
            assert_eq!(fast(api.commit(&request())).await.result, answered);
            pass(Duration::from_secs(30)).await;
            assert_eq!(fast(api.commit(&request())).await.result, answered);
            assert_eq!(ready.ready(), works, "{answer:?}");
        }
    }
    #[tokio::test]
    async fn a_throttled_host_says_nothing_about_the_api() {
        let fake = claimed().await;
        let ready = Arc::new(Ready::default());
        let api = client(&fake, &ready);
        fake.host.always(Fault::Status(503));
        assert!(matches!(
            api.host("a.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        pass(Duration::from_secs(30)).await;
        fake.host.always(Fault::Status(429));
        fake.commit.always(Fault::Status(429));
        assert!(matches!(
            api.host("b.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        // Throttled until no try is left, without a Retry-After: given up as throttled.
        let committed = fast(api.commit(&request())).await;
        assert_eq!(committed.result, Err(Reason::CommitThrottled));
        assert!(fake.commit.calls() > 1);
        assert!(ready.ready());
    }
    #[test]
    fn the_hosts_remembered_are_bounded() {
        let api = Api::new(
            "https://api.example.net",
            KEY.into(),
            Arc::default(),
            Arc::default(),
        );
        let api = api.unwrap();
        for i in 0..HOSTS + 100 {
            api.remember(format!("h{i}"), CLAIMED_HOST);
        }
        assert_eq!(api.hosts.lock().unwrap().len(), HOSTS);
    }
    #[tokio::test]
    async fn a_commit_is_recorded() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        // One of the two recipients' hosts is claimed.
        assert_eq!(api.commit(&request()).await.result, Ok((1, None)));
        assert_eq!(fake.commit.calls(), 1);
        assert_eq!(fake.commits().len(), 1);
        assert_eq!(fake.refused(), Vec::<String>::new());
    }
    #[tokio::test]
    async fn a_slot_signs_the_wire_fields_for_its_https_origin() {
        let seed = || RequestKey::seed(Zeroizing::new("2a".repeat(32))).unwrap();
        let client = |origin| Api::new(origin, seed(), Arc::default(), Arc::default());
        for origin in [
            "http://localhost",
            "https://user@mx.example",
            "https://mx.example/other",
            "https://mx.example?q",
        ] {
            assert!(client(origin).is_err());
        }
        let at = chrono::DateTime::from_timestamp(1800000000, 0).unwrap();
        let (request, _) = client("https://mx.example")
            .unwrap()
            .signed("a.example", b"{}", LOOKUP, at)
            .unwrap();
        let request = request.build().unwrap();
        assert_eq!(
            request.headers()["x-bane-key-id"],
            "b600306cfa76723fdec395e53a9b3d9fdb78b1e2d7a23c32fcbcd2dc6d0c4092"
        );
        assert_eq!(
            request.headers()["x-bane-signature"],
            "8d3cff8e4c072cfb90cf4716e1517844c47abc0631d0c4fea32b85c1cf4ed19e2819340418f75ca06f400ffac00a164a106b42beaf4daa0a6b0af279e5563f0f"
        );
    }
    #[tokio::test]
    async fn a_request_signed_with_another_key_is_refused() {
        let fake = claimed().await;
        let key = KEY.replace("test", "fake");
        let api = Api::new(&fake.url, key.into(), Arc::default(), Arc::default()).unwrap();
        assert!(matches!(
            api.host("t1.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        assert!(api.commit(&request()).await.result.is_err());
        assert_eq!(fake.refused(), ["a wrong signature"; 2]);
        assert!(fake.commits().is_empty());
    }
    #[tokio::test]
    async fn a_message_is_recorded_only_as_it_is_stored() {
        let objects = FakeStore::start().await;
        let store = store::tests::client(&objects, &Arc::default()).await;
        let fake = FakeApi::start(Some(&objects)).await;
        fake.claim("t1.example.net");
        let api = client(&fake, &Arc::default());
        let mut spool = Spool::new("Received: x\r\n".into()).await.unwrap();
        spool
            .write(b"Subject: hello\r\n\r\n".to_vec())
            .await
            .unwrap();
        let stored = spool.finish().unwrap();
        let mut commit = message();
        (commit.size, commit.sha256) = (stored.size, stored.sha256);
        let request = commit.request().unwrap();
        // Not stored at all, under another checksum, and naming another commit. An object is written once, so each of
        // these is in a store of its own.
        assert!(api.commit(&request).await.result.is_err());
        for fault in [Fault::WrongChecksum, Fault::WrongCommit] {
            let objects = FakeStore::start().await;
            let store = store::tests::client(&objects, &Arc::default()).await;
            let fake = FakeApi::start(Some(&objects)).await;
            fake.claim("t1.example.net");
            objects.put.script([fault]);
            store
                .put(&commit.id, &stored, request.sha256)
                .await
                .result
                .unwrap();
            let api = client(&fake, &Arc::default());
            assert!(api.commit(&request).await.result.is_err());
            assert!(fake.commits().is_empty());
        }
        assert!(fake.commits().is_empty());
        store
            .put(&commit.id, &stored, request.sha256)
            .await
            .result
            .unwrap();
        // The right object, for a body one byte away: another recipient.
        let mut other = message();
        (other.size, other.sha256) = (stored.size, stored.sha256);
        other.received_at = commit.received_at;
        other.recipients[0] = "c@T1.example.net".into();
        let other = other.request().unwrap();
        let changed = request.body.iter().zip(&other.body);
        assert_eq!(changed.filter(|(a, b)| a != b).count(), 1);
        assert!(api.commit(&other).await.result.is_err());
        assert!(fake.commits().is_empty());
        assert_eq!(api.commit(&request).await.result, Ok((1, None)));
        // Recorded once, it still can't be recorded for anyone else.
        assert!(api.commit(&other).await.result.is_err());
        assert_eq!(fake.commits().len(), 1);
        assert_eq!(fake.applied(&commit.id), Some(hex::encode(request.sha256)));
        assert_eq!(fake.refused(), Vec::<String>::new());
    }
    #[tokio::test]
    async fn a_lost_answer_is_asked_for_again_with_the_same_body() {
        for fault in [
            Fault::ApplyThenClose,
            Fault::Close,
            Fault::Status(500),
            Fault::Status(503),
            Fault::Status(429),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.script([fault.clone(), fault]);
            assert_eq!(api.commit(&request()).await.result, Ok((1, None)));
            let bodies = fake.commit.bodies();
            assert_eq!(bodies.len(), 3);
            assert!(bodies.iter().all(|body| *body == bodies[0]));
            assert_eq!(fake.commits().len(), 1);
            assert_eq!(fake.refused(), Vec::<String>::new());
        }
    }
    #[tokio::test]
    async fn a_commit_that_timed_out_is_tried_again() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        // The first try is answered after its client has gone.
        fake.commit.script([Fault::Delay(Duration::from_secs(6))]);
        assert_eq!(fast(api.commit(&request())).await.result, Ok((1, None)));
        assert_eq!(fake.commit.calls(), 2);
        assert_eq!(fake.commits().len(), 1);
    }
    #[tokio::test]
    async fn an_answer_the_api_did_not_give_is_tried_again_with_the_same_body() {
        // A proxy's error page, of any status, and answers the API never gives.
        for fault in [
            Fault::Page(502),
            Fault::Page(504),
            Fault::Page(403),
            Fault::Status(302),
            Fault::Status(204),
            Fault::Answer(201, b"{\"recorded\":1,\"queued\":1}".to_vec()),
            // An answer of the API's that can't be read may have come after it recorded the message, and one where it
            // says it doesn't know is as good as none.
            Fault::Answer(200, vec![]),
            Fault::Answer(200, b"{\"queued\":1}".to_vec()),
            Fault::Answer(200, b"{\"recorded\":-1}".to_vec()),
            Fault::Answer(200, b"{\"recorded\":\"1\"}".to_vec()),
            Fault::Answer(200, b"{\"recorded\":1e400}".to_vec()),
            Fault::Answer(200, b"\xff{".to_vec()),
            Fault::Answer(503, UNKNOWN.to_vec()),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.script([fault.clone()]);
            assert_eq!(
                fast(api.commit(&request())).await.result,
                Ok((1, None)),
                "{fault:?}"
            );
            let bodies = fake.commit.bodies();
            assert_eq!(bodies.len(), 2, "{fault:?}");
            assert_eq!(bodies[0], bodies[1]);
        }
    }
    #[tokio::test]
    async fn no_answer_comes_before_a_try_that_may_still_be_recorded_has_ended() {
        // A try that broke off, then a clear refusal, an unreadable answer or one that recorded nothing: the sender is
        // answered once the first try can't be recorded any more.
        for (then, answer) in [
            (Fault::Status(409), Err(Reason::CommitBadRequest)),
            (
                Fault::Answer(200, b"{\"recorded\":0}".to_vec()),
                Ok((0, None)),
            ),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.script([Fault::Close, then.clone()]);
            let start = Instant::now();
            assert_eq!(
                fast(api.commit(&request())).await.result,
                answer,
                "{then:?}"
            );
            assert!(start.elapsed() >= TRY, "{then:?}");
            assert_eq!(fake.commit.calls(), 2);
        }
        // A proxy's page, an answer that can't be read, and the API's word that it doesn't know don't say the try is over;
        // the API's own failure does.
        for (fault, waits) in [
            (Fault::Page(502), true),
            (Fault::Answer(200, b"{".to_vec()), true),
            (Fault::Answer(503, UNKNOWN.to_vec()), true),
            (
                Fault::Answer(503, br#"{"error":{"code":"MX_DEADLINE"}}"#.to_vec()),
                false,
            ),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.always(fault.clone());
            let (answer, took) = fast(async {
                let start = Instant::now();
                api.stop_by(start + TRY + Duration::from_millis(80));
                (api.commit(&request()).await.result, start.elapsed())
            })
            .await;
            assert_eq!(answer, Err(Reason::DrainBudget));
            assert_eq!(took >= TRY, waits, "{fault:?} {took:?}");
        }
    }
    #[tokio::test]
    async fn a_generic_server_error_followed_by_a_refusal_preserves_uncertainty() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        fake.commit.script([
            Fault::Answer(
                503,
                br#"{"error":{"code":"DATABASE_UNAVAILABLE"}}"#.to_vec(),
            ),
            Fault::Status(409),
        ]);
        let start = Instant::now();
        let answer = fast(api.commit(&request())).await;
        assert_eq!(answer.result, Err(Reason::CommitBadRequest));
        assert!(
            start.elapsed() >= TRY,
            "the first try still needed settlement"
        );
        assert_eq!(answer.state(), Some("unknown"));
        assert_eq!(fake.commit.calls(), 2);
    }
    #[tokio::test]
    async fn each_try_tells_the_api_when_it_is_given_up() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        fake.commit.script([Fault::Hang]);
        assert_eq!(fast(api.commit(&request())).await.result, Ok((1, None)));
        // A first try of five seconds and a last one of seven, each with a deadline of its own, never later than the try
        // ends: the milliseconds each had left when the API had it.
        let left = fake.deadlines();
        assert_eq!(left.len(), 2, "{left:?}");
        for (left, within) in left.into_iter().zip([TRY, LAST_TRY]) {
            let within = within.as_millis() as i64;
            assert!(left <= within && left > within - 2_000, "{left} {within}");
        }
    }
    #[tokio::test]
    async fn an_api_that_answers_after_every_try_was_given_up_has_recorded_nothing() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        // Each try is answered a second after the server stopped waiting for it, and the message isn't recorded: the
        // server tells its sender to try again, and the message must not be there twice.
        let late = Duration::from_secs(1);
        fake.commit
            .script([Fault::Delay(TRY + late), Fault::Delay(LAST_TRY + late)]);
        assert!(fast(api.commit(&request())).await.result.is_err());
        fast(tokio::time::sleep(late * 2)).await;
        until(|| fake.answered() == 2).await;
        assert!(fake.commits().is_empty());
        // The sender's next attempt is recorded once.
        assert_eq!(api.commit(&request()).await.result, Ok((1, None)));
        assert_eq!(fake.commits().len(), 1);
    }
    #[tokio::test]
    async fn no_try_starts_that_would_still_run_when_the_server_stops() {
        let fake = claimed().await;
        fake.commit.always(Fault::Hang);
        // Each case's clock starts when the server begins to stop, `by` after it; what the commit answered and when.
        let stopping = |by: Duration| {
            let api = client(&fake, &Arc::default());
            fast(async move {
                let start = Instant::now();
                api.stop_by(start + by);
                let answer = api.commit(&request()).await.result;
                (
                    answer,
                    start.elapsed(),
                    api.last_commit_start().map(|at| at - start),
                )
            })
        };
        // The first try fits; the last needs seven seconds and there is one left.
        let (answer, took, last) = stopping(TRY + Duration::from_secs(1)).await;
        assert_eq!(answer, Err(Reason::DrainBudget));
        assert_eq!(fake.commit.calls(), 1);
        assert!(took < TRY + Duration::from_secs(1), "{took:?}");
        assert_eq!(last, Some(Duration::from_secs(1)));
        // Nor is the pause before a try waited out when no try could follow it: answered by the end of the one before.
        let (answer, took, _) = stopping(TRY + Duration::from_millis(80)).await;
        assert_eq!(answer, Err(Reason::DrainBudget));
        assert_eq!(fake.commit.calls(), 2);
        assert!(took <= TRY + Duration::from_millis(80), "{took:?}");
        // The next try would be the last, of seven seconds, and only five fit: not waited for either.
        let (answer, took, _) = stopping(TRY + Duration::from_secs(6)).await;
        assert_eq!(answer, Err(Reason::DrainBudget));
        assert_eq!(fake.commit.calls(), 3);
        assert!(took <= TRY + Duration::from_millis(80), "{took:?}");
        // Not even the first fits: none starts.
        let (answer, _, _) = stopping(TRY - Duration::from_millis(1)).await;
        assert_eq!(answer, Err(Reason::DrainBudget));
        assert_eq!(fake.commit.calls(), 3);
        // A throttle whose wait leaves too little for the try after it ends the commit as throttled, at once.
        fake.commit.script([Fault::Throttle("5".into())]);
        let (answer, took, _) = stopping(TRY + Duration::from_secs(6)).await;
        assert_eq!(answer, Err(Reason::CommitThrottled));
        assert!(took < Duration::from_secs(1), "{took:?}");
        // A server that isn't stopping has no such line.
        assert_eq!(client(&fake, &Arc::default()).last_commit_start(), None);
    }
    #[tokio::test]
    async fn a_try_that_broke_off_is_waited_out_before_the_message_is_answered() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        // The connection breaks at once, though the API may go on and record the message until the try's deadline; no
        // other try fits before the server stops.
        fake.commit.always(Fault::Close);
        let (answer, took) = fast(async {
            let start = Instant::now();
            api.stop_by(start + TRY + Duration::from_millis(80));
            (api.commit(&request()).await.result, start.elapsed())
        })
        .await;
        assert_eq!(answer, Err(Reason::DrainBudget));
        assert_eq!(fake.commit.calls(), 1);
        assert!(took >= TRY, "{took:?}");
    }
    #[tokio::test]
    async fn a_throttle_that_asks_for_more_time_than_the_commit_has_ends_it_at_once() {
        let http_date = |seconds: i64| {
            let at = Utc::now() + chrono::Duration::seconds(seconds);
            at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
        };
        // A minute, as seconds or as a date, and more than any clock holds: not tried again within the transaction, nor
        // an outage.
        for after in [
            "60".to_owned(),
            http_date(60),
            "18446744073709551615".into(),
            "99999999999999999999999".into(),
        ] {
            let fake = claimed().await;
            let ready = Arc::new(Ready::default());
            let api = client(&fake, &ready);
            fake.commit.script([Fault::Throttle(after.clone())]);
            let start = Instant::now();
            assert_eq!(
                fast(api.commit(&request())).await.result,
                Err(Reason::CommitThrottled),
                "{after}"
            );
            assert!(start.elapsed() < Duration::from_secs(1), "{after}");
            assert_eq!(fake.commit.calls(), 1, "{after}");
            assert!(ready.ready());
        }
        // Two seconds: waited for, and the same commit tried again. A date that has passed, a value that is neither, or
        // none: tried again after the usual pause.
        for (after, waits) in [
            ("2".to_owned(), true),
            (http_date(-60), false),
            ("soon".into(), false),
            (String::new(), false),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.script([Fault::Throttle(after.clone())]);
            let start = Instant::now();
            assert_eq!(
                fast(api.commit(&request())).await.result,
                Ok((1, None)),
                "{after}"
            );
            let took = start.elapsed();
            assert_eq!(took >= Duration::from_secs(2), waits, "{after} {took:?}");
            let bodies = fake.commit.bodies();
            assert_eq!(bodies.len(), 2);
            assert_eq!(bodies[0], bodies[1]);
            assert_eq!(fake.commits().len(), 1);
        }
    }
    #[test]
    fn a_retry_after_is_seconds_or_a_date() {
        assert_eq!(retry_after(b"7"), After::Wait(Duration::from_secs(7)));
        assert_eq!(retry_after(b"99999999999999999999999"), After::Never);
        assert_eq!(
            retry_after(b"Thu, 01 Jan 1970 00:00:00 GMT"),
            After::Wait(Duration::ZERO)
        );
        let later = retry_after(b"Fri, 31 Dec 9999 23:59:59 GMT");
        assert!(
            matches!(later, After::Wait(d) if d > Duration::from_secs(3600)),
            "{later:?}"
        );
        for unsaid in [&b""[..], b"-1", b"1.5", b"soon", b"\xff"] {
            assert_eq!(retry_after(unsaid), After::Unsaid);
        }
    }
    #[tokio::test]
    async fn a_refusal_ends_a_commit_at_once() {
        let unclaimed = FakeApi::start(None).await;
        let api = client(&unclaimed, &Arc::default());
        assert_eq!(api.commit(&request()).await.result, Ok((0, None)));
        assert_eq!(unclaimed.commit.calls(), 1);
        for fault in [
            Fault::Status(400),
            Fault::Status(403),
            Fault::Status(404),
            Fault::Status(409),
            Fault::Status(422),
        ] {
            let fake = claimed().await;
            let api = client(&fake, &Arc::default());
            fake.commit.script([fault.clone()]);
            assert!(api.commit(&request()).await.result.is_err(), "{fault:?}");
            assert_eq!(fake.commit.calls(), 1, "{fault:?}");
        }
    }
    #[tokio::test]
    async fn a_huge_answer_is_not_read_to_its_end() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        let huge = 10 << 20;
        fake.commit.script([Fault::Answer(200, vec![b'x'; huge])]);
        // Cut off, and the commit asked for again.
        assert_eq!(fast(api.commit(&request())).await.result, Ok((1, None)));
        assert_eq!(fake.commit.calls(), 2);
        drop(api);
        // The fake couldn't send all of it, because the client closed the connection.
        assert!(fake.cut_off().await < huge);
    }
    #[tokio::test]
    async fn no_try_starts_after_ten_seconds_and_the_last_waits_seven() {
        for fault in [
            Fault::Status(500),
            Fault::Hang,
            Fault::Close,
            Fault::Answer(503, br#"{"error":{"code":"MX_DEADLINE"}}"#.to_vec()),
        ] {
            let fake = claimed().await;
            let ready = Arc::new(Ready::default());
            let api = client(&fake, &ready);
            fake.commit.always(fault.clone());
            let start = Instant::now();
            assert!(fast(api.commit(&request())).await.result.is_err());
            let took = start.elapsed();
            let calls = fake.commit.calls();
            match fault {
                // They start after 0 and 5 seconds, so the second is the last.
                Fault::Hang => {
                    assert_eq!(calls, 2);
                    assert!(took > TRY + LAST_TRY, "{took:?}");
                    assert!(took < TRY + LAST_TRY + Duration::from_secs(1), "{took:?}");
                }
                // A broken reply or unnamed server error leaves the last try uncertain.
                Fault::Close | Fault::Status(500) => {
                    assert!((6..=16).contains(&calls), "{calls}");
                    assert!(
                        took > LAST_START - Duration::from_secs(2) + LAST_TRY,
                        "{took:?}"
                    );
                    assert!(took < COMMIT + Duration::from_secs(1), "{took:?}");
                }
                _ => {
                    assert!((6..=16).contains(&calls), "{calls}");
                    assert!(took > LAST_START - Duration::from_secs(2), "{took:?}");
                    assert!(took < LAST_START + Duration::from_secs(1), "{took:?}");
                }
            }
            assert!(fake.commits().is_empty());
        }
    }
    #[tokio::test]
    async fn an_api_slower_than_a_try_is_heard_by_the_last_one() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        // Cut off after 5 seconds and repeated; the last try hears an answer that takes 6.
        fake.commit
            .script([Fault::Hang, Fault::Delay(Duration::from_secs(6))]);
        assert_eq!(fast(api.commit(&request())).await.result, Ok((1, None)));
        assert_eq!((fake.commit.calls(), fake.commits().len()), (2, 1));
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        // One that starts late (failing at once, the eleventh after about 7.5 seconds) still has all of its seven.
        fake.commit.script(vec![Fault::Status(503); 10]);
        fake.commit.always(Fault::Hang);
        let start = Instant::now();
        assert!(fast(api.commit(&request())).await.result.is_err());
        let took = start.elapsed();
        assert_eq!(fake.commit.calls(), 11);
        assert!(took > LAST_TRY * 2 && took < COMMIT, "{took:?}");
    }
    #[tokio::test]
    async fn a_commit_the_api_could_not_take_is_never_made() {
        let fake = claimed().await;
        let api = client(&fake, &Arc::default());
        let mut commit = message();
        commit.headers.from = vec!["x".repeat(BODY)];
        assert!(commit.request().is_none());
        commit.headers.from = vec!["x".repeat(BODY - 1_000)];
        assert_eq!(
            api.commit(&commit.request().unwrap()).await.result,
            Ok((1, None))
        );
        assert_eq!(fake.refused(), Vec::<String>::new());
    }
    #[tokio::test]
    async fn a_failing_api_is_not_ready_until_a_probe_is_answered() {
        for fault in [Fault::Status(500), Fault::Status(403), Fault::Close] {
            let fake = claimed().await;
            let ready = Arc::new(Ready::default());
            let api = client(&fake, &ready);
            fake.host.always(fault);
            assert!(matches!(
                api.host("t1.example.net", ip(1)).await,
                Host::Unknown(_)
            ));
            pass(Duration::from_secs(30)).await;
            assert!(matches!(
                api.host("t1.example.net", ip(1)).await,
                Host::Unknown(_)
            ));
            assert!(!ready.ready());
            assert!(!api.probe("mx1.example.net").await);
            assert!(!ready.ready());
            fake.host.always(Fault::None);
            // A probe is never answered from memory.
            for calls in 4..6 {
                assert!(api.probe("mx1.example.net").await);
                assert_eq!(fake.host.calls(), calls);
            }
            assert!(ready.ready());
        }
    }
    #[tokio::test]
    async fn a_refusal_of_one_message_does_not_hide_failures() {
        for status in [400, 409, 413, 422] {
            let fake = claimed().await;
            let ready = Arc::new(Ready::default());
            let api = client(&fake, &ready);
            fake.commit.always(Fault::Status(status));
            fake.host.always(Fault::Status(503));
            assert!(matches!(
                api.host("t1.example.net", ip(1)).await,
                Host::Unknown(_)
            ));
            pass(Duration::from_secs(25)).await;
            assert!(matches!(
                api.host("t1.example.net", ip(1)).await,
                Host::Unknown(_)
            ));
            assert!(api.commit(&request()).await.result.is_err());
            assert!(ready.ready());
            pass(Duration::from_secs(5)).await;
            assert!(matches!(
                api.host("t1.example.net", ip(1)).await,
                Host::Unknown(_)
            ));
            assert!(!ready.ready(), "{status}");
            assert!(api.commit(&request()).await.result.is_err());
            assert!(!ready.ready(), "{status}");
        }
    }
    #[tokio::test]
    async fn lookups_that_work_do_not_hide_commits_that_fail() {
        let fake = claimed().await;
        let ready = Arc::new(Ready::default());
        let api = client(&fake, &ready);
        fake.commit.always(Fault::Status(503));
        let start = Instant::now();
        let mut looked = 0;
        while ready.ready() {
            assert!(fast(api.commit(&request())).await.result.is_err());
            looked += 1;
            let host = format!("h{looked}.example.net");
            assert_eq!(api.host(&host, ip(1)).await, Host::Unclaimed);
            assert!(looked < 5);
        }
        assert_eq!(fake.host.calls(), looked);
        assert!(start.elapsed() >= Duration::from_secs(30));
        // Nor do they turn it ready again, and neither does the lookup probe: only recording does.
        assert_eq!(api.host("t1.example.net", ip(1)).await, CLAIMED_HOST);
        assert!(api.probe("mx1.example.net").await);
        assert!(!ready.ready());
        fake.commit.always(Fault::None);
        assert!(api.commit(&request()).await.result.is_ok());
        assert!(ready.ready());
    }
    #[tokio::test]
    async fn a_probe_and_a_lookup_of_any_host_never_share_a_lane() {
        let objects = FakeStore::start().await;
        let store = store::tests::client(&objects, &Arc::default()).await;
        let fake = FakeApi::start(Some(&objects)).await;
        let api = client(&fake, &Arc::default());
        let probe = Probe::new().unwrap();
        assert_eq!(store.probe(&probe).await, Ok(()));
        assert_eq!(api.recorded(&probe).await, Ok(()));
        // The hosts a sender could name that come closest to the probes' scope.
        for host in ["mx-probe", "mx-probe.example.net", &probe.key] {
            assert_eq!(api.host(host, ip(1)).await, Host::Unclaimed);
        }
        let scopes = fake.scopes();
        assert_eq!(scopes.len(), 4);
        assert!(
            scopes[1..].iter().all(|scope| *scope != scopes[0]),
            "{scopes:?}"
        );
        assert!(PROBE_SCOPE.contains('@'));
    }
    #[tokio::test]
    async fn the_recording_probe_is_answered_only_once_its_object_was_checked_and_written() {
        let objects = FakeStore::start().await;
        let store = store::tests::client(&objects, &Arc::default()).await;
        let fake = FakeApi::start(Some(&objects)).await;
        let ready = Arc::new(Ready::default());
        let api = client(&fake, &ready);
        let probe = Probe::new().unwrap();
        // Not stored yet, then stored.
        assert_eq!(api.recorded(&probe).await, Err(Reason::ObjectMismatch));
        assert_eq!(store.probe(&probe).await, Ok(()));
        assert_eq!(api.recorded(&probe).await, Ok(()));
        // Each probe has a key of its own, never a message's ID; another one's object isn't there.
        let other = Probe::new().unwrap();
        assert!(other.key != probe.key && other.key.starts_with("mx-probe-"));
        assert!(other.key[3..].bytes().any(|b| b.is_ascii_lowercase()));
        assert_eq!(api.recorded(&other).await, Err(Reason::ObjectMismatch));
        // An object under the probe's key that isn't its own.
        for fault in [Fault::WrongChecksum, Fault::WrongCommit] {
            let objects = FakeStore::start().await;
            let store = store::tests::client(&objects, &Arc::default()).await;
            let fake = FakeApi::start(Some(&objects)).await;
            objects.probe.script([fault.clone()]);
            assert_eq!(store.probe(&probe).await, Ok(()));
            let recorded = client(&fake, &Arc::default()).recorded(&probe).await;
            assert_eq!(recorded, Err(Reason::ObjectMismatch), "{fault:?}");
        }
        // Every other answer is a failure, a refusal of the probe itself included, with its reason.
        let failed = |status: u16, code: &str| {
            let body = json!({"error":{"code":code,"message":"x","retryable":true}});
            Fault::Answer(status, body.to_string().into_bytes())
        };
        use Reason::{
            DbWriteFailed, ObjectMismatch, ObjectUnavailable, ProbeBadRequest, ProbeBadResponse,
            ProbeDenied, ProbeServerError, ProbeThrottled, ProbeTimeout, ProbeTransport,
            RegionUnavailable,
        };
        for (fault, reason) in [
            (failed(503, "MX_PROBE_WRITE_FAILED"), DbWriteFailed),
            (failed(503, "MX_OBJECT_UNAVAILABLE"), ObjectUnavailable),
            (failed(503, "MX_REGION_UNAVAILABLE"), RegionUnavailable),
            (failed(409, "MX_OBJECT_MISMATCH"), ObjectMismatch),
            (failed(500, "INTERNAL_ERROR"), ProbeServerError),
            (failed(429, "RATE_LIMITED"), ProbeThrottled),
            (Fault::Status(429), ProbeThrottled),
            (Fault::Status(400), ProbeBadRequest),
            (Fault::Status(403), ProbeDenied),
            (Fault::Status(409), ObjectMismatch),
            (Fault::Answer(409, vec![]), ProbeBadRequest),
            (failed(409, "CONFLICT"), ProbeBadRequest),
            (failed(503, "MX_DEADLINE"), ProbeServerError),
            (failed(503, "MX_COMMIT_UNKNOWN"), ProbeServerError),
            (Fault::Status(422), ProbeBadRequest),
            (Fault::Status(500), ProbeServerError),
            (Fault::Status(503), ProbeServerError),
            (Fault::Status(204), ProbeBadResponse),
            (Fault::Answer(503, vec![b'{'; 10 << 20]), ProbeServerError),
            (Fault::Close, ProbeTransport),
            (Fault::Hang, ProbeTimeout),
            (Fault::Answer(200, vec![]), ProbeBadResponse),
            (Fault::Answer(200, b"{}".to_vec()), ProbeBadResponse),
            (
                Fault::Answer(200, b"{\"probed\":false}".to_vec()),
                ProbeBadResponse,
            ),
            (
                Fault::Answer(200, b"{\"probed\":\"true\"}".to_vec()),
                ProbeBadResponse,
            ),
            (
                Fault::Answer(200, b"{\"recorded\":1,\"queued\":1}".to_vec()),
                ProbeBadResponse,
            ),
            (
                Fault::Answer(201, b"{\"probed\":true}".to_vec()),
                ProbeBadResponse,
            ),
        ] {
            fake.probe.script([fault.clone()]);
            assert_eq!(fast(api.recorded(&probe)).await, Err(reason), "{fault:?}");
        }
        // One that hangs is given up as a commit's last try is.
        fake.probe.script([Fault::Hang]);
        let start = Instant::now();
        assert_eq!(fast(api.recorded(&probe)).await, Err(ProbeTimeout));
        let took = start.elapsed();
        assert!(
            took >= LAST_TRY && took < LAST_TRY + Duration::from_secs(1),
            "{took:?}"
        );
        assert_eq!(api.recorded(&probe).await, Ok(()));
        // It records no message, and counts nothing itself: its caller does.
        assert!(fake.commits().is_empty());
        assert_eq!(fake.commit.calls(), 0);
        assert!(ready.ready());
        assert_eq!(fake.refused(), Vec::<String>::new());
        // Its request is the one the object names, signed for the probes' one scope (the fake checks it).
        let body = fake.probe.bodies().pop().unwrap();
        assert_eq!(Sha256::digest(&body).as_slice(), probe.request);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let sha256 = hex::encode(probe.sha256);
        let op = json!({"op":"probe","key":probe.key,"size":probe.object.len(),"sha256":sha256});
        assert_eq!(body, op);
    }
    #[tokio::test]
    async fn lookups_and_commits_are_judged_apart() {
        // Two lookup failures 40 seconds apart, with lookups that work between them.
        let fake = claimed().await;
        let ready = Arc::new(Ready::default());
        let api = client(&fake, &ready);
        fake.host.script([Fault::Status(503)]);
        assert!(matches!(
            api.host("a.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        pass(Duration::from_secs(20)).await;
        assert_eq!(api.host("b.example.net", ip(1)).await, Host::Unclaimed);
        pass(Duration::from_secs(20)).await;
        fake.host.script([Fault::Status(503)]);
        assert!(matches!(
            api.host("c.example.net", ip(1)).await,
            Host::Unknown(_)
        ));
        assert!(ready.ready());

        // Lookups failing for 30 seconds, with nothing else, or while commits are recorded.
        for commits in [false, true] {
            let fake = claimed().await;
            let ready = Arc::new(Ready::default());
            let api = client(&fake, &ready);
            fake.host.always(Fault::Status(503));
            // The same message each time, as a repeat must be.
            let commit = request();
            let start = Instant::now();
            let mut tries = 0;
            while ready.ready() {
                assert!(matches!(
                    api.host(&format!("h{tries}.example.net"), ip(1)).await,
                    Host::Unknown(_)
                ));
                if commits {
                    assert_eq!(api.commit(&commit).await.result, Ok((1, None)));
                }
                pass(Duration::from_secs(10)).await;
                tries += 1;
                assert!(tries < 5);
            }
            assert!(start.elapsed() >= Duration::from_secs(30));
            fake.host.always(Fault::None);
            assert!(api.probe("mx1.example.net").await);
            assert!(ready.ready());
        }
    }
    #[tokio::test]
    async fn a_refusal_of_one_message_leaves_the_api_ready() {
        let fake = claimed().await;
        let ready = Arc::new(Ready::default());
        let api = client(&fake, &ready);
        for status in [409, 422] {
            fake.commit.always(Fault::Status(status));
            assert!(api.commit(&request()).await.result.is_err());
            pass(Duration::from_secs(30)).await;
            assert!(api.commit(&request()).await.result.is_err());
            assert!(ready.ready());
        }
    }
}
