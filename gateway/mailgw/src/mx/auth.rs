//! SPF, DKIM and DMARC for one received message, reported in the meanings Amazon SES documents for its receipt
//! verdicts. Customers' rules already depend on those. Nothing here refuses mail.
//!
//! | Verdict | SPF | DKIM | DMARC |
//! | --- | --- | --- | --- |
//! | `PASS` | pass | a sound signature of a matching domain verifies | a policy is published, and SPF or a sound signature passes aligned |
//! | `FAIL` | fail | signed by a matching domain, and none of those signatures verifies | not aligned, and the policy that applies is quarantine or reject; or it is none or missing, and neither SPF nor any sound signature passed |
//! | `GRAY` | softfail, neutral, none | not signed, or only by other domains, valid or not | not aligned or no policy; the policy is none or missing, and SPF or a sound signature of any domain passed |
//! | `PROCESSING_FAILED` | temperror, permerror, or out of time | a DNS error or a key out of time left a matching signature open and no other passed; or, with none of a matching domain, a signature that can't be parsed; or not evaluated | the policy couldn't be asked for; or one is published and a DNS error left an alignment open; or not evaluated |
//!
//! Time. A verification has 10 s (`TOTAL`). SPF has 4 s of it (`SPF`), and reading the message back, with its wait for
//! the budget, has the same 4 s beside it (`READ`). The matching signatures are checked from when both have ended until
//! 7 s (`SIGNED`): at least one key's whole wait, and the policy's lookup with its retry still to come. The policy is
//! asked for until the end, and the signatures it still needs once it is known (of another name of the organisation
//! under a relaxed policy, or of other domains without one) have what is left of the 10 s. A check whose time is over is
//! neither asked for nor verified, and its verification is bounded by the same time. A key that isn't answered within
//! 2.5 s (`KEY_WAIT`) has run out of time; a DNS error the resolver answers sooner (SERVFAIL) has not, and keeps the
//! rules above. A verification whose own work fails is no verdict about its signature: as a DNS error.
//!
//! | What runs out | SPF | DKIM | DMARC |
//! | --- | --- | --- | --- |
//! | SPF's 4 s | `PROCESSING_FAILED` | | as SPF's own DNS errors: an alignment left open only if SPF's domain aligns with the From domain |
//! | reading the message, our own capacity | | `PROCESSING_FAILED` | `PROCESSING_FAILED` |
//! | a key's 2.5 s, the matching signatures' 7 s, or the 10 s for the signatures the policy still needs | | `PROCESSING_FAILED` for a matching signature, unless another passed | that signature hasn't passed: `FAIL` unless something else passed (aligned under a policy; at all, for `GRAY`, without one) |
//! | the policy's 10 s | | | `PROCESSING_FAILED` |
//! | the checks' own 15 s (`checks`), which only a verification that stalls reaches | `PROCESSING_FAILED` | `PROCESSING_FAILED` | `PROCESSING_FAILED` |
//!
//! So the time a sender's own zones take can't turn a DMARC failure into a verdict that isn't one. Each verification
//! says what decided it besides the answers (`Took`): `spf_deadline`; `auth_bytes_ip`, `auth_bytes_net`,
//! `auth_bytes_global` (waiting for that part of the budget) or `auth_read`; `dns_timeout` (a key's 2.5 s),
//! `dkim_deadline` (the 7 s); `dmarc_deadline` (the 10 s); `dns_error` (an error answered in time, not SPF's own time
//! running out); `dkim_worker` (a verification's work failed); and in `checks`, `checks_deadline`. Causes are in the
//! order they came; `Took` has the timings.
//!
//! - SPF is the envelope sender's, or the HELO name's for the null sender (RFC 7208).
//! - A message without a single valid From address is `FAIL` for DKIM and DMARC. So is one whose header can be read in
//!   two ways, which is any that isn't lines ending in an empty one (CRLF CRLF) within `HEADER`, each a field with a
//!   plain name or the continuation of one, and no more than `FIELDS` of them: whoever shows the message must see the
//!   From that was verified, and a header of very many fields is only read so far.
//! - A signing domain matches the From domain when it is that domain or a parent of it. A child or a sibling is another
//!   domain. This is stricter than DMARC's own alignment, which the DMARC verdict has (RFC 9989: the organisational domain,
//!   or with `adkim=s` and `aspf=s` the very same domain), so that whoever has a name under a shared parent can't
//!   pass for it. What SES takes for a match isn't documented.
//! - A signature is sound if it covers the From field and the whole body (no `l=`), isn't SHA-1, doesn't send the
//!   verifier elsewhere (no `atps=`), is of a usual size and, for RSA, has a key of at least 1024 bits (RFC 8301). An
//!   unsound one never passes.
//! - "Not evaluated" is a message that couldn't be read in its time.
//! - The budget for the bytes being verified is shared as the check slots are (`Shares::sizes`): an address, and an IPv4
//!   /24 or IPv6 /48, may hold only the part of it that they may of the slots.
use super::{api::Verdict, session::Shares, spool::Stored};
use futures_util::{FutureExt, TryStreamExt};
use mail_auth::{
    AuthenticatedMessage, DkimOutput, DkimResult, DmarcOutput, DmarcResult, DnsCache, DnsError,
    Error, MessageAuthenticator, NoCache, Parameters, ResolverCache, SpfOutput, SpfResult,
    TxtRecord,
    crypto::Algorithm,
    dkim::{DkimError, DomainKey, Signature, VerifySignature},
    dmarc::{Alignment, DmarcRecord, Policy, Psd, verify::DmarcParameters},
    dns::ToFqdn,
    hickory_resolver::{
        config::{ResolverConfig, ResolverOpts},
        system_conf::read_system_conf,
    },
    spf::verify::SpfParameters,
    stream::{MessageStream, StreamedMessage},
};
use mailgw_core::reason::Reason;
use std::{
    borrow::Borrow,
    cmp::Reverse,
    hash::Hash,
    net::IpAddr,
    ops::Range,
    pin::{self, pin},
    slice,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{JoinError, spawn_blocking},
    time::{Instant, timeout_at},
};

/// The bytes of messages being verified at once, unless the caller says otherwise.
pub const BUDGET: u32 = 256 << 20;
/// All of one verification, and its parts from its start (see the table above).
const TOTAL: Duration = Duration::from_secs(10);
const SPF: Duration = Duration::from_secs(4);
const READ: Duration = Duration::from_secs(4);
const SIGNED: Duration = Duration::from_secs(7);
/// A key not answered within this has run out of time. The resolver's two tries take longer, so it never gives up first.
const KEY_WAIT: Duration = Duration::from_millis(2_500);
const _: () = assert!(SIGNED.as_millis() >= SPF.as_millis() + KEY_WAIT.as_millis());
const _: () = assert!(SIGNED.as_millis() >= READ.as_millis() + KEY_WAIT.as_millis());
const _: () = assert!(TOTAL.as_millis() >= SIGNED.as_millis() + 2 * TRY.as_millis());
const _: () = assert!(KEY_WAIT.as_millis() < 2 * TRY.as_millis());
/// One try of a DNS lookup. There are two, so a lookup takes 3 s at most.
const TRY: Duration = Duration::from_millis(1_500);
const RETRIES: usize = 1;
/// The largest header read: parsing one takes many times its size in memory.
const HEADER: usize = 512 << 10;
/// The largest From field, and signature, of a usual size.
const FIELD: usize = 8 << 10;
/// The most fields a header may have: the verifier's parse of each takes memory.
const FIELDS: usize = 10_000;
/// The signatures verified, and the header fields one of them may cover: each is a search through the header.
const SIGNATURES: usize = 10;
const COVERED: usize = 128;

/// Accept a DKIM key or signature result only when observed before its deadline.
async fn before<T>(by: Instant, work: impl Future<Output = T>) -> Result<T, ()> {
    if Instant::now() >= by {
        return Err(());
    }
    let value = timeout_at(by, work).await.map_err(|_| ())?;
    (Instant::now() < by).then_some(value).ok_or(())
}

pub struct Envelope<'a> {
    pub peer: IpAddr,
    pub helo: &'a str,
    /// Empty for the null sender.
    pub mail_from: &'a str,
    /// The receiving host.
    pub hostname: &'a str,
}
#[derive(Debug)]
pub struct Verdicts {
    pub spf: Verdict,
    pub dkim: Verdict,
    pub dmarc: Verdict,
}
/// How long each part took in milliseconds, none if it wasn't reached, and what decided a verdict other than the
/// answers themselves: the registry's check causes (time, the budget, DNS), in the order they came, nothing of the message
/// or of who sent it. The caller keeps it, so what a verification that is cut off had done isn't lost (`settle`).
#[derive(Debug, Default)]
pub struct Took {
    /// From the start.
    pub spf: Option<u64>,
    /// Reading the message back, with its wait for the budget, and then the matching signatures: not the wait for SPF
    /// between the two.
    pub dkim: Option<u64>,
    /// The policy, and the signatures it still needed.
    pub dmarc: Option<u64>,
    pub causes: Vec<Reason>,
    start: Option<Instant>,
    read: Option<u64>,
    signing: Option<Instant>,
    policy: Option<Instant>,
}
impl Took {
    pub fn cause(&mut self, code: Reason) {
        if !self.causes.contains(&code) {
            self.causes.push(code);
        }
    }
    /// Once the verification has ended or been cut off: a part that was under way when it was has the time it had.
    pub fn settle(&mut self) {
        let Some(start) = self.start else {
            return;
        };
        self.spf.get_or_insert_with(|| ms(start));
        if self.dkim.is_none() {
            self.dkim = Some(match (self.read, self.signing) {
                (Some(read), Some(signing)) => read + ms(signing),
                (Some(read), None) => read,
                (None, _) => ms(start),
            });
        }
        if let (None, Some(policy)) = (self.dmarc, self.policy) {
            self.dmarc = Some(ms(policy));
        }
    }
    /// The cause of an outcome, as soon as it is known; `cut` names the time that ran out.
    fn outcome(&mut self, outcome: Outcome, cut: Reason) {
        match outcome {
            Outcome::Open => self.cause(Reason::DnsError),
            Outcome::Late => self.cause(Reason::DnsTimeout),
            Outcome::Cut => self.cause(cut),
            Outcome::Broken => self.cause(Reason::DkimWorker),
            Outcome::Pass | Outcome::Fail => {}
        }
    }
}
fn ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The message wasn't evaluated.
struct Unread;
/// A DNS error left the question open.
struct Open;
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    Pass,
    Fail,
    /// A DNS error.
    Open,
    /// The key wasn't answered within its own wait (`KEY_WAIT`).
    Late,
    /// The time for it had run out, before it or while it was checked (`SIGNED`, or `TOTAL`).
    Cut,
    /// The verification itself failed here, which says nothing about the signature: not evaluated.
    Broken,
}

/// The cache is the verifier's own seam for answering DNS from memory, which tests do. The resolver caches by itself.
pub struct Auth<C = NoCache> {
    dns: MessageAuthenticator,
    budget: Arc<Semaphore>,
    /// The whole budget, and an address's part of it: the most one message takes.
    size: u32,
    part: u32,
    shares: Shares,
    cache: C,
    /// Verifications whose work began, and whether that work fails: what tests watch and break.
    #[cfg(test)]
    work: Arc<(
        std::sync::atomic::AtomicUsize,
        std::sync::atomic::AtomicBool,
    )>,
}
impl Auth {
    /// Asks the host's own resolver. `slots` are the check slots, whose shares the budget's follow.
    pub fn system(budget: u32, slots: usize) -> anyhow::Result<Self> {
        Self::new(read_system_conf()?.0, budget, slots)
    }
    pub fn new(resolver: ResolverConfig, budget: u32, slots: usize) -> anyhow::Result<Self> {
        Self::with_cache(resolver, budget, slots, NoCache)
    }
}
impl<C: DnsCache> Auth<C> {
    fn with_cache(
        resolver: ResolverConfig,
        budget: u32,
        slots: usize,
        cache: C,
    ) -> anyhow::Result<Self> {
        let mut options = ResolverOpts::default();
        options.timeout = TRY;
        options.attempts = RETRIES;
        // The part of the budget that is an address's or a network's part of the slots.
        let (address, network) = Shares::sizes(slots);
        let part = |share: usize| {
            let part = u64::from(budget) * share as u64 / slots.max(1) as u64;
            u32::try_from(part).unwrap_or(budget).max(1)
        };
        Ok(Self {
            dns: MessageAuthenticator::new(resolver, options)?,
            budget: Arc::new(Semaphore::new(budget as usize)),
            size: budget,
            part: part(address),
            shares: Shares::new(part(address) as usize, part(network) as usize),
            cache,
            #[cfg(test)]
            work: Arc::default(),
        })
    }
    /// Bytes of messages being verified now, and the most there may be.
    pub fn bytes(&self) -> (u64, u64) {
        let free = self.budget.available_permits() as u64;
        let size = u64::from(self.size);
        (size.saturating_sub(free), size)
    }

    /// `received` is the length of the gateway's own `Received:` field, which the object starts with and the sender
    /// never signed. What each part took goes into `took` as it ends.
    pub async fn verify(
        &self,
        stored: &Stored,
        received: usize,
        envelope: &Envelope<'_>,
        took: &mut Took,
    ) -> Verdicts {
        let start = Instant::now();
        took.start = Some(start);
        // What the reading waits for, or has done: running out of time on a share is waiting for that share.
        let waiting = AtomicU8::new(0);
        let (spf, message) = {
            // Each half notes what it took as it ends, so a verification cut off while the other still runs keeps it.
            let noted = std::sync::Mutex::new(&mut *took);
            let note = |write: &mut dyn FnMut(&mut Took)| {
                write(&mut noted.lock().unwrap_or_else(|e| e.into_inner()))
            };
            tokio::join!(
                async {
                    let (spf, late) = self.spf(envelope, start + SPF).await;
                    note(&mut |took| {
                        took.spf = Some(ms(start));
                        match (late, spf.result()) {
                            (true, _) => took.cause(Reason::SpfDeadline),
                            (false, SpfResult::TempError) => took.cause(Reason::DnsError),
                            _ => {}
                        }
                    });
                    spf
                },
                async {
                    let read = self.read(stored, received, envelope.peer, &waiting);
                    let read = timeout_at(start + READ, read).await.unwrap_or(Err(Unread));
                    note(&mut |took| {
                        took.read = Some(ms(start));
                        if read.is_err() {
                            took.cause(match waiting.load(Relaxed) {
                                0 => Reason::AuthBytesIp,
                                1 => Reason::AuthBytesNet,
                                2 => Reason::AuthBytesGlobal,
                                _ => Reason::AuthRead,
                            });
                        }
                    });
                    read
                },
            )
        };
        let (dkim, dmarc) = match message {
            Ok(Some(message)) => self.message(Arc::new(message), &spf, start, took).await,
            Ok(None) => (Verdict::Fail, Verdict::Fail),
            Err(Unread) => (Verdict::ProcessingFailed, Verdict::ProcessingFailed),
        };
        if let Some(read) = took.read {
            took.dkim.get_or_insert(read);
        }
        Verdicts {
            spf: match spf.result() {
                SpfResult::Pass => Verdict::Pass,
                SpfResult::Fail => Verdict::Fail,
                SpfResult::SoftFail | SpfResult::Neutral | SpfResult::None => Verdict::Gray,
                SpfResult::TempError | SpfResult::PermError => Verdict::ProcessingFailed,
            },
            dkim,
            dmarc,
        }
    }

    /// The header, and the hashes of the body its signatures name; none if the header can't be relied on. The body goes
    /// through in pieces. All work on the message is off the runtime's threads. It holds its size of the budget, and of
    /// its address's and network's parts, or a whole part if it is larger.
    async fn read(
        &self,
        stored: &Stored,
        received: usize,
        peer: IpAddr,
        waiting: &AtomicU8,
    ) -> Result<Option<Message>, Unread> {
        let size = u32::try_from(stored.size)
            .unwrap_or(u32::MAX)
            .min(self.part);
        let (address, network) = self.shares.of(peer.to_canonical());
        // The address's part, its network's and then the budget: first come, first served, all in the one wait.
        let mut shares = Vec::with_capacity(3);
        for place in [address, network, self.budget.clone()] {
            let share = place.acquire_many_owned(size).await;
            shares.push(share.map_err(|_| Unread)?);
            waiting.fetch_add(1, Relaxed);
        }
        let mut reading = Reading {
            shares,
            skip: received,
            header: vec![],
            body: None,
        };
        let mut chunks = pin!(stored.chunks());
        while let Some(chunk) = chunks.try_next().await.map_err(|error| {
            // Never the error's words: a kind is bounded.
            let kind = format!("{:?}", error.kind());
            tracing::warn!(reason = Reason::AuthRead.as_str(), kind, "MX_AUTH_UNREAD");
            Unread
        })? {
            let read = Work(spawn_blocking(move || reading.write(&chunk))).await;
            match read.map_err(|_| Unread)? {
                Some(read) => reading = read,
                None => return Ok(None),
            }
        }
        let dns = self.dns.clone();
        let message = Work(spawn_blocking(move || reading.finish(&dns))).await;
        message.map_err(|_| Unread)
    }

    /// SPF, and whether it ran out of its time.
    async fn spf(&self, envelope: &Envelope<'_>, by: Instant) -> (SpfOutput, bool) {
        let Envelope {
            helo,
            mail_from,
            hostname,
            ..
        } = *envelope;
        let peer = envelope.peer.to_canonical();
        // The root's dot, which a name may end in.
        let [helo, mail_from] =
            [helo, mail_from].map(|name| name.strip_suffix('.').unwrap_or(name));
        let (domain, parameters) = match mail_from.rsplit_once('@') {
            Some((_, domain)) => (
                domain,
                SpfParameters::mail_from(peer, helo, hostname, mail_from),
            ),
            None => (helo, SpfParameters::helo(peer, helo, hostname)),
        };
        let unchecked = SpfOutput::new(domain.to_owned());
        // An address literal, or a name that can't be in the DNS, has no policy.
        if !is_domain(domain) {
            return (unchecked, false);
        }
        let check = self
            .dns
            .check_host(Parameters::new(parameters).with_cache(&self.cache));
        match timeout_at(by, check).await {
            Ok(spf) => (spf, false),
            Err(_) => (unchecked.with_result(SpfResult::TempError), true),
        }
    }

    /// DKIM and DMARC. The matching signatures have until `SIGNED`, the rest until `TOTAL`, both from `start`.
    async fn message(
        &self,
        message: Arc<Message>,
        spf: &SpfOutput,
        start: Instant,
        took: &mut Took,
    ) -> (Verdict, Verdict) {
        let (signed, deadline) = (start + SIGNED, start + TOTAL);
        let head = &message.head;
        let mut left = SIGNATURES;
        let mut results = vec![];
        let signing = Instant::now();
        took.signing = Some(signing);
        for signature in &head.matching {
            let outcome = self.check(&message, signature, signed).await;
            took.outcome(outcome, Reason::DkimDeadline);
            left -= 1;
            results.push((signature, outcome));
            // Nothing is closer than the domain itself, and nothing more can be checked in time.
            if outcome == Outcome::Pass && signature.d == head.from || outcome == Outcome::Cut {
                break;
            }
        }
        let any = |wanted: &[Outcome]| results.iter().any(|(_, outcome)| wanted.contains(outcome));
        let not_evaluated = [Outcome::Open, Outcome::Late, Outcome::Cut, Outcome::Broken];
        let dkim = if any(&[Outcome::Pass]) {
            Verdict::Pass
        } else if any(&not_evaluated) {
            Verdict::ProcessingFailed
        } else if head.matches {
            Verdict::Fail
        } else if head.unreadable {
            Verdict::ProcessingFailed
        } else {
            Verdict::Gray
        };
        took.dkim = Some(took.read.unwrap_or_default() + ms(signing));
        let policy = Instant::now();
        took.policy = Some(policy);
        let dmarc = self
            .policy(&message, spf, &mut results, left, deadline, took)
            .await;
        took.dmarc = Some(ms(policy));
        (dkim, dmarc)
    }

    /// DMARC, once the matching signatures have been checked. A signature that runs out of time hasn't passed; a policy
    /// that can't be asked for in time is no verdict. Once the policy is known, the rest have what is left of `TOTAL`;
    /// what the policy needed from the DNS is asked for once (`Memo`).
    async fn policy<'m>(
        &self,
        message: &'m Arc<Message>,
        spf: &SpfOutput,
        results: &mut Vec<(&'m Signature, Outcome)>,
        mut left: usize,
        deadline: Instant,
        took: &mut Took,
    ) -> Verdict {
        let head = &message.head;
        let memo = Memo::new(&self.cache);
        let check = self.dmarc(&head.from, results, spf, &memo);
        let Ok(mut output) = timeout_at(deadline, check).await else {
            took.cause(Reason::DmarcDeadline);
            return Verdict::ProcessingFailed;
        };
        // A relaxed policy can be met by a domain that isn't a match: one of the same organisation.
        let mut others = head.others.as_slice();
        let relaxed = output
            .record()
            .is_some_and(|record| record.adkim == Alignment::Relaxed);
        if relaxed && output.result() != DmarcResult::Pass && !others.is_empty() {
            let organisation = self.organisation(&head.from, &memo);
            let organisation = match timeout_at(deadline, organisation).await {
                Ok(Ok(organisation)) => organisation.unwrap_or(&head.from),
                Ok(Err(Open)) => {
                    took.cause(Reason::DnsError);
                    return Verdict::ProcessingFailed;
                }
                Err(_) => {
                    took.cause(Reason::DmarcDeadline);
                    return Verdict::ProcessingFailed;
                }
            };
            // They are in the order of how much of the From domain they share, so these come first.
            let candidates = others.partition_point(|other| is_under(&other.d, organisation));
            let (candidates, rest) = others.split_at(candidates);
            others = rest;
            // One that verifies may still be its own organisation (psd=n): the search ends with DMARC passing, or the time.
            let mut evaluated = false;
            for signature in candidates.iter().take(left) {
                let outcome = self.check(message, signature, deadline).await;
                took.outcome(outcome, Reason::DmarcDeadline);
                results.push((signature, outcome));
                left -= 1;
                evaluated = false;
                match outcome {
                    Outcome::Cut => break,
                    Outcome::Pass => {
                        let check = self.dmarc(&head.from, results, spf, &memo);
                        let Ok(again) = timeout_at(deadline, check).await else {
                            took.cause(Reason::DmarcDeadline);
                            return Verdict::ProcessingFailed;
                        };
                        (output, evaluated) = (again, true);
                        if output.result() == DmarcResult::Pass {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if !evaluated {
                let check = self.dmarc(&head.from, results, spf, &memo);
                output = match timeout_at(deadline, check).await {
                    Ok(output) => output,
                    Err(_) => {
                        took.cause(Reason::DmarcDeadline);
                        return Verdict::ProcessingFailed;
                    }
                };
            }
        }
        let passed = results.iter().any(|(_, outcome)| *outcome == Outcome::Pass);
        match (output.result(), output.policy()) {
            (DmarcResult::Pass, _) => Verdict::Pass,
            (DmarcResult::TempError(_), _) => {
                // A DNS error: the policy itself couldn't be asked for (then there is no record, and the error is put on
                // both mechanisms); or, with the policy found, a signature's, not only work that failed; or SPF's, not
                // only its own time running out.
                let found = output.record().is_some();
                let signatures = found
                    && match output.dkim_result() {
                        DmarcResult::TempError(error) => {
                            !is_broken(error)
                                || results.iter().any(|(_, outcome)| *outcome == Outcome::Open)
                        }
                        _ => false,
                    };
                let spf_late = took.causes.contains(&Reason::SpfDeadline);
                let spf =
                    found && matches!(output.spf_result(), DmarcResult::TempError(_)) && !spf_late;
                if !found || signatures || spf {
                    took.cause(Reason::DnsError);
                }
                Verdict::ProcessingFailed
            }
            (DmarcResult::Fail(_), Policy::Quarantine | Policy::Reject) => Verdict::Fail,
            // No policy, or one that asks for nothing. Only here do other domains' signatures matter.
            _ if passed || spf.result() == SpfResult::Pass => Verdict::Gray,
            _ => {
                for signature in others.iter().take(left) {
                    let outcome = self.check(message, signature, deadline).await;
                    took.outcome(outcome, Reason::DmarcDeadline);
                    match outcome {
                        Outcome::Pass => return Verdict::Gray,
                        Outcome::Cut => break,
                        _ => {}
                    }
                }
                Verdict::Fail
            }
        }
    }

    /// Asks for the key, then verifies with it, all by `by`: one whose time is over is neither asked for nor verified.
    /// A key not answered within `KEY_WAIT` has run out of time.
    async fn check(&self, message: &Arc<Message>, signature: &Signature, by: Instant) -> Outcome {
        let now = Instant::now();
        if now >= by {
            return Outcome::Cut;
        }
        let name = signature.domain_key().to_fqdn().into_owned();
        let waited = now + KEY_WAIT;
        let lookup = self.dns.txt_lookup::<DomainKey>(&name, self.cache.txt());
        let record = match before(by.min(waited), lookup).await {
            Ok(Ok(record)) => TxtRecord::DomainKey(record),
            Ok(Err(Error::Dns(DnsError::Resolver(_)))) => return Outcome::Open,
            Ok(Err(_)) => return Outcome::Fail,
            Err(_) if by < waited => return Outcome::Cut,
            Err(_) => return Outcome::Late,
        };
        let key = Key {
            name: name.into(),
            record,
        };
        let (dns, message, signature) = (self.dns.clone(), message.clone(), signature.clone());
        #[cfg(test)]
        let watched = self.work.clone();
        // Work that hasn't started when it is given up on, here or by whoever drops this, doesn't; work under way keeps
        // the message, and its share, until it ends.
        let work = Work(spawn_blocking(move || {
            if Instant::now() >= by {
                return None;
            }
            #[cfg(test)]
            {
                watched.0.fetch_add(1, Relaxed);
                assert!(!watched.1.load(Relaxed), "the verification's work fails");
            }
            let wanted = slice::from_ref(&signature);
            Some(verify(&dns, message.streamed.message(), wanted, &key))
        }));
        match before(by, work).await {
            Ok(results) => outcome_of(results),
            Err(_) => Outcome::Cut,
        }
    }

    async fn dmarc(
        &self,
        from: &str,
        dkim: &[(&Signature, Outcome)],
        spf: &SpfOutput,
        cache: &Memo<'_, C>,
    ) -> DmarcOutput {
        let field = format!("From: <x@{from}>\r\n\r\n");
        let message = AuthenticatedMessage::parse(field.as_bytes()).unwrap_or_default();
        let dkim: Vec<_> = dkim
            .iter()
            .filter_map(|(signature, outcome)| {
                let result = match outcome {
                    Outcome::Pass => DkimResult::Pass,
                    Outcome::Open => DkimResult::TempError(unanswered()),
                    Outcome::Broken => DkimResult::TempError(broken()),
                    // One that ran out of time hasn't passed.
                    Outcome::Fail | Outcome::Late | Outcome::Cut => return None,
                };
                Some(DkimOutput::from(result).with_signature(signature))
            })
            .collect();
        let check = DmarcParameters::new(&message, &dkim, spf.domain(), spf);
        let check = Parameters::new(check).with_cache(cache);
        self.dns.verify_dmarc(check).await
    }

    /// The organisational domain, by the DMARC records at a name and above it (RFC 9989, section 4.10).
    async fn organisation<'d>(
        &self,
        domain: &'d str,
        cache: &Memo<'_, C>,
    ) -> Result<Option<&'d str>, Open> {
        let labels = domain.split('.').count();
        let (mut count, mut found) = (labels, None);
        while count > 0 {
            let name = last_labels(domain, count);
            let record = self
                .dns
                .txt_lookup::<DmarcRecord>(format!("_dmarc.{name}."), cache.txt())
                .await;
            match record.map(|record| record.psd.clone()) {
                Ok(Psd::Default) => found = Some(name),
                Ok(Psd::Yes) if count < labels => return Ok(Some(last_labels(domain, count + 1))),
                Ok(Psd::Yes | Psd::No) => return Ok(Some(name)),
                Err(Error::Dns(DnsError::RecordNotFound(_) | DnsError::InvalidRecordType)) => {}
                Err(Error::Dns(DnsError::Resolver(_))) => return Err(Open),
                Err(_) => return Ok(None),
            }
            // A long name is asked itself, then from its seventh label up.
            count = if count >= 8 { 7 } else { count - 1 };
        }
        Ok(found)
    }
}

/// A verification's outcome; one whose work failed (a panic, or work given up on) is no verdict about the signature.
fn outcome_of(results: Result<Option<Vec<(Signature, DkimResult)>>, JoinError>) -> Outcome {
    match results {
        Ok(Some(answers)) if matches!(answers.first(), Some((_, DkimResult::Pass))) => {
            Outcome::Pass
        }
        Ok(Some(_)) => Outcome::Fail,
        Ok(None) => Outcome::Cut,
        Err(_) => Outcome::Broken,
    }
}

/// What the DNS answered for one message's DMARC policy, over the cache under it: what the policy needed is asked for
/// once, however short its records' time to live. The verifier keeps every answer and every negative one it may cache.
struct Memo<'c, C> {
    under: &'c C,
    txt: std::sync::Mutex<std::collections::HashMap<Box<str>, TxtRecord>>,
}
impl<'c, C> Memo<'c, C> {
    fn new(under: &'c C) -> Self {
        Self {
            under,
            txt: Default::default(),
        }
    }
}
impl<C: DnsCache> ResolverCache<Box<str>, TxtRecord> for Memo<'_, C> {
    fn get<Q: Hash + Eq + ?Sized>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
    {
        let kept = self.txt.lock().unwrap_or_else(|e| e.into_inner());
        kept.get(name)
            .cloned()
            .or_else(|| self.under.txt()?.get(name))
    }
    fn remove<Q: Hash + Eq + ?Sized>(&self, _: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
    {
        None
    }
    fn insert(&self, name: Box<str>, record: TxtRecord, expires: std::time::Instant) {
        if let Some(under) = self.under.txt() {
            under.insert(name.clone(), record.clone(), expires);
        }
        let mut kept = self.txt.lock().unwrap_or_else(|e| e.into_inner());
        kept.insert(name, record);
    }
}
impl<C: DnsCache> DnsCache for Memo<'_, C> {
    type Txt = Self;
    type Mx = C::Mx;
    type Ipv4 = C::Ipv4;
    type Ipv6 = C::Ipv6;
    type Ptr = C::Ptr;
    fn txt(&self) -> Option<&Self> {
        Some(self)
    }
    fn mx(&self) -> Option<&C::Mx> {
        self.under.mx()
    }
    fn ipv4(&self) -> Option<&C::Ipv4> {
        self.under.ipv4()
    }
    fn ipv6(&self) -> Option<&C::Ipv6> {
        self.under.ipv6()
    }
    fn ptr(&self) -> Option<&C::Ptr> {
        self.under.ptr()
    }
}

/// The one key a signature is verified with, as a cache: nothing else the verifier may ask for goes to the DNS.
struct Key {
    name: Box<str>,
    record: TxtRecord,
}
impl Key {
    fn none() -> Self {
        Self {
            name: "".into(),
            record: TxtRecord::Error(unanswered()),
        }
    }
}
fn unanswered() -> Error {
    Error::Dns(DnsError::Resolver(String::new()))
}
/// What a signature whose verification's work failed is to DMARC: not evaluated, as a DNS error is, but told apart.
const BROKEN: &str = "the verification's work failed";
fn broken() -> Error {
    Error::Dns(DnsError::Resolver(BROKEN.into()))
}
fn is_broken(error: &Error) -> bool {
    matches!(error, Error::Dns(DnsError::Resolver(text)) if text == BROKEN)
}
/// Work off the runtime's threads that is given up on when this is dropped: if it hasn't started, it never does; if it
/// has, it runs to its end with what it holds.
struct Work<T>(tokio::task::JoinHandle<T>);
impl<T> Future for Work<T> {
    type Output = Result<T, JoinError>;
    fn poll(
        mut self: pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        pin::Pin::new(&mut self.0).poll(context)
    }
}
impl<T> Drop for Work<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl ResolverCache<Box<str>, TxtRecord> for Key {
    fn get<Q: Hash + Eq + ?Sized>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
    {
        let own: &Q = self.name.borrow();
        let record = || self.record.clone();
        let is_own = own == name;
        Some(
            is_own
                .then(record)
                .unwrap_or(TxtRecord::Error(unanswered())),
        )
    }
    fn remove<Q: Hash + Eq + ?Sized>(&self, _: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
    {
        None
    }
    fn insert(&self, _: Box<str>, _: TxtRecord, _: std::time::Instant) {}
}
impl DnsCache for Key {
    type Txt = Self;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;
    fn txt(&self) -> Option<&Self> {
        Some(self)
    }
    fn mx(&self) -> Option<&NoCache> {
        None
    }
    fn ipv4(&self) -> Option<&NoCache> {
        None
    }
    fn ipv6(&self) -> Option<&NoCache> {
        None
    }
    fn ptr(&self) -> Option<&NoCache> {
        None
    }
}

/// Verifies the wanted signatures with a key, without waiting for anything. One that needs another key is a TempError.
fn verify(
    dns: &MessageAuthenticator,
    mut message: AuthenticatedMessage<'_>,
    wanted: &[Signature],
    key: &Key,
) -> Vec<(Signature, DkimResult)> {
    message.retain_dkim_signatures(|signature| {
        let kept = wanted.contains(signature);
        kept.then_some(()).ok_or(DkimError::UnsupportedAlgorithm)
    });
    let check = dns.verify_dkim(Parameters::new(&message).with_cache(key));
    let outputs = check.now_or_never().unwrap_or_default().into_iter();
    outputs
        .filter_map(|output| Some((output.signature()?.clone(), output.result().clone())))
        .collect()
}
fn is_sound(signature: &Signature) -> bool {
    signature.l == 0
        && signature.atps.is_none()
        && signature.h.len() <= COVERED
        && signature
            .h
            .iter()
            .any(|field| field.eq_ignore_ascii_case("from"))
        && match signature.a {
            // An RSA signature is as long as its key, in whole bytes. The verifier doesn't give out the modulus.
            Algorithm::RsaSha256 => signature.b.len() >= 1024 / 8,
            Algorithm::Ed25519Sha256 => true,
            Algorithm::RsaSha1 | Algorithm::MlDsa44 => false,
        }
}

/// What the header says.
struct Head {
    size: usize,
    /// The domain of the one From address.
    from: String,
    /// Sound signatures of matching domains and of others, each the first few by how much of the From domain they share.
    matching: Vec<Signature>,
    others: Vec<Signature>,
    /// A matching domain has signed, soundly or not.
    matches: bool,
    /// A signature can't be parsed.
    unreadable: bool,
}
impl Head {
    /// None if it can't be relied on. What the verifier would parse but isn't going to be verified is put out of its
    /// sight if it is too much, by another field name: parsed signatures take many times their size in memory.
    fn read(header: &mut [u8]) -> Option<Self> {
        let (mut from, mut signed) = (None, vec![]);
        let (mut at, mut fields) = (0, 0);
        while let Some((name, value)) = field(header, at)? {
            at = value.end;
            fields += 1;
            if fields > FIELDS {
                return None;
            }
            let name = header.get(name)?;
            if name.eq_ignore_ascii_case(b"From") && from.replace(value.clone()).is_some() {
                return None;
            }
            let start = value.start - 1 - name.len();
            if name.eq_ignore_ascii_case(b"DKIM-Signature") {
                signed.push((start, Some(value)));
            } else if name.eq_ignore_ascii_case(b"DKIM2-Signature")
                || name.eq_ignore_ascii_case(b"Message-Instance")
            {
                signed.push((start, None));
            }
        }
        let mut head = Self {
            size: header.len(),
            from: from_domain(header.get(from?)?)?,
            matching: vec![],
            others: vec![],
            matches: false,
            unreadable: false,
        };
        let (mut matching, mut others) = (Few::default(), Few::default());
        for (start, value) in &signed {
            let Some(value) = value.clone().and_then(|value| header.get(value)) else {
                continue;
            };
            let signature = (value.len() <= FIELD).then(|| Signature::parse(value));
            let (domain, signature) = match signature {
                Some(Ok(signature)) => (signature.d.clone(), Some(signature)),
                None => (signing_domain(value).unwrap_or_default(), None),
                Some(Err(_)) => (String::new(), None),
            };
            head.unreadable |= domain.is_empty();
            let is_match = !domain.is_empty() && is_under(&head.from, &domain);
            head.matches |= is_match;
            if let Some(signature) = signature.filter(is_sound) {
                let shared = shared_labels(&domain, &head.from);
                let few = if is_match { &mut matching } else { &mut others };
                few.add(shared, *start, signature);
            }
        }
        let kept: Vec<_> = matching.starts().chain(others.starts()).collect();
        for (start, value) in &signed {
            let size = match value {
                Some(value) => value.len(),
                None => field(header, *start)??.1.len(),
            };
            let much = signed.len() > 2 * SIGNATURES || size > FIELD;
            if much && !kept.contains(start) {
                *header.get_mut(*start)? = b'X';
            }
        }
        head.matching = matching.signatures();
        head.others = others.signatures();
        Some(head)
    }
}
/// The name and the value of the field that starts here, or none at the end of the header. Fails on a line that isn't a
/// field or the continuation of one: a verifier and a reader may each make something else of it.
fn field(header: &[u8], start: usize) -> Option<Option<(Range<usize>, Range<usize>)>> {
    let rest = header.get(start..)?;
    if rest == b"\r\n" {
        return Some(None);
    }
    let colon = rest
        .iter()
        .position(|byte| !matches!(byte, b'!'..=b'9' | b';'..=b'~'))?;
    if colon == 0 || rest.get(colon) != Some(&b':') {
        return None;
    }
    let mut end = colon;
    loop {
        end += rest.get(end..)?.iter().position(|&byte| byte == b'\n')? + 1;
        if !matches!(rest.get(end), Some(b' ' | b'\t')) {
            break;
        }
    }
    let colon = start + colon;
    Some(Some((start..colon, colon + 1..start + end)))
}
/// The first few signatures by a rank, in the order they came.
#[derive(Default)]
struct Few(Vec<(Reverse<usize>, usize, Signature)>);
impl Few {
    fn add(&mut self, rank: usize, start: usize, signature: Signature) {
        self.0.push((Reverse(rank), start, signature));
        self.0.sort_by_key(|(rank, ..)| *rank);
        self.0.truncate(SIGNATURES);
    }
    fn starts(&self) -> impl Iterator<Item = usize> {
        self.0.iter().map(|(_, start, _)| *start)
    }
    fn signatures(self) -> Vec<Signature> {
        self.0
            .into_iter()
            .map(|(.., signature)| signature)
            .collect()
    }
}
/// The `d=` of a signature too large to parse.
fn signing_domain(value: &[u8]) -> Option<String> {
    let tags = value.split(|&byte| byte == b';').rev();
    let mut tags = tags.filter_map(|tag| str::from_utf8(tag).ok()?.split_once('='));
    let (_, domain) = tags.find(|(name, _)| name.trim().eq_ignore_ascii_case("d"))?;
    let domain = domain.trim().to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}
/// The domain of the one address in a From field.
fn from_domain(value: &[u8]) -> Option<String> {
    if value.len() > FIELD {
        return None;
    }
    let field = [b"From:", value].concat();
    let message = AuthenticatedMessage::parse(&field)?;
    let [address] = message.from_addresses() else {
        return None;
    };
    let (local, domain) = address.split_once('@')?;
    (!local.is_empty() && is_domain(domain)).then(|| domain.to_owned())
}
/// A name of at least two labels that can be in the DNS, as it is written there (no U-labels: SMTPUTF8 isn't offered).
fn is_domain(name: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.len() <= 253 && name.contains('.') && name.split('.').all(label)
}
fn is_under(name: &str, parent: &str) -> bool {
    name.strip_suffix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}
fn last_labels(domain: &str, count: usize) -> &str {
    let skip = domain.split('.').count().saturating_sub(count);
    domain.splitn(skip + 1, '.').last().unwrap_or(domain)
}
fn shared_labels(a: &str, b: &str) -> usize {
    let labels = a.rsplit('.').zip(b.rsplit('.'));
    labels.take_while(|(a, b)| a == b).count()
}

/// A message that can be verified, with its share of the budget.
struct Message {
    _shares: Vec<OwnedSemaphorePermit>,
    streamed: StreamedMessage,
    head: Head,
}
/// A message on its way through the hashes.
struct Reading {
    shares: Vec<OwnedSemaphorePermit>,
    /// What is left of the gateway's own field.
    skip: usize,
    /// As much of it as there is, until it has ended.
    header: Vec<u8>,
    body: Option<(Head, MessageStream)>,
}
impl Reading {
    /// None if the header can't be relied on.
    fn write(mut self, chunk: &[u8]) -> Option<Self> {
        let (skipped, sent) = chunk.split_at(self.skip.min(chunk.len()));
        self.skip -= skipped.len();
        if let Some((_, stream)) = &mut self.body {
            stream.write(sent);
            return Some(self);
        }
        let seen = self.header.len().saturating_sub(3);
        self.header.extend_from_slice(sent);
        let mut ends = self.header.get(seen..)?.windows(4);
        match ends
            .position(|end| end == b"\r\n\r\n")
            .map(|at| seen + at + 4)
        {
            Some(end) if end <= HEADER => {
                let body = self.header.split_off(end);
                let mut header = std::mem::take(&mut self.header);
                let head = Head::read(&mut header)?;
                let mut stream = MessageStream::new();
                stream.write(&header);
                stream.write(&body);
                self.body = Some((head, stream));
            }
            None if self.header.len() < HEADER => {}
            _ => return None,
        }
        Some(self)
    }
    fn finish(self, dns: &MessageAuthenticator) -> Option<Message> {
        let (mut head, stream) = self.body?;
        let streamed = stream.finish().ok()?;
        // The verifier sees the same header.
        if streamed.message().raw_headers().len() != head.size {
            return None;
        }
        // What fails without its key is done with.
        for signatures in [&mut head.matching, &mut head.others] {
            let results = verify(dns, streamed.message(), signatures, &Key::none());
            signatures.retain(|signature| {
                let mut results = results.iter().filter(|(of, _)| of == signature);
                results.any(|(_, result)| matches!(result, DkimResult::TempError(_)))
            });
        }
        Some(Message {
            _shares: self.shares,
            streamed,
            head,
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    impl Took {
        /// Its causes' codes.
        pub fn codes(&self) -> Vec<&'static str> {
            self.causes.iter().map(|cause| cause.as_str()).collect()
        }
    }
    use crate::mx::{
        fake::{fast, really, still, until, within},
        spool::Spool,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use mail_auth::{
        Negative, RecordSet,
        crypto::Ed25519Key,
        dkim::{Canonicalization, DkimSigner},
        dns::TxtRecordParser,
        headers::HeaderWriter,
        hickory_resolver::{
            config::{ConnectionConfig, NameServerConfig},
            proto::op::ResponseCode,
        },
        signer::Ready,
        spf::SpfRecord,
    };
    use std::{
        borrow::Borrow,
        collections::HashMap,
        hash::Hash,
        net::{Ipv4Addr, UdpSocket},
        sync::atomic::AtomicUsize,
        thread,
    };
    use tokio::time::{sleep, timeout};

    const RECEIVED: &str = "Received: from a ([192.0.2.1])\r\n\tby mx1.example.net with ESMTP id mx-0;\r\n\tMon, 09 Nov 2026 08:04:05 +0000\r\n";
    const MESSAGE: &str = "From: Ann <ann@example.org>\r\nTo: bob@example.net\r\nSubject: hi\r\nDate: Mon, 09 Nov 2026 08:04:05 +0000\r\n\r\nhello\r\nthere\r\n";
    pub const SMALL: u32 = 1 << 20;

    /// A zone in memory. A name that isn't in it doesn't exist; one without a record is asked of the resolver. It counts
    /// the names asked of it.
    #[derive(Default)]
    pub struct Zone(
        HashMap<Box<str>, Option<TxtRecord>>,
        AtomicUsize,
        HashMap<Box<str>, Duration>,
    );
    impl Zone {
        pub fn new(records: &[(&str, &str)]) -> Self {
            let mut zone = Self::default();
            for (name, text) in records {
                zone.set(name, text);
            }
            zone
        }
        fn set(&mut self, name: &str, text: &str) {
            let bytes = text.as_bytes();
            let record = match text {
                "silent" => None,
                "servfail" => Some(TxtRecord::Error(Error::Dns(DnsError::Resolver(
                    "SERVFAIL".into(),
                )))),
                _ if text.starts_with("v=spf1") => Some(SpfRecord::parse(bytes).into()),
                _ if text.starts_with("v=DMARC1") => Some(DmarcRecord::parse(bytes).into()),
                _ => Some(DomainKey::parse(bytes).into()),
            };
            self.0.insert(format!("{name}.").into(), record);
        }
    }
    const NXDOMAIN: Negative = Negative {
        code: ResponseCode::NXDomain,
    };
    impl ResolverCache<Box<str>, TxtRecord> for Zone {
        fn get<Q: Hash + Eq + ?Sized>(&self, name: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
        {
            let missing = || Some(TxtRecord::Error(NXDOMAIN.into()));
            self.1.fetch_add(1, Relaxed);
            if let Some(delay) = self.2.get(name) {
                // Advance the paused clock inside this synchronous fixture lookup. Its caller sees
                // the answer and the expired timer become ready in the same poll.
                assert!(tokio::time::advance(*delay).now_or_never().is_none());
            }
            self.0.get(name).cloned().unwrap_or_else(missing)
        }
        fn remove<Q: Hash + Eq + ?Sized>(&self, _: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
        {
            None
        }
        fn insert(&self, _: Box<str>, _: TxtRecord, _: std::time::Instant) {}
    }
    /// Nothing has an address, a mail server or a name.
    pub struct Nothing;
    impl<K, T> ResolverCache<K, Result<RecordSet<T>, Negative>> for Nothing {
        fn get<Q: Hash + Eq + ?Sized>(&self, _: &Q) -> Option<Result<RecordSet<T>, Negative>>
        where
            K: Borrow<Q>,
        {
            Some(Err(NXDOMAIN))
        }
        fn remove<Q: Hash + Eq + ?Sized>(&self, _: &Q) -> Option<Result<RecordSet<T>, Negative>>
        where
            K: Borrow<Q>,
        {
            None
        }
        fn insert(&self, _: K, _: Result<RecordSet<T>, Negative>, _: std::time::Instant) {}
    }
    impl DnsCache for Zone {
        type Txt = Self;
        type Mx = Nothing;
        type Ipv4 = Nothing;
        type Ipv6 = Nothing;
        type Ptr = Nothing;
        fn txt(&self) -> Option<&Self> {
            Some(self)
        }
        fn mx(&self) -> Option<&Nothing> {
            Some(&Nothing)
        }
        fn ipv4(&self) -> Option<&Nothing> {
            Some(&Nothing)
        }
        fn ipv6(&self) -> Option<&Nothing> {
            Some(&Nothing)
        }
        fn ptr(&self) -> Option<&Nothing> {
            Some(&Nothing)
        }
    }

    /// A resolver on this host that never answers, and what to ask it by.
    fn silent() -> (UdpSocket, ResolverConfig) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut connection = ConnectionConfig::udp();
        connection.port = socket.local_addr().unwrap().port();
        let mut server = NameServerConfig::udp(Ipv4Addr::LOCALHOST.into());
        server.connections = vec![connection];
        (
            socket,
            ResolverConfig::from_parts(None, vec![], vec![server]),
        )
    }
    pub fn auth(zone: Zone, budget: u32) -> (UdpSocket, Auth<Zone>) {
        shared(zone, budget, 1)
    }
    /// With the shares of a host of this many check slots.
    fn shared(zone: Zone, budget: u32, slots: usize) -> (UdpSocket, Auth<Zone>) {
        let (socket, resolver) = silent();
        let auth = Auth::with_cache(resolver, budget, slots, zone).unwrap();
        (socket, auth)
    }
    /// A resolver on this host that answers each question for a TXT record as `answer` has it for the name: after a
    /// while, with the text and no time to live, or that there is no such name (with an SOA, so the answer may be
    /// kept); or never.
    async fn answering(
        answer: impl Fn(&str) -> Option<(Duration, Option<String>)> + Send + 'static,
    ) -> ResolverConfig {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await;
        let socket = Arc::new(socket.unwrap());
        let mut connection = ConnectionConfig::udp();
        connection.port = socket.local_addr().unwrap().port();
        let mut server = NameServerConfig::udp(Ipv4Addr::LOCALHOST.into());
        server.connections = vec![connection];
        tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((_, peer)) = socket.recv_from(&mut query).await {
                let (mut at, mut labels) = (12, vec![]);
                while query[at] != 0 {
                    let label = &query[at + 1..at + 1 + usize::from(query[at])];
                    labels.push(str::from_utf8(label).unwrap().to_owned());
                    at += 1 + label.len();
                }
                let Some((late, text)) = answer(&labels.join(".")) else {
                    continue;
                };
                // The question back, as a response with one answer, or none and the zone's SOA.
                let mut response = query[..at + 5].to_vec();
                response[2] |= 0x80;
                response[3] = 0x80;
                match text {
                    Some(text) => {
                        response[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                        let length = u8::try_from(text.len()).unwrap();
                        response.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0, 0, length + 1, length]);
                        response.extend(text.as_bytes());
                    }
                    None => {
                        response[3] |= 3;
                        response[6..12].copy_from_slice(&[0, 0, 0, 1, 0, 0]);
                        response.extend([0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0]);
                        response.extend([
                            0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0, 60,
                        ]);
                    }
                }
                let socket = socket.clone();
                tokio::spawn(async move {
                    sleep(late).await;
                    socket.send_to(&response, peer).await.ok();
                });
            }
        });
        ResolverConfig::from_parts(None, vec![], vec![server])
    }
    async fn stored(message: &[u8]) -> Stored {
        let mut spool = Spool::new(RECEIVED.into()).await.unwrap();
        spool.write(message.to_vec()).await.unwrap();
        spool.finish().unwrap()
    }
    fn envelope<'a>(mail_from: &'a str, helo: &'a str) -> Envelope<'a> {
        envelope_at("::ffff:192.0.2.1", mail_from, helo)
    }
    fn envelope_at<'a>(peer: &str, mail_from: &'a str, helo: &'a str) -> Envelope<'a> {
        Envelope {
            peer: peer.parse().unwrap(),
            helo,
            mail_from,
            hostname: "mx1.example.net",
        }
    }
    fn names(verdicts: &Verdicts) -> [String; 3] {
        [verdicts.spf, verdicts.dkim, verdicts.dmarc].map(|verdict| {
            let name = serde_json::to_value(verdict).unwrap();
            name.as_str().unwrap().to_owned()
        })
    }
    /// SPF, DKIM and DMARC of a message from ann@example.org. The whole budget is free again afterwards.
    async fn check(records: &[(&str, &str)], message: &str) -> [String; 3] {
        check_from(records, message, "ann@example.org", "mail.example.org").await
    }
    /// As check, and the resolver isn't asked for anything: no record without an answer is waited for.
    async fn check_unasked(records: &[(&str, &str)], message: &str) -> [String; 3] {
        let (socket, auth) = auth(Zone::new(records), SMALL);
        let stored = stored(message.as_bytes()).await;
        let envelope = envelope("ann@example.org", "mail.example.org");
        let verdicts = auth
            .verify(&stored, RECEIVED.len(), &envelope, &mut Took::default())
            .await;
        socket.set_nonblocking(true).unwrap();
        let asked = socket.recv_from(&mut [0; 512]).unwrap_err();
        assert_eq!(asked.kind(), std::io::ErrorKind::WouldBlock);
        names(&verdicts)
    }
    async fn check_from(
        records: &[(&str, &str)],
        message: &str,
        mail_from: &str,
        helo: &str,
    ) -> [String; 3] {
        names(&verified(records, message, mail_from, helo).await.0)
    }
    /// The verdicts, and what they took.
    async fn verified(
        records: &[(&str, &str)],
        message: &str,
        mail_from: &str,
        helo: &str,
    ) -> (Verdicts, Took) {
        let (_socket, auth) = auth(Zone::new(records), SMALL);
        let stored = stored(message.as_bytes()).await;
        let mut took = Took::default();
        let envelope = envelope(mail_from, helo);
        let verdicts = auth.verify(&stored, RECEIVED.len(), &envelope, &mut took);
        let verdicts = verdicts.await;
        assert_eq!(auth.budget.available_permits(), SMALL as usize);
        (verdicts, took)
    }

    pub struct Key {
        private: Vec<u8>,
        pub record: String,
    }
    impl Key {
        pub fn new() -> Self {
            let private = Ed25519Key::generate_pkcs8().unwrap();
            let public = Ed25519Key::from_pkcs8_der(&private).unwrap().public_key();
            Self {
                record: format!("v=DKIM1; k=ed25519; p={}", STANDARD.encode(public)),
                private,
            }
        }
        pub fn sign(&self, domain: &str, fields: &[&str], message: &str) -> String {
            let signer = self.signer(domain, fields);
            signer.sign(message.as_bytes()).unwrap().to_header() + message
        }
        fn signer(&self, domain: &str, fields: &[&str]) -> DkimSigner<Ed25519Key, Ready> {
            DkimSigner::from_key(Ed25519Key::from_pkcs8_der(&self.private).unwrap())
                .domain(domain)
                .selector("s")
                .headers(fields.iter().copied())
                .body_canonicalization(Canonicalization::Simple)
        }
    }
    pub const KEY: &str = "s._domainkey.example.org";
    const SPF_OK: (&str, &str) = ("example.org", "v=spf1 ip4:192.0.2.1 -all");
    const REJECT: (&str, &str) = ("_dmarc.example.org", "v=DMARC1; p=reject");
    const NONE: (&str, &str) = ("_dmarc.example.org", "v=DMARC1; p=none");
    const SIGNED: &[&str] = &["From", "To", "Subject"];

    #[tokio::test]
    async fn spf_results_have_their_verdicts() {
        for (record, expected) in [
            ("v=spf1 ip4:192.0.2.1 -all", "PASS"),
            ("v=spf1 ip4:192.0.2.9 -all", "FAIL"),
            ("v=spf1 ~all", "GRAY"),
            ("v=spf1 ?all", "GRAY"),
            ("servfail", "PROCESSING_FAILED"),
            ("silent", "PROCESSING_FAILED"),
            ("v=spf1 bogus:x -all", "PROCESSING_FAILED"),
            ("v=spf1 include:nowhere.example -all", "PROCESSING_FAILED"),
        ] {
            let [spf, ..] = check(&[("example.org", record)], MESSAGE).await;
            assert_eq!(spf, expected, "{record}");
        }
        assert_eq!(check(&[], MESSAGE).await[0], "GRAY");
        // An IPv4 peer of an IPv6 socket is an IPv4 peer.
        let family = [
            ("example.org", "v=spf1 include:%{v}.example.org -all"),
            ("in-addr.example.org", "v=spf1 +all"),
        ];
        assert_eq!(check(&family, MESSAGE).await[0], "PASS");
    }
    #[tokio::test]
    async fn the_null_sender_is_checked_by_its_helo_name() {
        let helo = ("mail.example.org", "v=spf1 ip4:192.0.2.1 -all");
        let other = ("example.org", "v=spf1 -all");
        for (mail_from, name, expected) in [
            ("", "mail.example.org", "PASS"),
            ("ann@example.org", "mail.example.org", "FAIL"),
            ("", "example.org", "FAIL"),
            // The HELO name's own failure says nothing about another sender.
            ("ann@mail.example.org", "example.org", "PASS"),
            ("", "[192.0.2.1]", "GRAY"),
            ("", "localhost", "GRAY"),
            ("", "", "GRAY"),
        ] {
            let [spf, ..] = check_from(&[helo, other], MESSAGE, mail_from, name).await;
            assert_eq!(spf, expected, "{mail_from} {name}");
        }
        // And it is that name that DMARC aligns.
        let [.., dmarc] = check_from(&[helo, REJECT], MESSAGE, "", "mail.example.org").await;
        assert_eq!(dmarc, "PASS");
    }

    #[tokio::test]
    async fn an_aligned_signature_passes() {
        let key = Key::new();
        let message = key.sign("example.org", SIGNED, MESSAGE);
        let records = [(KEY, key.record.as_str())];
        assert_eq!(check(&records, &message).await, ["GRAY", "PASS", "GRAY"]);
        // A body that arrives in many pieces.
        let long = MESSAGE.to_owned() + &"0123456789abcdef\r\n".repeat(20_000);
        let message = key.sign("example.org", SIGNED, &long);
        assert_eq!(check(&records, &message).await[1], "PASS");
        // Among others, in front and behind.
        let message = key.sign(
            "other.example",
            SIGNED,
            &key.sign("example.org", SIGNED, MESSAGE),
        );
        let message = key.sign("third.example", SIGNED, &message);
        assert_eq!(check(&records, &message).await[1], "PASS");
    }
    #[tokio::test]
    async fn the_published_example_passes() {
        // RFC 8463, appendix A: one Ed25519 and one RSA signature.
        let message = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\n d=football.example.com; i=@football.example.com;\n q=dns/txt; s=brisbane; t=1528637909; h=from : to :\n subject : date : message-id : from : subject : date;\n bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\n b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\n Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\nDKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\n d=football.example.com; i=@football.example.com;\n q=dns/txt; s=test; t=1528637909; h=from : to : subject :\n date : message-id : from : subject : date;\n bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\n b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\n DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\n dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\nFrom: Joe SixPack <joe@football.example.com>\nTo: Suzie Q <suzie@shopping.example.net>\nSubject: Is dinner ready?\nDate: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\nMessage-ID: <20030712040037.46341.5F8J@football.example.com>\n\nHi.\n\nWe lost the game.  Are you hungry yet?\n\nJoe.\n"
            .replace('\n', "\r\n");
        let edwards = (
            "brisbane._domainkey.football.example.com",
            "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        );
        let rsa = (
            "test._domainkey.football.example.com",
            "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
        );
        for record in [edwards, rsa] {
            assert_eq!(check(&[record], &message).await[1], "PASS");
        }
        assert_eq!(check(&[], &message).await[1], "FAIL");
    }
    #[tokio::test]
    async fn a_matching_signature_that_does_not_hold_fails() {
        let key = Key::new();
        let records = [(KEY, key.record.as_str())];
        let message = key.sign("example.org", SIGNED, MESSAGE);
        let more = message.clone() + "more\r\n";
        for changed in [
            message.replace("hello", "hullo"),
            message.replace("Subject: hi", "Subject: ho"),
            // Nor do an unreadable one and someone else's change that.
            format!("DKIM-Signature: nonsense\r\n{more}"),
            key.sign("other.example", SIGNED, &more),
            more,
        ] {
            assert_ne!(changed, message);
            assert_eq!(check(&records, &changed).await[1], "FAIL", "{changed}");
        }
        assert_eq!(check(&[], &message).await[1], "FAIL");
        assert_eq!(check(&records, MESSAGE).await[1], "GRAY");
    }
    #[tokio::test]
    async fn an_unsound_signature_counts_by_its_domain_only() {
        // Each of these verifies, but for what makes it unsound. The RSA ones are over the From field and the whole
        // body, by keys that are gone.
        let key = Key::new();
        let short = "v=DKIM1; p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALMWehEVPoJjwY+9tSxe9n/JSOGvf14z1hT24OeTxKHFtXk8ctYClUt5BN0f0JZlZlFdViznG8E5WmuhVDZfWi8CAwEAAQ==";
        let sha1 = "v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7zE5z1rlOo4nvL5RTnVCtxpWsvbdPHdieiIrdpjc5TMgM8VYo07W8zu+FtlLBKLP6bO/Yt/sjnrjw6QT4gV0hfsHx6RcdZpReMQL7DtlF2hfPAVkDt3WrjfCVYgAKGcnqhjFtIwaLM0tcVMzbaopMCbTRqriu4wSR1yvXQW60ewIDAQAB";
        for (domain, by_short, by_sha1, verdict) in [
            (
                "example.org",
                "Cqb8P4Zgrgf2iJFcc+rnq+lJ8CjtiX1lPQLv6X1DxaMsgGJnHD1TR01TN5F+dL4wYKcnwSvJLoD+C44sz9RxdA==",
                "BTS2RK8lIhJUCzjTn2BbO7AT3LM0/2Fz2NhhbyPufZZiKyTRvYFr/sjKh1HQqRh8mvQ/4jiSG/99upMfo/w5gSj6/vuZZXP05MNJzJDJjQHGApsUBPvv8TAFF0au1qqsYzUhDGGBw/AaN88wkcFzsd3FhBjwWtzj8SQwzvl1UJU=",
                "FAIL",
            ),
            (
                "other.example",
                "Jqe9GbvIFTX+CbFWKUVcZEi66QN+rP19eEymvuVV3mklGIMZXhxe9fPWBqJ0bNOpdNHkV/oVEaKp8/T1sUwbug==",
                "GHmAHDJ2jdb5dxWXzqtWdArByAc2E1XyW5Balc3oeyxK4wlHTzZuZcFvCaZPyP5UItdj/CdDCPbpERQJwOivS9xyyBJ0K3H0PfkxkPmNAmVNdejhshvuU7z0nFdfAuCDqtWs7gta59C9hiGqM05MJkR/+k09HT1oPeEGGJm/dow=",
                "GRAY",
            ),
        ] {
            let part = key
                .signer(domain, SIGNED)
                .body_length(true)
                .sign(MESSAGE.as_bytes())
                .unwrap();
            let rsa = |algorithm, hash, signature| {
                format!(
                    "DKIM-Signature:v=1; a=rsa-{algorithm}; c=relaxed/simple; d={domain}; s=s; h=from; bh={hash}; b={signature}\r\n{MESSAGE}"
                )
            };
            let hash = "Z9oXjrOPV5quwLoI8qTv5jWvnouko3uYQi+PyGUoYOc=";
            for (message, record) in [
                (key.sign(domain, &["To", "Subject"], MESSAGE), &*key.record),
                (part.to_header() + MESSAGE, &*key.record),
                (rsa("sha256", hash, by_short), short),
                (rsa("sha1", "7EDactuaoA18UkUSp5z5HlHsX4c=", by_sha1), sha1),
            ] {
                let name = format!("s._domainkey.{domain}");
                let verdicts = check(&[(&name, record)], &message).await;
                // Without a policy DMARC asks whether anything passed, and nothing did.
                assert_eq!(verdicts, ["GRAY", verdict, "FAIL"], "{message}");
            }
        }
    }
    #[tokio::test]
    async fn a_signature_of_another_domain_is_gray() {
        let key = Key::new();
        let valid = key.sign("other.example", SIGNED, MESSAGE);
        let invalid = valid.replace("hello", "hullo");
        let public = ("s._domainkey.other.example", key.record.as_str());
        let servfail = ("s._domainkey.other.example", "servfail");
        let silent = ("s._domainkey.other.example", "silent");
        let none = ("_dmarc.example.org", "v=DMARC1; p=none");
        for (records, message, dmarc) in [
            (vec![public], &valid, "GRAY"),
            (vec![public, none], &valid, "GRAY"),
            (vec![public, REJECT], &valid, "FAIL"),
            (vec![public], &invalid, "FAIL"),
            (vec![public, none], &invalid, "FAIL"),
            (vec![servfail], &valid, "FAIL"),
            (vec![silent, none], &valid, "FAIL"),
        ] {
            let expected = ["GRAY", "GRAY", dmarc];
            assert_eq!(check(&records, message).await, expected, "{records:?}");
        }
        // Where the answer doesn't depend on it, its key isn't asked for.
        let verdicts = check_unasked(&[silent, REJECT], &valid).await;
        assert_eq!(verdicts, ["GRAY", "GRAY", "FAIL"]);
        // The first that verifies is enough, but only so many are tried.
        let others = |count| {
            let bad = "DKIM-Signature: v=1; a=ed25519-sha256; d=no.example; s=s; h=from; bh=AA==; b=AA==\r\n";
            bad.repeat(count) + &valid
        };
        assert_eq!(check(&[public], &others(SIGNATURES - 1)).await[2], "GRAY");
        assert_eq!(check(&[public], &others(SIGNATURES)).await[2], "FAIL");
        let after = valid.replace(MESSAGE, &key.sign("slow.example", SIGNED, MESSAGE));
        let records = [public, ("s._domainkey.slow.example", "silent")];
        assert_eq!(check_unasked(&records, &after).await, ["GRAY"; 3]);
    }
    #[tokio::test]
    async fn a_signature_that_cannot_be_parsed_is_not_a_verdict() {
        let key = Key::new();
        let unreadable = |message: &str| format!("DKIM-Signature: nonsense\r\n{message}");
        let records = [(KEY, key.record.as_str())];
        let expected = ["GRAY", "PROCESSING_FAILED", "FAIL"];
        assert_eq!(check(&records, &unreadable(MESSAGE)).await, expected);
        let other = key.sign("other.example", SIGNED, MESSAGE);
        assert_eq!(check(&records, &unreadable(&other)).await, expected);
        let passing = key.sign("example.org", SIGNED, MESSAGE);
        assert_eq!(check(&records, &unreadable(&passing)).await[1], "PASS");
    }
    #[tokio::test]
    async fn a_key_that_could_not_be_asked_for_is_not_a_dkim_verdict() {
        let key = Key::new();
        let message = key.sign("example.org", SIGNED, MESSAGE);
        // For DMARC, a key not answered in time hasn't passed; a DNS error answered in time leaves the alignment open.
        for (answer, dmarc, causes) in [
            ("silent", "FAIL", &["dns_timeout"][..]),
            ("servfail", "PROCESSING_FAILED", &["dns_error"][..]),
        ] {
            let records = [(KEY, answer), REJECT];
            let (verdicts, took) = fast(verified(&records, &message, "ann@example.org", "x")).await;
            assert_eq!(names(&verdicts)[1..], ["PROCESSING_FAILED", dmarc]);
            assert_eq!(took.codes(), causes);
        }
        // It doesn't matter when another signature passes, or when its domain doesn't match.
        let twice = key
            .sign("example.org", SIGNED, &message)
            .replacen("s=s;", "s=t;", 1);
        let records = [
            (KEY, key.record.as_str()),
            ("t._domainkey.example.org", "servfail"),
        ];
        assert_eq!(check(&records, &twice).await[1], "PASS");
        let other = key.sign("other.example", SIGNED, MESSAGE);
        let records = [("s._domainkey.other.example", "servfail"), REJECT];
        assert_eq!(check(&records, &other).await[1..], ["GRAY", "FAIL"]);
    }
    /// A message that can't be read back is no verdict, and its line says why without the error's words.
    #[tokio::test]
    async fn a_message_that_cannot_be_read_back_is_a_line_without_its_words() {
        let (log, _guard) = crate::mx::session::tests::Log::capture();
        let (_socket, auth) = auth(Zone::new(&[]), SMALL);
        let mut stored = stored(MESSAGE.as_bytes()).await;
        // Longer than its file: reading it fails at the end.
        stored.size += 64;
        let verdicts = auth
            .verify(
                &stored,
                RECEIVED.len(),
                &envelope("ann@example.org", "x"),
                &mut Took::default(),
            )
            .await;
        assert_eq!(
            names(&verdicts)[1..],
            ["PROCESSING_FAILED", "PROCESSING_FAILED"]
        );
        let lines = log.lines("MX_AUTH_UNREAD");
        assert_eq!(lines.len(), 1);
        assert_eq!(
            (&lines[0]["reason"], &lines[0]["kind"]),
            (
                &serde_json::json!("auth_read"),
                &serde_json::json!("UnexpectedEof")
            )
        );
        let mut keys: Vec<_> = lines[0].as_object().unwrap().keys().cloned().collect();
        keys.sort();
        // The test's log has the target too; the gateway's doesn't.
        assert_eq!(
            keys,
            ["kind", "level", "message", "reason", "target", "timestamp"]
        );
    }
    #[tokio::test]
    async fn the_gateways_own_received_line_is_not_part_of_the_message() {
        // One of the sender's own hops is signed; ours would be taken for it.
        let key = Key::new();
        let hop = format!("Received: from x by y; Mon, 09 Nov 2026 08:04:05 +0000\r\n{MESSAGE}");
        let fields = ["From", "Received", "Received"];
        let message = key.sign("example.org", &fields, &hop);
        let records = [(KEY, key.record.as_str())];
        assert_eq!(check(&records, &message).await[1], "PASS");
        let (_socket, auth) = auth(Zone::new(&records), SMALL);
        let stored = stored(message.as_bytes()).await;
        let envelope = envelope("", "mail.example.org");
        let verdicts = auth
            .verify(&stored, 0, &envelope, &mut Took::default())
            .await;
        assert_eq!(names(&verdicts)[1], "FAIL");
    }

    #[tokio::test]
    async fn dmarc_needs_one_aligned_pass() {
        let key = Key::new();
        let signed = key.sign("example.org", SIGNED, MESSAGE);
        let other = key.sign("other.example", SIGNED, MESSAGE);
        let public = (KEY, key.record.as_str());
        let others = ("s._domainkey.other.example", key.record.as_str());
        for (records, message, expected) in [
            // SPF alone, DKIM alone, neither.
            (vec![SPF_OK, REJECT], MESSAGE, ["PASS", "GRAY", "PASS"]),
            (vec![public, REJECT], &signed, ["GRAY", "PASS", "PASS"]),
            (vec![REJECT], MESSAGE, ["GRAY", "GRAY", "FAIL"]),
            (vec![others, REJECT], &other, ["GRAY", "GRAY", "FAIL"]),
            (
                vec![("_dmarc.example.org", "v=DMARC1; p=none")],
                MESSAGE,
                ["GRAY", "GRAY", "FAIL"],
            ),
            (
                vec![("_dmarc.example.org", "v=DMARC1; p=quarantine")],
                MESSAGE,
                ["GRAY", "GRAY", "FAIL"],
            ),
            (
                vec![SPF_OK, ("_dmarc.example.org", "v=DMARC1; p=none")],
                MESSAGE,
                ["PASS", "GRAY", "PASS"],
            ),
            // No policy, one that can't be read, one that couldn't be asked for.
            (vec![SPF_OK], MESSAGE, ["PASS", "GRAY", "GRAY"]),
            (vec![public], &signed, ["GRAY", "PASS", "GRAY"]),
            (vec![SPF_OK, public], &signed, ["PASS", "PASS", "GRAY"]),
            (vec![], MESSAGE, ["GRAY", "GRAY", "FAIL"]),
            (
                vec![("_dmarc.example.org", "v=DMARC1; p=bogus")],
                MESSAGE,
                ["GRAY", "GRAY", "FAIL"],
            ),
            (
                vec![SPF_OK, public, ("_dmarc.example.org", "servfail")],
                &signed,
                ["PASS", "PASS", "PROCESSING_FAILED"],
            ),
            // The same for one that asks for nothing: it could have been the aligned pass.
            (
                vec![("example.org", "servfail"), NONE],
                MESSAGE,
                ["PROCESSING_FAILED", "GRAY", "PROCESSING_FAILED"],
            ),
            (
                vec![(KEY, "servfail"), NONE],
                &signed,
                ["GRAY", "PROCESSING_FAILED", "PROCESSING_FAILED"],
            ),
            // An SPF answer that is missing could have been the aligned pass.
            (
                vec![("example.org", "servfail"), REJECT],
                MESSAGE,
                ["PROCESSING_FAILED", "GRAY", "PROCESSING_FAILED"],
            ),
        ] {
            assert_eq!(check(&records, message).await, expected, "{records:?}");
        }
        // Someone else's SPF.
        let spf = ("other.example", "v=spf1 ip4:192.0.2.1 -all");
        for (policy, dmarc) in [
            ("v=DMARC1; p=reject", "FAIL"),
            ("v=DMARC1; p=quarantine", "FAIL"),
            ("v=DMARC1; p=quarantine; t=y", "GRAY"),
            ("v=DMARC1; p=none", "GRAY"),
        ] {
            let records = [spf, ("_dmarc.example.org", policy)];
            let verdicts = check_from(&records, MESSAGE, "x@other.example", "x").await;
            assert_eq!(verdicts, ["PASS", "GRAY", dmarc], "{policy}");
        }
    }
    #[tokio::test]
    async fn a_parent_matches_and_dmarc_aligns_by_itself() {
        let key = Key::new();
        let from = |domain: &str| MESSAGE.replace("ann@example.org", &format!("ann@{domain}"));
        let dkim = |domain: &str| (format!("s._domainkey.{domain}"), key.record.clone());
        let none = ("_dmarc.example.org", "v=DMARC1; p=none");
        let strict = ("_dmarc.example.org", "v=DMARC1; p=reject; adkim=s");
        let registry = ("_dmarc.example.org", "v=DMARC1; p=reject; psd=y");
        let own = ("_dmarc.one.example.org", "v=DMARC1; p=reject; psd=n");
        for (author, signer, policies, expected) in [
            // The domain itself, its parents, its children and siblings; without a policy and with the parent's.
            ("example.org", "example.org", vec![], ["PASS", "GRAY"]),
            ("example.org", "example.org", vec![REJECT], ["PASS", "PASS"]),
            ("news.example.org", "example.org", vec![], ["PASS", "GRAY"]),
            (
                "news.example.org",
                "example.org",
                vec![REJECT],
                ["PASS", "PASS"],
            ),
            (
                "a.b.c.d.e.f.example.org",
                "example.org",
                vec![REJECT],
                ["PASS", "PASS"],
            ),
            ("example.org", "org", vec![], ["PASS", "GRAY"]),
            ("example.org", "mail.example.org", vec![], ["GRAY", "GRAY"]),
            (
                "example.org",
                "mail.example.org",
                vec![REJECT],
                ["GRAY", "PASS"],
            ),
            (
                "example.org",
                "mail.example.org",
                vec![none],
                ["GRAY", "PASS"],
            ),
            (
                "one.example.org",
                "two.example.org",
                vec![],
                ["GRAY", "GRAY"],
            ),
            (
                "one.example.org",
                "two.example.org",
                vec![REJECT],
                ["GRAY", "PASS"],
            ),
            // Names that only end alike, and others.
            ("example.org", "ample.org", vec![], ["GRAY", "GRAY"]),
            ("example.org", "ample.org", vec![REJECT], ["GRAY", "FAIL"]),
            ("example.org", "notexample.org", vec![], ["GRAY", "GRAY"]),
            (
                "example.org",
                "notexample.org",
                vec![REJECT],
                ["GRAY", "FAIL"],
            ),
            (
                "example.org",
                "other.example",
                vec![REJECT],
                ["GRAY", "FAIL"],
            ),
            // A registry's policy doesn't make its customers one organisation.
            (
                "one.example.org",
                "two.example.org",
                vec![registry],
                ["GRAY", "FAIL"],
            ),
            (
                "one.example.org",
                "example.org",
                vec![REJECT, own],
                ["PASS", "FAIL"],
            ),
            (
                "one.example.org",
                "x.one.example.org",
                vec![REJECT, own],
                ["GRAY", "PASS"],
            ),
            // Strict DMARC wants the very same domain; a match doesn't.
            (
                "news.example.org",
                "example.org",
                vec![strict],
                ["PASS", "FAIL"],
            ),
            (
                "example.org",
                "mail.example.org",
                vec![strict],
                ["GRAY", "FAIL"],
            ),
            // Which organisation it is couldn't be asked.
            (
                "example.org",
                "mail.example.org",
                vec![REJECT, ("_dmarc.mail.example.org", "servfail")],
                ["GRAY", "PROCESSING_FAILED"],
            ),
            (
                "one.example.org",
                "two.example.org",
                vec![REJECT, ("_dmarc.two.example.org", "servfail")],
                ["GRAY", "PROCESSING_FAILED"],
            ),
            (
                "one.example.org",
                "other.example",
                vec![("_dmarc.one.example.org", "servfail")],
                ["GRAY", "PROCESSING_FAILED"],
            ),
        ] {
            let message = key.sign(signer, SIGNED, &from(author));
            let (name, record) = dkim(signer);
            let mut records = policies.clone();
            records.push((&name, &record));
            let verdicts = fast(check(&records, &message)).await;
            assert_eq!(verdicts[1..], expected, "{author} {signer} {policies:?}");
        }
        // A child's signature that doesn't hold, or whose key couldn't be asked for.
        let child = key.sign("mail.example.org", SIGNED, MESSAGE);
        let changed = child.replace("hello", "hullo");
        let unsound = key.sign("mail.example.org", &["To"], MESSAGE);
        let public = ("s._domainkey.mail.example.org", key.record.as_str());
        let silent = ("s._domainkey.mail.example.org", "silent");
        let servfail = ("s._domainkey.mail.example.org", "servfail");
        for (records, message, dmarc) in [
            (vec![public], &changed, "FAIL"),
            (vec![public, REJECT], &changed, "FAIL"),
            (vec![public, REJECT], &unsound, "FAIL"),
            (vec![silent], &child, "FAIL"),
            // Not answered in time, it hasn't passed; a DNS error answered in time leaves it open.
            (vec![silent, REJECT], &child, "FAIL"),
            (vec![servfail, REJECT], &child, "PROCESSING_FAILED"),
            (vec![silent, strict], &child, "FAIL"),
        ] {
            let expected = ["GRAY", "GRAY", dmarc];
            assert_eq!(
                fast(check(&records, message)).await,
                expected,
                "{records:?}"
            );
        }
        // It isn't asked for when the domain itself has signed, and then it can't hold up the verdict.
        let both = key.sign("example.org", SIGNED, &child);
        let records = [silent, REJECT, (KEY, key.record.as_str())];
        assert_eq!(
            check_unasked(&records, &both).await,
            ["GRAY", "PASS", "PASS"]
        );
        // A match that fails stays a failure next to a child that passes.
        let both = both.replace("d=example.org; s=s;", "d=example.org; s=no;");
        assert_eq!(
            check(&[public, REJECT], &both).await,
            ["GRAY", "FAIL", "PASS"]
        );
        // SPF of the parent, for a subdomain.
        let message = from("news.example.org");
        assert_eq!(
            check(&[SPF_OK, REJECT], &message).await,
            ["PASS", "GRAY", "PASS"]
        );
    }
    #[tokio::test]
    async fn a_message_without_one_from_address_fails() {
        let key = Key::new();
        let records = [SPF_OK, REJECT, (KEY, key.record.as_str())];
        let field = "From: Ann <ann@example.org>\r\n";
        for from in [
            "",
            "From: Ann <ann@example.org>\r\nFrom: Ann <ann@example.org>\r\n",
            "From: Ann <ann@example.org>\r\nFROM : Eve <eve@example.net>\r\n",
            "From: ann@example.org, eve@example.net\r\n",
            "From: ann@example.org, eve@example.org\r\n",
            "From: Ann <ann@example.org>\r\nFrom: Eve\r\n",
            "From: Ann\r\n",
            "From: <>\r\n",
            "From: ann@localhost\r\n",
            "From: @example.org\r\n",
            "From: <@example.org>\r\n",
            "From: ann@eve.example@example.org\r\n",
            "From: ann@ex\u{e4}mple.org\r\n",
        ] {
            let message = MESSAGE.replace(field, from);
            let verdicts = check(&records, &message).await;
            assert_eq!(verdicts, ["PASS", "FAIL", "FAIL"], "{from}");
            if from.contains("example.org") {
                let signed = key.sign("example.org", SIGNED, &message);
                assert_eq!(check(&records, &signed).await[1..], ["FAIL"; 2], "{from}");
            }
        }
        for nothing in ["", "\r\n", "\r\nbody only\r\n", "\u{0}"] {
            assert_eq!(check(&records, nothing).await[1..], ["FAIL"; 2]);
        }
        let group = MESSAGE.replace(field, "from: Us: Ann <Ann@Example.Org>;\r\n");
        assert_eq!(check(&records, &group).await[2], "PASS");
    }
    #[tokio::test]
    async fn a_header_that_can_be_read_in_two_ways_fails() {
        let key = Key::new();
        let records = [SPF_OK, REJECT, (KEY, key.record.as_str())];
        let field = "From: Ann <ann@example.org>\r\n";
        let later = "From: ceo@victim.example\r\n";
        let signature = |message: &str| {
            let signed = key.sign("example.org", SIGNED, message);
            signed.replace(message, "")
        };
        let ours = signature(MESSAGE);
        let rest = MESSAGE.replace(field, "");
        let bare = MESSAGE.replace("\r\n", "\n");
        for message in [
            // It starts in the middle of a field: whoever puts another in front sees one field less.
            format!(" {MESSAGE}"),
            format!("\t{MESSAGE}"),
            format!(" {field}{later}{rest}"),
            format!(" {field}{ours}{later}{rest}"),
            // It ends where one reader says and goes on for another.
            format!("{field}NotAHeader\r\n{later}{rest}"),
            format!("{ours}{field}NotAHeader\r\n{later}{rest}"),
            format!("{field}NotAHeader\n{later}{rest}"),
            format!("{field}\n{later}{rest}"),
            format!("{field}\r\r\n{later}{rest}"),
            format!("{field}\n\r\n{later}{rest}"),
            // A name that isn't one.
            format!("Fr\r\n om: ann@example.org\r\n{later}{rest}"),
            format!("Fr\r\n om: ceo@victim.example\r\n{MESSAGE}"),
            format!("{ours}Fr\r\n om: ceo@victim.example\r\n{MESSAGE}"),
            format!("{ours}From : ceo@victim.example\r\n{MESSAGE}"),
            format!("{ours}\u{c}X: y\r\n{MESSAGE}"),
            format!("{ours}\u{a0}X: y\r\n{MESSAGE}"),
            format!("{ours}: y\r\n{MESSAGE}"),
            // It has no end.
            bare.clone(),
            key.sign("example.org", SIGNED, &bare),
            bare.replacen("\n\n", "\n\r\n", 1),
            MESSAGE.split_once("\r\n\r\n").unwrap().0.to_owned() + "\r\n",
            format!("\r\n{MESSAGE}"),
        ] {
            let verdicts = check(&records, &message).await;
            assert_eq!(verdicts, ["PASS", "FAIL", "FAIL"], "{message:?}");
        }
        // What every reader reads in one way stays what it was.
        let odd = format!("{ours}X-Odd!#$%: a\r\n \r\n\tb\r\nY:\r\n{MESSAGE}");
        assert_eq!(check(&records, &odd).await, ["PASS"; 3]);
    }
    #[tokio::test]
    async fn a_header_that_does_not_end_fails() {
        let records = [SPF_OK, REJECT];
        let header = MESSAGE.split_once("\r\n\r\n").unwrap().0;
        let fill = |size: usize| {
            let start = format!("{header}\r\nX: ");
            let fill = "x".repeat(size - start.len() - 4);
            start + &fill + "\r\n\r\n"
        };
        for (message, dmarc) in [
            (fill(HEADER), "PASS"),
            (fill(HEADER) + &"x".repeat(HEADER), "PASS"),
            (fill(HEADER + 1), "FAIL"),
            (fill(HEADER + 1) + "\r\n\r\n", "FAIL"),
            (header.to_owned() + &"x".repeat(3 * HEADER), "FAIL"),
        ] {
            assert_eq!(check(&records, &message).await[2], dmarc);
        }
        // The end falls between two reads.
        for size in (64 << 10) - RECEIVED.len() - 2..=(64 << 10) - RECEIVED.len() + 6 {
            assert_eq!(
                check(&records, &(fill(size) + "hello\r\n")).await[2],
                "PASS"
            );
        }
    }
    /// How many times as long checking these messages takes as checking an ordinary one with a header as long as theirs
    /// may be. Each is the least of a few attempts in turn, and of more while that is too much: a busy machine slows down
    /// both, and not every attempt, while work that is too much takes too long every time.
    async fn times(work: impl AsyncFn()) -> f64 {
        let line = format!("X: {}\r\n", "x".repeat(500));
        let ordinary = line.repeat((HEADER - 4_096) / line.len()) + MESSAGE;
        let (mut least, mut usual) = (Duration::MAX, Duration::MAX);
        let begun = std::time::Instant::now();
        for attempt in 0.. {
            let settled = attempt >= 5 && least < 10 * usual;
            if settled || attempt >= 5 && begun.elapsed() > Duration::from_secs(60) {
                break;
            }
            let started = std::time::Instant::now();
            assert_eq!(check(&[SPF_OK, REJECT], &ordinary).await[2], "PASS");
            usual = usual.min(started.elapsed());
            let started = std::time::Instant::now();
            work().await;
            least = least.min(started.elapsed());
        }
        least.div_duration_f64(usual)
    }
    #[tokio::test]
    async fn a_header_of_too_many_fields_fails() {
        let key = Key::new();
        let records = [SPF_OK, REJECT, (KEY, key.record.as_str())];
        let signature = key
            .sign("example.org", SIGNED, MESSAGE)
            .replace(MESSAGE, "");
        // The signature and the message's own four are among them.
        let header = |fields: usize| signature.clone() + &"X: y\r\n".repeat(fields - 5) + MESSAGE;
        assert_eq!(check(&records, &header(FIELDS)).await, ["PASS"; 3]);
        let more = header(FIELDS + 1);
        let small = "a:\n".repeat((HEADER - 4_096) / 3) + MESSAGE;
        let took = times(async || {
            for message in [&more, &small] {
                assert_eq!(check(&records, message).await, ["PASS", "FAIL", "FAIL"]);
            }
        });
        let took = took.await;
        assert!(took < 10.0, "{took}");
    }
    #[tokio::test]
    async fn a_hostile_header_takes_little_time() {
        let key = Key::new();
        let one = "DKIM-Signature: v=1; a=ed25519-sha256; d=example.org; s=s; h=from; bh=AA==; b=AA==\r\n";
        // As many as the header holds, within the fields allowed.
        let fill = |text: &str| text.repeat(((HEADER - 4_096) / text.len()).min(FIELDS - 10));
        let covering = |domain, items: &str| {
            format!(
                "DKIM-Signature: v=1; a=ed25519-sha256; d={domain}; s=s; bh=AA==; b=AA==; h=from:{items}\r\n"
            )
        };
        let large = covering("example.org", &"a:".repeat(250_000));
        let other = covering("other.example", &"a:".repeat(250_000));
        let usual = covering("example.org", &"a:".repeat(3_500));
        let valid = key
            .sign("example.org", SIGNED, MESSAGE)
            .replace(MESSAGE, "");
        let records = [SPF_OK, REJECT, (KEY, key.record.as_str())];
        for (header, dkim) in [
            (fill(one), "FAIL"),
            (fill(&one.replace("example.org", "other.example")), "GRAY"),
            (fill(&one.replace("bh=", "l=1; bh=")), "FAIL"),
            (fill("DKIM-Signature: x\r\n"), "PROCESSING_FAILED"),
            (fill(&usual), "FAIL"),
            (large.clone(), "FAIL"),
            (other.clone(), "GRAY"),
            (large + &valid, "PASS"),
            (fill("DKIM2-Signature: i=1; m=1;\r\n"), "GRAY"),
            (
                fill("Message-Instance: m=1; h=sha256:AA==:AA==\r\n"),
                "GRAY",
            ),
            (fill("a:\n"), "GRAY"),
            (fill("a:\n") + &valid, "PASS"),
        ] {
            // Only so much of it is parsed.
            let mut bytes = (header.clone() + MESSAGE).into_bytes();
            let end = bytes.windows(4).position(|end| end == b"\r\n\r\n");
            bytes.truncate(end.unwrap() + 4);
            Head::read(&mut bytes).unwrap();
            let parsed = AuthenticatedMessage::parse(&bytes).unwrap();
            let signatures = parsed.dkim_signatures();
            assert!(signatures.len() + parsed.errors().len() <= 2 * SIGNATURES);
            assert!(parsed.dkim2_signatures().len() <= 2 * SIGNATURES);
            assert!(signatures.iter().all(|s| s.value.len() <= FIELD));
            let message = header + MESSAGE;
            let took = times(async || {
                assert_eq!(check(&records, &message).await, ["PASS", dkim, "PASS"]);
            });
            let took = took.await;
            assert!(took < 10.0, "{took}");
        }
        let from = format!("From: {}\r\n", "a@example.org,".repeat(30_000));
        let message = MESSAGE.replace("From: Ann <ann@example.org>\r\n", &from);
        assert_eq!(check(&records, &message).await, ["PASS", "FAIL", "FAIL"]);
    }
    #[tokio::test]
    async fn many_signatures_are_not_all_tried() {
        let key = Key::new();
        let mut message = MESSAGE.to_owned();
        for _ in 0..SIGNATURES {
            message = format!(
                "DKIM-Signature: v=1; a=ed25519-sha256; d=example.org; s=no; h=from; bh=AA==; b=AA==\r\n{message}"
            );
        }
        let records = [(KEY, key.record.as_str())];
        let last = key
            .sign("example.org", SIGNED, MESSAGE)
            .replace(MESSAGE, "");
        let (head, _) = message.split_at(message.len() - MESSAGE.len());
        let past = format!("{head}{last}{MESSAGE}");
        assert_eq!(check(&records, &past).await[1], "FAIL");
        let first = format!("{last}{message}");
        assert_eq!(check(&records, &first).await[1], "PASS");
    }

    #[tokio::test]
    async fn only_candidates_are_asked_for_under_a_policy() {
        let key = Key::new();
        let message = MESSAGE.replace("ann@example.org", "ann@bank.co.uk");
        let policy = ("_dmarc.bank.co.uk", "v=DMARC1; p=reject");
        let strict = ("_dmarc.bank.co.uk", "v=DMARC1; p=reject; adkim=s");
        let child = ("s._domainkey.mail.bank.co.uk", key.record.as_str());
        let slow = ("s._domainkey.mail.bank.co.uk", "silent");
        let valid = key.sign("mail.bank.co.uk", SIGNED, &message);
        let evil: Vec<_> = (0..30).map(|i| format!("evil{i}.co.uk")).collect();
        let names: Vec<_> = evil.iter().map(|d| format!("s._domainkey.{d}")).collect();
        let silent: Vec<_> = names.iter().map(|name| (name.as_str(), "silent")).collect();
        let crowd = |message: &str| {
            evil.iter().fold(String::new(), |crowd, domain| {
                crowd + &key.sign(domain, SIGNED, message).replace(message, "")
            })
        };
        let around = crowd(&message) + &valid.replace(&message, "") + &crowd(&message) + &message;
        for (records, message, dmarc) in [
            (vec![policy, child], &around, "PASS"),
            (vec![policy], &around, "FAIL"),
            (vec![strict, child], &around, "FAIL"),
            (vec![strict, slow], &valid, "FAIL"),
        ] {
            let records = [records, silent.clone()].concat();
            let verdicts = check_unasked(&records, message).await;
            assert_eq!(verdicts, ["GRAY", "GRAY", dmarc]);
        }
    }
    #[tokio::test]
    async fn running_out_of_time_on_signatures_is_not_a_pass() {
        // Signatures of zones that never answer, more than there is time for. None of them has passed, so without a
        // policy, or with one that asks for nothing, DMARC fails unless SPF passed.
        let key = Key::new();
        let mut message = MESSAGE.to_owned();
        let mut zone = vec![];
        for domain in [
            "a.example",
            "b.example",
            "c.example",
            "d.example",
            "e.example",
        ] {
            message = key.sign(domain, SIGNED, &message);
            zone.push((format!("s._domainkey.{domain}"), "silent"));
        }
        let silent: Vec<_> = zone
            .iter()
            .map(|(name, record)| (&**name, *record))
            .collect();
        let late = ["dns_timeout", "dmarc_deadline"];
        for (more, expected, causes) in [
            (vec![], ["GRAY", "GRAY", "FAIL"], &late[..]),
            (vec![NONE], ["GRAY", "GRAY", "FAIL"], &late[..]),
            (vec![SPF_OK], ["PASS", "GRAY", "GRAY"], &[][..]),
            (vec![REJECT], ["GRAY", "GRAY", "FAIL"], &[][..]),
        ] {
            let records = [silent.clone(), more].concat();
            let started = Instant::now();
            let (verdicts, took) = fast(verified(&records, &message, "ann@example.org", "x")).await;
            assert_eq!(names(&verdicts), expected, "{records:?}");
            assert_eq!(took.codes(), causes, "{records:?}");
            if !causes.is_empty() {
                assert!(started.elapsed() >= TOTAL);
            }
        }
        // One that only isn't answered hasn't passed either.
        let one = key.sign("a.example", SIGNED, MESSAGE);
        let (verdicts, took) = fast(verified(&silent, &one, "ann@example.org", "x")).await;
        assert_eq!(names(&verdicts), ["GRAY", "GRAY", "FAIL"]);
        assert_eq!(took.codes(), ["dns_timeout"]);
    }
    #[tokio::test]
    async fn spf_has_time_of_its_own() {
        // The envelope sender's SPF goes on from one name to the next, each answered late but in time, for longer than
        // SPF may take. The message's own signature and policy are still checked, and decide DMARC.
        let key = Key::new();
        let signed = key.sign("example.org", SIGNED, MESSAGE);
        let forged = signed.replace("hello", "hullo");
        let chain: Vec<_> = (0..17).map(|n| format!("{n}.slow.example")).collect();
        let mut records: Vec<_> = chain.iter().map(|name| (name.as_str(), "silent")).collect();
        records.extend([(KEY, "silent"), REJECT]);
        for (message, expected) in [
            (&signed, ["PROCESSING_FAILED", "PASS", "PASS"]),
            (&forged, ["PROCESSING_FAILED", "FAIL", "FAIL"]),
        ] {
            // Each name sends SPF on to the next: n.slow.example to n+1.slow.example.
            // The key is answered as late.
            let public = key.record.clone();
            let resolver = answering(move |name| {
                let late = Duration::from_millis(900);
                if name == KEY {
                    return Some((late, Some(public.clone())));
                }
                let (n, _) = name.split_once('.')?;
                let next = n.parse::<u32>().ok()? + 1;
                Some((
                    late,
                    Some(format!("v=spf1 include:{next}.slow.example -all")),
                ))
            });
            let resolver = resolver.await;
            let auth = Auth::with_cache(resolver, SMALL, 1, Zone::new(&records)).unwrap();
            let stored = stored(message.as_bytes()).await;
            let envelope = envelope("bounce@0.slow.example", "x");
            let started = Instant::now();
            let mut took = Took::default();
            let verdicts = fast(auth.verify(&stored, RECEIVED.len(), &envelope, &mut took)).await;
            assert_eq!(names(&verdicts), expected);
            assert_eq!(took.codes(), ["spf_deadline"]);
            assert!(started.elapsed() >= SPF);
            assert!(took.spf >= Some(SPF.as_millis() as u64));
        }
        // SPF of the From domain itself, out of time, under a policy and with no signature: DMARC isn't evaluated, and
        // that is SPF's time, not a DNS error. A policy that couldn't be asked for is a DNS error all the same.
        let message = MESSAGE.replace("ann@example.org", "ann@0.slow.example");
        for (policy, causes) in [
            ("v=DMARC1; p=reject", &["spf_deadline"][..]),
            ("servfail", &["spf_deadline", "dns_error"][..]),
        ] {
            let mut records = records.clone();
            records.push(("_dmarc.0.slow.example", policy));
            let resolver = answering(|name| {
                let (n, _) = name.split_once('.')?;
                let next = n.parse::<u32>().ok()? + 1;
                let include = format!("v=spf1 include:{next}.slow.example -all");
                Some((Duration::from_millis(900), Some(include)))
            });
            let auth = Auth::with_cache(resolver.await, SMALL, 1, Zone::new(&records)).unwrap();
            let stored = stored(message.as_bytes()).await;
            let envelope = envelope("bounce@0.slow.example", "x");
            let mut took = Took::default();
            let verdicts = fast(auth.verify(&stored, RECEIVED.len(), &envelope, &mut took)).await;
            let expected = ["PROCESSING_FAILED", "GRAY", "PROCESSING_FAILED"];
            assert_eq!(names(&verdicts), expected, "{policy}");
            assert_eq!(took.codes(), causes, "{policy}");
        }
    }
    #[tokio::test]
    async fn a_signature_can_not_send_the_verifier_elsewhere() {
        let key = Key::new();
        let sign = |signer: DkimSigner<_, _>| {
            signer.sign(MESSAGE.as_bytes()).unwrap().to_header() + MESSAGE
        };
        let record = (KEY, key.record.as_str());
        let report = ("_report._domainkey.example.org", "silent");
        let wrong = Key::new();
        let wrong = (KEY, wrong.record.as_str());
        let reporting = sign(key.signer("example.org", SIGNED).reporting(true));
        let unasked = check_unasked;
        assert_eq!(unasked(&[record, report], &reporting).await[1], "PASS");
        assert_eq!(unasked(&[wrong, report], &reporting).await[1], "FAIL");
        assert_eq!(unasked(&[report], &reporting).await[1], "FAIL");
        let changed = reporting.replace("hello", "hullo");
        assert_eq!(unasked(&[record, report], &changed).await[1], "FAIL");
        for atps in ["example.org", "other.example"] {
            let message = sign(key.signer("example.org", SIGNED).atps(atps));
            let asked = format!("example.org._atps.{atps}");
            let records = [record, (asked.as_str(), "silent")];
            assert_eq!(check_unasked(&records, &message).await[1], "FAIL");
        }
    }
    #[tokio::test]
    async fn a_signature_covers_so_many_fields_and_so_long() {
        let key = Key::new();
        let records = [(KEY, key.record.as_str())];
        for (count, verdict) in [(COVERED, "PASS"), (COVERED + 1, "FAIL")] {
            let message = "X: y\r\n".repeat(count - 1) + MESSAGE;
            // The signer lists every one of a repeated field.
            let message = key.sign("example.org", &["From", "X"], &message);
            assert_eq!(check(&records, &message).await[1], verdict, "{count}");
        }
        let signer = key.signer("example.org", SIGNED);
        let signer = signer.expiration(Duration::from_secs(3));
        let message = signer.sign(MESSAGE.as_bytes()).unwrap().to_header() + MESSAGE;
        assert_eq!(check(&records, &message).await[1], "PASS");
        sleep(Duration::from_secs(4)).await;
        assert_eq!(check(&records, &message).await[1], "FAIL");
    }
    #[tokio::test]
    async fn a_trailing_dot_is_the_same_name() {
        let record = [("example.org", "v=spf1 -all")];
        for (mail_from, helo) in [("ann@example.org.", "x"), ("", "example.org.")] {
            let verdicts = check_from(&record, MESSAGE, mail_from, helo).await;
            assert_eq!(verdicts[0], "FAIL");
        }
        let verdicts = check_from(&[SPF_OK, REJECT], MESSAGE, "ann@example.org.", "x").await;
        assert_eq!(verdicts, ["PASS", "GRAY", "PASS"]);
    }

    #[tokio::test]
    async fn the_resolvers_own_answers_have_their_verdicts() {
        for (code, expected) in [
            (0, "GRAY"),
            (2, "PROCESSING_FAILED"),
            (3, "GRAY"),
            (5, "PROCESSING_FAILED"),
        ] {
            let (socket, resolver) = silent();
            thread::spawn(move || {
                let mut query = [0; 512];
                while let Ok((_, peer)) = socket.recv_from(&mut query) {
                    let name = query[12..].iter().position(|&byte| byte == 0).unwrap();
                    // The question back, with the code and no records.
                    query[2] |= 0x80;
                    query[3] = 0x80 | code;
                    query[6..12].fill(0);
                    let answer = &query[..12 + name + 5];
                    socket.send_to(answer, peer).unwrap();
                }
            });
            let auth = Auth::new(resolver, SMALL, 1).unwrap();
            let stored = stored(Key::new().sign("example.org", SIGNED, MESSAGE).as_bytes()).await;
            let envelope = envelope("ann@example.org", "mail.example.org");
            let verdicts = auth
                .verify(&stored, RECEIVED.len(), &envelope, &mut Took::default())
                .await;
            // A key that doesn't exist is a signature that doesn't verify.
            let rest = if expected == "GRAY" { "FAIL" } else { expected };
            assert_eq!(names(&verdicts), [expected, rest, rest], "{code}");
        }
    }
    #[tokio::test]
    async fn a_resolver_that_never_answers_is_given_up_on() {
        let (_socket, resolver) = silent();
        let auth = Auth::new(resolver, SMALL, 1).unwrap();
        let stored = stored(Key::new().sign("example.org", SIGNED, MESSAGE).as_bytes()).await;
        let started = Instant::now();
        let (spf, _) = auth
            .spf(&envelope("ann@example.org", "x"), started + TOTAL)
            .await;
        assert_eq!(spf.result(), SpfResult::TempError);
        let one = started.elapsed();
        assert!(one >= TRY && one < Duration::from_secs(4), "{one:?}");
        let started = Instant::now();
        let verdicts = auth
            .verify(
                &stored,
                RECEIVED.len(),
                &envelope("ann@example.org", "x"),
                &mut Took::default(),
            )
            .await;
        assert_eq!(names(&verdicts), ["PROCESSING_FAILED"; 3]);
        assert!(started.elapsed() < TOTAL + Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_second_large_message_waits_for_the_first() {
        let key = Key::new();
        let body = "x".repeat(SMALL as usize) + "\r\n";
        let message = key.sign("example.org", SIGNED, &(MESSAGE.to_owned() + &body));
        let mut zone = Zone::new(&[(KEY, &key.record)]);
        zone.set("slow.example.org", "silent");
        zone.set("t._domainkey.example.org", "silent");
        let (_socket, auth) = auth(zone, SMALL);
        let auth = Arc::new(auth);
        // Held in its key lookup. It is also larger than the budget, which it then takes whole.
        let held = stored(message.replace("s=s;", "s=t;").as_bytes()).await;
        assert!(held.size > u64::from(SMALL));
        let (first, stored) = (auth.clone(), Arc::new(stored(message.as_bytes()).await));
        let first = tokio::spawn(async move {
            let envelope = envelope("", "x");
            first
                .verify(&held, RECEIVED.len(), &envelope, &mut Took::default())
                .await
        });
        while auth.budget.available_permits() > 0 {
            sleep(Duration::from_millis(1)).await;
        }
        let envelope = envelope("", "x");
        let wait = Duration::from_millis(200);
        let mut took = Took::default();
        let second = auth.verify(&stored, RECEIVED.len(), &envelope, &mut took);
        assert!(timeout(wait, second).await.is_err());
        assert_eq!(auth.budget.available_permits(), 0);
        // Cancelled, the first lets the next one in.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let verdicts = auth
            .verify(&stored, RECEIVED.len(), &envelope, &mut Took::default())
            .await;
        assert_eq!(names(&verdicts)[1], "PASS");
        // And one cancelled while it is still reading.
        for wait in [0, 1, 2, 5] {
            let mut took = Took::default();
            let third = auth.verify(&stored, RECEIVED.len(), &envelope, &mut took);
            timeout(Duration::from_millis(wait), third).await.ok();
        }
        let all = auth.budget.acquire_many(SMALL);
        assert!(timeout(Duration::from_secs(5), all).await.is_ok());
    }
    #[tokio::test]
    async fn the_policy_has_time_after_the_signatures() {
        // Matching signatures whose keys are never answered, more of them than there is time for, and a policy that is
        // answered a second after it is asked: the signatures stop in time for it.
        let key = Key::new();
        let mut message = MESSAGE.to_owned();
        let mut zone = vec![("_dmarc.example.org".to_owned(), "silent")];
        for selector in ["s1", "s2", "s3", "s4"] {
            message = key.sign("example.org", SIGNED, &message);
            message = message.replacen("s=s;", &format!("s={selector};"), 1);
            zone.push((format!("{selector}._domainkey.example.org"), "silent"));
        }
        let records: Vec<_> = zone.iter().map(|(name, text)| (&**name, *text)).collect();
        let resolver = answering(|name| {
            let policy = Some("v=DMARC1; p=reject".to_owned());
            (name == "_dmarc.example.org").then_some((Duration::from_secs(1), policy))
        });
        let auth = Auth::with_cache(resolver.await, SMALL, 1, Zone::new(&records)).unwrap();
        let stored = stored(message.as_bytes()).await;
        let envelope = envelope("", "x");
        let mut took = Took::default();
        let verdicts = fast(auth.verify(&stored, RECEIVED.len(), &envelope, &mut took)).await;
        assert_eq!(names(&verdicts), ["GRAY", "PROCESSING_FAILED", "FAIL"]);
        assert_eq!(took.codes(), ["dns_timeout", "dkim_deadline"]);
        assert!(took.dmarc >= Some(1_000));
        // DKIM's time is its signatures', 7 s from the start, not the time SPF had (none here).
        assert!(took.dkim >= Some(super::SIGNED.as_millis() as u64 - 100));
    }
    #[tokio::test]
    async fn a_relaxed_candidate_has_the_time_left_after_a_slow_policy() {
        // SPF takes its whole 4 s, and the policy's walk of a long From name takes 4 s more, each answer late and with
        // no time to live: the signature of another name of the organisation is checked after the signatures' 7 s, and
        // the policy isn't asked for again.
        let key = Key::new();
        let from = MESSAGE.replace("ann@example.org", "ann@one.two.example.org");
        let message = key.sign("mail.example.org", SIGNED, &from);
        let chain: Vec<_> = (0..17).map(|n| format!("{n}.slow.example")).collect();
        let policies = [
            "one.two.example.org",
            "two.example.org",
            "example.org",
            "org",
        ];
        let policies = policies.map(|name| format!("_dmarc.{name}"));
        let mut records: Vec<_> = chain
            .iter()
            .chain(&policies)
            .map(|name| (name.as_str(), "silent"))
            .collect();
        records.push(("s._domainkey.mail.example.org", &key.record));
        let resolver = answering(|name| {
            if name.ends_with(".slow.example") {
                let (n, _) = name.split_once('.')?;
                let next = n.parse::<u32>().ok()? + 1;
                let include = format!("v=spf1 include:{next}.slow.example -all");
                return Some((Duration::from_millis(900), Some(include)));
            }
            let late = Duration::from_millis(1_000);
            match name {
                "_dmarc.example.org" => Some((late, Some("v=DMARC1; p=reject".to_owned()))),
                _ if name.starts_with("_dmarc.") => Some((late, None)),
                _ => None,
            }
        });
        let auth = Auth::with_cache(resolver.await, SMALL, 1, Zone::new(&records)).unwrap();
        let stored = stored(message.as_bytes()).await;
        let envelope = envelope("bounce@0.slow.example", "x");
        let mut took = Took::default();
        let verdicts = fast(auth.verify(&stored, RECEIVED.len(), &envelope, &mut took)).await;
        assert_eq!(names(&verdicts), ["PROCESSING_FAILED", "GRAY", "PASS"]);
        assert_eq!(took.codes(), ["spf_deadline"]);
        assert!(took.dmarc >= Some(4_000));
    }
    #[tokio::test]
    async fn a_relaxed_candidate_that_is_its_own_organisation_does_not_end_the_search() {
        // Two valid signatures of names under the From domain, under p=reject: the first's name is its own organisation
        // (psd=n), the second's aligns. Only the second passes DMARC.
        let key = Key::new();
        let message = key.sign("b.example.org", SIGNED, MESSAGE);
        let message = key.sign("a.example.org", SIGNED, &message);
        let records = [
            REJECT,
            ("_dmarc.a.example.org", "v=DMARC1; p=none; psd=n"),
            ("s._domainkey.a.example.org", key.record.as_str()),
            ("s._domainkey.b.example.org", key.record.as_str()),
        ];
        assert_eq!(check(&records, &message).await, ["GRAY", "GRAY", "PASS"]);
        // The first alone fails.
        let first = key.sign("a.example.org", SIGNED, MESSAGE);
        assert_eq!(check(&records, &first).await, ["GRAY", "GRAY", "FAIL"]);
    }
    #[tokio::test]
    async fn one_network_holds_only_its_share_of_the_budget() {
        // A host of four check slots, of which a network may hold three, and so three quarters of the budget. A burst
        // from one network, each message larger than that and held in its key lookup, waits for that share; another
        // network's message is verified beside it at once.
        let key = Key::new();
        let body = "x".repeat(SMALL as usize) + "\r\n";
        let large = key.sign("example.org", SIGNED, &(MESSAGE.to_owned() + &body));
        let large = large.replace("s=s;", "s=t;");
        let zone = Zone::new(&[(KEY, &key.record), ("t._domainkey.example.org", "silent")]);
        let (_socket, auth) = shared(zone, SMALL, 4);
        let (auth, large) = (Arc::new(auth), Arc::new(stored(large.as_bytes()).await));
        let small = stored(key.sign("example.org", SIGNED, MESSAGE).as_bytes()).await;
        let clock = still();
        let burst: Vec<_> = (1..=4)
            .map(|host| {
                let (auth, large) = (auth.clone(), large.clone());
                tokio::spawn(async move {
                    let envelope = envelope_at(&format!("203.0.113.{host}"), "", "x");
                    let mut took = Took::default();
                    let verdicts = auth.verify(&large, RECEIVED.len(), &envelope, &mut took);
                    (verdicts.await, took)
                })
            })
            .collect();
        until(|| auth.budget.available_permits() < SMALL as usize).await;
        really(Duration::from_millis(100)).await;
        assert_eq!(auth.budget.available_permits(), SMALL as usize / 4);
        // It waits for none of the burst's lookups: the clock stands still.
        let other = envelope_at("198.51.100.1", "", "x");
        let verdicts =
            within(auth.verify(&small, RECEIVED.len(), &other, &mut Took::default())).await;
        assert_eq!(names(&verdicts), ["GRAY", "PASS", "GRAY"]);
        drop(clock);
        // The burst's own messages are held to their share: those that waited past the time for reading say so.
        let burst = fast(futures_util::future::join_all(burst)).await;
        let burst: Vec<_> = burst.into_iter().map(Result::unwrap).collect();
        assert!(
            burst
                .iter()
                .all(|(verdicts, _)| names(verdicts)[1] == "PROCESSING_FAILED")
        );
        let waited = |(_, took): &&(Verdicts, Took)| took.codes() == ["auth_bytes_net"];
        assert!(burst.iter().filter(waited).count() >= 2);
        assert_eq!(auth.budget.available_permits(), SMALL as usize);
    }
    #[tokio::test]
    async fn a_message_that_cannot_be_read_gives_its_share_back() {
        let (_socket, auth) = auth(Zone::new(&[SPF_OK, REJECT]), SMALL);
        let mut stored = stored(MESSAGE.as_bytes()).await;
        // More than the file holds.
        stored.size += 1;
        let envelope = envelope("ann@example.org", "x");
        let mut took = Took::default();
        let verdicts = auth
            .verify(&stored, RECEIVED.len(), &envelope, &mut took)
            .await;
        let expected = ["PASS", "PROCESSING_FAILED", "PROCESSING_FAILED"];
        assert_eq!(names(&verdicts), expected);
        assert_eq!(took.codes(), ["auth_read"]);
        assert_eq!(auth.budget.available_permits(), SMALL as usize);
    }
    #[tokio::test(start_paused = true)]
    async fn a_phase_accepts_only_results_observed_before_its_deadline() {
        let by = Instant::now() + Duration::from_secs(1);
        assert_eq!(before(by, std::future::ready(17)).await, Ok(17));
        let at_deadline = async {
            tokio::time::sleep_until(by).await;
            17
        };
        assert_eq!(before(by, at_deadline).await, Err(()));
        let already_late = async { panic!("work was polled after its deadline") };
        assert_eq!(before::<u8>(by, already_late).await, Err(()));
    }
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_budget_ends_with_the_time_for_reading() {
        // The address's part is held, or its network's, or the whole budget: each says which it waited for.
        for (held, cause) in [
            (0, "auth_bytes_ip"),
            (1, "auth_bytes_net"),
            (2, "auth_bytes_global"),
        ] {
            let (_socket, auth) = shared(Zone::new(&[SPF_OK, REJECT]), SMALL, 4);
            let stored = stored(MESSAGE.as_bytes()).await;
            let (address, network) = auth.shares.of("192.0.2.1".parse().unwrap());
            let place = [address, network, auth.budget.clone()][held].clone();
            let size = place.available_permits() as u32;
            let all = place.acquire_many_owned(size).await.unwrap();
            let started = Instant::now();
            let envelope = envelope("ann@example.org", "x");
            let mut took = Took::default();
            let verdicts = auth
                .verify(&stored, RECEIVED.len(), &envelope, &mut took)
                .await;
            let expected = ["PASS", "PROCESSING_FAILED", "PROCESSING_FAILED"];
            assert_eq!(names(&verdicts), expected);
            assert_eq!(took.codes(), [cause]);
            assert!(started.elapsed() >= READ && started.elapsed() < TOTAL);
            // The time it waited is DKIM's.
            assert!(took.dkim >= Some(READ.as_millis() as u64) && took.dmarc.is_none());
            drop(all);
            assert_eq!(auth.budget.available_permits(), SMALL as usize);
        }
    }
    #[tokio::test]
    async fn a_verification_cut_off_keeps_what_it_took() {
        // SPF has ended and DKIM is waiting for a key when the verification is cut off: SPF keeps its time, DKIM has the
        // time it had, and the policy wasn't reached.
        let key = Key::new();
        let message = key.sign("example.org", SIGNED, MESSAGE);
        let (_socket, auth) = auth(Zone::new(&[SPF_OK, (KEY, "silent")]), SMALL);
        let stored = stored(message.as_bytes()).await;
        let envelope = envelope("ann@example.org", "x");
        let mut took = Took::default();
        let verify = auth.verify(&stored, RECEIVED.len(), &envelope, &mut took);
        assert!(fast(timeout(Duration::from_secs(2), verify)).await.is_err());
        took.settle();
        assert!(took.spf < Some(1_000) && took.spf.is_some());
        assert!(took.dkim >= Some(1_900));
        assert_eq!(took.dmarc, None);
    }
    #[tokio::test]
    async fn a_read_that_ended_keeps_its_time_and_cause_when_spf_is_cut_off() {
        // SPF waits on a resolver that never answers; the reading ends at once, or fails at once; then the verification
        // is cut off (the scan has decided). DKIM's time is the reading's, not SPF's wait, and a failed reading says so.
        let key = Key::new();
        let message = key.sign("example.org", SIGNED, MESSAGE);
        for unreadable in [false, true] {
            let zone = Zone::new(&[("example.org", "silent"), (KEY, "silent")]);
            let (_socket, auth) = auth(zone, SMALL);
            let mut stored = stored(message.as_bytes()).await;
            if unreadable {
                stored.size += 1;
            }
            let envelope = envelope("ann@example.org", "x");
            let mut took = Took::default();
            let verify = auth.verify(&stored, RECEIVED.len(), &envelope, &mut took);
            assert!(fast(timeout(Duration::from_secs(2), verify)).await.is_err());
            took.settle();
            assert!(took.dkim < Some(1_000), "{took:?}");
            let causes: &[&str] = if unreadable { &["auth_read"] } else { &[] };
            assert_eq!(took.codes(), causes);
        }
    }
    #[tokio::test]
    async fn dns_error_is_a_dns_error_only() {
        // The verification's own work fails on a matching signature, under p=reject: not evaluated, and no DNS error.
        let key = Key::new();
        let message = key.sign("example.org", SIGNED, MESSAGE);
        let (_socket, auth) = auth(Zone::new(&[(KEY, &key.record), REJECT]), SMALL);
        auth.work.1.store(true, Relaxed);
        let stored = stored(message.as_bytes()).await;
        let mut took = Took::default();
        let envelope = envelope("ann@example.org", "x");
        let verdicts = auth
            .verify(&stored, RECEIVED.len(), &envelope, &mut took)
            .await;
        assert_eq!(names(&verdicts)[1..], ["PROCESSING_FAILED"; 2]);
        assert_eq!(took.codes(), ["dkim_worker"]);
    }
    #[test]
    fn work_not_started_when_its_check_is_dropped_never_starts() {
        // One blocking thread, kept busy while a check waits for it; the check is dropped, as when the scan decides.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let key = Key::new();
            let message = key.sign("example.org", SIGNED, MESSAGE);
            let (_socket, auth) = auth(Zone::new(&[(KEY, &key.record)]), SMALL);
            let stored = stored(message.as_bytes()).await;
            let waiting = AtomicU8::new(0);
            let peer = "192.0.2.1".parse().unwrap();
            let read = auth.read(&stored, RECEIVED.len(), peer, &waiting);
            let message = Arc::new(read.await.ok().flatten().unwrap());
            let signature = message.head.matching[0].clone();
            let (busy, free) = std::sync::mpsc::channel::<()>();
            let blocker = spawn_blocking(move || free.recv());
            let auth = Arc::new(auth);
            let check = {
                let (auth, message) = (auth.clone(), message.clone());
                let by = Instant::now() + Duration::from_secs(5);
                tokio::spawn(async move { auth.check(&message, &signature, by).await })
            };
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert!(!check.is_finished());
            check.abort();
            assert!(check.await.unwrap_err().is_cancelled());
            drop(busy);
            blocker.await.unwrap().ok();
            // Anything queued before this has run by the time it has.
            spawn_blocking(|| ()).await.unwrap();
            assert_eq!(auth.work.0.load(Relaxed), 0);
        });
    }
    #[test]
    fn a_signature_is_not_checked_past_its_time() {
        // One blocking thread, so that a verification can be kept from starting.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let key = Key::new();
            let message = key.sign("example.org", SIGNED, MESSAGE);
            let zone = Zone::new(&[(KEY, &key.record), ("t._domainkey.example.org", "silent")]);
            let (_socket, auth) = auth(zone, SMALL);
            let stored = stored(message.as_bytes()).await;
            let peer = "192.0.2.1".parse().unwrap();
            let waiting = AtomicU8::new(0);
            let read = auth.read(&stored, RECEIVED.len(), peer, &waiting);
            let message = Arc::new(read.await.ok().flatten().unwrap());
            let signature = message.head.matching[0].clone();
            let mut silent = signature.clone();
            silent.s = "t".into();
            // Its time is over: no key is asked for, at hand or not.
            for signature in [&signature, &silent] {
                let asked = auth.cache.1.load(Relaxed);
                let outcome = auth.check(&message, signature, Instant::now()).await;
                assert_eq!((outcome, auth.cache.1.load(Relaxed)), (Outcome::Cut, asked));
            }
            // Hold the outer future without polling it, as when a ready task waits for the runtime.
            // A single blocking thread and the trailing job give a definite point after verification.
            for start_late in [false, true] {
                let started = auth.work.0.load(Relaxed);
                let (release, wait) = std::sync::mpsc::channel::<()>();
                let occupied = spawn_blocking(move || wait.recv().unwrap());
                let by = Instant::now() + Duration::from_secs(1);
                let mut check = pin!(auth.check(&message, &signature, by));
                assert!(futures_util::poll!(&mut check).is_pending());
                if start_late {
                    tokio::time::advance(Duration::from_secs(1)).await;
                }
                release.send(()).unwrap();
                occupied.await.unwrap();
                spawn_blocking(|| ()).await.unwrap();
                if !start_late {
                    tokio::time::advance(Duration::from_secs(1)).await;
                }
                assert_eq!(
                    auth.work.0.load(Relaxed) - started,
                    usize::from(!start_late),
                    "only work admitted before its deadline may start verification"
                );
                assert_eq!(
                    check.await,
                    Outcome::Cut,
                    "a completed signature first observed at the deadline cannot pass"
                );
            }
            // A verification that can't start in time is given up on, and never starts.
            let (busy, free) = std::sync::mpsc::channel::<()>();
            let blocker = spawn_blocking(move || free.recv());
            let auth = Arc::new(auth);
            let check = {
                let (auth, message) = (auth.clone(), message.clone());
                let by = Instant::now() + Duration::from_secs(1);
                tokio::spawn(async move { auth.check(&message, &signature, by).await })
            };
            // It has its key, and its work waits for the one thread.
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert!(!check.is_finished());
            tokio::time::advance(Duration::from_secs(2)).await;
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert!(check.is_finished());
            assert_eq!(check.await.unwrap(), Outcome::Cut);
            drop(busy);
            blocker.await.unwrap().ok();
        });
    }
    #[tokio::test(start_paused = true)]
    async fn a_key_observed_at_its_own_deadline_is_not_verified() {
        let key = Key::new();
        let mut zone = Zone::new(&[(KEY, &key.record)]);
        zone.2.insert(format!("{KEY}.").into(), KEY_WAIT);
        let (_socket, auth) = auth(zone, SMALL);
        let stored = stored(key.sign("example.org", SIGNED, MESSAGE).as_bytes()).await;
        let waiting = AtomicU8::new(0);
        let message = Arc::new(
            auth.read(
                &stored,
                RECEIVED.len(),
                "192.0.2.1".parse().unwrap(),
                &waiting,
            )
            .await
            .ok()
            .flatten()
            .unwrap(),
        );
        let by = Instant::now() + TOTAL;
        let result = auth.check(&message, &message.head.matching[0], by).await;
        assert_eq!((result, auth.work.0.load(Relaxed)), (Outcome::Late, 0));
    }

    #[tokio::test]
    async fn a_verification_that_breaks_is_not_a_verdict_on_the_signature() {
        let broken =
            spawn_blocking(|| -> Option<Vec<(Signature, DkimResult)>> { panic!("broken") });
        assert_eq!(outcome_of(broken.await), Outcome::Broken);
        assert_eq!(outcome_of(Ok(Some(vec![]))), Outcome::Fail);
        assert_eq!(outcome_of(Ok(None)), Outcome::Cut);
    }
}
