//! SPF, DKIM and DMARC for one received message, reported in the meanings Amazon SES documents for its receipt
//! verdicts. Customers' rules already depend on those. Nothing here refuses mail.
//!
//! | Verdict | SPF | DKIM | DMARC |
//! | --- | --- | --- | --- |
//! | `PASS` | pass | a sound signature of a matching domain verifies | a policy is published, and SPF or a sound signature passes aligned |
//! | `FAIL` | fail | signed by a matching domain, and none of those signatures verifies | not aligned, and the policy that applies is quarantine or reject; or it is none or missing, and neither SPF nor any sound signature passed |
//! | `GRAY` | softfail, neutral, none | not signed, or only by other domains, valid or not | not aligned or no policy; the policy is none or missing, and SPF or a sound signature of any domain passed |
//! | `PROCESSING_FAILED` | temperror, permerror | a DNS error left a matching signature open and no other passed; or, with none of a matching domain, a signature that can't be parsed; or not evaluated | the policy couldn't be asked for; or one is published and a DNS error left an alignment open; or not evaluated |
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
//! - "Not evaluated" is a message that couldn't be read or that ran out of time.
use super::{api::Verdict, spool::Stored};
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
    borrow::Borrow, cmp::Reverse, hash::Hash, net::IpAddr, ops::Range, pin::pin, slice, sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

/// The bytes of messages being verified at once, unless the caller says otherwise.
pub const BUDGET: u32 = 256 << 20;
/// All of one verification, with its wait for the budget.
const TOTAL: Duration = Duration::from_secs(10);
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

/// The message wasn't evaluated.
struct Unread;
/// A DNS error left the question open.
struct Open;
#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Pass,
    Fail,
    /// A DNS error.
    Open,
}

/// The cache is the verifier's own seam for answering DNS from memory, which tests do. The resolver caches by itself.
pub struct Auth<C = NoCache> {
    dns: MessageAuthenticator,
    budget: Arc<Semaphore>,
    size: u32,
    cache: C,
}
impl Auth {
    /// Asks the host's own resolver.
    pub fn system(budget: u32) -> anyhow::Result<Self> {
        Self::new(read_system_conf()?.0, budget)
    }
    pub fn new(resolver: ResolverConfig, budget: u32) -> anyhow::Result<Self> {
        Self::with_cache(resolver, budget, NoCache)
    }
}
impl<C: DnsCache> Auth<C> {
    fn with_cache(resolver: ResolverConfig, budget: u32, cache: C) -> anyhow::Result<Self> {
        let mut options = ResolverOpts::default();
        options.timeout = TRY;
        options.attempts = RETRIES;
        Ok(Self {
            dns: MessageAuthenticator::new(resolver, options)?,
            budget: Arc::new(Semaphore::new(budget as usize)),
            size: budget,
            cache,
        })
    }
    /// Bytes of messages being verified now, and the most there may be.
    pub fn bytes(&self) -> (u64, u64) {
        let free = self.budget.available_permits() as u64;
        let size = u64::from(self.size);
        (size.saturating_sub(free), size)
    }

    /// `received` is the length of the gateway's own `Received:` field, which the object starts with and the sender
    /// never signed.
    pub async fn verify(
        &self,
        stored: &Stored,
        received: usize,
        envelope: &Envelope<'_>,
    ) -> Verdicts {
        let deadline = Instant::now() + TOTAL;
        let (spf, message) = tokio::join!(
            self.spf(envelope, deadline),
            timeout_at(deadline, self.read(stored, received)),
        );
        let (dkim, dmarc) = match message.unwrap_or(Err(Unread)) {
            Ok(Some(message)) => self.message(Arc::new(message), &spf, deadline).await,
            Ok(None) => (Verdict::Fail, Verdict::Fail),
            Err(Unread) => (Verdict::ProcessingFailed, Verdict::ProcessingFailed),
        };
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
    /// through in pieces. All work on the message is off the runtime's threads.
    async fn read(&self, stored: &Stored, received: usize) -> Result<Option<Message>, Unread> {
        let share = u32::try_from(stored.size)
            .unwrap_or(u32::MAX)
            .min(self.size);
        let share = self.budget.clone().acquire_many_owned(share).await;
        let mut reading = Reading {
            share: share.map_err(|_| Unread)?,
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
            let read = spawn_blocking(move || reading.write(&chunk)).await;
            match read.map_err(|_| Unread)? {
                Some(read) => reading = read,
                None => return Ok(None),
            }
        }
        let dns = self.dns.clone();
        let message = spawn_blocking(move || reading.finish(&dns)).await;
        message.map_err(|_| Unread)
    }

    async fn spf(&self, envelope: &Envelope<'_>, deadline: Instant) -> SpfOutput {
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
            return unchecked;
        }
        let check = self
            .dns
            .check_host(Parameters::new(parameters).with_cache(&self.cache));
        timeout_at(deadline, check)
            .await
            .unwrap_or_else(|_| unchecked.with_result(SpfResult::TempError))
    }

    async fn message(
        &self,
        message: Arc<Message>,
        spf: &SpfOutput,
        deadline: Instant,
    ) -> (Verdict, Verdict) {
        let head = &message.head;
        let mut left = SIGNATURES;
        let mut results = vec![];
        for signature in &head.matching {
            let check = self.check(&message, signature);
            let Ok(outcome) = timeout_at(deadline, check).await else {
                let passed = results.iter().any(|(_, outcome)| *outcome == Outcome::Pass);
                let dkim = if passed {
                    Verdict::Pass
                } else {
                    Verdict::ProcessingFailed
                };
                return (dkim, Verdict::ProcessingFailed);
            };
            left -= 1;
            results.push((signature, outcome));
            // Nothing is closer than the domain itself.
            if outcome == Outcome::Pass && signature.d == head.from {
                break;
            }
        }
        let any = |results: &[(&Signature, Outcome)], wanted| {
            results.iter().any(|(_, outcome)| *outcome == wanted)
        };
        let dkim = if any(&results, Outcome::Pass) {
            Verdict::Pass
        } else if any(&results, Outcome::Open) {
            Verdict::ProcessingFailed
        } else if head.matches {
            Verdict::Fail
        } else if head.unreadable {
            Verdict::ProcessingFailed
        } else {
            Verdict::Gray
        };

        let check = self.dmarc(&head.from, &results, spf);
        let Ok(mut output) = timeout_at(deadline, check).await else {
            return (dkim, Verdict::ProcessingFailed);
        };
        // A relaxed policy can be met by a domain that isn't a match: one of the same organisation.
        let mut others = head.others.as_slice();
        let relaxed = output
            .record()
            .is_some_and(|record| record.adkim == Alignment::Relaxed);
        if relaxed && output.result() != DmarcResult::Pass && !others.is_empty() {
            let check = async {
                let organisation = self.organisation(&head.from).await?.unwrap_or(&head.from);
                // They are in the order of how much of the From domain they share, so these come first.
                let candidates = others.partition_point(|other| is_under(&other.d, organisation));
                let (candidates, rest) = others.split_at(candidates);
                others = rest;
                for signature in candidates.iter().take(left) {
                    results.push((signature, self.check(&message, signature).await));
                    left -= 1;
                }
                Ok(self.dmarc(&head.from, &results, spf).await)
            };
            output = match timeout_at(deadline, check).await {
                Ok(Ok(output)) => output,
                Ok(Err(Open)) | Err(_) => return (dkim, Verdict::ProcessingFailed),
            };
        }
        let dmarc = match (output.result(), output.policy()) {
            (DmarcResult::Pass, _) => Verdict::Pass,
            (DmarcResult::TempError(_), _) => Verdict::ProcessingFailed,
            (DmarcResult::Fail(_), Policy::Quarantine | Policy::Reject) => Verdict::Fail,
            // No policy, or one that asks for nothing. Only here do other domains' signatures matter.
            _ if any(&results, Outcome::Pass) || spf.result() == SpfResult::Pass => Verdict::Gray,
            _ => {
                let check = async {
                    for signature in others.iter().take(left) {
                        if self.check(&message, signature).await == Outcome::Pass {
                            return Verdict::Gray;
                        }
                    }
                    Verdict::Fail
                };
                let verdict = timeout_at(deadline, check).await;
                verdict.unwrap_or(Verdict::ProcessingFailed)
            }
        };
        (dkim, dmarc)
    }

    /// Asks for the key, then verifies with it.
    async fn check(&self, message: &Arc<Message>, signature: &Signature) -> Outcome {
        let name = signature.domain_key().to_fqdn().into_owned();
        let record = match self
            .dns
            .txt_lookup::<DomainKey>(&name, self.cache.txt())
            .await
        {
            Ok(record) => TxtRecord::DomainKey(record),
            Err(Error::Dns(DnsError::Resolver(_))) => return Outcome::Open,
            Err(_) => return Outcome::Fail,
        };
        let key = Key {
            name: name.into(),
            record,
        };
        let (dns, message, signature) = (self.dns.clone(), message.clone(), signature.clone());
        let results = spawn_blocking(move || {
            let wanted = slice::from_ref(&signature);
            verify(&dns, message.streamed.message(), wanted, &key)
        });
        match results.await.as_deref() {
            Ok([(_, DkimResult::Pass), ..]) => Outcome::Pass,
            _ => Outcome::Fail,
        }
    }

    async fn dmarc(
        &self,
        from: &str,
        dkim: &[(&Signature, Outcome)],
        spf: &SpfOutput,
    ) -> DmarcOutput {
        let field = format!("From: <x@{from}>\r\n\r\n");
        let message = AuthenticatedMessage::parse(field.as_bytes()).unwrap_or_default();
        let dkim: Vec<_> = dkim
            .iter()
            .filter_map(|(signature, outcome)| {
                let result = match outcome {
                    Outcome::Pass => DkimResult::Pass,
                    Outcome::Open => DkimResult::TempError(unanswered()),
                    Outcome::Fail => return None,
                };
                Some(DkimOutput::from(result).with_signature(signature))
            })
            .collect();
        let check = DmarcParameters::new(&message, &dkim, spf.domain(), spf);
        let check = Parameters::new(check).with_cache(&self.cache);
        self.dns.verify_dmarc(check).await
    }

    /// The organisational domain, by the DMARC records at a name and above it (RFC 9989, section 4.10).
    async fn organisation<'d>(&self, domain: &'d str) -> Result<Option<&'d str>, Open> {
        let labels = domain.split('.').count();
        let (mut count, mut found) = (labels, None);
        while count > 0 {
            let name = last_labels(domain, count);
            let record = self
                .dns
                .txt_lookup::<DmarcRecord>(format!("_dmarc.{name}."), self.cache.txt())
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
    _share: OwnedSemaphorePermit,
    streamed: StreamedMessage,
    head: Head,
}
/// A message on its way through the hashes.
struct Reading {
    share: OwnedSemaphorePermit,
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
            _share: self.share,
            streamed,
            head,
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::mx::spool::Spool;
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
        thread,
    };
    use tokio::time::{sleep, timeout};

    const RECEIVED: &str = "Received: from a ([192.0.2.1])\r\n\tby mx1.example.net with ESMTP id mx-0;\r\n\tMon, 09 Nov 2026 08:04:05 +0000\r\n";
    const MESSAGE: &str = "From: Ann <ann@example.org>\r\nTo: bob@example.net\r\nSubject: hi\r\nDate: Mon, 09 Nov 2026 08:04:05 +0000\r\n\r\nhello\r\nthere\r\n";
    pub const SMALL: u32 = 1 << 20;

    /// A zone in memory. A name that isn't in it doesn't exist; one without a record is asked of the resolver.
    #[derive(Default)]
    pub struct Zone(HashMap<Box<str>, Option<TxtRecord>>);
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
        let (socket, resolver) = silent();
        (socket, Auth::with_cache(resolver, budget, zone).unwrap())
    }
    async fn stored(message: &[u8]) -> Stored {
        let mut spool = Spool::new(RECEIVED.into()).await.unwrap();
        spool.write(message.to_vec()).await.unwrap();
        spool.finish().unwrap()
    }
    fn envelope<'a>(mail_from: &'a str, helo: &'a str) -> Envelope<'a> {
        Envelope {
            peer: "::ffff:192.0.2.1".parse().unwrap(),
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
        let verdicts = auth.verify(&stored, RECEIVED.len(), &envelope).await;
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
        let (_socket, auth) = auth(Zone::new(records), SMALL);
        let stored = stored(message.as_bytes()).await;
        let verdicts = auth
            .verify(&stored, RECEIVED.len(), &envelope(mail_from, helo))
            .await;
        assert_eq!(auth.budget.available_permits(), SMALL as usize);
        names(&verdicts)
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
    async fn a_key_that_could_not_be_asked_for_is_not_a_verdict() {
        let key = Key::new();
        let message = key.sign("example.org", SIGNED, MESSAGE);
        for answer in ["silent", "servfail"] {
            assert_eq!(
                check(&[(KEY, answer), REJECT], &message).await[1..],
                ["PROCESSING_FAILED"; 2]
            );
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
            .verify(&stored, RECEIVED.len(), &envelope("ann@example.org", "x"))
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
        let verdicts = auth.verify(&stored, 0, &envelope).await;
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
            let verdicts = check(&records, &message).await;
            assert_eq!(verdicts[1..], expected, "{author} {signer} {policies:?}");
        }
        // A child's signature that doesn't hold, or whose key couldn't be asked for.
        let child = key.sign("mail.example.org", SIGNED, MESSAGE);
        let changed = child.replace("hello", "hullo");
        let unsound = key.sign("mail.example.org", &["To"], MESSAGE);
        let public = ("s._domainkey.mail.example.org", key.record.as_str());
        let silent = ("s._domainkey.mail.example.org", "silent");
        for (records, message, dmarc) in [
            (vec![public], &changed, "FAIL"),
            (vec![public, REJECT], &changed, "FAIL"),
            (vec![public, REJECT], &unsound, "FAIL"),
            (vec![silent], &child, "FAIL"),
            (vec![silent, REJECT], &child, "PROCESSING_FAILED"),
            (vec![silent, strict], &child, "FAIL"),
        ] {
            let expected = ["GRAY", "GRAY", dmarc];
            assert_eq!(check(&records, message).await, expected, "{records:?}");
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
    async fn running_out_of_time_is_not_a_verdict() {
        let key = Key::new();
        let mut message = MESSAGE.to_owned();
        let mut zone = vec![];
        for domain in ["a.example", "b.example", "c.example", "d.example"] {
            message = key.sign(domain, SIGNED, &message);
            zone.push((format!("s._domainkey.{domain}"), "silent"));
        }
        let records: Vec<_> = zone
            .iter()
            .map(|(name, record)| (&**name, *record))
            .collect();
        let started = Instant::now();
        let expected = ["GRAY", "GRAY", "PROCESSING_FAILED"];
        assert_eq!(check(&records, &message).await, expected);
        assert!(started.elapsed() >= TOTAL);
        // One that only isn't answered hasn't passed.
        let one = key.sign("a.example", SIGNED, MESSAGE);
        assert_eq!(check(&records, &one).await, ["GRAY", "GRAY", "FAIL"]);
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
            let auth = Auth::new(resolver, SMALL).unwrap();
            let stored = stored(Key::new().sign("example.org", SIGNED, MESSAGE).as_bytes()).await;
            let envelope = envelope("ann@example.org", "mail.example.org");
            let verdicts = auth.verify(&stored, RECEIVED.len(), &envelope).await;
            // A key that doesn't exist is a signature that doesn't verify.
            let rest = if expected == "GRAY" { "FAIL" } else { expected };
            assert_eq!(names(&verdicts), [expected, rest, rest], "{code}");
        }
    }
    #[tokio::test]
    async fn a_resolver_that_never_answers_is_given_up_on() {
        let (_socket, resolver) = silent();
        let auth = Auth::new(resolver, SMALL).unwrap();
        let stored = stored(Key::new().sign("example.org", SIGNED, MESSAGE).as_bytes()).await;
        let started = Instant::now();
        let spf = auth
            .spf(&envelope("ann@example.org", "x"), started + TOTAL)
            .await;
        assert_eq!(spf.result(), SpfResult::TempError);
        let one = started.elapsed();
        assert!(one >= TRY && one < Duration::from_secs(4), "{one:?}");
        let started = Instant::now();
        let verdicts = auth
            .verify(&stored, RECEIVED.len(), &envelope("ann@example.org", "x"))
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
            first.verify(&held, RECEIVED.len(), &envelope).await
        });
        while auth.budget.available_permits() > 0 {
            sleep(Duration::from_millis(1)).await;
        }
        let envelope = envelope("", "x");
        let wait = Duration::from_millis(200);
        let second = auth.verify(&stored, RECEIVED.len(), &envelope);
        assert!(timeout(wait, second).await.is_err());
        assert_eq!(auth.budget.available_permits(), 0);
        // Cancelled, the first lets the next one in.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let verdicts = auth.verify(&stored, RECEIVED.len(), &envelope).await;
        assert_eq!(names(&verdicts)[1], "PASS");
        // And one cancelled while it is still reading.
        for wait in [0, 1, 2, 5] {
            let third = auth.verify(&stored, RECEIVED.len(), &envelope);
            timeout(Duration::from_millis(wait), third).await.ok();
        }
        let all = auth.budget.acquire_many(SMALL);
        assert!(timeout(Duration::from_secs(5), all).await.is_ok());
    }
    #[tokio::test]
    async fn a_message_that_cannot_be_read_gives_its_share_back() {
        let (_socket, auth) = auth(Zone::new(&[SPF_OK, REJECT]), SMALL);
        let mut stored = stored(MESSAGE.as_bytes()).await;
        // More than the file holds.
        stored.size += 1;
        let envelope = envelope("ann@example.org", "x");
        let verdicts = auth.verify(&stored, RECEIVED.len(), &envelope).await;
        let expected = ["PASS", "PROCESSING_FAILED", "PROCESSING_FAILED"];
        assert_eq!(names(&verdicts), expected);
        assert_eq!(auth.budget.available_permits(), SMALL as usize);
    }
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_budget_ends_with_the_verification() {
        let (_socket, auth) = auth(Zone::new(&[SPF_OK, REJECT]), SMALL);
        let stored = stored(MESSAGE.as_bytes()).await;
        let all = auth.budget.acquire_many(SMALL).await.unwrap();
        let started = Instant::now();
        let envelope = envelope("ann@example.org", "x");
        let verdicts = auth.verify(&stored, RECEIVED.len(), &envelope).await;
        let expected = ["PASS", "PROCESSING_FAILED", "PROCESSING_FAILED"];
        assert_eq!(names(&verdicts), expected);
        assert!(started.elapsed() >= TOTAL && started.elapsed() < TOTAL * 2);
        drop(all);
        assert_eq!(auth.budget.available_permits(), SMALL as usize);
    }
}
