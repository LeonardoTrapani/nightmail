//! Levers an operator pulls without a deploy (the API's `/v1/operator/mx/levers`): drain this server, cap the new
//! connections of a network, or defer mail for a recipient domain. The server asks the API for them every 5 seconds with
//! a signed request and takes an answer only when the API signed it for that very request: its nonce and this slot. Each
//! answer replaces the rules at once. Each rule ends at its own expiry, also while the API can't be reached, so an API
//! that is down only delays new commands, and the server's own readiness still protects mail. Every decision reads one
//! snapshot of the rules.
use super::{
    api::Api,
    records::{Applied, ms},
};
use chrono::Utc;
use mailgw_core::reason::Reason;
use serde::Deserialize;
use serde_json::json;
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::time::Instant;

/// Between two pulls.
pub const PULL: Duration = Duration::from_secs(5);
/// Rules not brought up to date for this long are stale, and the server's records say so.
pub const STALE: Duration = Duration::from_secs(30);
/// The most rules an answer may hold, and the longest one may last (the API gives at most a day).
const RULES: usize = 256;
const LONGEST: Duration = Duration::from_secs(25 * 3600);
/// The widest and narrowest networks a rule may name: whole IPv4 /24s and IPv6 /48s, the networks the server counts.
const V4: (u8, u8) = (8, 24);
const V6: (u8, u8) = (16, 48);

/// The rules in force, as the last answer gave them.
#[derive(Clone, Default)]
pub struct Rules {
    /// The API's version of them; none before the first answer.
    pub version: Option<u64>,
    // A future deadline drains the slot; a passed deadline holds admission until a new recording
    // round succeeds. First config installs the same hold even when no drain is in its answer.
    drain: Option<Instant>,
    probed: Option<Instant>,
    networks: Vec<Network>,
    domains: Vec<(String, Instant)>,
}
/// The rules and release state observed before starting any I/O in a recording round.
pub struct DrainRound {
    version: u64,
    started: Instant,
    released: bool,
}
#[derive(Clone, Debug, PartialEq)]
struct Network {
    base: IpAddr,
    prefix: u8,
    connections: u32,
    until: Instant,
}
impl Network {
    fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.base.is_ipv4() && mask(ip, self.prefix) == self.base
    }
}
fn live(until: Instant) -> bool {
    Instant::now() < until
}
impl Rules {
    /// This server takes no new work: no new connection, and no new transaction on one that is open.
    pub fn drained(&self) -> bool {
        self.drain.is_some_and(live)
    }
    /// A server with no config yet, or still checking a completed drain, takes no new mail.
    pub fn refusal(&self) -> Option<Reason> {
        if self.version.is_none() {
            Some(Reason::ConfigPending)
        } else if self.drained() {
            Some(Reason::LeverDrain)
        } else {
            self.drain.map(|_| Reason::OutOfService)
        }
    }
    fn probe_ready(&self, drained: bool) -> bool {
        self.drain.is_none() || (drained && self.probed.is_some_and(|at| at.elapsed() < 2 * PULL))
    }
    /// The most connections each IPv4 /24 or IPv6 /48 of this address's network may have open, when a rule says.
    pub fn connections(&self, ip: IpAddr) -> Option<u32> {
        let ip = ip.to_canonical();
        let rules = self
            .networks
            .iter()
            .filter(|n| live(n.until) && n.contains(ip));
        rules.map(|n| n.connections).min()
    }
    /// Mail for this host is deferred: a rule names it or a domain it is under.
    pub fn deferred(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.domains.iter().any(|(domain, until)| {
            let under = host.strip_suffix(domain.as_str());
            live(*until) && under.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    }
    /// Whether a drain is in force, and how many network and domain rules.
    fn counts(&self) -> (bool, usize, usize) {
        let networks = self.networks.iter().filter(|n| live(n.until)).count();
        let domains = self
            .domains
            .iter()
            .filter(|(_, until)| live(*until))
            .count();
        (self.drained(), networks, domains)
    }
}

/// The API's answer to a pull.
#[derive(Deserialize)]
struct Answer {
    version: u64,
    slot: Option<String>,
    nonce: String,
    rules: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
enum Rule {
    Drain {
        slot: String,
        expires_in_ms: u64,
    },
    Network {
        network: String,
        connections: u32,
        expires_in_ms: u64,
    },
    Domain {
        domain: String,
        expires_in_ms: u64,
    },
    /// A kind of rule this server doesn't know yet, which it leaves to the servers that do.
    #[serde(other)]
    Other,
}

/// What a pull last came to.
#[derive(Default)]
struct Pulled {
    /// When the last pull that was applied started.
    at: Option<Instant>,
    ms: Option<u64>,
    /// Why the last pull wasn't applied; none once one is.
    reason: Option<Reason>,
}

pub struct Levers {
    /// This server's slot, A or B; a drain names one.
    slot: Option<String>,
    rules: RwLock<Arc<Rules>>,
    pulled: Mutex<Pulled>,
    started: Instant,
    /// Makes every nonce of this process distinct, also without randomness.
    pulls: AtomicU64,
}
impl Levers {
    pub fn new(slot: Option<String>) -> Self {
        Self {
            slot,
            rules: RwLock::default(),
            pulled: Mutex::default(),
            started: Instant::now(),
            pulls: AtomicU64::new(0),
        }
    }
    /// The rules in force now: one snapshot for one decision.
    pub fn now(&self) -> Arc<Rules> {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    #[cfg(test)]
    pub fn drained(&self) -> bool {
        self.now().drained()
    }
    /// What `MX_HOST` says of them.
    pub fn applied(&self) -> Applied {
        let rules = self.now();
        let (drain, networks, domains) = rules.counts();
        let pulled = self.pulled.lock().unwrap_or_else(|e| e.into_inner());
        Applied {
            version: rules.version,
            age_s: pulled.at.map(|at| at.elapsed().as_secs()),
            ms: pulled.ms,
            reason: pulled.reason,
            // No pull applied for STALE, or none since the server started that long ago.
            stale: pulled.at.unwrap_or(self.started).elapsed() >= STALE,
            drain,
            networks,
            domains,
        }
    }
    pub fn drain_round(&self) -> Option<DrainRound> {
        let rules = self.rules.read().unwrap_or_else(|e| e.into_inner());
        let end = rules.drain?;
        let started = Instant::now();
        Some(DrainRound {
            version: rules.version?,
            started,
            released: end <= started,
        })
    }
    /// A round from before release can report readiness during the drain, but cannot reopen admission.
    pub fn probed(&self, round: DrainRound, green: bool) {
        let mut current = self.rules.write().unwrap_or_else(|e| e.into_inner());
        if current.version != Some(round.version) {
            return;
        }
        let Some(deadline) = current.drain else {
            return;
        };
        let rules = Arc::make_mut(&mut current);
        rules.probed = green.then_some(round.started);
        // A second pull can extend the deadline without changing the config version.
        if green && round.released && deadline <= round.started {
            rules.drain = None;
        }
    }
    /// One pull. The state describes the previous answer, which actually reached this process.
    #[cfg(test)]
    pub async fn pull(&self, api: &Api, ready: bool) -> Result<u64, Reason> {
        self.report(api, ready, false).await
    }
    pub async fn report(&self, api: &Api, ready: bool, stopping: bool) -> Result<u64, Reason> {
        let nonce = self.nonce();
        let current = self.now();
        let (age, reason) = {
            let pulled = self.pulled.lock().unwrap_or_else(|e| e.into_inner());
            (pulled.at.map(ms), pulled.reason.map(Reason::as_str))
        };
        let drained = current.drained();
        let body = json!({
            "op": "config",
            "slot": self.slot,
            "nonce": nonce,
            "applied": current.version,
            "appliedAgeMs": age,
            "configReason": reason,
            "stopping": stopping,
            "ready": ready && !stopping && current.version.is_some() && current.probe_ready(drained),
            "drained": drained,
        })
        .to_string();
        let start = Instant::now();
        let answered = api.config(body.as_bytes()).await;
        let took = ms(start);
        let applied = answered.and_then(|answer| self.apply(&answer, &nonce, start));
        let mut pulled = self.pulled.lock().unwrap_or_else(|e| e.into_inner());
        pulled.ms = Some(took);
        match applied {
            Ok(version) => {
                pulled.at = Some(start);
                pulled.reason = None;
                Ok(version)
            }
            Err(reason) => {
                pulled.reason = Some(reason);
                Err(reason)
            }
        }
    }
    /// A signed answer for the request with this nonce, sent at `sent`: its rules replace those in force, each ending its
    /// time after `sent`, so never later than the API meant.
    fn apply(&self, answer: &[u8], nonce: &str, sent: Instant) -> Result<u64, Reason> {
        let answer: Answer =
            serde_json::from_slice(answer).map_err(|_| Reason::ConfigBadResponse)?;
        if answer.nonce != nonce || answer.slot != self.slot {
            return Err(Reason::ConfigMismatch);
        }
        let mut rules = rules(answer, self.slot.as_deref(), sent)?;
        let mut current = self.rules.write().unwrap_or_else(|e| e.into_inner());
        let version = rules.version.unwrap_or_default();
        if current.version.is_some_and(|applied| version < applied) {
            return Err(Reason::ConfigVersionOld);
        }
        if current.version != rules.version {
            let (drain, networks, domains) = rules.counts();
            tracing::info!(version, drain, networks, domains, "MX_LEVERS");
        }
        if current.version.is_none() {
            // First successful signed apply, including after retries. No round captured before
            // this write lock was released can carry this version and its release boundary.
            rules.drain.get_or_insert_with(Instant::now);
        } else if let Some(previous_end) = current.drain {
            // An end received early takes effect now. Expiry alone makes the same transition, even offline.
            rules.drain.get_or_insert(previous_end.min(Instant::now()));
            if current.version == rules.version && current.drained() {
                rules.probed = current.probed;
            }
        }
        *current = Arc::new(rules);
        Ok(version)
    }
    fn nonce(&self) -> String {
        let mut nonce = [0; 16];
        if getrandom::fill(&mut nonce).is_err() {
            let now = Utc::now().timestamp_nanos_opt().unwrap_or_default();
            nonce[..8].copy_from_slice(&now.to_be_bytes());
            nonce[8..].copy_from_slice(&self.pulls.fetch_add(1, Relaxed).to_be_bytes());
        }
        hex::encode(nonce)
    }
}

/// The rules of an answer, or why it can't be taken whole.
fn rules(answer: Answer, slot: Option<&str>, sent: Instant) -> Result<Rules, Reason> {
    let bad = Reason::ConfigBadResponse;
    if answer.rules.len() > RULES {
        return Err(bad);
    }
    let mut rules = Rules {
        version: Some(answer.version),
        ..Rules::default()
    };
    let until = |ms: u64| {
        let time = Duration::from_millis(ms);
        (time <= LONGEST)
            .then(|| sent.checked_add(time))
            .flatten()
            .ok_or(bad)
    };
    for rule in answer.rules {
        match rule {
            Rule::Drain {
                slot: named,
                expires_in_ms,
            } => {
                // An answer for this slot holds only its own drain.
                if Some(named.as_str()) != slot {
                    return Err(Reason::ConfigMismatch);
                }
                let until = until(expires_in_ms)?;
                rules.drain = Some(rules.drain.map_or(until, |was| was.max(until)));
            }
            Rule::Network {
                network,
                connections,
                expires_in_ms,
            } => {
                let (base, prefix) = network_of(&network).ok_or(bad)?;
                rules.networks.push(Network {
                    base,
                    prefix,
                    connections,
                    until: until(expires_in_ms)?,
                });
            }
            Rule::Domain {
                domain,
                expires_in_ms,
            } => {
                if !domain_name(&domain) {
                    return Err(bad);
                }
                rules.domains.push((domain, until(expires_in_ms)?));
            }
            Rule::Other => (),
        }
    }
    Ok(rules)
}
/// `198.51.100.0/24` or `2001:db8::/48`, written as the network itself (no address bits past the prefix), from a /8 to
/// a /24 or a /16 to a /48.
fn network_of(text: &str) -> Option<(IpAddr, u8)> {
    let (base, prefix) = text.split_once('/')?;
    let (base, prefix): (IpAddr, u8) = (base.parse().ok()?, prefix.parse().ok()?);
    let (widest, narrowest) = if base.is_ipv4() { V4 } else { V6 };
    let canonical = base == base.to_canonical();
    let fits = (widest..=narrowest).contains(&prefix) && mask(base, prefix) == base;
    (canonical && fits).then_some((base, prefix))
}
fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let bits = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((u32::from(a) & bits).into())
        }
        IpAddr::V6(a) => {
            let bits = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((u128::from(a) & bits).into())
        }
    }
}
/// A domain name in lower case, with at least two labels.
fn domain_name(name: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.len() <= 253 && name.contains('.') && name.split('.').all(label)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::time::advance;

    fn answer(version: u64, slot: Option<&str>, rules: serde_json::Value) -> Answer {
        let body = json!({"version": version, "slot": slot, "nonce": "n", "rules": rules});
        serde_json::from_value(body).unwrap()
    }
    fn taken(slot: Option<&str>, rules: serde_json::Value) -> Result<Rules, Reason> {
        super::rules(answer(1, slot, rules), slot, Instant::now())
    }

    #[test]
    fn a_network_is_whole_networks_the_server_counts() {
        assert_eq!(
            network_of("198.51.100.0/24"),
            Some(("198.51.100.0".parse().unwrap(), 24))
        );
        assert_eq!(network_of("10.0.0.0/8").map(|n| n.1), Some(8));
        assert_eq!(network_of("2001:db8::/48").map(|n| n.1), Some(48));
        for refused in [
            "198.51.100.7/24",
            "198.51.100.0/25",
            "198.51.100.1/32",
            "10.0.0.0/7",
            "2001:db8::/64",
            "::ffff:198.51.100.0/120",
            "198.51.100.0",
            "example.com/24",
        ] {
            assert_eq!(network_of(refused), None, "{refused}");
        }
    }
    #[test]
    fn a_domain_is_a_lower_case_name_of_two_labels_or_more() {
        for name in ["example.com", "mail.example.co.uk", "x-1.example"] {
            assert!(domain_name(name), "{name}");
        }
        for name in [
            "com",
            "Example.com",
            "-x.example.com",
            "x..example",
            ".example.com",
            "",
        ] {
            assert!(!domain_name(name), "{name}");
        }
    }
    #[tokio::test(start_paused = true)]
    async fn each_rule_matches_what_it_names_until_it_expires() {
        let rules = taken(
            Some("A"),
            json!([
                {"kind": "drain", "slot": "A", "expiresInMs": 60_000},
                {"kind": "network", "network": "198.51.100.0/24", "connections": 2, "expiresInMs": 30_000},
                {"kind": "network", "network": "198.51.0.0/16", "connections": 5, "expiresInMs": 90_000},
                {"kind": "domain", "domain": "example.com", "expiresInMs": 30_000},
                {"kind": "later", "anything": true},
            ]),
        )
        .unwrap();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(rules.drained());
        assert_eq!(rules.connections(ip("198.51.100.9")), Some(2));
        assert_eq!(rules.connections(ip("::ffff:198.51.100.9")), Some(2));
        assert_eq!(rules.connections(ip("198.51.7.9")), Some(5));
        assert_eq!(rules.connections(ip("198.52.100.9")), None);
        assert_eq!(rules.connections(ip("2001:db8::1")), None);
        for host in ["example.com", "EXAMPLE.com.", "in.example.com"] {
            assert!(rules.deferred(host), "{host}");
        }
        for host in ["anexample.com", "example.co", "com", "[192.0.2.1]"] {
            assert!(!rules.deferred(host), "{host}");
        }
        advance(Duration::from_secs(30)).await;
        assert_eq!(rules.connections(ip("198.51.100.9")), Some(5));
        assert!(!rules.deferred("example.com"));
        assert!(rules.drained());
        assert_eq!(rules.counts(), (true, 1, 0));
        advance(Duration::from_secs(30)).await;
        assert!(!rules.drained());
        advance(Duration::from_secs(30)).await;
        assert_eq!(rules.connections(ip("198.51.100.9")), None);
        assert_eq!(rules.counts(), (false, 0, 0));
    }
    #[test]
    fn an_answer_is_taken_whole_or_not_at_all() {
        let rule = |extra: serde_json::Value| {
            let mut rule = json!({"kind": "domain", "domain": "example.com", "expiresInMs": 1000});
            rule.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!([{"kind": "domain", "domain": "example.org", "expiresInMs": 1000}, rule])
        };
        assert!(taken(None, rule(json!({}))).is_ok());
        for broken in [
            json!({"domain": "Example.com"}),
            json!({"expiresInMs": 26 * 3600 * 1000}),
            json!({"expiresInMs": u64::MAX}),
            json!({"kind": "network", "network": "198.51.100.1/24", "connections": 1}),
        ] {
            assert_eq!(
                taken(None, rule(broken.clone())).err(),
                Some(Reason::ConfigBadResponse),
                "{broken}"
            );
        }
        // Another slot's drain, or any drain for a server without a slot.
        let drain = json!([{"kind": "drain", "slot": "B", "expiresInMs": 1000}]);
        assert_eq!(
            taken(Some("A"), drain.clone()).err(),
            Some(Reason::ConfigMismatch)
        );
        assert_eq!(taken(None, drain).err(), Some(Reason::ConfigMismatch));
        let many: Vec<_> = (0..=RULES)
            .map(|_| json!({"kind": "domain", "domain": "example.com", "expiresInMs": 1}))
            .collect();
        assert_eq!(
            taken(None, json!(many)).err(),
            Some(Reason::ConfigBadResponse)
        );
    }
    #[tokio::test(start_paused = true)]
    async fn reentry_requires_the_current_deadline_at_round_start() {
        for slot in ["A", "B"] {
            let levers = Levers::new(Some(slot.into()));
            let apply = |ms| {
                let body = json!({"version":1,"slot":slot,"nonce":"n","rules":[
                    {"kind":"drain","slot":slot,"expiresInMs":ms}
                ]});
                levers
                    .apply(body.to_string().as_bytes(), "n", Instant::now())
                    .unwrap();
            };
            apply(10);
            advance(Duration::from_millis(11)).await;
            let round = levers.drain_round().unwrap();
            apply(2); // Same version, revised deadline at 13; this round started at 11.
            advance(Duration::from_millis(3)).await;
            levers.probed(round, true);
            assert_eq!(
                levers.now().refusal(),
                Some(Reason::OutOfService),
                "extended deadline"
            );
            assert!(!levers.now().probe_ready(false));
            levers.probed(levers.drain_round().unwrap(), true);
            assert_eq!(levers.now().refusal(), None);
        }
    }
    #[tokio::test(start_paused = true)]
    async fn reentry_requires_a_round_after_the_first_even_empty_config() {
        let levers = Levers::new(None);
        let apply = |version| {
            let body = json!({"version":version,"slot":null,"nonce":"n","rules":[]});
            levers
                .apply(body.to_string().as_bytes(), "n", Instant::now())
                .unwrap();
        };
        assert!(levers.drain_round().is_none());
        apply(0);
        assert_eq!(
            levers.now().refusal(),
            Some(Reason::OutOfService),
            "first applied config"
        );
        let first = levers.drain_round().unwrap();
        apply(1);
        levers.probed(first, true);
        assert!(!levers.now().probe_ready(false), "old boot config version");
        let current = levers.drain_round().unwrap();
        apply(1);
        levers.probed(current, true);
        apply(1);
        assert_eq!(levers.now().refusal(), None, "routine pull does not re-arm");
    }
    #[tokio::test(start_paused = true)]
    async fn a_recording_from_an_earlier_drain_cannot_certify_the_next() {
        let levers = Levers::new(Some("A".into()));
        let apply = |version, rules| {
            let body = json!({"version":version,"slot":"A","nonce":"n","rules":rules});
            assert_eq!(
                levers.apply(body.to_string().as_bytes(), "n", Instant::now()),
                Ok(version)
            );
        };
        let drain = json!([{"kind":"drain","slot":"A","expiresInMs":60000}]);
        apply(1, drain.clone());
        apply(2, json!([]));
        let previous = levers.drain_round().unwrap();
        apply(3, drain.clone());
        levers.probed(previous, true);
        assert!(!levers.now().probe_ready(true));
        apply(4, json!([]));
        assert_eq!(levers.now().refusal(), Some(Reason::OutOfService));
        levers.probed(levers.drain_round().unwrap(), true);
        assert_eq!(levers.now().refusal(), None);
        // A same-version omission can arrive on the same clock tick as the round's start.
        // Its timestamp alone cannot prove the round observed release before doing I/O.
        apply(5, drain);
        let active = levers.drain_round().unwrap();
        apply(5, json!([]));
        levers.probed(active, true);
        assert_eq!(
            levers.now().refusal(),
            Some(Reason::OutOfService),
            "unobserved release"
        );
    }
    #[tokio::test(start_paused = true)]
    async fn an_answer_for_another_request_or_slot_or_an_older_version_changes_nothing() {
        let levers = Levers::new(Some("A".into()));
        let body = |version: u64, slot: &str, nonce: &str| {
            json!({"version": version, "slot": slot, "nonce": nonce,
                "rules": [{"kind": "drain", "slot": "A", "expiresInMs": 60_000}]})
            .to_string()
        };
        let now = Instant::now();
        assert_eq!(
            levers.apply(body(3, "A", "other").as_bytes(), "mine", now),
            Err(Reason::ConfigMismatch)
        );
        assert_eq!(
            levers.apply(body(3, "B", "mine").as_bytes(), "mine", now),
            Err(Reason::ConfigMismatch)
        );
        assert!(!levers.drained());
        assert_eq!(
            levers.apply(body(3, "A", "mine").as_bytes(), "mine", now),
            Ok(3)
        );
        assert!(levers.drained());
        let none = json!({"version": 2, "slot": "A", "nonce": "mine", "rules": []}).to_string();
        assert_eq!(
            levers.apply(none.as_bytes(), "mine", now),
            Err(Reason::ConfigVersionOld)
        );
        assert!(levers.drained());
        assert_eq!(levers.now().version, Some(3));
    }
}
