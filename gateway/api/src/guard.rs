//! The per-process guards of api/src/server.ts and api/src/core/http.ts guardPublicRequest. They refuse only requests this
//! server answers itself: what passes through meets the TypeScript server's own.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, StatusCode};

const REQUESTS_A_MINUTE: u32 = 6000;
const PEERS: usize = 1024;
const FAILURES_A_MINUTE: u32 = 40;
const FAILED_PEERS: usize = 4096;

/// Every request, counted by the address it came from.
#[derive(Default)]
pub struct Admission(Mutex<Counts>);

impl Admission {
    /// Counts the request; false when its tracked address is over the limit.
    /// When the map already holds `PEERS` addresses, unseen addresses pass uncounted
    /// (matching `Failures::check`) rather than sharing a single overflow bucket.
    pub fn admit(&self, minute: u64, peer: &str) -> bool {
        let mut counts = lock(&self.0);
        counts.roll_over(minute);
        let Some(count) = counts.map.get_mut(peer) else {
            if counts.map.len() >= PEERS {
                return true;
            }
            counts.map.insert(peer.to_owned(), 1);
            return true;
        };
        *count = count.saturating_add(1);
        *count <= REQUESTS_A_MINUTE
    }
}

/// `api/src/core/admission.ts` `publicFailureBucket` lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Auth,
    Unsubscribe,
}

impl Lane {
    /// Whether `status` counts as a failure in this lane (`api/src/core/admission.ts publicFailureBucket`).
    pub fn counts(self, status: StatusCode) -> bool {
        match self {
            Self::Auth => status == StatusCode::UNAUTHORIZED,
            Self::Unsubscribe => status.is_client_error(),
        }
    }
}

/// Completed client failures per lane, counted by the SHA-256 of the address they were answered to.
/// Shares one 4096-entry capacity and rolling minute window across lanes, matching
/// `api/src/core/admission.ts` `failureCounts` keyed by `${lane}:${peer}`.
#[derive(Default)]
pub struct Failures(Mutex<FailureCounts>);

#[derive(Default)]
struct FailureCounts {
    minute: u64,
    auth: HashMap<String, u32>,
    unsubscribe: HashMap<String, u32>,
}

impl FailureCounts {
    fn roll_over(&mut self, minute: u64) {
        if minute > self.minute {
            self.auth.clear();
            self.unsubscribe.clear();
            self.minute = minute;
        }
    }
    fn len(&self) -> usize {
        self.auth.len() + self.unsubscribe.len()
    }
    fn map(&self, lane: Lane) -> &HashMap<String, u32> {
        match lane {
            Lane::Auth => &self.auth,
            Lane::Unsubscribe => &self.unsubscribe,
        }
    }
    fn map_mut(&mut self, lane: Lane) -> &mut HashMap<String, u32> {
        match lane {
            Lane::Auth => &mut self.auth,
            Lane::Unsubscribe => &mut self.unsubscribe,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Refused,
    Counted,
    /// The map is full and does not hold this address: let through, and its failure is not counted.
    Uncounted,
}

impl Failures {
    pub fn check(&self, minute: u64, lane: Lane, peer: &str) -> Verdict {
        let mut counts = lock(&self.0);
        counts.roll_over(minute);
        let total = counts.len();
        match counts.map(lane).get(peer) {
            Some(count) if *count >= FAILURES_A_MINUTE => Verdict::Refused,
            None if total >= FAILED_PEERS => Verdict::Uncounted,
            _ => Verdict::Counted,
        }
    }
    /// After a counted failure, `minute` read when it was answered: counted in the current window.
    pub fn failed(&self, minute: u64, lane: Lane, peer: &str) {
        let mut counts = lock(&self.0);
        counts.roll_over(minute);
        let total = counts.len();
        let map = counts.map_mut(lane);
        let room = map.contains_key(peer) || total < FAILED_PEERS;
        if room {
            let count = map.entry(peer.to_owned()).or_default();
            *count = FAILURES_A_MINUTE.min(*count + 1);
        }
    }
    #[cfg(test)]
    pub fn count(&self, peer: &str) -> u32 {
        self.count_in(Lane::Auth, peer)
    }
    #[cfg(test)]
    pub fn count_in(&self, lane: Lane, peer: &str) -> u32 {
        lock(&self.0)
            .map(lane)
            .get(peer)
            .copied()
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct Counts {
    minute: u64,
    map: HashMap<String, u32>,
}

impl Counts {
    /// A later minute starts a new window; an earlier one (a request that read the clock before it waited) is counted
    /// in the current window, which never moves back.
    fn roll_over(&mut self, minute: u64) {
        if minute > self.minute {
            self.map.clear();
            self.minute = minute;
        }
    }
}

fn lock<T>(counts: &Mutex<T>) -> MutexGuard<'_, T> {
    counts.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Which failure lane a request belongs to (`api/src/core/admission.ts publicFailureBucket`).
pub fn failure_lane(path: &str, headers: &HeaderMap) -> Option<Lane> {
    let sns = matches!(
        path,
        "/v1/events/ses" | "/v1/events/cloudformation" | "/v1/events/mx"
    );
    if sns {
        return None;
    }
    if path == "/unsubscribe"
        || path.starts_with("/unsubscribe/")
        || path.starts_with("/v1/forwarding/")
    {
        return Some(Lane::Unsubscribe);
    }
    let api = path == "/v1" || path.starts_with("/v1/");
    (api && (headers.contains_key(AUTHORIZATION) || has_session_cookie(headers)))
        .then_some(Lane::Auth)
}

/// api/src/core/http.ts hasSessionCookie.
fn has_session_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .any(|pair| session_cookie(pair).is_some())
}

fn session_cookie(pair: &[u8]) -> Option<()> {
    let pair = pair.trim_ascii_start();
    let pair = pair.strip_prefix(b"__Host-").unwrap_or(pair);
    let pair = pair
        .strip_prefix(b"nightmail")
        .or_else(|| pair.strip_prefix(b"bane"))?;
    let mut rest = pair.strip_prefix(b".session_token")?;
    if let Some(number) = rest.strip_prefix(b".") {
        let digits = number.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = number.get(digits..)?;
    }
    let first = rest.strip_prefix(b"=")?.first()?;
    (!first.is_ascii_whitespace()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn admission_refuses_the_6001st_request_of_a_minute() {
        let admission = Admission::default();
        for _ in 0..6000 {
            assert!(admission.admit(7, "192.0.2.1"));
        }
        assert!(!admission.admit(7, "192.0.2.1"));
        assert!(admission.admit(7, "192.0.2.2"));
        assert!(!admission.admit(7, "192.0.2.1"));
        assert!(admission.admit(8, "192.0.2.1"));
    }

    #[test]
    fn peers_past_1024_pass_uncounted_without_blocking_unseen_peers() {
        let admission = Admission::default();
        for peer in 0..1024 {
            assert!(admission.admit(7, &peer.to_string()));
        }
        for n in 0..6500 {
            assert!(admission.admit(7, &format!("new {n}")));
        }
        assert!(admission.admit(7, "another"));
        assert_eq!(lock(&admission.0).map.len(), PEERS);
        for _ in 1..6000 {
            assert!(admission.admit(7, "1023"));
        }
        assert!(!admission.admit(7, "1023"));
        assert!(admission.admit(7, "another"));
        assert!(admission.admit(8, "1023"));
    }

    #[test]
    fn forty_failures_refuse_the_rest_of_the_minute() {
        let failures = Failures::default();
        for n in 0..40 {
            assert_eq!(failures.check(7, Lane::Auth, "a"), Verdict::Counted);
            assert_eq!(failures.count("a"), n, "a check alone counts nothing");
            failures.failed(7, Lane::Auth, "a");
        }
        assert_eq!(failures.check(7, Lane::Auth, "a"), Verdict::Refused);
        assert_eq!(
            failures.check(7, Lane::Unsubscribe, "a"),
            Verdict::Counted,
            "lanes are independent"
        );
        assert_eq!(failures.check(7, Lane::Auth, "b"), Verdict::Counted);
        failures.failed(7, Lane::Auth, "a");
        assert_eq!(failures.count("a"), 40);
        for _ in 0..40 {
            failures.failed(7, Lane::Unsubscribe, "b");
        }
        assert_eq!(failures.check(7, Lane::Unsubscribe, "b"), Verdict::Refused);
        assert_eq!(failures.check(7, Lane::Auth, "b"), Verdict::Counted);
        assert_eq!(failures.check(8, Lane::Auth, "a"), Verdict::Counted);
        assert_eq!(failures.count("a"), 0);
        assert_eq!(failures.count_in(Lane::Unsubscribe, "b"), 0);
    }

    #[test]
    fn an_older_minute_neither_clears_the_window_nor_moves_it_back() {
        let failures = Failures::default();
        for _ in 0..40 {
            failures.failed(8, Lane::Auth, "a");
        }
        assert_eq!(
            failures.check(7, Lane::Auth, "a"),
            Verdict::Refused,
            "minute 8's failures still count"
        );
        failures.failed(7, Lane::Auth, "b");
        assert_eq!(
            (failures.count("a"), failures.count("b")),
            (40, 1),
            "counted in minute 8's window"
        );
        assert_eq!(lock(&failures.0).minute, 8);
        // A later minute still starts afresh.
        assert_eq!(failures.check(9, Lane::Auth, "a"), Verdict::Counted);
        assert_eq!(failures.count("a"), 0);
        let admission = Admission::default();
        for _ in 0..6000 {
            assert!(admission.admit(8, "a"));
        }
        assert!(
            !admission.admit(7, "a"),
            "the older minute is counted in minute 8's window"
        );
        assert_eq!(lock(&admission.0).minute, 8);
        assert!(admission.admit(9, "a"));
    }

    #[test]
    fn a_failure_answered_in_a_later_minute_counts_there() {
        let failures = Failures::default();
        failures.check(7, Lane::Auth, "a");
        failures.failed(8, Lane::Auth, "a");
        assert_eq!(failures.count("a"), 1);
        assert_eq!(lock(&failures.0).minute, 8);
    }

    #[test]
    fn a_full_map_lets_unknown_peers_through_uncounted() {
        let failures = Failures::default();
        failures.check(7, Lane::Auth, "0");
        for peer in 0..4095 {
            failures.failed(7, Lane::Auth, &peer.to_string());
        }
        failures.failed(7, Lane::Unsubscribe, "u0");
        assert_eq!(failures.check(7, Lane::Auth, "new"), Verdict::Uncounted);
        assert_eq!(
            failures.check(7, Lane::Unsubscribe, "new"),
            Verdict::Uncounted
        );
        failures.failed(7, Lane::Auth, "new");
        failures.failed(7, Lane::Unsubscribe, "new");
        assert_eq!(failures.count("new"), 0);
        assert_eq!(failures.count_in(Lane::Unsubscribe, "new"), 0);
        assert_eq!(failures.check(7, Lane::Auth, "4094"), Verdict::Counted);
        failures.failed(7, Lane::Auth, "4094");
        assert_eq!(failures.count("4094"), 2);
        assert_eq!(failures.check(7, Lane::Unsubscribe, "u0"), Verdict::Counted);
        failures.failed(7, Lane::Unsubscribe, "u0");
        assert_eq!(failures.count_in(Lane::Unsubscribe, "u0"), 2);
        assert_eq!(failures.check(8, Lane::Auth, "new"), Verdict::Counted);
    }

    #[test]
    fn failure_lanes_match_public_failure_bucket() {
        let with = |name: &'static str, value: &'static str| {
            HeaderMap::from_iter([(name.parse().unwrap(), HeaderValue::from_static(value))])
        };
        let bearer = with("authorization", "Bearer x");
        let empty = HeaderMap::new();
        for (path, with_cred, without_cred) in [
            ("/v1", Some(Lane::Auth), None),
            ("/v1/", Some(Lane::Auth), None),
            ("/v1/me", Some(Lane::Auth), None),
            ("/v1/emails/em_x", Some(Lane::Auth), None),
            ("/v1/public/stats", Some(Lane::Auth), None),
            ("/v1x", None, None),
            ("/V1/me", None, None),
            ("/mcp", None, None),
            ("/api/auth/x", None, None),
            ("/v1/events/ses", None, None),
            ("/v1/events/cloudformation", None, None),
            ("/v1/events/mx", None, None),
            ("/v1/events", Some(Lane::Auth), None),
            (
                "/v1/forwarding/x",
                Some(Lane::Unsubscribe),
                Some(Lane::Unsubscribe),
            ),
            ("/v1/forwarding", Some(Lane::Auth), None),
            (
                "/unsubscribe",
                Some(Lane::Unsubscribe),
                Some(Lane::Unsubscribe),
            ),
            (
                "/unsubscribe/x",
                Some(Lane::Unsubscribe),
                Some(Lane::Unsubscribe),
            ),
            ("/unsubscribes", None, None),
        ] {
            assert_eq!(failure_lane(path, &bearer), with_cred, "{path} bearer");
            assert_eq!(failure_lane(path, &empty), without_cred, "{path} bare");
        }
        assert_eq!(
            failure_lane("/v1/me", &with("authorization", "")),
            Some(Lane::Auth)
        );
        assert_eq!(failure_lane("/v1/me", &empty), None);
        for (cookie, counted) in [
            ("nightmail.session_token=a", true),
            ("__Host-nightmail.session_token=a", true),
            ("bane.session_token=a", true),
            ("__Host-bane.session_token.12=a", true),
            ("a=b; nightmail.session_token.1=a", true),
            ("a=b;nightmail.session_token=a", true),
            ("a=b;  nightmail.session_token==", true),
            ("nightmail.session_token=", false),
            ("nightmail.session_token=; a=b", false),
            ("nightmail.session_token= a", false),
            ("nightmail.session_token.=a", false),
            ("nightmail.session_token.1x=a", false),
            ("xnightmail.session_token=a", false),
            ("a=nightmail.session_token=a", false),
            ("opensend.session_token=a", false),
            ("__host-nightmail.session_token=a", false),
        ] {
            let headers = with("cookie", cookie);
            assert_eq!(
                failure_lane("/v1/me", &headers),
                counted.then_some(Lane::Auth),
                "{cookie}"
            );
        }
        assert!(Lane::Auth.counts(StatusCode::UNAUTHORIZED));
        assert!(!Lane::Auth.counts(StatusCode::BAD_REQUEST));
        assert!(!Lane::Auth.counts(StatusCode::NOT_FOUND));
        assert!(!Lane::Auth.counts(StatusCode::TOO_MANY_REQUESTS));
        assert!(Lane::Unsubscribe.counts(StatusCode::BAD_REQUEST));
        assert!(Lane::Unsubscribe.counts(StatusCode::UNAUTHORIZED));
        assert!(Lane::Unsubscribe.counts(StatusCode::NOT_FOUND));
        assert!(Lane::Unsubscribe.counts(StatusCode::UNPROCESSABLE_ENTITY));
        assert!(Lane::Unsubscribe.counts(StatusCode::TOO_MANY_REQUESTS));
        assert!(!Lane::Unsubscribe.counts(StatusCode::OK));
        assert!(!Lane::Unsubscribe.counts(StatusCode::SERVICE_UNAVAILABLE));
    }
}
