//! The per-process guards of api/src/server.ts and api/src/core/http.ts guardPublicRequest. They refuse only requests this
//! server answers itself: what passes through meets the TypeScript server's own.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, COOKIE};

const REQUESTS_A_MINUTE: u32 = 6000;
const PEERS: usize = 1024;
const FAILURES_A_MINUTE: u32 = 40;
const FAILED_PEERS: usize = 4096;

/// Every request, counted by the address it came from.
#[derive(Default)]
pub struct Admission(Mutex<Counts>);

impl Admission {
    /// Counts the request; false when its address is over the limit.
    pub fn admit(&self, minute: u64, peer: &str) -> bool {
        let mut counts = lock(&self.0);
        counts.roll_over(minute);
        let known = counts.map.contains_key(peer) || counts.map.len() < PEERS;
        let bucket = if known { peer } else { "overflow" };
        let count = counts.map.entry(bucket.to_owned()).or_default();
        *count = count.saturating_add(1);
        *count <= REQUESTS_A_MINUTE
    }
}

/// Completed 401s, counted by the SHA-256 of the address they were answered to.
#[derive(Default)]
pub struct Failures(Mutex<Counts>);

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Refused,
    Counted,
    /// The map is full and does not hold this address: let through, and its failure is not counted.
    Uncounted,
}

impl Failures {
    pub fn check(&self, minute: u64, peer: &str) -> Verdict {
        let mut counts = lock(&self.0);
        counts.roll_over(minute);
        match counts.map.get(peer) {
            Some(count) if *count >= FAILURES_A_MINUTE => Verdict::Refused,
            None if counts.map.len() >= FAILED_PEERS => Verdict::Uncounted,
            _ => Verdict::Counted,
        }
    }
    /// After a 401, `minute` read when it was answered: counted in the current window.
    pub fn failed(&self, minute: u64, peer: &str) {
        let mut counts = lock(&self.0);
        counts.roll_over(minute);
        let room = counts.map.contains_key(peer) || counts.map.len() < FAILED_PEERS;
        if room {
            let count = counts.map.entry(peer.to_owned()).or_default();
            *count = FAILURES_A_MINUTE.min(*count + 1);
        }
    }
    #[cfg(test)]
    pub fn count(&self, peer: &str) -> u32 {
        lock(&self.0).map.get(peer).copied().unwrap_or_default()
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

/// Whether a 401 counts against the caller's failed requests (api/src/core/http.ts publicFailureBucket, lane `auth`).
pub fn counts_failures(path: &str, headers: &HeaderMap) -> bool {
    let api = path == "/v1" || path.starts_with("/v1/");
    let other_lane = path.starts_with("/v1/forwarding/")
        || path == "/v1/events/ses"
        || path == "/v1/events/cloudformation";
    api && !other_lane && (headers.contains_key(AUTHORIZATION) || has_session_cookie(headers))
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
    fn peers_past_1024_share_one_bucket() {
        let admission = Admission::default();
        for peer in 0..1024 {
            assert!(admission.admit(7, &peer.to_string()));
        }
        for n in 0..6000 {
            assert!(admission.admit(7, &format!("new {n}")));
        }
        assert!(!admission.admit(7, "another"));
        assert!(admission.admit(7, "1023"));
        assert!(admission.admit(8, "another"));
    }

    #[test]
    fn forty_failures_refuse_the_rest_of_the_minute() {
        let failures = Failures::default();
        for n in 0..40 {
            assert_eq!(failures.check(7, "a"), Verdict::Counted);
            assert_eq!(failures.count("a"), n, "a check alone counts nothing");
            failures.failed(7, "a");
        }
        assert_eq!(failures.check(7, "a"), Verdict::Refused);
        assert_eq!(failures.check(7, "b"), Verdict::Counted);
        failures.failed(7, "a");
        assert_eq!(failures.count("a"), 40);
        assert_eq!(failures.check(8, "a"), Verdict::Counted);
        assert_eq!(failures.count("a"), 0);
    }

    #[test]
    fn an_older_minute_neither_clears_the_window_nor_moves_it_back() {
        let failures = Failures::default();
        for _ in 0..40 {
            failures.failed(8, "a");
        }
        assert_eq!(
            failures.check(7, "a"),
            Verdict::Refused,
            "minute 8's failures still count"
        );
        failures.failed(7, "b");
        assert_eq!(
            (failures.count("a"), failures.count("b")),
            (40, 1),
            "counted in minute 8's window"
        );
        assert_eq!(lock(&failures.0).minute, 8);
        // A later minute still starts afresh.
        assert_eq!(failures.check(9, "a"), Verdict::Counted);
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
        failures.check(7, "a");
        failures.failed(8, "a");
        assert_eq!(failures.count("a"), 1);
        assert_eq!(lock(&failures.0).minute, 8);
    }

    #[test]
    fn a_full_map_lets_unknown_peers_through_uncounted() {
        let failures = Failures::default();
        failures.check(7, "0");
        for peer in 0..4096 {
            failures.failed(7, &peer.to_string());
        }
        assert_eq!(failures.check(7, "new"), Verdict::Uncounted);
        failures.failed(7, "new");
        assert_eq!(failures.count("new"), 0);
        assert_eq!(failures.check(7, "4095"), Verdict::Counted);
        failures.failed(7, "4095");
        assert_eq!(failures.count("4095"), 2);
        assert_eq!(failures.check(8, "new"), Verdict::Counted);
    }

    #[test]
    fn only_credentialed_api_requests_count() {
        let with = |name: &'static str, value: &'static str| {
            HeaderMap::from_iter([(name.parse().unwrap(), HeaderValue::from_static(value))])
        };
        let bearer = with("authorization", "Bearer x");
        for (path, counted) in [
            ("/v1", true),
            ("/v1/", true),
            ("/v1/me", true),
            ("/v1/emails/em_x", true),
            ("/v1x", false),
            ("/V1/me", false),
            ("/mcp", false),
            ("/api/auth/x", false),
            ("/v1/events/ses", false),
            ("/v1/events/cloudformation", false),
            ("/v1/events", true),
            ("/v1/forwarding/x", false),
            ("/v1/forwarding", true),
            ("/unsubscribe/x", false),
        ] {
            assert_eq!(counts_failures(path, &bearer), counted, "{path}");
        }
        assert!(counts_failures("/v1/me", &with("authorization", "")));
        assert!(!counts_failures("/v1/me", &HeaderMap::new()));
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
            assert_eq!(counts_failures("/v1/me", &headers), counted, "{cookie}");
        }
    }
}
