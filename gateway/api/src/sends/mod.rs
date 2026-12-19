//! Live hosted screened sends (Milestone R8a, gated by `NIGHTMAIL_RS_HOSTED_SENDS=off|shadow|on`).
//!
//! Strictly separate from `crate::admit` / `crate::send` (`NIGHTMAIL_RS_SENDS=self-hosted-simulated`)
//! and from `crate::writes` (non-send writes). The 4 submodules below are owned by disjoint Stage 2
//! workers (`overrides`, `jevf`, `sesv2`, `hosted_direct`).

pub(crate) mod hosted_direct;
pub(crate) mod jevf;
pub(crate) mod overrides;
pub(crate) mod sesv2;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::header::HeaderName;

use crate::db::Statement;

/// Private hop-stripped response header emitted to an authenticated Worker edge on accepted
/// non-held sends so Cloudflare `DispatcherShard` Durable Objects wake without waiting for the
/// 60 s cron (`api/src/adapters/origin-edge.ts` must strip it before returning to callers).
/// Format: `<accountId>:<region>:<count>:<priority>` (comma-separated if multiple partitions).
pub(crate) const DISPATCH_WAKE_HEADER: HeaderName =
    HeaderName::from_static("x-nightmail-dispatch-wake");

/// Process-local counter of in-flight outbound SESv2 requests (`api/src/screening/calls.ts outbound.ses`).
static SES_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Returns the current number of in-flight outbound SESv2 requests (observability only).
pub(crate) fn ses_in_flight() -> usize {
    SES_IN_FLIGHT.load(Ordering::Relaxed)
}

/// RAII guard tracking one in-flight outbound SESv2 request.
pub(crate) struct SesInFlightGuard(());

impl Drop for SesInFlightGuard {
    fn drop(&mut self) {
        SES_IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Increments `SES_IN_FLIGHT` until the returned guard is dropped.
#[must_use]
pub(crate) fn track_ses_in_flight() -> SesInFlightGuard {
    SES_IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
    SesInFlightGuard(())
}

/// Every statement registered by `sends/`, appended to `db::statements()` for `--check-statements`.
pub(crate) fn statements() -> Vec<&'static Statement> {
    let mut all = Vec::new();
    all.extend(overrides::statements());
    all.extend(jevf::statements());
    all.extend(sesv2::statements());
    all.extend(hosted_direct::statements());
    all
}
