//! Live hosted screened sends:
//! - R8a (`hosted_direct`, `jevf`, `overrides`, `sesv2`): gated by `NIGHTMAIL_RS_HOSTED_SENDS=off|shadow|on`.
//! - R8b (`campaigns_launch`, `campaign_test`, `mailbox_core`, `endpoints_threads`): gated by
//!   `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED=on` (requires `NIGHTMAIL_RS_HOSTED_SENDS=on`).
//!
//! Strictly separate from `crate::admit` / `crate::send` (`NIGHTMAIL_RS_SENDS=self-hosted-simulated`)
//! and from `crate::writes` (non-send writes).

pub(crate) mod campaign_test;
pub(crate) mod campaigns_launch;
pub(crate) mod endpoints_threads;
pub(crate) mod hosted_direct;
pub(crate) mod jevf;
pub(crate) mod mailbox_core;
pub(crate) mod overrides;
pub(crate) mod screen_pool;
pub(crate) mod sesv2;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::StatusCode;
use axum::http::header::HeaderName;

use crate::config::Owned;
use crate::db::{Database, Statement};
use crate::emails::Outcome;
use crate::reads::{self, SharedState};
use crate::routes::Answering;
use crate::writes::{self, AuditMeta};

/// Private hop-stripped response header emitted to an authenticated Worker edge on accepted
/// non-held sends so Cloudflare `DispatcherShard` Durable Objects wake without waiting for the
/// 60 s cron (`api/src/adapters/origin-edge.ts` must strip it before returning to callers).
/// Format: `<accountId>:<region>:<count>:<priority>` (comma-separated if multiple partitions).
pub(crate) const DISPATCH_WAKE_HEADER: HeaderName =
    HeaderName::from_static("x-nightmail-dispatch-wake");

/// Private hop-stripped response header emitted to an authenticated Worker edge on accepted
/// extended sends that enqueue background jobs (`campaign.run`, `mail.archiveSent`, webhooks;
/// `api/src/adapters/origin-edge.ts` must strip it before returning to callers).
pub(crate) const JOB_WAKE_HEADER: HeaderName = HeaderName::from_static("x-nightmail-job-wake");

/// Maximum JSON request body accepted for `POST /v1/campaigns/{id}/test` (accommodates up to the
/// 64 KiB `data` object plus envelope overhead).
pub(crate) const CAMPAIGN_TEST_MAX_BODY: usize = 131_072;

const ANS_SEND_CAMPAIGN: Answering = Answering {
    route: "/v1/campaigns/:id/send",
    method: "POST",
    health: "POST /v1/campaigns/:id/send",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};
const ANS_SCHEDULE_CAMPAIGN: Answering = Answering {
    route: "/v1/campaigns/:id/schedule",
    method: "POST",
    health: "POST /v1/campaigns/:id/schedule",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};
const ANS_TEST_CAMPAIGN: Answering = Answering {
    route: "/v1/campaigns/:id/test",
    method: "POST",
    health: "POST /v1/campaigns/:id/test",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};
const ANS_SEND_ENDPOINT_VERIFICATION: Answering = Answering {
    route: "/v1/endpoints/:name/verification",
    method: "POST",
    health: "POST /v1/endpoints/:name/verification",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};
const ANS_CREATE_INBOUND_THREAD: Answering = Answering {
    route: "/v1/inbound/threads",
    method: "POST",
    health: "POST /v1/inbound/threads",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};
const ANS_REPLY_INBOUND_THREAD: Answering = Answering {
    route: "/v1/inbound/threads/:threadId/reply",
    method: "POST",
    health: "POST /v1/inbound/threads/:threadId/reply",
    success: StatusCode::ACCEPTED,
    timing: "admit-db",
};

/// Matched R8b extended hosted-send route (`POST` only, no query string).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExtendedTarget {
    SendCampaign(String),
    ScheduleCampaign(String),
    TestCampaign(String),
    SendEndpointVerification(String),
    CreateInboundThread,
    ReplyToInboundThread(String),
}

impl ExtendedTarget {
    pub(crate) fn supported_by(&self, settings: &Owned) -> bool {
        let Some(hs) = settings.hosted_send.as_ref() else {
            return false;
        };
        if !settings.hosted_sends.is_on()
            || !settings.hosted_sends_extended
            || !settings.multi_tenant
            || settings.live_enabled != Some(true)
            || settings.aws_credentials.is_none()
            || settings.public_url.is_none()
        {
            return false;
        }
        match self {
            // Tuned ramp lines (`NIGHTMAIL_RAMP`) are not parsed in Rust yet; defer uncharged.
            Self::SendCampaign(_) | Self::ScheduleCampaign(_) => !hs.has_ramp_lines,
            Self::SendEndpointVerification(_) => settings.webhook_keys.is_some(),
            Self::TestCampaign(_) | Self::CreateInboundThread | Self::ReplyToInboundThread(_) => {
                true
            }
        }
    }

    pub(crate) fn max_body(&self) -> usize {
        match self {
            Self::TestCampaign(_) => CAMPAIGN_TEST_MAX_BODY,
            _ => writes::MAX_BODY,
        }
    }

    /// `sendEndpointVerification` does not accept `Idempotency-Key` (`api/src/webhooks/endpoints.ts:637`).
    pub(crate) fn supports_idempotency(&self) -> bool {
        !matches!(self, Self::SendEndpointVerification(_))
    }

    pub(crate) fn answering(&self) -> &'static Answering {
        match self {
            Self::SendCampaign(_) => &ANS_SEND_CAMPAIGN,
            Self::ScheduleCampaign(_) => &ANS_SCHEDULE_CAMPAIGN,
            Self::TestCampaign(_) => &ANS_TEST_CAMPAIGN,
            Self::SendEndpointVerification(_) => &ANS_SEND_ENDPOINT_VERIFICATION,
            Self::CreateInboundThread => &ANS_CREATE_INBOUND_THREAD,
            Self::ReplyToInboundThread(_) => &ANS_REPLY_INBOUND_THREAD,
        }
    }
}

/// Matches the 6 extended hosted-send `POST` paths (caller enforces `Method::POST` and empty query).
pub(crate) fn match_extended(path: &str) -> Option<ExtendedTarget> {
    let rest = path.strip_prefix("/v1/")?;
    let segs: Vec<&str> = rest.split('/').collect();
    match segs.as_slice() {
        ["campaigns", id, "send"] if reads::plain_id(id, 120) => {
            Some(ExtendedTarget::SendCampaign((*id).to_owned()))
        }
        ["campaigns", id, "schedule"] if reads::plain_id(id, 120) => {
            Some(ExtendedTarget::ScheduleCampaign((*id).to_owned()))
        }
        ["campaigns", id, "test"] if reads::plain_id(id, 120) => {
            Some(ExtendedTarget::TestCampaign((*id).to_owned()))
        }
        ["endpoints", name, "verification"] if writes::is_routing_key(name) => {
            Some(ExtendedTarget::SendEndpointVerification((*name).to_owned()))
        }
        ["inbound", "threads"] => Some(ExtendedTarget::CreateInboundThread),
        ["inbound", "threads", thread_id, "reply"] if reads::plain_id(thread_id, 120) => Some(
            ExtendedTarget::ReplyToInboundThread((*thread_id).to_owned()),
        ),
        _ => None,
    }
}

/// Opaque validated extended hosted-send request returned by [`prepare_extended`].
#[derive(Debug)]
pub(crate) enum PreparedExtended {
    CampaignLaunch(campaigns_launch::Prepared),
    CampaignTest(campaign_test::Prepared),
    EndpointOrThread(endpoints_threads::Prepared),
}

/// Outcome returned to `routes.rs::send_extended`.
pub(crate) enum ExtendedSent {
    /// Disabled gate, unsupported request shape, restricted key (sender-bound / approval-backed /
    /// inbox key), BYO connection, built-in domain, or unported HTML helper: nothing was charged,
    /// claimed, or written. Caller passes through with the buffered bytes.
    Unowned,
    /// Request was answered natively (202 receipt/view or refusal).
    Answered {
        outcome: Box<Outcome>,
        /// `<accountId>:<region>` keys for best-effort `pg_notify('bane_priority', ...)`.
        wake_keys: Vec<String>,
        /// Optional `x-nightmail-dispatch-wake` header value emitted only to an authenticated edge
        /// on 202 responses (`<accountId>:<region>:<count>:<priority>`, comma-separated).
        wake_header: Option<String>,
        /// Background job wake count for `x-nightmail-job-wake` (emitted only to an authenticated
        /// edge on 202 responses when `> 0`; e.g. `12` for campaign launch).
        job_wake: u32,
    },
}

/// Parses and validates an extended hosted-send body before any DB access or admission-guard check.
pub(crate) fn prepare_extended(
    target: ExtendedTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<PreparedExtended> {
    if !target.supported_by(settings) {
        return None;
    }
    match target {
        ExtendedTarget::SendCampaign(id) => campaigns_launch::prepare(
            campaigns_launch::Kind::Send,
            id,
            body,
            idempotency_key,
            settings,
        )
        .map(PreparedExtended::CampaignLaunch),
        ExtendedTarget::ScheduleCampaign(id) => campaigns_launch::prepare(
            campaigns_launch::Kind::Schedule,
            id,
            body,
            idempotency_key,
            settings,
        )
        .map(PreparedExtended::CampaignLaunch),
        ExtendedTarget::TestCampaign(id) => {
            campaign_test::prepare(id, body, idempotency_key, settings)
                .map(PreparedExtended::CampaignTest)
        }
        ExtendedTarget::SendEndpointVerification(name) => endpoints_threads::prepare(
            endpoints_threads::Kind::SendEndpointVerification(name),
            body,
            None,
            settings,
        )
        .map(PreparedExtended::EndpointOrThread),
        ExtendedTarget::CreateInboundThread => endpoints_threads::prepare(
            endpoints_threads::Kind::CreateInboundThread,
            body,
            idempotency_key,
            settings,
        )
        .map(PreparedExtended::EndpointOrThread),
        ExtendedTarget::ReplyToInboundThread(thread_id) => endpoints_threads::prepare(
            endpoints_threads::Kind::ReplyToInboundThread(thread_id),
            body,
            idempotency_key,
            settings,
        )
        .map(PreparedExtended::EndpointOrThread),
    }
}

/// Executes a validated extended hosted-send request. Returns [`ExtendedSent::Unowned`] uncharged
/// whenever `NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED` is off or a pre-charge gate excludes the request.
pub(crate) async fn execute_extended(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    path: &str,
    prepared: PreparedExtended,
    audit: &AuditMeta,
) -> ExtendedSent {
    if !settings.hosted_sends.is_on() || !settings.hosted_sends_extended {
        return ExtendedSent::Unowned;
    }
    match prepared {
        PreparedExtended::CampaignLaunch(p) => {
            campaigns_launch::execute(db, settings, shared, key_hash, path, p, audit).await
        }
        PreparedExtended::CampaignTest(p) => {
            campaign_test::execute(db, settings, shared, key_hash, path, p, audit.request_id).await
        }
        PreparedExtended::EndpointOrThread(p) => {
            endpoints_threads::execute(db, settings, shared, key_hash, path, p, audit.request_id)
                .await
        }
    }
}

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
    all.extend(campaigns_launch::statements());
    all.extend(campaign_test::statements());
    all.extend(mailbox_core::statements());
    all.extend(endpoints_threads::statements());
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn hosted_settings(extra: &[(&str, &str)]) -> Owned {
        let mut vars: Vec<(&str, &str)> = vec![
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:9"),
            ("DATABASE_URL", "postgres://api@127.0.0.1:5432/nightmail"),
            ("MULTI_TENANT", "true"),
            ("ENABLE_LIVE_SES", "true"),
            ("PUBLIC_URL", "https://nightmail.dev"),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            ("JEVF_API_KEY", "jevf-secret-primary-123"),
            ("NIGHTMAIL_RS_HOSTED_SENDS", "on"),
            ("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "on"),
        ];
        vars.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
        vars.extend_from_slice(extra);
        Config::load(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).into())
        })
        .unwrap()
        .owned
        .unwrap()
    }

    #[test]
    fn match_extended_covers_six_routes_and_rejects_malformed_segments() {
        assert_eq!(
            match_extended("/v1/campaigns/cmp_1/send"),
            Some(ExtendedTarget::SendCampaign("cmp_1".into()))
        );
        assert_eq!(
            match_extended("/v1/campaigns/cmp_1/schedule"),
            Some(ExtendedTarget::ScheduleCampaign("cmp_1".into()))
        );
        assert_eq!(
            match_extended("/v1/campaigns/cmp_1/test"),
            Some(ExtendedTarget::TestCampaign("cmp_1".into()))
        );
        assert_eq!(
            match_extended("/v1/endpoints/ops-alert/verification"),
            Some(ExtendedTarget::SendEndpointVerification("ops-alert".into()))
        );
        assert_eq!(
            match_extended("/v1/inbound/threads"),
            Some(ExtendedTarget::CreateInboundThread)
        );
        assert_eq!(
            match_extended("/v1/inbound/threads/thr_1/reply"),
            Some(ExtendedTarget::ReplyToInboundThread("thr_1".into()))
        );

        for bad in [
            "/v1/emails/send",
            "/v1/campaigns//send",
            "/v1/campaigns/cmp_1/cancel",
            "/v1/endpoints/Bad_Name/verification",
            "/v1/endpoints/-bad/verification",
            "/v1/endpoints/ops/test",
            "/v1/inbound/threads/",
            "/v1/inbound/threads/thr_1",
            "/v1/inbound/threads/thr_1/reply/extra",
        ] {
            assert_eq!(match_extended(bad), None, "{bad}");
        }

        assert!(ExtendedTarget::SendCampaign("c".into()).supports_idempotency());
        assert!(ExtendedTarget::ScheduleCampaign("c".into()).supports_idempotency());
        assert!(ExtendedTarget::TestCampaign("c".into()).supports_idempotency());
        assert!(!ExtendedTarget::SendEndpointVerification("e".into()).supports_idempotency());
        assert!(ExtendedTarget::CreateInboundThread.supports_idempotency());
        assert!(ExtendedTarget::ReplyToInboundThread("t".into()).supports_idempotency());
        assert_eq!(
            ExtendedTarget::TestCampaign("c".into()).max_body(),
            CAMPAIGN_TEST_MAX_BODY
        );
        assert_eq!(
            ExtendedTarget::SendCampaign("c".into()).max_body(),
            writes::MAX_BODY
        );
    }

    #[test]
    fn supported_by_enforces_flag_ramp_lines_and_webhook_keys() {
        let off = hosted_settings(&[("NIGHTMAIL_RS_HOSTED_SENDS_EXTENDED", "off")]);
        assert!(!ExtendedTarget::CreateInboundThread.supported_by(&off));
        assert!(!ExtendedTarget::SendCampaign("c".into()).supported_by(&off));

        let on = hosted_settings(&[]);
        assert!(ExtendedTarget::SendCampaign("c".into()).supported_by(&on));
        assert!(ExtendedTarget::ScheduleCampaign("c".into()).supported_by(&on));
        assert!(ExtendedTarget::TestCampaign("c".into()).supported_by(&on));
        assert!(ExtendedTarget::CreateInboundThread.supported_by(&on));
        assert!(ExtendedTarget::ReplyToInboundThread("t".into()).supported_by(&on));
        // Endpoint verification needs NIGHTMAIL_ROOT_SECRET to decrypt encrypted_target.
        assert!(!ExtendedTarget::SendEndpointVerification("e".into()).supported_by(&on));

        let with_root = hosted_settings(&[(
            "NIGHTMAIL_ROOT_SECRET",
            "0123456789abcdef0123456789abcdef0123456789abcdef",
        )]);
        assert!(ExtendedTarget::SendEndpointVerification("e".into()).supported_by(&with_root));

        let with_ramp = hosted_settings(&[("NIGHTMAIL_RAMP", "{}")]);
        assert!(!ExtendedTarget::SendCampaign("c".into()).supported_by(&with_ramp));
        assert!(!ExtendedTarget::ScheduleCampaign("c".into()).supported_by(&with_ramp));
        assert!(ExtendedTarget::TestCampaign("c".into()).supported_by(&with_ramp));
    }
}
