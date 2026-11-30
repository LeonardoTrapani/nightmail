//! api/src/sending/admission.ts refusal, for every code it answers: the exact status, message, field, details, resetAt,
//! Retry-After and whether it is retryable (gateway/api/fixtures/hosted/refusals.json has TypeScript's own answers). The
//! codes the self-hosted mode reaches, and one TypeScript does not know, are admit.rs's. A refusal whose facts are not
//! what send_admission writes is a 500, written down: nothing was admitted. An allowing decision whose connection is
//! missing or of a kind not known is a 500 too (hosted.rs Route::of), where TypeScript would admit it unscreened: stricter
//! on purpose, not to be made TypeScript's without a decision (PARITY.md).

use axum::http::StatusCode;
use serde_json::{Map, Value, json};

use super::settings::Settings;
use crate::admit::{self, Note, TYPESCRIPT_REFUSALS, plain_code, truthy};
use crate::clock;
use crate::respond::{Details, Failure, Keys, Later, Member};

/// The codes admit.rs refusal answers for the self-hosted mode, the same here.
const SHARED: [&str; 5] = [
    "REGION_SETTINGS_NOT_INITIALIZED",
    "PENDING_EMAIL_LIMIT_EXCEEDED",
    "REGION_NOT_CONFIGURED",
    "SENDER_DOMAIN_FORBIDDEN",
    "ENCODED_MESSAGE_TOO_LARGE",
];

/// A refusal's answer.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub failure: Failure,
    /// A line to write: something TypeScript does not say, or this could not read.
    pub note: Option<Note>,
    /// Refused at the daily limit: app.ts onError tells the workspace and the operators (limitReachedFor).
    pub daily_limit: bool,
}

/// The answer to a decision that refused. `too_large` is the screen's own measured refusal, when the mail is over.
pub(crate) fn refusal(
    decision: &Map<String, Value>,
    settings: &Settings,
    too_large: Option<Failure>,
) -> Refusal {
    let answer = |failure, note| Refusal {
        failure,
        note,
        daily_limit: false,
    };
    let code = decision
        .get("code")
        .and_then(Value::as_str)
        .filter(|code| TYPESCRIPT_REFUSALS.contains(code) && !SHARED.contains(code));
    let Some(code) = code else {
        // Shared, or a code TypeScript does not know: its own answer for that (admission.ts:173).
        let (failure, note) = admit::refusal(decision, false, 1);
        return answer(failure, note);
    };
    let failure = match code {
        // The error TypeScript kept for the mail, as measured.
        "CONTENT_TOO_LARGE_TO_SCREEN" => too_large,
        _ => rendered(code, decision, settings),
    };
    match failure {
        Some(failure) => Refusal {
            failure,
            note: None,
            // admission.ts admitted: at the daily limit only, not the marketing hour's.
            daily_limit: code == "SEND_LIMIT_REACHED"
                && decision.get("window").and_then(Value::as_str) != Some("hour"),
        },
        None => answer(
            Failure::internal(),
            Some((
                "ADMISSION_REFUSAL_UNREADABLE",
                Some(code.to_owned()).filter(|code| plain_code(code)),
            )),
        ),
    }
}

/// The codes answered here; None when a fact the message or the status needs is not what send_admission writes.
fn rendered(code: &str, d: &Map<String, Value>, settings: &Settings) -> Option<Failure> {
    let known = |status: u16, code: &'static str, message: String| {
        StatusCode::from_u16(status)
            .ok()
            .map(|status| Failure::known(status, code, message))
    };
    let field = |failure: Option<Failure>, field: &'static str| {
        failure.map(|failure| Failure {
            field: Some(field),
            ..failure
        })
    };
    let retryable = |failure: Option<Failure>| {
        failure.map(|failure| Failure {
            retryable: true,
            ..failure
        })
    };
    let host = || match d.get("host") {
        None | Some(Value::Null) => Some("This workspace’s built-in domain".to_owned()),
        Some(Value::String(host)) => Some(host.clone()),
        Some(_) => None,
    };
    match code {
        // billing/gate.ts balanceExhausted
        "BALANCE_EXHAUSTED" => {
            let billing = d.get("billing")?.as_object()?;
            let (required, available) = (
                usd(micro_cents(billing.get("requiredUc")?)?),
                usd(micro_cents(billing.get("availableUc")?)?),
            );
            retryable(known(
                402,
                "BALANCE_EXHAUSTED",
                format!(
                    "Sending is paused: this workspace's Nightmail balance is empty. Add credit at {}/settings#billing. Required {required}, available {available}.",
                    settings.public_url
                ),
            ))
        }
        "HOSTED_SENDING_PAUSED" => known(
            409,
            "HOSTED_SENDING_PAUSED",
            optional(d.get("reason"))?
                .unwrap_or("Hosted sending is paused for this workspace.")
                .to_owned(),
        ),
        // hosted-sending.ts marketingHeld
        "MARKETING_HELD" => known(
            409,
            "MARKETING_HELD",
            match optional(d.get("reason"))?.filter(|reason| !reason.is_empty()) {
                Some(reason) => format!(
                    "{reason} Remove the addresses that bounced; Nightmail reviews the hold."
                ),
                None => "Marketing from this workspace is held while its sending standing is restricted: bounces or complaints crossed a published line (see GET /v1/sender-score). Transactional mail still sends. Fix the list, then release it from the dashboard or ask for a review.".to_owned(),
            },
        ),
        "SEND_LIMIT_REACHED" => send_limit(d),
        "PLATFORM_SENDER_REFUSED" => field(
            known(
                403,
                "PLATFORM_SENDER_REFUSED",
                "Only the workspace configured to own Nightmail’s own domain sends from it, and never from Nightmail’s platform hosts.".to_owned(),
            ),
            "from",
        ),
        // domains/claims.ts unverifiedSender
        "SENDER_DOMAIN_NOT_VERIFIED" => field(
            known(
                403,
                "SENDER_DOMAIN_NOT_VERIFIED",
                "The from address must use a domain verified in this workspace and region, or a subdomain of one. Add the domain with POST /v1/domains, publish its DNS records, and send once GET /v1/domains/{id} reports sending: \"verified\".".to_owned(),
            ),
            "from",
        ),
        "SENDER_REGION_MISMATCH" => field(
            known(
                422,
                "SENDER_REGION_MISMATCH",
                "The requested region does not match this sender domain.".to_owned(),
            ),
            "region",
        ),
        "CONNECTION_REQUIRED" => known(
            409,
            "CONNECTION_REQUIRED",
            if truthy(d.get("regional")) {
                "The sending connection is not ready in the bound region."
            } else {
                "Set up a sending connection for this workspace and region."
            }
            .to_owned(),
        ),
        "TRUSTED_POOL_DISABLED" => known(
            409,
            "TRUSTED_POOL_DISABLED",
            "New trusted-pool admissions are disabled.".to_owned(),
        ),
        "TENANT_NOT_READY" => retryable(known(
            409,
            "TENANT_NOT_READY",
            if truthy(d.get("failed")) {
                "Hosted sending setup failed and is being retried. Check the connection status before sending again."
            } else {
                "Hosted sending is still being set up for this workspace. Retry shortly."
            }
            .to_owned(),
        )),
        "BULK_DMARC_REQUIRED" => field(
            known(
                409,
                "BULK_DMARC_REQUIRED",
                format!(
                    "Hosted bulk sending requires a valid DMARC policy and aligned DKIM or SPF. Add or recheck the exact From domain {}.",
                    d.get("host")?.as_str()?
                ),
            ),
            "from",
        ),
        "SES_SETUP_REQUIRED" => field(
            known(
                409,
                "SES_SETUP_REQUIRED",
                "Run discovery and complete provisioning for this region before live sending."
                    .to_owned(),
            ),
            "region",
        ),
        // domains/builtin-domain.ts builtinRefusal: a sender under a built-in domain whose parent is not the configured one.
        "BUILTIN_DOMAIN_UNSUPPORTED" => {
            // builtin-limits.ts BUILTIN_UNSUPPORTED_WORDS; send_admission names one field.
            let (unsupported, words) = match d.get("field")?.as_str()? {
                "from" => ("from", "a subdomain of it as From"),
                "replyTo" => ("replyTo", "a Reply-To elsewhere"),
                "headers" => ("headers", "custom headers"),
                "attachments" => ("attachments", "attachments"),
                "template" => ("template", "a stored template"),
                "scheduledAt" => ("scheduledAt", "scheduling"),
                "kind" => ("kind", "kind: marketing"),
                "campaign" => ("campaign", "a campaign"),
                _ => return None,
            };
            let named = match unsupported {
                "campaign" => "from",
                field => field,
            };
            let mut failure = field(
                known(
                    422,
                    "BUILTIN_DOMAIN_UNSUPPORTED",
                    format!(
                        "{} can’t send this email: it uses {words}. {}",
                        host()?,
                        builtin_limits(settings)?
                    ),
                ),
                named,
            )?;
            failure.details = Some(Box::new(Details::Json(
                json!([{ "unsupported": [unsupported] }]),
            )));
            Some(failure)
        }
        // Without the recipients assertBuiltinRecipients names: send_admission's backstop knows none.
        "BUILTIN_DOMAIN_RECIPIENT" => {
            let mut failure = field(
                known(
                    422,
                    "BUILTIN_DOMAIN_RECIPIENT",
                    format!(
                        "{} is a built-in domain: for now it sends only to members of this workspace, at their own sign-in addresses. To send or reply to anyone else, add your own domain: POST /v1/domains with {{\"name\":\"yourdomain.com\"}} (or Domains → Add domain in the dashboard), publish the DNS records it returns, then send from an address at it once it verifies. Trying again won’t change this.",
                        host()?
                    ),
                ),
                "to",
            )?;
            let next = Keys(vec![
                ("operationId", text("createDomain")),
                ("method", text("POST")),
                ("path", text("/v1/domains")),
            ]);
            failure.details = Some(Box::new(Details::Ordered(vec![Keys(vec![
                ("sendsTo", text("workspaceMembers")),
                ("nextStep", Member::Object(next)),
            ])])));
            Some(failure)
        }
        "BUILTIN_DOMAIN_LIMIT" => {
            let (day, minute) = builtin_caps(settings)?;
            let which = if d.get("window").and_then(Value::as_str) == Some("minute") {
                "minute’s"
            } else {
                "day’s"
            };
            let reset = match optional(d.get("resetAt"))? {
                None | Some("") => None,
                Some(at) => Some(reset_at(at)?),
            };
            let again = reset.as_ref().map_or(String::new(), |reset| {
                format!(" Try again after {}, or", reset.0)
            });
            let message = format!(
                "{} sends to at most {} recipients a minute and {} in 24 hours; this {which} are used.{again} verify a domain of your own to send more.",
                host()?,
                count(minute),
                count(day)
            );
            retryable(known(429, "BUILTIN_DOMAIN_LIMIT", message)).map(|failure| Failure {
                details: reset.map(at),
                ..failure
            })
        }
        "OWN_DOMAIN_VERIFIED" => {
            let own = d.get("host")?.as_str()?;
            let builtin = optional(d.get("builtin"))?.unwrap_or("the built-in domain");
            let mut failure = field(
                known(
                    409,
                    "OWN_DOMAIN_VERIFIED",
                    format!(
                        "Send from your own domain now: {own} is verified, so {builtin} no longer sends; it still receives. Use an address at {own} as From."
                    ),
                ),
                "from",
            )?;
            failure.details = (!own.is_empty())
                .then(|| Box::new(Details::Json(json!([{ "verifiedDomains": [own] }]))));
            Some(failure)
        }
        "BUILTIN_DOMAIN_REVOKED" => field(
            known(
                403,
                "BUILTIN_DOMAIN_REVOKED",
                format!(
                    "{} was turned off by Nightmail. Verify a domain of your own to send.",
                    host()?
                ),
            ),
            "from",
        ),
        "BUILTIN_DOMAIN_UNAVAILABLE" => retryable(field(
            known(
                409,
                "BUILTIN_DOMAIN_UNAVAILABLE",
                format!(
                    "Sending from {} is unavailable right now. Verify a domain of your own to send.",
                    host()?
                ),
            ),
            "from",
        )),
        "RAMP_LIMIT_REACHED" => ramp_limit(d),
        "RAMP_PAUSED" => {
            let (campaign, pause) = (d.get("campaignId")?.as_str()?, d.get("pauseCode")?.as_str()?);
            let mut failure = known(
                409,
                "RAMP_PAUSED",
                format!(
                    "Marketing from this workspace is paused: campaign {campaign} was paused automatically ({pause}). Review that campaign and resume it first, or cancel it. Transactional mail still sends."
                ),
            )?;
            failure.details = Some(Box::new(Details::Json(
                json!([{ "campaignId": campaign, "pauseCode": pause }]),
            )));
            Some(failure)
        }
        "INVALID_SCHEDULE" => field(
            known(
                422,
                "INVALID_SCHEDULE",
                format!(
                    "Schedule between now and {} days from now.",
                    limit(settings, &["schedule", "horizonSeconds"])? / 86_400
                ),
            ),
            "scheduledAt",
        ),
        "SCHEDULED_EMAIL_LIMIT_EXCEEDED" => retryable(field(
            known(
                429,
                "SCHEDULED_EMAIL_LIMIT_EXCEEDED",
                format!(
                    "This workspace already has {} scheduled emails waiting. Cancel some or wait for them to send.",
                    count(d.get("cap")?.as_i64()?)
                ),
            ),
            "scheduledAt",
        )),
        "DUPLICATE_ATTACHMENT" => known(
            422,
            "DUPLICATE_ATTACHMENT",
            "An attachment can appear only once per message.".to_owned(),
        ),
        "ATTACHMENT_NOT_FOUND" => known(
            404,
            "ATTACHMENT_NOT_FOUND",
            "One or more attachments were not found in this workspace.".to_owned(),
        ),
        "ATTACHMENT_LIMIT_EXCEEDED" => known(
            413,
            "ATTACHMENT_LIMIT_EXCEEDED",
            format!(
                "Combined attachments may not exceed {} MiB of decoded data.",
                limit(settings, &["attachmentBytes"])? / 1024 / 1024
            ),
        ),
        "DUPLICATE_CONTENT_ID" => known(
            422,
            "DUPLICATE_CONTENT_ID",
            "Inline content IDs must be unique.".to_owned(),
        ),
        "ATTACHMENT_METADATA_INVALID" => field(
            known(
                422,
                "ATTACHMENT_METADATA_INVALID",
                format!(
                    "SES attachment content IDs and MIME types must fit in {} printable ASCII characters.",
                    limit(settings, &["mimeFieldChars"])?
                ),
            ),
            "attachments",
        ),
        "HOSTED_AUTO_PAUSE_REQUIRED" => field(
            known(
                422,
                "HOSTED_AUTO_PAUSE_REQUIRED",
                "Automatic bounce and complaint pauses cannot be disabled on Hosted shared sending."
                    .to_owned(),
            ),
            "autoPause",
        ),
        "CAMPAIGN_PENDING_LIMIT_EXCEEDED" => retryable(known(
            429,
            "CAMPAIGN_PENDING_LIMIT_EXCEEDED",
            format!(
                "Campaigns may reserve {} outstanding recipients per sender key and {} per workspace. Wait for dispatch or cancel an active campaign.",
                count(limit(settings, &["campaignPendingKey"])?),
                count(limit(settings, &["campaignPendingWorkspace"])?)
            ),
        )),
        "SENDER_BINDING_CHANGED" => known(
            409,
            "SENDER_BINDING_CHANGED",
            "The reviewed sending binding is no longer ready.".to_owned(),
        ),
        "NOT_FOUND" => known(404, "NOT_FOUND", "Campaign was not found.".to_owned()),
        "CAMPAIGN_ARCHIVED" => known(
            409,
            "CAMPAIGN_ARCHIVED",
            "Restore this campaign before sending a test.".to_owned(),
        ),
        "CAMPAIGN_LOCKED" => retryable(known(
            409,
            "CAMPAIGN_LOCKED",
            "The campaign changed while it was being sent; fetch it and try again.".to_owned(),
        )),
        // The one error TypeScript keeps for a mail like these (mime.ts sesHeaders).
        "INVALID_CONTENT" => field(
            known(
                422,
                "TOO_MANY_HEADERS",
                "SES accepts at most 15 message headers including unsubscribe and threading headers."
                    .to_owned(),
            ),
            "headers",
        ),
        _ => None,
    }
}

fn text(value: &str) -> Member {
    Member::Value(value.into())
}

/// A whole number of the policy's limits.
fn limit(settings: &Settings, path: &[&str]) -> Option<i64> {
    let limits = settings.policy.get("limits")?;
    path.iter()
        .try_fold(limits, |at, name| at.get(name))?
        .as_i64()
}

/// RAMP_LIMIT_REACHED: now, or a send scheduled for later.
fn ramp_limit(d: &Map<String, Value>) -> Option<Failure> {
    let whole = |name: &str| d.get(name)?.as_i64();
    let (opens, _) = reset_at(d.get("resetAt")?.as_str()?)?;
    let cap = whole("cap")?;
    // Missing or null as TypeScript reads it (0); anything else that is not a whole number is not send_admission's.
    let or_none = |name: &str| match d.get(name) {
        None | Some(Value::Null) => Some(0),
        Some(value) => value.as_i64(),
    };
    let fits = or_none("fits")?;
    let asked = or_none("marketing")?;
    let ramping = format!(
        "still ramping up (step {} of {})",
        whole("step")?,
        whole("steps")?
    );
    let campaign = "For a large list, send a campaign instead: campaigns are paced automatically.";
    let scheduled = truthy(d.get("scheduled"));
    let message = if !scheduled {
        let room = if fits != 0 {
            format!("{} more fit", count(fits))
        } else {
            "no more fit".to_owned()
        };
        let request = if asked > fits {
            format!("; this request has {}", count(asked))
        } else {
            String::new()
        };
        format!(
            "This workspace is {ramping}: it can send {} marketing recipients an hour right now, and {room} this hour{request}. More room opens at {} UTC. {campaign}",
            count(cap),
            opens.get(11..16)?
        )
    } else if asked > cap {
        format!(
            "This workspace is {ramping}: it can send {} marketing recipients an hour, so a send of {} can't be scheduled while it ramps. {campaign}",
            count(cap),
            count(asked)
        )
    } else {
        format!(
            "This workspace already has as much marketing scheduled as it can send in a day while it is {ramping}: {} recipients in 24 hours, and {} are scheduled within a day of this send. {campaign}",
            count(whole("budget")?),
            count(whole("backlog")?)
        )
    };
    // As JSON.stringify writes the decision's own: nothing for a missing one, null for null.
    let own = |key: &'static str, name: &str| match d.get(name) {
        None => Some(None),
        Some(value) if value.is_null() || value.as_i64().is_some() => {
            Some(Some((key, Member::Value(value.clone()))))
        }
        Some(_) => None,
    };
    let mut details = Vec::new();
    details.extend(own("step", "step")?);
    details.extend(own("steps", "steps")?);
    details.extend(own("ceilingPerHour", "cap")?);
    details.extend(own("usedThisHour", "used")?);
    details.push(("fitsNow", Member::Value(fits.into())));
    details.push(("requested", Member::Value(asked.into())));
    details.push(("stepOpensAt", text(&opens)));
    if scheduled {
        details.extend(own("scheduledBacklog", "backlog")?);
        details.extend(own("dailyBudget", "budget")?);
    }
    Some(Failure {
        retryable: true,
        details: Some(Box::new(Details::Later(Later {
            reset_at: None,
            after: seconds(d.get("retryAfter")?)?,
            details: vec![Keys(details)],
        }))),
        ..Failure::known(StatusCode::TOO_MANY_REQUESTS, "RAMP_LIMIT_REACHED", message)
    })
}

/// Retry-After of error.retryAfterSeconds (core/http.ts): whole seconds, rounded up, at least one.
fn seconds(value: &Value) -> Option<String> {
    let seconds = value.as_f64()?.ceil().max(1.0);
    // Past this a whole f64 no longer says which number it was.
    (seconds <= 9_007_199_254_740_991.0).then(|| seconds.to_string())
}

/// SEND_LIMIT_REACHED: the marketing hour's, or the rolling day's.
fn send_limit(d: &Map<String, Value>) -> Option<Failure> {
    let allowance = d.get("allowance")?.as_object()?;
    let number = |from: &Map<String, Value>, name: &str| match from.get(name) {
        None | Some(Value::Null) => Some(None),
        Some(value) => value.as_i64().map(Some),
    };
    let marketing = number(d, "marketing")?.unwrap_or(0);
    let incoming = number(d, "incoming")?.unwrap_or(0);
    let status = StatusCode::TOO_MANY_REQUESTS;
    if d.get("window").and_then(Value::as_str) == Some("hour") {
        let cap = number(allowance, "marketingHourCap")??;
        let used = number(allowance, "marketingHourUsed")?.unwrap_or(0);
        let reset = reset_at(allowance.get("marketingHourResetAt")?.as_str()?)?;
        let over = if marketing > cap {
            " This submission exceeds the hourly limit."
        } else {
            ""
        };
        let message = format!(
            "Hosted marketing is limited to {} recipients an hour; {} are used this hour. The next hour starts at {}.{over}",
            count(cap),
            count(used),
            reset.0
        );
        return Some(Failure {
            retryable: marketing <= cap,
            details: Some(at(reset)),
            ..Failure::known(status, "SEND_LIMIT_REACHED", message)
        });
    }
    let cap = number(allowance, "cap")??;
    let used = number(allowance, "used")??;
    let marketing_cap = number(allowance, "marketingCap")??;
    let reset = match allowance.get("resetAt") {
        None | Some(Value::Null) => None,
        Some(at) => Some(reset_at(at.as_str()?)?),
    };
    let retryable = incoming <= cap && marketing <= marketing_cap;
    let mut message = format!(
        "Hosted sending is limited to {cap} recipients per rolling 24 hours; {} are used.",
        count(used)
    );
    if truthy(d.get("reserved")) {
        message.push_str(&format!(
            " Marketing stops at {marketing_cap} to reserve transactional capacity."
        ));
    }
    if let Some(reset) = &reset {
        message.push_str(&format!(" Rolling usage expires at {}.", reset.0));
    }
    if !retryable {
        message.push_str(" This submission exceeds the available limit.");
    }
    Some(Failure {
        retryable,
        details: reset.map(at),
        ..Failure::known(status, "SEND_LIMIT_REACHED", message)
    })
}

/// new Date(text).toISOString() and its toUTCString(): text as jsonb writes a timestamptz.
fn reset_at(text: &str) -> Option<(String, String)> {
    clock::iso_and_http_date(clock::ms_from_json(text)?)
}

/// error.resetAt, and Retry-After from it.
fn at((iso, http): (String, String)) -> Box<Details> {
    Box::new(Details::Later(Later {
        reset_at: Some(iso),
        after: http,
        details: Vec::new(),
    }))
}

/// A string, or none when absent or null; None when it is anything else.
fn optional(value: Option<&Value>) -> Option<Option<&str>> {
    match value {
        None | Some(Value::Null) => Some(None),
        Some(value) => value.as_str().map(Some),
    }
}

/// n.toLocaleString('en-US') of a whole number.
fn count(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::from(if n < 0 { "-" } else { "" });
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// billing/money.ts microCents: /^-?\d{1,19}$/, a string or a whole JSON number.
fn micro_cents(value: &Value) -> Option<i128> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) if number.is_i64() || number.is_u64() => number.to_string(),
        _ => return None,
    };
    let digits = text.strip_prefix('-').unwrap_or(&text);
    ((1..=19).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// billing/rates.ts usd.
fn usd(micro_cents: i128) -> String {
    let abs = micro_cents.unsigned_abs();
    let (digits, scale, unit) = if abs > 0 && abs < 1_000_000 {
        (4, 10_000_u128, 10_000_u128)
    } else {
        (2, 1_000_000, 100)
    };
    let units = (abs + scale / 2) / scale;
    let whole = i64::try_from(units / unit).unwrap_or(i64::MAX);
    let sign = if micro_cents < 0 { "−" } else { "" };
    format!("{sign}${}.{:0digits$}", count(whole), units % unit)
}

/// The configured scope's caps (SEND_LIMITS.builtin): a day, a minute.
fn builtin_caps(settings: &Settings) -> Option<(i64, i64)> {
    let scope = if settings.members_only {
        "members"
    } else {
        "anyone"
    };
    let cap = |name: &str| limit(settings, &["builtin", scope, name]);
    Some((cap("perDay")?, cap("perMinute")?))
}

/// domains/builtin-limits.ts builtinLimitsText of the configured scope.
fn builtin_limits(settings: &Settings) -> Option<String> {
    let (day, minute) = builtin_caps(settings)?;
    let (day, minute) = (count(day), count(minute));
    Some(if settings.members_only {
        format!(
            "For now, built-in domains send only to your workspace members’ own sign-in addresses, up to {day} a day ({minute} a minute), and only plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns. Add your own domain to email anyone and to use them."
        )
    } else {
        format!(
            "Built-in domains send plain transactional mail: no Reply-To elsewhere, custom headers, attachments, stored templates, scheduling, marketing or campaigns, up to {day} recipients a day ({minute} a minute). Add your own domain to use them."
        )
    })
}
