//! What every answer this server makes itself has in common: the envelope, the headers and the request ID.

use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{HeaderName, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

/// api/src/core/security-headers.ts SECURITY_HEADERS.
pub const SECURITY_HEADERS: [(&str, &str); 6] = [
    (
        "content-security-policy",
        "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'self' 'sha256-9cZdimAHTMG7aY9KcJmwtBxRpSDEQCSED7BZgkMad+8='; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; media-src 'self' https://media.nightmail.dev https://media.dev.nightmail.dev; connect-src 'self' https://support.nightmail.dev wss://support.nightmail.dev https://support.dev.nightmail.dev wss://support.dev.nightmail.dev https://support.bane.mx wss://support.bane.mx https://support.dev.bane.mx wss://support.dev.bane.mx https://media.nightmail.dev https://media.dev.nightmail.dev; frame-src 'self' blob:; worker-src 'self' blob:; form-action 'self'",
    ),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includeSubDomains",
    ),
];
const REQUIRED_PERMISSION: HeaderName = HeaderName::from_static("nightmail-required-permission");
const SERVER_TIMING: HeaderName = HeaderName::from_static("server-timing");

/// api/src/core/types.ts newRequestId. A caller's own X-Request-Id is never used.
#[derive(Clone, Copy)]
pub struct RequestId(Uuid);

impl RequestId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
    /// One request in ten, from the ID's random bits.
    pub fn sampled(&self) -> bool {
        let [.., a, b, c, d] = *self.0.as_bytes();
        u32::from_be_bytes([a, b, c, d]).is_multiple_of(10)
    }
    #[cfg(test)]
    pub fn from_u128(value: u128) -> Self {
        Self(Uuid::from_u128(value))
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "req_{}", self.0.simple())
    }
}

/// What a permission refusal needs (api/src/core/errors.ts Required): error.required and the
/// Nightmail-Required-Permission header (requiredHeaderValue).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Required {
    pub permission: Option<&'static str>,
    pub level: Option<&'static str>,
    pub scope: Option<&'static str>,
    pub credential: Option<&'static str>,
    pub person: Option<&'static str>,
    pub header: &'static str,
}

/// Reading sent mail (getEmail, listEmails, listEmailEvents, getAttachment, getMetrics, getUsage, listLogs).
pub const SENT_MAIL_READ: Required = Required {
    permission: Some("sentMail"),
    level: Some("read"),
    scope: None,
    credential: None,
    person: None,
    header: "sent_mail=read",
};
/// Reading workspace-wide sent-mail metrics and usage (unrestricted key required).
pub const SENT_MAIL_READ_WORKSPACE: Required = Required {
    permission: Some("sentMail"),
    level: Some("read"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "sent_mail=read; scope=\"workspace\"",
};
/// Reading received mail (listLogs with direction=received or status=received/spam).
pub const RECEIVED_MAIL_READ: Required = Required {
    permission: Some("receivedMail"),
    level: Some("read"),
    scope: None,
    credential: None,
    person: None,
    header: "received_mail=read",
};
/// Reading received mail on the whole workspace (unrestricted key required).
pub const RECEIVED_MAIL_READ_WORKSPACE: Required = Required {
    permission: Some("receivedMail"),
    level: Some("read"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "received_mail=read; scope=\"workspace\"",
};
/// Sending (sendEmail).
pub const SEND_EMAIL_ON: Required = Required {
    permission: Some("sendEmail"),
    level: Some("on"),
    scope: None,
    credential: None,
    person: None,
    header: "send_email=on",
};
/// Workspace-wide sending (sendEmail on the whole workspace).
pub const SEND_EMAIL_ON_WORKSPACE: Required = Required {
    permission: Some("sendEmail"),
    level: Some("on"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "send_email=on; scope=\"workspace\"",
};
/// Reading audience, templates and campaigns.
pub const AUDIENCE_READ: Required = Required {
    permission: Some("audience"),
    level: Some("read"),
    scope: None,
    credential: None,
    person: None,
    header: "audience=read",
};
/// Reading workspace-wide audience resources (unrestricted key required).
pub const AUDIENCE_READ_WORKSPACE: Required = Required {
    permission: Some("audience"),
    level: Some("read"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "audience=read; scope=\"workspace\"",
};
/// Domain-scoped configuration refusal without a level (`api/src/domains/hosted.ts allowedDomain`).
pub const CONFIGURATION_ONLY: Required = Required {
    permission: Some("configuration"),
    level: None,
    scope: None,
    credential: None,
    person: None,
    header: "configuration",
};
/// Reading workspace configuration and sending webhook deliveries.
pub const CONFIGURATION_READ: Required = Required {
    permission: Some("configuration"),
    level: Some("read"),
    scope: None,
    credential: None,
    person: None,
    header: "configuration=read",
};
/// Reading workspace-wide configuration or webhooks (unrestricted key required).
pub const CONFIGURATION_READ_WORKSPACE: Required = Required {
    permission: Some("configuration"),
    level: Some("read"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "configuration=read; scope=\"workspace\"",
};
/// Administering API keys and agent tokens (manage permission required).
pub const CONFIGURATION_WRITE: Required = Required {
    permission: Some("configuration"),
    level: Some("write"),
    scope: None,
    credential: None,
    person: None,
    header: "configuration=write",
};
/// Administering API keys and agent tokens (unrestricted manage key required).
pub const CONFIGURATION_WRITE_WORKSPACE: Required = Required {
    permission: Some("configuration"),
    level: Some("write"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "configuration=write; scope=\"workspace\"",
};
/// Administering API keys and agent tokens (agent-setup keys are refused).
pub const CONFIGURATION_WRITE_ADMIN: Required = Required {
    permission: Some("configuration"),
    level: Some("write"),
    scope: None,
    credential: None,
    person: Some("admin"),
    header: "configuration=write; person=admin",
};
/// Workspace activity, members, invitations and billing (owner/admin area; no `permission` field).
pub const PERSON_ADMIN: Required = Required {
    permission: None,
    level: None,
    scope: None,
    credential: None,
    person: Some("admin"),
    header: "person=admin",
};
/// Domain-restricted key on `/v1/billing*` (`scope="workspace"; person=admin`).
pub const PERSON_ADMIN_WORKSPACE: Required = Required {
    permission: None,
    level: None,
    scope: Some("workspace"),
    credential: None,
    person: Some("admin"),
    header: "scope=\"workspace\"; person=admin",
};
/// Reading receiving addresses and agent inboxes (`/v1/inbound/addresses*`, `/v1/inboxes*`).
pub const INBOXES_READ: Required = Required {
    permission: Some("inboxes"),
    level: Some("read"),
    scope: None,
    credential: None,
    person: None,
    header: "inboxes=read",
};
/// Reading receiving addresses and agent inboxes on the whole workspace (domain-restricted key refused).
pub const INBOXES_READ_WORKSPACE: Required = Required {
    permission: Some("inboxes"),
    level: Some("read"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "inboxes=read; scope=\"workspace\"",
};
/// Reading receiving domains, policy, routing or rules.
pub const RECEIVING_RULES_READ: Required = Required {
    permission: Some("receivingRules"),
    level: Some("read"),
    scope: None,
    credential: None,
    person: None,
    header: "receiving_rules=read",
};
/// Reading receiving domains, policy, routing or rules on the whole workspace.
pub const RECEIVING_RULES_READ_WORKSPACE: Required = Required {
    permission: Some("receivingRules"),
    level: Some("read"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "receiving_rules=read; scope=\"workspace\"",
};
/// Reading inbound delivery details (`GET /v1/inbound/messages?includeDelivery=true`).
pub const RECEIVED_MAIL_DELIVERY: Required = Required {
    permission: Some("receivedMail"),
    level: Some("read"),
    scope: Some("allAddresses"),
    credential: Some("notDelegated"),
    person: None,
    header: "received_mail=read; scope=\"allAddresses\"; credential=not_delegated",
};
/// Writing audience, newsletters, templates and campaigns.
pub const AUDIENCE_WRITE: Required = Required {
    permission: Some("audience"),
    level: Some("write"),
    scope: None,
    credential: None,
    person: None,
    header: "audience=write",
};
/// Writing workspace-wide audience, newsletters, templates and campaigns (unrestricted key required).
pub const AUDIENCE_WRITE_WORKSPACE: Required = Required {
    permission: Some("audience"),
    level: Some("write"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "audience=write; scope=\"workspace\"",
};
/// Writing receiving addresses and agent inboxes (`/v1/inboxes*`, `/v1/inbound/addresses*`).
pub const INBOXES_WRITE: Required = Required {
    permission: Some("inboxes"),
    level: Some("write"),
    scope: None,
    credential: None,
    person: None,
    header: "inboxes=write",
};
/// Writing receiving addresses and agent inboxes on the whole workspace.
pub const INBOXES_WRITE_WORKSPACE: Required = Required {
    permission: Some("inboxes"),
    level: Some("write"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "inboxes=write; scope=\"workspace\"",
};
/// Writing received mail and inbox folders (`/v1/inboxes/{id}/folders*`, `/messages*`).
pub const RECEIVED_MAIL_WRITE: Required = Required {
    permission: Some("receivedMail"),
    level: Some("write"),
    scope: None,
    credential: None,
    person: None,
    header: "received_mail=write",
};
/// Writing received mail and inbox folders on the whole workspace.
pub const RECEIVED_MAIL_WRITE_WORKSPACE: Required = Required {
    permission: Some("receivedMail"),
    level: Some("write"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "received_mail=write; scope=\"workspace\"",
};
/// Writing receiving rules, routing, endpoints and inbound domains.
pub const RECEIVING_RULES_WRITE: Required = Required {
    permission: Some("receivingRules"),
    level: Some("write"),
    scope: None,
    credential: None,
    person: None,
    header: "receiving_rules=write",
};
/// Writing receiving rules, routing, endpoints and inbound domains on the whole workspace.
pub const RECEIVING_RULES_WRITE_WORKSPACE: Required = Required {
    permission: Some("receivingRules"),
    level: Some("write"),
    scope: Some("workspace"),
    credential: None,
    person: None,
    header: "receiving_rules=write; scope=\"workspace\"",
};
/// Minting a temporary agent token (`POST /v1/agent-tokens`): requires an MCP OAuth sign-in.
pub const CREDENTIAL_SIGN_IN: Required = Required {
    permission: None,
    level: None,
    scope: None,
    credential: Some("signIn"),
    person: None,
    header: "credential=sign_in",
};

/// One refusal or failure (api/src/core/errors.ts ApiError).
#[derive(Clone, Debug, PartialEq)]
pub struct Failure {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    pub retry_after: Option<&'static str>,
    pub field: Option<&'static str>,
    /// The batch item a refusal is about (front-door.ts atItem, admission.ts refusal): its field reads emails.<item>.<field>.
    pub item: Option<u16>,
    pub details: Option<Box<Details>>,
    pub required: Option<&'static Required>,
    /// An ApiError TypeScript throws on purpose: its onError writes no error line for it (describeApiFailure known), so
    /// the health counters count no error for it.
    pub known: bool,
    /// The SQLSTATE behind it, for the request line only.
    pub database_code: Option<String>,
}

impl Failure {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable: false,
            retry_after: None,
            field: None,
            item: None,
            details: None,
            required: None,
            known: false,
            database_code: None,
        }
    }
    /// An ApiError of TypeScript's own (known to its onError).
    pub fn known(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            known: true,
            ..Self::new(status, code, message)
        }
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "AUTH_INVALID", message)
    }
    pub fn send_result_unknown() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SEND_RESULT_UNKNOWN",
            "The send result is unknown. Check the send before retrying, or use the same Idempotency-Key.",
        )
    }
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "Unexpected server failure. Use the request ID to locate the server log.",
        )
    }
    pub fn retry(mut self, after: &'static str) -> Self {
        self.retryable = true;
        self.retry_after = Some(after);
        self
    }

    /// Sets `retryable = true` and a `Retry-After` header in `1..=120` seconds without growing
    /// `Failure` past 128 bytes.
    pub fn retry_seconds(self, seconds: u32) -> Self {
        const TABLE: [&str; 120] = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
            "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30",
            "31", "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44",
            "45", "46", "47", "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58",
            "59", "60", "61", "62", "63", "64", "65", "66", "67", "68", "69", "70", "71", "72",
            "73", "74", "75", "76", "77", "78", "79", "80", "81", "82", "83", "84", "85", "86",
            "87", "88", "89", "90", "91", "92", "93", "94", "95", "96", "97", "98", "99", "100",
            "101", "102", "103", "104", "105", "106", "107", "108", "109", "110", "111", "112",
            "113", "114", "115", "116", "117", "118", "119", "120",
        ];
        let idx = usize::try_from(seconds.clamp(1, 120) - 1).unwrap_or(119);
        self.retry(TABLE[idx])
    }

    /// Dynamic `required.scope` stored inside `details` without growing `Failure` past 120 bytes.
    fn dynamic_scope(&self) -> Option<&str> {
        match self.details.as_deref() {
            Some(Details::RequiredScope(scope)) => Some(scope.as_str()),
            _ => None,
        }
    }

    /// api/src/core/errors.ts apiFailureBody.
    pub fn body(&self, request_id: &RequestId) -> String {
        let scope_override = self.dynamic_scope();
        let details = if scope_override.is_some() {
            None
        } else {
            self.details.as_deref()
        };
        let envelope = Envelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
                request_id: request_id.to_string(),
                retryable: self.retryable,
                field: self.field_path(),
                details,
                required: self.required.map(|required| Needs {
                    permission: required.permission,
                    level: required.level,
                    scope: scope_override.or(required.scope),
                    credential: required.credential,
                    person: required.person,
                }),
            },
        };
        serde_json::to_string(&envelope).unwrap_or_default()
    }

    /// The field as the answer names it: a batch item's is prefixed with emails.<item>.
    pub fn field_path(&self) -> Option<Cow<'_, str>> {
        match (self.item, self.field) {
            (Some(item), Some(field)) => Some(format!("emails.{item}.{field}").into()),
            (Some(item), None) => Some(format!("emails.{item}").into()),
            (None, field) => field.map(Cow::Borrowed),
        }
    }

    /// The field a request line may name (app.ts schemaFields): its first segment.
    pub fn logged_field(&self) -> Option<&'static str> {
        if self.item.is_some() {
            return Some("emails");
        }
        self.field
    }

    pub fn response(&self, request_id: &RequestId) -> Response {
        let mut response = respond(self.status, request_id, self.body(request_id));
        let headers = response.headers_mut();
        if let Some(after) = self.retry_after {
            headers.insert(RETRY_AFTER, HeaderValue::from_static(after));
        }
        if let Some(required) = self.required {
            if let Some(scope) = self.dynamic_scope() {
                if let Ok(needed) =
                    HeaderValue::from_str(&required_header_with_scope(required, scope))
                {
                    headers.insert(REQUIRED_PERMISSION, needed);
                }
            } else {
                let needed = HeaderValue::from_static(required.header);
                headers.insert(REQUIRED_PERMISSION, needed);
            }
        }
        response
    }
}

#[derive(Serialize)]
struct Envelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    request_id: String,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Details>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<Needs<'a>>,
}

/// error.details as TypeScript writes them.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Details {
    /// A value whose keys need no order of their own (one key, or already in serde_json's sorted order).
    Json(Value),
    /// RECIPIENT_INELIGIBLE's recipients (front-door.ts recipientIneligibleError), keys in TypeScript's order.
    Recipients(Vec<Recipient>),
    /// CONTENT_TOO_LARGE_TO_SCREEN's entry (screening/classifier.ts refused), keys in TypeScript's order.
    ScreenLimit(Vec<ScreenLimit>),
    /// Dynamic `required.scope` override (not serialized as `error.details`); keeps `Failure` under 128 bytes.
    #[serde(skip)]
    RequiredScope(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ScreenLimit {
    #[serde(rename_all = "camelCase")]
    Bytes {
        screened_bytes: usize,
        limit_bytes: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<usize>,
    },
    #[serde(rename_all = "camelCase")]
    Hosts {
        link_hosts: usize,
        link_host_limit: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<usize>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Recipient {
    /// A batch's item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u16>,
    pub email: String,
    pub reason: String,
}

#[derive(Serialize)]
struct Needs<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    permission: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    person: Option<&'static str>,
}

/// `api/src/core/errors.ts requiredHeaderValue` with a dynamic `scope` override.
fn required_header_with_scope(r: &Required, scope: &str) -> String {
    let snake = |v: &str| -> String {
        let mut out = String::with_capacity(v.len() + 4);
        for c in v.chars() {
            if c.is_ascii_uppercase() {
                out.push('_');
                out.push(c.to_ascii_lowercase());
            } else {
                out.push(c);
            }
        }
        out
    };
    let clean_scope: String = scope
        .chars()
        .filter(|&c| (' '..='~').contains(&c) && c != '"' && c != '\\')
        .collect();
    let mut parts = Vec::with_capacity(4);
    if let Some(permission) = r.permission {
        parts.push(match r.level {
            Some(level) => format!("{}={level}", snake(permission)),
            None => snake(permission),
        });
    } else if let Some(level) = r.level {
        parts.push(format!("level={level}"));
    }
    if !clean_scope.is_empty() {
        parts.push(format!("scope=\"{clean_scope}\""));
    }
    if let Some(credential) = r.credential {
        parts.push(format!("credential={}", snake(credential)));
    }
    if let Some(person) = r.person {
        parts.push(format!("person={person}"));
    }
    parts.join("; ")
}

/// A JSON answer with the headers every one carries.
pub fn respond(status: StatusCode, request_id: &RequestId, body: String) -> Response {
    respond_body(status, request_id, Body::from(body))
}

/// Like `respond`, keeping a caller-supplied body (e.g. a leased stream holding an `ImportGuard`).
pub fn respond_body(status: StatusCode, request_id: &RequestId, body: Body) -> Response {
    let headers = [
        ("content-type", "application/json"),
        ("cache-control", "no-store"),
        ("x-request-id", &request_id.to_string()),
    ];
    (status, SECURITY_HEADERS, headers, body).into_response()
}

/// What the request's statement took, for an authenticated caller: one Server-Timing entry named as TypeScript names it.
pub fn add_timing(response: &mut Response, name: &str, took: Duration) {
    if let Ok(value) = HeaderValue::from_str(&format!("{name};dur={}", tenths(took))) {
        response.headers_mut().insert(SERVER_TIMING, value);
    }
}

/// Milliseconds with one decimal.
pub fn tenths(took: Duration) -> String {
    let tenths = (took.as_micros() + 50) / 100;
    format!("{}.{}", tenths / 10, tenths % 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: u128 = 0x6f1c_0d7e_8a9b_4c2d_8e3f_4051_6273_8495;

    #[test]
    fn the_envelope_has_the_keys_in_order_and_nothing_optional_that_is_unset() {
        let id = RequestId::from_u128(ID);
        let mut failure = Failure::unauthorized("a \"quoted\" → message");
        assert_eq!(
            failure.body(&id),
            r#"{"error":{"code":"AUTH_INVALID","message":"a \"quoted\" → message","requestId":"req_6f1c0d7e8a9b4c2d8e3f405162738495","retryable":false}}"#
        );
        failure = failure.retry("60");
        failure.field = Some("to");
        failure.details = Some(Box::new(Details::Json(
            serde_json::json!([{"revokedAt": "2026-11-29T14:30:00.000Z"}]),
        )));
        failure.required = Some(&SENT_MAIL_READ);
        assert_eq!(
            failure.body(&id),
            r#"{"error":{"code":"AUTH_INVALID","message":"a \"quoted\" → message","requestId":"req_6f1c0d7e8a9b4c2d8e3f405162738495","retryable":true,"field":"to","details":[{"revokedAt":"2026-11-29T14:30:00.000Z"}],"required":{"permission":"sentMail","level":"read"}}}"#
        );
    }

    #[test]
    fn dynamic_required_scope_keeps_failure_compact() {
        assert!(std::mem::size_of::<Failure>() < 128);
        let id = RequestId::from_u128(ID);
        let mut failure = Failure::known(
            StatusCode::FORBIDDEN,
            "DOMAIN_NOT_ALLOWED",
            "The From domain is outside this key’s scope. Needs Send email for example.net.",
        );
        failure.field = Some("from");
        failure.required = Some(&SEND_EMAIL_ON);
        failure.details = Some(Box::new(Details::RequiredScope(
            "domain:example.net".to_owned(),
        )));
        let body = failure.body(&id);
        assert!(!body.contains("\"details\""), "{body}");
        assert!(
            body.contains(
                r#""required":{"permission":"sendEmail","level":"on","scope":"domain:example.net"}"#
            ),
            "{body}"
        );
        let resp = failure.response(&id);
        assert_eq!(
            resp.headers()
                .get("nightmail-required-permission")
                .and_then(|v| v.to_str().ok()),
            Some(r#"send_email=on; scope="domain:example.net""#)
        );
    }

    #[test]
    fn the_headers_of_a_refusal() {
        let id = RequestId::from_u128(ID);
        let header = |response: &Response, name: &str| {
            let values: Vec<_> = response.headers().get_all(name).iter().collect();
            assert!(values.len() < 2, "{name}");
            values
                .first()
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let plain = Failure::internal().response(&id);
        assert_eq!(plain.status(), 500);
        for (name, value) in SECURITY_HEADERS {
            assert_eq!(header(&plain, name).as_deref(), Some(value));
        }
        for (name, value) in [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
            ("x-request-id", "req_6f1c0d7e8a9b4c2d8e3f405162738495"),
        ] {
            assert_eq!(header(&plain, name).as_deref(), Some(value));
        }
        assert_eq!(plain.headers().len(), 9);
        let mut failure = Failure::internal().retry("1");
        failure.required = Some(&SENT_MAIL_READ);
        let mut response = failure.response(&id);
        add_timing(&mut response, "budget-db", Duration::from_micros(1950));
        assert_eq!(header(&response, "retry-after").as_deref(), Some("1"));
        assert_eq!(
            header(&response, "nightmail-required-permission").as_deref(),
            Some("sent_mail=read")
        );
        assert_eq!(
            header(&response, "server-timing").as_deref(),
            Some("budget-db;dur=2.0")
        );
    }

    #[test]
    fn request_ids_are_32_hex_and_one_in_ten_is_sampled() {
        let id = RequestId::new().to_string();
        let hex = id.strip_prefix("req_").unwrap();
        assert!(hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let sampled = (0..1000).filter(|n| RequestId::from_u128(*n).sampled());
        assert_eq!(sampled.count(), 100);
    }

    #[test]
    fn milliseconds_have_one_decimal() {
        for (micros, expected) in [
            (0, "0.0"),
            (49, "0.0"),
            (50, "0.1"),
            (1000, "1.0"),
            (1249, "1.2"),
            (1250, "1.3"),
            (99_950, "100.0"),
            (1_234_567, "1234.6"),
        ] {
            assert_eq!(tenths(Duration::from_micros(micros)), expected);
        }
    }

    #[test]
    fn person_admin_required_omits_permission_and_level() {
        let id = RequestId::from_u128(ID);
        let mut f = Failure::new(StatusCode::FORBIDDEN, "DASHBOARD_AUTH_REQUIRED", "Nope.");
        f.required = Some(&PERSON_ADMIN);
        assert!(f.body(&id).contains(r#""required":{"person":"admin"}"#));
        assert_eq!(
            f.response(&id)
                .headers()
                .get("nightmail-required-permission")
                .and_then(|v| v.to_str().ok()),
            Some("person=admin")
        );
        f.required = Some(&PERSON_ADMIN_WORKSPACE);
        assert!(
            f.body(&id)
                .contains(r#""required":{"scope":"workspace","person":"admin"}"#)
        );
        assert_eq!(
            f.response(&id)
                .headers()
                .get("nightmail-required-permission")
                .and_then(|v| v.to_str().ok()),
            Some(r#"scope="workspace"; person=admin"#)
        );
    }
}
