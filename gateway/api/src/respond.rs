//! What every answer this server makes itself has in common: the envelope, the headers and the request ID.

use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use axum::http::header::{HeaderName, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Serialize, Serializer};
use serde_json::Value;
use uuid::Uuid;

/// api/src/core/security-headers.ts SECURITY_HEADERS.
pub const SECURITY_HEADERS: [(&str, &str); 6] = [
    (
        "content-security-policy",
        "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; script-src 'self' 'sha256-KR8oxv/piV2tVuY/BDtT/MaYc89vuvcpMliZqOKhXmc='; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; media-src 'self' https://media.nightmail.dev https://media.dev.nightmail.dev; connect-src 'self' https://support.nightmail.dev wss://support.nightmail.dev https://support.dev.nightmail.dev wss://support.dev.nightmail.dev https://support.bane.mx wss://support.bane.mx https://support.dev.bane.mx wss://support.dev.bane.mx https://media.nightmail.dev https://media.dev.nightmail.dev; frame-src 'self' blob:; worker-src 'self' blob:; form-action 'self'",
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
    pub permission: &'static str,
    pub level: &'static str,
    pub header: &'static str,
}

/// Reading sent mail (getEmail).
pub const SENT_MAIL_READ: Required = Required {
    permission: "sentMail",
    level: "read",
    header: "sent_mail=read",
};
/// Sending (sendEmail).
pub const SEND_EMAIL_ON: Required = Required {
    permission: "sendEmail",
    level: "on",
    header: "send_email=on",
};

/// One refusal or failure (api/src/core/errors.ts ApiError). Kept under 128 bytes: what few of them have is in details.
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

    /// api/src/core/errors.ts apiFailureBody.
    pub fn body(&self, request_id: &RequestId) -> String {
        let envelope = Envelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
                request_id: request_id.to_string(),
                retryable: self.retryable,
                field: self.field_path(),
                reset_at: self.later().and_then(|later| later.reset_at.as_deref()),
                details: self
                    .details
                    .as_deref()
                    .filter(|_| self.later().is_none_or(|later| !later.details.is_empty())),
                required: self.required.map(|required| Needs {
                    permission: required.permission,
                    level: required.level,
                }),
            },
        };
        serde_json::to_string(&envelope).unwrap_or_default()
    }

    fn later(&self) -> Option<&Later> {
        match self.details.as_deref() {
            Some(Details::Later(later)) => Some(later),
            _ => None,
        }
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
        if let Some(later) = self.later()
            && let Ok(after) = HeaderValue::from_str(&later.after)
        {
            headers.insert(RETRY_AFTER, after);
        }
        if let Some(required) = self.required {
            let needed = HeaderValue::from_static(required.header);
            headers.insert(REQUIRED_PERMISSION, needed);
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
    reset_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Details>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<Needs>,
}

/// error.details as TypeScript writes them.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Details {
    /// A value whose keys need no order of their own (one key, or already in serde_json's sorted order).
    Json(Value),
    /// RECIPIENT_INELIGIBLE's recipients (front-door.ts recipientIneligibleError), keys in TypeScript's order.
    Recipients(Vec<Recipient>),
    /// CONTENT_TOO_LARGE_TO_SCREEN's measure (classifier.ts tooLarge), keys in TypeScript's order.
    Screened(Vec<ScreenedSize>),
    /// Objects whose keys keep the order given.
    Ordered(Vec<Keys>),
    /// When the refused capacity opens, with the details beside it, if any.
    Later(Later),
}

/// When refused capacity opens.
#[derive(Clone, Debug, PartialEq)]
pub struct Later {
    /// error.resetAt, ISO 8601.
    pub reset_at: Option<String>,
    /// Retry-After: resetAt as an HTTP date, else whole seconds (app.ts onError).
    pub after: String,
    pub details: Vec<Keys>,
}

impl Serialize for Later {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.details.serialize(serializer)
    }
}

/// An object's keys and values, written in this order.
#[derive(Clone, Debug, PartialEq)]
pub struct Keys(pub Vec<(&'static str, Member)>);

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Member {
    Value(Value),
    Object(Keys),
}

impl Serialize for Keys {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(key, value)| (key, value)))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenedSize {
    pub screened_bytes: usize,
    pub limit_bytes: usize,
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
struct Needs {
    permission: &'static str,
    level: &'static str,
}

/// A JSON answer with the headers every one carries.
pub fn respond(status: StatusCode, request_id: &RequestId, body: String) -> Response {
    let headers = [
        ("content-type", "application/json"),
        ("cache-control", "no-store"),
        ("x-request-id", &request_id.to_string()),
    ];
    (status, SECURITY_HEADERS, headers, body).into_response()
}

/// What each of the request's steps took, for an authenticated caller: Server-Timing entries named as TypeScript names
/// them, in the order they first ran.
pub fn add_timings(response: &mut Response, steps: &[(&str, Duration)]) {
    let entries: Vec<String> = steps
        .iter()
        .map(|(name, took)| format!("{name};dur={}", tenths(*took)))
        .collect();
    if let Ok(value) = HeaderValue::from_str(&entries.join(", ")) {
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
        add_timings(&mut response, &[("budget-db", Duration::from_micros(1950))]);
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
}
