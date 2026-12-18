//! POST /v1/emails/send over HTTP, against the Postgres and upstream stand-ins: each answer's exact bytes and headers,
//! one statement per request at most, and what passes through.

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use tokio_postgres::types::Type;

use super::tests::{
    Cells, Options, Server, jsonb, nothing, read, row, sent_as, serve_on, server, serving_with,
    text,
};
use crate::auth::digest;
use crate::db::tests::Reply;
use crate::db::{JIT_SETTING, SEND_KEY, SEND_NOKEY, SEND_WAKE};
use crate::proxy::tests::{WAIT, exchange, values};
use crate::send;

const KEY: &str = "nm_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BODY: &str = r#"{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"Hi there"}"#;
const ALLOWED: &str = r#"{"allowed":true,"mails":[{"region":"us-east-1","binding":null,"connection":null}],"billing":null,"assets":[],"shared":false}"#;

fn post(body: &str, key: Option<&str>) -> String {
    let key = key
        .map(|key| format!("Idempotency-Key: {key}\r\n"))
        .unwrap_or_default();
    format!(
        "POST /v1/emails/send HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\n{key}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// S1's row for a key with these permissions and charge, and the decision and ineligible recipients it read.
fn s1(
    permissions: &str,
    used: Option<i32>,
    decision: Option<&str>,
    ineligible: Option<&str>,
) -> Cells {
    vec![
        ("workspace_id", Type::TEXT, text("ws_1")),
        ("permissions", Type::JSONB, jsonb(permissions)),
        ("domains", Type::JSONB, jsonb("[]")),
        ("grant_id", Type::TEXT, None),
        ("agent_setup", Type::BOOL, Some(vec![0])),
        ("expires_at", Type::TEXT, None),
        ("revoked_at", Type::TEXT, None),
        ("revoked_via", Type::TEXT, None),
        ("ended", Type::BOOL, Some(vec![0])),
        (
            "max_requests",
            Type::INT4,
            Some(1200_i32.to_be_bytes().into()),
        ),
        (
            "used",
            Type::INT4,
            used.map(|used| used.to_be_bytes().into()),
        ),
        ("s", Type::JSONB, decision.and_then(jsonb)),
        ("ineligible", Type::JSONB, ineligible.and_then(jsonb)),
        ("sender_id", Type::TEXT, None),
    ]
}

fn decided(decision: &str) -> Reply {
    row(vec![s1(r#"["send"]"#, Some(1), Some(decision), None)])
}

fn holds(bytes: &[u8], text: &str) -> usize {
    bytes
        .windows(text.len())
        .filter(|window| *window == text.as_bytes())
        .count()
}

/// The admission time, when the answer has one.
fn admit_timed(head: &str) -> bool {
    let timings = values(head, "server-timing");
    assert!(timings.len() < 2);
    timings.first().is_some_and(|value| {
        let dur = value.strip_prefix("admit-db;dur=").unwrap();
        let (whole, tenth) = dur.split_once('.').unwrap();
        assert!(whole.parse::<u32>().is_ok() && tenth.len() == 1, "{value}");
        true
    })
}

/// TypeScript's error envelope for this answer's request ID.
fn envelope(head: &str, code: &str, message: &str, retryable: bool, extra: &str) -> String {
    let id = values(head, "x-request-id")[0];
    format!(
        r#"{{"error":{{"code":"{code}","message":"{message}","requestId":"{id}","retryable":{retryable}{extra}}}}}"#
    )
}

/// Nothing more reaches the database or the upstream.
async fn quiet(server: &mut Server) {
    sleep(Duration::from_millis(150)).await;
    assert!(
        server.statements.try_recv().is_err(),
        "a statement too many"
    );
    assert!(server.upstream.try_recv().is_err(), "passed through");
}

fn owned_send(body: &str, key: Option<&str>) -> send::Send {
    send::owned(body.as_bytes(), key).unwrap()
}

#[tokio::test]
async fn a_new_send_is_one_statement_then_the_dispatchers_wake() {
    for key in [Some("k1"), None] {
        let mut server = server(vec![decided(ALLOWED), nothing()]).await;
        let answer = exchange(server.address, &post(BODY, key)).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 202, "{body}");
        let id = body
            .strip_prefix(r#"{"id":""#)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert!(id.starts_with("email_") && id.len() == 38, "{id}");
        assert_eq!(body, owned_send(BODY, key).response(id));
        assert_eq!(
            body,
            format!(r#"{{"id":"{id}","status":"queued","simulated":true}}"#)
        );
        assert!(admit_timed(head));
        assert!(values(head, "retry-after").is_empty());
        let admission = server.statements.recv().await.unwrap();
        sent_as(
            if key.is_some() {
                &SEND_KEY
            } else {
                &SEND_NOKEY
            },
            &admission,
        );
        assert_eq!(holds(&admission.bind, &digest(KEY)), 1);
        assert_eq!(holds(&admission.bind, r#""billable":1"#), 1);
        assert_eq!(holds(&admission.bind, r#""emailUc":"20000""#), 1);
        if key.is_some() {
            // The rows and the claim's receipt name the email answered; the gate, the claim and its lock name the key.
            assert_eq!(holds(&admission.bind, id), 2);
            assert_eq!(holds(&admission.bind, "/v1/emails/send"), 4);
            assert_eq!(holds(&admission.bind, &owned_send(BODY, key).hash()), 2);
        } else {
            assert_eq!(holds(&admission.bind, id), 1);
            assert_eq!(holds(&admission.bind, "/v1/emails/send"), 0);
        }
        let wake = timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap();
        sent_as(&SEND_WAKE, &wake);
        assert_eq!(holds(&wake.bind, ":us-east-1"), 1);
        quiet(&mut server).await;
        let routes: Vec<_> = server.owned.health.counted();
        assert_eq!(
            routes[0],
            ("route".into(), "POST /v1/emails/send".into(), 1)
        );
        assert!(!routes.iter().any(|(kind, _, _)| kind == "read"));
    }
}

#[tokio::test]
async fn a_wake_names_the_connections_account() {
    let decision = r#"{"allowed":true,"mails":[{"region":"eu-west-1","connection":{"aws_account_id":"111122223333"}}]}"#;
    let mut server = server(vec![decided(decision), Reply::Error("57P01", "x")]).await;
    let (status, ..) = read(&exchange(server.address, &post(BODY, None)).await);
    assert_eq!(status, 202);
    server.statements.recv().await.unwrap();
    // A failed wake changes nothing: it was after the answer.
    let wake = timeout(WAIT, server.statements.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(holds(&wake.bind, "111122223333:eu-west-1"), 1);
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_replay_answers_the_stored_receipt_with_fresh_warnings_and_no_wake() {
    let body = BODY.replace("reader@example.net", "noreply@acme.com");
    let hash = owned_send(&body, Some("k1")).hash();
    for (stored, simulated) in [
        (
            r#"{"id":"email_01a22825ad9d7697bc4aa4a601621b3d","status":"queued","simulated":true}"#,
            true,
        ),
        (
            r#"{"simulated":false,"status":"queued","id":"email_01a22825ad9d7697bc4aa4a601621b3d"}"#,
            false,
        ),
    ] {
        let decision = format!(
            r#"{{"previous":{stored},"hash":"{hash}","createdAt":"2026-11-29T10:00:00+00:00"}}"#
        );
        let mut server = server(vec![decided(&decision)]).await;
        let answer = exchange(server.address, &post(&body, Some("k1"))).await;
        let (status, head, got) = read(&answer);
        assert_eq!(status, 202);
        assert_eq!(
            got,
            format!(
                r#"{{"id":"email_01a22825ad9d7697bc4aa4a601621b3d","status":"queued","simulated":{simulated},"warnings":[{{"email":"noreply@acme.com","risk":"role","suggestion":null}}]}}"#
            )
        );
        assert!(admit_timed(head));
        sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn each_idempotency_answer_is_typescripts() {
    let hash = owned_send(BODY, Some("k1")).hash();
    let receipt = r#"{"id":"email_1","status":"queued","simulated":true}"#;
    let busy = "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.";
    let unknown = "The original request failed after it may have committed. Check whether it took effect before starting another request.";
    let late = "No result was recorded within ten minutes. Check whether the request took effect before starting another.";
    let large = "This Idempotency-Key already completed (email_9), but its response exceeded the replay size limit. Fetch the resource instead of repeating the request.";
    let large_bare = "This Idempotency-Key already completed, but its response exceeded the replay size limit. Fetch the resource instead of repeating the request.";
    let conflict = "This Idempotency-Key was already used with a different request. Use a new key for a new request.";
    let cases: Vec<(Reply, u16, &str, &str, bool, &str)> = vec![
        // The gate refused: another open transaction holds the key. Uncharged, and still in progress.
        (
            row(vec![s1(r#"["send"]"#, None, None, None)]),
            409,
            "IDEMPOTENCY_IN_PROGRESS",
            busy,
            true,
            "",
        ),
        (
            decided(&format!(
                r#"{{"previous":null,"hash":"{hash}","busy":true}}"#
            )),
            409,
            "IDEMPOTENCY_IN_PROGRESS",
            busy,
            true,
            "",
        ),
        (
            decided(&format!(
                r#"{{"previous":{receipt},"hash":"other","createdAt":"2026-11-29T10:00:00+00:00"}}"#
            )),
            409,
            "IDEMPOTENCY_CONFLICT",
            conflict,
            false,
            "",
        ),
        (
            decided(&format!(
                r#"{{"previous":{{"unknown":true}},"hash":"{hash}"}}"#
            )),
            409,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            unknown,
            false,
            "",
        ),
        (
            decided(&format!(
                r#"{{"previous":{{"oversized":true,"id":"email_9"}},"hash":"{hash}"}}"#
            )),
            409,
            "IDEMPOTENT_RESPONSE_TOO_LARGE",
            large,
            false,
            r#","details":[{"id":"email_9"}]"#,
        ),
        (
            decided(&format!(
                r#"{{"previous":{{"oversized":true}},"hash":"{hash}"}}"#
            )),
            409,
            "IDEMPOTENT_RESPONSE_TOO_LARGE",
            large_bare,
            false,
            "",
        ),
        (
            decided(&format!(
                r#"{{"previous":null,"hash":"{hash}","createdAt":"2999-01-01T00:00:00+00:00"}}"#
            )),
            409,
            "IDEMPOTENCY_IN_PROGRESS",
            busy,
            true,
            "",
        ),
        (
            decided(&format!(
                r#"{{"previous":null,"hash":"{hash}","createdAt":"2000-01-01T00:00:00.5+00:00"}}"#
            )),
            409,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
            late,
            false,
            "",
        ),
        (
            decided(&format!(r#"{{"previous":null,"hash":"{hash}"}}"#)),
            409,
            "IDEMPOTENCY_IN_PROGRESS",
            busy,
            true,
            "",
        ),
        // A stored result that is not a send's receipt is not guessed at.
        (
            decided(&format!(
                r#"{{"previous":{{"id":"email_1","status":"queued","simulated":true,"screen":{{"status":"passed"}}}},"hash":"{hash}"}}"#
            )),
            500,
            "INTERNAL_ERROR",
            "Unexpected server failure. Use the request ID to locate the server log.",
            false,
            "",
        ),
        (
            decided(&format!(r#"{{"previous":"email_1","hash":"{hash}"}}"#)),
            500,
            "INTERNAL_ERROR",
            "Unexpected server failure. Use the request ID to locate the server log.",
            false,
            "",
        ),
    ];
    for (reply, status, code, message, retryable, extra) in cases {
        let mut server = server(vec![reply]).await;
        let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
        let (got, head, body) = read(&answer);
        assert_eq!(
            (got, body),
            (
                status,
                envelope(head, code, message, retryable, extra).as_str()
            )
        );
        assert_eq!(
            values(head, "retry-after"),
            if retryable { vec!["1"] } else { vec![] },
            "{code}"
        );
        assert!(admit_timed(head), "{code}");
        sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn keys_that_do_not_work_are_refused_before_any_decision() {
    let mut revoked = s1(r#"["manage"]"#, None, None, None);
    revoked[6].2 = text("2026-11-29 14:30:12.9996+00");
    revoked[7].2 = text("dashboard");
    revoked[8].2 = Some(vec![1]);
    let mut expired = s1(r#"["manage"]"#, None, None, None);
    expired[5].2 = text("2026-11-29 20:00:00.0019+05:30");
    expired[8].2 = Some(vec![1]);
    let replies = vec![
        nothing(),
        row(vec![revoked]),
        row(vec![expired]),
        row(vec![s1(r#"["send"]"#, Some(1201), None, None)]),
    ];
    let mut server = server(replies).await;
    for (status, code, message, extra, retry) in [
        (
            401,
            "AUTH_INVALID",
            "The API key is invalid or has been revoked.",
            "",
            None,
        ),
        (
            401,
            "KEY_REVOKED",
            "This key was revoked on 2026-11-29 at 14:30:12 UTC from the dashboard; use another key, or create one in the dashboard under API keys → Create key.",
            r#","details":[{"revokedAt":"2026-11-29T14:30:12.999Z"}]"#,
            None,
        ),
        (
            401,
            "AUTH_INVALID",
            "This API key expired at 2026-11-29T14:30:00.001Z. A later expiry or none (API keys → Edit, or updateApiKey with expiresAt) brings it back with the same secret.",
            "",
            None,
        ),
        (
            429,
            "REQUEST_RATE_LIMITED",
            "This key exceeded its 1200-request minute budget. Retry after the window resets.",
            "",
            Some("60"),
        ),
    ] {
        let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
        let (got, head, body) = read(&answer);
        assert_eq!(
            (got, body),
            (
                status,
                envelope(head, code, message, retry.is_some(), extra).as_str()
            )
        );
        assert_eq!(values(head, "retry-after").first().copied(), retry);
        assert!(!admit_timed(head), "{code}");
        sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
    }
    quiet(&mut server).await;
    assert_eq!(
        server.owned.failures.count(&digest("127.0.0.1")),
        3,
        "the 401s"
    );
}

#[tokio::test]
async fn a_key_that_may_not_send_is_told_what_it_can_do() {
    for (permissions, domains, sentence) in [
        (r#"["read"]"#, "[]", "This key can only read."),
        ("[]", "[]", "This key can only read."),
        (
            r#"["read"]"#,
            r#"["acme.com"]"#,
            "This key can only read mail sent from acme.com.",
        ),
        (
            r#"["read"]"#,
            r#"["acme.com","b.example"]"#,
            "This key can only read mail sent from acme.com and b.example.",
        ),
        (
            r#"["read"]"#,
            r#"["a.co","b.co","c.co","d.co"]"#,
            "This key can only read mail sent from a.co, b.co and 2 more.",
        ),
    ] {
        let mut cells = s1(permissions, Some(4), None, None);
        cells[2].2 = jsonb(domains);
        let mut server = server(vec![row(vec![cells])]).await;
        let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
        let (status, head, body) = read(&answer);
        let message = format!(
            "{sentence} Add Send to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys. Needs Send email."
        );
        let required = r#","required":{"permission":"sendEmail","level":"on"}"#;
        assert_eq!(
            (status, body),
            (
                403,
                envelope(head, "PERMISSION_DENIED", &message, false, required).as_str()
            )
        );
        assert_eq!(
            values(head, "nightmail-required-permission"),
            ["send_email=on"]
        );
        assert!(admit_timed(head));
        server.statements.recv().await.unwrap();
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn each_refusal_of_this_mode_is_typescripts_and_nothing_wakes() {
    let internal = "Unexpected server failure. Use the request ID to locate the server log.";
    for (decision, status, code, message, retryable, extra, permission) in [
        (
            r#"{"allowed":false,"code":"REGION_SETTINGS_NOT_INITIALIZED","billing":null}"#,
            503,
            "REGION_SETTINGS_NOT_INITIALIZED",
            "Run database migrations to initialize SES region settings.",
            false,
            "",
            None,
        ),
        (
            r#"{"allowed":false,"code":"PENDING_EMAIL_LIMIT_EXCEEDED","cap":10000}"#,
            429,
            "PENDING_EMAIL_LIMIT_EXCEEDED",
            "This submission exceeds the outstanding email limit of 10000 for this workspace. Wait for queued mail to dispatch before retrying.",
            true,
            "",
            None,
        ),
        (
            r#"{"allowed":false,"code":"REGION_NOT_CONFIGURED","item":0}"#,
            422,
            "REGION_NOT_CONFIGURED",
            "The requested SES region is not enabled.",
            false,
            r#","field":"region""#,
            None,
        ),
        (
            r#"{"allowed":false,"code":"SENDER_DOMAIN_FORBIDDEN","item":0}"#,
            403,
            "SENDER_DOMAIN_FORBIDDEN",
            "This API key cannot send from this domain or its parent domain. Needs Send email.",
            false,
            r#","field":"from","required":{"permission":"sendEmail","level":"on"}"#,
            Some("send_email=on"),
        ),
        (
            r#"{"allowed":false,"billing":null,"code":"SENDER_DOMAIN_NOT_ASSIGNED","item":0,"owner":"snd_a1","sender":null}"#,
            403,
            "SENDER_DOMAIN_NOT_ASSIGNED",
            "This domain is assigned to sender snd_a1: send as that sender (senderId, or a key made for it).",
            false,
            r#","field":"from""#,
            None,
        ),
        (
            r#"{"allowed":false,"billing":null,"code":"SENDER_DOMAIN_NOT_ASSIGNED","item":0,"owner":null,"sender":"snd_b2"}"#,
            403,
            "SENDER_DOMAIN_NOT_ASSIGNED",
            "This domain isn't assigned to sender snd_b2: it sends only from its own domains (updateSender domains).",
            false,
            r#","field":"from""#,
            None,
        ),
        (
            r#"{"allowed":false,"billing":null,"code":"SENDER_DOMAIN_NOT_ASSIGNED","item":0,"owner":null,"sender":null}"#,
            403,
            "SENDER_DOMAIN_NOT_ASSIGNED",
            "This domain isn’t assigned to a sender.",
            false,
            r#","field":"from""#,
            None,
        ),
        (
            r#"{"allowed":false,"code":"ENCODED_MESSAGE_TOO_LARGE","item":0}"#,
            413,
            "ENCODED_MESSAGE_TOO_LARGE",
            "Estimated encoded MIME exceeds the 40 MB message limit, Amazon SES's maximum.",
            false,
            "",
            None,
        ),
        (
            r#"{"allowed":false,"code":"BRAND_NEW_REFUSAL"}"#,
            500,
            "INTERNAL_ERROR",
            "Unknown admission refusal BRAND_NEW_REFUSAL.",
            false,
            "",
            None,
        ),
        (
            r#"{"allowed":false}"#,
            500,
            "INTERNAL_ERROR",
            "Unknown admission refusal undefined.",
            false,
            "",
            None,
        ),
        // Known to TypeScript, unreachable in this mode: not reproduced, answered as an unexpected failure.
        (
            r#"{"allowed":false,"code":"SES_SETUP_REQUIRED","item":0}"#,
            500,
            "INTERNAL_ERROR",
            internal,
            false,
            "",
            None,
        ),
        (
            r#"{"allowed":false,"code":"SENDER_PAUSED","item":0,"sender":"snd_c3"}"#,
            500,
            "INTERNAL_ERROR",
            internal,
            false,
            "",
            None,
        ),
        (
            r#"{"allowed":false,"code":"PENDING_EMAIL_LIMIT_EXCEEDED","cap":1.5}"#,
            500,
            "INTERNAL_ERROR",
            internal,
            false,
            "",
            None,
        ),
        (
            r#"{"allowed":"yes"}"#,
            500,
            "INTERNAL_ERROR",
            internal,
            false,
            "",
            None,
        ),
    ] {
        let mut server = server(vec![decided(decision), nothing()]).await;
        let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
        let (got, head, body) = read(&answer);
        assert_eq!(
            (got, body),
            (
                status,
                envelope(head, code, message, retryable, extra).as_str()
            ),
            "{decision}"
        );
        assert!(values(head, "retry-after").is_empty(), "{code}");
        assert_eq!(
            values(head, "nightmail-required-permission")
                .first()
                .copied(),
            permission
        );
        assert!(admit_timed(head));
        server.statements.recv().await.unwrap();
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn ineligible_recipients_are_named_in_order() {
    let ineligible = r#"[{"ord":0,"email":"a@example.net","reason":"hard_bounce"},{"ord":0,"email":"b@example.net","reason":"suppressed"}]"#;
    let mut server = server(vec![
        row(vec![s1(
            r#"["manage"]"#,
            Some(1),
            Some(ALLOWED),
            Some(ineligible),
        )]),
        nothing(),
    ])
    .await;
    let body = BODY.replace(
        r#""reader@example.net""#,
        r#"["a@example.net","b@example.net"]"#,
    );
    let answer = exchange(server.address, &post(&body, Some("k1"))).await;
    let (status, head, got) = read(&answer);
    let extra = r#","field":"to","details":[{"email":"a@example.net","reason":"hard_bounce"},{"email":"b@example.net","reason":"suppressed"}]"#;
    let message = "Recipient a@example.net is not eligible for delivery (hard_bounce).";
    assert_eq!(
        (status, got),
        (
            422,
            envelope(head, "RECIPIENT_INELIGIBLE", message, false, extra).as_str()
        )
    );
    assert!(admit_timed(head));
    server.statements.recv().await.unwrap();
    quiet(&mut server).await;
}

/// What the upstream gets for this request when this server does not own sends at all.
async fn as_passed_through(request: &str) -> String {
    let options = Options {
        sends: false,
        ..Options::default()
    };
    let mut server = serving_with(vec![], options).await;
    assert!(
        exchange(server.address, request)
            .await
            .ends_with("upstream")
    );
    let seen = server.upstream.recv().await.unwrap();
    quiet(&mut server).await;
    seen
}

#[tokio::test]
async fn a_key_an_approval_made_passes_through_with_its_body_after_one_statement() {
    let mut cells = s1(r#"["manage"]"#, None, None, None);
    cells[3].2 = text("g1");
    let mut server = server(vec![row(vec![cells])]).await;
    let request = post(BODY, Some("k1"));
    let answer = exchange(server.address, &request).await;
    assert!(
        answer.starts_with("HTTP/1.1 401 ") && answer.ends_with("upstream"),
        "TypeScript's answer"
    );
    sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
    let seen = server.upstream.recv().await.unwrap();
    assert!(seen.ends_with(BODY));
    assert_eq!(
        seen,
        as_passed_through(&request).await,
        "the bytes TypeScript gets without this server"
    );
    quiet(&mut server).await;
    assert!(
        server.owned.health.counted().is_empty(),
        "TypeScript's answer, not this server's"
    );
    assert_eq!(
        server.owned.failures.count(&digest("127.0.0.1")),
        1,
        "its 401 counted as any relayed one"
    );
}

#[tokio::test]
async fn a_key_made_for_a_sender_passes_through_with_its_body_after_one_statement() {
    let mut cells = s1(r#"["manage"]"#, None, None, None);
    cells[13].2 = text("snd_1");
    let mut server = server(vec![row(vec![cells])]).await;
    let request = post(BODY, Some("k1"));
    let answer = exchange(server.address, &request).await;
    assert!(
        answer.starts_with("HTTP/1.1 401 ") && answer.ends_with("upstream"),
        "TypeScript's answer"
    );
    sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
    let seen = server.upstream.recv().await.unwrap();
    assert!(seen.ends_with(BODY));
    assert_eq!(
        seen,
        as_passed_through(&request).await,
        "the bytes TypeScript gets without this server"
    );
    quiet(&mut server).await;
    assert!(
        server.owned.health.counted().is_empty(),
        "TypeScript's answer, not this server's"
    );
    assert_eq!(
        server.owned.failures.count(&digest("127.0.0.1")),
        1,
        "its 401 counted as any relayed one"
    );
}

#[tokio::test]
async fn a_senders_key_that_has_ended_is_refused_here() {
    let mut cells = s1(r#"["manage"]"#, None, None, None);
    cells[6].2 = text("2026-11-29 14:30:12.9996+00");
    cells[7].2 = text("dashboard");
    cells[8].2 = Some(vec![1]);
    cells[13].2 = text("snd_1");
    let mut server = server(vec![row(vec![cells])]).await;
    let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
    let (status, head, body) = read(&answer);
    let message = "This key was revoked on 2026-11-29 at 14:30:12 UTC from the dashboard; use another key, or create one in the dashboard under API keys → Create key.";
    let extra = r#","details":[{"revokedAt":"2026-11-29T14:30:12.999Z"}]"#;
    assert_eq!(
        (status, body),
        (
            401,
            envelope(head, "KEY_REVOKED", message, false, extra).as_str()
        )
    );
    assert!(!admit_timed(head));
    sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_failed_statement_is_answered_here_once_and_never_passed_through() {
    let unavailable = (
        "DATABASE_UNAVAILABLE",
        "The database is briefly unavailable. Retry the request.",
    );
    for (reply, status, (code, message)) in [
        (
            Reply::HangUp,
            503,
            (
                "SEND_RESULT_UNKNOWN",
                "The send result is unknown. Check the send before retrying, or use the same Idempotency-Key.",
            ),
        ),
        (Reply::Error("55P03", "lock timeout"), 503, unavailable),
        (Reply::Error("57014", "canceled"), 503, unavailable),
        (
            Reply::Error("40P01", "deadlock"),
            503,
            (
                "DATABASE_CONFLICT",
                "The request conflicted with a concurrent change and was rolled back. Retry it.",
            ),
        ),
        (
            Reply::Error("XX000", "x"),
            500,
            (
                "INTERNAL_ERROR",
                "Unexpected server failure. Use the request ID to locate the server log.",
            ),
        ),
    ] {
        let mut server = server(vec![reply]).await;
        let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
        let (got, head, body) = read(&answer);
        let retry = status == 503 && code != "SEND_RESULT_UNKNOWN";
        assert_eq!(
            (got, body),
            (status, envelope(head, code, message, retry, "").as_str())
        );
        assert_eq!(
            values(head, "retry-after"),
            if retry { vec!["1"] } else { vec![] }
        );
        assert!(!admit_timed(head));
        sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn no_connection_in_time_is_unavailable_and_sends_nothing() {
    let (release, released) = oneshot::channel();
    let options = Options {
        checkout: Duration::from_millis(300),
        ..Options::default()
    };
    let mut server = serving_with(vec![Reply::Held(released)], options).await;
    let first = {
        let address = server.address;
        tokio::spawn(async move { exchange(address, &post(BODY, Some("k1"))).await })
    };
    sent_as(
        &SEND_KEY,
        &timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap(),
    );
    // The pool's one connection is held: the second waits for it, and gives up.
    let answer = exchange(server.address, &post(BODY, Some("k2"))).await;
    let (status, head, body) = read(&answer);
    let message = "The database is briefly unavailable. Retry the request.";
    assert_eq!(
        (status, body),
        (
            503,
            envelope(head, "DATABASE_UNAVAILABLE", message, true, "").as_str()
        )
    );
    release.send(()).unwrap();
    let (status, ..) = read(&first.await.unwrap());
    assert_eq!(status, 401);
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_client_that_goes_away_after_its_body_does_not_stop_its_statement() {
    let (release, released) = oneshot::channel();
    let mut server = server(vec![Reply::Held(released)]).await;
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client
        .write_all(post(BODY, Some("k1")).as_bytes())
        .await
        .unwrap();
    sent_as(
        &SEND_KEY,
        &timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap(),
    );
    drop(client);
    sleep(Duration::from_millis(200)).await;
    release.send(()).unwrap();
    timeout(WAIT, async {
        while server.owned.health.counted().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    quiet(&mut server).await;
}

#[tokio::test]
async fn with_sends_off_an_owned_request_passes_through_untouched() {
    let request = post(BODY, Some("k1"));
    let seen = as_passed_through(&request).await;
    assert!(seen.starts_with("POST /v1/emails/send HTTP/1.1\r\n"));
    assert!(seen.ends_with(&format!("\r\n\r\n{BODY}")));
    for name in [
        "authorization",
        "content-type",
        "content-length",
        "idempotency-key",
        "host",
    ] {
        assert_eq!(values(&seen, name), values(&request, name), "{name}");
    }
}

/// Each head or body rule broken alone: the request reaches the upstream with its own bytes, and the database nothing.
#[tokio::test]
async fn a_send_this_server_does_not_own_reaches_the_upstream_as_it_came() {
    let owned = post(BODY, Some("k1"));
    let swap = |from: &str, to: &str| {
        assert!(owned.contains(from), "{from}");
        owned.replacen(from, to, 1)
    };
    let length = format!("Content-Length: {}\r\n", BODY.len());
    let empty =
        r#"{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":""}"#;
    let big = empty.replace(
        r#""text":"""#,
        &format!(r#""text":"{}""#, "x".repeat(65_537 - empty.len())),
    );
    assert_eq!(big.len(), 65_537);
    let chunked = format!(
        "POST /v1/emails/send HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{BODY}\r\n0\r\n\r\n",
        BODY.len()
    );
    let requests = [
        swap(
            "Idempotency-Key: k1\r\n",
            "Idempotency-Key: k1\r\nIdempotency-Key: k2\r\n",
        ),
        swap("Idempotency-Key: k1", "Idempotency-Key: a b"),
        swap("application/json", "text/plain"),
        swap("application/json", "application/json;charset=utf-8"),
        swap("application/json", "application/json; charset=latin1"),
        swap("application/json", "application/vnd.api+json"),
        swap("Content-Type: application/json\r\n", ""),
        swap(
            "Content-Type: application/json\r\n",
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        ),
        swap(&length, &format!("Content-Length: 0{}\r\n", BODY.len())),
        swap(&length, &format!("{length}Expect: 100-continue\r\n")),
        swap(
            "Connection: close\r\n",
            "Connection: close\r\nUpgrade: h2c\r\n",
        ),
        swap(
            "Connection: close\r\n",
            "Connection: close\r\nX-Nightmail-Environment: test\r\n",
        ),
        swap("Authorization: Bearer ", "Authorization: Bearer  "),
        swap("/v1/emails/send ", "/v1/emails/send? "),
        swap("/v1/emails/send ", "/v1/emails/send?x=1 "),
        swap("/v1/emails/send ", "/v1/emails/send/ "),
        swap("/v1/emails/send ", "/V1/emails/send "),
        swap("POST ", "PUT "),
        post(&BODY.replace("\"text\"", "\"html\""), Some("k1")),
        post(&format!("\u{feff}{BODY}"), Some("k1")),
        post(
            &BODY.replace(r#"{"from""#, r#"{"from":"a@b.co","from""#),
            Some("k1"),
        ),
        post(&BODY.replace("}", r#","kind":"marketing"}"#), Some("k1")),
        post(&big, Some("k1")),
        chunked,
    ];
    let mut server = server(vec![]).await;
    for (n, request) in requests.into_iter().enumerate() {
        let answer = exchange(server.address, &request).await;
        assert!(answer.ends_with("upstream"), "{n}: {answer}");
        let seen = server.upstream.recv().await.unwrap();
        assert_eq!(seen.lines().next(), request.lines().next());
        if !request.contains("chunked") {
            let body = request.split_once("\r\n\r\n").unwrap().1;
            assert!(seen.ends_with(&format!("\r\n\r\n{body}")), "{request:.200}");
        }
        assert!(server.statements.try_recv().is_err(), "{request:.200}");
    }
    // Two Content-Lengths that differ: the listener refuses the request itself.
    let differing = swap(&length, &format!("{length}Content-Length: 1\r\n"));
    assert!(
        exchange(server.address, &differing)
            .await
            .starts_with("HTTP/1.1 400 ")
    );
    quiet(&mut server).await;
}

/// A known difference, owned by the listener (hyper) and not by this route: it folds a Content-Length said twice with
/// the same value into one before any route sees the head, where Node refuses the request with 400. So such a send is
/// answered here like any other. Pinned so that a change in the parser shows.
#[tokio::test]
async fn a_content_length_said_twice_alike_is_folded_by_the_listener() {
    let mut server = server(vec![decided(ALLOWED), nothing()]).await;
    let length = format!("Content-Length: {}\r\n", BODY.len());
    let twice = post(BODY, Some("k1")).replacen(&length, &format!("{length}{length}"), 1);
    let (status, ..) = read(&exchange(server.address, &twice).await);
    assert_eq!(status, 202);
    server.statements.recv().await.unwrap();
    server.statements.recv().await.unwrap();
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_body_that_stalls_passes_through_with_what_was_read() {
    let options = Options {
        body_deadline: Duration::from_millis(300),
        ..Options::default()
    };
    let mut server = serving_with(vec![], options).await;
    let request = post(BODY, Some("k1"));
    let (first, rest) = request.split_at(request.len() - 20);
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client.write_all(first.as_bytes()).await.unwrap();
    sleep(Duration::from_millis(600)).await;
    client.write_all(rest.as_bytes()).await.unwrap();
    let seen = timeout(WAIT, server.upstream.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(seen.ends_with(&format!("\r\n\r\n{BODY}")));
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_body_shorter_than_its_length_never_reaches_the_database() {
    let mut server = server(vec![]).await;
    let request = post(BODY, Some("k1"));
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client
        .write_all(&request.as_bytes()[..request.len() - 20])
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut answer = String::new();
    timeout(
        WAIT,
        tokio::io::AsyncReadExt::read_to_string(&mut client, &mut answer),
    )
    .await
    .unwrap()
    .unwrap_or_default();
    sleep(Duration::from_millis(150)).await;
    assert!(server.statements.try_recv().is_err());
    // What reached the upstream, if anything, is the head and the part of the body that came: never more.
    while let Ok(seen) = server.upstream.try_recv() {
        assert!(!seen.ends_with(BODY));
    }
}

#[tokio::test]
async fn bytes_past_the_length_are_not_part_of_the_body() {
    let mut server = server(vec![decided(ALLOWED), nothing()]).await;
    let request = format!("{}GARBAGE", post(BODY, Some("k1")));
    let (status, ..) = read(&exchange(server.address, &request).await);
    assert_eq!(status, 202);
    let admission = server.statements.recv().await.unwrap();
    assert_eq!(holds(&admission.bind, "GARBAGE"), 0);
    timeout(WAIT, server.statements.recv())
        .await
        .unwrap()
        .unwrap();
    quiet(&mut server).await;
}

#[tokio::test]
async fn with_sends_on_jit_is_read_once_at_start_and_warned_about_when_on() {
    for (jit, expected) in [("on", Some("DATABASE_JIT_ON")), ("off", None)] {
        let reply = row(vec![vec![("jit", Type::TEXT, text(jit))]]);
        let mut server = serving_with(vec![reply], Options::default()).await;
        let checked = server.owned.start().unwrap().await.unwrap();
        assert_eq!(checked, expected, "{jit}");
        sent_as(&JIT_SETTING, &server.statements.recv().await.unwrap());
        quiet(&mut server).await;
    }
    // No row, or a refusal, is not knowing.
    for reply in [nothing(), Reply::Error("42501", "x")] {
        let mut server = serving_with(vec![reply], Options::default()).await;
        assert_eq!(
            server.owned.start().unwrap().await.unwrap(),
            Some("DATABASE_JIT_UNKNOWN")
        );
        server.statements.recv().await.unwrap();
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn a_database_away_at_start_is_one_line_and_no_retry() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let server = serve_on(
        address,
        tokio::sync::mpsc::unbounded_channel().1,
        Options::default(),
    )
    .await;
    let checked = timeout(WAIT, server.owned.start().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(checked, Some("DATABASE_JIT_UNKNOWN"));
}

#[tokio::test]
async fn with_sends_off_nothing_is_read_at_start() {
    let options = Options {
        sends: false,
        ..Options::default()
    };
    let mut server = serving_with(vec![], options).await;
    assert!(server.owned.start().is_none());
    quiet(&mut server).await;
}

/// The same bytes must be owned or passed through whatever happens later: a header Connection names is dropped by the
/// pass-through, so such a request is never owned.
#[tokio::test]
async fn a_request_whose_connection_header_names_a_header_passes_through() {
    let owned = post(BODY, Some("k1"));
    let named = |connection: &str| owned.replacen("Connection: close\r\n", connection, 1);
    let mut relay = server(vec![]).await;
    for (request, dropped) in [
        (
            named("Connection: close, idempotency-key\r\n"),
            "idempotency-key",
        ),
        (named("Connection: Idempotency-Key\r\n"), "idempotency-key"),
        (
            named("Connection: close\r\nConnection: authorization\r\n"),
            "authorization",
        ),
        (
            named("Connection: close\r\nConnection: content-type\r\n"),
            "content-type",
        ),
        (
            named("Connection: close\r\nConnection: content-length\r\n"),
            "content-length",
        ),
        (
            named("Connection: close, x-anything\r\nX-Anything: 1\r\n"),
            "x-anything",
        ),
        (named("Connection: x-anything\r\n"), "x-anything"),
    ] {
        let mut client = TcpStream::connect(relay.address).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let seen = timeout(WAIT, relay.upstream.recv()).await.unwrap().unwrap();
        assert_eq!(
            seen.lines().next(),
            Some("POST /v1/emails/send HTTP/1.1"),
            "{request:.300}"
        );
        // The client's Content-Length is dropped too; the proxy's HTTP client writes the length of the body it sends.
        if dropped != "content-length" {
            assert!(
                values(&seen, dropped).is_empty(),
                "{dropped} reached the upstream"
            );
        }
        if dropped == "idempotency-key" {
            assert!(seen.ends_with(BODY), "the body as sent, without its key");
        }
        drop(client);
        assert!(relay.statements.try_recv().is_err(), "{request:.300}");
    }
    let get = format!(
        "GET /v1/emails/em_1 HTTP/1.1\r\nHost: api.example\r\nConnection: authorization\r\nAuthorization: Bearer {KEY}\r\n\r\n"
    );
    let mut client = TcpStream::connect(relay.address).await.unwrap();
    client.write_all(get.as_bytes()).await.unwrap();
    let seen = timeout(WAIT, relay.upstream.recv()).await.unwrap().unwrap();
    assert!(seen.starts_with("GET /v1/emails/em_1 HTTP/1.1\r\n"));
    drop(client);
    quiet(&mut relay).await;
    // Close and keep-alive name no header: still owned.
    for connection in [
        "Connection: close\r\n",
        "Connection: keep-alive\r\n",
        "Connection: Keep-Alive, close\r\n",
        "",
    ] {
        let mut server = server(vec![decided(ALLOWED), nothing()]).await;
        let request = named(connection);
        let mut client = TcpStream::connect(server.address).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        sent_as(
            &SEND_KEY,
            &timeout(WAIT, server.statements.recv())
                .await
                .unwrap()
                .unwrap(),
        );
        sent_as(
            &SEND_WAKE,
            &timeout(WAIT, server.statements.recv())
                .await
                .unwrap()
                .unwrap(),
        );
        drop(client);
        quiet(&mut server).await;
    }
}

static MINUTE_HELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(8);
static MINUTE_STALLED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(8);

/// Forty 401s relayed for a credentialed request: the failed-request budget of this minute, used up.
async fn fail_forty(server: &mut Server) {
    let domains = format!(
        "GET /v1/domains HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\n\r\n"
    );
    for _ in 0..40 {
        assert!(
            exchange(server.address, &domains)
                .await
                .ends_with("upstream")
        );
        server.upstream.recv().await.unwrap();
    }
    assert_eq!(server.owned.failures.count(&digest("127.0.0.1")), 40);
}

/// The next failed request of the minute, owned: refused, and the database untouched.
async fn refused_41st(server: &mut Server) {
    let get = format!(
        "GET /v1/emails/em_1 HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\n\r\n"
    );
    let answer = exchange(server.address, &get).await;
    let (status, _, body) = read(&answer);
    assert_eq!(status, 429);
    assert!(
        body.starts_with(r#"{"error":{"code":"PUBLIC_RATE_LIMITED","#),
        "{body}"
    );
}

#[tokio::test]
async fn a_request_that_began_a_minute_earlier_does_not_reset_the_failed_request_budget() {
    let clock = || MINUTE_HELD.load(std::sync::atomic::Ordering::SeqCst);
    let set = |minute| MINUTE_HELD.store(minute, std::sync::atomic::Ordering::SeqCst);
    let mut held = Vec::new();
    let mut replies = Vec::new();
    for _ in 0..2 {
        let (release, released) = oneshot::channel();
        held.push(release);
        replies.push(Reply::Held(released));
    }
    // The second request's S1 runs once the first's connection is back: one fails (no row), one is admitted.
    let options = Options {
        clock,
        ..Options::default()
    };
    let (postgres, statements) = crate::db::tests::stand_in(replies).await;
    let mut server = serve_on(postgres, statements, Options { ..options }).await;
    set(8);
    let first = {
        let address = server.address;
        tokio::spawn(async move { exchange(address, &post(BODY, Some("k1"))).await })
    };
    sent_as(
        &SEND_KEY,
        &timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap(),
    );
    set(9);
    fail_forty(&mut server).await;
    for release in held {
        release.send(()).unwrap();
    }
    let (status, ..) = read(&first.await.unwrap());
    assert_eq!(status, 401, "began in minute 8, failed in minute 9");
    assert_eq!(server.owned.failures.count(&digest("127.0.0.1")), 40);
    refused_41st(&mut server).await;
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_send_body_held_across_the_minute_is_checked_in_the_minute_it_arrives() {
    let clock = || MINUTE_STALLED.load(std::sync::atomic::Ordering::SeqCst);
    let set = |minute| MINUTE_STALLED.store(minute, std::sync::atomic::Ordering::SeqCst);
    let options = Options {
        clock,
        ..Options::default()
    };
    let mut server = serving_with(vec![decided(ALLOWED), nothing()], options).await;
    set(8);
    let request = post(BODY, Some("k1"));
    let (first, rest) = request.split_at(request.len() - 20);
    let mut client = TcpStream::connect(server.address).await.unwrap();
    client.write_all(first.as_bytes()).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    set(9);
    fail_forty(&mut server).await;
    client.write_all(rest.as_bytes()).await.unwrap();
    let mut answer = String::new();
    timeout(
        WAIT,
        tokio::io::AsyncReadExt::read_to_string(&mut client, &mut answer),
    )
    .await
    .unwrap()
    .unwrap();
    let (status, _, body) = read(&answer);
    assert_eq!(status, 429, "{body}");
    assert!(body.starts_with(r#"{"error":{"code":"PUBLIC_RATE_LIMITED","#));
    assert_eq!(
        server.owned.failures.count(&digest("127.0.0.1")),
        40,
        "minute 9's budget kept"
    );
    refused_41st(&mut server).await;
    quiet(&mut server).await;
}
#[tokio::test]
async fn a_statement_past_its_deadline_is_answered_once_and_its_connection_never_reused() {
    let (release, released) = oneshot::channel();
    let options = Options {
        deadline: Duration::from_millis(300),
        ..Options::default()
    };
    let replies = vec![Reply::Held(released), Reply::Error("XX000", "x")];
    let mut server = serving_with(replies, options).await;
    let started = std::time::Instant::now();
    let answer = exchange(server.address, &post(BODY, Some("k1"))).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    let (status, head, body) = read(&answer);
    let message = "The send result is unknown. Check the send before retrying, or use the same Idempotency-Key.";
    assert!(values(head, "retry-after").is_empty());
    assert_eq!(
        (status, body),
        (
            503,
            envelope(head, "SEND_RESULT_UNKNOWN", message, false, "").as_str()
        )
    );
    sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
    // Sent once, and still running: its connection stays out of the pool, and nothing passed through.
    sleep(Duration::from_millis(150)).await;
    assert!(server.statements.try_recv().is_err(), "sent again");
    assert!(server.upstream.try_recv().is_err(), "passed through");
    assert_eq!(server.owned.db.connections(), 1);
    // Once Postgres answers it, an empty query behind it is answered too, and the connection is closed.
    release.send(()).unwrap();
    let fence = timeout(WAIT, server.statements.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (fence.tags.as_str(), fence.parse.as_slice()),
        ("Q", &b"\0"[..])
    );
    timeout(WAIT, async {
        while server.owned.db.connections() > 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // The next request gets a new connection (the stand-in serves one at a time, so the old one has ended).
    let (status, ..) = read(&exchange(server.address, &post(BODY, Some("k2"))).await);
    assert_eq!(status, 500);
    sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
    assert_eq!(server.owned.db.connections(), 1);
    quiet(&mut server).await;
}
