//! POST /v1/emails/batch over HTTP, against the Postgres and upstream stand-ins: one statement for the whole batch, each
//! answer's exact bytes, the wakes, and what passes through.

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use tokio_postgres::types::Type;

use super::tests::{
    Cells, Options, Server, jsonb, nothing, read, row, sent_as, server, serving_with, text,
};
use crate::auth::digest;
use crate::db::tests::Reply;
use crate::db::{SEND_KEY, SEND_NOKEY, SEND_WAKE};
use crate::proxy::tests::{WAIT, exchange, values};
use crate::send::{self, Submission};

const KEY: &str = "nm_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A batch of n plain mails, the i-th to r<i>@example.net.
fn batch(n: usize) -> String {
    let item = |i: usize| {
        format!(
            r#"{{"from":"sender@example.com","to":"r{i}@example.net","subject":"Hello {i}","text":"Hi there"}}"#
        )
    };
    format!(
        r#"{{"emails":[{}]}}"#,
        (0..n).map(item).collect::<Vec<_>>().join(",")
    )
}

fn post(body: &str, key: Option<&str>) -> String {
    let key = key
        .map(|key| format!("Idempotency-Key: {key}\r\n"))
        .unwrap_or_default();
    format!(
        "POST /v1/emails/batch HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\n{key}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The decision send_admission gives a batch it allowed: each mail in the region named.
fn allowed(regions: &[&str]) -> String {
    let mails: Vec<String> = regions
        .iter()
        .map(|region| format!(r#"{{"region":"{region}","binding":null,"connection":null}}"#))
        .collect();
    format!(
        r#"{{"allowed":true,"mails":[{}],"billing":null,"assets":[],"shared":false}}"#,
        mails.join(",")
    )
}

fn s1(used: Option<i32>, decision: Option<&str>, ineligible: Option<&str>) -> Cells {
    vec![
        ("workspace_id", Type::TEXT, text("ws_1")),
        ("permissions", Type::JSONB, jsonb(r#"["send"]"#)),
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
    row(vec![s1(Some(1), Some(decision), None)])
}

fn holds(bytes: &[u8], text: &str) -> usize {
    bytes
        .windows(text.len())
        .filter(|window| *window == text.as_bytes())
        .count()
}

fn admit_timed(head: &str) -> bool {
    let timings = values(head, "server-timing");
    timings
        .first()
        .is_some_and(|value| value.starts_with("admit-db;dur="))
}

fn envelope(head: &str, code: &str, message: &str, retryable: bool, extra: &str) -> String {
    let id = values(head, "x-request-id")[0];
    format!(
        r#"{{"error":{{"code":"{code}","message":"{message}","requestId":"{id}","retryable":{retryable}{extra}}}}}"#
    )
}

async fn quiet(server: &mut Server) {
    sleep(Duration::from_millis(150)).await;
    assert!(
        server.statements.try_recv().is_err(),
        "a statement too many"
    );
    assert!(server.upstream.try_recv().is_err(), "passed through");
}

/// The ids of a 202 body, in order.
fn ids(body: &str) -> Vec<String> {
    body.split(r#"{"id":""#)
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_new_batch_is_one_statement_and_one_wake_per_region() {
    for (n, key) in [
        (1, Some("k1")),
        (2, Some("k2")),
        (100, Some("k100")),
        (2, None),
    ] {
        let regions: Vec<&str> = (0..n).map(|i| ["us-east-1", "eu-west-1"][i % 2]).collect();
        let mut server = server(vec![decided(&allowed(&regions)), nothing()]).await;
        let body = batch(n);
        let answer = exchange(server.address, &post(&body, key)).await;
        let (status, head, got) = read(&answer);
        assert_eq!(status, 202, "{got:.300}");
        let ids = ids(got);
        assert_eq!(ids.len(), n);
        assert!(
            ids.iter()
                .all(|id| id.starts_with("email_") && id.len() == 38)
        );
        let mut distinct = ids.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), n, "one id per mail");
        let owned = send::owned_batch(body.as_bytes(), key).unwrap();
        assert_eq!(got, owned.answer(&ids));
        assert!(admit_timed(head));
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
        assert_eq!(holds(&admission.bind, &format!(r#""billable":{n}"#)), 1);
        for id in &ids {
            assert_eq!(
                holds(&admission.bind, id),
                if key.is_some() { 2 } else { 1 },
                "rows and the claim's receipt"
            );
        }
        if key.is_some() {
            assert_eq!(holds(&admission.bind, "/v1/emails/batch"), 4);
            assert_eq!(holds(&admission.bind, "/v1/emails/send"), 0);
            assert_eq!(holds(&admission.bind, &owned.request_hash()), 2);
        }
        let wake = timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap();
        sent_as(&SEND_WAKE, &wake);
        assert_eq!(holds(&wake.bind, ":us-east-1"), 1);
        assert_eq!(holds(&wake.bind, ":eu-west-1"), usize::from(n > 1));
        quiet(&mut server).await;
        let counted = server.owned.health.counted();
        assert_eq!(
            counted[0],
            ("route".into(), "POST /v1/emails/batch".into(), 1)
        );
    }
}

#[tokio::test]
async fn the_wakes_are_the_distinct_regions_in_order_with_the_last_connections_account() {
    let decision = r#"{"allowed":true,"mails":[{"region":"eu-west-1","connection":null},{"region":"us-east-1","connection":{"aws_account_id":"111122223333"}},{"region":"eu-west-1","connection":null},{"region":"ap-south-1","connection":{"aws_account_id":"444455556666"}}]}"#;
    let mut server = server(vec![decided(decision), Reply::Error("57P01", "x")]).await;
    let (status, ..) = read(&exchange(server.address, &post(&batch(4), None)).await);
    assert_eq!(status, 202);
    server.statements.recv().await.unwrap();
    let wake = timeout(WAIT, server.statements.recv())
        .await
        .unwrap()
        .unwrap();
    let keys = [
        "444455556666:eu-west-1",
        "444455556666:us-east-1",
        "444455556666:ap-south-1",
    ];
    let at: Vec<usize> = keys
        .iter()
        .map(|key| {
            assert_eq!(holds(&wake.bind, key), 1, "{key}");
            wake.bind
                .windows(key.len())
                .position(|w| w == key.as_bytes())
                .unwrap()
        })
        .collect();
    assert!(
        at.windows(2).all(|pair| pair[0] < pair[1]),
        "first seen first"
    );
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_batch_replay_answers_the_stored_receipts_with_each_mails_fresh_warnings() {
    let body = batch(2).replace("r1@example.net", "noreply@acme.com");
    let hash = send::owned_batch(body.as_bytes(), Some("k1"))
        .unwrap()
        .request_hash();
    let stored = r#"{"data":[{"id":"email_a","status":"queued","simulated":true},{"id":"email_b","status":"queued","simulated":true}]}"#;
    let decision = format!(
        r#"{{"previous":{stored},"hash":"{hash}","createdAt":"2026-11-29T10:00:00+00:00"}}"#
    );
    let mut replayed = server(vec![decided(&decision)]).await;
    let answer = exchange(replayed.address, &post(&body, Some("k1"))).await;
    let (status, head, got) = read(&answer);
    assert_eq!(status, 202);
    assert_eq!(
        got,
        r#"{"data":[{"id":"email_a","status":"queued","simulated":true},{"id":"email_b","status":"queued","simulated":true,"warnings":[{"email":"noreply@acme.com","risk":"role","suggestion":null}]}]}"#
    );
    assert!(admit_timed(head));
    sent_as(&SEND_KEY, &replayed.statements.recv().await.unwrap());
    quiet(&mut replayed).await;
    // A stored list that is not one plain receipt per mail is not guessed at.
    let internal = "Unexpected server failure. Use the request ID to locate the server log.";
    for stored in [
        r#"{"data":[{"id":"email_a","status":"queued","simulated":true}]}"#,
        r#"{"id":"email_a","status":"queued","simulated":true}"#,
        r#"{"data":[{"id":"email_a","status":"queued","simulated":true},{"id":"email_b","status":"queued","simulated":true,"screen":{"status":"passed"}}]}"#,
    ] {
        let decision = format!(r#"{{"previous":{stored},"hash":"{hash}"}}"#);
        let mut again = server(vec![decided(&decision)]).await;
        let answer = exchange(again.address, &post(&body, Some("k1"))).await;
        let (status, head, got) = read(&answer);
        assert_eq!(
            (status, got),
            (
                500,
                envelope(head, "INTERNAL_ERROR", internal, false, "").as_str()
            ),
            "{stored}"
        );
        again.statements.recv().await.unwrap();
        quiet(&mut again).await;
    }
}

#[tokio::test]
async fn a_refusal_names_its_item_and_a_batch_wide_one_names_none() {
    let internal = "Unexpected server failure. Use the request ID to locate the server log.";
    let forbidden =
        "This API key cannot send from this domain or its parent domain. Needs Send email.";
    let required = r#","required":{"permission":"sendEmail","level":"on"}"#;
    for (decision, status, code, message, retryable, extra, permission) in [
        (
            r#"{"allowed":false,"code":"SENDER_DOMAIN_FORBIDDEN","item":2,"billing":null}"#,
            403,
            "SENDER_DOMAIN_FORBIDDEN",
            forbidden,
            false,
            format!(r#","field":"emails.2.from"{required}"#),
            Some("send_email=on"),
        ),
        (
            r#"{"allowed":false,"billing":null,"code":"SENDER_DOMAIN_NOT_ASSIGNED","item":2,"owner":"snd_a1","sender":null}"#,
            403,
            "SENDER_DOMAIN_NOT_ASSIGNED",
            "This domain is assigned to sender snd_a1: send as that sender (senderId, or a key made for it).",
            false,
            r#","field":"emails.2.from""#.to_owned(),
            None,
        ),
        (
            r#"{"allowed":false,"code":"REGION_NOT_CONFIGURED","item":1}"#,
            422,
            "REGION_NOT_CONFIGURED",
            "The requested SES region is not enabled.",
            false,
            r#","field":"emails.1.region""#.to_owned(),
            None,
        ),
        (
            r#"{"allowed":false,"code":"ENCODED_MESSAGE_TOO_LARGE","item":0}"#,
            413,
            "ENCODED_MESSAGE_TOO_LARGE",
            "Estimated encoded MIME exceeds the 40 MB message limit, Amazon SES's maximum.",
            false,
            r#","field":"emails.0""#.to_owned(),
            None,
        ),
        // No item: the field as a single send names it.
        (
            r#"{"allowed":false,"code":"SENDER_DOMAIN_FORBIDDEN"}"#,
            403,
            "SENDER_DOMAIN_FORBIDDEN",
            forbidden,
            false,
            format!(r#","field":"from"{required}"#),
            Some("send_email=on"),
        ),
        // Batch-wide: no item, no prefix.
        (
            r#"{"allowed":false,"code":"PENDING_EMAIL_LIMIT_EXCEEDED","cap":10000}"#,
            429,
            "PENDING_EMAIL_LIMIT_EXCEEDED",
            "This submission exceeds the outstanding email limit of 10000 for this workspace. Wait for queued mail to dispatch before retrying.",
            true,
            String::new(),
            None,
        ),
        (
            r#"{"allowed":false,"code":"REGION_SETTINGS_NOT_INITIALIZED"}"#,
            503,
            "REGION_SETTINGS_NOT_INITIALIZED",
            "Run database migrations to initialize SES region settings.",
            false,
            String::new(),
            None,
        ),
        (
            r#"{"allowed":false,"code":"BRAND_NEW_REFUSAL","item":1}"#,
            500,
            "INTERNAL_ERROR",
            "Unknown admission refusal BRAND_NEW_REFUSAL.",
            false,
            String::new(),
            None,
        ),
        // An item that is not an index: not guessed at.
        (
            r#"{"allowed":false,"code":"REGION_NOT_CONFIGURED","item":"1"}"#,
            500,
            "INTERNAL_ERROR",
            internal,
            false,
            String::new(),
            None,
        ),
        (
            r#"{"allowed":"yes"}"#,
            500,
            "INTERNAL_ERROR",
            internal,
            false,
            String::new(),
            None,
        ),
    ] {
        let mut server = server(vec![decided(decision), nothing()]).await;
        let answer = exchange(server.address, &post(&batch(3), Some("k1"))).await;
        let (got, head, body) = read(&answer);
        assert_eq!(
            (got, body),
            (
                status,
                envelope(head, code, message, retryable, &extra).as_str()
            ),
            "{decision}"
        );
        assert_eq!(
            values(head, "nightmail-required-permission")
                .first()
                .copied(),
            permission
        );
        assert!(values(head, "retry-after").is_empty());
        assert!(admit_timed(head));
        server.statements.recv().await.unwrap();
        quiet(&mut server).await;
    }
}

#[tokio::test]
async fn ineligible_recipients_across_items_name_their_index() {
    let ineligible = r#"[{"ord":0,"email":"r0@example.net","reason":"hard_bounce"},{"ord":2,"email":"r2@example.net","reason":"complaint"}]"#;
    let mut server = server(vec![
        row(vec![s1(
            Some(1),
            Some(&allowed(&["us-east-1"; 3])),
            Some(ineligible),
        )]),
        nothing(),
    ])
    .await;
    let answer = exchange(server.address, &post(&batch(3), Some("k1"))).await;
    let (status, head, got) = read(&answer);
    let extra = r#","field":"emails.0.to","details":[{"index":0,"email":"r0@example.net","reason":"hard_bounce"},{"index":2,"email":"r2@example.net","reason":"complaint"}]"#;
    let message = "Recipient r0@example.net is not eligible for delivery (hard_bounce).";
    assert_eq!(
        (status, got),
        (
            422,
            envelope(head, "RECIPIENT_INELIGIBLE", message, false, extra).as_str()
        )
    );
    server.statements.recv().await.unwrap();
    quiet(&mut server).await;
}

#[tokio::test]
async fn a_failed_statement_is_answered_here_once_and_never_passed_through() {
    let unavailable = "The database is briefly unavailable. Retry the request.";
    let unknown = "The send result is unknown. Check the send before retrying, or use the same Idempotency-Key.";
    for (reply, code, message, retry) in [
        (Reply::HangUp, "SEND_RESULT_UNKNOWN", unknown, false),
        (
            Reply::Error("55P03", "lock timeout"),
            "DATABASE_UNAVAILABLE",
            unavailable,
            true,
        ),
    ] {
        let mut server = server(vec![reply]).await;
        let answer = exchange(server.address, &post(&batch(3), Some("k1"))).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 503);
        assert_eq!(body, envelope(head, code, message, retry, ""));
        assert_eq!(
            values(head, "retry-after"),
            if retry { vec!["1"] } else { vec![] }
        );
        sent_as(&SEND_KEY, &server.statements.recv().await.unwrap());
        quiet(&mut server).await;
    }
    let (release, released) = oneshot::channel();
    let options = Options {
        checkout: Duration::from_millis(300),
        ..Options::default()
    };
    let mut server = serving_with(vec![Reply::Held(released)], options).await;
    let first = {
        let address = server.address;
        tokio::spawn(async move { exchange(address, &post(&batch(2), Some("k1"))).await })
    };
    sent_as(
        &SEND_KEY,
        &timeout(WAIT, server.statements.recv())
            .await
            .unwrap()
            .unwrap(),
    );
    let answer = exchange(server.address, &post(&batch(2), Some("k2"))).await;
    let (status, head, body) = read(&answer);
    assert_eq!(
        (status, body),
        (
            503,
            envelope(head, "DATABASE_UNAVAILABLE", unavailable, true, "").as_str()
        )
    );
    release.send(()).unwrap();
    assert_eq!(read(&first.await.unwrap()).0, 401);
    quiet(&mut server).await;
}

#[tokio::test]
async fn what_this_server_does_not_answer_reaches_the_upstream_as_it_came() {
    // A key an approval made: after one statement that wrote nothing, with the body read.
    let mut cells = s1(None, None, None);
    cells[3].2 = text("g1");
    let mut granted = server(vec![row(vec![cells])]).await;
    let request = post(&batch(3), Some("k1"));
    assert!(
        exchange(granted.address, &request)
            .await
            .ends_with("upstream")
    );
    sent_as(&SEND_KEY, &granted.statements.recv().await.unwrap());
    let seen = granted.upstream.recv().await.unwrap();
    quiet(&mut granted).await;
    let options = Options {
        sends: false,
        ..Options::default()
    };
    let mut off = serving_with(vec![], options).await;
    assert!(exchange(off.address, &request).await.ends_with("upstream"));
    assert_eq!(
        seen,
        off.upstream.recv().await.unwrap(),
        "the bytes TypeScript gets without this server"
    );
    assert!(seen.ends_with(&batch(3)));
    quiet(&mut off).await;
    // A key made for a child sender: the same one statement, and the same bytes TypeScript gets without this server.
    let mut cells = s1(None, None, None);
    cells[13].2 = text("snd_1");
    let mut sender = server(vec![row(vec![cells])]).await;
    assert!(
        exchange(sender.address, &request)
            .await
            .ends_with("upstream")
    );
    sent_as(&SEND_KEY, &sender.statements.recv().await.unwrap());
    assert_eq!(sender.upstream.recv().await.unwrap(), seen);
    quiet(&mut sender).await;
    // Bodies and heads this server does not own.
    let mut relay = server(vec![]).await;
    let items_101 = batch(101);
    let item_html = batch(3).replacen(r#""text":"Hi there""#, r#""html":"<p>x</p>""#, 2);
    for request in [
        post(&items_101, Some("k1")),
        post(&item_html, Some("k1")),
        post(
            &batch(2).replace(r#"{"emails""#, r#"{"extra":"x","emails""#),
            Some("k1"),
        ),
        post(r#"{"emails":[]}"#, Some("k1")),
        // An Idempotency-Key TypeScript refuses (a space).
        post(&batch(1), Some("a b")),
        post(&batch(2), Some("k1")).replacen(
            "Connection: close\r\n",
            "Connection: close, idempotency-key\r\n",
            1,
        ),
        post(&batch(2), Some("k1")).replacen("/v1/emails/batch ", "/v1/emails/batch?x=1 ", 1),
    ] {
        let mut client = TcpStream::connect(relay.address).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let seen = timeout(WAIT, relay.upstream.recv()).await.unwrap().unwrap();
        assert!(seen.starts_with("POST /v1/emails/batch"), "{request:.200}");
        drop(client);
        assert!(relay.statements.try_recv().is_err(), "{request:.200}");
    }
    quiet(&mut relay).await;
}

/// An index the database gives that names no mail of this request is never written into the answer.
#[tokio::test]
async fn an_item_or_ord_outside_the_batch_is_the_logged_500() {
    let internal = "Unexpected server failure. Use the request ID to locate the server log.";
    let forbidden =
        "This API key cannot send from this domain or its parent domain. Needs Send email.";
    for n in [1_usize, 3] {
        for item in [n - 1, n, n + 1] {
            let decision =
                format!(r#"{{"allowed":false,"code":"SENDER_DOMAIN_FORBIDDEN","item":{item}}}"#);
            let mut server = server(vec![decided(&decision)]).await;
            let answer = exchange(server.address, &post(&batch(n), Some("k1"))).await;
            let (status, head, body) = read(&answer);
            let expected = if item < n {
                let extra = format!(
                    r#","field":"emails.{item}.from","required":{{"permission":"sendEmail","level":"on"}}"#
                );
                (
                    403,
                    envelope(head, "SENDER_DOMAIN_FORBIDDEN", forbidden, false, &extra),
                )
            } else {
                (500, envelope(head, "INTERNAL_ERROR", internal, false, ""))
            };
            assert_eq!(
                (status, body),
                (expected.0, expected.1.as_str()),
                "{n} items, item {item}"
            );
            server.statements.recv().await.unwrap();
            quiet(&mut server).await;
        }
        let row = |ord: usize| {
            format!(r#"{{"ord":{ord},"email":"r@example.net","reason":"hard_bounce"}}"#)
        };
        for (rows, in_range) in [
            (format!("[{}]", row(n - 1)), true),
            (format!("[{}]", row(n)), false),
            (format!("[{},{}]", row(0), row(n)), false),
            (format!("[{},{}]", row(0), row(n + 1)), false),
        ] {
            let mut server = server(vec![
                row_reply(&allowed(&vec!["us-east-1"; n]), &rows),
                nothing(),
            ])
            .await;
            let answer = exchange(server.address, &post(&batch(n), Some("k1"))).await;
            let (status, head, body) = read(&answer);
            if in_range {
                let extra = format!(
                    r#","field":"emails.{}.to","details":[{{"index":{},"email":"r@example.net","reason":"hard_bounce"}}]"#,
                    n - 1,
                    n - 1
                );
                let message = "Recipient r@example.net is not eligible for delivery (hard_bounce).";
                assert_eq!(
                    (status, body),
                    (
                        422,
                        envelope(head, "RECIPIENT_INELIGIBLE", message, false, &extra).as_str()
                    )
                );
            } else {
                assert_eq!(
                    (status, body),
                    (
                        500,
                        envelope(head, "INTERNAL_ERROR", internal, false, "").as_str()
                    ),
                    "{rows}"
                );
            }
            server.statements.recv().await.unwrap();
            quiet(&mut server).await;
        }
    }
}

fn row_reply(decision: &str, ineligible: &str) -> Reply {
    row(vec![s1(Some(1), Some(decision), Some(ineligible))])
}

#[test]
fn a_wake_key_postgres_would_refuse_is_left_out_and_the_rest_kept_in_order() {
    let key = |n: usize| "r".repeat(n);
    let (kept, dropped) = super::notifiable(vec![
        ":a".into(),
        key(8000),
        ":b".into(),
        key(7999),
        key(9000),
    ]);
    assert_eq!(kept, [":a".to_owned(), ":b".to_owned(), key(7999)]);
    assert!(dropped);
    // UTF-8 bytes, not characters.
    let (kept, dropped) = super::notifiable(vec!["é".repeat(3999), "é".repeat(4000)]);
    assert_eq!((kept.len(), dropped), (1, true));
    assert_eq!(
        super::notifiable(vec![":a".into()]),
        (vec![":a".to_owned()], false)
    );
}

#[tokio::test]
async fn one_over_long_wake_does_not_cancel_the_others() {
    let long = format!(":{}", "r".repeat(8000));
    // Some fit: one statement with those, in order, and the line once.
    let mut some = server(vec![nothing()]).await;
    let keys = vec![
        ":eu-west-1".to_owned(),
        long.clone(),
        ":us-east-1".to_owned(),
    ];
    let lines =
        super::wake_dispatcher(some.owned.clone(), keys, crate::respond::RequestId::new()).await;
    assert_eq!(lines, 1);
    let wake = some.statements.recv().await.unwrap();
    sent_as(&SEND_WAKE, &wake);
    let at = |key: &[u8]| wake.bind.windows(key.len()).position(|w| w == key).unwrap();
    assert!(at(b":eu-west-1") < at(b":us-east-1"));
    assert_eq!(holds(&wake.bind, &"r".repeat(100)), 0);
    quiet(&mut some).await;
    // None fit: no statement, the line once.
    let mut none = server(vec![]).await;
    let lines = super::wake_dispatcher(
        none.owned.clone(),
        vec![long.clone(), long.clone()],
        crate::respond::RequestId::new(),
    )
    .await;
    assert_eq!(lines, 1);
    quiet(&mut none).await;
    // All fit and S2 succeeds: no line.
    let mut all = server(vec![nothing()]).await;
    let lines = super::wake_dispatcher(
        all.owned.clone(),
        vec![":us-east-1".into()],
        crate::respond::RequestId::new(),
    )
    .await;
    assert_eq!(lines, 0);
    all.statements.recv().await.unwrap();
    quiet(&mut all).await;
}

#[tokio::test]
async fn a_send_whose_region_cannot_be_notified_answers_202_and_sends_no_wake() {
    let region = "r".repeat(8000);
    let decision =
        format!(r#"{{"allowed":true,"mails":[{{"region":"{region}","connection":null}}]}}"#);
    let single = r#"{"from":"sender@example.com","to":"r0@example.net","subject":"Hello 0","text":"Hi there"}"#;
    let send = format!(
        "POST /v1/emails/send HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{single}",
        single.len()
    );
    for request in [post(&batch(1), Some("k1")), send] {
        let mut answered = server(vec![decided(&decision), nothing()]).await;
        let answer = exchange(answered.address, &request).await;
        assert_eq!(read(&answer).0, 202, "{request:.80}");
        answered.statements.recv().await.unwrap();
        quiet(&mut answered).await;
    }
    // The line for it is wake_dispatcher's, once: one_over_long_wake_does_not_cancel_the_others.
    let mut once = server(vec![]).await;
    let lines = super::wake_dispatcher(
        once.owned.clone(),
        vec![format!(":{region}")],
        crate::respond::RequestId::new(),
    )
    .await;
    assert_eq!(lines, 1);
    quiet(&mut once).await;
}
