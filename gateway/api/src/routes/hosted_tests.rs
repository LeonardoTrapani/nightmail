//! POST /v1/emails/send with NIGHTMAIL_RS_SENDS=hosted-screened, over HTTP against the Postgres and upstream stand-ins:
//! TypeScript's recorded runs statement by statement and parameter by parameter (gateway/api/fixtures/hosted), every
//! refusal, the daily limit's side effects, the claim's states, a database failing at each position, and what passes
//! through before any statement. The recorded runs' screens are the classifier client's own, at its loopback fake; where
//! the answer is not what a test is about they are scripted (hosted/tests.rs Script).

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tokio::time::{Instant, advance, sleep, timeout};
use tokio_postgres::types::Type;

use super::tests::{Cells, Options, Server, jsonb, nothing, read, row, sent_as, serve_on, text};
use crate::auth::digest;
use crate::classify;
use crate::db::Statement;
use crate::db::hosted::{grants, side_effects, statements};
use crate::db::tests::{Connected, Reply, Seen, stand_in, stand_in_each};
use crate::hosted::tests::{Hold, Script, case, deployed, fixture, loaded, production, vectors};
use crate::hosted::{Hosted, Settings};
use crate::proxy::tests::{WAIT, exchange, values};
use crate::send;

const KEY: &str = "nm_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const BODY: &str = r#"{"from":"sender@hosted.example","to":"reader@example.net","subject":"Your receipt","text":"Thanks for your order."}"#;
const WORKSPACE: &str = "ws_1";
const KEY_ID: &str = "key_1";

fn post(body: &str, key: Option<&str>) -> String {
    let key = key
        .map(|key| format!("Idempotency-Key: {key}\r\n"))
        .unwrap_or_default();
    format!(
        "POST /v1/emails/send HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\n{key}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

// ----- The scripted database -----------------------------------------------------------------------------------------

/// The credential statement's row.
fn credential(workspace: &str, permissions: &str, used: Option<i32>, grant: Option<&str>) -> Cells {
    vec![
        ("id", Type::TEXT, text(KEY_ID)),
        ("workspace_id", Type::TEXT, text(workspace)),
        ("key_id", Type::TEXT, text(KEY_ID)),
        ("permissions", Type::JSONB, jsonb(permissions)),
        ("domains", Type::JSONB, jsonb("[]")),
        ("grant_id", Type::TEXT, grant.and_then(text)),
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
    ]
}

fn working() -> Reply {
    row(vec![credential(WORKSPACE, r#"["send"]"#, Some(1), None)])
}
fn claim(state: Option<&str>) -> Reply {
    row(vec![vec![("state", Type::JSONB, state.and_then(jsonb))]])
}
fn precheck(decision: &str, probation: Option<&str>) -> Reply {
    row(vec![vec![
        ("s", Type::JSONB, jsonb(decision)),
        ("probation", Type::TEXT, probation.and_then(text)),
    ]])
}
fn limits() -> Reply {
    row(vec![vec![
        ("statement", Type::TEXT, text("15min")),
        ("lock", Type::TEXT, text("3s")),
    ]])
}
fn admission(decision: &str, ineligible: Option<&str>) -> Reply {
    row(vec![vec![
        ("s", Type::JSONB, jsonb(decision)),
        ("ineligible", Type::JSONB, ineligible.and_then(jsonb)),
    ]])
}
fn recipient(email: &str, reason: &str) -> Reply {
    row(vec![vec![
        ("ord", Type::INT4, Some(0_i32.to_be_bytes().into())),
        ("email", Type::TEXT, text(email)),
        ("reason", Type::TEXT, text(reason)),
    ]])
}

/// A connection as send_admission resolves one.
fn allowed(kind: &str, tier: &str, account: &str, region: &str) -> String {
    json!({
        "allowed": true, "billing": null, "assets": [], "shared": kind == "shared",
        "mails": [{ "region": region, "binding": null, "connection":
            { "kind": kind, "pool_tier": tier, "legacy_names": false, "aws_account_id": account } }],
    })
    .to_string()
}
fn shared() -> String {
    allowed("shared", "standard", "009882681002", "us-east-2")
}

async fn serving(replies: Vec<Reply>, settings: Settings, script: Script) -> Server {
    serving_as(replies, Hosted::scripted(settings, script)).await
}
async fn serving_as(replies: Vec<Reply>, hosted: Hosted) -> Server {
    let (postgres, statements) = stand_in(replies).await;
    let options = Options {
        sends: false,
        hosted: Some(hosted),
        ..Options::default()
    };
    serve_on(postgres, statements, options).await
}

/// A statement's name as the manifest gives it: a command's own text (BEGIN), else the embedded statement whose text this
/// is, sent unnamed with its declared types in one round trip.
fn name(seen: &Seen) -> String {
    if seen.tags == "Q" {
        let text = seen.parse.strip_suffix(b"\0").unwrap();
        return String::from_utf8(text.to_vec()).unwrap();
    }
    let every = statements().into_iter().chain(side_effects());
    for statement in every.chain(grants()) {
        if seen
            .parse
            .starts_with(format!("\0{}\0", statement.sql).as_bytes())
        {
            sent_as(statement, seen);
            return statement.name.to_owned();
        }
    }
    panic!(
        "a statement no fixture holds: {:?}",
        String::from_utf8_lossy(&seen.parse)
    );
}

/// The statements the database saw, once the answer is written; `more` of them after it (the wake).
async fn seen(server: &mut Server, count: usize) -> Vec<Seen> {
    let mut all = Vec::new();
    while all.len() < count {
        let next = timeout(WAIT, server.statements.recv()).await;
        all.push(next.expect("a statement").unwrap());
    }
    all
}
async fn none_left(server: &mut Server) {
    sleep(Duration::from_millis(100)).await;
    none_now(server);
}
/// A refusal runs nothing after its answer.
fn none_now(server: &mut Server) {
    if let Ok(seen) = server.statements.try_recv() {
        panic!("a statement too many: {}", name(&seen));
    }
    assert!(server.upstream.try_recv().is_err(), "passed through");
}
async fn sequence(server: &mut Server, count: usize) -> Vec<String> {
    seen(server, count).await.iter().map(name).collect()
}

/// A Bind message's parameters.
fn parameters(seen: &Seen, statement: &Statement) -> Vec<Value> {
    let mut at = VecDeque::from(seen.bind.clone());
    let mut take = |n: usize| -> Vec<u8> { at.drain(..n).collect() };
    while take(1) != [0] {}
    while take(1) != [0] {}
    let short = |bytes: Vec<u8>| usize::from(u16::from_be_bytes(bytes.try_into().unwrap()));
    let formats = short(take(2));
    take(2 * formats);
    let count = short(take(2));
    assert_eq!(count, statement.params.len());
    statement
        .params
        .iter()
        .map(|kind| {
            let length = i32::from_be_bytes(take(4).try_into().unwrap());
            let Ok(length) = usize::try_from(length) else {
                return Value::Null;
            };
            let bytes = take(length);
            match *kind {
                Type::JSONB => {
                    assert_eq!(bytes.first(), Some(&1));
                    serde_json::from_slice(&bytes[1..]).unwrap()
                }
                Type::INT4 => i32::from_be_bytes(bytes.try_into().unwrap()).into(),
                Type::BOOL => (bytes == [1]).into(),
                _ => String::from_utf8(bytes).unwrap().into(),
            }
        })
        .collect()
}
fn parameters_of(all: &[Seen], wanted: &str) -> Vec<Value> {
    let seen = all.iter().find(|seen| name(seen) == wanted).unwrap();
    let mut every = statements()
        .into_iter()
        .chain(side_effects())
        .chain(grants());
    parameters(
        seen,
        every.find(|statement| statement.name == wanted).unwrap(),
    )
}

/// Each step's name in Server-Timing, each with a time.
fn steps(head: &str) -> Vec<String> {
    let timings = values(head, "server-timing");
    assert!(timings.len() < 2);
    timings
        .first()
        .map_or(Vec::new(), |line| {
            line.split(", ").map(str::to_owned).collect()
        })
        .iter()
        .map(|entry: &String| {
            let (name, dur) = entry.split_once(";dur=").unwrap();
            let (whole, tenth) = dur.split_once('.').unwrap();
            assert!(whole.parse::<u32>().is_ok() && tenth.len() == 1, "{entry}");
            name.to_owned()
        })
        .collect()
}

// ----- The recorded runs ---------------------------------------------------------------------------------------------

/// What a recorded run's database answered.
struct Run {
    outcome: &'static str,
    cached: bool,
    /// The admission statement fails.
    fails: bool,
}

/// The run a recorded title names, and whether it has a key; none for what is not owned.
fn run(title: &str) -> Option<(Run, bool)> {
    let (what, keyed) = title.split_once(", ").unwrap();
    let run = |outcome| Run {
        outcome,
        cached: false,
        fails: false,
    };
    let run = match what {
        "pass" => run("pass"),
        "held" => run("held"),
        "reject" => run("reject"),
        "trusted reject" => run("trustedReject"),
        "byo unscreened" => run("byoUnscreened"),
        "cache hit" => Run {
            cached: true,
            ..run("pass")
        },
        "admission throws" => Run {
            fails: true,
            ..run("pass")
        },
        // screen: true and a built-in sender are not owned.
        "byo screen: true oversize" | "builtin sender" => return None,
        other => panic!("a recorded run no test knows: {other}"),
    };
    Some((run, keyed == "key"))
}

/// The replies the database gives a sequence, in order.
fn replies(
    sequence: &[Value],
    workspace: &str,
    decision: &str,
    probation: Option<&str>,
    fails: bool,
) -> Vec<Reply> {
    sequence
        .iter()
        .filter_map(|name| {
            Some(match name.as_str().unwrap() {
                "BEGIN" | "COMMIT" | "ROLLBACK" => return None,
                "credential" | "credential-key" => {
                    row(vec![credential(workspace, r#"["send"]"#, Some(1), None)])
                }
                "claim" => claim(None),
                "precheck" => precheck(decision, probation),
                "screen-calls-settings" => limits(),
                "admission" | "admission-counted" if fails => Reply::Error("XX000", "x"),
                "admission" | "admission-counted" => admission(decision, None),
                "eligibility"
                | "screen-calls-insert"
                | "screen-rejected"
                | "claim-complete"
                | "claim-release"
                | "wake"
                | "limit-notice"
                | "limit-operator-card" => nothing(),
                other => panic!("{other}"),
            })
        })
        .collect()
}

/// Every run the manifest records that this mode owns, for a one-window mail and one of several: the same statements in the
/// same order and transactions, every parameter as the manifest describes it, and TypeScript's answer, receipt, rows and wake.
#[tokio::test]
async fn every_recorded_run_is_reproduced() {
    let manifest = fixture("manifest.json");
    let vectors = vectors();
    let policies: Value =
        serde_json::from_str(include_str!("../../fixtures/send/vectors.json")).unwrap();
    let mut runs = 0;
    for (title, expected) in manifest["recorded"].as_object().unwrap() {
        let Some((run, keyed)) = run(title) else {
            continue;
        };
        for vector_name in [
            "minimal",
            "screen-text-8001-bytes",
            "recipients-10-across-to-cc-bcc-bulk",
        ] {
            let vector = vectors.iter().find(|v| v["name"] == vector_name).unwrap();
            let context = format!("{title}: {vector_name}");
            let body = vector["body"].as_str().unwrap();
            let recorded = &vector["outcomes"][run.outcome];
            let key = keyed.then_some("key-1");
            let windows = vector["measure"]["windows"].as_u64().unwrap() as usize;
            let case = case(run.outcome, windows).unwrap();
            let workspace = recorded["cacheKey"]["workspace"]
                .as_str()
                .unwrap_or(WORKSPACE);
            let (kind, tier, account, region) = match run.outcome {
                "byoUnscreened" => ("byo", "standard", "444455556666", "us-east-2"),
                "trustedReject" => ("shared", "trusted", "009882681002", "us-east-1"),
                _ => ("shared", "standard", "009882681002", "us-east-2"),
            };
            let decision = allowed(kind, tier, account, region);
            let sequence_expected = expected.as_array().unwrap();
            let replies = replies(sequence_expected, workspace, &decision, None, run.fails);
            let (client, fake) =
                classify::tests::answering(case.mode, case.scores.first().copied()).await;
            // A hit is scripted: the client's own cache is its tests'.
            let hosted = if run.cached {
                let mut script = Script::new(case.mode, &case.scores);
                script.cached = true;
                Hosted::scripted(production(), script)
            } else {
                Hosted::asking(production(), client)
            };
            let mut server = serving_as(replies, hosted).await;
            let answer = exchange(server.address, &post(body, key)).await;
            let (status, head, answered) = read(&answer);
            let all = seen(&mut server, sequence_expected.len()).await;
            let names: Vec<Value> = all.iter().map(|seen| name(seen).into()).collect();
            assert_eq!(&names, sequence_expected, "{context}");
            let asked = !run.cached && run.outcome != "byoUnscreened";
            match run.outcome {
                // The first failure ends the asking.
                "held" => assert!((1..=windows).contains(&fake.asked()), "{context}"),
                _ => assert_eq!(fake.asked(), if asked { windows } else { 0 }, "{context}"),
            }
            none_left(&mut server).await;
            runs += 1;

            // The answer, with this request's own IDs in place of the fixture's.
            let request = values(head, "x-request-id")[0];
            let admitting = ["admission", "admission-counted"]
                .into_iter()
                .find(|name| names.contains(&(*name).into()));
            let id = admitting.map_or(String::new(), |name| {
                let rows = &parameters_of(&all, name)[4];
                rows[0]["id"].as_str().unwrap().to_owned()
            });
            let mut mine = answered.replace(request, "req_<ID>");
            if !id.is_empty() {
                mine = mine.replace(&id, "email_<ID>");
            }
            if run.fails {
                assert_eq!(status, 500, "{context}");
                assert!(answered.contains(r#""code":"INTERNAL_ERROR""#), "{context}");
            } else {
                assert_eq!(status, recorded["status"], "{context}");
                assert_eq!(mine, recorded["response"].as_str().unwrap(), "{context}");
            }
            let mut timed = vec![
                "budget-db",
                "claim-db",
                "precheck-db",
                "eligible-db",
                "screen",
                "admit-db",
                "release-db",
            ];
            timed.retain(|step| match *step {
                "claim-db" => keyed,
                "admit-db" => !id.is_empty(),
                "release-db" => keyed && status >= 400,
                _ => true,
            });
            assert_eq!(steps(head), timed, "{context}");

            // The parameters.
            let send = send::owned(body.as_bytes(), key).unwrap();
            let policy = |locks: &str| {
                let mut policy = fixture("policy-prod.json")["policy"].clone();
                let recipients = send.billable();
                let mails = policies["vectors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|v| v["name"] == vector_name);
                let mails = mails.map_or_else(
                    || serde_json::from_str(&send.policy_mails()).unwrap(),
                    |vector| vector["typescript"]["policyMails"].clone(),
                );
                policy["locks"] = locks.into();
                policy["mails"] = mails;
                policy["cost"] = recipients.into();
                policy["marketing"] = if send.is_bulk() { recipients } else { 0 }.into();
                policy["billable"] = recipients.into();
                policy
            };
            let recipients = json!(send.recipients_as_sent());
            let destinations = json!(send.destinations());
            let actor = json!({ "id": KEY_ID, "domains": [] });
            let clock = |value: &Value| {
                let text = value.as_str().unwrap();
                assert!(text.len() == 24 && text.ends_with('Z'), "{text}");
            };
            for seen in &all {
                let named = name(seen);
                let Some(statement) = statements().into_iter().find(|s| s.name == named) else {
                    continue;
                };
                let p = parameters(seen, statement);
                match named.as_str() {
                    "credential" => {
                        assert_eq!(&p[..2], [json!(1200), json!(digest(KEY))]);
                        clock(&p[2]);
                    }
                    "credential-key" => {
                        assert_eq!(
                            &p[..4],
                            [
                                json!(1200),
                                json!(digest(KEY)),
                                json!("/v1/emails/send"),
                                json!("key-1")
                            ]
                        );
                        clock(&p[4]);
                    }
                    "claim" => assert_eq!(
                        p,
                        [workspace, KEY_ID, "/v1/emails/send", "key-1", &send.hash()]
                    ),
                    "claim-release" => {
                        assert_eq!(p, [workspace, KEY_ID, "/v1/emails/send", "key-1"])
                    }
                    "precheck" => assert_eq!(
                        p,
                        [
                            json!(workspace),
                            actor.clone(),
                            policy("none"),
                            json!(workspace)
                        ],
                        "{context}"
                    ),
                    "eligibility" => assert_eq!(
                        p,
                        [
                            json!([{ "ord": 0, "marketing": false, "destinations": destinations, "reply_authors": [], "topic": null }]),
                            json!(workspace),
                        ]
                    ),
                    "screen-rejected" => assert_eq!(
                        p,
                        [
                            json!(workspace),
                            json!([{ "recipients": recipients, "rejected": 1 }])
                        ]
                    ),
                    "screen-calls-settings" => assert_eq!(p, ["2000", "1500"]),
                    "screen-calls-insert" => {
                        assert_eq!(&p[1..], ["15min", "3s"]);
                        let records = p[0].as_array().unwrap();
                        assert_eq!(records.len(), windows, "{context}");
                        assert!(
                            records
                                .iter()
                                .all(|record| record["workspace_id"] == workspace
                                    && record["region"] == region)
                        );
                    }
                    "admission" | "admission-counted" => {
                        assert_eq!(
                            &p[..4],
                            [json!(KEY_ID), json!(workspace), json!(["send"]), json!([])]
                        );
                        let mut rows = vector["outcomes"]["pass"]["rows"].clone();
                        rows[0]["id"] = id.clone().into();
                        let snapshot = rows[0]["snapshot"].as_object_mut().unwrap();
                        snapshot.remove("screenVerdict");
                        if !recorded["screenVerdict"].is_null() {
                            snapshot
                                .insert("screenVerdict".into(), recorded["screenVerdict"].clone());
                        }
                        for flag in ["screened", "count_screened"] {
                            rows[0][flag] = recorded["rowFlags"][0][flag].clone();
                        }
                        assert_eq!(p[4], rows, "{context}");
                        assert_eq!(p[5], policy("take"), "{context}");
                        assert_eq!(&p[6..], [json!(false), json!("queued"), Value::Null]);
                    }
                    "claim-complete" => {
                        let receipt = serde_json::to_string(&recorded["receipt"])
                            .unwrap()
                            .replace("email_<ID>", &id);
                        let receipt: Value = serde_json::from_str(&receipt).unwrap();
                        assert_eq!(
                            p,
                            [
                                receipt,
                                json!(workspace),
                                json!(KEY_ID),
                                json!("/v1/emails/send"),
                                json!("key-1")
                            ]
                        );
                    }
                    "wake" => assert_eq!(p, [recorded["wake"].clone()], "{context}"),
                    other => panic!("{other}"),
                }
            }
        }
    }
    assert!(runs > 0);
}

/// A probation sender's ASCII mail is stored as written, under the probation rules.
#[tokio::test]
async fn a_probation_senders_verdict_names_the_probation_rules() {
    let replies = vec![
        working(),
        precheck(&shared(), Some("evaluation")),
        nothing(),
        limits(),
        nothing(),
        admission(&shared(), None),
        nothing(),
    ];
    let mut server = serving(replies, production(), Script::new("reject", &["0.01"])).await;
    let answer = exchange(server.address, &post(BODY, None)).await;
    assert_eq!(read(&answer).0, 202);
    let all = seen(&mut server, 9).await;
    let rows = &parameters_of(&all, "admission-counted")[4];
    assert_eq!(rows[0]["snapshot"]["screenVerdict"]["rules"], "probation");
    assert_eq!(rows[0]["snapshot"]["text"], "Thanks for your order.");
}

// ----- Held, by the classifier client itself -------------------------------------------------------------------------

/// The real client against a fake that closes every connection: the mail is held, stored screened false without a
/// verdict, answered 202 without a screen, and no one is woken; its call is recorded.
#[tokio::test]
async fn a_classifier_that_cannot_be_reached_holds_the_mail() {
    let replies = vec![
        working(),
        claim(None),
        precheck(&shared(), None),
        nothing(),
        limits(),
        nothing(),
        admission(&shared(), None),
        nothing(),
    ];
    let (client, fake) = classify::tests::answering("reject", None).await;
    let mut server = serving_as(replies, Hosted::asking(production(), client)).await;
    let answer = exchange(server.address, &post(BODY, Some("k"))).await;
    assert_eq!(fake.asked(), 1);
    let (status, _, body) = read(&answer);
    assert_eq!(status, 202);
    let id = &body[7..45];
    assert_eq!(
        body,
        format!(r#"{{"id":"{id}","status":"queued","simulated":false}}"#)
    );
    let all = seen(&mut server, 12).await;
    let names: Vec<String> = all.iter().map(name).collect();
    assert_eq!(
        json!(names),
        fixture("manifest.json")["recorded"]["held, key"]
    );
    let rows = &parameters_of(&all, "admission")[4];
    assert_eq!(
        (&rows[0]["screened"], &rows[0]["count_screened"]),
        (&json!(false), &json!(false))
    );
    assert!(rows[0]["snapshot"].get("screenVerdict").is_none());
    let records = &parameters_of(&all, "screen-calls-insert")[0];
    assert_ne!(records[0]["outcome"], "ok");
    assert_eq!(records[0]["email_id"], id);
    none_left(&mut server).await;
}

// ----- Refusals ------------------------------------------------------------------------------------------------------

/// The replies for a refusal in the precheck or in the admission, per the sequences file.
fn refused_replies(sequence: &[Value], decision: &str, at: &str, fine: &str) -> Vec<Reply> {
    sequence
        .iter()
        .filter_map(|name| {
            Some(match name.as_str().unwrap() {
                "BEGIN" | "COMMIT" | "ROLLBACK" => return None,
                "credential" | "credential-key" => working(),
                "claim" => claim(None),
                "precheck" if at == "precheck" => precheck(decision, None),
                "precheck" => precheck(fine, None),
                "screen-calls-settings" => limits(),
                "admission" | "admission-counted" => admission(decision, None),
                _ => nothing(),
            })
        })
        .collect()
}

/// The parameters of a refused request's statements, as the manifest describes them: the workspace's and the key's IDs are
/// the credential row's, the policy's locks none for the precheck and take for the admission, and the claim's release
/// names the claim.
fn refused_parameters(all: &[Seen], body: &str, key: Option<&str>, context: &str) {
    let send = send::owned(body.as_bytes(), key).unwrap();
    let policy = |locks: &str| {
        let mut policy = fixture("policy-prod.json")["policy"].clone();
        policy["locks"] = locks.into();
        policy["mails"] = serde_json::from_str(&send.policy_mails()).unwrap();
        policy["cost"] = send.billable().into();
        policy["marketing"] = if send.is_bulk() { send.billable() } else { 0 }.into();
        policy["billable"] = send.billable().into();
        policy
    };
    let scope = || {
        vec![
            json!(WORKSPACE),
            json!(KEY_ID),
            json!("/v1/emails/send"),
            json!(key),
        ]
    };
    let actor = json!({ "id": KEY_ID, "domains": [] });
    for seen in all {
        let named = name(seen);
        if named == named.to_uppercase() {
            continue;
        }
        let p = parameters_of(all, &named);
        match named.as_str() {
            "credential" => assert_eq!(p[..2], [json!(1200), json!(digest(KEY))], "{context}"),
            "credential-key" => assert_eq!(
                p[..4],
                [
                    json!(1200),
                    json!(digest(KEY)),
                    json!("/v1/emails/send"),
                    json!(key)
                ],
                "{context}"
            ),
            "claim" => {
                let mut expected = scope();
                expected.push(send.hash().into());
                assert_eq!(p, expected, "{context}");
            }
            "claim-release" => assert_eq!(p, scope(), "{context}"),
            "precheck" => assert_eq!(
                p,
                [
                    json!(WORKSPACE),
                    actor.clone(),
                    policy("none"),
                    json!(WORKSPACE)
                ],
                "{context}"
            ),
            "eligibility" => assert_eq!(
                p,
                [
                    json!([{ "ord": 0, "marketing": false, "destinations": send.destinations(), "reply_authors": [], "topic": null }]),
                    json!(WORKSPACE),
                ],
                "{context}"
            ),
            "admission" | "admission-counted" => {
                assert_eq!(
                    p[..4],
                    [json!(KEY_ID), json!(WORKSPACE), json!(["send"]), json!([])],
                    "{context}"
                );
                assert_eq!(p[4].as_array().unwrap().len(), 1, "{context}");
                assert_eq!(p[5], policy("take"), "{context}");
                assert_eq!(
                    p[6..],
                    [json!(false), json!("queued"), Value::Null],
                    "{context}"
                );
            }
            "screen-calls-settings" => assert_eq!(p, ["2000", "1500"], "{context}"),
            "screen-calls-insert" => {
                assert_eq!(p[0][0]["workspace_id"], WORKSPACE, "{context}");
                assert_eq!(p[1..], ["15min", "3s"], "{context}");
            }
            // The rest is the_daily_limits_side_effects_are_typescripts'.
            "limit-notice" => assert_eq!(
                (&p[1], &p[5], &p[6]),
                (&json!(WORKSPACE), &json!(WORKSPACE), &json!(WORKSPACE)),
                "{context}"
            ),
            other => panic!("{context}: {other}"),
        }
    }
}

/// Every refusal of an owned body, in the precheck and in the admission, with and without a key: the recorded statements,
/// the recorded answer, the credential statement once, and nothing to TypeScript.
#[tokio::test]
async fn every_refusal_is_finished_here_wherever_it_comes() {
    let file = fixture("refusals.json");
    let (mut runs, mut unowned) = (0, 0);
    for row in ["rows", "unknown"]
        .iter()
        .flat_map(|key| file[key].as_array().unwrap())
    {
        let body = match &row["body"] {
            Value::Null => file["send"].as_str().unwrap().to_owned(),
            Value::String(body) => body.clone(),
            big => {
                let text = big["text"]
                    .as_str()
                    .unwrap()
                    .repeat(big["times"].as_u64().unwrap() as usize);
                BODY.replace("Thanks for your order.", &text)
            }
        };
        let hosted = Hosted::scripted(production(), Script::new("reject", &["0.01"]));
        if send::owned(body.as_bytes(), None).is_none_or(|send| !hosted.owns(&send)) {
            // The built-in senders' rows, the one with too many headers and those over 64 KiB: hosted/tests.rs has their answers.
            let code = row["code"].as_str().unwrap();
            let apart = [
                "OWN_DOMAIN_VERIFIED",
                "INVALID_CONTENT",
                "CONTENT_TOO_LARGE_TO_SCREEN",
            ];
            assert!(
                code.starts_with("BUILTIN_") || apart.contains(&code),
                "{code}"
            );
            unowned += 1;
            continue;
        }
        let sequences = file["sequences"][row["sequences"].as_str().unwrap()]
            .as_object()
            .unwrap();
        for (title, expected) in sequences {
            let context = format!("{} {} {title}", row["code"], row["variant"]);
            let (at, keyed) = title.split_once(", ").unwrap();
            let expected = expected.as_array().unwrap();
            let decision = row["decision"].to_string();
            let replies = refused_replies(expected, &decision, at, &shared());
            let script = Script::new("reject", &["0.01"]);
            let mut server = serving(replies, production(), script).await;
            let key = (keyed == "key").then_some("k");
            let answer = exchange(server.address, &post(&body, key)).await;
            let (status, head, answered) = read(&answer);
            let request = values(head, "x-request-id")[0];
            assert_eq!(
                answered.replace(request, "req_<ID>"),
                row["response"].as_str().unwrap(),
                "{context}"
            );
            assert_eq!(status, row["status"], "{context}");
            for header in ["retry-after", "allow", "nightmail-required-permission"] {
                let sent = values(head, header)
                    .first()
                    .map(|value| (*value).to_owned());
                assert_eq!(
                    sent.as_deref(),
                    row["headers"][header].as_str(),
                    "{context} {header}"
                );
            }
            let all = seen(&mut server, expected.len()).await;
            let names: Vec<String> = all.iter().map(name).collect();
            assert_eq!(json!(names), json!(expected), "{context}");
            refused_parameters(&all, &body, key, &context);
            none_now(&mut server);
            let mut timed = vec!["budget-db"];
            timed.extend((keyed == "key").then_some("claim-db"));
            timed.push("precheck-db");
            if at == "admission" {
                timed.extend(["eligible-db", "screen", "admit-db"]);
            }
            timed.extend((keyed == "key").then_some("release-db"));
            assert_eq!(steps(head), timed, "{context}");
            runs += 1;
        }
    }
    let count = |name: &str| file["counts"][name].as_u64().unwrap();
    assert_eq!(runs + unowned * 4, (count("rows") + count("unknown")) * 4);
    assert!(runs > unowned);
}

#[tokio::test]
async fn every_ineligible_recipient_is_finished_here() {
    let file = fixture("refusals.json");
    let (mut runs, mut skipped) = (0, 0);
    for row in file["ineligible"].as_array().unwrap() {
        let body = row["body"]
            .as_str()
            .unwrap_or_else(|| file["send"].as_str().unwrap());
        let sequences = file["sequences"][row["sequences"].as_str().unwrap()]
            .as_object()
            .unwrap();
        for (title, expected) in sequences {
            let context = format!("{} {title}", row["variant"]);
            let (at, keyed) = title.split_once(", ").unwrap();
            let expected = expected.as_array().unwrap();
            let rows = row["rows"].as_array().unwrap();
            // The stand-in answers one row at most: two from this statement are hosted/tests.rs's.
            if at == "eligibility" && rows.len() > 1 {
                skipped += 1;
                continue;
            }
            let replies = expected
                .iter()
                .filter_map(|name| {
                    Some(match name.as_str().unwrap() {
                        "BEGIN" | "COMMIT" | "ROLLBACK" => return None,
                        "credential" | "credential-key" => working(),
                        "claim" => claim(None),
                        "precheck" => precheck(&shared(), None),
                        "eligibility" if at == "eligibility" => recipient(
                            rows[0]["email"].as_str().unwrap(),
                            rows[0]["reason"].as_str().unwrap(),
                        ),
                        "screen-calls-settings" => limits(),
                        "admission-counted" => admission(&shared(), Some(&row["rows"].to_string())),
                        _ => nothing(),
                    })
                })
                .collect();
            let script = Script::new("reject", &["0.01"]);
            let mut server = serving(replies, production(), script).await;
            let key = (keyed == "key").then_some("k");
            let answer = exchange(server.address, &post(body, key)).await;
            let (status, head, answered) = read(&answer);
            let request = values(head, "x-request-id")[0];
            assert_eq!(
                answered.replace(request, "req_<ID>"),
                row["response"].as_str().unwrap(),
                "{context}"
            );
            assert_eq!(status, row["status"], "{context}");
            let all = seen(&mut server, expected.len()).await;
            let names: Vec<String> = all.iter().map(name).collect();
            assert_eq!(json!(names), json!(expected), "{context}");
            refused_parameters(&all, body, key, &context);
            none_now(&mut server);
            runs += 1;
        }
    }
    let count = file["counts"]["ineligible"].as_u64().unwrap();
    assert_eq!(runs + skipped, count * 4);
    assert!(runs > skipped);
}

/// Too large for a shared connection's screen: refused by the precheck, with the screen's own measure; never asked.
#[tokio::test]
async fn mail_too_large_to_screen_is_refused_after_the_precheck() {
    let mut vars = deployed("policy-prod.json");
    vars.insert("JEV_MESSAGE_LIMIT_BYTES".into(), "4096".into());
    let body = BODY.replace("Thanks for your order.", &"x".repeat(4097));
    let decision =
        r#"{"allowed":false,"code":"CONTENT_TOO_LARGE_TO_SCREEN","item":0,"billing":null}"#;
    let replies = vec![working(), claim(None), precheck(decision, None), nothing()];
    let script = Script::new("reject", &["0.01"]);
    let settings = loaded(&vars).unwrap().unwrap();
    let mut server = serving(replies, settings.clone(), script).await;
    let answer = exchange(server.address, &post(&body, Some("k"))).await;
    let (status, head, answered) = read(&answer);
    let request = values(head, "x-request-id")[0];
    assert_eq!(status, 422);
    assert_eq!(
        answered.replace(request, "req_<ID>"),
        r#"{"error":{"code":"CONTENT_TOO_LARGE_TO_SCREEN","message":"The screened text is 4,097 UTF-8 bytes; Hosted sending screens at most 4,096 per message. It counts the HTML's text (with its alt and title text), the text part and raw MIME. Shorten the copy by 1 bytes.","requestId":"req_<ID>","retryable":false,"details":[{"screenedBytes":4097,"limitBytes":4096}]}}"#
    );
    let all = seen(&mut server, 4).await;
    assert_eq!(
        parameters_of(&all, "precheck")[2]["mails"][0]["oversize"],
        true
    );
    none_now(&mut server);
    // A bring-your-own connection's without screen: true is admitted unscreened, and says it is oversize.
    let byo = allowed("byo", "standard", "444455556666", "us-east-2");
    let replies = vec![
        working(),
        precheck(&byo, None),
        nothing(),
        admission(&byo, None),
        nothing(),
    ];
    let script = Script::new("reject", &[]);
    let mut server = serving(replies, settings, script).await;
    assert_eq!(
        read(&exchange(server.address, &post(&body, None)).await).0,
        202
    );
    let all = seen(&mut server, 5).await;
    let p = parameters_of(&all, "admission");
    assert_eq!(p[5]["mails"][0]["oversize"], true);
    assert_eq!(
        (&p[4][0]["screened"], &p[4][0]["count_screened"]),
        (&json!(true), &json!(false))
    );
}

/// What the daily limit's refusal queues (manifest recordedSideEffects): the recorded statements in their order, with their
/// parameters, before the 429 and never instead of it.
#[tokio::test]
async fn the_daily_limits_side_effects_are_typescripts() {
    let recorded = fixture("manifest.json")["recordedSideEffects"]["runs"].clone();
    let recorded = recorded.as_object().unwrap();
    assert!(!recorded.is_empty());
    for (title, run) in recorded {
        let mut vars = deployed("policy-prod.json");
        if run["webhook"] == true {
            vars.insert(
                "OPERATOR_SLACK_WEBHOOK_URL".into(),
                "https://hooks.slack.com/never/read".into(),
            );
        }
        let failing = run["failing"].as_array().cloned().unwrap_or_default();
        let expected = run["sequence"].as_array().unwrap();
        let decision = run["decision"].to_string();
        let replies = expected
            .iter()
            .map(|name| match name.as_str().unwrap() {
                "credential" | "credential-key" => working(),
                "claim" => claim(None),
                "precheck" => precheck(&decision, None),
                _ if failing.contains(name) => Reply::Error("42P01", "x"),
                _ => nothing(),
            })
            .collect();
        let script = Script::new("reject", &["0.01"]);
        let mut server = serving(replies, loaded(&vars).unwrap().unwrap(), script).await;
        let key = (run["key"] == true).then_some("k");
        let answer = exchange(server.address, &post(run["body"].as_str().unwrap(), key)).await;
        let (status, head, answered) = read(&answer);
        let request = values(head, "x-request-id")[0];
        assert_eq!(
            answered.replace(request, "req_<ID>"),
            run["response"].as_str().unwrap(),
            "{title}"
        );
        assert_eq!(status, run["status"], "{title}");
        let after = values(head, "retry-after")
            .first()
            .map(|value| (*value).to_owned());
        assert_eq!(
            after.as_deref(),
            run["headers"]["retry-after"].as_str(),
            "{title}"
        );
        // All of it had run when the answer was written.
        let mut all = Vec::new();
        while let Ok(seen) = server.statements.try_recv() {
            all.push(seen);
        }
        let names: Vec<String> = all.iter().map(name).collect();
        assert_eq!(json!(names), json!(expected), "{title}");
        assert!(server.upstream.try_recv().is_err(), "passed through");
        let notice = parameters_of(&all, "limit-notice");
        let id = notice[0].as_str().unwrap().strip_prefix("ant_").unwrap();
        assert!(
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let day = notice[3]
            .as_str()
            .unwrap()
            .strip_prefix("limit:ws_1:")
            .unwrap();
        assert!(
            day.len() == 10 && day.as_bytes()[4] == b'-' && day.as_bytes()[7] == b'-',
            "{day}"
        );
        assert_eq!(
            [&notice[1..3], &notice[4..]].concat(),
            [
                json!("ws_1"),
                json!("limit_reached"),
                json!({}),
                json!("ws_1"),
                json!("ws_1"),
                json!("limit_reached")
            ]
        );
        if names.iter().any(|name| name == "limit-operator-card") {
            let prefix = json!("operator-alert:daily_limit:");
            assert_eq!(
                parameters_of(&all, "limit-operator-card"),
                [
                    prefix.clone(),
                    json!("0"),
                    json!("operator.alert"),
                    json!("daily_limit"),
                    json!("ws_1"),
                    json!(1),
                    json!(0),
                    json!(500),
                    json!(10),
                    json!("ws_1"),
                    prefix.clone(),
                    json!("0"),
                    prefix,
                    json!("1 day"),
                ],
                "{title}"
            );
        }
    }
}

// ----- The key -------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_key_that_may_not_send_is_refused_after_one_charge() {
    let unknown = Reply::Rows(vec![("id", Type::TEXT)], None);
    let mut ended = credential(WORKSPACE, r#"["send"]"#, None, None);
    ended[7].2 = text("2026-11-29 14:30:00+00");
    ended[10].2 = Some(vec![1]);
    for (reply, status, code, timed) in [
        (unknown, 401, "AUTH_INVALID", &[][..]),
        (row(vec![ended]), 401, "AUTH_INVALID", &[]),
        (
            row(vec![credential(WORKSPACE, r#"["send"]"#, Some(1201), None)]),
            429,
            "REQUEST_RATE_LIMITED",
            &[],
        ),
        (
            row(vec![credential(WORKSPACE, r#"["read"]"#, Some(1), None)]),
            403,
            "PERMISSION_DENIED",
            &["budget-db"],
        ),
        (Reply::Error("57P01", "x"), 503, "DATABASE_UNAVAILABLE", &[]),
        (Reply::HangUp, 503, "DATABASE_UNAVAILABLE", &[]),
    ] {
        let mut server = serving(vec![reply], production(), Script::new("reject", &["0.01"])).await;
        let answer = exchange(server.address, &post(BODY, Some("k"))).await;
        let (got, head, body) = read(&answer);
        assert_eq!(got, status, "{code}");
        assert!(body.contains(&format!(r#""code":"{code}""#)), "{body}");
        assert_eq!(steps(head), timed, "{code}");
        assert_eq!(sequence(&mut server, 1).await, ["credential-key"]);
        none_now(&mut server);
    }
}

/// A text[] as Postgres sends one: one dimension (none when empty), no null, its elements' type, how many from 1.
fn text_array(held: &[String]) -> Option<Vec<u8>> {
    let mut array = Vec::new();
    let dimensions = i32::from(!held.is_empty());
    for n in [dimensions, 0, 25] {
        array.extend(i32::to_be_bytes(n));
    }
    if dimensions > 0 {
        array.extend(i32::try_from(held.len()).unwrap().to_be_bytes());
        array.extend(1_i32.to_be_bytes());
    }
    for item in held {
        array.extend(i32::try_from(item.len()).unwrap().to_be_bytes());
        array.extend(item.as_bytes());
    }
    Some(array)
}

/// The grant statement's row as the manifest writes it.
fn approved(grant: &Value) -> Reply {
    let Some(grant) = grant.as_object() else {
        return nothing();
    };
    let held: Vec<String> = serde_json::from_value(grant["permissions"].clone()).unwrap();
    let workspace = grant["workspace_id"].as_str().unwrap();
    let workspace = workspace.replace("<workspace>", WORKSPACE);
    row(vec![vec![
        ("workspace_id", Type::TEXT, text(&workspace)),
        ("role", Type::TEXT, text(grant["role"].as_str().unwrap())),
        ("permissions", Type::TEXT_ARRAY, text_array(&held)),
        (
            "user_id",
            Type::TEXT,
            text(grant["user_id"].as_str().unwrap()),
        ),
    ]])
}

/// Every run TypeScript recorded of a key an approval made (manifest recordedGrant): the statements in their order, the
/// grant's parameters, the answer, and every later parameter an ordinary key's. A body this server does not own and an
/// agent token (another credential, whose grant is asked first) reach TypeScript before any statement.
#[tokio::test]
async fn every_recorded_run_by_an_approval_is_reproduced() {
    let manifest = fixture("manifest.json");
    let runs = manifest["recordedGrant"]["runs"].as_object().unwrap();
    let limited =
        manifest["recordedSideEffects"]["runs"]["no webhook, key"]["decision"].to_string();
    let (mut finished, mut passed, mut ordinary) = (0, 0, None::<Vec<(String, Vec<Value>)>>);
    // The ordinary key's run first: its parameters are what the others' are compared with.
    let mut titles: Vec<_> = runs.keys().collect();
    titles.sort_by_key(|title| *title != "an ordinary key, key");
    for title in titles {
        let run = &runs[title];
        let key = (run["key"] == true).then_some("k");
        let agent = title.starts_with("agent token");
        if agent || run["body"].is_string() {
            let script = Script::new("reject", &["0.01"]);
            let mut server = serving(Vec::new(), production(), script).await;
            let mut request = post(run["body"].as_str().unwrap_or(BODY), key);
            if agent {
                request = request.replace(KEY, "nm_agent_eyJpZCI6ImF0XzEifQ.c2ln");
            }
            let answer = exchange(server.address, &request).await;
            assert!(answer.ends_with("upstream"), "{title}");
            let reached = timeout(WAIT, server.upstream.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(
                reached.ends_with(request.rsplit("\r\n").next().unwrap()),
                "{title}"
            );
            assert!(server.statements.try_recv().is_err(), "{title}");
            passed += 1;
            continue;
        }
        let permissions = &run["keyPermissions"];
        let permissions = match permissions.is_array() {
            true => permissions.to_string(),
            false => r#"["send"]"#.to_owned(),
        };
        let used = match title.as_str() {
            title if title.contains("over the minute budget") => Some(10_001),
            title if title.contains("uncharged") => None,
            _ => Some(1),
        };
        let grant = (title != "an ordinary key, key").then_some("fixture_approval");
        let mut cells = credential(WORKSPACE, &permissions, used, grant);
        for cell in &mut cells {
            match cell.0 {
                "max_requests" => cell.2 = Some(10_000_i32.to_be_bytes().into()),
                "domains" if run["keyDomains"].is_array() => {
                    cell.2 = jsonb(&run["keyDomains"].to_string());
                }
                _ => {}
            }
        }
        let decision = if run["status"] == 429 {
            limited.clone()
        } else {
            shared()
        };
        let mut cells = Some(cells);
        let replies = run["sequence"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|name| {
                Some(match name.as_str().unwrap() {
                    "BEGIN" | "COMMIT" => return None,
                    "credential" | "credential-key" => row(vec![cells.take().unwrap()]),
                    "grant" if title.contains("statement fails") => Reply::Error("XX000", "x"),
                    "grant" => approved(&run["grantRow"]),
                    "claim" => claim(None),
                    "precheck" => precheck(&decision, None),
                    "screen-calls-settings" => limits(),
                    "admission" | "admission-counted" => admission(&decision, None),
                    _ => nothing(),
                })
            })
            .collect();
        let mut server = serving(replies, production(), Script::new("reject", &["0.01"])).await;
        let answer = exchange(server.address, &post(BODY, key)).await;
        let (status, head, answered) = read(&answer);
        assert_eq!(status, run["status"], "{title}: {answered}");
        let all = seen(&mut server, run["sequence"].as_array().unwrap().len()).await;
        let names: Vec<String> = all.iter().map(name).collect();
        assert_eq!(json!(names), run["sequence"], "{title}");
        none_now(&mut server);
        let id = names
            .iter()
            .position(|name| name.starts_with("admission"))
            .map(|_| {
                let name = if names.iter().any(|name| name == "admission") {
                    "admission"
                } else {
                    "admission-counted"
                };
                parameters_of(&all, name)[4][0]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            });
        let request = values(head, "x-request-id")[0];
        let mut mine = answered.replace(request, "req_<ID>");
        if let Some(id) = &id {
            mine = mine.replace(id.as_str(), "email_<ID>");
        }
        assert_eq!(mine, run["response"].as_str().unwrap(), "{title}");
        for header in ["retry-after", "nightmail-required-permission"] {
            let sent = values(head, header)
                .first()
                .map(|value| (*value).to_owned());
            assert_eq!(sent.as_deref(), run["headers"][header].as_str(), "{title}");
        }
        if names.contains(&"grant".to_owned()) {
            assert_eq!(
                parameters_of(&all, "grant"),
                [
                    json!(WORKSPACE),
                    json!("mcp_fixture_approval"),
                    json!("https://account.example"),
                    json!(false),
                    json!(["s"]),
                ],
                "{title}"
            );
        }
        // Every later parameter but this mail's ID and the records' times.
        let later: Vec<(String, Vec<Value>)> = all
            .iter()
            .zip(&names)
            .filter(|(_, name)| {
                let apart = [
                    "grant",
                    "wake",
                    "screen-calls-insert",
                    "screen-calls-settings",
                ];
                !name.starts_with("credential")
                    && !apart.contains(&name.as_str())
                    && **name != name.to_uppercase()
            })
            .map(|(_, name)| {
                let parameters = json!(parameters_of(&all, name)).to_string();
                let parameters = match &id {
                    Some(id) => parameters.replace(id.as_str(), "email_<ID>"),
                    None => parameters,
                };
                (name.clone(), serde_json::from_str(&parameters).unwrap())
            })
            .collect();
        finished += 1;
        let Some(ordinary) = &ordinary else {
            ordinary = Some(later);
            continue;
        };
        let expected = manifest["recordedGrant"]["later"]["differences"][title].clone();
        if key.is_some() && status == 202 {
            let mut different = Vec::new();
            for ((name, mine), (same, theirs)) in later.iter().zip(ordinary) {
                assert_eq!(name, same, "{title}");
                for (n, (mine, theirs)) in mine.iter().zip(theirs).enumerate() {
                    if mine != theirs {
                        different.push((name.clone(), n + 1));
                    }
                }
            }
            let expected: Vec<(String, usize)> = expected
                .as_array()
                .into_iter()
                .flatten()
                .map(|one| {
                    let n = one["n"].as_u64().unwrap() as usize;
                    (one["statement"].as_str().unwrap().to_owned(), n)
                })
                .collect();
            assert_eq!(different, expected, "{title}");
        }
    }
    assert_eq!(finished + passed, runs.len());
    assert!(finished > passed && passed > 0);
}

// ----- The claim -----------------------------------------------------------------------------------------------------

/// Another request's claim is answered from its state and never released.
#[tokio::test]
async fn a_claim_another_request_holds_is_answered_and_left_alone() {
    let hash = send::owned(BODY.as_bytes(), Some("k")).unwrap().hash();
    let receipt =
        r#"{"id":"email_1","status":"queued","simulated":false,"screen":{"status":"passed"}}"#;
    for (state, status, expected) in [
        (
            format!(
                r#"{{"previous":{receipt},"hash":"{hash}","createdAt":"2026-11-29T10:00:00+00:00"}}"#
            ),
            202,
            receipt,
        ),
        (
            format!(r#"{{"previous":null,"hash":"{hash}","busy":true}}"#),
            409,
            "IDEMPOTENCY_IN_PROGRESS",
        ),
        (
            format!(r#"{{"previous":{receipt},"hash":"other"}}"#),
            409,
            "IDEMPOTENCY_CONFLICT",
        ),
        (
            format!(
                r#"{{"previous":null,"hash":"{hash}","createdAt":"2000-01-01T00:00:00+00:00"}}"#
            ),
            409,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
        ),
        (
            format!(r#"{{"previous":{{"unknown":true}},"hash":"{hash}"}}"#),
            409,
            "IDEMPOTENCY_OUTCOME_UNKNOWN",
        ),
        (
            format!(r#"{{"previous":{{"id":"email_1"}},"hash":"{hash}"}}"#),
            500,
            "INTERNAL_ERROR",
        ),
        (r#""odd""#.to_owned(), 500, "INTERNAL_ERROR"),
    ] {
        // Charged or not: the idempotency gate leaves a duplicate uncharged, and the claim says why.
        for used in [Some(1), None] {
            let key = row(vec![credential(WORKSPACE, r#"["send"]"#, used, None)]);
            let script = Script::new("reject", &["0.01"]);
            let mut server = serving(vec![key, claim(Some(&state))], production(), script).await;
            let answer = exchange(server.address, &post(BODY, Some("k"))).await;
            let (got, head, body) = read(&answer);
            assert_eq!(got, status, "{state}");
            assert!(body.contains(expected), "{state}: {body}");
            if code_is(body, "IDEMPOTENCY_IN_PROGRESS") {
                assert_eq!(values(head, "retry-after"), ["1"]);
            }
            assert_eq!(steps(head), ["budget-db", "claim-db"]);
            assert_eq!(sequence(&mut server, 2).await, ["credential-key", "claim"]);
            none_now(&mut server);
        }
    }
}
fn code_is(body: &str, code: &str) -> bool {
    body.contains(&format!(r#""code":"{code}""#))
}

// ----- The database failing ------------------------------------------------------------------------------------------

/// A statement that fails at each position: TypeScript's answer, the claim released once it was made here (never after a
/// claim that itself failed), the open transaction rolled back, and nothing to TypeScript. Screening's own writes are never
/// the request's failure.
#[tokio::test]
async fn a_database_error_at_each_position_is_answered_and_the_claim_released() {
    let steps_in_order = [
        "credential-key",
        "claim",
        "precheck",
        "eligibility",
        "screen-calls-settings",
        "screen-calls-insert",
        "admission-counted",
        "claim-complete",
    ];
    for (position, failing) in steps_in_order.iter().enumerate() {
        for hang in [false, true] {
            let swallowed = failing.starts_with("screen-calls");
            let mut replies: Vec<Reply> = vec![
                working(),
                claim(None),
                precheck(&shared(), None),
                nothing(),
                limits(),
                nothing(),
                admission(&shared(), None),
                nothing(),
            ];
            replies[position] = if hang {
                Reply::HangUp
            } else {
                Reply::Error("57P01", "x")
            };
            if *failing == "screen-calls-settings" {
                // Its insert never comes.
                replies.remove(position + 1);
            } else if !swallowed {
                replies.truncate(position + 1);
            }
            // The release, or the wake of a send that went on.
            replies.push(nothing());
            let script = Script::new("reject", &["0.01"]);
            let mut server = serving(replies, production(), script).await;
            let answer = exchange(server.address, &post(BODY, Some("k"))).await;
            let (status, head, body) = read(&answer);
            let context = format!("{failing} hang={hang}: {body}");
            let mut names = Vec::new();
            // Everything but a wake had run when the answer was written.
            if swallowed {
                while names.last().is_none_or(|name| name != "wake") {
                    names.extend(sequence(&mut server, 1).await);
                }
            }
            while let Ok(seen) = server.statements.try_recv() {
                names.push(name(&seen));
            }
            assert!(
                server.upstream.try_recv().is_err(),
                "passed through: {context}"
            );
            let released = names.iter().any(|name| name == "claim-release");
            if swallowed {
                assert_eq!(status, 202, "{context}");
                assert_eq!(names.last().unwrap(), "wake", "{context} {names:?}");
                assert!(!released);
            } else {
                assert_eq!(status, 503, "{context}");
                assert!(code_is(body, "DATABASE_UNAVAILABLE"), "{context}");
                assert_eq!(released, position >= 2, "{context} {names:?}");
                assert_eq!(
                    released,
                    steps(head).contains(&"release-db".to_owned()),
                    "{context}"
                );
                assert!(!names.contains(&"wake".to_owned()));
                // Rolled back, or its connection lost; committed once at most, by the call records.
                let commits = names.iter().filter(|name| *name == "COMMIT").count();
                assert_eq!(commits, usize::from(position >= 6), "{context} {names:?}");
                if position >= 6 && !hang {
                    let rolled = names.iter().position(|name| name == "ROLLBACK").unwrap();
                    assert_eq!(names[rolled + 1], "claim-release", "{names:?}");
                }
            }
            assert_eq!(
                names
                    .iter()
                    .filter(|name| *name == "credential-key")
                    .count(),
                1,
                "{names:?}"
            );
        }
    }
}

/// A rejection whose count cannot be written is still the rejection; a release that fails changes no answer.
#[tokio::test]
async fn best_effort_writes_never_change_the_answer() {
    let replies = vec![
        working(),
        claim(None),
        precheck(&shared(), None),
        nothing(),
        Reply::Error("42P01", "x"),
        limits(),
        nothing(),
        Reply::Error("57P01", "x"),
    ];
    let mut server = serving(replies, production(), Script::new("reject", &["0.99"])).await;
    let answer = exchange(server.address, &post(BODY, Some("k"))).await;
    let (status, _, body) = read(&answer);
    assert_eq!(status, 422);
    assert!(code_is(body, "CONTENT_REJECTED_SPAM"));
    let names = sequence(&mut server, 10).await;
    assert_eq!(
        json!(names),
        fixture("manifest.json")["recorded"]["reject, key"]
    );
    none_now(&mut server);
}

/// A decision that is not what send_admission writes: 500, the claim released, nothing admitted in a transaction, and
/// nothing to TypeScript.
#[tokio::test]
async fn an_answer_that_cannot_be_read_admits_nothing() {
    let shared = shared();
    let no_kind = shared.replace(r#""kind":"shared""#, r#""kind":"other""#);
    let no_connection = r#"{"allowed":true,"mails":[{"region":"us-east-2","connection":null}]}"#;
    for decision in [
        "null",
        "7",
        "[]",
        "{}",
        r#"{"allowed":"true"}"#,
        r#"{"allowed":1}"#,
        r#"{"allowed":true}"#,
        r#"{"allowed":true,"mails":[]}"#,
        no_connection,
        &no_kind,
    ] {
        let replies = vec![working(), claim(None), precheck(decision, None), nothing()];
        let script = Script::new("reject", &["0.01"]);
        let mut server = serving(replies, production(), script).await;
        let answer = exchange(server.address, &post(BODY, Some("k"))).await;
        let (status, _, body) = read(&answer);
        assert_eq!(status, 500, "{decision}");
        assert!(code_is(body, "INTERNAL_ERROR"), "{decision}");
        assert_eq!(
            sequence(&mut server, 4).await.last().unwrap(),
            "claim-release",
            "{decision}"
        );
        none_now(&mut server);
    }
    for (decision, ineligible) in [
        ("null", None),
        (r#"{"allowed":"true"}"#, None),
        (shared.as_str(), Some("7")),
    ] {
        let replies = vec![
            working(),
            claim(None),
            precheck(&shared, None),
            nothing(),
            limits(),
            nothing(),
            admission(decision, ineligible),
            nothing(),
        ];
        let script = Script::new("reject", &["0.01"]);
        let mut server = serving(replies, production(), script).await;
        let answer = exchange(server.address, &post(BODY, Some("k"))).await;
        assert_eq!(read(&answer).0, 500, "{decision}");
        let names = sequence(&mut server, 12).await;
        assert_eq!(
            &names[8..],
            ["BEGIN", "admission-counted", "ROLLBACK", "claim-release"]
        );
        none_now(&mut server);
    }
}

/// A wake that fails changes nothing: it is after the answer.
#[tokio::test]
async fn a_lost_wake_never_fails_the_request() {
    let replies = vec![
        working(),
        precheck(&shared(), None),
        nothing(),
        limits(),
        nothing(),
        admission(&shared(), None),
        Reply::HangUp,
    ];
    let mut server = serving(replies, production(), Script::new("reject", &["0.01"])).await;
    assert_eq!(
        read(&exchange(server.address, &post(BODY, None)).await).0,
        202
    );
    assert_eq!(sequence(&mut server, 9).await.last().unwrap(), "wake");
}

// ----- Before any statement ------------------------------------------------------------------------------------------

/// Not this mode's: TypeScript gets the request as it came and the database nothing.
#[tokio::test]
async fn what_is_not_owned_passes_through_before_any_statement() {
    let with = |text: &str, member: &str| {
        BODY.replace(r#""text":"#, &format!("{member}\"text\":"))
            .replace("Thanks for your order.", text)
    };
    let batch = format!(r#"{{"emails":[{BODY}]}}"#);
    let long = with(&"x".repeat(65_536), "");
    let cases = [
        post(&with("café", ""), Some("k")),
        post(&with("bell \\u0007", ""), None),
        post(
            &BODY.replace("sender@hosted.example", "sender@acme.nightmail.email"),
            Some("k"),
        ),
        post(
            &BODY.replace("sender@hosted.example", "sender@ACME.nightmail.email"),
            None,
        ),
        post(&with("x", r#""screen":true,"#), None),
        post(&with("x", r#""html":"<p>x</p>","#), None),
        post(&with("x", r#""kind":"marketing","#), None),
        post(&with("x", r#""attachments":["att_1"],"#), None),
        post(&with("x", r#""scheduledAt":"2026-12-01T00:00:00Z","#), None),
        post(&long, None),
        post("{", None),
        post(BODY, Some("a key with spaces")),
        post(&batch, None).replacen("/v1/emails/send", "/v1/emails/batch", 1),
        post(BODY, None).replacen("/v1/emails/send", "/v1/emails/send?x=1", 1),
    ];
    for request in cases {
        let mut server = serving(vec![], production(), Script::new("reject", &["0.01"])).await;
        let answer = exchange(server.address, &request).await;
        assert!(answer.ends_with("upstream"), "{request:.400}");
        let upstream = timeout(WAIT, server.upstream.recv())
            .await
            .unwrap()
            .unwrap();
        let body = request.split_once("\r\n\r\n").unwrap().1;
        assert!(upstream.ends_with(body), "the bytes as sent");
        // The same as when sends are off.
        let off = Options {
            sends: false,
            ..Options::default()
        };
        let (postgres, statements) = stand_in(vec![]).await;
        let mut plain = serve_on(postgres, statements, off).await;
        exchange(plain.address, &request).await;
        let plain = timeout(WAIT, plain.upstream.recv()).await.unwrap().unwrap();
        assert_eq!(upstream, plain);
        assert!(
            server.statements.try_recv().is_err(),
            "a statement: {request:.200}"
        );
    }
}

/// Off, the same request passes through whatever it is.
#[tokio::test]
async fn with_the_mode_off_the_send_passes_through() {
    let (postgres, statements): (_, mpsc::UnboundedReceiver<Seen>) = stand_in(vec![]).await;
    let off = Options {
        sends: false,
        ..Options::default()
    };
    let mut server = serve_on(postgres, statements, off).await;
    let answer = exchange(server.address, &post(BODY, Some("k"))).await;
    assert!(answer.ends_with("upstream"));
    assert!(server.statements.try_recv().is_err());
    assert!(server.upstream.recv().await.unwrap().ends_with(BODY));
}

/// The classifier is never asked for mail that is not screened, and no connection is held while it is asked.
#[tokio::test]
async fn bring_your_own_mail_is_never_asked_about() {
    let byo = allowed("byo", "standard", "444455556666", "us-east-2");
    let replies = vec![
        working(),
        precheck(&byo, None),
        nothing(),
        admission(&byo, None),
        nothing(),
    ];
    let script = Script::new("reject", &["0.99"]);
    let mut server = serving(replies, production(), script).await;
    assert_eq!(
        read(&exchange(server.address, &post(BODY, None)).await).0,
        202
    );
    assert_eq!(
        sequence(&mut server, 5).await,
        ["credential", "precheck", "eligibility", "admission", "wake"]
    );
    let asked = server.owned.hosted.as_ref().unwrap().asked();
    assert_eq!(asked.map(|asked| asked.load(Ordering::SeqCst)), Some(false));
}

/// No database connection is taken while the classifier is asked, with a key (its claim committed) or without.
#[tokio::test]
async fn no_connection_is_held_while_the_classifier_is_asked() {
    for key in [None, Some("k")] {
        let mut replies = vec![working()];
        replies.extend(key.map(|_| claim(None)));
        replies.extend([
            precheck(&shared(), None),
            nothing(),
            limits(),
            nothing(),
            admission(&shared(), None),
            nothing(),
            nothing(),
        ]);
        let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let mut script = Script::new("reject", &["0.01"]);
        script.hold = Some(Hold {
            entered: entered.clone(),
            release: release.clone(),
        });
        let server = serving(replies, production(), script).await;
        let address = server.address;
        let sent = tokio::spawn(async move { exchange(address, &post(BODY, key)).await });
        timeout(WAIT, entered.notified()).await.unwrap();
        assert_eq!(server.owned.db.connections(), 1);
        assert_eq!(server.owned.db.taken(), 0);
        release.notify_one();
        assert_eq!(read(&sent.await.unwrap()).0, 202);
    }
}

/// A statement past its deadline inside the admission's transaction: 503, and its connection never goes back to the pool.
/// It stays out, its transaction open behind the running statement, and is closed once Postgres has answered; the next
/// request has a connection of its own.
#[tokio::test]
async fn a_statement_past_its_deadline_in_a_transaction_gives_its_connection_up() {
    let (letgo, held) = oneshot::channel();
    let replies = vec![
        working(),
        claim(None),
        precheck(&shared(), None),
        nothing(),
        limits(),
        nothing(),
        Reply::Held(held),
        // The next request's, on a new connection.
        row(vec![credential(WORKSPACE, r#"["read"]"#, Some(1), None)]),
    ];
    let (postgres, statements) = stand_in(replies).await;
    let options = Options {
        sends: false,
        hosted: Some(Hosted::scripted(
            production(),
            Script::new("reject", &["0.01"]),
        )),
        deadline: Duration::from_secs(2),
        checkout: Duration::from_secs(1),
        ..Options::default()
    };
    let mut server = serve_on(postgres, statements, options).await;
    let answer = exchange(server.address, &post(BODY, Some("k"))).await;
    let (status, head, body) = read(&answer);
    assert_eq!(status, 503, "{body}");
    assert!(code_is(body, "DATABASE_UNAVAILABLE"));
    // Its one connection is still behind the statement, so the release had none; the claim stays pending.
    assert_eq!(steps(head).last().unwrap(), "release-db");
    assert_eq!(server.owned.db.taken(), 1);
    let names = sequence(&mut server, 10).await;
    assert_eq!(&names[8..], ["BEGIN", "admission-counted"]);
    assert!(server.statements.try_recv().is_err());
    letgo.send(()).unwrap();
    // The empty query sent behind the statement, then the connection ends without COMMIT.
    assert_eq!(sequence(&mut server, 1).await, [""]);
    timeout(WAIT, async {
        while server.owned.db.connections() > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (status, ..) = read(&exchange(server.address, &post(BODY, None)).await);
    assert_eq!(status, 403);
    assert_eq!(sequence(&mut server, 1).await, ["credential"]);
    none_now(&mut server);
}

// ----- The flow's bound ----------------------------------------------------------------------------------------------

/// What holds a request up, and for how long until the flow goes on without it.
enum Stall {
    /// The database never answers this statement or command, the how many-eth time it comes.
    At(&'static str, usize, Duration),
    Classifier(Duration),
    /// The classifier answers after so long, within its wait.
    Answered(Duration),
    /// The database answers this statement after so long, within its wait: no row.
    Late(&'static str, Duration, oneshot::Sender<()>),
}

/// Lets everything that can run do so, for real time that the paused clock does not see.
async fn settle() {
    let wait = || std::thread::sleep(Duration::from_millis(30));
    tokio::task::spawn_blocking(wait).await.unwrap();
}

/// What a held-up request came to: its status and body, the virtual time it took, and the statements seen by then.
struct Ended {
    status: u16,
    body: String,
    took: Duration,
    names: Vec<String>,
    server: Server,
}

/// One request whose database and classifier stall as told, on a paused clock that only this moves (a blocking task keeps
/// tokio from moving it). At each stall, 1 ms before the flow may go on nothing has happened; then it goes on.
async fn held_up(
    connections: Vec<Connected>,
    key: Option<&'static str>,
    settings: Settings,
    stalls: Vec<Stall>,
) -> Ended {
    let (moving, stopped) = std::sync::mpsc::channel::<()>();
    let clock = tokio::task::spawn_blocking(move || {
        stopped.recv_timeout(Duration::from_secs(60)).unwrap_err();
    });
    let pool = connections.len().max(2);
    let (postgres, statements) = stand_in_each(connections).await;
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let mut script = Script::new("reject", &["0.01"]);
    if stalls
        .iter()
        .any(|stall| matches!(stall, Stall::Classifier(_) | Stall::Answered(_)))
    {
        script.hold = Some(Hold {
            entered: entered.clone(),
            release: release.clone(),
        });
    }
    let options = Options {
        sends: false,
        pool,
        hosted: Some(Hosted::scripted(settings, script)),
        ..Options::default()
    };
    let mut server = serve_on(postgres, statements, options).await;
    let (address, started) = (server.address, Instant::now());
    let sent = tokio::spawn(async move {
        let mut client = TcpStream::connect(address).await.unwrap();
        let request = post(BODY, key);
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        (answer, Instant::now())
    });
    let mut names: Vec<String> = Vec::new();
    for stall in stalls {
        let wait = match &stall {
            Stall::Classifier(wait) | Stall::Answered(wait) => {
                entered.notified().await;
                *wait
            }
            Stall::At(at, ..) | Stall::Late(at, ..) => {
                let (nth, wait) = match &stall {
                    Stall::At(_, nth, wait) => (*nth, wait),
                    Stall::Late(_, wait, _) | Stall::Classifier(wait) | Stall::Answered(wait) => {
                        (1, wait)
                    }
                };
                while names.iter().filter(|name| name == at).count() < nth {
                    let next = server.statements.recv().await.expect("a statement");
                    names.push(name(&next));
                }
                *wait
            }
        };
        advance(wait - Duration::from_millis(1)).await;
        settle().await;
        while let Ok(next) = server.statements.try_recv() {
            names.push(name(&next));
        }
        if let Stall::At(at, ..) | Stall::Late(at, ..) = &stall {
            assert_eq!(names.last().unwrap(), at, "went on early");
        }
        assert!(!sent.is_finished(), "answered early");
        advance(Duration::from_millis(1)).await;
        match stall {
            Stall::Late(_, _, letgo) => letgo.send(()).unwrap(),
            Stall::Answered(_) => release.notify_one(),
            Stall::At(..) | Stall::Classifier(_) => {}
        }
    }
    let (answer, at) = sent.await.unwrap();
    settle().await;
    while let Ok(next) = server.statements.try_recv() {
        names.push(name(&next));
    }
    assert!(server.upstream.try_recv().is_err(), "passed through");
    drop(moving);
    clock.await.unwrap();
    let (status, _, body) = read(&answer);
    let body = body.to_owned();
    Ended {
        status,
        body,
        took: at - started,
        names,
        server,
    }
}

/// The whole flow ends within its bound wherever it is held up, at exactly the time stated, and in the state stated: what
/// the database saw is each case's list, and a connection it stopped waiting on is out of the pool for good.
#[tokio::test(start_paused = true)]
async fn the_flow_ends_within_its_bound_wherever_it_is_held_up() {
    const FLOW: Duration = Duration::from_secs(12);
    let screen = Hosted::scripted(production(), Script::new("reject", &["0.01"])).screening();
    const CALLS: Duration = Duration::from_millis(2500);
    const RELEASE: Duration = Duration::from_secs(2);
    const NOTICE: Duration = Duration::from_secs(1);
    const MOMENT: Duration = Duration::from_millis(1);
    const REFUSED: &str = r#"{"allowed":false,"code":"SENDER_DOMAIN_NOT_VERIFIED","item":0}"#;
    // A statement never answered, for as long as the sender is kept.
    let mut kept = Vec::new();
    let mut held = || {
        let (letgo, held) = oneshot::channel();
        kept.push(letgo);
        Reply::Held(held)
    };
    let (answer_late, slow) = oneshot::channel();
    let runs = &fixture("manifest.json")["recordedSideEffects"]["runs"];
    let limited = runs["webhook, key, both fail"]["decision"].to_string();
    let upto = |count: usize, last: Option<Reply>| {
        let fine = [
            working(),
            claim(None),
            precheck(&shared(), None),
            nothing(),
            limits(),
            nothing(),
            admission(&shared(), None),
            nothing(),
            nothing(),
        ];
        let mut replies: Vec<Reply> = fine.into_iter().take(count).collect();
        replies.extend(last);
        replies
    };
    let on = |replies: Vec<Reply>| Connected {
        replies,
        stalls: None,
    };
    let stalled = |replies: Vec<Reply>, command: &'static str, nth: usize| Connected {
        replies,
        stalls: Some((command, nth)),
    };
    let first = || on(vec![nothing()]);
    let admitting = || {
        on(vec![
            admission(&shared(), None),
            nothing(),
            nothing(),
            nothing(),
        ])
    };
    const CREDENTIAL: [&str; 1] = ["credential-key"];
    const CLAIM: [&str; 2] = ["credential-key", "claim"];
    const PRECHECK: [&str; 3] = ["credential-key", "claim", "precheck"];
    const ELIGIBLE: [&str; 4] = ["credential-key", "claim", "precheck", "eligibility"];
    const CALLS_ALL: [&str; 4] = [
        "BEGIN",
        "screen-calls-settings",
        "screen-calls-insert",
        "COMMIT",
    ];
    const ADMITTED: [&str; 4] = ["BEGIN", "admission-counted", "claim-complete", "COMMIT"];
    const FREED: [&str; 1] = ["claim-release"];
    let list = |parts: &[&[&str]]| -> Vec<String> {
        parts.concat().into_iter().map(str::to_owned).collect()
    };
    struct Case {
        title: &'static str,
        connections: Vec<Connected>,
        key: Option<&'static str>,
        stalls: Vec<Stall>,
        took: Duration,
        status: u16,
        code: &'static str,
        names: Vec<String>,
        /// Connections waited on no longer, still out of the pool.
        taken: usize,
    }
    let unavailable = |title, connections, stall, names| Case {
        title,
        connections,
        key: Some("k"),
        stalls: vec![stall],
        took: FLOW,
        status: 503,
        code: "DATABASE_UNAVAILABLE",
        names,
        taken: 1,
    };
    let cases = vec![
        unavailable(
            "the credential",
            vec![on(vec![held()])],
            Stall::At("credential-key", 1, FLOW),
            list(&[&CREDENTIAL]),
        ),
        // Whether the claim was made is not known: not freed, as TypeScript frees none it did not see made.
        unavailable(
            "the claim",
            vec![on(upto(1, Some(held())))],
            Stall::At("claim", 1, FLOW),
            list(&[&CLAIM]),
        ),
        unavailable(
            "the precheck",
            vec![on(upto(2, Some(held()))), first()],
            Stall::At("precheck", 1, FLOW),
            list(&[&PRECHECK, &FREED]),
        ),
        unavailable(
            "the recipients",
            vec![on(upto(3, Some(held()))), first()],
            Stall::At("eligibility", 1, FLOW),
            list(&[&ELIGIBLE, &FREED]),
        ),
        // Out of this server's own time: nothing is admitted or recorded, and the claim is freed.
        Case {
            title: "the classifier",
            connections: vec![on(upto(5, None))],
            key: Some("k"),
            stalls: vec![Stall::Classifier(screen)],
            took: screen,
            status: 503,
            code: "CONTENT_SCREEN_UNAVAILABLE",
            names: list(&[&ELIGIBLE, &FREED]),
            taken: 0,
        },
        Case {
            title: "the classifier without a key",
            connections: vec![on(vec![working(), precheck(&shared(), None), nothing()])],
            key: None,
            stalls: vec![Stall::Classifier(screen)],
            took: screen,
            status: 503,
            code: "CONTENT_SCREEN_UNAVAILABLE",
            names: list(&[&["credential"], &ELIGIBLE[2..]]),
            taken: 0,
        },
        // The call records never change the answer.
        Case {
            title: "the records' BEGIN",
            connections: vec![stalled(upto(4, None), "BEGIN", 1), admitting()],
            key: Some("k"),
            stalls: vec![Stall::At("BEGIN", 1, CALLS)],
            took: CALLS,
            status: 202,
            code: r#""screen""#,
            names: list(&[&ELIGIBLE, &CALLS_ALL[..1], &ADMITTED]),
            taken: 1,
        },
        Case {
            title: "the records' limits",
            connections: vec![on(upto(4, Some(held()))), admitting()],
            key: Some("k"),
            stalls: vec![Stall::At("screen-calls-settings", 1, CALLS)],
            took: CALLS,
            status: 202,
            code: r#""screen""#,
            names: list(&[&ELIGIBLE, &CALLS_ALL[..2], &ADMITTED]),
            taken: 1,
        },
        Case {
            title: "the records",
            connections: vec![on(upto(5, Some(held()))), admitting()],
            key: Some("k"),
            stalls: vec![Stall::At("screen-calls-insert", 1, CALLS)],
            took: CALLS,
            status: 202,
            code: r#""screen""#,
            names: list(&[&ELIGIBLE, &CALLS_ALL[..3], &ADMITTED]),
            taken: 1,
        },
        Case {
            title: "the records' COMMIT",
            connections: vec![stalled(upto(6, None), "COMMIT", 1), admitting()],
            key: Some("k"),
            stalls: vec![Stall::At("COMMIT", 1, CALLS)],
            took: CALLS,
            status: 202,
            code: r#""screen""#,
            names: list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED]),
            taken: 1,
        },
        // Before COMMIT is sent nothing is admitted: the connection ends without one, and the claim is freed.
        unavailable(
            "the admission's BEGIN",
            vec![stalled(upto(6, None), "BEGIN", 2), first()],
            Stall::At("BEGIN", 2, FLOW),
            list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED[..1], &FREED]),
        ),
        unavailable(
            "the admission",
            vec![on(upto(6, Some(held()))), first()],
            Stall::At("admission-counted", 1, FLOW),
            list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED[..2], &FREED]),
        ),
        unavailable(
            "the claim's result",
            vec![on(upto(7, Some(held()))), first()],
            Stall::At("claim-complete", 1, FLOW),
            list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED[..3], &FREED]),
        ),
        // It may yet commit: then the claim has its result, and the release, which frees only one without, leaves it.
        unavailable(
            "the admission's COMMIT",
            vec![stalled(upto(8, None), "COMMIT", 2), first()],
            Stall::At("COMMIT", 2, FLOW),
            list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED, &FREED]),
        ),
        // Sent alone, it may yet admit, as when its connection is lost.
        Case {
            title: "the admission without a key",
            connections: vec![
                on(vec![
                    working(),
                    precheck(&shared(), None),
                    nothing(),
                    limits(),
                    nothing(),
                    held(),
                ]),
                first(),
            ],
            key: None,
            stalls: vec![Stall::At("admission-counted", 1, FLOW)],
            took: FLOW,
            status: 503,
            code: "DATABASE_UNAVAILABLE",
            names: list(&[
                &["credential"],
                &ELIGIBLE[2..],
                &CALLS_ALL,
                &["admission-counted"],
            ]),
            taken: 1,
        },
        // A refusal is the answer whether or not its ROLLBACK is.
        Case {
            title: "the admission's ROLLBACK",
            connections: vec![
                stalled(upto(6, Some(admission(REFUSED, None))), "ROLLBACK", 1),
                first(),
            ],
            key: Some("k"),
            stalls: vec![Stall::At("ROLLBACK", 1, FLOW)],
            took: FLOW,
            status: 403,
            code: "SENDER_DOMAIN_NOT_VERIFIED",
            names: list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED[..2], &["ROLLBACK"], &FREED]),
            taken: 1,
        },
        // The claim stays pending.
        Case {
            title: "the release",
            connections: vec![on(vec![
                working(),
                claim(None),
                precheck(REFUSED, None),
                held(),
            ])],
            key: Some("k"),
            stalls: vec![Stall::At("claim-release", 1, RELEASE)],
            took: RELEASE,
            status: 403,
            code: "SENDER_DOMAIN_NOT_VERIFIED",
            names: list(&[&PRECHECK, &FREED]),
            taken: 1,
        },
        Case {
            title: "everything: the classifier to the last, the admission and the release",
            connections: vec![on(upto(6, Some(held()))), on(vec![held()])],
            key: Some("k"),
            stalls: vec![
                Stall::Answered(screen - MOMENT),
                Stall::At("admission-counted", 1, FLOW),
                Stall::At("claim-release", 1, RELEASE),
            ],
            took: screen - MOMENT + FLOW + RELEASE,
            status: 503,
            code: "DATABASE_UNAVAILABLE",
            names: list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED[..2], &FREED]),
            taken: 2,
        },
        // One budget: eleven seconds for the recipients leave the admission one.
        Case {
            title: "what is left of the budget",
            connections: vec![
                on(vec![
                    working(),
                    claim(None),
                    precheck(&shared(), None),
                    Reply::Held(slow),
                    limits(),
                    nothing(),
                    held(),
                ]),
                first(),
            ],
            key: Some("k"),
            stalls: vec![
                Stall::Late("eligibility", FLOW - NOTICE, answer_late),
                Stall::At("admission-counted", 1, NOTICE),
            ],
            took: FLOW,
            status: 503,
            code: "DATABASE_UNAVAILABLE",
            names: list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED[..2], &FREED]),
            taken: 1,
        },
        // The records' 2.5 s are the budget's, though their write is dropped and not waited out.
        Case {
            title: "what the records' dropped write leaves of the budget",
            connections: vec![
                on(upto(5, Some(held()))),
                on(vec![held()]),
                on(vec![nothing()]),
            ],
            key: Some("k"),
            stalls: vec![
                Stall::At("screen-calls-insert", 1, CALLS),
                Stall::At("admission-counted", 1, FLOW - CALLS),
            ],
            took: FLOW,
            status: 503,
            code: "DATABASE_UNAVAILABLE",
            names: list(&[&ELIGIBLE, &CALLS_ALL[..3], &ADMITTED[..2], &FREED]),
            taken: 2,
        },
        // A daily limit's notice never changes its answer.
        Case {
            title: "the daily limit's notice",
            connections: vec![on(vec![
                working(),
                claim(None),
                precheck(&limited, None),
                nothing(),
                held(),
            ])],
            key: Some("k"),
            stalls: vec![Stall::At("limit-notice", 1, NOTICE)],
            took: NOTICE,
            status: 429,
            code: "SEND_LIMIT_REACHED",
            names: list(&[&PRECHECK, &FREED, &["limit-notice"]]),
            taken: 1,
        },
        // The answer is written before the wake.
        Case {
            title: "the wake",
            connections: vec![on(upto(8, Some(held())))],
            key: Some("k"),
            stalls: Vec::new(),
            took: Duration::ZERO,
            status: 202,
            code: r#""screen""#,
            names: list(&[&ELIGIBLE, &CALLS_ALL, &ADMITTED]),
            taken: 1,
        },
    ];
    for case in cases {
        let title = case.title;
        let ended = held_up(case.connections, case.key, production(), case.stalls).await;
        assert_eq!(ended.status, case.status, "{title}: {}", ended.body);
        assert!(ended.body.contains(case.code), "{title}: {}", ended.body);
        assert_eq!(ended.took, case.took, "{title}");
        // The classifier's and the statements', then the release's and the notice's.
        assert!(ended.took <= screen + FLOW + RELEASE + NOTICE, "{title}");
        let names: Vec<_> = ended.names.into_iter().filter(|n| n != "wake").collect();
        assert_eq!(names, case.names, "{title}");
        for _ in 0..200 {
            if ended.server.owned.db.taken() == case.taken {
                break;
            }
            settle().await;
        }
        assert_eq!(ended.server.owned.db.taken(), case.taken, "{title}");
    }
}

// ----- What ends otherwise: no room, and a panic ---------------------------------------------------------------------

/// A server with room for `most` hosted sends.
async fn bounded(most: usize, replies: Vec<Reply>, script: Script, options: Options) -> Server {
    let (postgres, statements) = stand_in(replies).await;
    let hosted = Hosted::scripted(production(), script).bounded(most);
    let options = Options {
        sends: false,
        hosted: Some(hosted),
        ..options
    };
    serve_on(postgres, statements, options).await
}
fn room_left(server: &Server) -> usize {
    server.owned.hosted.as_ref().unwrap().room_left()
}
async fn room_is(server: &Server, most: usize) {
    let waited = timeout(WAIT * 4, async {
        while room_left(server) != most {
            sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(
        waited.await.is_ok(),
        "room for {} of {most}",
        room_left(server)
    );
}
/// An admitted send's replies, its wake included.
fn admitted_replies() -> Vec<Reply> {
    vec![
        working(),
        claim(None),
        precheck(&shared(), None),
        nothing(),
        limits(),
        nothing(),
        admission(&shared(), None),
        nothing(),
        nothing(),
    ]
}

/// With no room a send reaches TypeScript as it came, and the database sees nothing of it. The one in its place goes on,
/// its client gone or not, and gives its room back.
#[tokio::test]
async fn a_send_without_room_passes_through_before_any_statement() {
    for stays in [true, false] {
        let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let mut script = Script::new("reject", &["0.01"]);
        script.hold = Some(Hold {
            entered: entered.clone(),
            release: release.clone(),
        });
        let mut server = bounded(1, admitted_replies(), script, Options::default()).await;
        let address = server.address;
        let first = tokio::spawn(async move { exchange(address, &post(BODY, Some("k"))).await });
        timeout(WAIT, entered.notified()).await.unwrap();
        assert_eq!(room_left(&server), 0);
        if !stays {
            first.abort();
        }
        let second = post(BODY, Some("other"));
        let answer = exchange(address, &second).await;
        assert!(answer.ends_with("upstream"), "{answer}");
        let reached = timeout(WAIT, server.upstream.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(reached.ends_with(BODY));
        assert_eq!(
            values(reached.split("\r\n\r\n").next().unwrap(), "idempotency-key"),
            ["other"]
        );
        // Only the first's.
        let names = sequence(&mut server, 4).await;
        assert_eq!(
            names,
            ["credential-key", "claim", "precheck", "eligibility"]
        );
        none_now(&mut server);
        assert_eq!(room_left(&server), 0);
        release.notify_one();
        if stays {
            assert_eq!(read(&first.await.unwrap()).0, 202);
        }
        let names = sequence(&mut server, 9).await;
        assert_eq!(names.last().unwrap(), "wake");
        room_is(&server, 1).await;
        none_now(&mut server);
    }
}

/// The room comes back after a refusal, a lost connection and a statement past its wait.
#[tokio::test]
async fn the_room_is_given_back_however_the_send_ends() {
    let (_kept, held) = oneshot::channel();
    let unable = row(vec![credential(WORKSPACE, r#"["read"]"#, Some(1), None)]);
    for (reply, status) in [
        (unable, 403),
        (Reply::HangUp, 503),
        (Reply::Held(held), 503),
    ] {
        let options = Options {
            deadline: Duration::from_secs(1),
            checkout: Duration::from_secs(1),
            ..Options::default()
        };
        let script = Script::new("reject", &["0.01"]);
        let server = bounded(1, vec![reply], script, options).await;
        let answer = exchange(server.address, &post(BODY, Some("k"))).await;
        assert_eq!(read(&answer).0, status, "{answer}");
        room_is(&server, 1).await;
    }
}

/// A send's wake, after its answer, still takes its room: until it has ended.
#[tokio::test]
async fn a_wake_still_takes_its_sends_room() {
    let (letgo, held) = oneshot::channel();
    let mut replies = admitted_replies();
    replies.pop();
    replies.push(Reply::Held(held));
    let script = Script::new("reject", &["0.01"]);
    let mut server = bounded(1, replies, script, Options::default()).await;
    let answer = exchange(server.address, &post(BODY, Some("k"))).await;
    assert_eq!(read(&answer).0, 202);
    assert_eq!(sequence(&mut server, 13).await.last().unwrap(), "wake");
    assert_eq!(room_left(&server), 0);
    letgo.send(()).unwrap();
    room_is(&server, 1).await;
}

/// Ten at once with room for three: three reach the database, seven TypeScript, and the room is whole again after.
#[tokio::test]
async fn no_more_than_the_bound_are_worked_on_at_once() {
    let (letgo, held) = oneshot::channel();
    let replies = vec![Reply::Held(held), nothing(), nothing()];
    let script = Script::new("reject", &["0.01"]);
    let mut server = bounded(3, replies, script, Options::default()).await;
    let address = server.address;
    let sends: Vec<_> = (0..10)
        .map(|_| tokio::spawn(async move { exchange(address, &post(BODY, Some("k"))).await }))
        .collect();
    for _ in 0..7 {
        timeout(WAIT, server.upstream.recv())
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(room_left(&server), 0);
    letgo.send(()).unwrap();
    let mut upstream = 0;
    for send in sends {
        let answer = send.await.unwrap();
        let passed = answer.ends_with("upstream");
        assert!(
            passed || code_is(read(&answer).2, "AUTH_INVALID"),
            "{answer}"
        );
        upstream += usize::from(passed);
    }
    assert_eq!(upstream, 7);
    assert_eq!(sequence(&mut server, 3).await, ["credential-key"; 3]);
    none_now(&mut server);
    room_is(&server, 3).await;
}

/// A panic after the claim frees it as an error does, by the recorded statement alone (which leaves a claim that has its
/// result), and is answered 500. Without a key there is nothing to free. The room comes back.
#[tokio::test]
async fn a_panic_after_the_claim_frees_it() {
    const ELIGIBLE: [&str; 4] = ["credential-key", "claim", "precheck", "eligibility"];
    const CALLS: [&str; 4] = [
        "BEGIN",
        "screen-calls-settings",
        "screen-calls-insert",
        "COMMIT",
    ];
    const ADMITTED: [&str; 4] = ["BEGIN", "admission-counted", "claim-complete", "COMMIT"];
    for (at, key, expected) in [
        (
            "screen",
            Some("k"),
            [&ELIGIBLE[..], &["claim-release"]].concat(),
        ),
        (
            "screen",
            None,
            vec!["credential", "precheck", "eligibility"],
        ),
        (
            "transaction",
            Some("k"),
            [&ELIGIBLE[..], &CALLS, &ADMITTED[..2], &["claim-release"]].concat(),
        ),
        (
            "committed",
            Some("k"),
            [&ELIGIBLE[..], &CALLS, &ADMITTED, &["claim-release"]].concat(),
        ),
    ] {
        let mut replies = admitted_replies();
        if key.is_none() {
            replies.remove(1);
        }
        match at {
            "screen" => replies.truncate(3 + usize::from(key.is_some())),
            "transaction" => replies.truncate(7),
            _ => replies.truncate(8),
        }
        // The release's, here or on a connection of its own.
        replies.push(nothing());
        let apart = Connected {
            replies: vec![nothing()],
            stalls: None,
        };
        let first = Connected {
            replies,
            stalls: None,
        };
        let (postgres, statements) = stand_in_each(vec![first, apart]).await;
        let mut script = Script::new("reject", &["0.01"]);
        script.panic = Some(at);
        let options = Options {
            sends: false,
            pool: 2,
            hosted: Some(Hosted::scripted(production(), script).bounded(1)),
            ..Options::default()
        };
        let mut server = serve_on(postgres, statements, options).await;
        let answer = exchange(server.address, &post(BODY, key)).await;
        let (status, head, body) = read(&answer);
        assert_eq!(status, 500, "{at}: {body}");
        assert!(code_is(body, "INTERNAL_ERROR"), "{at}: {body}");
        assert!(steps(head).is_empty(), "{at}");
        room_is(&server, 1).await;
        let mut all = Vec::new();
        while let Ok(seen) = server.statements.try_recv() {
            // The empty query behind the connection given up.
            if seen.parse != b"\0" {
                all.push(seen);
            }
        }
        let names: Vec<String> = all.iter().map(name).collect();
        assert_eq!(names, expected, "{at} {key:?}");
        assert!(server.upstream.try_recv().is_err(), "passed through");
        if let Some(key) = key {
            assert_eq!(
                parameters_of(&all, "claim-release"),
                [
                    json!(WORKSPACE),
                    json!(KEY_ID),
                    json!("/v1/emails/send"),
                    json!(key)
                ]
            );
        }
    }
    // What protects an admitted mail's receipt is the recorded text.
    let release = statements().into_iter().find(|s| s.name == "claim-release");
    assert_eq!(
        release.unwrap().sql,
        "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 AND request_key = $4 AND result IS NULL"
    );
}

// ----- No room to screen ---------------------------------------------------------------------------------------------

const ELIGIBLE: [&str; 4] = ["credential-key", "claim", "precheck", "eligibility"];

/// A request's replies up to its screen, keyed or not.
fn to_the_screen(keyed: bool) -> Vec<Reply> {
    let mut replies = vec![working()];
    replies.extend(keyed.then(|| claim(None)));
    replies.extend([precheck(&shared(), None), nothing()]);
    replies
}
/// The 503 of a mail this server did not get judged.
fn not_judged(answer: &str) {
    let (status, head, body) = read(answer);
    assert_eq!(status, 503, "{body}");
    let request = values(head, "x-request-id")[0];
    assert_eq!(
        body.replace(request, "req_<ID>"),
        r#"{"error":{"code":"CONTENT_SCREEN_UNAVAILABLE","message":"The content screen could not be consulted in time. Retry shortly.","requestId":"req_<ID>","retryable":true}}"#
    );
    assert_eq!(values(head, "retry-after"), ["1"]);
}

/// A customer's own sequence: their share is full, and the mail's answer would be a rejection. The classifier is not asked,
/// nothing is admitted or completed, the claim is freed and the answer is a 503. With room again the same key is judged: 422.
#[tokio::test]
async fn a_mail_without_room_is_not_admitted_and_its_key_is_judged_afterwards() {
    let (mut client, fake) = classify::tests::answering("reject", Some("0.99")).await;
    let wait = Duration::from_millis(10);
    let full = classify::tests::no_room(&mut client, WORKSPACE, wait);
    let mut replies = to_the_screen(true);
    replies.push(nothing());
    replies.extend(to_the_screen(true));
    replies.extend([nothing(), limits(), nothing(), nothing()]);
    let mut server = serving_as(replies, Hosted::asking(production(), client)).await;
    let refused = exchange(server.address, &post(BODY, Some("k"))).await;
    not_judged(&refused);
    let mut timed = vec![
        "budget-db",
        "claim-db",
        "precheck-db",
        "eligible-db",
        "screen",
    ];
    timed.push("release-db");
    assert_eq!(steps(read(&refused).1), timed);
    // A failed request of the route's, and no error of the database's or any other's.
    let counted = server.owned.health.counted();
    assert!(
        counted.iter().all(|(kind, ..)| kind != "error"),
        "{counted:?}"
    );
    let first = seen(&mut server, 5).await;
    let names: Vec<String> = first.iter().map(name).collect();
    assert_eq!(names, [&ELIGIBLE[..], &["claim-release"]].concat());
    refused_parameters(&first, BODY, Some("k"), "no room");
    none_now(&mut server);
    assert_eq!(fake.asked(), 0);
    drop(full);
    let judged = exchange(server.address, &post(BODY, Some("k"))).await;
    let (status, _, body) = read(&judged);
    assert_eq!(status, 422, "{body}");
    assert!(code_is(body, "CONTENT_REJECTED_SPAM"));
    let second = seen(&mut server, 10).await;
    let names: Vec<String> = second.iter().map(name).collect();
    assert_eq!(
        json!(names),
        fixture("manifest.json")["recorded"]["reject, key"]
    );
    // The same claim, made again.
    for statement in ["claim", "claim-release"] {
        assert_eq!(
            parameters_of(&second, statement),
            parameters_of(&first, statement)
        );
    }
    none_now(&mut server);
    assert_eq!(fake.asked(), 1);
}

/// What was asked of a mail that is not judged is recorded as ever, and nothing else is written.
#[tokio::test]
async fn the_records_of_a_mail_that_is_not_judged_are_written() {
    for key in [Some("k"), None] {
        let mut script = Script::new("reject", &["0.99"]);
        script.busy = true;
        let mut replies = to_the_screen(key.is_some());
        replies.extend([limits(), nothing(), nothing()]);
        let mut server = serving(replies, production(), script).await;
        not_judged(&exchange(server.address, &post(BODY, key)).await);
        let calls = [
            "BEGIN",
            "screen-calls-settings",
            "screen-calls-insert",
            "COMMIT",
        ];
        let expected = match key {
            Some(_) => [&ELIGIBLE[..], &calls, &["claim-release"]].concat(),
            None => [&["credential"], &ELIGIBLE[2..], &calls].concat(),
        };
        let all = seen(&mut server, expected.len()).await;
        let names: Vec<String> = all.iter().map(name).collect();
        assert_eq!(names, expected);
        assert_eq!(
            parameters_of(&all, "screen-calls-insert")[0]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        none_now(&mut server);
    }
}

/// A retry after that 503 is a new request, charged once: with the same key it claims again, is screened and admitted, and
/// the same key sent beside it is TypeScript's 409, so one is admitted.
#[tokio::test]
async fn a_retry_after_no_room_is_a_new_request_and_admits_once() {
    let calls = [
        "BEGIN",
        "screen-calls-settings",
        "screen-calls-insert",
        "COMMIT",
    ];
    for key in [Some("k"), None] {
        let keyed = key.is_some();
        let (mut client, fake) = classify::tests::answering("reject", Some("0.01")).await;
        let wait = Duration::from_millis(10);
        let full = classify::tests::no_room(&mut client, WORKSPACE, wait);
        let gate = Arc::new(Semaphore::new(0));
        fake.gated(&gate, "0.01");
        let hash = send::owned(BODY.as_bytes(), key).unwrap().hash();
        let pending =
            json!({ "previous": null, "hash": hash, "createdAt": crate::clock::now_iso() });
        let mut replies = to_the_screen(keyed);
        replies.extend(keyed.then(nothing));
        replies.extend(to_the_screen(keyed));
        if keyed {
            replies.extend([working(), claim(Some(&pending.to_string()))]);
        }
        replies.extend([limits(), nothing(), admission(&shared(), None)]);
        replies.extend(keyed.then(nothing));
        replies.push(nothing());
        let mut server = serving_as(replies, Hosted::asking(production(), client)).await;
        let address = server.address;
        not_judged(&exchange(address, &post(BODY, key)).await);
        let credential = if keyed {
            "credential-key"
        } else {
            "credential"
        };
        let mut to_the_screen = vec![credential];
        to_the_screen.extend(keyed.then_some("claim"));
        to_the_screen.extend(["precheck", "eligibility"]);
        let mut expected = to_the_screen.clone();
        expected.extend(keyed.then_some("claim-release"));
        assert_eq!(sequence(&mut server, expected.len()).await, expected);
        none_now(&mut server);
        drop(full);
        let retry = tokio::spawn(async move { exchange(address, &post(BODY, key)).await });
        assert_eq!(
            sequence(&mut server, to_the_screen.len()).await,
            to_the_screen
        );
        timeout(WAIT, async {
            while fake.asked() == 0 {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        if keyed {
            // It holds the key while it is screened.
            let beside = exchange(address, &post(BODY, key)).await;
            let (status, head, body) = read(&beside);
            assert_eq!(status, 409, "{body}");
            assert!(code_is(body, "IDEMPOTENCY_IN_PROGRESS"), "{body}");
            assert_eq!(values(head, "retry-after"), ["1"]);
            assert_eq!(sequence(&mut server, 2).await, ["credential-key", "claim"]);
            none_now(&mut server);
        }
        gate.add_permits(1);
        let answer = retry.await.unwrap();
        assert_eq!(read(&answer).0, 202, "{answer}");
        let mut expected = calls.to_vec();
        match keyed {
            true => expected.extend(["BEGIN", "admission-counted", "claim-complete", "COMMIT"]),
            false => expected.push("admission-counted"),
        }
        expected.push("wake");
        assert_eq!(sequence(&mut server, expected.len()).await, expected);
        none_left(&mut server).await;
        assert_eq!(fake.asked(), 1);
    }
}
