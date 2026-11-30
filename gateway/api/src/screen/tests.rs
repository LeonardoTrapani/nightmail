//! screen.rs against the TypeScript-generated fixtures (gateway/api/fixtures/hosted): every vector, the content policy
//! table, the classifier's answer table, the failover cases and the breaker's steps.

use super::*;
use crate::respond::RequestId;
use crate::send;
use serde_json::json;
use std::time::Instant;

fn fixture(name: &str) -> Value {
    let path = format!("{}/fixtures/hosted/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn vectors() -> Vec<Value> {
    (1..=4)
        .flat_map(|i| {
            fixture(&format!("vectors-screen-{i}.json"))["vectors"]
                .as_array()
                .unwrap()
                .clone()
        })
        .collect()
}

/// The ID placeholders the vectors write.
const ID: &str = "email_<ID>";
fn request_id() -> (RequestId, String) {
    let id = RequestId::from_u128(0x5eed);
    let text = id.to_string();
    (id, text)
}
fn failure_body(failure: &Failure) -> String {
    let (id, text) = request_id();
    failure.body(&id).replace(&text, "req_<ID>")
}

/// The policy-prod.json classifier the vectors ran with: Jev alone.
struct Jev {
    endpoint: String,
    model: String,
    threshold: f64,
    mode: Mode,
}
fn jev() -> Jev {
    let screen = &fixture("policy-prod.json")["screen"]["jevfKeyUnbound"];
    assert_eq!(screen["primary"], "jev");
    Jev {
        endpoint: screen["jev"]["endpoint"].as_str().unwrap().to_owned(),
        model: screen["jev"]["model"].as_str().unwrap().to_owned(),
        threshold: screen["jev"]["threshold"].as_f64().unwrap(),
        mode: if screen["mode"] == "reject" {
            Mode::Reject
        } else {
            Mode::Flag
        },
    }
}
impl Jev {
    fn key(&self) -> PolicyKey<'_> {
        PolicyKey {
            primary: "jev",
            jevf: None,
            jev: Some(Provider {
                endpoint: &self.endpoint,
                model: &self.model,
                threshold: self.threshold,
            }),
        }
    }
    fn score(&self, spam: &str) -> Next {
        let body = format!("{{\"answers\":{{\"harm\":{{\"noul\":{spam}}}}}}}");
        alone(read_answer(
            200,
            body.as_bytes(),
            &self.model,
            self.threshold,
        ))
    }
}

/// The questions object every request carries: configuration, taken from the first vector's first request.
fn questions(vectors: &[Value]) -> String {
    let body = vectors[0]["requests"][0]["body"].as_str().unwrap();
    let at = body.rfind(",\"questions\":").unwrap() + ",\"questions\":".len();
    let questions = &body[at..body.len() - 1];
    assert!(
        serde_json::from_str::<Value>(questions)
            .unwrap()
            .is_object()
    );
    questions.to_owned()
}

/// The mail as the body holds it (send::owned has accepted the body).
fn mail(body: &Value) -> Mail<'_> {
    let count = |name: &str| body.get(name).and_then(Value::as_array).map_or(0, Vec::len);
    let to = match &body["to"] {
        Value::String(_) => 1,
        Value::Array(items) => items.len(),
        _ => 0,
    };
    Mail {
        from: body["from"].as_str().unwrap_or_default(),
        from_name: body.get("fromName").and_then(Value::as_str),
        subject: body["subject"].as_str().unwrap_or_default(),
        text: body["text"].as_str().unwrap_or_default(),
        recipients: to + count("cc") + count("bcc"),
    }
}

/// The ASCII rule, written apart from the module: tab, LF, CR and 0x20 to 0x7E in the address, name, subject and text.
fn ascii(mail: &Mail) -> bool {
    [
        mail.from,
        mail.from_name.unwrap_or(""),
        mail.subject,
        mail.text,
    ]
    .iter()
    .all(|field| {
        field
            .bytes()
            .all(|b| matches!(b, 9 | 10 | 13 | 0x20..=0x7e))
    })
}

fn facts(shared: bool, probation: bool, screen: Option<bool>) -> Facts<'static> {
    Facts {
        shared,
        pool_tier: shared.then_some("standard"),
        legacy_names: shared.then_some(false),
        probation,
        builtin: false,
        screen,
        marketing: false,
        simulated: false,
    }
}
fn switches() -> Switches {
    let trusted = fixture("policy-prod.json")["policy"]["trustedPool"]
        .as_bool()
        .unwrap();
    Switches {
        hosted_screen: true,
        trusted_pool: trusted,
    }
}

#[test]
fn every_ascii_vector_is_reproduced_and_every_other_refused() {
    let vectors = vectors();
    let questions = questions(&vectors);
    let jev = jev();
    let switches = switches();
    let (mut screenable, mut not_ascii, mut not_owned) = (Vec::new(), Vec::new(), Vec::new());
    let (mut worst, mut wrong) = (Vec::new(), Vec::new());
    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let text = vector["body"].as_str().unwrap();
        let key = vector["idempotencyKey"].as_str();
        let owned = send::owned(text.as_bytes(), key);
        assert_eq!(
            owned.is_some(),
            vector["owned"] == true,
            "{name}: the send grammar disagrees with the vector"
        );
        let body: Value = serde_json::from_str(text).unwrap();
        let mail = mail(&body);
        let is_ascii = ascii(&mail);
        let screen = Screenable::new(mail);
        assert_eq!(screen.is_some(), is_ascii, "{name}: the ASCII rule");
        let Some(screen) = screen else {
            not_ascii.push(name);
            continue;
        };
        match &owned {
            Some(_) => screenable.push(name),
            None => not_owned.push(name),
        }
        // Measured whether owned or not: the vectors past 64 KiB of body pin the window count and the limit.
        let measured = &vector["measure"];
        let measure = screen.measure(measured["limitBytes"].as_u64().unwrap() as usize);
        let got = json!({"screenedBytes": measure.screened_bytes, "windows": measure.windows(), "oversize": measure.too_large().is_some()});
        let want = json!({"screenedBytes": measured["screenedBytes"], "windows": measured["windows"], "oversize": measured["oversize"]});
        if got != want {
            wrong.push(format!("{name}: measure {got} != {want}"));
        }
        if vector.get("oversize").is_some() {
            // Hosted (refused by send_admission, as the screen would), bring-your-own with screen: true (refused by the
            // screen) and without it (admitted unscreened, never measured against anything).
            for (case, facts) in [
                ("oversize", facts(true, false, None)),
                ("oversizeByo", facts(false, false, Some(true))),
                ("oversizeByoUnscreened", facts(false, false, None)),
            ] {
                let want = &vector[case];
                let policy = policy(&facts, &switches);
                let (status, answer, flags, receipt, wake) = match measure.refusal(&policy) {
                    Some(failure) => (
                        failure.status.as_u16(),
                        failure_body(&failure),
                        Value::Null,
                        Value::Null,
                        false,
                    ),
                    None => {
                        let decided = decide(None, &policy, jev.mode, "");
                        let receipt = decided.receipt(ID, key.is_some()).unwrap();
                        let flags = decided.row_flags().map(|f| json!([{"screened": f.screened, "count_screened": f.count_screened}]));
                        // No warnings: the receipt is the whole 202.
                        (
                            202,
                            decided.answer(&receipt).unwrap(),
                            flags.unwrap(),
                            serde_json::from_str(&receipt).unwrap(),
                            decided.wakes(),
                        )
                    }
                };
                let got = json!([status, answer, flags, receipt, wake]);
                let expected = json!([
                    want["status"],
                    want["response"],
                    want.get("rowFlags").unwrap_or(&Value::Null),
                    want.get("receipt").unwrap_or(&Value::Null),
                    want.get("wake").is_some_and(|w| !w.is_null())
                ]);
                if got != expected {
                    wrong.push(format!("{name}/{case}: {got} != {expected}"));
                }
            }
            continue;
        }
        // Requests, byte for byte: required (Hosted shared) and not required (the flagged run's).
        let bodies = |required| screen.requests(&measure, &jev.model, &questions, required);
        let want = |field: &str| -> Vec<String> {
            // "same as <another field>", followed until the field holds the requests.
            let mut requests = &vector[field];
            while let Some(other) = requests.as_str().and_then(|s| s.strip_prefix("same as ")) {
                requests = &vector[other];
            }
            requests
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().or(r["body"].as_str()).unwrap().to_owned())
                .collect()
        };
        for (required, field) in [
            (true, "requests"),
            (false, "requestsByo"),
            (false, "requestsTrusted"),
        ] {
            let (got, want) = (bodies(required), want(field));
            if got != want {
                let first = got.iter().zip(&want).position(|(a, b)| a != b);
                let line = format!(
                    "{name}: {field} differ (got {} want {}, first differing window {first:?})",
                    got.len(),
                    want.len()
                );
                if owned.is_some() {
                    worst.push(line)
                } else {
                    wrong.push(line)
                }
            }
        }
        for request in vector["requests"].as_array().unwrap() {
            assert_eq!(request["url"], jev.endpoint.as_str());
        }
        // The cache key.
        let cache = &vector["cacheKey"];
        let workspace = cache["workspace"].as_str().unwrap();
        let preimage = screen.cache_preimage(workspace, &jev.key(), true);
        let digest = screen.cache_key(workspace, &jev.key(), true);
        if preimage != cache["preimage"] || digest != cache["sha256"] {
            wrong.push(format!("{name}: cache key {preimage}"));
        }
        let Some(owned) = owned else { continue };
        // Every outcome: row flags, screenVerdict, receipt, answer, wake.
        let unscreened = owned.response_as(ID, false);
        let windows = measure.windows();
        for (outcome, want) in vector["outcomes"].as_object().unwrap() {
            let trusted = Facts {
                pool_tier: Some("trusted"),
                ..facts(true, false, None)
            };
            let (facts, mode) = match outcome.as_str() {
                "flagged" => (facts(false, false, Some(true)), Mode::Flag),
                "probation" => (facts(true, true, None), jev.mode),
                "trustedReject" => (trusted, Mode::Reject),
                "trustedFlagged" => (trusted, Mode::Flag),
                "byoUnscreened" => (facts(false, false, None), jev.mode),
                _ => (facts(true, false, None), jev.mode),
            };
            let policy = policy(&facts, &switches);
            assert_eq!(policy.screened, outcome != "byoUnscreened", "{outcome}");
            // Mail that is not screened asks nothing.
            let asked = if policy.screened { windows } else { 0 };
            let scores = (0..asked).map(|w| {
                let spam = match outcome.as_str() {
                    "pass" | "probation" => "0.01",
                    "reject" | "flagged" | "trustedReject" | "trustedFlagged" => "0.99",
                    "rejectLastWindowOnly" if w + 1 == windows => "0.99",
                    "rejectLastWindowOnly" => "0.01",
                    _ => return alone(Answer::Unusable(Unusable::Network)),
                };
                jev.score(spam)
            });
            let scores = scores.map(|next| match next {
                Next::Scored(score) => Some(score),
                _ => None,
            });
            let digest = screen.cache_key(workspace, &jev.key(), policy.required);
            let decided = decide(verdict(scores), &policy, mode, &digest);
            let flags = decided
                .row_flags()
                .map(|f| json!([{"screened": f.screened, "count_screened": f.count_screened}]));
            let mut verdict_got: Value = decided
                .screen_verdict()
                .map_or(Value::Null, |v| serde_json::from_str(&v).unwrap());
            let mut verdict_want = want["screenVerdict"].clone();
            // Only the pass run's workspace is in the vectors: every other run's digest is checked for its shape.
            if outcome != "pass" && verdict_want.is_object() {
                assert_eq!(verdict_want["digest"].as_str().unwrap().len(), 64);
                verdict_got["digest"] = Value::Null;
                verdict_want["digest"] = Value::Null;
            }
            let receipt = decided
                .receipt(ID, owned.idempotency_key().is_some())
                .map_or(Value::Null, |r| serde_json::from_str(&r).unwrap());
            let (status, answer) = match decided.answer(&unscreened) {
                Ok(body) => (202, body),
                Err(failure) => (failure.status.as_u16(), failure_body(&failure)),
            };
            let checks = [
                (
                    "rowFlags",
                    flags.unwrap_or(Value::Null),
                    want["rowFlags"].clone(),
                ),
                ("screenVerdict", verdict_got, verdict_want),
                ("receipt", receipt, want["receipt"].clone()),
                ("status", json!(status), want["status"].clone()),
                ("response", json!(answer), want["response"].clone()),
                (
                    "wake",
                    json!(decided.wakes()),
                    json!(!want["wake"].is_null()),
                ),
            ];
            for (field, got, want) in checks {
                if got != want {
                    wrong.push(format!("{name}/{outcome}: {field} {got} != {want}"));
                }
            }
            if outcome == "probation" {
                assert!(
                    want["copyChanges"].is_null(),
                    "{name}: the probation copy changes an ASCII mail"
                );
            }
        }
    }
    assert!(
        worst.is_empty(),
        "classifier input Rust would send differs from TypeScript's: {worst:#?}"
    );
    assert!(wrong.is_empty(), "{wrong:#?}");
    eprintln!(
        "{} vectors: {} screenable (ASCII and owned), {} ASCII but not owned {not_owned:?}, {} refused as not ASCII {not_ascii:?}",
        vectors.len(),
        screenable.len(),
        not_owned.len(),
        not_ascii.len()
    );
    assert_eq!(vectors.len(), 138);
    assert_eq!(
        (screenable.len(), not_owned.len(), not_ascii.len()),
        (SCREENABLE, NOT_OWNED, NOT_ASCII)
    );
}
const SCREENABLE: usize = 110;
const NOT_OWNED: usize = 4;
const NOT_ASCII: usize = 24;

#[test]
fn the_content_policy_is_typescripts_for_every_row() {
    let file = fixture("vectors-screen-1.json");
    let builtin =
        fixture("policy-prod.json")["sources"]["builtin"]["vars"]["NIGHTMAIL_BUILTIN_DOMAIN"]
            .as_str()
            .unwrap()
            .to_owned();
    let rows = file["contentPolicy"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 432);
    for row in rows {
        let i = &row["in"];
        let from = i["from"].as_str().unwrap();
        let facts = Facts {
            shared: i["shared"].as_bool().unwrap(),
            pool_tier: i["poolTier"].as_str(),
            legacy_names: i["legacyNames"].as_bool(),
            probation: !i["probation"].is_null(),
            // isBuiltinHost (domains/builtin-domain.ts:101): a subdomain of the built-in domain, never the domain itself.
            builtin: from
                .rsplit_once('@')
                .unwrap()
                .1
                .to_ascii_lowercase()
                .ends_with(&format!(".{builtin}")),
            screen: i["screen"].as_bool(),
            marketing: false,
            simulated: i["simulated"].as_bool().unwrap(),
        };
        let got = policy(&facts, &switches());
        let got = json!({"hosted": got.hosted, "trusted": got.trusted, "rules": got.rules.map(Rules::name),
            "screened": got.screened, "required": got.required, "counted": got.counted});
        assert_eq!(got, row["out"], "{}", row["in"]);
    }
    // No row has a built-in sender (a subdomain of the built-in domain): mime.ts:366-368 give it probation rules and
    // never the trusted tier.
    let builtin = Facts {
        builtin: true,
        pool_tier: Some("trusted"),
        ..facts(true, false, None)
    };
    let got = policy(&builtin, &switches());
    assert_eq!(
        (got.rules, got.trusted, got.required),
        (Some(Rules::Probation), false, true)
    );
}

/// An answer as classifier.json writes one.
fn answer_of(spec: &Value, model: &str, threshold: f64) -> Answer {
    if let Some(fail) = spec.get("fail") {
        return Answer::Unusable(if fail == "network" {
            Unusable::Network
        } else {
            Unusable::Timeout
        });
    }
    let status = spec
        .get("status")
        .map_or(200, |s| s.as_u64().unwrap() as u16);
    let body = spec
        .get("raw")
        .or(spec.get("body"))
        .and_then(Value::as_str)
        .unwrap_or("");
    read_answer(status, body.as_bytes(), model, threshold)
}

fn outcome_of(answer: &Answer) -> String {
    match answer {
        Answer::Scored(_) => "ok".to_owned(),
        Answer::Unusable(unusable) => unusable.outcome(),
    }
}

#[test]
fn every_answer_in_the_table_reads_as_typescript_reads_it() {
    let classifier = fixture("classifier.json");
    let table = classifier["responses"]["table"].as_array().unwrap();
    assert_eq!(table.len(), 44);
    let jev = jev();
    let minimal = vectors()
        .into_iter()
        .find(|v| v["name"] == "minimal")
        .unwrap();
    let send = send::owned(minimal["body"].as_str().unwrap().as_bytes(), None).unwrap();
    let hosted = policy(&facts(true, false, None), &switches());
    for row in table {
        let name = row["name"].as_str().unwrap();
        if let Some(raw) = row["answer"].get("raw") {
            assert_eq!(
                raw.as_str().unwrap().len() as u64,
                row["call"][0]["response_bytes"].as_u64().unwrap(),
                "{name}"
            );
        }
        let answer = answer_of(&row["answer"], &jev.model, jev.threshold);
        assert_eq!(outcome_of(&answer), row["call"][0]["outcome"], "{name}");
        // One window, one call: the first.
        assert_eq!(
            (
                row["call"].as_array().unwrap().len(),
                &row["call"][0]["window_index"]
            ),
            (1, &json!(0)),
            "{name}"
        );
        let score = match alone(answer) {
            Next::Scored(score) => Some(score),
            _ => None,
        };
        let verdict_seen = score.as_ref().map(|s| (s.model.clone(), s.spam));
        let decided = decide(score, &hosted, jev.mode, "d");
        let outcome = match decided {
            Outcome::Passed { .. } => "passed",
            Outcome::Rejected => "rejected",
            Outcome::Held => "held",
            Outcome::Unscreened => "unscreened",
        };
        assert_eq!(outcome, row["outcome"], "{name}");
        if outcome == "passed" {
            let want = (
                row["verdict"]["model"].as_str().unwrap().to_owned(),
                row["verdict"]["spam"].as_f64().unwrap(),
            );
            assert_eq!(verdict_seen, Some(want), "{name}");
        }
        let (status, body) = match decided.answer(&send.response_as(ID, false)) {
            Ok(body) => (202, body),
            Err(failure) => (422, failure_body(&failure)),
        };
        assert_eq!(
            (json!(status), json!(body)),
            (row["status"].clone(), row["response"].clone()),
            "{name}"
        );
    }
    // The cap itself: 32,768 bytes are read, one more is no score.
    let pad = |n: usize| {
        let head = "{\"answers\":{\"harm\":{\"noul\":0.1}},\"pad\":\"";
        format!("{head}{}\"}}", "p".repeat(n - head.len() - 2))
    };
    assert!(matches!(
        read_answer(200, pad(ANSWER_BYTES).as_bytes(), "m", 0.7),
        Answer::Scored(_)
    ));
    assert_eq!(
        read_answer(200, pad(ANSWER_BYTES + 1).as_bytes(), "m", 0.7),
        Answer::Unusable(Unusable::Invalid)
    );
    // Bytes that are not UTF-8 read as U+FFFD, as Buffer.toString reads them: inside a string they change nothing.
    assert!(matches!(
        read_answer(
            200,
            b"{\"x\":\"\xff\",\"answers\":{\"harm\":{\"noul\":0.2}}}",
            "m",
            0.7
        ),
        Answer::Scored(_)
    ));
    // Parsed correctly rounded: the threshold itself, however it is written, is flagged.
    for spelling in [
        "0.7",
        "0.70",
        "7e-1",
        "0.700000000000000011102230246251565404236316680908203125",
        "0.69999999999999995559107901499373838305473327636718750",
    ] {
        let Answer::Scored(score) = read_answer(
            200,
            format!("{{\"answers\":{{\"harm\":{{\"noul\":{spelling}}}}}}}").as_bytes(),
            "m",
            0.7,
        ) else {
            panic!()
        };
        assert_eq!(score.spam, 0.7, "{spelling}");
    }
}

fn spec_of(text: &str) -> Value {
    match text {
        "timeout" => json!({"fail": "timeout"}),
        "network" => json!({"fail": "network"}),
        "ok" => json!({"raw": "{\"answers\":{\"harm\":{\"noul\":0.01}}}"}),
        http => {
            let status: u64 = http
                .trim_start_matches("HTTP ")
                .trim_start_matches("http_")
                .parse()
                .unwrap();
            json!({"status": status, "body": "upstream"})
        }
    }
}

/// One window through the failover: the answers in order, whom it asked and how it ended.
fn window(
    breaker: &mut Breaker,
    answers: &mut dyn Iterator<Item = Value>,
    now: u64,
    configuration: &Value,
) -> (Vec<String>, Vec<String>, &'static str) {
    let (mut asked, mut calls) = (Vec::new(), Vec::new());
    let mut ask = breaker.first(now);
    loop {
        let name = match ask {
            Ask::Primary(_) => "jevf",
            Ask::Fallback => "jev",
        };
        let settings = &configuration[name];
        let answer = answer_of(
            &answers.next().unwrap(),
            settings["model"].as_str().unwrap(),
            settings["threshold"].as_f64().unwrap(),
        );
        asked.push(name.to_owned());
        calls.push(outcome_of(&answer));
        match breaker.answered(ask, answer, now) {
            Next::Ask(next) => ask = next,
            Next::Scored(_) => return (asked, calls, "passed"),
            Next::Held => return (asked, calls, "held"),
        }
    }
}

#[test]
fn failover_follows_every_case() {
    let failover = fixture("classifier.json")["failover"].clone();
    let configuration = &failover["configuration"];
    assert_eq!(configuration["primary"], "jevf");
    let cases = failover["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    for case in cases {
        let primary = case
            .get("answer")
            .cloned()
            .unwrap_or_else(|| spec_of(case["primary"].as_str().unwrap()));
        let backup = case
            .get("backup")
            .map_or_else(|| spec_of("ok"), |b| spec_of(b.as_str().unwrap()));
        let mut answers = [primary, backup].into_iter();
        let (asked, calls, outcome) = window(&mut Breaker::new(), &mut answers, 0, configuration);
        assert_eq!(
            (json!(asked), json!(calls), outcome),
            (
                case["classifiers"].clone(),
                case["calls"].clone(),
                case["outcome"].as_str().unwrap()
            ),
            "{}",
            case["primary"]
        );
    }
}

#[test]
fn the_breaker_takes_every_step() {
    let failover = fixture("classifier.json")["failover"].clone();
    let configuration = &failover["configuration"];
    let steps = failover["breaker"].as_array().unwrap();
    assert_eq!(steps.len(), 18);
    let mut breaker = Breaker::new();
    let (mut now, mut opened) = (0, 0);
    for step in steps {
        let text = step["step"].as_str().unwrap();
        // "59 s later", "61 s after that": seconds since the breaker last opened; any other step a second after the last.
        let seconds = text
            .split_once(" s ")
            .filter(|(_, rest)| rest.starts_with("later") || rest.starts_with("after that"));
        now = match seconds {
            Some((n, _)) => opened + n.parse::<u64>().unwrap() * 1000,
            None => now + 1000,
        };
        let mut answers = step["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| spec_of(c.as_str().unwrap()));
        let (asked, _, outcome) = window(&mut breaker, &mut answers, now, configuration);
        assert_eq!(
            (json!(asked), outcome),
            (
                step["classifiers"].clone(),
                step["outcome"].as_str().unwrap()
            ),
            "{text}"
        );
        if breaker.is_open() && asked.first().is_some_and(|a| a == "jevf") {
            opened = now;
        }
    }
    assert!(!breaker.is_open());
}

#[test]
fn windows_split_where_the_vectors_pin_them() {
    let measure = |n: usize| {
        let text = "x".repeat(n);
        Screenable::new(Mail {
            from: "a@b.c",
            from_name: None,
            subject: "s",
            text: &text,
            recipients: 1,
        })
        .unwrap()
        .measure(65_536)
    };
    for (bytes, windows) in [
        (0, 1),
        (1, 1),
        (8000, 1),
        (8001, 2),
        (15_744, 2),
        (15_745, 3),
        (16_000, 3),
        (65_536, 9),
    ] {
        assert_eq!(measure(bytes).windows(), windows, "{bytes}");
    }
    let m = measure(16_000);
    assert_eq!(m.windows, [(0, 8000), (7744, 15_744), (15_488, 16_000)]);
    assert!(measure(65_537).too_large().is_some() && measure(65_537).windows() == 0);
}

#[test]
fn numbers_and_counts_are_written_as_javascript_writes_them() {
    for (x, text) in [
        (0.7, "0.7"),
        (0.5, "0.5"),
        (1.0, "1"),
        (0.0, "0"),
        (-0.0, "0"),
        (1e-9, "1e-9"),
        (1e-7, "1e-7"),
        (1e-6, "0.000001"),
        (0.6999, "0.6999"),
        (123.0, "123"),
        (1e21, "1e+21"),
        (1.5e21, "1.5e+21"),
        (1e20, "100000000000000000000"),
        (-0.25, "-0.25"),
        (f64::NAN, "null"),
    ] {
        assert_eq!(js_number(x), text, "{x}");
    }
    for (n, text) in [
        (0, "0"),
        (1, "1"),
        (999, "999"),
        (1000, "1,000"),
        (65_536, "65,536"),
        (1_234_567, "1,234,567"),
    ] {
        assert_eq!(grouped(n), text);
    }
}

#[test]
fn sentences_fold_as_copy_does() {
    for (text, folded) in [
        ("Hello", "Hello"),
        ("A. A. A.", "A."),
        ("A.  B!\tB! C?\r\nC?", "A. B! C?"),
        ("one\n\ntwo\none", "one two"),
        ("a\r\nb", "a b"),
        ("x.y. x.y.", "x.y."),
        ("Mr. Smith. Mr. Smith.", "Mr. Smith."),
        ("  padded   words  ", "padded words"),
        ("", ""),
        (" \t\r\n ", ""),
    ] {
        assert_eq!(copy(text), folded, "{text:?}");
    }
}

#[test]
fn hostile_text_costs_one_pass() {
    // The worst a 64 KiB owned body can hold: one sentence repeated, only whitespace, only sentence ends.
    let n = 64 * 1024;
    let repeated = "Buy now. ".repeat(n / 9);
    let whitespace = " \t\r\n".repeat(n / 4);
    let ends = ".!?".repeat(n / 3);
    for text in [&repeated, &whitespace, &ends] {
        let started = Instant::now();
        let screen = Screenable::new(Mail {
            from: "a@b.c",
            from_name: Some("Buy. Buy. Buy."),
            subject: &text[..998],
            text,
            recipients: 50,
        })
        .unwrap();
        let measure = screen.measure(65_536);
        let requests = screen.requests(&measure, "m", "{}", true);
        assert!(requests.len() <= 9 && requests.len() == measure.windows().max(1));
        assert!(copy(text).len() <= text.len());
        assert!(started.elapsed().as_secs() < 1, "linear in the text");
    }
    assert_eq!(copy(&repeated), "Buy now.");
    assert_eq!(collapse(&whitespace), "");
    let screen = Screenable::new(Mail {
        from: "a@b.c",
        from_name: None,
        subject: "s",
        text: &whitespace,
        recipients: 1,
    })
    .unwrap();
    let measure = screen.measure(65_536);
    assert_eq!((measure.screened_bytes, measure.windows()), (0, 1));
    assert!(screen.requests(&measure, "m", "{}", true)[0].contains("\"body\":\"\""));
}

#[test]
fn what_the_rule_refuses() {
    let refused = |from: &str, name: Option<&str>, subject: &str, text: &str| {
        Screenable::new(Mail {
            from,
            from_name: name,
            subject,
            text,
            recipients: 1,
        })
        .is_none()
    };
    for byte in (0u8..0x80).filter(|b| !matches!(b, 9 | 10 | 13 | 0x20..=0x7e)) {
        let text = format!("a{}b", byte as char);
        assert!(refused("a@b.c", None, "s", &text), "{byte:#04x}");
    }
    assert!(refused("a@b.c", None, "s", "caf\u{e9}"));
    assert!(refused("a@b.c", None, "\u{2028}", "t"));
    assert!(refused("a@b.c", Some("N\u{e9}"), "s", "t"));
    assert!(refused("a@b.c", Some("a@b"), "s", "t"));
    assert!(refused("a@b.c", Some("=?UTF-8?B?w6k=?="), "s", "t"));
    assert!(refused("a@b.c", Some("tab\there"), "s", "t"));
    assert!(!refused(
        "a@b.c",
        Some("Say \"hi\" \\ me"),
        "s\tt",
        "line\r\nline"
    ));
    let screen = Screenable::new(Mail {
        from: "a@b.c",
        from_name: Some("Say \"hi\" \\ me"),
        subject: "s",
        text: "t",
        recipients: 1,
    })
    .unwrap();
    assert_eq!(screen.sender, "\"Say \\\"hi\\\" \\\\ me\" <a@b.c>");
}
