//! screen.rs against the TypeScript-generated fixtures (gateway/api/fixtures/hosted): every vector, the content policy
//! table, the classifier's answer table, the failover cases and the breaker's steps.

use super::*;
use crate::respond::RequestId;
use crate::send;
use serde_json::{Value, json};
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

/// The policy-prod.json classifier the vectors ran with: Jev alone, in reject and in flag mode.
struct Jev {
    endpoint: String,
    mode: Mode,
    reject: Classifiers,
    flag: Classifiers,
}
fn jev() -> Jev {
    let screen = &fixture("policy-prod.json")["screen"]["jevfKeyUnbound"];
    assert_eq!(screen["primary"], "jev");
    // The configured classifier is the one every request was sent to, with that model.
    let jev = &fixture("classifier.json")["request"]["classifiers"]["jev"];
    assert_eq!(
        jev["configured"].as_object().unwrap(),
        &screen["jev"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| *k != "apiKey")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<serde_json::Map<_, _>>()
    );
    assert_eq!(
        (&jev["sent"]["url"], &jev["sent"]["model"]),
        (&screen["jev"]["endpoint"], &screen["jev"]["model"])
    );
    let configured =
        |mode| Classifiers::new(classifier(Name::Jev, &screen["jev"]), None, mode).unwrap();
    Jev {
        endpoint: screen["jev"]["endpoint"].as_str().unwrap().to_owned(),
        mode: if screen["mode"] == "reject" {
            Mode::Reject
        } else {
            Mode::Flag
        },
        reject: configured(Mode::Reject),
        flag: configured(Mode::Flag),
    }
}
/// A classifier as a fixture configures one (endpoint, model, threshold).
fn classifier(name: Name, settings: &Value) -> Classifier {
    Classifier::new(
        name,
        settings["endpoint"].as_str().unwrap().to_owned(),
        settings["model"].as_str().unwrap().to_owned(),
        Threshold::new(settings["threshold"].as_f64().unwrap()).unwrap(),
    )
}

/// A test's classifier: model "m", threshold 0.7.
fn m() -> Classifier {
    Classifier::new(
        Name::Jev,
        "https://e".into(),
        "m".into(),
        Threshold::new(0.7).unwrap(),
    )
}

/// A test's configuration: m alone, the questions {}.
fn plain() -> Classifiers {
    Classifiers::new(m(), None, Mode::Reject).unwrap()
}

/// The screen a screening asks for (the test knows it asks).
fn ask<'s, 'a>(screening: Screening<'s, 'a>) -> Screen<'s, 'a> {
    match screening {
        Screening::Ask(screen) => screen,
        Screening::Decided(_) => panic!("decided"),
        Screening::Refused(_) => panic!("refused"),
    }
}

/// What a classifier that gives a score answers.
fn scoring(spam: &str) -> Vec<u8> {
    format!("{{\"answers\":{{\"harm\":{{\"noul\":{spam}}}}}}}").into_bytes()
}

#[test]
fn the_question_is_typescripts() {
    let request = &fixture("classifier.json")["request"];
    assert_eq!(request["questionsJson"], QUESTIONS);
    assert_eq!(QUESTIONS.len(), 854);
    let parsed: Value = serde_json::from_str(QUESTIONS).unwrap();
    assert_eq!(parsed, request["questions"]);
    // The cache key's name for it, in every recorded preimage.
    for vector in vectors().iter().filter(|v| v.get("cacheKey").is_some()) {
        let preimage: Value =
            serde_json::from_str(vector["cacheKey"]["preimage"].as_str().unwrap()).unwrap();
        assert_eq!(preimage[1][0], QUESTIONS_NAME);
    }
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
    let jev = jev();
    let switches = switches();
    let hosted = policy(&facts(true, false, None), &switches);
    let byo = policy(&facts(false, false, Some(true)), &switches);
    let (mut screenable, mut not_ascii, mut not_owned) = (Vec::new(), Vec::new(), Vec::new());
    let (mut worst, mut wrong, mut builtin) = (Vec::new(), Vec::new(), Vec::new());
    let ordered_vectors = ordered_vectors();
    assert_eq!(ordered_vectors.len(), vectors.len());
    for (vector, ordered) in vectors.iter().zip(&ordered_vectors) {
        assert_eq!(
            ordered.get("name").map(Ordered::text),
            Some(vector["name"].to_string())
        );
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
        let limit = measured["limitBytes"].as_u64().unwrap() as usize;
        let measure = screen.measure(limit);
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
                let (status, answer, flags, receipt, wake) = match screen.screen(
                    &policy,
                    &jev.reject,
                    "ws",
                    limit,
                ) {
                    Screening::Ask(_) => panic!("{name}/{case}: asked"),
                    Screening::Refused(failure) => (
                        failure.status.as_u16(),
                        failure_body(&failure),
                        Value::Null,
                        Value::Null,
                        false,
                    ),
                    Screening::Decided(decided) => {
                        let receipt = decided.receipt(ID, key.is_some()).unwrap();
                        let flags = decided.row_flags().map(|f| json!([{"screened": f.screened(), "count_screened": f.count_screened()}]));
                        // The body is over 64 KiB, so no owned send: without warnings the receipt is the whole 202.
                        (
                            202,
                            receipt.clone(),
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
        let workspace = vector["cacheKey"]["workspace"].as_str().unwrap();
        let bodies = |required: bool| {
            let policy = if required { &hosted } else { &byo };
            ask(screen.screen(policy, &jev.reject, workspace, limit)).requests(Which::Primary)
        };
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
        // The rebuilt preimages below are serialized by serde_json: it writes this one byte for byte as JSON.stringify did.
        let parsed: Value = serde_json::from_str(cache["preimage"].as_str().unwrap()).unwrap();
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            cache["preimage"].as_str().unwrap(),
            "{name}"
        );
        let screened = ask(screen.screen(&hosted, &jev.reject, workspace, limit));
        let (preimage, digest) = (screened.cache_preimage(), screened.cache_key());
        if preimage != cache["preimage"] || digest != cache["sha256"] {
            wrong.push(format!("{name}: cache key {preimage}"));
        }
        let Some(owned) = owned else { continue };
        // Every outcome: cache key, row flags, screenVerdict, receipt, answer, wake.
        let ordered_outcomes = ordered.get("outcomes").unwrap();
        let preimage = cache["preimage"].as_str().unwrap();
        let keyed = owned.idempotency_key().is_some();
        for (outcome, want) in vector["outcomes"].as_object().unwrap() {
            let run = Run {
                name,
                outcome,
                want,
                ordered: ordered_outcomes.get(outcome).unwrap(),
                preimage,
                keyed,
            };
            if outcome != "builtin" {
                check(&run, &screen, &owned, &jev, &switches, &mut wrong);
                continue;
            }
            // The built-in run sends a body of its own: a sender at a built-in subdomain.
            let text = want["body"].as_str().unwrap();
            let body: Value = serde_json::from_str(text).unwrap();
            let built_in = self::mail(&body);
            let (Some(owned), true) = (send::owned(text.as_bytes(), key), ascii(&built_in)) else {
                wrong.push(format!(
                    "{name}/builtin: an ASCII vector's built-in body is not Rust's"
                ));
                continue;
            };
            let screen = Screenable::new(built_in).unwrap();
            let sent =
                ask(screen.screen(&hosted, &jev.reject, "ws", LIMIT)).requests(Which::Primary);
            let recorded: Vec<String> = want["requestBodies"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_owned())
                .collect();
            if sent != recorded {
                worst.push(format!("{name}/builtin: requestBodies differ"));
            }
            builtin.push(name);
            check(&run, &screen, &owned, &jev, &switches, &mut wrong);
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
    // Of the five built-in runs, the three on ASCII vectors (the other two are refused with their vectors).
    assert_eq!(
        builtin,
        [
            "screen-text-16000-bytes",
            "screen-fromName-repeated-sentences",
            "screen-recipients-cc-bcc"
        ]
    );
    assert_eq!(
        (screenable.len(), not_owned.len(), not_ascii.len()),
        (SCREENABLE, NOT_OWNED, NOT_ASCII)
    );
}

/// The message limit every vector ran with.
const LIMIT: usize = 65_536;

/// One recorded outcome of a vector.
struct Run<'a> {
    name: &'a str,
    outcome: &'a str,
    want: &'a Value,
    /// The same outcome with its keys in the file's order.
    ordered: &'a Ordered,
    /// The vector's cacheKey.preimage, the base every outcome's preimage is rebuilt from.
    preimage: &'a str,
    keyed: bool,
}

/// fields.outcomeCacheKey: the vector's preimage with position 0 the run's workspace, 2 its required and each position
/// in preimageDiffers its value, serialized again.
fn rebuilt(preimage: &str, key: &Value) -> String {
    let mut parts: Vec<Value> = serde_json::from_str(preimage).unwrap();
    parts[0] = key["workspace"].clone();
    parts[2] = key["required"].clone();
    for (at, value) in key["preimageDiffers"].as_object().unwrap() {
        parts[at.parse::<usize>().unwrap()] = value.clone();
    }
    serde_json::to_string(&parts).unwrap()
}

/// The outcome of a screen's answers: held without a verdict.
fn decided_by(screen: &Screen, answers: Vec<WindowAnswer>) -> Outcome {
    match screen.verdict(answers) {
        Some(verdict) => screen.decide(&verdict),
        None => screen.held(),
    }
}

/// An outcome's name, as the fixtures name it.
fn named(outcome: &Outcome) -> &'static str {
    match outcome.0 {
        Decision::Passed { .. } => "passed",
        Decision::Rejected => "rejected",
        Decision::Held => "held",
        Decision::Unscreened => "unscreened",
    }
}

fn check(
    run: &Run,
    screen: &Screenable,
    owned: &send::Send,
    jev: &Jev,
    switches: &Switches,
    wrong: &mut Vec<String>,
) {
    let (name, outcome, want) = (run.name, run.outcome, run.want);
    let trusted = Facts {
        pool_tier: Some("trusted"),
        ..facts(true, false, None)
    };
    let (facts, mode) = match outcome {
        "flagged" => (facts(false, false, Some(true)), Mode::Flag),
        "probation" => (facts(true, true, None), jev.mode),
        "trustedReject" => (trusted, Mode::Reject),
        "trustedFlagged" => (trusted, Mode::Flag),
        "byoUnscreened" => (facts(false, false, None), jev.mode),
        "builtin" => (
            Facts {
                builtin: true,
                ..facts(true, false, None)
            },
            jev.mode,
        ),
        _ => (facts(true, false, None), jev.mode),
    };
    let policy = policy(&facts, switches);
    assert_eq!(policy.screened, outcome != "byoUnscreened", "{outcome}");
    let classifiers = if mode == Mode::Flag {
        &jev.flag
    } else {
        &jev.reject
    };
    let key = want.get("cacheKey").filter(|key| key.is_object());
    let workspace = key.map_or("ws", |key| key["workspace"].as_str().unwrap());
    let decided = match screen.screen(&policy, classifiers, workspace, LIMIT) {
        Screening::Refused(_) => panic!("{name}/{outcome}: refused"),
        // Mail that is not screened asks nothing, and has no cache key.
        Screening::Decided(decided) => {
            assert!(
                key.is_none(),
                "{name}/{outcome}: a cache key for a run that asked nothing"
            );
            decided
        }
        Screening::Ask(screened) => {
            let key = key.unwrap_or_else(|| {
                panic!("{name}/{outcome}: a classified run without its cache key")
            });
            // The run's own cache key, byte for byte.
            if key["required"] != policy.required {
                wrong.push(format!(
                    "{name}/{outcome}: required {} != {}",
                    policy.required, key["required"]
                ));
            }
            let preimage = screened.cache_preimage();
            if preimage != rebuilt(run.preimage, key) {
                wrong.push(format!(
                    "{name}/{outcome}: preimage {preimage} != {}",
                    rebuilt(run.preimage, key)
                ));
            }
            if screened.cache_key() != key["sha256"] {
                wrong.push(format!(
                    "{name}/{outcome}: cache key {} != {}",
                    screened.cache_key(),
                    key["sha256"]
                ));
            }
            let windows = screened.windows();
            let answers = (0..windows)
                .map(|w| {
                    let spam = match outcome {
                        "pass" | "probation" | "builtin" => "0.01",
                        "reject" | "flagged" | "trustedReject" | "trustedFlagged" => "0.99",
                        "rejectLastWindowOnly" if w + 1 == windows => "0.99",
                        "rejectLastWindowOnly" => "0.01",
                        _ => {
                            return screened
                                .unanswered(w, Which::Primary, Unanswered::Network)
                                .unwrap();
                        }
                    };
                    screened
                        .answer(w, Which::Primary, 200, &scoring(spam))
                        .unwrap()
                })
                .collect();
            decided_by(&screened, answers)
        }
    };
    let flags = decided
        .row_flags()
        .map(|f| json!([{"screened": f.screened(), "count_screened": f.count_screened()}]));
    // The stored verdict and the receipt as text, keys in the order TypeScript wrote them (front-door.ts:409, 455).
    let recorded = |field: &str| {
        run.ordered
            .get(field)
            .filter(|v| !matches!(v, Ordered::Null))
            .map(Ordered::text)
    };
    let (status, answer) = match decided.answer(owned, ID) {
        Ok(body) => (202, body),
        Err(failure) => (failure.status.as_u16(), failure_body(&failure)),
    };
    let checks = [
        ("rowFlags", json!(flags), want["rowFlags"].clone()),
        (
            "screenVerdict",
            json!(decided.screen_verdict()),
            json!(recorded("screenVerdict")),
        ),
        (
            "receipt",
            json!(decided.receipt(ID, run.keyed)),
            json!(recorded("receipt")),
        ),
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

/// A JSON value with its object keys in the order the generator wrote them (JSON.stringify's order), for comparing text.
#[derive(Debug)]
enum Ordered {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<Ordered>),
    Object(Vec<(String, Ordered)>),
}

impl<'de> serde::Deserialize<'de> for Ordered {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Ordered;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<Ordered, E> {
                Ok(Ordered::Null)
            }
            fn visit_bool<E>(self, v: bool) -> Result<Ordered, E> {
                Ok(Ordered::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Ordered, E> {
                Ok(Ordered::Number(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Ordered, E> {
                Ok(Ordered::Number(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Ordered, E> {
                serde_json::Number::from_f64(v)
                    .map(Ordered::Number)
                    .ok_or_else(|| E::custom("not finite"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Ordered, E> {
                Ok(Ordered::String(v.to_owned()))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Ordered, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Ordered::Array(items))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Ordered, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Ordered::Object(members))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

impl Ordered {
    fn get(&self, key: &str) -> Option<&Ordered> {
        match self {
            Ordered::Object(members) => members
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
    /// JSON.stringify of the value: no spaces, keys in order, numbers as JavaScript writes them.
    fn text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }
    fn write(&self, out: &mut String) {
        match self {
            Ordered::Null => out.push_str("null"),
            Ordered::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Ordered::Number(n) => out.push_str(
                &n.as_f64()
                    .filter(|_| n.is_f64())
                    .map_or_else(|| n.to_string(), js_number),
            ),
            Ordered::String(s) => send::string_json(out, s),
            Ordered::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Ordered::Object(members) => {
                out.push('{');
                for (i, (name, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    send::string_json(out, name);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn ordered_vectors() -> Vec<Ordered> {
    (1..=4)
        .flat_map(|i| {
            let path = format!(
                "{}/fixtures/hosted/vectors-screen-{i}.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let file: Ordered =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            let Ordered::Object(members) = file else {
                panic!("not an object")
            };
            match members.into_iter().find(|(name, _)| name == "vectors") {
                Some((_, Ordered::Array(items))) => items,
                _ => panic!("no vectors"),
            }
        })
        .collect()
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
    // 432 rows, then 168 for a sender at a built-in subdomain (fields.builtinSender).
    assert_eq!(rows.len(), 600);
    let at_builtin = rows
        .iter()
        .filter(|r| {
            r["in"]["from"]
                .as_str()
                .unwrap()
                .ends_with(&format!(".{builtin}"))
        })
        .count();
    assert_eq!(at_builtin, 168);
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
}

/// An answer as classifier.json writes one, to window 0 of a screen.
fn answer_of(screen: &Screen, which: Which, spec: &Value) -> WindowAnswer {
    if let Some(fail) = spec.get("fail") {
        let why = if fail == "network" {
            Unanswered::Network
        } else {
            Unanswered::Timeout
        };
        return screen.unanswered(0, which, why).unwrap();
    }
    let status = spec
        .get("status")
        .map_or(200, |s| s.as_u64().unwrap() as u16);
    let body = spec
        .get("raw")
        .or(spec.get("body"))
        .and_then(Value::as_str)
        .unwrap_or("");
    screen.answer(0, which, status, body.as_bytes()).unwrap()
}

/// The outcomes a fixture's CONTENT_SCREEN_CALL lines name.
fn logged(logs: &Value) -> Vec<Value> {
    logs.as_array()
        .unwrap()
        .iter()
        .filter(|l| l["code"] == "CONTENT_SCREEN_CALL")
        .map(|l| l["outcome"].clone())
        .collect()
}

/// The message a fixture's CONTENT_SCREEN_HELD line gives.
fn held_message(logs: &Value) -> Option<String> {
    logs.as_array()
        .unwrap()
        .iter()
        .find(|l| l["code"] == "CONTENT_SCREEN_HELD")
        .map(|l| l["message"].as_str().unwrap().to_owned())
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
    let body: Value = serde_json::from_str(minimal["body"].as_str().unwrap()).unwrap();
    let mail = Screenable::new(mail(&body)).unwrap();
    let screened = ask(mail.screen(&hosted, &jev.reject, "ws", LIMIT));
    for row in table {
        let name = row["name"].as_str().unwrap();
        if let Some(raw) = row["answer"].get("raw") {
            assert_eq!(
                raw.as_str().unwrap().len() as u64,
                row["call"][0]["response_bytes"].as_u64().unwrap(),
                "{name}"
            );
        }
        let answer = answer_of(&screened, Which::Primary, &row["answer"]);
        // Every record and every line of the row: one window, one request.
        let records: Vec<_> = row["call"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["outcome"].clone(), r["window_index"].clone()))
            .collect();
        assert_eq!(records, [(json!(answer.outcome()), json!(0))], "{name}");
        assert_eq!(logged(&row["logs"]), [json!(answer.outcome())], "{name}");
        let seen = answer.score().map(|s| (s.model().to_owned(), s.spam()));
        let message = answer.held_message();
        let decided = decided_by(&screened, vec![answer]);
        assert_eq!(named(&decided), row["outcome"], "{name}");
        if named(&decided) == "passed" {
            let want = (
                row["verdict"]["model"].as_str().unwrap().to_owned(),
                row["verdict"]["spam"].as_f64().unwrap(),
            );
            assert_eq!(seen, Some(want), "{name}");
        }
        assert_eq!(
            held_message(&row["logs"]),
            (named(&decided) == "held").then_some(message),
            "{name}"
        );
        let (status, body) = match decided.answer(&send, ID) {
            Ok(body) => (202, body),
            Err(failure) => (failure.status.as_u16(), failure_body(&failure)),
        };
        assert_eq!(
            (json!(status), json!(body)),
            (row["status"].clone(), row["response"].clone()),
            "{name}"
        );
    }
}

/// What read_answer makes of a 200 with this body, as ANSWERS writes it.
fn read(body: &[u8]) -> String {
    match read_answer(200, body, &m()) {
        Answer::Scored(score) => {
            let model = if score.model == "m" { "" } else { &score.model };
            format!("{}|{model}", js_number(score.spam))
        }
        Answer::Unusable(Unusable::Invalid) => "invalid".to_owned(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn what_the_recorded_answers_do_not_hold_reads_alike() {
    for (body, want) in ANSWERS {
        assert_eq!(read(body), *want, "{}", String::from_utf8_lossy(body));
    }
    // Nesting to the cap, in and around what is read, and a text that only opens.
    let within = |open: &str, close: &str, depth: usize| {
        let nested = format!("{}{}", open.repeat(depth), close.repeat(depth));
        format!("{{\"x\":{nested},\"answers\":{{\"harm\":{{\"noul\":0.25}}}}}}").into_bytes()
    };
    assert_eq!(read(&within("[", "]", 16_360)), "0.25|");
    assert_eq!(read(&within("{\"a\":[", "]}", 4000)), "0.25|");
    assert_eq!(read(&vec![b'['; ANSWER_BYTES]), "invalid");
    assert_eq!(read("{\"a\":".repeat(6000).as_bytes()), "invalid");
    // The cap itself: 32,768 bytes are read, one more is no score.
    let pad = |n: usize| {
        let head = "{\"answers\":{\"harm\":{\"noul\":0.1}},\"pad\":\"";
        format!("{head}{}\"}}", "p".repeat(n - head.len() - 2))
    };
    assert_eq!(read(pad(ANSWER_BYTES).as_bytes()), "0.1|");
    assert_eq!(read(pad(ANSWER_BYTES + 1).as_bytes()), "invalid");
    // Digits past any double's, either side of the threshold's halfway point.
    let long =
        |digits: &str, n: usize, last: &str| scoring(&format!("{digits}{}{last}", "0".repeat(n)));
    assert_eq!(read(&long("0.5", 30_000, "1")), "0.5|");
    assert_eq!(read(&long("0.", 30_000, "1")), "0|");
    assert_eq!(
        read(&long(
            "0.49999999999999997224442438437108648940920829772949218750",
            800,
            "1"
        )),
        "0.5|"
    );
    // A null body (204, 205): jevQuestions returns null.
    for status in [204, 205] {
        assert_eq!(
            read_answer(status, &scoring("0.1"), &m()),
            Answer::Unusable(Unusable::Invalid)
        );
    }
}

/// A recorded answer's bytes: its hex, or its recipe's pieces, each repeated.
fn recorded(row: &Value) -> Vec<u8> {
    let Some(hex) = row.get("hex").map(|h| h.as_str().unwrap()) else {
        let pieces = row["recipe"].as_array().unwrap().iter();
        let body: Vec<u8> = pieces
            .flat_map(|piece| {
                let times = piece[1].as_u64().unwrap() as usize;
                piece[0].as_str().unwrap().repeat(times).into_bytes()
            })
            .collect();
        assert_eq!(json!(body.len()), row["length"]);
        let hash: String = Sha256::digest(&body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(row["sha256"], hash);
        return body;
    };
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn every_recorded_parse_is_typescripts() {
    let parse = fixture("classifier.json")["responses"]["parse"].clone();
    let rows = parse["rows"].as_array().unwrap();
    assert_eq!(json!(rows.len()), parse["counts"]["rows"]);
    let jev = jev();
    let hosted = policy(&facts(true, false, None), &switches());
    let mail = one_window();
    let screen = ask(mail.screen(&hosted, &jev.reject, "ws", LIMIT));
    let (mut ok, mut wrong) = (0, Vec::new());
    for row in rows {
        let body = recorded(row);
        let answer = screen.answer(0, Which::Primary, 200, &body).unwrap();
        let outcome = answer.outcome();
        // The score to the bit (but for -0, which JSON writes as 0) and as JavaScript writes it, and the model named.
        let score = answer
            .score()
            .map_or((Value::Null, Value::Null, Value::Null), |s| {
                ok += 1;
                (
                    json!(s.spam() + 0.0),
                    json!(js_number(s.spam())),
                    json!(s.model()),
                )
            });
        let want = |field: &str| row.get(field).cloned().unwrap_or(Value::Null);
        let same = match (&score.0, want("score")) {
            (Value::Null, Value::Null) => true,
            (got, want) => got.as_f64().map(f64::to_bits) == want.as_f64().map(f64::to_bits),
        };
        let decided = decided_by(&screen, vec![answer]);
        let mail = row.get("mail").map_or("held", |m| m.as_str().unwrap());
        if row["outcome"] != outcome
            || !same
            || score.1 != want("scoreText")
            || score.2 != want("model")
            || named(&decided) != mail
        {
            wrong.push(format!(
                "{}: {outcome} {score:?} {}",
                row["name"],
                named(&decided)
            ));
        }
        // What JSON.parse accepts, whatever it holds (the one row over the cap is never parsed).
        if body.len() <= ANSWER_BYTES && row["parses"] != parse_accepts(&body) {
            wrong.push(format!("{}: parses {}", row["name"], parse_accepts(&body)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(json!(ok), parse["counts"]["ok"]);
    eprintln!(
        "{} recorded answers, {} mismatches",
        rows.len(),
        wrong.len()
    );
}

fn parse_accepts(body: &[u8]) -> bool {
    super::parse(body).is_some()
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

/// classifier.json failover.configuration: JevF first, Jev as the fallback.
fn jevf_first() -> Classifiers {
    let configuration = &fixture("classifier.json")["failover"]["configuration"];
    assert_eq!(configuration["primary"], "jevf");
    Classifiers::new(
        classifier(Name::JevF, &configuration["jevf"]),
        Some(classifier(Name::Jev, &configuration["jev"])),
        Mode::Reject,
    )
    .unwrap()
}

fn one_window() -> Screenable<'static> {
    Screenable::new(Mail {
        from: "a@b.c",
        from_name: None,
        subject: "s",
        text: "t",
        recipients: 1,
    })
    .unwrap()
}

/// One window through the failover: the answers in order, whom it asked, what each said, and how it ended.
fn window(
    screen: &Screen,
    breaker: &mut Breaker,
    answers: &mut dyn Iterator<Item = Value>,
    now: u64,
) -> (Vec<String>, Vec<String>, Outcome) {
    let (mut asked, mut calls) = (Vec::new(), Vec::new());
    let mut ask = breaker.first(now);
    loop {
        let which = match ask {
            Ask::Primary(_) => Which::Primary,
            Ask::Fallback => Which::Fallback,
        };
        let name = screen.classifiers().get(which).unwrap().name();
        let answer = answer_of(screen, which, &answers.next().unwrap());
        asked.push(name.as_str().to_owned());
        calls.push(answer.outcome());
        match breaker.answered(ask, &answer, now) {
            Next::Fallback => ask = Ask::Fallback,
            Next::Last => return (asked, calls, decided_by(screen, vec![answer])),
        }
    }
}

#[test]
fn failover_follows_every_case() {
    let failover = fixture("classifier.json")["failover"].clone();
    let cases = failover["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    let (classifiers, hosted) = (jevf_first(), policy(&facts(true, false, None), &switches()));
    let mail = one_window();
    let screen = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    for case in cases {
        let label = case["primary"].as_str().unwrap();
        let primary = case
            .get("answer")
            .cloned()
            .unwrap_or_else(|| spec_of(label));
        let backup = case
            .get("backup")
            .map_or_else(|| spec_of("ok"), |b| spec_of(b.as_str().unwrap()));
        let mut answers = [primary, backup].into_iter();
        let (asked, calls, outcome) = window(&screen, &mut Breaker::new(), &mut answers, 0);
        assert_eq!(
            (json!(asked), json!(calls), named(&outcome)),
            (
                case["classifiers"].clone(),
                case["calls"].clone(),
                case["outcome"].as_str().unwrap()
            ),
            "{label}"
        );
        // The records and lines the flow will write: every one of the case's, in order.
        let records: Vec<_> = case["callRecords"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["outcome"].clone())
            .collect();
        assert_eq!(json!(records), json!(calls), "{label}");
        assert_eq!(json!(logged(&case["logs"])), json!(calls), "{label}");
    }
}

#[test]
fn the_breaker_takes_every_step() {
    let failover = fixture("classifier.json")["failover"].clone();
    let (classifiers, hosted) = (jevf_first(), policy(&facts(true, false, None), &switches()));
    let mail = one_window();
    let screen = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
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
        let (asked, calls, outcome) = window(&screen, &mut breaker, &mut answers, now);
        assert_eq!(json!(calls), step["calls"], "{text}");
        assert_eq!(
            (json!(asked), named(&outcome)),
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
        let (classifiers, hosted) = (plain(), policy(&facts(true, false, None), &switches()));
        let screened = ask(screen.screen(&hosted, &classifiers, "ws", 65_536));
        let requests = screened.requests(Which::Primary);
        let measure = screen.measure(65_536);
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
    let (classifiers, hosted) = (plain(), policy(&facts(true, false, None), &switches()));
    let screened = ask(screen.screen(&hosted, &classifiers, "ws", 65_536));
    assert!(screened.requests(Which::Primary)[0].contains("\"body\":\"\""));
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

#[test]
fn the_constants_are_the_measured_ones() {
    let configuration = &fixture("classifier.json")["failover"]["configuration"];
    assert_eq!(configuration["responseCapBytes"], json!(ANSWER_BYTES));
    assert_eq!(
        configuration["breaker"]["failuresToOpen"],
        json!(PRIMARY_FAILURES)
    );
    assert_eq!(configuration["breaker"]["cooldownMs"], json!(COOLDOWN_MS));
    assert_eq!(configuration["windowBytes"], json!(WINDOW));
    assert_eq!(configuration["overlapBytes"], json!(OVERLAP));
    // Deadlines and concurrency are the client's: this module defines none.
}

/// Answers for the breaker's edges.
fn scored() -> WindowAnswer {
    edge(read_answer(200, &scoring("0.01"), &m()))
}
fn failed() -> WindowAnswer {
    edge(Answer::Unusable(Unusable::Http(500)))
}
fn edge(answer: Answer) -> WindowAnswer {
    WindowAnswer {
        digest: String::new(),
        window: 0,
        answer,
    }
}

#[test]
fn a_stale_claim_changes_nothing() {
    // shadow.ts:184-185 and 192-193: a claim the breaker no longer owns (212-214: a closed claim is owned while the
    // breaker is closed, a probe while it is that probe) records nothing.
    let mut breaker = Breaker::new();
    let (stale, stale_too) = (breaker.first(0), breaker.first(0));
    for t in 1..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, &failed(), t);
    }
    let open = Circuit::Open {
        retry_at: 3 + COOLDOWN_MS,
    };
    // Closed before it opened: its success does not close it, its failure does not reopen it later.
    assert_eq!(breaker.answered(stale, &scored(), 10), Next::Last);
    assert!(breaker.is_open() && breaker.circuit == open);
    assert_eq!(breaker.answered(stale_too, &failed(), 20), Next::Fallback);
    assert_eq!(breaker.circuit, open);
    // A probe replaced by a later one (its lease ran out: 177-180) is stale too: its success leaves the new probe in flight.
    let first = breaker.first(3 + COOLDOWN_MS);
    assert!(matches!(first, Ask::Primary(Claim { probe: Some(1), .. })));
    let lease_end = 3 + 2 * COOLDOWN_MS;
    assert_eq!(
        breaker.first(lease_end - 1),
        Ask::Fallback,
        "the probe's lease holds"
    );
    let second = breaker.first(lease_end);
    assert!(
        matches!(second, Ask::Primary(Claim { probe: Some(2), .. })),
        "a probe past its lease is replaced"
    );
    breaker.answered(first, &failed(), lease_end + 1);
    assert!(matches!(breaker.circuit, Circuit::Probing { probe: 2, .. }));
    breaker.answered(second, &scored(), lease_end + 3);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 0 });
    // A closed claim from before the breaker opened and closed again is owned again (212-214 look at the state alone).
    let mut breaker = Breaker::new();
    let old = breaker.first(0);
    for t in 1..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, &failed(), t);
    }
    let probe = breaker.first(3 + COOLDOWN_MS);
    breaker.answered(probe, &scored(), 3 + COOLDOWN_MS);
    breaker.answered(old, &failed(), 4 + COOLDOWN_MS);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 1 });
}

#[test]
fn a_451_during_a_probe_releases_it_from_the_claims_start() {
    // classifier.ts:474 and 484: releaseProbe(claim, now) with now taken when the claim was given; shadow.ts:208-210
    // open again with retryAt = that now, so the next window may probe at once. 451 fails over (classifier.ts:28-30).
    let mut breaker = Breaker::new();
    for t in 1..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, &failed(), t);
    }
    let start = 3 + COOLDOWN_MS + 7;
    let probe = breaker.first(start);
    assert_eq!(
        breaker.answered(
            probe,
            &edge(Answer::Unusable(Unusable::Http(451))),
            start + 400
        ),
        Next::Fallback
    );
    assert_eq!(breaker.circuit, Circuit::Open { retry_at: start });
    assert!(matches!(
        breaker.first(start),
        Ask::Primary(Claim { probe: Some(_), .. })
    ));
    // A 451 while closed counts nothing (classifier.ts:482-484 release only a probe; shadow.ts:209).
    let mut breaker = Breaker::new();
    let claim = breaker.first(0);
    breaker.answered(claim, &failed(), 0);
    let claim = breaker.first(1);
    breaker.answered(claim, &edge(Answer::Unusable(Unusable::Http(451))), 1);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 1 });
}

#[test]
fn time_at_the_end_of_the_clock_saturates() {
    let mut breaker = Breaker::new();
    for _ in 0..3 {
        let claim = breaker.first(u64::MAX);
        breaker.answered(claim, &failed(), u64::MAX);
    }
    assert_eq!(breaker.circuit, Circuit::Open { retry_at: u64::MAX });
    assert_eq!(
        breaker.first(u64::MAX),
        Ask::Primary(Claim {
            probe: Some(1),
            at: u64::MAX
        })
    );
}

#[test]
fn a_request_that_never_ended_is_neither_a_success_nor_a_failure() {
    // classifier.ts:484 and shadow.ts:208-210: a probe is available again from the time it was given; a closed breaker's
    // claim holds nothing.
    let mut breaker = Breaker::new();
    let claim = breaker.first(0);
    breaker.answered(claim, &failed(), 0);
    let claim = breaker.first(1);
    breaker.release(claim);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 1 });
    for t in 2..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, &failed(), t);
    }
    let start = 3 + COOLDOWN_MS;
    let probe = breaker.first(start);
    assert_eq!(breaker.first(start + 1), Ask::Fallback);
    breaker.release(probe);
    assert_eq!(breaker.circuit, Circuit::Open { retry_at: start });
    let again = breaker.first(start + 1);
    assert!(matches!(again, Ask::Primary(Claim { probe: Some(2), .. })));
    // A fallback request, or a probe already replaced, releases nothing.
    breaker.release(Ask::Fallback);
    breaker.release(Ask::Primary(Claim {
        probe: Some(1),
        at: start,
    }));
    assert!(matches!(breaker.circuit, Circuit::Probing { probe: 2, .. }));
}

#[test]
fn three_answers_typescript_calls_invalid_open_the_breaker_whatever_they_hold() {
    // A body JSON.parse refuses is a failure like any other, and one it reads is a score like any other.
    let (classifiers, hosted) = (jevf_first(), policy(&facts(true, false, None), &switches()));
    let mail = one_window();
    let screen = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    for body in [
        "ok",
        "",
        "{\"answers\":{\"harm\":{\"noul\":0.6",
        "\u{feff}{}",
    ] {
        let mut breaker = Breaker::new();
        for now in 0..3 {
            let asked = breaker.first(now);
            let answer = screen
                .answer(0, Which::Primary, 200, body.as_bytes())
                .unwrap();
            assert_eq!(
                breaker.answered(asked, &answer, now),
                Next::Fallback,
                "{body}"
            );
        }
        assert_eq!(breaker.first(3), Ask::Fallback, "{body}");
    }
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    for beside in ["1e500", "\"\\ud800\"", &deep] {
        let body = format!("{{\"x\":{beside},\"answers\":{{\"harm\":{{\"noul\":0.6}}}}}}");
        let mut breaker = Breaker::new();
        let asked = breaker.first(0);
        let answer = screen
            .answer(0, Which::Primary, 200, body.as_bytes())
            .unwrap();
        assert_eq!(breaker.answered(asked, &answer, 0), Next::Last);
        // 0.6 rejects at JevF's 0.5; at Jev's 0.7 it would have passed.
        assert_eq!(named(&decided_by(&screen, vec![answer])), "rejected");
        let fallback = screen
            .answer(0, Which::Fallback, 200, body.as_bytes())
            .unwrap();
        assert_eq!(named(&decided_by(&screen, vec![fallback])), "passed");
    }
}

#[test]
fn the_answer_is_the_sends_own_with_the_screen_in_it() {
    let (classifiers, hosted) = (plain(), policy(&facts(true, false, None), &switches()));
    let body = r#"{"from":"sender@example.com","to":"noreply@acme.com","subject":"\"simulated\":false","text":"t"}"#;
    let send = send::owned(body.as_bytes(), None).unwrap();
    let mail = one_window();
    let screen = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    let answered = |spam: &str| {
        decided_by(
            &screen,
            vec![
                screen
                    .answer(0, Which::Primary, 200, &scoring(spam))
                    .unwrap(),
            ],
        )
    };
    let warned = r#""warnings":[{"email":"noreply@acme.com","risk":"role","suggestion":null}]}"#;
    // An id of any text is escaped in both places alike.
    for (id, written) in [
        ("e", "e"),
        ("a\"simulated\":false", r#"a\"simulated\":false"#),
    ] {
        let receipt = format!(r#"{{"id":"{written}","status":"queued","simulated":false"#);
        assert_eq!(
            answered("0.01").answer(&send, id).unwrap(),
            format!(r#"{receipt},"screen":{{"status":"passed"}},{warned}"#)
        );
        assert_eq!(
            screen.held().answer(&send, id).unwrap(),
            format!("{receipt},{warned}")
        );
    }
    assert!(answered("0.01").refusal().is_none() && screen.held().refusal().is_none());
    assert_eq!(
        answered("0.7").refusal(),
        answered("0.7").answer(&send, "e").err()
    );
    let failure = answered("0.7").answer(&send, "e").unwrap_err();
    assert_eq!(
        (failure.status.as_u16(), failure.code),
        (422, "CONTENT_REJECTED_SPAM")
    );
}

#[test]
fn a_verdict_needs_one_answer_per_window_of_its_own_mail_and_settings() {
    let (classifiers, hosted) = (plain(), policy(&facts(true, false, None), &switches()));
    let text = "x".repeat(16_000);
    let long = |from| {
        Screenable::new(Mail {
            from,
            from_name: None,
            subject: "s",
            text: &text,
            recipients: 1,
        })
        .unwrap()
    };
    let mail = long("a@b.c");
    let screened = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    assert_eq!(screened.windows(), 3);
    let clean = |screen: &Screen, w| {
        screen
            .answer(w, Which::Primary, 200, &scoring("0.01"))
            .unwrap()
    };
    // Too few, too many, one twice, one with no score, another mail's: no verdict, so held, never passed.
    let of = |windows: &[usize]| {
        screened.verdict(windows.iter().map(|w| clean(&screened, *w)).collect())
    };
    for windows in [
        &[][..],
        &[0],
        &[0, 1],
        &[0, 1, 1],
        &[0, 0, 0],
        &[0, 1, 2, 2],
    ] {
        assert!(of(windows).is_none(), "{windows:?}");
    }
    let unanswered = screened
        .unanswered(2, Which::Primary, Unanswered::Timeout)
        .unwrap();
    assert!(
        screened
            .verdict(vec![clean(&screened, 0), clean(&screened, 1), unanswered])
            .is_none()
    );
    let another = long("z@b.c");
    let other = ask(another.screen(&hosted, &classifiers, "ws", LIMIT));
    assert!(
        screened
            .verdict(vec![
                clean(&screened, 0),
                clean(&screened, 1),
                clean(&other, 2)
            ])
            .is_none()
    );
    assert_eq!(named(&screened.held()), "held");
    // In any order; the windows decide, not when they answered: equal scores keep the earlier window's model.
    let model = |w: usize, model: &str| {
        let body = format!("{{\"model\":\"{model}\",\"answers\":{{\"harm\":{{\"noul\":0.2}}}}}}");
        screened
            .answer(w, Which::Primary, 200, body.as_bytes())
            .unwrap()
    };
    let verdict = screened
        .verdict(vec![model(2, "c"), model(0, "a"), model(1, "b")])
        .unwrap();
    assert_eq!(verdict.score().model(), "a");
    // What the client reads: the configuration, the policy's required, the verdict's score.
    assert!(screened.required() && hosted.hosted());
    assert_eq!(
        (
            verdict.score().spam(),
            verdict.score().threshold(),
            verdict.score().flagged()
        ),
        (0.2, 0.7, false)
    );
    let primary = screened.classifiers().get(Which::Primary).unwrap();
    assert_eq!(
        (
            primary.name(),
            primary.endpoint(),
            primary.model(),
            primary.threshold().get(),
            screened.classifiers().mode()
        ),
        (Name::Jev, "https://e", "m", 0.7, Mode::Reject)
    );
    assert_eq!(named(&screened.decide(&verdict)), "passed");
    // The verdict of this mail is no other's, kept or not: another mail, another workspace, other settings, not required.
    let kept = verdict.keep();
    let stricter = Classifiers::new(
        Classifier::new(
            Name::Jev,
            "https://e".into(),
            "m".into(),
            Threshold::new(0.5).unwrap(),
        ),
        None,
        Mode::Reject,
    )
    .unwrap();
    let byo = policy(&facts(false, false, Some(true)), &switches());
    for screen in [
        ask(another.screen(&hosted, &classifiers, "ws", LIMIT)),
        ask(mail.screen(&hosted, &classifiers, "ws2", LIMIT)),
        ask(mail.screen(&hosted, &stricter, "ws", LIMIT)),
        ask(mail.screen(&byo, &classifiers, "ws", LIMIT)),
    ] {
        assert!(screen.cached(&kept).is_none());
        assert_eq!(named(&screen.decide(&kept.0)), "held");
    }
    let again = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    let verdict = again.cached(&kept).unwrap();
    assert_eq!(named(&again.decide(verdict)), "passed");
    // No window past the last, no fallback the configuration does not have.
    assert!(screened.request(3, Which::Primary).is_none());
    assert!(screened.request(0, Which::Fallback).is_none());
    assert!(screened.answer(3, Which::Primary, 200, b"").is_none());
    assert!(screened.answer(0, Which::Fallback, 200, b"").is_none());
    assert!(
        screened
            .unanswered(3, Which::Primary, Unanswered::Network)
            .is_none()
    );
}

#[test]
fn thresholds_and_configurations_are_checked() {
    for bad in [f64::NAN, f64::INFINITY, -0.1, 1.000_001] {
        assert_eq!(Threshold::new(bad), None, "{bad}");
    }
    assert_eq!(Threshold::new(0.0).map(Threshold::get), Some(0.0));
    assert_eq!(Threshold::new(1.0).map(Threshold::get), Some(1.0));
    // The fallback is the other classifier.
    assert!(Classifiers::new(m(), Some(m()), Mode::Reject).is_none());
}

/// The few answers classifier.json responses.parse has none of their kind of: a key past 100 characters that begins as one
/// this reads, and a truncated character right before a backslash. Made by node 24.16.0 with classifier.ts's own
/// expressions (440, 453-460): "invalid", or the score as JavaScript writes it, "|" and the answer's model if it has one.
#[rustfmt::skip]
const ANSWERS: &[(&[u8], &str)] = &[
    (b"{\"answersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswersanswers\":1,\"answers\":{\"harm\":{\"noul\":0.6}}}", "0.6|"),
    (b"{\"x\":\"\xc3\\\",\"answers\":{\"harm\":{\"noul\":0.25}}}", "invalid"),
    (b"{\"model\":\"\xc3\\\",\"answers\":{\"harm\":{\"noul\":0.25}}}", "invalid"),
    (b"{\"model\":\"jev\xc3\\\",\"answers\":{\"harm\":{\"noul\":0.25}}}", "invalid"),
    (b"{\"x\":\xc3\\,\"answers\":{\"harm\":{\"noul\":0.25}}}", "invalid"),
    (b"{\"answers\xc3\\\":1,\"answers\":{\"harm\":{\"noul\":0.25}}}", "invalid"),
    (b"{\"answers\":{\"harm\":{\"noul\":0.25}},\"answers\xc3\\\":1}", "invalid"),
];
