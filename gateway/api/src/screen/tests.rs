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
    let configured = |mode| {
        Classifiers::new(
            classifier(Name::Jev, &screen["jev"]),
            None,
            questions(&[]),
            mode,
        )
        .unwrap()
    };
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
impl Jev {
    fn score(&self, spam: &str) -> Next {
        let body = format!("{{\"answers\":{{\"harm\":{{\"noul\":{spam}}}}}}}");
        alone(read_answer(
            200,
            body.as_bytes(),
            self.reject.get(Which::Primary).unwrap(),
        ))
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
    Classifiers::new(m(), None, "{}".into(), Mode::Reject).unwrap()
}

/// The screen a screening asks for (the test knows it asks).
fn ask<'s, 'a>(screening: Screening<'s, 'a>) -> Screen<'s, 'a> {
    match screening {
        Screening::Ask(screen) => screen,
        Screening::Decided(_) => panic!("decided"),
        Screening::Refused(_) => panic!("refused"),
    }
}

/// The questions object every request carries, as TypeScript sends it: classifier.json request.questionsJson.
fn questions(_: &[Value]) -> String {
    let request = &fixture("classifier.json")["request"];
    let questions = request["questionsJson"].as_str().unwrap();
    assert_eq!(questions.len(), 854);
    assert_eq!(
        serde_json::from_str::<Value>(questions).unwrap(),
        request["questions"]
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
                        let flags = decided.row_flags().map(|f| json!([{"screened": f.screened, "count_screened": f.count_screened}]));
                        // No warnings: the receipt is the whole 202.
                        (
                            202,
                            decided.answer(ID, &receipt).unwrap(),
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
                        _ => return alone(Answer::Unusable(Unusable::Network)),
                    };
                    jev.score(spam)
                })
                .map(|next| match next {
                    Next::Scored(score) => Some(score),
                    _ => None,
                })
                .collect();
            screened.decide(screened.verdict(answers).as_ref())
        }
    };
    let flags = decided
        .row_flags()
        .map(|f| json!([{"screened": f.screened, "count_screened": f.count_screened}]));
    // The stored verdict and the receipt as text, keys in the order TypeScript wrote them (front-door.ts:409, 455).
    let recorded = |field: &str| {
        run.ordered
            .get(field)
            .filter(|v| !matches!(v, Ordered::Null))
            .map(Ordered::text)
    };
    let (status, answer) = match decided.answer(ID, &owned.response_as(ID, false)) {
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

/// An answer as classifier.json writes one.
fn answer_of(spec: &Value, classifier: &Classifier) -> Answer {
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
    read_answer(status, body.as_bytes(), classifier)
}

fn outcome_of(answer: &Answer) -> String {
    answer.outcome()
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
    let classifier = jev.reject.get(Which::Primary).unwrap();
    let mut unreadable = Vec::new();
    for row in table {
        let name = row["name"].as_str().unwrap();
        if let Some(raw) = row["answer"].get("raw") {
            assert_eq!(
                raw.as_str().unwrap().len() as u64,
                row["call"][0]["response_bytes"].as_u64().unwrap(),
                "{name}"
            );
        }
        let answer = answer_of(&row["answer"], classifier);
        if answer == Answer::Unusable(Unusable::Unreadable) {
            unreadable.push(name);
        }
        assert_eq!(outcome_of(&answer), row["call"][0]["outcome"], "{name}");
        let logged: Vec<_> = row["logs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["code"] == "CONTENT_SCREEN_CALL")
            .map(|l| l["outcome"].clone())
            .collect();
        assert_eq!(logged, [json!(outcome_of(&answer))], "{name}");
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
        let verdict_seen = score.as_ref().map(|s| (s.model().to_owned(), s.spam()));
        let decided = screened.decide(screened.verdict(vec![score]).as_ref());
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
        let (status, body) = match decided.answer(ID, &send.response_as(ID, false)) {
            Ok(body) => (202, body),
            Err(failure) => (422, failure_body(&failure)),
        };
        assert_eq!(
            (json!(status), json!(body)),
            (row["status"].clone(), row["response"].clone()),
            "{name}"
        );
    }
    // The bodies serde_json does not parse. TypeScript fails over from them (JSON.parse fails too, so "invalid"); Rust
    // holds the mail. With Jev alone, this table's configuration, both hold: the rows' outcomes are the same.
    assert_eq!(unreadable, ["not JSON", "empty body"]);
    // The cap itself: 32,768 bytes are read, one more is no score.
    let pad = |n: usize| {
        let head = "{\"answers\":{\"harm\":{\"noul\":0.1}},\"pad\":\"";
        format!("{head}{}\"}}", "p".repeat(n - head.len() - 2))
    };
    assert!(matches!(
        read_answer(200, pad(ANSWER_BYTES).as_bytes(), &m()),
        Answer::Scored(_)
    ));
    assert_eq!(
        read_answer(200, pad(ANSWER_BYTES + 1).as_bytes(), &m()),
        Answer::Unusable(Unusable::Invalid)
    );
    // Bytes that are not UTF-8 read as U+FFFD, as Buffer.toString reads them: inside a string they change nothing.
    assert!(matches!(
        read_answer(
            200,
            b"{\"x\":\"\xff\",\"answers\":{\"harm\":{\"noul\":0.2}}}",
            &m()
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
            &m(),
        ) else {
            panic!()
        };
        assert_eq!(score.spam(), 0.7, "{spelling}");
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
        let named = if name == "jevf" {
            Name::JevF
        } else {
            Name::Jev
        };
        let answer = answer_of(
            &answers.next().unwrap(),
            &classifier(named, &configuration[name]),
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
    let mut held_instead = Vec::new();
    for case in cases {
        let primary = case
            .get("answer")
            .cloned()
            .unwrap_or_else(|| spec_of(case["primary"].as_str().unwrap()));
        let backup = case
            .get("backup")
            .map_or_else(|| spec_of("ok"), |b| spec_of(b.as_str().unwrap()));
        // An answer serde_json cannot parse holds the mail: TypeScript fails over from it, Rust never does.
        let unreadable = answer_of(&primary, &classifier(Name::JevF, &configuration["jevf"]))
            == Answer::Unusable(Unusable::Unreadable);
        if unreadable {
            held_instead.push(case["primary"].as_str().unwrap());
        }
        let mut answers = [primary, backup].into_iter();
        let (asked, calls, outcome) = window(&mut Breaker::new(), &mut answers, 0, configuration);
        // The records the flow will write: one per request, in order, each naming its outcome.
        let records: Vec<_> = case["callRecords"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["outcome"].clone())
            .take(calls.len())
            .collect();
        assert_eq!(json!(records), json!(calls), "{}", case["primary"]);
        let logged: Vec<_> = case["logs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["code"] == "CONTENT_SCREEN_CALL")
            .map(|l| l["outcome"].clone())
            .take(calls.len())
            .collect();
        assert_eq!(json!(logged), json!(calls), "{}", case["primary"]);
        let expected = if unreadable {
            (json!(["jevf"]), json!(["invalid"]), "held")
        } else {
            (
                case["classifiers"].clone(),
                case["calls"].clone(),
                case["outcome"].as_str().unwrap(),
            )
        };
        assert_eq!(
            (json!(asked), json!(calls), outcome),
            expected,
            "{}",
            case["primary"]
        );
    }
    // TypeScript fails over; Rust holds.
    assert_eq!(held_instead, ["not JSON"]);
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
    // WINDOW and OVERLAP are carried by no number: the vectors pin them (windows_split_where_the_vectors_pin_them and every
    // request's bytes). Deadlines and concurrency are the client's: this module defines none.
}

/// Answers for the breaker's edges.
fn scored() -> Answer {
    Answer::Scored(Score {
        spam: 0.01,
        model: "jevf".into(),
        threshold: Threshold(0.5),
    })
}
const FAILED: Answer = Answer::Unusable(Unusable::Http(500));

#[test]
fn a_stale_claim_changes_nothing() {
    // shadow.ts:184-185 and 192-193: a claim the breaker no longer owns (212-214: a closed claim is owned while the
    // breaker is closed, a probe while it is that probe) records nothing.
    let mut breaker = Breaker::new();
    let stale = breaker.first(0);
    for t in 1..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, FAILED, t);
    }
    assert!(breaker.is_open());
    // Closed before it opened: its success does not close it, its failure does not reopen it later.
    assert_eq!(
        breaker.answered(stale, scored(), 10),
        Next::Scored(match scored() {
            Answer::Scored(s) => s,
            _ => unreachable!(),
        })
    );
    assert!(breaker.is_open());
    assert_eq!(
        breaker.circuit,
        Circuit::Open {
            retry_at: 3 + COOLDOWN_MS
        }
    );
    assert_eq!(
        breaker.answered(stale, FAILED, 20),
        Next::Ask(Ask::Fallback)
    );
    assert_eq!(
        breaker.circuit,
        Circuit::Open {
            retry_at: 3 + COOLDOWN_MS
        }
    );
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
    breaker.answered(first, scored(), lease_end + 1);
    assert!(matches!(breaker.circuit, Circuit::Probing { probe: 2, .. }));
    breaker.answered(first, FAILED, lease_end + 2);
    assert!(matches!(breaker.circuit, Circuit::Probing { probe: 2, .. }));
    breaker.answered(second, scored(), lease_end + 3);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 0 });
    // A closed claim from before the breaker opened and closed again is owned again (212-214 look at the state alone).
    let mut breaker = Breaker::new();
    let old = breaker.first(0);
    for t in 1..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, FAILED, t);
    }
    let probe = breaker.first(3 + COOLDOWN_MS);
    breaker.answered(probe, scored(), 3 + COOLDOWN_MS);
    breaker.answered(old, FAILED, 4 + COOLDOWN_MS);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 1 });
}

#[test]
fn a_451_during_a_probe_releases_it_from_the_claims_start() {
    // classifier.ts:474 and 484: releaseProbe(claim, now) with now taken when the claim was given; shadow.ts:208-210
    // open again with retryAt = that now, so the next window may probe at once. 451 fails over (classifier.ts:28-30).
    let mut breaker = Breaker::new();
    for t in 1..=3 {
        let claim = breaker.first(t);
        breaker.answered(claim, FAILED, t);
    }
    let start = 3 + COOLDOWN_MS + 7;
    let probe = breaker.first(start);
    assert_eq!(
        breaker.answered(probe, Answer::Unusable(Unusable::Http(451)), start + 400),
        Next::Ask(Ask::Fallback)
    );
    assert_eq!(breaker.circuit, Circuit::Open { retry_at: start });
    assert!(matches!(
        breaker.first(start),
        Ask::Primary(Claim { probe: Some(_), .. })
    ));
    // A 451 while closed counts nothing (classifier.ts:482-484 release only a probe; shadow.ts:209).
    let mut breaker = Breaker::new();
    let claim = breaker.first(0);
    breaker.answered(claim, FAILED, 0);
    let claim = breaker.first(1);
    breaker.answered(claim, Answer::Unusable(Unusable::Http(451)), 1);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 1 });
}

#[test]
fn time_at_the_end_of_the_clock_saturates() {
    let mut breaker = Breaker::new();
    for _ in 0..3 {
        let claim = breaker.first(u64::MAX);
        breaker.answered(claim, FAILED, u64::MAX);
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
fn a_pass_never_patches_a_body_that_is_not_a_receipt() {
    let passed = Outcome::Passed {
        verdict: match scored() {
            Answer::Scored(s) => s,
            _ => unreachable!(),
        },
        digest: "d".into(),
        rules: None,
        counted: false,
    };
    // Not this mail's receipt: no simulated, another id, trailing text, a warnings list that does not close.
    for (id, body) in [
        ("e", "{\"id\":\"e\",\"status\":\"queued\"}"),
        (
            "f",
            "{\"id\":\"e\",\"status\":\"queued\",\"simulated\":false}",
        ),
        (
            "e",
            "{\"id\":\"e\",\"status\":\"queued\",\"simulated\":false}x",
        ),
        (
            "e",
            "{\"id\":\"e\",\"status\":\"queued\",\"simulated\":false,\"warnings\":[",
        ),
    ] {
        let failure = passed.answer(id, body).unwrap_err();
        assert_eq!(
            (failure.status.as_u16(), failure.code),
            (500, "INTERNAL_ERROR"),
            "{body}"
        );
        assert_eq!(
            Outcome::Held.answer(id, body).unwrap_err().code,
            "INTERNAL_ERROR",
            "{body}"
        );
    }
    assert_eq!(
        passed
            .answer(
                "e",
                "{\"id\":\"e\",\"status\":\"queued\",\"simulated\":false}"
            )
            .unwrap(),
        "{\"id\":\"e\",\"status\":\"queued\",\"simulated\":false,\"screen\":{\"status\":\"passed\"}}"
    );
    // The insertion point is the receipt's end, whatever the warnings say.
    let warned = "{\"id\":\"e\",\"status\":\"queued\",\"simulated\":false,\"warnings\":[{\"email\":\"x\\\"simulated\\\":false@y\",\"risk\":\"role\",\"suggestion\":null}]}";
    assert_eq!(
        passed.answer("e", warned).unwrap(),
        warned.replacen(
            "\"simulated\":false,",
            "\"simulated\":false,\"screen\":{\"status\":\"passed\"},",
            1
        )
    );
}

/// Answers serde_json refuses and JSON.parse may read (or refuses as well): the finding's six.
fn unreadable_bodies() -> Vec<Vec<u8>> {
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    vec![
        // The finding's own: JSON.parse reads 0.6, which rejects at JevF's 0.5, and Infinity beside it.
        b"{\"answers\":{\"harm\":{\"noul\":0.6}},\"ignored\":1e500}".to_vec(),
        b"{\"x\":\"\\ud800\",\"answers\":{\"harm\":{\"noul\":0.6}}}".to_vec(),
        format!("{{\"x\":{deep},\"answers\":{{\"harm\":{{\"noul\":0.6}}}}}}").into_bytes(),
        b"{\"answers\":{\"harm\":{\"noul\":0.6".to_vec(),
        Vec::new(),
        b"\xef\xbb\xbf{\"answers\":{\"harm\":{\"noul\":0.6}}}".to_vec(),
    ]
}

#[test]
fn an_answer_serde_cannot_parse_is_unreadable() {
    for body in unreadable_bodies() {
        let answer = read_answer(200, &body, &m());
        assert_eq!(
            answer,
            Answer::Unusable(Unusable::Unreadable),
            "{}",
            String::from_utf8_lossy(&body)
        );
        // Recorded as invalid (TypeScript may have recorded ok), and never a reason to ask the fallback.
        assert_eq!(answer.outcome(), "invalid");
    }
    assert!(!Unusable::Unreadable.fails_over());
    // What both read alike: an underflow is 0 to JSON.parse too; a parsed body without a valid score is invalid in both.
    assert!(
        matches!(read_answer(200, b"{\"answers\":{\"harm\":{\"noul\":1e-500}}}", &m()), Answer::Scored(s) if s.spam() == 0.0)
    );
    assert_eq!(
        read_answer(200, b"{\"answers\":{\"harm\":{\"noul\":1.5}}}", &m()),
        Answer::Unusable(Unusable::Invalid)
    );
    // A null body (204, 205): jevQuestions returns null, which TypeScript calls invalid and fails over from.
    for status in [204, 205] {
        assert_eq!(
            read_answer(status, b"", &m()),
            Answer::Unusable(Unusable::Invalid)
        );
    }
}

#[test]
fn an_unreadable_primary_answer_holds_and_never_reaches_the_fallback() {
    let configuration = &fixture("classifier.json")["failover"]["configuration"];
    let jevf = classifier(Name::JevF, &configuration["jevf"]);
    let jev = classifier(Name::Jev, &configuration["jev"]);
    let classifiers =
        Classifiers::new(jevf.clone(), Some(jev), questions(&[]), Mode::Reject).unwrap();
    // The mail-level composition: every window gets the primary's unreadable answer; the fallback would pass (0.6 < 0.7).
    let text = "x".repeat(16_000);
    let mail = Screenable::new(Mail {
        from: "a@b.c",
        from_name: None,
        subject: "s",
        text: &text,
        recipients: 1,
    })
    .unwrap();
    let hosted = policy(&facts(true, false, None), &switches());
    let screened = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    let mut breaker = Breaker::new();
    let mut fallback_asked = 0;
    for round in 0..10u64 {
        for body in unreadable_bodies() {
            let answers: Vec<Option<Score>> = (0..screened.windows())
                .map(|_| {
                    let ask = breaker.first(round);
                    assert!(matches!(ask, Ask::Primary(_)), "the breaker never opens");
                    match breaker.answered(ask, read_answer(200, &body, &jevf), round) {
                        Next::Held => None,
                        Next::Ask(_) => {
                            fallback_asked += 1;
                            None
                        }
                        Next::Scored(score) => Some(score),
                    }
                })
                .collect();
            assert_eq!(
                screened.decide(screened.verdict(answers).as_ref()),
                Outcome::Held
            );
        }
    }
    assert_eq!(fallback_asked, 0);
    assert_eq!(breaker.circuit, Circuit::Closed { failures: 0 });
    // Read, the same score rejects at the primary: what TypeScript did with the finding's answer.
    let read = read_answer(200, b"{\"answers\":{\"harm\":{\"noul\":0.6}}}", &jevf);
    let ask = breaker.first(99);
    let Next::Scored(score) = breaker.answered(ask, read, 99) else {
        panic!()
    };
    let answers = vec![Some(score); screened.windows()];
    assert_eq!(
        screened.decide(screened.verdict(answers).as_ref()),
        Outcome::Rejected
    );
}

#[test]
fn a_verdict_needs_one_answer_per_window_of_its_own_mail_and_settings() {
    let (classifiers, hosted) = (plain(), policy(&facts(true, false, None), &switches()));
    let text = "x".repeat(16_000);
    let mail = Screenable::new(Mail {
        from: "a@b.c",
        from_name: None,
        subject: "s",
        text: &text,
        recipients: 1,
    })
    .unwrap();
    let screened = ask(mail.screen(&hosted, &classifiers, "ws", LIMIT));
    assert_eq!(screened.windows(), 3);
    let clean = || match read_answer(
        200,
        b"{\"answers\":{\"harm\":{\"noul\":0.01}}}",
        classifiers.get(Which::Primary).unwrap(),
    ) {
        Answer::Scored(score) => Some(score),
        _ => unreachable!(),
    };
    // One clean window of three, or four answers: held, never passed.
    assert_eq!(screened.verdict(vec![clean()]), None);
    assert_eq!(
        screened.verdict(vec![clean(), clean(), clean(), clean()]),
        None
    );
    assert_eq!(screened.decide(None), Outcome::Held);
    let verdict = screened.verdict(vec![clean(), clean(), clean()]).unwrap();
    // What the client reads: the configuration, the policy's required, the verdict's own key and score.
    assert!(screened.required());
    assert_eq!(screened.classifiers().mode(), Mode::Reject);
    assert_eq!(verdict.digest(), screened.cache_key());
    assert_eq!(
        (
            verdict.score().spam(),
            verdict.score().model(),
            verdict.score().threshold()
        ),
        (0.01, "m", 0.7)
    );
    let primary = screened.classifiers().get(Which::Primary).unwrap();
    assert_eq!(
        (
            primary.name(),
            primary.endpoint(),
            primary.model(),
            primary.threshold().get()
        ),
        (Name::Jev, "https://e", "m", 0.7)
    );
    assert!(matches!(
        screened.decide(Some(&verdict)),
        Outcome::Passed { .. }
    ));
    // The verdict of this mail is no other's: another mail, another workspace, other settings.
    let short = Screenable::new(Mail {
        from: "a@b.c",
        from_name: None,
        subject: "s",
        text: "x",
        recipients: 1,
    })
    .unwrap();
    assert_eq!(
        ask(short.screen(&hosted, &classifiers, "ws", LIMIT)).decide(Some(&verdict)),
        Outcome::Held
    );
    assert_eq!(
        ask(mail.screen(&hosted, &classifiers, "ws2", LIMIT)).decide(Some(&verdict)),
        Outcome::Held
    );
    let stricter = Classifiers::new(
        Classifier::new(
            Name::Jev,
            "https://e".into(),
            "m".into(),
            Threshold::new(0.5).unwrap(),
        ),
        None,
        "{}".into(),
        Mode::Reject,
    )
    .unwrap();
    assert_eq!(
        ask(mail.screen(&hosted, &stricter, "ws", LIMIT)).decide(Some(&verdict)),
        Outcome::Held
    );
    // No window past the last, no fallback the configuration does not have.
    assert!(screened.request(3, Which::Primary).is_none());
    assert!(screened.request(0, Which::Fallback).is_none());
}

#[test]
fn thresholds_and_configurations_are_checked() {
    for bad in [f64::NAN, f64::INFINITY, -0.1, 1.000_001] {
        assert_eq!(Threshold::new(bad), None, "{bad}");
    }
    assert_eq!(Threshold::new(0.0).map(Threshold::get), Some(0.0));
    assert_eq!(Threshold::new(1.0).map(Threshold::get), Some(1.0));
    // The fallback is the other classifier; the questions are an object.
    assert!(Classifiers::new(m(), Some(m()), "{}".into(), Mode::Reject).is_none());
    for questions in ["[]", "x", "", "\"q\""] {
        assert!(
            Classifiers::new(m(), None, questions.into(), Mode::Reject).is_none(),
            "{questions}"
        );
    }
}
