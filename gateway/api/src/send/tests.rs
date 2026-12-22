use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::*;

/// Generated from TypeScript (api/scripts/rust-send-fixtures.ts): the specification this module reproduces.
const VECTORS: &str = include_str!("../../fixtures/send/vectors.json");
/// The id the fixture writes for every email.
const ID: &str = "email_<ID>";
const BODY: &str = r#"{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"Hi there"}"#;

fn vectors() -> Vec<Value> {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    assert!(
        file.get("encoding").is_none(),
        "the fixture names an encoding this test does not decode"
    );
    file["vectors"].as_array().unwrap().clone()
}

fn name(vector: &Value) -> &str {
    vector["name"].as_str().unwrap()
}

fn key(vector: &Value) -> Option<&str> {
    vector["idempotencyKey"].as_str()
}

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// The vectors TypeScript answers on the common path (valid, not excluded).
fn typescript_owns(vector: &Value) -> bool {
    vector["typescript"]["schema"] == "valid" && vector["typescript"]["excluded"].is_null()
}

#[test]
fn every_vector_is_owned_exactly_when_typescript_answers_it_on_the_common_path() {
    let mut owned_vectors = 0;
    for vector in vectors() {
        let (name, ts) = (name(&vector), &vector["typescript"]);
        let send = owned(vector["body"].as_str().unwrap().as_bytes(), key(&vector));
        if send.is_some() && !typescript_owns(&vector) {
            panic!(
                "{name}: RUST OWNS A BODY TYPESCRIPT DOES NOT ANSWER ON THE COMMON PATH (schema {}, excluded {})",
                ts["schema"], ts["excluded"]
            );
        }
        let Some(send) = send else {
            assert!(
                !typescript_owns(&vector),
                "{name}: TypeScript answers it on the common path, Rust passes it through"
            );
            continue;
        };
        owned_vectors += 1;
        assert_eq!(send.idempotency_key(), key(&vector), "{name}: key");
        assert_eq!(
            send.canonical(),
            ts["canonical"].as_str().unwrap(),
            "{name}: canonical"
        );
        assert_eq!(send.hash(), ts["hash"].as_str().unwrap(), "{name}: hash");
        assert_eq!(parsed(&send.rows(ID)), ts["rows"], "{name}: rows");
        assert_eq!(
            parsed(&send.policy_mails()),
            ts["policyMails"],
            "{name}: policyMails"
        );
        assert_eq!(
            Value::from(send.billable()),
            ts["billable"],
            "{name}: billable"
        );
        let claim = send
            .claim_receipt(ID)
            .map_or(Value::Null, |receipt| parsed(&receipt));
        assert_eq!(claim, ts["claimReceipt"], "{name}: claimReceipt");
        assert_eq!(ts["response"]["status"], 202, "{name}: status");
        assert_eq!(
            send.response(ID),
            ts["response"]["body"].as_str().unwrap(),
            "{name}: response body"
        );
    }
    assert_eq!(owned_vectors, 105, "owned vectors");
}

#[test]
fn invalid_utf8_is_not_owned() {
    for bad in [
        &b"\xff"[..],
        b"\xc0\xaf",
        b"\xed\xa0\x80",
        b"\xe2\x82",
        b"\x80",
    ] {
        let mut body = BODY.as_bytes().to_vec();
        let at = body.len() - 2;
        body.splice(at..at, bad.iter().copied());
        assert!(owned(&body, None).is_none(), "{bad:?}");
    }
    assert!(owned(BODY.as_bytes(), None).is_some());
}

#[test]
fn a_body_of_64_kib_is_owned_and_one_byte_more_is_not() {
    let body = |size: usize| {
        BODY.replace(
            "Hi there",
            &format!("Hi there{}", "x".repeat(size - BODY.len())),
        )
    };
    assert_eq!(body(MAX_BODY).len(), 65536);
    assert!(owned(body(MAX_BODY).as_bytes(), Some("k")).is_some());
    assert!(owned(body(MAX_BODY + 1).as_bytes(), Some("k")).is_none());
}

#[test]
fn an_email_id_has_typescripts_layout() {
    // The UUID's version digit (4) is cut off; its variant digit (8 to b) is the fourth kept.
    let ones = format!("email_0123456789ab7fffb{}", "f".repeat(15));
    assert_eq!(email_id(0x0123_4567_89ab, [0xff; 16]), ones);
    let zeros = format!("email_{}70008{}", "0".repeat(12), "0".repeat(15));
    assert_eq!(email_id(0, [0; 16]), zeros);
    let mut random = [0u8; 16];
    for seed in 0..64u8 {
        for (i, byte) in (0u8..).zip(random.iter_mut()) {
            *byte = seed.wrapping_mul(37).wrapping_add(i.wrapping_mul(11));
        }
        let id = email_id(1_764_400_000_000 + u64::from(seed), random);
        let hex = id.strip_prefix("email_").unwrap();
        assert_eq!(hex.len(), 32, "{id}");
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{id}"
        );
        assert_eq!(
            &hex[..12],
            &format!("{:012x}", 1_764_400_000_000 + u64::from(seed)),
            "{id}: clock"
        );
        assert_eq!(&hex[12..13], "7", "{id}: version");
        assert!("89ab".contains(&hex[16..17]), "{id}: variant");
    }
}

#[test]
fn the_idempotency_key_is_1_to_200_printable_ascii_characters() {
    let send = |key: &str| owned(BODY.as_bytes(), Some(key)).is_some();
    assert!(owned(BODY.as_bytes(), None).is_some());
    assert!(!send(""));
    assert!(send("k"));
    assert!(send(&"k".repeat(200)));
    assert!(!send(&"k".repeat(201)));
    assert!(send("!~"));
    assert!(!send(" "));
    assert!(!send("a b"));
    assert!(!send("\u{7f}"));
    assert!(!send("cl\u{e9}"));
    assert!(!send("a\tb"));
}

/// Bodies built to cost the most. Each is refused (the last owned) in one pass, the nesting no deeper than three.
#[test]
fn hostile_bodies_cost_one_pass() {
    let fill = |head: &str, unit: &str, tail: &str| {
        let mut body = head.to_owned();
        while body.len() + unit.len() + tail.len() <= MAX_BODY {
            body.push_str(unit);
        }
        body + tail
    };
    let hostile = [
        "[".repeat(MAX_BODY),
        "{\"a\":".repeat(MAX_BODY / 5),
        "{\"headers\":[[[\"x\"]]]}".to_owned(),
        fill("{\"to\":[", "\"a@b.co\",", "\"a@b.co\"]}"),
        fill(
            "{\"headers\":[",
            "{\"name\":\"X-A\",\"value\":\"v\"},",
            "{}]}",
        ),
        fill("{", "\"k\":true,", "\"z\":true}"),
        fill("{\"text\":\"", "\\ud83d\\ude00", "\"}"),
        fill("{\"from\":\"", "a", "@b.co\"}"),
        // Owned: a text of escapes, the most decoding a body can ask for.
        fill(
            r#"{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":""#,
            "\\u0041",
            "\"}",
        ),
    ];
    let started = Instant::now();
    for (i, body) in hostile.iter().enumerate() {
        assert!(body.len() <= MAX_BODY);
        assert_eq!(
            owned(body.as_bytes(), None).is_some(),
            i == hostile.len() - 1,
            "hostile body {i}"
        );
    }
    // Generous for an unoptimised build: a quadratic pass over 64 KiB takes seconds.
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

/// xorshift64*: reproducible choices for the property test.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        usize::try_from(self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33).unwrap() % n
    }
}

/// One change to a body, at the n-th object, array or scalar the writer meets.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Change {
    None,
    UnknownKey(usize),
    DuplicateKey(usize),
    PushNumber(usize),
    PushNull(usize),
    Number(usize),
    Null(usize),
}

/// Writes a JSON value with its keys shuffled, random whitespace and some characters as \u escapes, with one change.
struct Writer<'a> {
    rng: &'a mut Rng,
    change: Change,
    out: String,
    objects: usize,
    arrays: usize,
    scalars: usize,
}

impl Writer<'_> {
    fn write(rng: &mut Rng, change: Change, value: &Value) -> (String, [usize; 3]) {
        let mut writer = Writer {
            rng,
            change,
            out: String::new(),
            objects: 0,
            arrays: 0,
            scalars: 0,
        };
        writer.value(value);
        writer.space();
        (writer.out, [writer.objects, writer.arrays, writer.scalars])
    }

    fn space(&mut self) {
        let space = ["", "", " ", "\t", "\n", "\r\n", "  "][self.rng.below(7)];
        self.out.push_str(space);
    }

    fn string(&mut self, text: &str) {
        self.out.push('"');
        for c in text.chars() {
            if self.rng.below(8) == 0 {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    let escaped = if self.rng.below(2) == 0 {
                        format!("\\u{unit:04x}")
                    } else {
                        format!("\\u{unit:04X}")
                    };
                    self.out.push_str(&escaped);
                }
            } else if c == '/' && self.rng.below(2) == 0 {
                self.out.push_str("\\/");
            } else {
                let mut one = String::new();
                string_json(&mut one, c.encode_utf8(&mut [0; 4]));
                self.out.push_str(&one[1..one.len() - 1]);
            }
        }
        self.out.push('"');
    }

    fn value(&mut self, value: &Value) {
        self.space();
        match value {
            Value::Object(map) => {
                let at = self.objects;
                self.objects += 1;
                let mut members: Vec<(String, Value)> =
                    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                for i in (1..members.len()).rev() {
                    members.swap(i, self.rng.below(i + 1));
                }
                if self.change == Change::DuplicateKey(at) && !members.is_empty() {
                    let repeated = members[self.rng.below(members.len())].clone();
                    members.insert(self.rng.below(members.len() + 1), repeated);
                }
                if self.change == Change::UnknownKey(at) {
                    members.insert(
                        self.rng.below(members.len() + 1),
                        ("zz".to_owned(), json!("x")),
                    );
                }
                self.out.push('{');
                for (i, (key, member)) in members.iter().enumerate() {
                    if i > 0 {
                        self.out.push(',');
                    }
                    self.space();
                    self.string(key);
                    self.space();
                    self.out.push(':');
                    self.value(member);
                    self.space();
                }
                self.out.push('}');
            }
            Value::Array(items) => {
                let at = self.arrays;
                self.arrays += 1;
                let mut items = items.clone();
                if self.change == Change::PushNumber(at) {
                    items.insert(self.rng.below(items.len() + 1), json!(1));
                }
                if self.change == Change::PushNull(at) {
                    items.insert(self.rng.below(items.len() + 1), Value::Null);
                }
                self.out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        self.out.push(',');
                    }
                    self.value(item);
                    self.space();
                }
                self.out.push(']');
            }
            Value::String(_) | Value::Bool(_) => {
                let at = self.scalars;
                self.scalars += 1;
                match (self.change, value) {
                    (Change::Number(n), _) if n == at => self.out.push_str("-0.5e1"),
                    (Change::Null(n), _) if n == at => self.out.push_str("null"),
                    (_, Value::String(text)) => self.string(text),
                    (_, other) => self.out.push_str(&other.to_string()),
                }
            }
            other => self.out.push_str(&other.to_string()),
        }
    }
}

/// For every owned vector: the same body written another way is the same send, and the body with an unknown key, a
/// repeated key, a number or a null anywhere is not owned.
#[test]
fn rewritten_bodies_hash_the_same_and_any_foreign_value_is_not_owned() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut changed = 0;
    for vector in vectors().iter().filter(|v| typescript_owns(v)) {
        let (name, key, hash) = (
            name(vector),
            key(vector),
            vector["typescript"]["hash"].as_str().unwrap(),
        );
        let value = parsed(vector["body"].as_str().unwrap());
        let mut counts = [0; 3];
        for round in 0..4 {
            let (body, seen) = Writer::write(&mut rng, Change::None, &value);
            counts = seen;
            let send = owned(body.as_bytes(), key)
                .unwrap_or_else(|| panic!("{name}, rewrite {round}: not owned: {body}"));
            assert_eq!(send.hash(), hash, "{name}, rewrite {round}: {body}");
        }
        let [objects, arrays, scalars] = counts;
        let changes = (0..objects)
            .flat_map(|n| [Change::UnknownKey(n), Change::DuplicateKey(n)])
            .chain((0..arrays).flat_map(|n| [Change::PushNumber(n), Change::PushNull(n)]))
            .chain((0..scalars).flat_map(|n| [Change::Number(n), Change::Null(n)]));
        for change in changes {
            let (body, _) = Writer::write(&mut rng, change, &value);
            assert!(
                owned(body.as_bytes(), key).is_none(),
                "{name}, {change:?}: owned: {body}"
            );
            changed += 1;
        }
    }
    assert!(changed > 1000, "{changed} changed bodies");
}

/// Generated from TypeScript: the batch bodies and what TypeScript does with each.
const BATCH_VECTORS: &str = include_str!("../../fixtures/send/vectors-batch.json");

fn batch_vectors() -> Vec<Value> {
    let file: Value = serde_json::from_str(BATCH_VECTORS).unwrap();
    file["vectors"].as_array().unwrap().clone()
}

/// The ids the batch fixture writes: email_<IDi> for the row with ord i.
fn placeholders(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("email_<ID{i}>")).collect()
}

#[test]
fn every_batch_vector_is_owned_exactly_when_typescript_answers_it_on_the_common_path() {
    let mut owned_vectors = 0;
    for vector in batch_vectors() {
        let (name, ts) = (vector["name"].as_str().unwrap(), &vector["typescript"]);
        let typescript_owns = ts["schema"] == "valid" && ts["excluded"].is_null();
        let batch = owned_batch(
            vector["body"].as_str().unwrap().as_bytes(),
            vector["idempotencyKey"].as_str(),
        );
        if batch.is_some() && !typescript_owns {
            panic!(
                "{name}: RUST OWNS A BATCH TYPESCRIPT DOES NOT ANSWER ON THE COMMON PATH (schema {}, excluded {})",
                ts["schema"], ts["excluded"]
            );
        }
        let Some(batch) = batch else {
            assert!(
                !typescript_owns,
                "{name}: TypeScript answers it on the common path, Rust passes it through"
            );
            continue;
        };
        owned_vectors += 1;
        let ids = placeholders(batch.count());
        assert_eq!(
            batch.key(),
            vector["idempotencyKey"].as_str(),
            "{name}: key"
        );
        assert_eq!(
            batch.canonical(),
            ts["canonical"].as_str().unwrap(),
            "{name}: canonical"
        );
        assert_eq!(
            batch.request_hash(),
            ts["hash"].as_str().unwrap(),
            "{name}: hash"
        );
        assert_eq!(parsed(&batch.rows_for(&ids)), ts["rows"], "{name}: rows");
        assert_eq!(
            parsed(&batch.mails()),
            ts["policyMails"],
            "{name}: policyMails"
        );
        assert_eq!(
            Value::from(batch.recipient_count()),
            ts["billable"],
            "{name}: billable"
        );
        let claim = batch
            .claim_for(&ids)
            .map_or(Value::Null, |receipt| parsed(&receipt));
        assert_eq!(claim, ts["claimReceipt"], "{name}: claimReceipt");
        assert_eq!(ts["response"]["status"], 202, "{name}: status");
        assert_eq!(
            batch.answer(&ids),
            ts["response"]["body"].as_str().unwrap(),
            "{name}: response body"
        );
        // A replay of its own claim answers the same bytes.
        if let Some(stored) = batch.claim_for(&ids) {
            assert_eq!(
                batch.replayed(&parsed(&stored)).as_deref(),
                Some(batch.answer(&ids).as_str()),
                "{name}: replay"
            );
        }
    }
    assert_eq!(owned_vectors, 44, "owned batch vectors");
}

#[test]
fn a_batch_replay_is_exactly_one_plain_receipt_per_mail() {
    let body = r#"{"emails":[{"from":"a@example.com","to":"x@gmial.com","subject":"s","text":"t"},{"from":"a@example.com","to":"b@example.net","subject":"s","text":"t"}]}"#;
    let batch = owned_batch(body.as_bytes(), Some("k")).unwrap();
    let receipt = |id: &str| format!(r#"{{"id":"{id}","status":"queued","simulated":true}}"#);
    let stored = |text: String| parsed(&text);
    assert_eq!(
        batch
            .replayed(&stored(format!(
                r#"{{"data":[{},{{"simulated":false,"id":"e2","status":"queued"}}]}}"#,
                receipt("e1")
            )))
            .as_deref(),
        Some(
            r#"{"data":[{"id":"e1","status":"queued","simulated":true,"warnings":[{"email":"x@gmial.com","risk":"typo_domain","suggestion":"x@gmail.com"}]},{"id":"e2","status":"queued","simulated":false}]}"#
        )
    );
    for other in [
        format!(r#"{{"data":[{}]}}"#, receipt("e1")),
        format!(
            r#"{{"data":[{},{},{}]}}"#,
            receipt("e1"),
            receipt("e2"),
            receipt("e3")
        ),
        format!(r#"{{"data":[{},{}],"x":1}}"#, receipt("e1"), receipt("e2")),
        format!(
            r#"{{"data":[{},{{"id":"e2","status":"queued","simulated":true,"screen":{{}}}}]}}"#,
            receipt("e1")
        ),
        format!(
            r#"{{"data":[{},{{"id":"e2","status":"sent","simulated":true}}]}}"#,
            receipt("e1")
        ),
        receipt("e1"),
        "[]".to_owned(),
    ] {
        assert_eq!(batch.replayed(&stored(other.clone())), None, "{other}");
    }
}

/// The reader's limits grew for the batch alone: the single send's are as they were.
#[test]
fn hostile_batches_cost_one_pass() {
    let item = r#"{"from":"a@example.com","to":"b@example.net","subject":"s","text":"t"}"#;
    let items = |n: usize| format!(r#"{{"emails":[{}]}}"#, vec![item; n].join(","));
    assert!(owned_batch(items(100).as_bytes(), None).is_some());
    assert!(owned_batch(items(101).as_bytes(), None).is_none());
    assert!(owned_batch(items(1).as_bytes(), None).is_some());
    assert!(owned_batch(br#"{"emails":[]}"#, None).is_none());
    // A single send's body is not a batch, and a batch is not a single send.
    assert!(owned_batch(item.as_bytes(), None).is_none());
    assert!(owned(items(1).as_bytes(), None).is_none());
    // Six levels: a header's value as an object.
    let six = r#"{"emails":[{"from":"a@example.com","to":"b@example.net","subject":"s","text":"t","headers":[{"name":"X","value":{}}]}]}"#;
    assert!(owned_batch(six.as_bytes(), None).is_none());
    let five = r#"{"emails":[{"from":"a@example.com","to":"b@example.net","subject":"s","text":"t","headers":[{"name":"X","value":"v"}]}]}"#;
    assert!(owned_batch(five.as_bytes(), None).is_some());
    // Inside an item, a send's limits: 51 addresses refused by the reader, 50 accepted (and 100 items of 50 do not fit).
    let to = |n: usize| {
        (0..n)
            .map(|i| format!(r#""r{i}@example.net""#))
            .collect::<Vec<_>>()
            .join(",")
    };
    let wide = |n: usize| {
        format!(
            r#"{{"emails":[{{"from":"a@example.com","to":[{}],"subject":"s","text":"t"}}]}}"#,
            to(n)
        )
    };
    assert!(owned_batch(wide(50).as_bytes(), None).is_some());
    assert!(owned_batch(wide(51).as_bytes(), None).is_none());
    let fill = |head: &str, unit: &str, tail: &str| {
        let mut body = head.to_owned();
        while body.len() + unit.len() + tail.len() <= MAX_BODY {
            body.push_str(unit);
        }
        body + tail
    };
    let many = format!(
        r#"{{"from":"a@example.com","to":[{}],"subject":"s","text":"t"}}"#,
        to(50)
    );
    let hostile = [
        "[".repeat(MAX_BODY),
        "{\"emails\":[".repeat(MAX_BODY / 11),
        fill("{\"emails\":[", &format!("{item},"), &format!("{item}]}}")),
        fill(
            "{\"emails\":[{\"from\":\"a@example.com\",\"to\":[",
            "\"r@example.net\",",
            "\"r@example.net\"],\"subject\":\"s\",\"text\":\"t\"}]}",
        ),
        fill(
            "{\"emails\":[{\"headers\":[",
            "{\"name\":\"X-A\",\"value\":\"v\"},",
            "{}]}]}",
        ),
        fill("{\"emails\":[{\"text\":\"", "\\u0041", "\"}]}"),
    ];
    let started = std::time::Instant::now();
    for (i, body) in hostile.iter().enumerate() {
        assert!(body.len() <= MAX_BODY, "{i}");
        assert!(
            owned_batch(body.as_bytes(), None).is_none(),
            "hostile batch {i}"
        );
        assert!(
            owned(body.as_bytes(), None).is_none(),
            "hostile batch {i} as a send"
        );
    }
    // The most work an owned batch can ask for: as many items of 50 recipients as 64 KiB holds (100 of them cannot fit).
    let heavy = fill("{\"emails\":[", &format!("{many},"), &format!("{many}]}}"));
    let batch = owned_batch(heavy.as_bytes(), Some("k")).unwrap();
    let ids = placeholders(batch.count());
    assert!(batch.count() > 50 && batch.recipient_count() == 50 * batch.count());
    assert!(!batch.answer(&ids).is_empty() && !batch.rows_for(&ids).is_empty());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn declined_names_schema_members_and_nothing_the_caller_wrote() {
    let mail = |extra: &str| {
        format!(
            r#"{{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"Hi there"{extra}}}"#
        )
    };
    let single = |extra: &str, expected: &str| {
        let body = mail(extra);
        assert!(owned_hosted(body.as_bytes(), None).is_none(), "{extra}");
        assert_eq!(declined(body.as_bytes(), None, false), expected, "{extra}");
    };
    single(r#","kind":"marketing","topicId":"t""#, "kind,topicId");
    single(
        r#","attachments":[{"filename":"private.pdf","size":1}]"#,
        "attachments",
    );
    single(
        r#","screen":true,"scheduledAt":"2030-01-01T00:00:00Z""#,
        "scheduledAt,screen",
    );
    single(r#","private name":1"#, "unknown");
    single(r#","cc":null"#, "cc");
    single(r#","cc":["not an address"]"#, "cc");
    single(
        r#","headers":[{"name":"two words","value":"1"}]"#,
        "headers",
    );
    single(r#","headers":["x"]"#, "shape");
    single(r#","text":"twice""#, "strict");
    assert_eq!(declined(b"{", None, false), "json");
    assert_eq!(declined(b"{}", None, false), "shape");
    assert_eq!(
        declined(BODY.as_bytes(), Some("a b"), false),
        "idempotencyKey"
    );

    let batch = |body: String, expected: &str| {
        assert!(
            owned_batch_hosted(body.as_bytes(), None).is_none(),
            "{body}"
        );
        assert_eq!(declined(body.as_bytes(), None, true), expected, "{body}");
    };
    batch(
        format!(
            r#"{{"emails":[{},{}]}}"#,
            mail(""),
            mail(r#","template":{}"#)
        ),
        "template",
    );
    batch(
        format!(r#"{{"senderId":"s","emails":[{}]}}"#, mail("")),
        "senderId",
    );
    batch(r#"{"emails":[]}"#.to_owned(), "shape");
    batch(
        format!(
            r#"{{"emails":[{},{}]}}"#,
            mail(""),
            mail(r#","region":"nowhere""#)
        ),
        "region",
    );

    // Unowned single senders report "from"; conflicting fromName reports "fromName";
    // any named sender in a batch reports "from".
    let from_mail = |from: &str, extra: &str| {
        format!(
            r#"{{"from":{from},"to":"reader@example.net","subject":"Hello","text":"Hi there"{extra}}}"#
        )
    };
    for bad_from in [
        r#""<sender@example.com>""#,
        r#""Élodie <sender@example.com>""#,
        r#""=?utf-8?q?Acme?= <sender@example.com>""#,
        r#""Acme\t<sender@example.com>""#,
        r#""a@b <sender@example.com>""#,
    ] {
        let body = from_mail(bad_from, "");
        assert!(owned_hosted(body.as_bytes(), None).is_none(), "{bad_from}");
        assert_eq!(declined(body.as_bytes(), None, false), "from", "{bad_from}");
    }
    let conflict = from_mail(r#""Acme <sender@example.com>""#, r#","fromName":"Other""#);
    assert!(owned_hosted(conflict.as_bytes(), None).is_none());
    assert_eq!(declined(conflict.as_bytes(), None, false), "fromName");
    batch(
        format!(
            r#"{{"emails":[{},{}]}}"#,
            mail(""),
            from_mail(r#""Acme <sender@example.com>""#, "")
        ),
        "from",
    );
}

#[test]
fn hosted_named_single_sends_normalise_and_batches_stay_unowned() {
    let html_named = serde_json::json!({
        "from": "\"Acme \\\"Billing\\\" \\\\ Co\" <  sender@example.com  >",
        "to": "reader@example.net",
        "subject": "Hello",
        "html": "<p>Hi</p>",
    })
    .to_string();
    let html_bare = serde_json::json!({
        "from": "sender@example.com",
        "fromName": "Acme \"Billing\" \\ Co",
        "to": "reader@example.net",
        "subject": "Hello",
        "html": "<p>Hi</p>",
    })
    .to_string();
    assert!(owned(html_named.as_bytes(), Some("k")).is_none());
    let named = owned_hosted(html_named.as_bytes(), Some("k")).unwrap();
    let bare = owned_hosted(html_bare.as_bytes(), Some("k")).unwrap();
    assert_eq!(named.canonical(), bare.canonical());
    assert_eq!(named.hash(), bare.hash());
    assert_eq!(named.rows(ID), bare.rows(ID));
    assert_eq!(named.policy_mails(), bare.policy_mails());
    assert_eq!(named.response(ID), bare.response(ID));
    assert_eq!(
        owned_hosted(html_named.as_bytes(), None).unwrap().hash(),
        bare.hash()
    );
    assert!(
        crate::sends::hosted_direct::prepare(
            crate::sends::hosted_direct::SendKind::Single,
            html_named.as_bytes(),
            Some("k"),
        )
        .is_some()
    );

    let batch_named = format!(r#"{{"emails":[{html_named}]}}"#);
    assert!(owned_batch(batch_named.as_bytes(), Some("k")).is_none());
    assert!(owned_batch_hosted(batch_named.as_bytes(), Some("k")).is_none());
    assert!(
        crate::sends::hosted_direct::prepare(
            crate::sends::hosted_direct::SendKind::Batch,
            batch_named.as_bytes(),
            Some("k"),
        )
        .is_none()
    );
}
