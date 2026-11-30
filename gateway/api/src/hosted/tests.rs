//! The Hosted send's settings, refusals and stored rows against TypeScript's own (gateway/api/fixtures/hosted), and the
//! screener the HTTP tests use (routes/hosted_tests.rs).

use super::*;
use crate::config::Invalid;
use crate::screen::{Mail, Screening};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) fn fixture(name: &str) -> Value {
    let path = format!("{}/fixtures/hosted/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every vector of the four files.
pub(crate) fn vectors() -> Vec<Value> {
    (1..=4)
        .flat_map(|n| {
            let file = fixture(&format!("vectors-screen-{n}.json"));
            file["vectors"].as_array().unwrap().clone()
        })
        .collect()
}

// ----- The screener --------------------------------------------------------------------------------------------------

/// A screen's answers without the network: each window's score, read (read_answer) and judged (Screen) by the screen
/// module itself, so an outcome is only what it would make of those answers.
pub(crate) struct Script {
    classifier: Box<classify::Settings>,
    /// Each window's score as JSON writes it, the last one repeated; none when no window is answered.
    scores: Vec<String>,
    /// No request is made: a verdict-cache hit.
    pub cached: bool,
    pub asked: AtomicBool,
    /// Held, once asked, until let go.
    pub hold: Option<Hold>,
    /// A window had no room.
    pub busy: bool,
    /// Where the request panics: while it is screened, in its transaction, or once admitted.
    pub panic: Option<&'static str>,
}

/// Says when the screen is asked, and holds it until told.
pub(crate) struct Hold {
    pub entered: std::sync::Arc<tokio::sync::Notify>,
    pub release: std::sync::Arc<tokio::sync::Notify>,
}

impl Script {
    pub(crate) fn new(mode: &str, scores: &[&str]) -> Self {
        let vars = env(&[("TYPESAFE_API_KEY", "k"), ("JEV_SCREEN_MODE", mode)]);
        let Ok(Loaded::Rust(classifier)) = classify::load(vars) else {
            panic!("the classifier's settings");
        };
        Self {
            classifier,
            scores: scores.iter().map(|score| (*score).to_owned()).collect(),
            cached: false,
            asked: AtomicBool::new(false),
            hold: None,
            busy: false,
            panic: None,
        }
    }

    pub(super) fn classifier(&self) -> &classify::Settings {
        &self.classifier
    }

    pub(super) fn panics(&self, at: &str) {
        assert!(self.panic != Some(at), "injected: {at}");
    }

    pub(super) async fn held(&self) {
        if let Some(hold) = &self.hold {
            hold.entered.notify_one();
            hold.release.notified().await;
        }
    }

    pub(super) fn screen(
        &self,
        mail: &Screenable<'_>,
        policy: &Policy,
        call: &Call<'_>,
    ) -> Screened {
        let mut records = Vec::new();
        let judge = self.classifier.judge();
        let result = match mail.screen(policy, judge, call.workspace, 65_536) {
            Screening::Decided(outcome) => Ok(outcome),
            Screening::Refused(failure) => Err(Unjudged::Refused(failure)),
            Screening::Ask(screen) => {
                self.asked.store(true, Ordering::SeqCst);
                let mut answers = Vec::new();
                for window in 0..screen.windows() {
                    let score = self.scores.get(window).or(self.scores.last());
                    if !self.cached {
                        records.push(record(call, window, screen.windows(), score.is_some()));
                    }
                    answers.extend(score.and_then(|score| {
                        let body = format!("{{\"answers\":{{\"harm\":{{\"noul\":{score}}}}}}}");
                        screen.answer(window, 200, body.as_bytes())
                    }));
                }
                match screen.verdict(answers) {
                    _ if self.busy => Err(Unjudged::Busy),
                    Some(verdict) => Ok(screen.decide(&verdict)),
                    None => Ok(screen.held()),
                }
            }
        };
        Screened {
            result,
            records,
            logs: Vec::new(),
        }
    }
}

fn record(call: &Call<'_>, window: usize, windows: usize, answered: bool) -> CallRecord {
    CallRecord {
        at: 1_764_500_000_000,
        workspace_id: call.workspace.to_owned(),
        email_id: call.email_id.to_owned(),
        kind: "transactional",
        required: true,
        region: call.region.to_owned(),
        outcome: if answered { "ok" } else { "network" }.to_owned(),
        phase: (!answered).then_some("headers"),
        http_status: answered.then_some(200),
        headers_ms: answered.then_some(5),
        ms: 7,
        request_bytes: 900,
        response_bytes: answered.then_some(40),
        in_flight: 1,
        ses_in_flight: 0,
        window_index: window,
        windows,
        request_id: None,
        sample_rate: 1.0,
    }
}

// ----- Settings ------------------------------------------------------------------------------------------------------

pub(crate) type Vars = BTreeMap<String, String>;

pub(crate) fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
    let vars: Vars = vars
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    move |name| vars.get(name).map(OsString::from)
}

/// The environment a policy file was rendered from: the vars it echoes, made-up secrets, and the mode.
pub(crate) fn deployed(file: &str) -> Vars {
    let mut vars = Vars::new();
    for source in fixture(file)["sources"].as_object().unwrap().values() {
        for (name, value) in source["vars"].as_object().into_iter().flatten() {
            let value = value.as_str().unwrap().to_owned();
            assert!(
                vars.insert(name.clone(), value.clone())
                    .is_none_or(|before| before == value),
                "{name}"
            );
        }
    }
    for (name, value) in [
        ("NIGHTMAIL_RS_SENDS", settings::MODE),
        ("AWS_ACCESS_KEY_ID", "made-up"),
        ("AWS_SECRET_ACCESS_KEY", "made-up"),
        ("TYPESAFE_API_KEY", "made-up"),
        ("NIGHTMAIL_HOSTED_SCREEN", "true"),
    ] {
        vars.insert(name.to_owned(), value.to_owned());
    }
    vars
}

pub(crate) fn loaded(vars: &Vars) -> Result<Option<Settings>, Invalid> {
    load_in(vars, "postgres://localhost/db", false)
}

/// In a build that is a lab's or not.
fn load_in(vars: &Vars, database: &str, lab_build: bool) -> Result<Option<Settings>, Invalid> {
    let env = |name: &str| vars.get(name).map(OsString::from);
    let database = database.parse().unwrap();
    Settings::load_as(&env, Some(&database), lab_build)
}

pub(crate) fn production() -> Settings {
    loaded(&deployed("policy-prod.json")).unwrap().unwrap()
}

fn with(change: &[(&str, Option<&str>)]) -> Result<Option<Settings>, Invalid> {
    let mut vars = deployed("policy-prod.json");
    for (name, value) in change {
        match value {
            Some(value) => vars.insert((*name).to_owned(), (*value).to_owned()),
            None => vars.remove(*name),
        };
    }
    loaded(&vars)
}

#[test]
fn the_policy_is_typescripts_for_the_production_and_the_dev_vars() {
    for file in ["policy-prod.json", "policy-dev.json"] {
        let settings = loaded(&deployed(file)).unwrap().unwrap();
        let expected = fixture(file)["policy"].clone();
        let bytes = |value: &Value| serde_json::to_string(value).unwrap();
        assert_eq!(
            bytes(&Value::Object(settings.policy.clone())),
            bytes(&expected),
            "{file}"
        );
        assert!(settings.trusted_pool, "{file}");
        assert_eq!(settings.limit_bytes, 65_536);
        assert!(!settings.operator_card);
        assert_eq!((settings.first_week, settings.headroom), (500, 10));
    }
    let production = production();
    assert_eq!(
        production.builtin_domain.as_deref(),
        Some("nightmail.email")
    );
    assert_eq!(production.public_url, "https://nightmail.dev");
    assert!(production.members_only);
    let dev = loaded(&deployed("policy-dev.json")).unwrap().unwrap();
    assert_eq!((dev.builtin_domain, dev.members_only), (None, false));
}

/// A setting or a key TypeScript adds to the policy fails here (and stops the start) until settings.rs decides it.
#[test]
fn every_key_and_setting_of_the_generated_policy_is_decided() {
    for file in ["policy-prod.json", "policy-dev.json"] {
        let file = fixture(file);
        for key in file["policy"].as_object().unwrap().keys() {
            assert!(
                settings::KEYS.iter().any(|(known, _)| known == key),
                "policy.{key}"
            );
        }
        for (key, source) in file["sources"].as_object().unwrap() {
            for name in source["vars"].as_object().into_iter().flatten() {
                let name = name.0.as_str();
                assert!(
                    settings::DECIDED.contains(&name) || settings::IGNORED.contains(&name),
                    "policy.{key}: {name}"
                );
            }
        }
    }
}

#[test]
fn each_rule_that_stops_the_start_names_its_variable() {
    let off = loaded(&Vars::new()).unwrap();
    assert!(off.is_none());
    let other = with(&[("NIGHTMAIL_RS_SENDS", Some("self-hosted-simulated"))]);
    assert!(other.unwrap().is_none());
    let refused = |change: &[(&str, Option<&str>)], name: &str| {
        let error = with(change).unwrap_err();
        assert_eq!(error.0, name, "{change:?}");
    };
    // Set by the production vars or required: only in the forms rendered.
    for (name, values) in [
        ("MULTI_TENANT", &[None, Some("false"), Some("")][..]),
        ("ENABLE_LIVE_SES", &[None, Some("false"), Some("1")]),
        (
            "NIGHTMAIL_HOSTED_SCREEN",
            &[Some("false"), Some(""), Some("TRUE")],
        ),
        ("AWS_ACCESS_KEY_ID", &[None, Some("")]),
        ("AWS_SECRET_ACCESS_KEY", &[None, Some("")]),
        (
            "PUBLIC_URL",
            &[
                None,
                Some(""),
                Some("http://nightmail.dev"),
                Some("https://nightmail.dev/app"),
                Some("https://Nightmail.dev"),
                Some("https://nightmail.dev:443"),
                Some("https://nightmail.dev:0443"),
                Some("https://u@nightmail.dev"),
                Some("https://nightmail.dev?x"),
                Some("https://xn--nghtmail.dev"),
                Some("https://1.2.3.4"),
                Some("https://nightmail.dev."),
                Some("https://nightmail.dev//"),
            ],
        ),
        (
            "PREVIOUS_PUBLIC_URLS",
            &[
                Some("https://nightmail.dev"),
                Some("http://localhost"),
                Some("bane.mx"),
                Some("https://bane.mx/x"),
            ],
        ),
        (
            "NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE",
            &[
                Some("ws_1"),
                Some("ws_90B0696c835f49fbaa9396fb726e9fe2"),
                Some(" "),
            ],
        ),
        (
            "NIGHTMAIL_REGIONAL_SENDING",
            &[Some(""), Some("yes"), Some("True")],
        ),
        ("NIGHTMAIL_TRUSTED_POOL", &[Some(""), Some("on")]),
        ("NIGHTMAIL_REQUIRE_DMARC_FOR_BULK", &[Some(""), Some("on")]),
        (
            "NIGHTMAIL_BUILTIN_SEND_SCOPE",
            &[Some(""), Some("all"), Some("Members")],
        ),
        (
            "NIGHTMAIL_BUILTIN_DOMAIN",
            &[
                Some("Nightmail.email"),
                Some(" nightmail.email"),
                Some("email"),
                Some("nightmail.dev"),
                Some("x.nightmail.dev"),
                Some("bane.mx"),
                Some("a.bane.mx"),
            ],
        ),
        (
            "JEV_MESSAGE_LIMIT_BYTES",
            &[Some("4095"), Some("262145"), Some("4096.5")],
        ),
        ("JEV_SCREEN_MODE", &[Some("strict")]),
        ("JEV_SCREEN_THRESHOLD", &[Some("1.5")]),
    ] {
        for value in values {
            refused(&[(name, *value)], name);
        }
    }
    // Every setting the fixture says is unset, and the screen's earlier names: present at all, empty included.
    let mut unset: Vec<String> = fixture("policy-prod.json")["sources"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|source| source["unset"].as_array().cloned().unwrap_or_default())
        .map(|name| name.as_str().unwrap().to_owned())
        .collect();
    assert!(unset.iter().any(|name| name == "AWS_RUNTIME_CREDENTIALS"));
    assert!(
        unset
            .iter()
            .any(|name| name == "DISPATCH_DAILY_HEADROOM_PERCENT")
    );
    unset.extend(["BANE_HOSTED_SCREEN", "MX_HOSTED_SCREEN"].map(str::to_owned));
    for name in &unset {
        for value in ["", "true", "10"] {
            refused(&[(name, Some(value))], name);
        }
    }
    let vars = env(&[("NIGHTMAIL_RS_SENDS", settings::MODE)]);
    let database = Settings::load_as(&vars, None, false);
    assert_eq!(database.unwrap_err().0, "NIGHTMAIL_RS_SENDS");
}

/// A lab build starts on this machine alone, and never with a Hosted installation's account.
#[test]
fn a_lab_build_starts_only_on_this_machine() {
    const LOCAL: &str = "postgres://localhost/db";
    let lab = |change: &[(&str, Option<&str>)], database: &str| {
        let mut vars = deployed("policy-prod.json");
        vars.insert("PUBLIC_URL".into(), "http://127.0.0.1:8787".into());
        vars.remove("PREVIOUS_PUBLIC_URLS");
        vars.insert(
            "NIGHTMAIL_PLATFORM_AWS_ACCOUNT".into(),
            "111122223333".into(),
        );
        for (name, value) in change {
            match value {
                Some(value) => vars.insert((*name).to_owned(), (*value).to_owned()),
                None => vars.remove(*name),
            };
        }
        // Not a lab build: none of it is asked.
        assert!(load_in(&vars, database, false).is_ok(), "{change:?}");
        load_in(&vars, database, true).err().map(|error| error.0)
    };
    for database in [LOCAL, "postgres://127.0.0.1:5432/db", "postgres://[::1]/db"] {
        assert_eq!(lab(&[], database), None, "{database}");
    }
    let previous = [("PREVIOUS_PUBLIC_URLS", Some("https://localhost:8443"))];
    assert_eq!(lab(&previous, LOCAL), None);
    for (name, value) in [
        ("PUBLIC_URL", Some("https://nightmail.dev")),
        ("PUBLIC_URL", Some("https://lab.example.org")),
        ("PREVIOUS_PUBLIC_URLS", Some("https://bane.mx")),
        (
            "PREVIOUS_PUBLIC_URLS",
            Some("https://localhost,https://old.example.org"),
        ),
        ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", None),
        ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", Some("")),
        ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", Some("11112222333")),
        ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", Some("11112222333x")),
        ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", Some("009882681002")),
        ("NIGHTMAIL_PLATFORM_AWS_ACCOUNT", Some("905840579680")),
    ] {
        assert_eq!(lab(&[(name, value)], LOCAL), Some(name), "{value:?}");
    }
    for database in [
        "postgres://db.example/db",
        "postgres://localhost,db.example/db",
        "postgres://localhost.example/db",
        "postgres://192.0.2.1/db",
        "postgres://localhost/db?hostaddr=192.0.2.1",
        "postgres:///db?host=/var/run",
        "postgres:///db",
    ] {
        assert_eq!(lab(&[], database), Some("DATABASE_URL"), "{database}");
    }
}

/// The accounts a lab build refuses are the deployments' own, and every account the policy files name.
#[test]
fn the_hosted_accounts_are_the_deployments() {
    let read = |path: &str| {
        std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    };
    for (at, file) in ["wrangler.prod.jsonc", "wrangler.dev.jsonc"]
        .iter()
        .enumerate()
    {
        let account = format!(
            "\"NIGHTMAIL_PLATFORM_AWS_ACCOUNT\": \"{}\"",
            settings::HOSTED_ACCOUNTS[at]
        );
        assert!(
            read(&format!("../../api/{file}")).contains(&account),
            "{file}"
        );
    }
    for file in ["policy-prod.json", "policy-dev.json"] {
        let text = read(&format!("fixtures/hosted/{file}"));
        for quoted in text.split('"') {
            let account = quoted.len() == 12 && quoted.bytes().all(|b| b.is_ascii_digit());
            assert!(
                !account || settings::HOSTED_ACCOUNTS.contains(&quoted),
                "{file}: {quoted}"
            );
        }
    }
}

/// The bound of the whole flow, from the settings it starts with, and the one PARITY.md states.
#[test]
fn the_flows_bound_is_the_classifiers_worst_case_and_the_statements_budget() {
    let whole = |limit: usize| {
        let mut settings = production();
        settings.limit_bytes = limit;
        let hosted = Hosted::scripted(settings, Script::new("reject", &["0.01"]));
        (hosted.screening, hosted.flow() + RELEASE + SIDE_EFFECTS)
    };
    let script = Script::new("reject", &["0.01"]);
    // A body is never over 64 KiB, so the largest limit is nine windows again; the smallest is one.
    for (limit, windows) in [(65_536, 9), (262_144, 9), (4096, 1)] {
        let screened = script.classifier().longest(windows) + SLACK;
        let budget = STATEMENTS + RELEASE + SIDE_EFFECTS;
        assert_eq!(whole(limit), (screened, screened + budget), "{limit}");
    }
    let stated = format!(
        "for a daily limit's notice: {} s.",
        whole(65_536).1.as_secs_f64()
    );
    let ledger = include_str!("../../PARITY.md");
    assert!(ledger.contains(&stated), "{stated}");
    // Whatever the classifier's numbers become.
    let mut hosted = Hosted::scripted(production(), script);
    hosted.screening = CAP;
    assert_eq!(hosted.flow() + RELEASE + SIDE_EFFECTS, CAP);
}

#[test]
fn each_rendered_setting_changes_the_policy_as_typescript_renders_it() {
    let policy =
        |change: &[(&str, Option<&str>)]| Value::Object(with(change).unwrap().unwrap().policy);
    let base = policy(&[]);
    let changed = |change: &[(&str, Option<&str>)], expected: &[(&str, Value)]| {
        let mut wanted = base.clone();
        for (pointer, value) in expected {
            *wanted.pointer_mut(pointer).unwrap() = value.clone();
        }
        assert_eq!(policy(change), wanted, "{change:?}");
    };
    let anyone = json!({ "perDay": 100, "perMinute": 10, "scope": "anyone" });
    changed(
        &[("NIGHTMAIL_BUILTIN_SEND_SCOPE", Some("anyone"))],
        &[("/builtin", anyone.clone())],
    );
    changed(
        &[("NIGHTMAIL_BUILTIN_SEND_SCOPE", None)],
        &[("/builtin", anyone)],
    );
    for off in [None, Some("")] {
        changed(
            &[("NIGHTMAIL_BUILTIN_DOMAIN", off)],
            &[("/builtin", Value::Null)],
        );
        changed(
            &[("NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE", off)],
            &[
                ("/platform/owner", Value::Null),
                ("/platformWorkspace", Value::Null),
            ],
        );
    }
    for off in [None, Some("false")] {
        // Without regional sending there is no trusted pool and no platform owner (config.ts, claims.ts platformPolicy).
        changed(
            &[("NIGHTMAIL_REGIONAL_SENDING", off)],
            &[
                ("/regional", false.into()),
                ("/trustedPool", false.into()),
                ("/platform/owner", Value::Null),
            ],
        );
        changed(
            &[("NIGHTMAIL_TRUSTED_POOL", off)],
            &[("/trustedPool", false.into())],
        );
    }
    changed(&[("NIGHTMAIL_REQUIRE_DMARC_FOR_BULK", None)], &[]);
    changed(
        &[("NIGHTMAIL_REQUIRE_DMARC_FOR_BULK", Some("false"))],
        &[("/requireDmarc", false.into())],
    );
    changed(
        &[("PUBLIC_URL", Some("https://mail.example.org:8443/"))],
        &[("/platform/host", "mail.example.org".into())],
    );
    for (local, host) in [
        ("http://127.0.0.1:8787", "127.0.0.1"),
        ("http://localhost:8787", "localhost"),
    ] {
        changed(
            &[("PUBLIC_URL", Some(local))],
            &[("/platform/host", host.into())],
        );
    }
    let settings = with(&[
        ("PUBLIC_URL", Some("https://mail.example.org:8443/")),
        (
            "OPERATOR_SLACK_WEBHOOK_URL",
            Some("https://hooks.slack.com/x"),
        ),
        ("JEV_MESSAGE_LIMIT_BYTES", Some("4096")),
    ]);
    let settings = settings.unwrap().unwrap();
    assert_eq!(settings.public_url, "https://mail.example.org:8443");
    assert!(settings.operator_card);
    assert_eq!(settings.limit_bytes, 4096);
    // As the classifier's settings read it (classify.rs), and nothing owned where they do not.
    for (written, bytes) in [("065536", 65_536), ("8e3", 8000), ("0x10000", 65_536)] {
        let settings = with(&[("JEV_MESSAGE_LIMIT_BYTES", Some(written))]);
        assert_eq!(settings.unwrap().unwrap().limit_bytes, bytes, "{written}");
    }
    // The operators' card: off unset or empty, on for the form TypeScript certainly takes, and no start for any other.
    const HOOK: &str = "https://hooks.slack.com/";
    let card = |value: Option<&str>| {
        let settings = with(&[("OPERATOR_SLACK_WEBHOOK_URL", value)]);
        settings.map(|settings| settings.unwrap().operator_card)
    };
    let of = |length: usize| format!("{HOOK}{}", "x".repeat(length - HOOK.len()));
    for off in [None, Some("")] {
        assert_eq!(card(off), Ok(false));
    }
    for on in [
        HOOK.to_owned(),
        of(2048),
        format!("{HOOK}services/T0/B0/x?a=%20#~!'<>^`{{|}}"),
    ] {
        assert_eq!(card(Some(&on)), Ok(true), "{on}");
    }
    for other in [
        "https://hooks.slack.com".to_owned(),
        "https://hooks.slack.com.example/x".to_owned(),
        "https://example.com/hooks.slack.com/".to_owned(),
        "http://hooks.slack.com/x".to_owned(),
        "HTTPS://hooks.slack.com/x".to_owned(),
        "https://hooks.slack.com:443/x".to_owned(),
        "off".to_owned(),
        " ".to_owned(),
        of(2049),
        format!(" {HOOK}x"),
        format!("{HOOK}x "),
        format!("{HOOK}a b"),
        format!("{HOOK}a\tb"),
        format!("{HOOK}x\n"),
        format!("{HOOK}\u{7f}"),
        format!("{HOOK}é"),
    ] {
        let refused = Err(Invalid("OPERATOR_SLACK_WEBHOOK_URL"));
        assert_eq!(card(Some(&other)), refused, "{other:?}");
    }
}

/// A classifier configuration Rust does not screen under starts, and owns nothing; one TypeScript refuses does not start.
#[test]
fn a_classifier_that_is_not_rusts_leaves_every_send_to_typescript() {
    tokio_rustls::rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let started = |change: &[(&str, &str)]| {
        let mut vars = deployed("policy-prod.json");
        vars.remove("TYPESAFE_API_KEY");
        for (name, value) in change {
            vars.insert((*name).to_owned(), (*value).to_owned());
        }
        let settings = loaded(&vars)?.unwrap();
        Hosted::start(settings, |name| vars.get(name).map(OsString::from))
    };
    assert!(started(&[]).unwrap().is_none());
    let shadow = [
        ("TYPESAFE_API_KEY", "k"),
        ("JEVF_API_KEY", "k"),
        ("JEV_SCREEN_PRIMARY", "jev"),
    ];
    assert!(started(&shadow).unwrap().is_none());
    // Two classifiers: nothing is this server's, and the line says why.
    let two = [("TYPESAFE_API_KEY", "k"), ("JEVF_API_KEY", "k")];
    for first in [None, Some(("JEV_SCREEN_PRIMARY", "jevf"))] {
        let vars: Vec<_> = two.into_iter().chain(first).collect();
        assert!(started(&vars).unwrap().is_none());
        let Ok(Loaded::NotRusts(reason)) = classify::load(env(&vars)) else {
            panic!("a configuration this server has no failover for");
        };
        assert_eq!(
            reason,
            "a second classifier is configured: this server does not fail over"
        );
    }
    assert!(started(&[("TYPESAFE_API_KEY", "k")]).unwrap().is_some());
    let refused = started(&[("JEV_ENDPOINT", "http://clear.example")]);
    assert!(matches!(refused, Err(Invalid("JEV_ENDPOINT"))));
}

// ----- Ownership -----------------------------------------------------------------------------------------------------

#[test]
fn a_sender_under_the_built_in_domain_or_mail_that_is_not_ascii_is_not_owned() {
    let hosted = Hosted::scripted(production(), Script::new("reject", &["0.01"]));
    let owns = |from: &str, text: &str| {
        let body = json!({ "from": from, "to": "r@example.net", "subject": "s", "text": text });
        let send = send::owned(body.to_string().as_bytes(), None).unwrap();
        hosted.owns(&send)
    };
    assert!(owns("a@example.com", "plain"));
    // isBuiltinHost: subdomains only, in any case, never the domain itself or one that only ends alike.
    assert!(owns("a@nightmail.email", "plain"));
    assert!(owns("a@xnightmail.email", "plain"));
    for host in [
        "acme.nightmail.email",
        "a.b.nightmail.email",
        "ACME.Nightmail.EMAIL",
    ] {
        assert!(!owns(&format!("a@{host}"), "plain"), "{host}");
    }
    for text in ["café", "a\u{b}b", "\u{7f}", "😀"] {
        assert!(!owns("a@example.com", text), "{text:?}");
    }
}

// ----- Refusals ------------------------------------------------------------------------------------------------------

/// Every refusal TypeScript answers (refusals.json: its decisions and those with a code it does not know), byte for byte: status,
/// body and headers. No row is skipped: those whose request is not owned are rendered from their decision all the same.
#[test]
fn every_refusal_is_typescripts_own_answer() {
    let file = fixture("refusals.json");
    let settings = production();
    let rows = ["rows", "unknown"].map(|key| file[key].as_array().unwrap().clone());
    let counts = &file["counts"];
    assert_eq!(json!(rows[0].len()), counts["rows"]);
    assert_eq!(json!(rows[1].len()), counts["unknown"]);
    // Iterating proves something.
    assert!(!rows[0].is_empty() && !rows[1].is_empty());
    for row in rows.iter().flatten() {
        let name = format!("{} {}", row["code"], row["variant"]);
        let decision = row["decision"].as_object().unwrap();
        // The oversize rows' bodies are over 64 KiB: measured as they would be.
        let too_large = row["body"]["times"].as_u64().and_then(|times| {
            let text = row["body"]["text"].as_str().unwrap();
            // Text this server screens none of (not ASCII) is measured as as many bytes that it does.
            let text = if text.is_ascii() {
                text.to_owned()
            } else {
                "x".repeat(text.len())
            };
            let text = text.repeat(times as usize);
            let mail = Mail {
                from: "sender@hosted.example",
                from_name: None,
                subject: "Your receipt",
                text: &text,
                recipients: 1,
            };
            Screenable::new(mail).unwrap().measure(65_536).too_large()
        });
        let settings = match row["scope"].as_str() {
            Some(scope) => &with(&[("NIGHTMAIL_BUILTIN_SEND_SCOPE", Some(scope))])
                .unwrap()
                .unwrap(),
            None => &settings,
        };
        let refused = refusal::refusal(decision, settings, too_large);
        let id = RequestId::from_u128(1);
        let body = refused
            .failure
            .body(&id)
            .replace(&id.to_string(), "req_<ID>");
        assert_eq!(body, row["response"].as_str().unwrap(), "{name}");
        assert_eq!(refused.failure.status.as_u16(), row["status"], "{name}");
        let response = refused.failure.response(&id);
        for header in [
            "content-type",
            "retry-after",
            "allow",
            "nightmail-required-permission",
        ] {
            let sent = response
                .headers()
                .get(header)
                .map(|value| value.to_str().unwrap());
            assert_eq!(sent, row["headers"][header].as_str(), "{name}: {header}");
        }
        let log = &row["requestLog"];
        assert_eq!(refused.failure.code, log["code"], "{name}");
        assert_eq!(
            refused.failure.logged_field(),
            log["field"].as_str(),
            "{name}"
        );
        // Only the daily limit's: sequences S2 are the ones with limit-notice.
        assert_eq!(refused.daily_limit, row["sequences"] == "S2", "{name}");
        let unknown = refused.note.as_ref().map(|(code, _)| *code);
        assert_eq!(
            unknown,
            (log["code"] == "INTERNAL_ERROR").then_some("ADMISSION_REFUSAL_UNKNOWN"),
            "{name}"
        );
    }
}

/// Hand-derived from admission.ts's RAMP_LIMIT_REACHED, not recorded: the fixture has no malformed decision. A missing or
/// null number is what TypeScript makes of it; any other that is not whole is a 500.
#[test]
fn a_malformed_ramp_decision_is_typescripts_or_a_500() {
    let file = fixture("refusals.json");
    let row = |variant: &str| {
        let rows = file["rows"].as_array().unwrap();
        let mut named = rows
            .iter()
            .filter(|row| row["code"] == "RAMP_LIMIT_REACHED" && row["variant"] == variant);
        named.next().unwrap()["decision"]
            .as_object()
            .unwrap()
            .clone()
    };
    let answered = |decision: &Map<String, Value>| {
        let refused = refusal::refusal(decision, &production(), None);
        let body: Value =
            serde_json::from_str(&refused.failure.body(&RequestId::from_u128(1))).unwrap();
        let note = refused.note.map(|(code, _)| code);
        (
            refused.failure.status.as_u16(),
            body["error"]["details"][0].clone(),
            note,
        )
    };
    let (now, later) = (row("now"), row("scheduled, over the day"));
    for (base, name, key) in [
        (&now, "used", "usedThisHour"),
        (&now, "fits", "fitsNow"),
        (&now, "marketing", "requested"),
        (&later, "used", "usedThisHour"),
        (&later, "fits", "fitsNow"),
        (&later, "marketing", "requested"),
    ] {
        let whole = answered(base).1;
        let zero = ["fits", "marketing"].contains(&name);
        // Missing: 0 by ??, else the key is not written.
        let mut decision = base.clone();
        decision.remove(name);
        let mut expected = whole.clone();
        match zero {
            true => expected[key] = 0.into(),
            false => {
                expected.as_object_mut().unwrap().remove(key);
            }
        }
        assert_eq!(answered(&decision), (429, expected, None), "{name} missing");
        // Null: 0 by ??, else written as it is.
        decision.insert(name.into(), Value::Null);
        let mut expected = whole;
        expected[key] = if zero { 0.into() } else { Value::Null };
        assert_eq!(answered(&decision), (429, expected, None), "{name} null");
        for odd in [json!(1.5), json!("1"), json!(true), json!([]), json!({})] {
            decision.insert(name.into(), odd.clone());
            let refused = (500, Value::Null, Some("ADMISSION_REFUSAL_UNREADABLE"));
            assert_eq!(answered(&decision), refused, "{name} {odd}");
        }
    }
    // In the message, or the step itself: TypeScript throws, or writes "undefined".
    for (base, name) in [
        (&now, "step"),
        (&now, "steps"),
        (&now, "cap"),
        (&now, "resetAt"),
        (&later, "backlog"),
        (&later, "budget"),
    ] {
        for odd in [None, Some(Value::Null), Some(json!(1.5)), Some(json!("1"))] {
            let mut decision = base.clone();
            decision.remove(name);
            decision.extend(odd.map(|odd| (name.to_owned(), odd)));
            assert_eq!(answered(&decision).0, 500, "{name}");
        }
    }
}

/// Every ineligible-recipient row, as both the eligibility statement and the admission's column give it.
#[test]
fn every_ineligible_recipient_is_typescripts_own_answer() {
    let file = fixture("refusals.json");
    let rows = file["ineligible"].as_array().unwrap();
    assert_eq!(json!(rows.len()), file["counts"]["ineligible"]);
    for row in rows {
        let stopped = ineligible(row["rows"].as_array().unwrap());
        let id = RequestId::from_u128(1);
        let body = stopped
            .failure
            .body(&id)
            .replace(&id.to_string(), "req_<ID>");
        assert_eq!(
            body,
            row["response"].as_str().unwrap(),
            "{}",
            row["variant"]
        );
        assert_eq!(stopped.failure.status.as_u16(), row["status"]);
        assert_eq!(
            stopped.failure.logged_field(),
            row["requestLog"]["field"].as_str()
        );
    }
}

/// The list is read from refusal()'s own switch: a code TypeScript gains fails here until it is answered.
#[test]
fn every_code_typescript_refuses_with_is_known() {
    let file = fixture("refusals.json");
    let mut generated: Vec<&str> = file["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code["code"].as_str().unwrap())
        .collect();
    let mut known = admit::TYPESCRIPT_REFUSALS.to_vec();
    generated.sort_unstable();
    known.sort_unstable();
    assert_eq!(generated, known);
}

/// A refusal whose facts cannot be read is a 500 that names its code, never a guess.
#[test]
fn a_refusal_that_cannot_be_read_is_internal() {
    let settings = production();
    for decision in [
        json!({ "code": "SEND_LIMIT_REACHED", "window": "day" }),
        json!({ "code": "SEND_LIMIT_REACHED", "window": "day", "allowance": { "cap": "500", "used": 1, "marketingCap": 1 } }),
        json!({ "code": "SEND_LIMIT_REACHED", "window": "hour", "allowance": { "marketingHourCap": 1, "marketingHourResetAt": "soon" } }),
        json!({ "code": "BALANCE_EXHAUSTED", "billing": null }),
        json!({ "code": "BALANCE_EXHAUSTED", "billing": { "requiredUc": "1.5", "availableUc": "0" } }),
        json!({ "code": "HOSTED_SENDING_PAUSED", "reason": 7 }),
        json!({ "code": "BULK_DMARC_REQUIRED" }),
        json!({ "code": "CONTENT_TOO_LARGE_TO_SCREEN", "item": 0 }),
        json!({ "code": "RAMP_PAUSED" }),
    ] {
        let refused = refusal::refusal(decision.as_object().unwrap(), &settings, None);
        assert_eq!(refused.failure, Failure::internal(), "{decision}");
        let code = decision["code"].as_str().unwrap().to_owned();
        assert_eq!(
            refused.note,
            Some(("ADMISSION_REFUSAL_UNREADABLE", Some(code)))
        );
        assert!(!refused.daily_limit);
    }
}

// ----- What is stored ------------------------------------------------------------------------------------------------

/// The facts of each recorded outcome (vectors' fields): the connection, probation, the classifier's mode and scores.
pub(crate) struct Case {
    pub shared: bool,
    pub trusted: bool,
    pub probation: bool,
    pub mode: &'static str,
    pub scores: Vec<&'static str>,
}

pub(crate) fn case(outcome: &str, windows: usize) -> Option<Case> {
    let case = |mode, scores: &[&'static str]| Case {
        shared: true,
        trusted: false,
        probation: false,
        mode,
        scores: scores.to_vec(),
    };
    Some(match outcome {
        "pass" => case("reject", &["0.01"]),
        "reject" => case("reject", &["0.99"]),
        "held" => case("reject", &[]),
        "probation" => Case {
            probation: true,
            ..case("reject", &["0.01"])
        },
        "trustedReject" => Case {
            trusted: true,
            ..case("reject", &["0.99"])
        },
        "trustedFlagged" => Case {
            trusted: true,
            ..case("flag", &["0.99"])
        },
        "byoUnscreened" => Case {
            shared: false,
            ..case("reject", &[])
        },
        "rejectLastWindowOnly" => {
            let mut scores = vec!["0.01"; windows - 1];
            scores.push("0.99");
            case("reject", &scores)
        }
        // A body with screen: true, and a built-in sender: not owned.
        "flagged" | "builtin" => return None,
        other => panic!("an outcome no test knows: {other}"),
    })
}

fn content(case: &Case) -> Policy {
    let facts = Facts {
        shared: case.shared,
        pool_tier: Some(if case.trusted { "trusted" } else { "standard" }),
        legacy_names: Some(false),
        probation: case.probation,
        builtin: false,
        screen: None,
        marketing: false,
        simulated: false,
    };
    let switches = Switches {
        hosted_screen: true,
        trusted_pool: true,
    };
    policy(&facts, &switches)
}

/// Every owned vector, every outcome: the rows, the receipt, the answer and whether it wakes are TypeScript's. Held mail is
/// screened false without a verdict, and nothing else is.
#[test]
fn what_is_stored_and_answered_is_the_outcomes_own() {
    const ID: &str = "email_<ID>";
    let hosted = Hosted::scripted(production(), Script::new("reject", &["0.01"]));
    let (mut owned, mut compared, mut held) = (0, 0, 0);
    for vector in vectors() {
        let name = vector["name"].as_str().unwrap().to_owned();
        let body = vector["body"].as_str().unwrap();
        let key = vector["idempotencyKey"].as_str();
        let Some(send) = send::owned(body.as_bytes(), key).filter(|send| hosted.owns(send)) else {
            continue;
        };
        assert_eq!(vector["owned"], true, "{name}");
        owned += 1;
        let windows = vector["measure"]["windows"].as_u64().unwrap() as usize;
        for (outcome, expected) in vector["outcomes"].as_object().unwrap() {
            let context = format!("{name} {outcome}");
            let Some(case) = case(outcome, windows) else {
                let other = send::owned(expected["body"].as_str().unwrap().as_bytes(), key);
                assert!(other.is_none_or(|send| !hosted.owns(&send)), "{context}");
                continue;
            };
            // Another writing of the same body (the bring-your-own runs without screen).
            let other = expected["body"]
                .as_str()
                .map(|body| send::owned(body.as_bytes(), key).unwrap());
            let send = other.as_ref().unwrap_or(&send);
            compared += 1;
            let script = Script::new(case.mode, &case.scores);
            let workspace = expected["cacheKey"]["workspace"].as_str().unwrap_or("ws_1");
            let call = Call {
                workspace,
                email_id: ID,
                region: "us-east-2",
            };
            let mail = Screenable::new(send.screened_mail()).unwrap();
            let screened = script.screen(&mail, &content(&case), &call);
            let text = |value: &Value| value.as_str().unwrap().to_owned();
            let judged = match screened_row(&screened, send, ID) {
                Ok(judged) => judged,
                Err(stopped) => {
                    let failure = stopped.failure;
                    let id = RequestId::from_u128(1);
                    let answer = failure.body(&id).replace(&id.to_string(), "req_<ID>");
                    assert_eq!(answer, text(&expected["response"]), "{context}");
                    assert_eq!(failure.status.as_u16(), expected["status"], "{context}");
                    assert!(expected["rowFlags"].is_null(), "{context}");
                    continue;
                }
            };
            assert_eq!(expected["status"], 202, "{context}");
            assert_eq!(judged.answer, text(&expected["response"]), "{context}");
            assert_eq!(
                judged.receipt.clone().unwrap_or_default(),
                if key.is_some() {
                    expected["receipt"].clone()
                } else {
                    Value::Null
                },
                "{context}"
            );
            let row = &judged.rows[0];
            assert_eq!(
                json!([{ "screened": row["screened"], "count_screened": row["count_screened"] }]),
                expected["rowFlags"],
                "{context}"
            );
            assert_eq!(
                row["snapshot"]
                    .get("screenVerdict")
                    .cloned()
                    .unwrap_or_default(),
                expected["screenVerdict"],
                "{context}"
            );
            if outcome == "held" {
                held += 1;
                assert_eq!(row["screened"], false, "{context}");
            }
            // The rows in full where the vector has them, else as the pass run's with this outcome's flags and verdict.
            let mut rows = match expected.get("rows") {
                Some(rows) => rows.clone(),
                None => {
                    let mut rows = vector["outcomes"]["pass"]["rows"].clone();
                    for flag in ["screened", "count_screened"] {
                        rows[0][flag] = expected["rowFlags"][0][flag].clone();
                    }
                    rows
                }
            };
            let snapshot = rows[0]["snapshot"].as_object_mut().unwrap();
            snapshot.remove("screenVerdict");
            if !expected["screenVerdict"].is_null() {
                snapshot.insert("screenVerdict".into(), expected["screenVerdict"].clone());
            }
            assert_eq!(judged.rows, rows, "{context}");
            assert_eq!(judged.wakes, !expected["wake"].is_null(), "{context}");
            let counted = expected["sequence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|name| name == "admission-counted");
            assert_eq!(judged.counted, counted, "{context}");
        }
    }
    // Every owned vector has its held outcome and others; most of the vectors are owned.
    assert_eq!(held, owned);
    assert!(
        compared > owned && owned * 2 > vectors().len(),
        "{owned} {compared}"
    );
}

/// The policy's cost, marketing and billable (admission.ts charges): bulk evidence is charged as marketing.
#[test]
fn bulk_evidence_is_charged_as_marketing() {
    for row in fixture("refusals.json")["bulkEvidence"].as_array().unwrap() {
        let send = send::owned(row["body"].as_str().unwrap().as_bytes(), None).unwrap();
        assert_eq!(
            send.billable(),
            row["cost"].as_u64().unwrap() as usize,
            "{row}"
        );
        let marketing = if send.is_bulk() { send.billable() } else { 0 };
        assert_eq!(
            marketing,
            row["marketing"].as_u64().unwrap() as usize,
            "{row}"
        );
    }
}

/// A Hosted replay's stored receipt, and nothing else: with a screen, passed or skipped, or without.
#[test]
fn a_stored_receipt_is_replayed_with_its_screen_and_fresh_warnings() {
    let body = r#"{"from":"a@example.com","to":"noreply@acme.com","subject":"s","text":"t"}"#;
    let send = send::owned(body.as_bytes(), Some("k")).unwrap();
    let warnings = r#","warnings":[{"email":"noreply@acme.com","risk":"role","suggestion":null}]}"#;
    for (stored, expected) in [
        (
            json!({ "id": "email_1", "status": "queued", "simulated": false }),
            Some(r#"{"id":"email_1","status":"queued","simulated":false"#),
        ),
        (
            json!({ "screen": { "status": "passed" }, "simulated": false, "status": "queued", "id": "email_1" }),
            Some(
                r#"{"id":"email_1","status":"queued","simulated":false,"screen":{"status":"passed"}"#,
            ),
        ),
        (
            json!({ "id": "email_1", "status": "queued", "simulated": true, "screen": { "status": "skipped" } }),
            Some(
                r#"{"id":"email_1","status":"queued","simulated":true,"screen":{"status":"skipped"}"#,
            ),
        ),
        (json!({ "id": "email_1", "status": "queued" }), None),
        (
            json!({ "id": "email_1", "status": "queued", "simulated": false, "screen": { "status": "held" } }),
            None,
        ),
        (
            json!({ "id": "email_1", "status": "queued", "simulated": false, "screen": "passed" }),
            None,
        ),
        (
            json!({ "id": "email_1", "status": "queued", "simulated": false, "screen": { "status": "passed", "x": 1 } }),
            None,
        ),
        (
            json!({ "id": "email_1", "status": "queued", "simulated": false, "scheduledAt": "x", "screen": { "status": "passed" } }),
            None,
        ),
        (json!("email_1"), None),
    ] {
        let expected = expected.map(|receipt| format!("{receipt}{warnings}"));
        assert_eq!(send.replayed_hosted(&stored), expected, "{stored}");
    }
}

/// A record's columns are the insert statement's, all of them.
#[test]
fn a_call_record_has_the_insert_statements_columns() {
    let call = Call {
        workspace: "ws_1",
        email_id: "email_1",
        region: "",
    };
    let row = call_row(&record(&call, 0, 1, false));
    let sql = include_str!("../../fixtures/hosted/statements/screen-calls-insert.sql");
    let columns = sql
        .split_once("jsonb_to_recordset($1::jsonb) AS x(")
        .unwrap()
        .1
        .split_once(')')
        .unwrap()
        .0;
    let mut named: Vec<&str> = columns
        .split(',')
        .map(|column| column.split_whitespace().next().unwrap())
        .collect();
    named.sort_unstable();
    let keys: Vec<&str> = row
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, named);
    assert_eq!(row["region"], Value::Null);
    assert_eq!(row["outcome"], "network");
    assert_eq!(row["phase"], "headers");
    assert_eq!(row["sample_rate"], 1.0);
}

/// Which approvals a key still works by: every role with every set of permissions (manifest recordedGrant).
#[test]
fn an_approval_lets_its_key_work_as_typescript_has_it() {
    let table = fixture("manifest.json")["recordedGrant"]["rolePermissions"].clone();
    let table = table.as_array().unwrap();
    assert!(!table.is_empty());
    for row in table {
        let approval = |workspace: &str| Approval {
            workspace: workspace.into(),
            role: row["role"].as_str().unwrap().into(),
            permissions: serde_json::from_value(row["approval"].clone()).unwrap(),
        };
        assert_eq!(
            manages(&approval("ws_1"), "ws_1"),
            row["apiKeyWorks"],
            "{row}"
        );
        assert!(!manages(&approval("ws_2"), "ws_1"), "{row}");
    }
}
