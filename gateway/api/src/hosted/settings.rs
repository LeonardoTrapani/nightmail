//! NIGHTMAIL_RS_SENDS=hosted-screened: the environment this server must share with the TypeScript deployment it stands in
//! front of, and the policy parameter TypeScript's admission renders from it (api/src/sending/admission.ts policy).
//!
//! A positive grammar again: a setting that takes part and is not in the one form rendered here exactly stops the start,
//! named. Constants (the limits, the caps, the platform host patterns, the billing rate) come from the generated file.

use std::collections::BTreeSet;
use std::ffi::OsString;

use serde_json::{Map, Value};

use crate::classify::{self, Loaded};
use crate::config::Invalid;
use std::net::IpAddr;
use tokio_postgres::config::Host;

/// The value of NIGHTMAIL_RS_SENDS.
pub(crate) const MODE: &str = "hosted-screened";
const SENDS: &str = "NIGHTMAIL_RS_SENDS";

/// api/scripts/rust-hosted-fixtures.ts's policy for the production vars: the constants, and every setting's name.
const POLICY_FILE: &str = include_str!("../../fixtures/hosted/policy-prod.json");

/// How each key of the generated policy is kept true here. A key TypeScript adds stops the start (and fails a test)
/// until it is named.
pub(crate) const KEYS: [(&str, &str); 15] = [
    (
        "builtin",
        "NIGHTMAIL_BUILTIN_DOMAIN (null without it) and NIGHTMAIL_BUILTIN_SEND_SCOPE, the scope's limits from limits.builtin",
    ),
    ("caps", "a code constant"),
    ("emailUc", "a code constant"),
    (
        "headroom",
        "DISPATCH_DAILY_HEADROOM_PERCENT, refused when present",
    ),
    ("limits", "a code constant"),
    ("locks", "none for the precheck, take for the admission"),
    ("multiTenant", "true: MULTI_TENANT must be"),
    (
        "platform",
        "PUBLIC_URL's host; the owner with regional sending; the patterns are code constants",
    ),
    ("platformWorkspace", "NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE"),
    ("readiness", "null: MULTI_TENANT is true"),
    ("regional", "NIGHTMAIL_REGIONAL_SENDING"),
    (
        "requireDmarc",
        "NIGHTMAIL_REQUIRE_DMARC_FOR_BULK, ENABLE_LIVE_SES (true) without it",
    ),
    ("simulated", "false: live, with AWS credentials"),
    ("stage", "\"send\""),
    (
        "trustedPool",
        "NIGHTMAIL_TRUSTED_POOL with regional sending",
    ),
];

/// Every setting the generated file names, that this module decides by: read and rendered, or required. Those it lists
/// as unset by the production vars are refused when present.
pub(crate) const DECIDED: [&str; 12] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "ENABLE_LIVE_SES",
    "MULTI_TENANT",
    "NIGHTMAIL_BUILTIN_DOMAIN",
    "NIGHTMAIL_BUILTIN_SEND_SCOPE",
    "NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE",
    "NIGHTMAIL_REGIONAL_SENDING",
    "NIGHTMAIL_REQUIRE_DMARC_FOR_BULK",
    "NIGHTMAIL_TRUSTED_POOL",
    "PREVIOUS_PUBLIC_URLS",
    "PUBLIC_URL",
];
/// Named by the file only for a policy key that is constant here: readiness is null on a multi-tenant installation.
pub(crate) const IGNORED: [&str; 1] = ["SES_FEEDBACK_URL"];
/// The Hosted screen's earlier names (brand.ts legacySettingPrefixes): TypeScript reads them, this does not.
const LEGACY_SCREEN: [&str; 2] = ["BANE_HOSTED_SCREEN", "MX_HOSTED_SCREEN"];

/// The platform AWS accounts of the Hosted installations (api/wrangler.prod.jsonc and wrangler.dev.jsonc
/// NIGHTMAIL_PLATFORM_AWS_ACCOUNT; a test compares): a lab build never starts with one.
pub(crate) const HOSTED_ACCOUNTS: [&str; 2] = ["009882681002", "905840579680"];
const ACCOUNT: &str = "NIGHTMAIL_PLATFORM_AWS_ACCOUNT";

/// Where nothing is screened here: JEV_MESSAGE_LIMIT_BYTES's default (limits.ts SEND_LIMITS.screen.messageBytes).
const MESSAGE_LIMIT: usize = 65_536;

/// What the mode is started with.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// The constant part of the policy parameter.
    pub(super) policy: Map<String, Value>,
    /// The built-in domains' parent, lower-cased.
    pub(super) builtin_domain: Option<String>,
    pub(super) trusted_pool: bool,
    /// The most screened bytes per message.
    pub(super) limit_bytes: usize,
    /// PUBLIC_URL's origin.
    pub(super) public_url: String,
    /// NIGHTMAIL_BUILTIN_SEND_SCOPE=members.
    pub(super) members_only: bool,
    /// OPERATOR_SLACK_WEBHOOK_URL is set ([webhook]): a daily limit also queues the operators' card. Its value is not kept.
    pub(super) operator_card: bool,
    /// The policy's caps.firstWeek and headroom, as the operators' card reads the allowance with them.
    pub(super) first_week: i32,
    pub(super) headroom: i32,
}

impl Settings {
    /// Nothing unless NIGHTMAIL_RS_SENDS is this mode's.
    pub(crate) fn load(
        env: &impl Fn(&str) -> Option<OsString>,
        database: Option<&tokio_postgres::Config>,
    ) -> Result<Option<Self>, Invalid> {
        Self::load_as(env, database, classify::LAB_BUILD)
    }

    /// The same in a build that is a lab's or not.
    pub(super) fn load_as(
        env: &impl Fn(&str) -> Option<OsString>,
        database: Option<&tokio_postgres::Config>,
        lab_build: bool,
    ) -> Result<Option<Self>, Invalid> {
        if env(SENDS).is_none_or(|value| value != MODE) {
            return Ok(None);
        }
        let file: Value = serde_json::from_str(POLICY_FILE).map_err(|_| Invalid(SENDS))?;
        let names = Names::of(&file).ok_or(Invalid(SENDS))?;
        let Some(database) = database else {
            return Err(Invalid(SENDS));
        };
        if !names.known() {
            return Err(Invalid(SENDS));
        }
        let Some(mut policy) = file["policy"].as_object().cloned() else {
            return Err(Invalid(SENDS));
        };
        let refused = names.unset.iter().map(String::as_str).chain(LEGACY_SCREEN);
        for name in refused {
            if env(name).is_some() {
                return Err(named(name));
            }
        }
        for name in ["MULTI_TENANT", "ENABLE_LIVE_SES"] {
            if !flag(env, name)?.unwrap_or(false) {
                return Err(Invalid(name));
            }
        }
        // Off, TypeScript takes another path for every send (front-door.ts mayScreenAtAccept).
        if flag(env, "NIGHTMAIL_HOSTED_SCREEN")? == Some(false) {
            return Err(Invalid("NIGHTMAIL_HOSTED_SCREEN"));
        }
        // core/ses.ts isSimulatedSes: without them TypeScript simulates, and screens nothing.
        for name in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] {
            if env(name).is_none_or(|value| value.is_empty()) {
                return Err(Invalid(name));
            }
        }
        let public = required(env, "PUBLIC_URL")?;
        let public = Origin::parse(&public).ok_or(Invalid("PUBLIC_URL"))?;
        let mut previous = Vec::new();
        for entry in text(env, "PREVIOUS_PUBLIC_URLS")?
            .unwrap_or_default()
            .split(',')
        {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let origin = Origin::parse(entry)
                .filter(|origin| origin.https && origin.url != public.url)
                .ok_or(Invalid("PREVIOUS_PUBLIC_URLS"))?;
            previous.push(origin);
        }
        if lab_build {
            lab(env, &public, &previous, database)?;
        }
        let workspace = text(env, "NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE")?
            .filter(|workspace| !workspace.is_empty());
        if workspace.as_deref().is_some_and(|id| !workspace_id(id)) {
            return Err(Invalid("NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE"));
        }
        let regional = flag(env, "NIGHTMAIL_REGIONAL_SENDING")?.unwrap_or(false);
        let trusted_pool = flag(env, "NIGHTMAIL_TRUSTED_POOL")?.unwrap_or(false) && regional;
        let dmarc = flag(env, "NIGHTMAIL_REQUIRE_DMARC_FOR_BULK")?.unwrap_or(true);
        let members_only = match text(env, "NIGHTMAIL_BUILTIN_SEND_SCOPE")?.as_deref() {
            None | Some("anyone") => false,
            Some("members") => true,
            Some(_) => return Err(Invalid("NIGHTMAIL_BUILTIN_SEND_SCOPE")),
        };
        let builtin_domain =
            text(env, "NIGHTMAIL_BUILTIN_DOMAIN")?.filter(|domain| !domain.is_empty());
        if let Some(domain) = &builtin_domain {
            // One TypeScript would fold, or turn off because it overlaps the installation's own hosts, is not started with.
            let overlaps = |host: &str| {
                let under =
                    |a: &str, b: &str| a.strip_suffix(b).is_some_and(|rest| rest.ends_with('.'));
                host == domain || under(host, domain) || under(domain, host)
            };
            let hosts = previous.iter().chain([&public]);
            if !domain_name(domain) || hosts.map(|origin| origin.host.as_str()).any(overlaps) {
                return Err(Invalid("NIGHTMAIL_BUILTIN_DOMAIN"));
            }
        }
        // Invalid as TypeScript finds it; one Rust does not read only passes every send through (Hosted::start).
        let limit_bytes = match classify::load(env)? {
            Loaded::Rust(classifier) => classifier.limit_bytes(),
            Loaded::NotRusts(_) => MESSAGE_LIMIT,
        };

        let owner = workspace.clone().filter(|_| regional);
        policy.insert(
            "builtin".into(),
            match &builtin_domain {
                Some(_) => {
                    let scope = if members_only { "members" } else { "anyone" };
                    let limits = file["policy"]["limits"]["builtin"][scope]
                        .as_object()
                        .ok_or(Invalid(SENDS))?;
                    let mut builtin = limits.clone();
                    builtin.insert("scope".into(), scope.into());
                    builtin.into()
                }
                None => Value::Null,
            },
        );
        let platform = policy
            .get_mut("platform")
            .and_then(Value::as_object_mut)
            .ok_or(Invalid(SENDS))?;
        platform.insert("host".into(), public.host.as_str().into());
        platform.insert("owner".into(), owner.into());
        policy.insert("platformWorkspace".into(), workspace.into());
        policy.insert("regional".into(), regional.into());
        policy.insert("requireDmarc".into(), dmarc.into());
        policy.insert("trustedPool".into(), trusted_pool.into());
        let constant = [
            ("multiTenant", Value::Bool(true)),
            ("simulated", Value::Bool(false)),
            ("readiness", Value::Null),
            ("stage", "send".into()),
        ];
        if constant
            .iter()
            .any(|(key, value)| policy.get(*key) != Some(value))
        {
            return Err(Invalid(SENDS));
        }
        let operator_card = webhook(env)?;
        let whole = |value: &Value| value.as_i64().and_then(|n| i32::try_from(n).ok());
        let first_week = whole(&file["policy"]["caps"]["firstWeek"]).ok_or(Invalid(SENDS))?;
        let headroom = whole(&file["policy"]["headroom"]).ok_or(Invalid(SENDS))?;
        Ok(Some(Self {
            policy,
            first_week,
            headroom,
            builtin_domain,
            trusted_pool,
            limit_bytes,
            public_url: public.url,
            members_only,
            operator_card,
        }))
    }
}

/// Whether OPERATOR_SLACK_WEBHOOK_URL turns the operators' card on. Empty is unset. TypeScript (config.ts
/// operatorAlerts) turns the card off for a value that is not a URL under https://hooks.slack.com/ of at most 2,048
/// characters, and trims and parses what it takes; only the form it certainly takes as it is does here: that prefix and
/// visible ASCII (every such value passes its check). Any other does not start, so the two never differ on it.
fn webhook(env: &impl Fn(&str) -> Option<OsString>) -> Result<bool, Invalid> {
    const NAME: &str = "OPERATOR_SLACK_WEBHOOK_URL";
    let Some(url) = text(env, NAME)?.filter(|url| !url.is_empty()) else {
        return Ok(false);
    };
    let plain = url.starts_with("https://hooks.slack.com/")
        && url.len() <= 2048
        && url.bytes().all(|b| b.is_ascii_graphic());
    if plain { Ok(true) } else { Err(Invalid(NAME)) }
}

/// A lab build's own rule: it starts only where nothing can be a deployment's. Its public URLs and its database are this
/// machine's, and its platform account is named and not a Hosted installation's. Nothing in TypeScript's configuration
/// says which stage it is, so each fact is required rather than its opposite looked for.
fn lab(
    env: &impl Fn(&str) -> Option<OsString>,
    public: &Origin,
    previous: &[Origin],
    database: &tokio_postgres::Config,
) -> Result<(), Invalid> {
    if !public.local {
        return Err(Invalid("PUBLIC_URL"));
    }
    if !previous.iter().all(|origin| origin.local) {
        return Err(Invalid("PREVIOUS_PUBLIC_URLS"));
    }
    let loopback = |host: &Host| match host {
        Host::Tcp(name) => {
            name == "localhost" || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }
        #[cfg(unix)]
        Host::Unix(_) => false,
    };
    let hosts = database.get_hosts();
    if hosts.is_empty()
        || !hosts.iter().all(loopback)
        || !database.get_hostaddrs().iter().all(IpAddr::is_loopback)
    {
        return Err(Invalid("DATABASE_URL"));
    }
    let account = required(env, ACCOUNT)?;
    let digits = account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
    if !digits || HOSTED_ACCOUNTS.contains(&account.as_str()) {
        return Err(Invalid(ACCOUNT));
    }
    Ok(())
}

/// The generated file's setting names, over every policy key.
struct Names {
    keys: Vec<String>,
    set: BTreeSet<String>,
    unset: BTreeSet<String>,
}

impl Names {
    fn of(file: &Value) -> Option<Self> {
        let mut names = Self {
            keys: file.get("policy")?.as_object()?.keys().cloned().collect(),
            set: BTreeSet::new(),
            unset: BTreeSet::new(),
        };
        for source in file.get("sources")?.as_object()?.values() {
            let Some(vars) = source.get("vars").and_then(Value::as_object) else {
                continue;
            };
            names.set.extend(vars.keys().cloned());
            for (kind, into) in [("secrets", &mut names.set), ("unset", &mut names.unset)] {
                for name in source.get(kind)?.as_array()? {
                    into.insert(name.as_str()?.to_owned());
                }
            }
        }
        // Set for one key, unset for another: never; read as set.
        names.unset = names.unset.difference(&names.set).cloned().collect();
        Some(names)
    }

    /// Whether this module decides every key and every setting.
    fn known(&self) -> bool {
        self.keys
            .iter()
            .all(|key| KEYS.iter().any(|(known, _)| known == key))
            && self
                .set
                .iter()
                .all(|name| DECIDED.iter().chain(&IGNORED).any(|known| known == name))
    }
}

/// An origin in the one form the URL parser leaves as it is: https://host or, on this machine, http://localhost or
/// http://127.0.0.1; a port other than the scheme's; at most a closing slash.
struct Origin {
    url: String,
    host: String,
    https: bool,
    /// localhost or 127.0.0.1.
    local: bool,
}

impl Origin {
    fn parse(text: &str) -> Option<Self> {
        let text = text.strip_suffix('/').unwrap_or(text);
        let (https, rest) = match text.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix("http://")?),
        };
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        };
        let plain_port = port.is_none_or(|port| {
            let default = if https { 443 } else { 80 };
            !port.starts_with('0')
                && port.bytes().all(|b| b.is_ascii_digit())
                && port
                    .parse::<u16>()
                    .is_ok_and(|number| number != 0 && number != default)
        });
        let local = matches!(host, "localhost" | "127.0.0.1");
        ((https && domain_name(host) || local) && plain_port).then(|| Self {
            url: text.to_owned(),
            host: host.to_owned(),
            https,
            local,
        })
    }
}

/// NIGHTMAIL_BUILTIN_DOMAIN's pattern (config.ts), lower case, without punycode: ([a-z0-9](...)?\.)+[a-z]{2,63}.
fn domain_name(name: &str) -> bool {
    let mut labels = name.split('.');
    let Some(top) = labels.next_back() else {
        return false;
    };
    let mut inner = 0;
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
            && !label.starts_with("xn--")
    };
    name.len() <= 200
        && labels.all(|text| {
            inner += 1;
            label(text)
        })
        && inner >= 1
        && (2..=63).contains(&top.len())
        && top.bytes().all(|b| b.is_ascii_lowercase())
}

/// ^ws_[0-9a-f]{32}$
fn workspace_id(id: &str) -> bool {
    id.strip_prefix("ws_").is_some_and(|rest| {
        rest.len() == 32
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn text(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<Option<String>, Invalid> {
    env(name)
        .map(|value| value.into_string().map_err(|_| Invalid(name)))
        .transpose()
}

fn required(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<String, Invalid> {
    text(env, name)?.ok_or(Invalid(name))
}

/// z.enum(['true','false']): any other value, empty included, stops TypeScript too.
fn flag(
    env: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<Option<bool>, Invalid> {
    match text(env, name)?.as_deref() {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(_) => Err(Invalid(name)),
    }
}

/// A variable the generated file names. Once per process, on the way out.
fn named(name: &str) -> Invalid {
    Invalid(Box::leak(name.to_owned().into_boxed_str()))
}
