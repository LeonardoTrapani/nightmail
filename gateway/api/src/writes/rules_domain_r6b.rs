//! R6b `w3`: rules written from recipes, and domain verification (3 operations).
//!
//! - `createRuleFromRecipe` (`POST /v1/rules/recipes`) and `updateRuleFromRecipe`
//!   (`PUT /v1/rules/scripts/{key}/recipe`): api/src/rituals/routes.ts `apply`, `placeRecipe` and `freeKey` over
//!   api/src/ritual-schema.ts `buildRecipe`, saved by `writes::rules::save_with_extra` as `edit` and `save` save it.
//!   The rule's compiled form is api/src/rituals/engine.ts `compileRitual` of the script the recipe writes: a recipe
//!   writes a small part of what a rule may say, and that part is parsed and compiled here as acorn and the
//!   compiler do, so its lines, spans and call sites are the ones TypeScript stores.
//! - `verifyDomain` (`POST /v1/domains/{id}/verify`), hosted: api/src/domains/hosted.ts `verifyHostedDomain` (the
//!   domain's background verification and its receiving hosts' follow-up are queued, and its stored status read as
//!   `getDomain` reads it), then api/src/domains/routes.ts `checked` over record-check.ts `checkSetup`: what public
//!   DNS shows now for each pending sending and MAIL FROM record, and where the zone is hosted (public-dns.ts,
//!   registry.ts `placementRoot` over `psl_snapshot.json`). No transaction is open while DNS is asked. A self-hosted
//!   domain is left to TypeScript, which reads its SES identity and observes its DMARC (`domainReadiness`), and so
//!   is a workspace with link hosts of its own, whose custom hostname `checkLinkHost` asks Cloudflare about.
//!
//! What only TypeScript can answer is left to it before the key is charged: by the installation or the body
//! (`prepare` returns nothing), or by what the database holds (`rules::GATE_SAVED`, `rules::GATE_DELETE`,
//! `GATE_VERIFY`). The body leaves a recipe to
//! TypeScript when its script is one the compiler refuses whatever the workspace holds: a credential or webhook URL
//! in a field, more senders than a condition nests, or an endpoint named `constructor` or `prototype`.
//!
//! Every statement is scoped to the key's workspace and registered with the `write_w3f_` prefix.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use tokio::sync::OnceCell;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::Read;
use crate::outbound::{self, DohRecord, DohResponse};
use crate::reads;
use crate::reads::audience_campaigns::js_number;
use crate::reads::domains_campaigns::read_hosted_domain_json;
use crate::respond::{CONFIGURATION_WRITE, Failure};
use crate::writes::rules::{
    self, Binding, Config, Ir, IrMeta, Kind, Omen, Param, RecipeRef, Ritual, Site,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, RulesDomainR6bTarget, WriteOk, authenticate_gated,
    begin_tx, finish_write, is_routing_key, js_len, js_trim, lock_mailbox_lane, record_audit,
    value_has_nul,
};

// ---------- statements ----------

/// routes.ts `targetRows`: the addresses that are, or whose inbox is, one of `$2` (a JSON array of targets).
static TARGET_ROWS: Statement = Statement::write(
    "write_w3f_target_rows",
    &[Type::TEXT, Type::TEXT],
    "SELECT address, mailbox_id, kind FROM mailbox_addresses WHERE workspace_id = $1 \
     AND (address IN (SELECT jsonb_array_elements_text($2::jsonb)) \
     OR mailbox_id IN (SELECT jsonb_array_elements_text($2::jsonb)))",
);

/// Every statement owned by `writes::rules_domain_r6b` (prefix `write_w3f_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &TARGET_ROWS,
        &GATE_VERIFY,
        &HOSTED_TARGET,
        &FOLLOW_MX,
        &SETUP_CHECK,
    ]
}

// ---------- the request ----------

/// What a recipe write asks for (routes.ts createRuleFromRecipe and updateRuleFromRecipe's bodies).
#[derive(Debug)]
pub(crate) struct Written {
    /// The recipe's ID. createRuleFromRecipe always names one.
    recipe: Option<String>,
    /// The recipe's fields as written, in the order the body lists them.
    params: Vec<(String, Param)>,
    /// Where the rule runs. createRuleFromRecipe always says.
    addresses: Option<Vec<String>>,
    /// createRuleFromRecipe's key for the rule, when it gives one.
    key: Option<String>,
    enabled: Option<bool>,
    if_match: Option<String>,
}

/// Prepared `rules_domain_r6b` write command.
#[derive(Debug)]
pub(crate) enum Command {
    /// The domain's ID.
    VerifyDomain(String),
    CreateRuleFromRecipe(Box<Written>),
    UpdateRuleFromRecipe {
        key: String,
        written: Box<Written>,
    },
}

impl Command {
    /// What a recipe write asks for.
    fn written(&self) -> Option<&Written> {
        match self {
            Self::VerifyDomain(_) => None,
            Self::CreateRuleFromRecipe(written) | Self::UpdateRuleFromRecipe { written, .. } => {
                Some(written)
            }
        }
    }
}

/// The names of an object's members in the order they are written; a repeated name keeps its first place, as in
/// `JSON.parse`.
#[derive(Default)]
struct MemberNames(Vec<String>);

impl<'de> Deserialize<'de> for MemberNames {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Names;
        impl<'de> Visitor<'de> for Names {
            type Value = MemberNames;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<MemberNames, A::Error> {
                let mut names: Vec<String> = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                Ok(MemberNames(names))
            }
        }
        deserializer.deserialize_map(Names)
    }
}

/// The order a body lists its `params` in.
#[derive(Deserialize)]
struct ParamOrder {
    #[serde(default)]
    params: MemberNames,
}

/// Every field a recipe has, with the name `buildRecipe` refuses it by. A field of any other name is refused by
/// that name, which is TypeScript's to write.
const PARAM_FIELDS: [(&str, &str); 10] = [
    ("channel", "params.channel"),
    ("to", "params.to"),
    ("app", "params.app"),
    ("senders", "params.senders"),
    ("meaning", "params.meaning"),
    ("label", "params.label"),
    ("test", "params.test"),
    ("value", "params.value"),
    ("then", "params.then"),
    ("otherwise", "params.otherwise"),
];

fn param_field(name: &str) -> Option<&'static str> {
    PARAM_FIELDS
        .iter()
        .find(|(field, _)| *field == name)
        .map(|(_, at)| *at)
}

/// The fields that name an endpoint, which the script calls as `endpoints.<name>`.
const ENDPOINT_PARAMS: [&str; 5] = ["channel", "to", "app", "then", "otherwise"];

/// The most senders a condition holds before the compiler refuses its nesting (engine.ts `depth > 64`): each
/// `||` nests the ones before it, under the rule's block, its `if` and the comparison's own three levels.
const SENDERS_NESTED_MAX: usize = NESTING_MAX - 4;

/// `z.string().max(max)`, ASCII as `writes::rules` reads a request.
fn ascii_text(value: &Value, max: usize) -> Option<&str> {
    value
        .as_str()
        .filter(|text| text.is_ascii() && text.len() <= max)
}

/// Whether a field's text could put what engine.ts `compileRitual` takes for a credential or webhook URL into the
/// script: its pattern without the word boundary, so nothing it matches is missed.
fn may_carry_credential(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    [
        "hooks.slack.com/services/",
        "discord.com/api/webhooks/",
        "ghp_",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "sk_live_",
    ]
    .iter()
    .any(|token| lowered.contains(token))
}

/// `pipeline.ts recipeRef`'s params as a request writes them, when the script they make is this server's to
/// compile.
fn params_of(raw: &Value, order: &[String]) -> Option<Vec<(String, Param)>> {
    let given = raw.as_object()?;
    let mut params: Vec<(String, Param)> = Vec::with_capacity(order.len());
    for name in order {
        param_field(name)?;
        let raw = given.get(name)?;
        let param = match raw {
            Value::String(_) => Param::Text(ascii_text(raw, 500)?.to_owned()),
            Value::Array(items) if items.len() <= 100 => Param::List(
                items
                    .iter()
                    .map(|item| ascii_text(item, 254).map(str::to_owned))
                    .collect::<Option<Vec<String>>>()?,
            ),
            _ => return None,
        };
        let texts: Vec<&str> = match &param {
            Param::Text(text) => vec![text.as_str()],
            Param::List(items) => items.iter().map(String::as_str).collect(),
        };
        if texts.iter().any(|text| may_carry_credential(text)) {
            return None;
        }
        if ENDPOINT_PARAMS.contains(&name.as_str())
            && texts.iter().any(|text| reserved(&lower(js_trim(text))))
        {
            return None;
        }
        if name == "senders" && entries_of(Some(&param), true).len() > SENDERS_NESTED_MAX {
            return None;
        }
        params.push((name.clone(), param));
    }
    (params.len() == given.len()).then_some(params)
}

/// A recipe write's body, when it is one its schema accepts as this server reads it.
fn written(body: &[u8], create: bool, if_match: Option<&str>) -> Option<Written> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let fields = value.as_object()?;
    if value_has_nul(&value) {
        return None;
    }
    let names: &[&str] = if create {
        &["recipe", "params", "addresses", "key", "enabled"]
    } else {
        &["recipe", "params", "addresses", "enabled"]
    };
    if !fields.keys().all(|name| names.contains(&name.as_str())) {
        return None;
    }
    let recipe = match fields.get("recipe") {
        None => None,
        Some(raw) => Some(ascii_text(raw, 40)?.to_owned()),
    };
    let addresses = match fields.get("addresses") {
        None => None,
        Some(raw) => {
            let items = raw.as_array()?;
            if !(1..=10).contains(&items.len()) {
                return None;
            }
            Some(
                items
                    .iter()
                    .map(|item| {
                        ascii_text(item, 254)
                            .filter(|address| !address.is_empty())
                            .map(str::to_owned)
                    })
                    .collect::<Option<Vec<String>>>()?,
            )
        }
    };
    if create && (recipe.is_none() || addresses.is_none()) {
        return None;
    }
    let key = match fields.get("key") {
        None => None,
        Some(raw) => Some(raw.as_str().filter(|key| is_routing_key(key))?.to_owned()),
    };
    let enabled = match fields.get("enabled") {
        None => None,
        Some(raw) => Some(raw.as_bool()?),
    };
    let params = match fields.get("params") {
        None => Vec::new(),
        Some(raw) => {
            let order: ParamOrder = serde_json::from_slice(body).ok()?;
            params_of(raw, &order.params.0)?
        }
    };
    Some(Written {
        recipe,
        params,
        addresses,
        key,
        enabled,
        if_match: if_match.map(str::to_owned),
    })
}

/// Parses and validates the request body before auth/budget charge.
pub(crate) fn prepare(
    target: RulesDomainR6bTarget,
    body: &[u8],
    if_match: Option<&str>,
    settings: &Owned,
) -> Option<Command> {
    match target {
        RulesDomainR6bTarget::VerifyDomain(id) => {
            verifies_here(settings).then_some(Command::VerifyDomain(id))
        }
        RulesDomainR6bTarget::CreateRuleFromRecipe => Some(Command::CreateRuleFromRecipe(
            Box::new(written(body, true, if_match)?),
        )),
        RulesDomainR6bTarget::UpdateRuleFromRecipe(key) => Some(Command::UpdateRuleFromRecipe {
            key,
            written: Box::new(written(body, false, if_match)?),
        }),
    }
}

// ---------- recipes (api/src/ritual-schema.ts ritualRecipes, buildRecipe) ----------

/// `ritual-schema.ts RecipeFieldType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldType {
    Slack,
    Discord,
    Chat,
    Forward,
    Webhook,
    Meaning,
    Label,
    Senders,
    Test,
    Words,
    Destination,
}

/// `ritual-schema.ts RecipeField`: what `buildRecipe` reads of one, and its label in lowercase.
struct Field {
    name: &'static str,
    at: &'static str,
    kind: FieldType,
    label: &'static str,
    optional: bool,
}

const fn field(
    name: &'static str,
    at: &'static str,
    kind: FieldType,
    label: &'static str,
) -> Field {
    Field {
        name,
        at,
        kind,
        label,
        optional: false,
    }
}

const fn optional(
    name: &'static str,
    at: &'static str,
    kind: FieldType,
    label: &'static str,
) -> Field {
    Field {
        name,
        at,
        kind,
        label,
        optional: true,
    }
}

/// `ritual-schema.ts RitualRecipe`: what a write reads of one.
struct Recipe {
    id: &'static str,
    name: &'static str,
    /// Where its attachment goes on an address: keep-out recipes, then allow-lists, then the rest.
    stage: u8,
    /// Whether it asks the AI about each email.
    decisions: bool,
    fields: &'static [Field],
}

const MEANING: Field = field(
    "meaning",
    "params.meaning",
    FieldType::Meaning,
    "looks like",
);
const SENDERS: Field = field("senders", "params.senders", FieldType::Senders, "senders");
const THEN: Field = field("then", "params.then", FieldType::Destination, "send to");

/// `ritual-schema.ts ritualRecipes`, the two-way rules included.
static RECIPES: [Recipe; 12] = [
    Recipe {
        id: "slack",
        name: "Post to Slack",
        stage: 2,
        decisions: false,
        fields: &[field(
            "channel",
            "params.channel",
            FieldType::Slack,
            "slack channel",
        )],
    },
    Recipe {
        id: "discord",
        name: "Post to Discord",
        stage: 2,
        decisions: false,
        fields: &[field(
            "channel",
            "params.channel",
            FieldType::Discord,
            "discord channel",
        )],
    },
    Recipe {
        id: "forward",
        name: "Forward",
        stage: 2,
        decisions: false,
        fields: &[field("to", "params.to", FieldType::Forward, "forward to")],
    },
    Recipe {
        id: "webhook",
        name: "Send to your app",
        stage: 2,
        decisions: false,
        fields: &[field("app", "params.app", FieldType::Webhook, "webhook")],
    },
    Recipe {
        id: "junk-newsletters",
        name: "Junk newsletters",
        stage: 0,
        decisions: false,
        fields: &[],
    },
    Recipe {
        id: "block-senders",
        name: "Block senders",
        stage: 0,
        decisions: false,
        fields: &[SENDERS],
    },
    Recipe {
        id: "allow-senders",
        name: "Always let VIPs in",
        stage: 1,
        decisions: false,
        fields: &[SENDERS],
    },
    Recipe {
        id: "junk-failed-dmarc",
        name: "Junk failed DMARC",
        stage: 0,
        decisions: false,
        fields: &[],
    },
    Recipe {
        id: "label-by-meaning",
        name: "Label by meaning",
        stage: 2,
        decisions: true,
        fields: &[
            MEANING,
            field("label", "params.label", FieldType::Label, "label"),
        ],
    },
    Recipe {
        id: "alert-by-meaning",
        name: "Alert by meaning",
        stage: 2,
        decisions: true,
        fields: &[
            MEANING,
            field(
                "channel",
                "params.channel",
                FieldType::Chat,
                "slack or discord channel",
            ),
        ],
    },
    Recipe {
        id: "split",
        name: "Send mail two ways",
        stage: 2,
        decisions: false,
        fields: &[
            field("test", "params.test", FieldType::Test, "if"),
            optional("value", "params.value", FieldType::Words, "mentions"),
            THEN,
            optional(
                "otherwise",
                "params.otherwise",
                FieldType::Destination,
                "otherwise",
            ),
        ],
    },
    Recipe {
        id: "split-by-meaning",
        name: "Send mail two ways by meaning",
        stage: 2,
        decisions: true,
        fields: &[
            MEANING,
            THEN,
            field(
                "otherwise",
                "params.otherwise",
                FieldType::Destination,
                "otherwise",
            ),
        ],
    },
];

/// `ritual-schema.ts splitTests`.
const SPLIT_TESTS: [&str; 5] = ["always", "from", "subject", "text", "attachment"];

/// `String.prototype.toLowerCase`.
fn lower(text: &str) -> String {
    if text.is_ascii() {
        text.to_ascii_lowercase()
    } else {
        text.to_lowercase()
    }
}

/// What JavaScript's `\s` matches: Unicode White_Space but U+0085, and U+FEFF.
fn js_space(character: char) -> bool {
    (character.is_whitespace() && character != '\u{0085}') || character == '\u{feff}'
}

/// `ritual-schema.ts SENDER_ENTRY`: an address, or `@domain`.
fn sender_entry(entry: &str) -> bool {
    let Some((local, domain)) = entry.split_once('@') else {
        return false;
    };
    let local_fits = js_len(local) <= 64
        && !local
            .chars()
            .any(|character| js_space(character) || matches!(character, '"' | '\\'));
    if !local_fits {
        return false;
    }
    let mut labels: Vec<&str> = domain.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    let edge = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !labels.is_empty()
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_lowercase())
        && labels.iter().all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().copied().is_some_and(edge)
                && bytes.last().copied().is_some_and(edge)
                && bytes.iter().all(|byte| edge(*byte) || *byte == b'-')
        })
}

/// `buildRecipe`'s entries of a `senders` or `words` field: trimmed, lowercased, without repeats.
fn entries_of(raw: Option<&Param>, senders: bool) -> Vec<String> {
    let parts: Vec<&str> = match raw {
        Some(Param::List(items)) => items.iter().map(String::as_str).collect(),
        Some(Param::Text(text)) if senders => text
            .split(|character: char| js_space(character) || matches!(character, ',' | ';'))
            .collect(),
        Some(Param::Text(text)) => text.split([',', ';', '\n']).collect(),
        None => Vec::new(),
    };
    let mut entries: Vec<String> = Vec::new();
    for part in parts {
        let entry = lower(js_trim(part));
        if !entry.is_empty() && !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    entries
}

/// `buildRecipe`'s meaning: one space between words, no closing punctuation, and a capital only where it is an
/// acronym.
fn meaning_of(value: &str) -> String {
    let mut spaced = String::with_capacity(value.len());
    let mut in_space = false;
    for character in value.chars() {
        if js_space(character) {
            if !in_space {
                spaced.push(' ');
            }
            in_space = true;
        } else {
            spaced.push(character);
            in_space = false;
        }
    }
    let ended = spaced.trim_end_matches(['.', '?', '!']);
    let mut characters = ended.chars();
    match (characters.next(), characters.next()) {
        (Some(first), Some(second))
            if first.is_ascii_uppercase() && (second.is_ascii_lowercase() || js_space(second)) =>
        {
            let mut out = String::with_capacity(ended.len());
            out.push(first.to_ascii_lowercase());
            out.push(second);
            out.push_str(characters.as_str());
            out
        }
        _ => ended.to_owned(),
    }
}

fn invalid_recipe(at: &'static str, message: impl Into<String>) -> Failure {
    rules::refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "INVALID_RECIPE",
        message,
        Some(at),
    )
}

const NO_SENDER: &str = "Add at least one address or @domain.";

/// `buildRecipe`'s refusal of a recipe `rules::build_recipe` did not build: the first field it refuses, in the
/// recipe's order, and why (`routes.ts apply`'s 422).
fn recipe_refusal(id: &str, params: &[(String, Param)], kinds: &HashMap<String, Kind>) -> Failure {
    let Some(recipe) = RECIPES.iter().find(|recipe| recipe.id == id) else {
        return rules::refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "UNKNOWN_RECIPE",
            format!("No recipe {id}. listRuleRecipes lists them."),
            Some("recipe"),
        );
    };
    let extra = params
        .iter()
        .map(|(name, _)| name.as_str())
        .find(|name| !recipe.fields.iter().any(|field| field.name == *name));
    if let Some(extra) = extra {
        return match param_field(extra) {
            Some(at) => invalid_recipe(at, format!("{} has no field {extra}.", recipe.name)),
            None => Failure::internal(),
        };
    }
    let given = |name: &str| {
        params
            .iter()
            .find(|(member, _)| member.as_str() == name)
            .map(|(_, value)| value)
    };
    let test = match given("test") {
        Some(Param::Text(test)) => lower(js_trim(test)),
        _ => String::new(),
    };
    for field in recipe.fields {
        let raw = given(field.name);
        let at = field.at;
        match field.kind {
            FieldType::Test => {
                if !SPLIT_TESTS.contains(&test.as_str()) {
                    return invalid_recipe(
                        at,
                        "Choose what to check: always, from, subject, text, attachment.",
                    );
                }
            }
            FieldType::Words => {
                if test == "always" || test == "attachment" {
                    let filled = match raw {
                        None => false,
                        Some(Param::List(items)) => !items.is_empty(),
                        Some(Param::Text(words)) => !js_trim(words).is_empty(),
                    };
                    if filled {
                        return invalid_recipe(
                            at,
                            if test == "always" {
                                "Sending everything one way takes no words."
                            } else {
                                "Has an attachment takes no words."
                            },
                        );
                    }
                    continue;
                }
                let senders = test == "from";
                let entries = entries_of(raw, senders);
                if entries.is_empty() {
                    return invalid_recipe(
                        at,
                        if senders {
                            NO_SENDER
                        } else {
                            "Add at least one word to look for."
                        },
                    );
                }
                if entries.len() > 20 {
                    return invalid_recipe(at, "List at most 20.");
                }
                if senders {
                    if let Some(bad) = entries.iter().find(|entry| !sender_entry(entry)) {
                        return invalid_recipe(at, format!("{bad} isn’t an address or @domain."));
                    }
                } else if entries.iter().any(|entry| js_len(entry) > 80) {
                    return invalid_recipe(at, "Keep each word or phrase under 80 characters.");
                }
            }
            FieldType::Destination => {
                let value = match raw {
                    Some(Param::Text(value)) => lower(js_trim(value)),
                    _ => String::new(),
                };
                if field.optional && test == "always" {
                    if !value.is_empty() {
                        return invalid_recipe(at, "Sending everything one way has no otherwise.");
                    }
                    continue;
                }
                if value.is_empty() {
                    return invalid_recipe(at, "Choose where it goes.");
                }
                if value == "store" || value == "drop" {
                    continue;
                }
                if let Some(key) = value.strip_prefix("inbox:") {
                    if !keyed_by(key, b"_-", 64) {
                        return invalid_recipe(
                            at,
                            "Name the inbox by its key, like inbox:support.",
                        );
                    }
                    continue;
                }
                if !is_routing_key(&value) || !kinds.contains_key(&value) {
                    return invalid_recipe(
                        at,
                        format!(
                            "No inbox key or endpoint named {value}. Use inbox:<key>, an endpoint name, store or drop."
                        ),
                    );
                }
            }
            FieldType::Senders => {
                let entries = entries_of(raw, true);
                if entries.is_empty() {
                    return invalid_recipe(at, NO_SENDER);
                }
                if entries.len() > 100 {
                    return invalid_recipe(at, "List at most 100 senders.");
                }
                if let Some(bad) = entries.iter().find(|entry| !sender_entry(entry)) {
                    return invalid_recipe(at, format!("{bad} isn’t an address or @domain."));
                }
            }
            FieldType::Label | FieldType::Meaning => {
                let value = match raw {
                    Some(Param::Text(value)) => js_trim(value),
                    _ => "",
                };
                if value.is_empty() {
                    return invalid_recipe(at, format!("Fill in {}.", field.label));
                }
                if field.kind == FieldType::Label {
                    if !keyed_by(&lower(value), b":_-", 64) {
                        return invalid_recipe(
                            at,
                            "Use letters, digits, :, - and _ (up to 64), like refund.",
                        );
                    }
                } else if !(3..=120).contains(&js_len(&meaning_of(value))) {
                    return invalid_recipe(
                        at,
                        "Describe it in 3 to 120 characters, like a refund request.",
                    );
                }
            }
            FieldType::Slack
            | FieldType::Discord
            | FieldType::Chat
            | FieldType::Forward
            | FieldType::Webhook => {
                let value = match raw {
                    Some(Param::Text(value)) => js_trim(value),
                    _ => "",
                };
                if value.is_empty() {
                    return invalid_recipe(at, format!("Fill in {}.", field.label));
                }
                let found = if is_routing_key(value) {
                    kinds.get(value).copied()
                } else {
                    None
                };
                // ritual-schema.ts ENDPOINT_FIELD: the types a field takes, and what it calls them.
                let (fits, noun) = match field.kind {
                    FieldType::Slack => (found == Some(Kind::Slack), "Slack endpoint"),
                    FieldType::Discord => (found == Some(Kind::Discord), "Discord endpoint"),
                    FieldType::Chat => (
                        matches!(found, Some(Kind::Slack | Kind::Discord)),
                        "Slack or Discord endpoint",
                    ),
                    FieldType::Forward => (found == Some(Kind::Forward), "forward"),
                    _ => (found == Some(Kind::Webhook), "webhook endpoint"),
                };
                if !fits {
                    return invalid_recipe(at, format!("No {noun} named {value}."));
                }
            }
        }
    }
    // `rules::build_recipe` refused what `buildRecipe` builds.
    Failure::internal()
}

// ---------- where a recipe runs (api/src/rituals/routes.ts) ----------

/// routes.ts `TargetRow`.
struct TargetRow {
    address: String,
    inbox: String,
    primary: bool,
}

/// routes.ts `targetRows`.
async fn target_rows(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    targets: &[&str],
) -> Result<Vec<TargetRow>, Failure> {
    let mut listed: Vec<&str> = Vec::with_capacity(targets.len());
    for target in targets.iter().copied() {
        if !listed.contains(&target) {
            listed.push(target);
        }
    }
    let listed = serde_json::to_string(&listed).map_err(|_| Failure::internal())?;
    let rows = tx
        .query(&TARGET_ROWS, &[&workspace, &listed])
        .await
        .map_err(rules::db_error)?;
    rows.iter()
        .map(|row| -> Result<TargetRow, Failure> {
            Ok(TargetRow {
                address: column(row, "address")?,
                inbox: column(row, "mailbox_id")?,
                primary: column::<String>(row, "kind")? == "primary",
            })
        })
        .collect()
}

/// routes.ts `targetAddresses`' `find`: the address a target names, or its inbox's primary address, or any of
/// its inbox's.
fn find_target<'a>(rows: &'a [TargetRow], target: &str) -> Option<&'a TargetRow> {
    rows.iter()
        .find(|row| row.address == target)
        .or_else(|| rows.iter().find(|row| row.inbox == target && row.primary))
        .or_else(|| rows.iter().find(|row| row.inbox == target))
}

/// routes.ts `targetAddresses`: the address each target names; an unknown target is refused.
async fn target_addresses(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    targets: &[String],
) -> Result<Vec<String>, Failure> {
    let listed: Vec<&str> = targets.iter().map(String::as_str).collect();
    let rows = target_rows(tx, workspace, &listed).await?;
    let mut named: Vec<String> = Vec::with_capacity(targets.len());
    for target in targets {
        match find_target(&rows, target) {
            Some(row) => named.push(row.address.clone()),
            None => {
                return Err(rules::unknown_target_field(tx, workspace, target, "addresses").await?);
            }
        }
    }
    Ok(named)
}

/// routes.ts `stageOf`: a recipe's stage, and 3 for a script.
fn stage_of(config: &Config, key: &str) -> u8 {
    let recipe = config
        .rituals
        .iter()
        .find(|ritual| ritual.key == key)
        .and_then(|ritual| ritual.recipe.as_ref());
    match recipe {
        Some(recipe) => RECIPES
            .iter()
            .find(|known| known.id == recipe.id)
            .map_or(2, |known| known.stage),
        None => 3,
    }
}

/// routes.ts `targetInboxes`: the inbox a target reaches, or the target itself.
fn reach<'a>(inbox: &HashMap<&'a str, &'a str>, target: &'a str) -> &'a str {
    inbox.get(target).copied().unwrap_or(target)
}

/// routes.ts `placeRecipe` for an API key, which no other owner's attachments hold back: `key` on each target it
/// isn't on yet, after the address's recipes of its stage and before any later stage or script. Attachments on
/// targets no longer listed are removed; the rest keep their place.
fn place_recipe(
    config: &Config,
    key: &str,
    targets: &[String],
    inbox: &HashMap<&str, &str>,
) -> Vec<Binding> {
    let stage = stage_of(config, key);
    let mut list: Vec<Binding> = config
        .attachments
        .iter()
        .filter(|binding| binding.ritual != key || targets.contains(&binding.target))
        .cloned()
        .collect();
    for target in targets {
        if list
            .iter()
            .any(|binding| binding.ritual == key && binding.target == *target)
        {
            continue;
        }
        let at = list.iter().position(|binding| {
            reach(inbox, &binding.target) == reach(inbox, target)
                && stage_of(config, &binding.ritual) > stage
        });
        let entry = Binding {
            ritual: key.to_owned(),
            target: target.clone(),
            next: true,
        };
        match at {
            Some(at) => list.insert(at, entry),
            None => list.push(entry),
        }
    }
    list
}

/// routes.ts `freeKey`: the first of `stem`, `stem-2`, `stem-3`… no rule has.
fn free_key(config: &Config, base: &str) -> String {
    let mut dashed = String::with_capacity(base.len());
    let mut gap = false;
    for character in lower(base).chars() {
        if character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-' {
            if gap {
                dashed.push('-');
                gap = false;
            }
            dashed.push(character);
        } else {
            gap = true;
        }
    }
    if gap {
        dashed.push('-');
    }
    let stem: String = dashed.trim_matches('-').chars().take(56).collect();
    let stem = if stem.is_empty() {
        String::from("rule")
    } else {
        stem
    };
    let mut number: u32 = 1;
    loop {
        let key = if number == 1 {
            stem.clone()
        } else {
            format!("{stem}-{number}")
        };
        if !config.rituals.iter().any(|ritual| ritual.key == key) {
            return key;
        }
        number = number.saturating_add(1);
    }
}

/// Whether `RitualConfig.parse` takes a rule a recipe wrote: its source and its fields within the schema's sizes.
fn rule_parses(source: &str, params: &[(String, Param)]) -> bool {
    js_len(source) <= 65_536
        && params.iter().all(|(_, param)| match param {
            Param::Text(text) => js_len(text) <= 500,
            Param::List(items) => {
                items.len() <= 100 && items.iter().all(|item| js_len(item) <= 254)
            }
        })
}

/// routes.ts `apply`: the recipe's rule written into the config (its source, its recipe, where it runs and, for
/// an AI recipe, the decision opt-in for the domains of those addresses), and the rule's compiled form.
async fn apply(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    config: Config,
    rule: &str,
    recipe: &str,
    written: &Written,
) -> Result<(Config, Ir), Failure> {
    let kinds = rules::endpoint_kinds(tx, workspace).await?;
    let Some(built) = rules::build_recipe(recipe, &written.params, &kinds) else {
        return Err(recipe_refusal(recipe, &written.params, &kinds));
    };
    let decisions = RECIPES
        .iter()
        .find(|known| known.id == recipe)
        .ok_or_else(Failure::internal)?
        .decisions;
    let prior = config.rituals.iter().find(|ritual| ritual.key == rule);
    let off = written
        .enabled
        .or_else(|| prior.and_then(|ritual| ritual.enabled))
        == Some(false);
    let replaces = prior.is_some();
    let ritual = Ritual {
        key: rule.to_owned(),
        source: built.source,
        recipe: Some(RecipeRef {
            id: recipe.to_owned(),
            params: built.params,
        }),
        enabled: off.then_some(false),
    };
    // A rule `RitualConfig` refuses is the handler's unexpected failure, as is a script the compiler refuses.
    let parses = ritual
        .recipe
        .as_ref()
        .is_some_and(|recipe| rule_parses(&ritual.source, &recipe.params));
    let ir = compile_recipe(&ritual.source);
    let mut next = config;
    if replaces {
        for existing in &mut next.rituals {
            if existing.key == rule {
                *existing = ritual.clone();
            }
        }
    } else {
        next.rituals.push(ritual);
    }
    let targets: Vec<String> = match &written.addresses {
        Some(addresses) => {
            let mut listed: Vec<String> = Vec::with_capacity(addresses.len());
            for address in addresses {
                if !listed.contains(address) {
                    listed.push(address.clone());
                }
            }
            listed
        }
        None => next
            .attachments
            .iter()
            .filter(|binding| binding.ritual == rule)
            .map(|binding| binding.target.clone())
            .collect(),
    };
    let named = if written.addresses.is_some() || decisions {
        target_addresses(tx, workspace, &targets).await?
    } else {
        Vec::new()
    };
    let mut hosts: Vec<String> = Vec::new();
    if decisions {
        for address in &named {
            // `a.split('@')[1]!.toLowerCase()`, which `RitualConfig` takes at 1 to 254 characters.
            let host = address
                .split('@')
                .nth(1)
                .map(lower)
                .filter(|host| (1..=254).contains(&js_len(host)))
                .ok_or_else(Failure::internal)?;
            hosts.push(host);
        }
    }
    let placed = {
        let mut reached: Vec<&str> = targets.iter().map(String::as_str).collect();
        reached.extend(
            next.attachments
                .iter()
                .map(|binding| binding.target.as_str()),
        );
        let rows = target_rows(tx, workspace, &reached).await?;
        let inbox: HashMap<&str, &str> = rows
            .iter()
            .map(|row| (row.address.as_str(), row.inbox.as_str()))
            .collect();
        place_recipe(&next, rule, &targets, &inbox)
    };
    next.attachments = placed;
    let mut domains: Vec<String> = Vec::with_capacity(next.evaluate_domains.len() + hosts.len());
    for domain in std::mem::take(&mut next.evaluate_domains)
        .into_iter()
        .chain(hosts)
    {
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    next.evaluate_domains = domains;
    if !parses
        || next.rituals.len() > 50
        || next.attachments.len() > 256
        || next.evaluate_domains.len() > 100
    {
        return Err(Failure::internal());
    }
    Ok((next, ir.ok_or_else(Failure::internal)?))
}

// ---------- the two writes ----------

/// routes.ts `edit` over createRuleFromRecipe's and updateRuleFromRecipe's change: a write's statements, all in
/// the transaction `run` commits or rolls back.
async fn edit(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    cmd: &Command,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    lock_mailbox_lane(tx, workspace, "address")
        .await
        .map_err(rules::db_error)?;
    let (version, saved) = rules::current(tx, workspace).await?;
    let written = cmd.written().ok_or_else(Failure::internal)?;
    rules::check_version(written.if_match.as_deref(), version)?;
    let config = rules::saved_config(saved.as_deref())?;
    let (rule, recipe) = match cmd {
        Command::CreateRuleFromRecipe(written) => {
            let recipe = written.recipe.clone().ok_or_else(Failure::internal)?;
            let rule = match &written.key {
                Some(named) => {
                    if config.rituals.iter().any(|ritual| ritual.key == *named) {
                        return Err(rules::refusal(
                            StatusCode::CONFLICT,
                            "RULE_EXISTS",
                            format!(
                                "A rule named {named} exists. Change it with updateRuleFromRecipe."
                            ),
                            Some("key"),
                        ));
                    }
                    named.clone()
                }
                // Named after the recipe and its first address: slack-support, slack-support-2.
                None => {
                    let first = written
                        .addresses
                        .as_deref()
                        .and_then(<[String]>::first)
                        .ok_or_else(Failure::internal)?;
                    let named =
                        target_addresses(tx, workspace, std::slice::from_ref(first)).await?;
                    let address = named.first().ok_or_else(Failure::internal)?;
                    let local = address.split('@').next().unwrap_or_default();
                    free_key(&config, &format!("{recipe}-{local}"))
                }
            };
            (rule, recipe)
        }
        Command::UpdateRuleFromRecipe { key: rule, written } => {
            let Some(prior) = config.rituals.iter().find(|ritual| ritual.key == *rule) else {
                return Err(rules::refusal(
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    "Rule not found.",
                    None,
                ));
            };
            let recipe = written
                .recipe
                .clone()
                .or_else(|| prior.recipe.as_ref().map(|recipe| recipe.id.clone()))
                .filter(|recipe| !recipe.is_empty());
            let Some(recipe) = recipe else {
                return Err(rules::refusal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "NOT_A_RECIPE",
                    format!(
                        "{rule} is a script. Pass recipe to rewrite it from one, or edit it with saveRule."
                    ),
                    Some("recipe"),
                ));
            };
            (rule.clone(), recipe)
        }
        Command::VerifyDomain(_) => return Err(Failure::internal()),
    };
    let (next, ir) = apply(tx, workspace, config, &rule, &recipe, written).await?;
    let saved =
        rules::save_with_extra(tx, key, next, version, HashMap::from([(rule.clone(), ir)])).await?;
    let created = matches!(cmd, Command::CreateRuleFromRecipe(_));
    let mut after = Map::new();
    after.insert("version".to_owned(), json!(saved.version));
    after.insert("key".to_owned(), json!(rule));
    if created {
        after.insert("recipe".to_owned(), json!(recipe));
    }
    let summary = json!({ "before": { "version": version }, "after": after });
    record_audit(
        tx,
        workspace,
        &key.id,
        meta,
        "ritual.recipe",
        Some("ritual"),
        Some(rule.as_str()),
        &summary,
    )
    .await
    .map_err(rules::db_error)?;
    let etag = format!("\"{}\"", saved.version);
    if created {
        let body = format!(
            "{{\"version\":{},\"config\":{},\"key\":{}}}",
            saved.version,
            rules::config_json(&saved.config, true)?,
            quoted(&rule)
        );
        Ok(WriteOk::json(body)
            .with_status(StatusCode::CREATED)
            .with_etag(etag))
    } else {
        Ok(WriteOk::json(rules::state_json(&saved)?).with_etag(etag))
    }
}

async fn run(
    db: &Database,
    key: &AuthenticatedKey,
    cmd: &Command,
    meta: &AuditMeta,
) -> Result<WriteOk, Failure> {
    auth::require_receiving_admin_write(&key.row)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    match edit(&mut tx, key, cmd, meta).await {
        Ok(answer) => {
            tx.commit().await?;
            conn.recycle();
            Ok(answer)
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            Err(failure)
        }
    }
}

/// Executes a prepared `rules_domain_r6b` write command.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    // The workspaces with link hosts of their own, when the installation lists them.
    let linked: Vec<String> = settings
        .link_hosts
        .as_ref()
        .and_then(|hosts| hosts.workspaces.clone())
        .unwrap_or_default();
    // What a write leaves to TypeScript by what the database holds is decided with the key, before it is charged:
    // every saved rule but the one rewritten must be one this server can save again, and a verified domain's
    // workspace has no link hosts of its own.
    let authenticated = match &cmd {
        Command::VerifyDomain(_) => {
            let gate: [&(dyn ToSql + Sync); 1] = [&linked];
            authenticate_gated(db, settings, key_hash, &GATE_VERIFY, &gate).await
        }
        Command::CreateRuleFromRecipe(_) => {
            authenticate_gated(db, settings, key_hash, &rules::GATE_SAVED, &[]).await
        }
        Command::UpdateRuleFromRecipe { key, .. } => {
            let gate: [&(dyn ToSql + Sync); 1] = [key];
            authenticate_gated(db, settings, key_hash, &rules::GATE_DELETE, &gate).await
        }
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = match &cmd {
        Command::VerifyDomain(id) => verify(db, settings, &key, id).await,
        Command::CreateRuleFromRecipe(_) | Command::UpdateRuleFromRecipe { .. } => {
            run(db, &key, &cmd, audit).await
        }
    };
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

// ---------- verifyDomain (api/src/domains/routes.ts verifyDomain, hosted.ts verifyHostedDomain) ----------

/// record-check.ts: what one check may take, how long an answer and a zone's host are kept, and how much is shown.
const DNS_BUDGET: Duration = Duration::from_secs(3);
const ANSWER_TTL: Duration = Duration::from_secs(30);
const HOST_TTL: Duration = Duration::from_secs(30 * 60);
const KEPT_MAX: usize = 500;
const SHOWN_VALUES: usize = 5;
const SHOWN_LENGTH: usize = 255;

/// verifyDomain's key: owned unless its workspace is one of `$4`, those with link hosts of their own
/// (link-domains.ts `ownLinkHosts`), whose custom hostname `checkLinkHost` asks Cloudflare about.
static GATE_VERIFY: Statement = crate::reads::read_statement_gated!(
    "write_w3f_gate_verify",
    crate::reads::auth_params!(Type::TEXT_ARRAY),
    "NOT (credential.workspace_id = ANY($4::text[]))",
    "SELECT true AS gated"
);

/// hosted.ts `hostedDomain` with `recheck: { mode: 'manual' }`: the domain `$2` on its ready connection, its claim
/// shared-locked, and its `domain.verify` check queued now (`recheckJob`) unless the claim expired, is the built-in
/// domain, is outside the key's domains (`$3`, a JSON array) or is bound to another platform account than `$4`.
static HOSTED_TARGET: Statement = Statement::write(
    "write_w3f_hosted_target",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH target AS (\
     SELECT d.id, d.name, dc.token, pc.kind, pc.aws_account_id, domain_claim_expired(dc) AS expired, \
     coalesce(dc.identity ? 'builtin', false) AS builtin \
     FROM operation_domains d \
     JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id \
     JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id \
     AND b.region = d.region \
     JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id \
     AND pc.region = b.region AND pc.state = 'ready' \
     WHERE d.workspace_id = $1::text AND d.id = $2::text FOR SHARE OF dc), \
     queued AS (\
     INSERT INTO jobs(id, type, workspace_id, payload) \
     SELECT 'domain.verify:' || r.token, 'domain.verify', $1::text, \
     jsonb_build_object('domainId', r.id, 'token', r.token) \
     FROM (SELECT id, token FROM target WHERE NOT expired AND NOT builtin \
     AND (jsonb_array_length($3::jsonb) = 0 OR EXISTS (\
     SELECT 1 FROM jsonb_array_elements_text($3::jsonb) p(parent) \
     WHERE right('.' || name, length(parent) + 1) = '.' || lower(parent))) \
     AND ($4::text IS NULL OR kind <> 'shared' OR aws_account_id IS NULL OR aws_account_id = $4::text)) r \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', available_at = now(), lease_until = NULL, \
     last_error = NULL, payload = excluded.payload || CASE WHEN jobs.status = 'pending' \
     THEN jsonb_strip_nulls(jsonb_build_object('deniedSince', jobs.payload->'deniedSince', \
     'deniedRestart', jobs.payload->'deniedRestart')) ELSE '{}'::jsonb END, \
     created_at = clock_timestamp() WHERE jobs.status <> 'running' RETURNING id) \
     SELECT target.name, target.kind::text AS kind, target.aws_account_id::text AS aws_account_id FROM target",
);

/// hosted.ts `followMxJob` for the domain `$2`'s claim: its `domain.mx` check, now. A run under way is left to
/// finish.
static FOLLOW_MX: Statement = Statement::write(
    "write_w3f_follow_mx",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, type, workspace_id, payload) \
     SELECT 'domain.mx:' || r.token, 'domain.mx', $1::text, \
     jsonb_build_object('domainId', r.id, 'token', r.token, 'follow', 0) FROM (\
     SELECT d.id, dc.token FROM operation_domains d \
     JOIN domain_claims dc ON dc.workspace_id = d.workspace_id AND dc.name = d.name \
     WHERE d.workspace_id = $1::text AND d.id = $2::text) r \
     ON CONFLICT (id) DO UPDATE SET status = 'pending', available_at = now(), attempts = 0, \
     payload = excluded.payload, lease_until = NULL, last_error = NULL, created_at = now() \
     WHERE jobs.status <> 'running' RETURNING id",
);

/// routes.ts `checked`: a pending domain the background check follows keeps what this check saw (`$3`).
static SETUP_CHECK: Statement = Statement::write(
    "write_w3f_setup_check",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE domain_claims SET setup_check = $3::jsonb WHERE workspace_id = $1 AND name = $2 \
     AND sending_state = 'pending' AND setup_check IS NOT NULL",
);

/// What `prepare` leaves to TypeScript by the installation alone: a self-hosted domain (its SES identity is read
/// and its DMARC observed there), an installation without a resolver, and one whose every workspace has link hosts
/// of its own.
fn verifies_here(settings: &Owned) -> bool {
    settings.multi_tenant
        && settings.doh_url.is_some()
        && settings
            .link_hosts
            .as_ref()
            .is_none_or(|hosts| hosts.workspaces.is_some())
}

// ----- a report as it is written -----

/// JSON whose objects keep their members in the order they are written: the report is answered as TypeScript
/// answers it, with what the check adds where assignment puts it.
#[derive(Clone, Debug, PartialEq)]
enum Tree {
    Leaf(Value),
    List(Vec<Tree>),
    Object(Vec<(String, Tree)>),
}

impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Tree;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON")
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::Bool(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::from(value)))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::from(value)))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::from(value)))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::String(value.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::String(value)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Tree, E> {
                Ok(Tree::Leaf(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Tree, A::Error> {
                let mut list = Vec::new();
                while let Some(item) = items.next_element()? {
                    list.push(item);
                }
                Ok(Tree::List(list))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Tree, A::Error> {
                let mut object = Vec::new();
                while let Some(member) = members.next_entry::<String, Tree>()? {
                    object.push(member);
                }
                Ok(Tree::Object(object))
            }
        }
        deserializer.deserialize_any(Reader)
    }
}

impl Tree {
    fn text(value: &str) -> Self {
        Self::Leaf(Value::String(value.to_owned()))
    }

    fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(member, _)| member == name)
                .map(|(_, value)| value),
            Self::Leaf(_) | Self::List(_) => None,
        }
    }

    fn string(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            Self::Leaf(Value::String(text)) => Some(text),
            Self::Leaf(_) | Self::List(_) | Self::Object(_) => None,
        }
    }

    /// Assignment: a member there is keeps its place, a new one goes last.
    fn set(&mut self, name: &str, value: Self) {
        let Self::Object(members) = self else {
            return;
        };
        match members.iter_mut().find(|(member, _)| member == name) {
            Some((_, slot)) => *slot = value,
            None => members.push((name.to_owned(), value)),
        }
    }

    fn write(&self, out: &mut String) -> Result<(), Failure> {
        let quoted = |value: &Value| serde_json::to_string(value).map_err(|_| Failure::internal());
        match self {
            Self::Leaf(value) => out.push_str(&quoted(value)?),
            Self::List(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write(out)?;
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (index, (name, value)) in members.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&quoted(&Value::String(name.clone()))?);
                    out.push(':');
                    value.write(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }

    fn value(&self) -> Value {
        match self {
            Self::Leaf(value) => value.clone(),
            Self::List(items) => Value::Array(items.iter().map(Self::value).collect()),
            Self::Object(members) => Value::Object(
                members
                    .iter()
                    .map(|(name, value)| (name.clone(), value.value()))
                    .collect::<Map<String, Value>>(),
            ),
        }
    }
}

// ----- public DNS (api/src/domains/public-dns.ts) -----

/// public-dns.ts `fqdn`.
fn fqdn(name: &str) -> String {
    let lower = name.to_lowercase();
    match lower.strip_suffix('.') {
        Some(stripped) => stripped.to_owned(),
        None => lower,
    }
}

/// public-dns.ts `txtText`: a TXT record's quoted strings unescaped and joined, or the data as given when it has
/// none.
fn txt_text(data: &str) -> String {
    let line_end = |character: char| matches!(character, '\n' | '\r' | '\u{2028}' | '\u{2029}');
    let characters: Vec<char> = data.chars().collect();
    let (mut joined, mut any, mut at) = (String::new(), false, 0);
    while let Some(&character) = characters.get(at) {
        at += 1;
        if character != '"' {
            continue;
        }
        // One string: anything but a quote or a backslash, or a backslash and what it escapes, to the next quote.
        let (mut part, mut end) = (String::new(), at);
        let closed = loop {
            match characters.get(end) {
                Some('"') => break true,
                Some('\\') => match characters.get(end + 1) {
                    Some(&escaped) if !line_end(escaped) => {
                        part.push(escaped);
                        end += 2;
                    }
                    Some(_) | None => break false,
                },
                Some(&plain) => {
                    part.push(plain);
                    end += 1;
                }
                None => break false,
            }
        };
        if closed {
            joined.push_str(&part);
            any = true;
            at = end + 1;
        }
    }
    if any { joined } else { data.to_owned() }
}

/// The DoH resolvers a check asks (public-dns.ts `dohQuery`), until its budget ends.
struct Resolver {
    primary: String,
    fallback: Option<String>,
    until: Instant,
}

impl Resolver {
    fn new(settings: &Owned) -> Option<Self> {
        Some(Self {
            primary: settings.doh_url.clone()?,
            fallback: settings.doh_fallback_url.clone(),
            until: Instant::now() + DNS_BUDGET,
        })
    }

    /// A complete answer (found or NXDOMAIN) from the first resolver that gives one; nothing when neither does.
    async fn ask(&self, name: &str, rtype: &str) -> Option<DohResponse> {
        for endpoint in std::iter::once(&self.primary).chain(self.fallback.as_ref()) {
            let left = self.until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if let Ok(found) = outbound::doh_query(endpoint, name, rtype, left).await
                && !found.truncated
                && matches!(found.status, 0 | 3)
            {
                return Some(found);
            }
        }
        None
    }
}

/// public-dns.ts `dns`'s answer.
struct Looked {
    status: i32,
    authority: Vec<DohRecord>,
    values: Vec<String>,
}

/// public-dns.ts `dns`: the records of type `code` at `name`, or at the name the answer's CNAMEs lead it to.
fn followed(answer: &[DohRecord], name: &str, code: u16) -> Option<Vec<String>> {
    let mut seen: Vec<String> = Vec::new();
    let mut at = name.to_owned();
    loop {
        if seen.contains(&at) || seen.len() > 12 {
            return None;
        }
        seen.push(at.clone());
        let here: Vec<&DohRecord> = answer
            .iter()
            .filter(|record| fqdn(&record.name) == at)
            .collect();
        match here.iter().find(|record| record.rtype == 5) {
            Some(alias) => at = fqdn(&alias.data),
            None => {
                return Some(
                    here.iter()
                        .filter(|record| record.rtype == code)
                        .map(|record| record.data.clone())
                        .collect(),
                );
            }
        }
    }
}

async fn lookup(resolver: &Resolver, name: &str, rtype: &str, code: u16) -> Option<Looked> {
    let found = resolver.ask(name, rtype).await?;
    let values = followed(&found.answer, name, code)?;
    Some(Looked {
        status: found.status,
        authority: found.authority,
        values,
    })
}

/// public-dns.ts `cname`: the CNAME published at `name` itself, not followed.
async fn published_cname(resolver: &Resolver, name: &str) -> Option<Option<String>> {
    let found = resolver.ask(name, "CNAME").await?;
    let at = fqdn(name);
    Some(
        found
            .answer
            .iter()
            .find(|record| record.rtype == 5 && fqdn(&record.name) == at)
            .map(|record| record.data.clone()),
    )
}

// ----- what public DNS shows for a record (api/src/domains/record-check.ts) -----

/// A JavaScript `Map` that keeps what was set last and drops what was set first.
struct Kept<T> {
    next: u64,
    entries: BTreeMap<String, (u64, std::time::Instant, T)>,
}

impl<T: Clone> Kept<T> {
    const fn new() -> Self {
        Self {
            next: 0,
            entries: BTreeMap::new(),
        }
    }

    fn fresh(&self, key: &str, ttl: Duration) -> Option<T> {
        self.entries
            .get(key)
            .filter(|(_, at, _)| at.elapsed() < ttl)
            .map(|(_, _, value)| value.clone())
    }

    fn keep(&mut self, key: String, at: std::time::Instant, value: T) {
        let order = self.next;
        self.next = self.next.wrapping_add(1);
        self.entries.insert(key, (order, at, value));
        while self.entries.len() > KEPT_MAX {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (order, _, _))| *order)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => self.entries.remove(&key),
                None => break,
            };
        }
    }
}

/// record-check.ts `cache` and `hostCache`: plain answers, never held while anything is awaited.
static ANSWERS: Mutex<Kept<Vec<String>>> = Mutex::new(Kept::new());
static ZONES: Mutex<Kept<Zone>> = Mutex::new(Kept::new());

fn kept<T>(cache: &Mutex<Kept<T>>) -> MutexGuard<'_, Kept<T>> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a lookup asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Cname,
    Txt,
    Mx,
    A,
}

impl Asked {
    /// A record's type, as a domain's report names it.
    fn of(kind: &str) -> Option<Self> {
        match kind {
            "CNAME" => Some(Self::Cname),
            "TXT" => Some(Self::Txt),
            "MX" => Some(Self::Mx),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Cname => "CNAME",
            Self::Txt => "TXT",
            Self::Mx => "MX",
            Self::A => "A",
        }
    }
}

/// record-check.ts `answer`: what DNS answers for a name, kept for 30 seconds. Nothing when no resolver answered.
async fn answer(resolver: &Resolver, name: &str, asked: Asked) -> Option<Vec<String>> {
    let key = format!("{} {}", asked.name(), fqdn(name));
    let now = std::time::Instant::now();
    let hit = kept(&ANSWERS).fresh(&key, ANSWER_TTL);
    if let Some(values) = hit {
        return Some(values);
    }
    let plain = |data: &String| {
        let trimmed = js_trim(data);
        trimmed.strip_suffix('.').unwrap_or(trimmed).to_lowercase()
    };
    let values: Vec<String> = match asked {
        Asked::Cname => published_cname(resolver, name)
            .await?
            .filter(|target| !target.is_empty())
            .map(|target| fqdn(&target))
            .into_iter()
            .collect(),
        Asked::Txt => {
            let found = lookup(resolver, name, "TXT", 16).await?;
            found.values.iter().map(|data| txt_text(data)).collect()
        }
        Asked::Mx => lookup(resolver, name, "MX", 15)
            .await?
            .values
            .iter()
            .map(plain)
            .collect(),
        Asked::A => lookup(resolver, name, "A", 1)
            .await?
            .values
            .iter()
            .map(plain)
            .collect(),
    };
    kept(&ANSWERS).keep(key, now, values.clone());
    Some(values)
}

/// `text.split(/\s+/)`.
fn split_spaces(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut gap) = (0, false);
    for (at, character) in text.char_indices() {
        if js_space(character) {
            if !gap {
                parts.push(text.get(start..at).unwrap_or_default());
                gap = true;
            }
            start = at + character.len_utf8();
        } else {
            gap = false;
        }
    }
    parts.push(text.get(start..).unwrap_or_default());
    parts
}

/// record-check.ts `mxHost`: the host an MX answer names, after its preference.
fn mx_host(data: &str) -> String {
    fqdn(
        split_spaces(js_trim(data))
            .last()
            .copied()
            .unwrap_or_default(),
    )
}

/// `/^v=spf1(?:\s|$)/i`.
fn is_spf(text: &str) -> bool {
    text.get(..6)
        .is_some_and(|head| head.eq_ignore_ascii_case("v=spf1"))
        && text
            .get(6..)
            .and_then(|rest| rest.chars().next())
            .is_none_or(js_space)
}

/// record-check.ts `spfIncludesAmazonSes`: the SPF record passes mail Amazon SES sends.
fn spf_includes_amazon_ses(record: &str) -> bool {
    split_spaces(record).iter().skip(1).any(|term| {
        term.eq_ignore_ascii_case("include:amazonses.com")
            || term.eq_ignore_ascii_case("+include:amazonses.com")
    })
}

/// `text.slice(0, units)`, never ending inside a character.
fn utf16_prefix(text: &str, units: usize) -> &str {
    let mut taken = 0;
    for (at, character) in text.char_indices() {
        taken += character.len_utf16();
        if taken > units {
            return text.get(..at).unwrap_or_default();
        }
    }
    text
}

/// One of a domain's DNS records, as its report lists it.
#[derive(Clone, Debug)]
struct Record {
    name: String,
    kind: String,
    value: String,
    purpose: String,
    status: String,
}

/// record-check.ts `PublicDns`, but for when it was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PublicDns {
    state: &'static str,
    values: Vec<String>,
    wildcard: Option<String>,
    /// Whose parking host answers, and what it points to.
    parking: Option<(&'static str, String)>,
}

impl PublicDns {
    fn seen(state: &'static str, values: Vec<String>) -> Self {
        Self {
            state,
            values,
            wildcard: None,
            parking: None,
        }
    }

    fn node(&self, checked_at: &str) -> Tree {
        let mut members = vec![
            ("state".to_owned(), Tree::text(self.state)),
            (
                "values".to_owned(),
                Tree::List(self.values.iter().map(|value| Tree::text(value)).collect()),
            ),
            ("checkedAt".to_owned(), Tree::text(checked_at)),
        ];
        if let Some(wildcard) = &self.wildcard {
            members.push(("wildcard".to_owned(), Tree::text(wildcard)));
        }
        if let Some((owner, target)) = &self.parking {
            members.push((
                "parking".to_owned(),
                Tree::Object(vec![
                    ("owner".to_owned(), Tree::text(owner)),
                    ("target".to_owned(), Tree::text(target)),
                ]),
            ));
        }
        Tree::Object(members)
    }
}

/// record-check.ts `compare`: whether what DNS answers is what the record asks for.
fn compare(record: &Record, values: &[String]) -> PublicDns {
    let txt = record.kind == "TXT";
    // An SPF record that includes amazonses.com does what this one asks; two SPF records are none that counts.
    let spf = txt && record.value.starts_with("v=spf1");
    let relevant: Vec<&String> = values
        .iter()
        .filter(|value| !spf || is_spf(value))
        .collect();
    let matches = |value: &str| {
        if txt {
            value == record.value || (spf && spf_includes_amazon_ses(value))
        } else if record.kind == "MX" {
            mx_host(value) == fqdn(&record.value)
        } else {
            fqdn(value) == fqdn(&record.value)
        }
    };
    let found = if spf {
        relevant.len() == 1 && relevant.first().is_some_and(|value| matches(value))
    } else {
        relevant.iter().any(|value| matches(value))
    };
    if found {
        PublicDns::seen("found", Vec::new())
    } else if relevant.is_empty() {
        PublicDns::seen("missing", Vec::new())
    } else {
        let shown = relevant
            .iter()
            .take(SHOWN_VALUES)
            .map(|value| utf16_prefix(value, SHOWN_LENGTH).to_owned())
            .collect();
        PublicDns::seen("wrong_value", shown)
    }
}

/// record-check.ts `DnsHost`: where a domain's DNS is hosted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsHost {
    name: &'static str,
    zone: String,
    url: Option<String>,
}

/// record-check.ts `DnsZone`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Zone {
    host: Option<DnsHost>,
    no_dns: bool,
}

/// How a provider's DNS page for a zone is linked.
enum Link {
    None,
    Fixed(&'static str),
    /// The zone between the two.
    Zone(&'static str, &'static str),
}

/// record-check.ts `PROVIDERS`: a provider whose nameservers are theirs alone. `ends`: how each one's name ends;
/// Route 53's are numbered (`awsdns`).
struct Provider {
    name: &'static str,
    ends: &'static [&'static str],
    link: Link,
}

const ROUTE_53: &str = "Route 53";

const PROVIDERS: [Provider; 16] = [
    Provider {
        name: "Cloudflare",
        ends: &[".ns.cloudflare.com"],
        link: Link::Zone("https://dash.cloudflare.com/?to=/:account/", "/dns/records"),
    },
    Provider {
        name: "Vercel",
        ends: &[".vercel-dns.com"],
        link: Link::Fixed("https://vercel.com/dashboard/domains"),
    },
    Provider {
        name: ROUTE_53,
        ends: &[".com", ".net", ".org", ".co.uk"],
        link: Link::Fixed("https://console.aws.amazon.com/route53/v2/hostedzones"),
    },
    Provider {
        name: "GoDaddy",
        ends: &[".domaincontrol.com"],
        link: Link::Zone(
            "https://dcc.godaddy.com/control/portfolio/",
            "/settings?tab=dns",
        ),
    },
    Provider {
        name: "Namecheap",
        ends: &[".registrar-servers.com"],
        link: Link::Zone(
            "https://ap.www.namecheap.com/Domains/DomainControlPanel/",
            "/advancedns",
        ),
    },
    Provider {
        name: "DigitalOcean",
        ends: &[".digitalocean.com"],
        link: Link::Zone("https://cloud.digitalocean.com/networking/domains/", ""),
    },
    Provider {
        name: "IONOS",
        ends: &[".ui-dns.com", ".ui-dns.de", ".ui-dns.org", ".ui-dns.biz"],
        link: Link::None,
    },
    Provider {
        name: "Porkbun",
        ends: &[".porkbun.com"],
        link: Link::None,
    },
    Provider {
        name: "Hover",
        ends: &[".hover.com"],
        link: Link::None,
    },
    Provider {
        name: "Gandi",
        ends: &[".gandi.net"],
        link: Link::None,
    },
    Provider {
        name: "OVHcloud",
        ends: &[".ovh.net"],
        link: Link::None,
    },
    Provider {
        name: "Hetzner",
        ends: &[".hetzner.com", ".hetzner.de"],
        link: Link::None,
    },
    Provider {
        name: "Azure DNS",
        ends: &[
            ".azure-dns.com",
            ".azure-dns.net",
            ".azure-dns.org",
            ".azure-dns.info",
        ],
        link: Link::None,
    },
    Provider {
        name: "DNSimple",
        ends: &[".dnsimple.com"],
        link: Link::None,
    },
    Provider {
        name: "DreamHost",
        ends: &[".dreamhost.com"],
        link: Link::None,
    },
    Provider {
        name: "Name.com",
        ends: &[".name.com"],
        link: Link::None,
    },
];

impl Provider {
    fn serves(&self, server: &str) -> bool {
        self.ends.iter().any(|end| {
            server.strip_suffix(end).is_some_and(|stem| {
                if self.name != ROUTE_53 {
                    return true;
                }
                // `\.awsdns-\d+\.(?:com|net|org|co\.uk)$`
                let named = stem.trim_end_matches(|digit: char| digit.is_ascii_digit());
                named.len() < stem.len() && named.ends_with(".awsdns-")
            })
        })
    }

    fn host(&self, zone: &str) -> DnsHost {
        DnsHost {
            name: self.name,
            zone: zone.to_owned(),
            url: match self.link {
                Link::None => None,
                Link::Fixed(url) => Some(url.to_owned()),
                Link::Zone(before, after) => Some(format!("{before}{zone}{after}")),
            },
        }
    }
}

/// The provider every one of a zone's nameservers is of.
fn provider_of(servers: &[String], zone: &str) -> Option<DnsHost> {
    PROVIDERS
        .iter()
        .find(|provider| {
            !servers.is_empty() && servers.iter().all(|server| provider.serves(server))
        })
        .map(|provider| provider.host(zone))
}

// ----- the public suffix list (api/src/domains/registry.ts) -----

/// api/src/standing/placement/registries.ts, as `psl_snapshot.json` carries it.
#[derive(Deserialize)]
struct Snapshot {
    #[serde(rename = "icannRules")]
    icann: String,
    #[serde(rename = "privateRules")]
    private: String,
    #[serde(rename = "rdapTopLevels")]
    top_levels: String,
}

/// registry.ts: hosts that do not register their suffix.
const UNLISTED_PLATFORMS: [&str; 5] = [
    "wordpress.com",
    "weebly.com",
    "myshopify.com",
    "tumblr.com",
    "squarespace.com",
];

struct Suffixes {
    icann: HashSet<String>,
    platform: HashSet<String>,
    top_levels: HashSet<String>,
}

/// registry.ts `placementRoot`'s answer, but for whether the suffix is a platform's.
#[derive(Debug, PartialEq, Eq)]
struct Placement {
    root: Option<String>,
    known: bool,
}

impl Suffixes {
    fn read(snapshot: &str) -> Option<Self> {
        let snapshot: Snapshot = serde_json::from_str(snapshot).ok()?;
        let rules = |text: &str| -> HashSet<String> {
            text.split_whitespace().map(str::to_owned).collect()
        };
        let icann = rules(&snapshot.icann);
        let mut platform = rules(&snapshot.private);
        platform.extend(UNLISTED_PLATFORMS.iter().map(|rule| (*rule).to_owned()));
        // The snapshot leaves one-label suffixes implicit: a top-level domain is one it names.
        let mut top_levels = rules(&snapshot.top_levels);
        top_levels.extend(
            icann
                .iter()
                .map(|rule| rule.rsplit('.').next().unwrap_or_default().to_owned()),
        );
        Some(Self {
            icann,
            platform,
            top_levels,
        })
    }

    /// registry.ts `placementRoot`: the longest public-suffix match, with exceptions and wildcards.
    fn root(&self, host: &str) -> Placement {
        let labels: Vec<&str> = host.split('.').collect();
        let (mut suffix, mut known) = (1, false);
        for at in 0..labels.len() {
            let name = labels.get(at..).unwrap_or_default().join(".");
            let wildcard = format!("*.{}", labels.get(at + 1..).unwrap_or_default().join("."));
            let (excepted, starred) = (format!("!{name}"), format!("*.{name}"));
            if self.platform.contains(&excepted) || self.icann.contains(&excepted) {
                (suffix, known) = (labels.len() - at - 1, true);
                break;
            }
            if self.platform.contains(&name)
                || self.platform.contains(&wildcard)
                || self.platform.contains(&starred)
                || self.icann.contains(&name)
                || self.icann.contains(&wildcard)
                || self.icann.contains(&starred)
            {
                (suffix, known) = (labels.len() - at, true);
                break;
            }
        }
        let root = (labels.len() > suffix).then(|| {
            labels
                .get(labels.len() - suffix - 1..)
                .unwrap_or_default()
                .join(".")
        });
        let top = labels.last().copied().unwrap_or_default();
        let two_letters = top.len() == 2 && top.bytes().all(|letter| letter.is_ascii_lowercase());
        Placement {
            root,
            known: known || two_letters || self.top_levels.contains(top),
        }
    }
}

/// The snapshot, read once. Nothing when it does not read: its caller then knows no root, as when TypeScript's
/// module does not load.
fn suffixes() -> Option<&'static Suffixes> {
    static SUFFIXES: OnceLock<Option<Suffixes>> = OnceLock::new();
    SUFFIXES
        .get_or_init(|| Suffixes::read(include_str!("psl_snapshot.json")))
        .as_ref()
}

/// `api/src/domains/registry.ts placementRoot(host).root` over `psl_snapshot.json`.
pub(crate) fn placement_root(host: &str) -> Option<String> {
    suffixes().and_then(|s| s.root(host).root)
}

/// record-check.ts `dnsZone`: the zone that answers for `name`, its provider, and whether nobody serves DNS for the
/// name's own registered domain. Nothing when no resolver answered: unknown, never no DNS.
async fn dns_zone(resolver: &Resolver, name: &str) -> Option<Zone> {
    let key = fqdn(name);
    let hit = kept(&ZONES).fresh(&key, HOST_TTL);
    if let Some(zone) = hit {
        return Some(zone);
    }
    let mut zone = key.clone();
    let mut served = lookup(resolver, &zone, "NS", 2).await?;
    let soa = if served.values.is_empty() {
        let named = served.authority.iter().find(|record| record.rtype == 6);
        fqdn(named.map_or("", |record| record.name.as_str()))
    } else {
        String::new()
    };
    if soa.contains('.') && key.ends_with(&format!(".{soa}")) {
        zone.clone_from(&soa);
        served = lookup(resolver, &zone, "NS", 2).await?;
    }
    let servers: Vec<String> = served.values.iter().map(|server| fqdn(server)).collect();
    let host = provider_of(&servers, &zone);
    let no_dns = if servers.is_empty() {
        served.status == 3 || !soa.is_empty()
    } else {
        // Served, but by a zone above the name's registered domain (a public suffix): nobody serves the domain.
        zone != key
            && suffixes()
                .map(|suffixes| suffixes.root(&key))
                .is_some_and(|placed| {
                    placed.known
                        && placed.root.is_some_and(|root| {
                            !root.is_empty() && root != zone && root.ends_with(&format!(".{zone}"))
                        })
                })
    };
    let found = Zone { host, no_dns };
    kept(&ZONES).keep(key, std::time::Instant::now(), found.clone());
    Some(found)
}

/// record-check.ts `PARKING`: whose parking or forwarding host a CNAME target or an address is.
fn parking_owner(value: &str) -> Option<&'static str> {
    let value = fqdn(value);
    let at = |host: &str| value == host || value.ends_with(&format!(".{host}"));
    if at("pixie.porkbun.com") || at("uixie.porkbun.com") {
        Some("Porkbun")
    } else if at("parkingpage.godaddy.com")
        || matches!(
            value.as_str(),
            "34.102.136.180" | "3.33.152.147" | "15.197.142.173"
        )
    {
        Some("GoDaddy")
    } else if at("parkingpage.namecheap.com") {
        Some("Namecheap")
    } else if at("ext-sq.squarespace.com")
        || at("ext-cust.squarespace.com")
        || matches!(
            value.as_str(),
            "198.185.159.144" | "198.185.159.145" | "198.49.23.144" | "198.49.23.145"
        )
    {
        Some("Squarespace")
    } else {
        None
    }
}

/// record-check.ts `CLOUDFLARE`: its proxy's published IPv4 ranges.
const CLOUDFLARE: [(u32, u32); 15] = [
    (0xADF5_3000, 20),
    (0x6715_F400, 22),
    (0x6716_C800, 22),
    (0x671F_0400, 22),
    (0x8D65_4000, 18),
    (0x6CA2_C000, 18),
    (0xBE5D_F000, 20),
    (0xBC72_6000, 20),
    (0xC5EA_F000, 22),
    (0xC629_8000, 17),
    (0xA29E_0000, 15),
    (0x6810_0000, 13),
    (0x6818_0000, 14),
    (0xAC40_0000, 13),
    (0x8300_4800, 22),
];

/// record-check.ts `ipv4`.
fn ipv4(address: &str) -> Option<u32> {
    let parts: Vec<&str> = address.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    parts.iter().try_fold(0u32, |sum, part| {
        let digits = !part.is_empty() && part.bytes().all(|digit| digit.is_ascii_digit());
        let part = part
            .parse::<u32>()
            .ok()
            .filter(|part| digits && *part <= 255)?;
        Some(sum * 256 + part)
    })
}

/// A proxied record answers with Cloudflare's addresses, never the CNAME behind it.
fn cloudflare_proxy(address: &str) -> bool {
    ipv4(address).is_some_and(|address| {
        CLOUDFLARE
            .iter()
            .any(|(base, bits)| address >> (32 - bits) == base >> (32 - bits))
    })
}

/// record-check.ts `sameSet`.
fn same_set(left: &[String], right: &[String]) -> bool {
    !left.is_empty() && left.len() == right.len() && left.iter().all(|value| right.contains(value))
}

/// What a random name beside a record's answers, asked once: nothing when no resolver answered.
type Sibling = Arc<OnceCell<Option<Vec<String>>>>;

/// What one check shares: its resolver and budget, and one random name per parent, asked once however many CNAMEs
/// share it.
struct Probe {
    resolver: Resolver,
    label: String,
    siblings: tokio::sync::Mutex<HashMap<String, Sibling>>,
}

impl Probe {
    async fn sibling(&self, parent: &str, asked: Asked) -> Option<Vec<String>> {
        let key = format!("{} {parent}", asked.name());
        let cell = {
            let mut siblings = self.siblings.lock().await;
            Arc::clone(siblings.entry(key).or_default())
        };
        cell.get_or_init(|| async {
            answer(&self.resolver, &format!("{}.{parent}", self.label), asked).await
        })
        .await
        .clone()
    }
}

/// record-check.ts `wildcardFor`: a CNAME the domain has not published, whose name something else answers anyway: a
/// known parking host, Cloudflare's proxy, or a wildcard that answers a random name beside it the same way.
async fn wildcard_for(
    probe: &Probe,
    name: &str,
    domain: &str,
    seen: &PublicDns,
) -> Option<PublicDns> {
    let parent = name.split_once('.').map_or(name, |(_, parent)| parent);
    let (asked, values) = if seen.state == "wrong_value" {
        let values: Vec<String> = seen.values.iter().map(|value| fqdn(value)).collect();
        (Asked::Cname, values)
    } else {
        (Asked::A, answer(&probe.resolver, name, Asked::A).await?)
    };
    let target = values.first()?;
    let answered = |parking| PublicDns {
        state: "missing",
        values: Vec::new(),
        wildcard: Some(format!("*.{domain}")),
        parking,
    };
    if let Some(owner) = values.iter().find_map(|value| parking_owner(value)) {
        return Some(answered(Some((owner, target.clone()))));
    }
    if asked == Asked::A && values.iter().all(|value| cloudflare_proxy(value)) {
        return Some(answered(None));
    }
    let beside: Vec<String> = probe
        .sibling(parent, asked)
        .await?
        .iter()
        .map(|value| fqdn(value))
        .collect();
    same_set(&values, &beside).then(|| answered(None))
}

/// record-check.ts `withPublicDns`, for one record: nothing when DNS did not answer for it.
async fn public_dns(probe: &Probe, record: &Record, domain: &str) -> Option<PublicDns> {
    let asked = Asked::of(&record.kind)?;
    let seen = compare(record, &answer(&probe.resolver, &record.name, asked).await?);
    if seen.state == "found" || asked != Asked::Cname {
        return Some(seen);
    }
    // Answered by a wildcard or a parking host, the record is missing, not mistyped.
    Some(
        wildcard_for(probe, &fqdn(&record.name), domain, &seen)
            .await
            .unwrap_or(seen),
    )
}

/// What a check saw of one record: not looked at, looked at without an answer, or what public DNS shows.
type Sight = Option<Option<PublicDns>>;

/// record-check.ts `withPublicDns`: every pending sending, link and MAIL FROM record, together.
async fn with_public_dns(resolver: Resolver, domain: &str, records: &[Record]) -> Vec<Sight> {
    let label: String = uuid::Uuid::new_v4().to_string().chars().take(12).collect();
    let probe = Arc::new(Probe {
        resolver,
        label: format!("nm-{label}"),
        siblings: tokio::sync::Mutex::new(HashMap::new()),
    });
    let mut sights: Vec<Sight> = records.iter().map(|_| None).collect();
    let mut lookups = JoinSet::new();
    for (index, record) in records.iter().enumerate() {
        let waits = record.status != "verified"
            && matches!(record.purpose.as_str(), "sending" | "links" | "mail_from");
        if !waits {
            continue;
        }
        if let Some(sight) = sights.get_mut(index) {
            *sight = Some(None);
        }
        let (probe, record, domain) = (Arc::clone(&probe), record.clone(), fqdn(domain));
        lookups.spawn(async move { (index, public_dns(&probe, &record, &domain).await) });
    }
    while let Some(done) = lookups.join_next().await {
        if let Ok((index, seen)) = done
            && let Some(sight) = sights.get_mut(index)
        {
            *sight = Some(seen);
        }
    }
    sights
}

/// record-check.ts `checkSetup`'s answer: what each record's lookup saw, and the zone when one was asked for.
struct Check {
    checked_at: String,
    sights: Vec<Sight>,
    zone: Option<Zone>,
}

/// record-check.ts `checkSetup`: `withPublicDns` and `dnsZone` together, each within three seconds.
async fn check_setup(settings: &Owned, name: &str, records: &[Record]) -> Option<Check> {
    // A domain with nothing left to publish needs no host either.
    let waiting = records.iter().any(|record| {
        record.status != "verified" && matches!(record.purpose.as_str(), "sending" | "mail_from")
    });
    let checked_at = clock::now_iso();
    let (lookups, zones) = (Resolver::new(settings)?, Resolver::new(settings)?);
    let (sights, zone) = tokio::join!(with_public_dns(lookups, name, records), async {
        if waiting {
            dns_zone(&zones, name).await
        } else {
            None
        }
    });
    Some(Check {
        checked_at,
        sights,
        zone,
    })
}

/// The report's `dns`, as the check reads it.
fn records_of(report: &Tree) -> Option<Vec<Record>> {
    let Tree::List(items) = report.get("dns")? else {
        return None;
    };
    items
        .iter()
        .map(|item| {
            Some(Record {
                name: item.string("name")?.to_owned(),
                kind: item.string("type")?.to_owned(),
                value: item.string("value")?.to_owned(),
                purpose: item.string("purpose")?.to_owned(),
                status: item.string("status")?.to_owned(),
            })
        })
        .collect()
}

/// routes.ts `checked`, after the lookups: the report gains each record's `publicDns` and, when any record was
/// looked at, where the zone is hosted and whether nobody serves it. The answer is `checkSetup`'s `SetupCheck`,
/// what a followed domain stores, read at `now`.
fn checked(report: &mut Tree, check: &Check, now: &str) -> Value {
    let name = report.string("name").unwrap_or_default().to_owned();
    let mut listed = Vec::new();
    if let Tree::Object(members) = report
        && let Some((_, Tree::List(items))) = members.iter_mut().find(|(member, _)| member == "dns")
    {
        for (index, item) in items.iter_mut().enumerate() {
            match check.sights.get(index) {
                Some(Some(Some(seen))) => item.set("publicDns", seen.node(&check.checked_at)),
                Some(Some(None)) => item.set("publicDns", Tree::Leaf(Value::Null)),
                Some(None) | None => {}
            }
            if let Some(seen) = item.get("publicDns") {
                listed.push(json!({
                    "type": item.get("type").map(Tree::value),
                    "name": item.get("name").map(Tree::value),
                    "value": item.get("value").map(Tree::value),
                    "publicDns": seen.value(),
                }));
            }
        }
    }
    let host = check.zone.as_ref().and_then(|zone| zone.host.as_ref());
    let no_dns = check.zone.as_ref().is_some_and(|zone| zone.no_dns);
    if !listed.is_empty() {
        let hosted = host.map_or(Tree::Leaf(Value::Null), |host| {
            Tree::Object(vec![
                ("name".to_owned(), Tree::text(host.name)),
                ("zone".to_owned(), Tree::text(&host.zone)),
                (
                    "url".to_owned(),
                    host.url
                        .as_deref()
                        .map_or(Tree::Leaf(Value::Null), Tree::text),
                ),
            ])
        });
        report.set("dnsHost", hosted);
        // hosted.ts `noDnsIssue`.
        let issue = if no_dns {
            Tree::Object(vec![
                ("code".to_owned(), Tree::text("no_dns")),
                (
                    "message".to_owned(),
                    Tree::text(&format!(
                        "No DNS found for {name}: check the spelling, or that the domain is registered."
                    )),
                ),
            ])
        } else {
            Tree::Leaf(Value::Null)
        };
        report.set("dnsIssue", issue);
    }
    let mut stored = Map::new();
    stored.insert("checkedAt".to_owned(), json!(now));
    stored.insert(
        "host".to_owned(),
        host.map_or(
            Value::Null,
            |host| json!({ "name": host.name, "zone": host.zone, "url": host.url }),
        ),
    );
    if no_dns {
        stored.insert("noDns".to_owned(), Value::Bool(true));
    }
    stored.insert("records".to_owned(), Value::Array(listed));
    Value::Object(stored)
}

// ----- the write -----

/// core/ses.ts `assertSharedAccount`'s refusal.
fn account_mismatch() -> Failure {
    let mut failure = Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "AWS_ACCOUNT_MISMATCH",
        "This Hosted binding belongs to a different platform account.",
    );
    failure.retryable = true;
    failure
}

/// hosted.ts `verifyHostedDomain`: the domain's background verification is requested, its receiving hosts'
/// follow-up queued, and its stored status read. The outer refusal is one nothing was written before (the
/// transaction rolls back); the inner one TypeScript answers after its first statement has run, so that is kept.
async fn hosted_report(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<Result<String, Failure>, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let domains = serde_json::to_string(&key.row.domains).map_err(|_| Failure::internal())?;
    let platform = settings
        .platform_aws_account
        .as_deref()
        .filter(|account| !account.is_empty());
    let rows = tx
        .query(&HOSTED_TARGET, &[&workspace, &id, &domains, &platform])
        .await
        .map_err(rules::db_error)?;
    let Some(row) = rows.first() else {
        return Err(reads::not_found("Domain"));
    };
    let name: String = column(row, "name")?;
    let kind: Option<String> = column(row, "kind")?;
    let account: Option<String> = column(row, "aws_account_id")?;
    if !auth::sender_domain_allowed(&key.row.domains, &name) {
        return Ok(Err(auth::domain_not_allowed()));
    }
    if kind.as_deref() == Some("shared")
        && let (Some(platform), Some(account)) = (platform, account.as_deref())
        && platform != account
    {
        return Ok(Err(account_mismatch()));
    }
    tx.query(&FOLLOW_MX, &[&workspace, &id])
        .await
        .map_err(rules::db_error)?;
    match read_hosted_domain_json(tx, workspace, id, settings).await? {
        Some(report) => Ok(Ok(report)),
        None => Err(rules::raced()),
    }
}

/// routes.ts verifyDomain, hosted: `verifyHostedDomain`, then `checked`. No transaction is open while DNS is asked.
async fn verify(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    id: &str,
) -> Result<WriteOk, Failure> {
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
    let (mut conn, deadline) = begin_tx(db).await?;
    let mut tx = conn.transaction(deadline).await?;
    let read = match hosted_report(&mut tx, settings, key, id).await {
        Ok(read) => {
            tx.commit().await?;
            conn.recycle();
            read?
        }
        Err(failure) => {
            if tx.rollback().await {
                conn.recycle();
            }
            return Err(failure);
        }
    };
    let mut report: Tree = serde_json::from_str(&read).map_err(|_| Failure::internal())?;
    let name = report
        .string("name")
        .ok_or_else(Failure::internal)?
        .to_owned();
    // A domain the background check already follows (a stored check) keeps this answer.
    let tracked = report.string("sending") == Some("pending") && report.get("dnsHost").is_some();
    let records = records_of(&report).ok_or_else(Failure::internal)?;
    let check = check_setup(settings, &name, &records)
        .await
        .ok_or_else(Failure::internal)?;
    let stored = checked(&mut report, &check, &clock::now_iso());
    if tracked {
        let stored = serde_json::to_string(&stored).map_err(|_| Failure::internal())?;
        let workspace = key.row.workspace_id.as_str();
        let (mut conn, deadline) = begin_tx(db).await?;
        let mut tx = conn.transaction(deadline).await?;
        match tx.query(&SETUP_CHECK, &[&workspace, &name, &stored]).await {
            Ok(_) => {
                tx.commit().await?;
                conn.recycle();
            }
            Err(error) => {
                if tx.rollback().await {
                    conn.recycle();
                }
                return Err(rules::db_error(error));
            }
        }
    }
    let mut body = String::new();
    report.write(&mut body)?;
    Ok(WriteOk::json(body))
}

// ---------- the compiler (api/src/rituals/engine.ts compileRitual, for the scripts a recipe writes) ----------

/// engine.ts `work`: what compiling one rule may cost.
const COMPILE_WORK: i64 = 8192;
/// engine.ts: a rule's tokens, and the characters of one name.
const COMPILE_TOKENS: usize = 8192;
const NAME_MAX: usize = 64;
/// engine.ts: how deep a rule nests.
const NESTING_MAX: usize = 64;
/// engine.ts: a rule's source and its compiled form, in bytes.
const SOURCE_MAX_BYTES: usize = 65_536;
const IR_MAX_BYTES: usize = 131_072;

/// A place in a rule's source: its line from 1 and its column from 0, as acorn counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    line: u32,
    column: u32,
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    Text(String),
    Number(f64),
    Punctuator(&'static str),
    Backtick,
    End,
}

#[derive(Clone, Debug)]
struct Lexed {
    token: Token,
    start: Place,
    end: Place,
}

/// The punctuators a recipe's script is written with, longest first.
const PUNCTUATORS: [&str; 15] = [
    "===", ">=", "||", "{", "}", "(", ")", "[", "]", ".", ",", ":", ">", "!", "=",
];

/// The tokens of a script a recipe writes. The source is ASCII, so a byte is a column.
struct Lexer<'a> {
    source: &'a str,
    at: usize,
    line: u32,
    line_start: usize,
    tokens: usize,
    peeked: Option<Lexed>,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            at: 0,
            line: 1,
            line_start: 0,
            tokens: 0,
            peeked: None,
        }
    }

    fn place(&self) -> Place {
        Place {
            line: self.line,
            column: u32::try_from(self.at.saturating_sub(self.line_start)).unwrap_or(u32::MAX),
        }
    }

    fn scan(&mut self) -> Option<Lexed> {
        let bytes = self.source.as_bytes();
        while let Some(byte) = bytes.get(self.at).copied() {
            match byte {
                b'\n' => {
                    self.at += 1;
                    self.line += 1;
                    self.line_start = self.at;
                }
                b' ' | b'\t' | b'\r' => self.at += 1,
                _ => break,
            }
        }
        self.tokens += 1;
        if self.tokens > COMPILE_TOKENS {
            return None;
        }
        let start = self.place();
        let begin = self.at;
        let Some(first) = bytes.get(begin).copied() else {
            return Some(Lexed {
                token: Token::End,
                start,
                end: start,
            });
        };
        let token = if first.is_ascii_alphabetic() || matches!(first, b'_' | b'$') {
            while bytes
                .get(self.at)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
            {
                self.at += 1;
            }
            let name = self.source.get(begin..self.at)?;
            if name.len() > NAME_MAX {
                return None;
            }
            Token::Name(name.to_owned())
        } else if first.is_ascii_digit() {
            while bytes
                .get(self.at)
                .is_some_and(|byte| byte.is_ascii_digit() || *byte == b'.')
            {
                self.at += 1;
            }
            Token::Number(self.source.get(begin..self.at)?.parse().ok()?)
        } else if first == b'"' {
            self.at += 1;
            loop {
                match *bytes.get(self.at)? {
                    b'"' => break,
                    b'\n' => return None,
                    b'\\' => self.at += 2,
                    _ => self.at += 1,
                }
            }
            self.at += 1;
            Token::Text(unquoted(self.source.get(begin..self.at)?)?)
        } else if first == b'`' {
            self.at += 1;
            Token::Backtick
        } else {
            let rest = self.source.get(begin..)?;
            let punctuator = PUNCTUATORS
                .iter()
                .copied()
                .find(|punctuator| rest.starts_with(punctuator))?;
            self.at += punctuator.len();
            Token::Punctuator(punctuator)
        };
        Some(Lexed {
            token,
            start,
            end: self.place(),
        })
    }

    fn peek(&mut self) -> Option<&Lexed> {
        if self.peeked.is_none() {
            self.peeked = Some(self.scan()?);
        }
        self.peeked.as_ref()
    }

    fn next(&mut self) -> Option<Lexed> {
        match self.peeked.take() {
            Some(lexed) => Some(lexed),
            None => self.scan(),
        }
    }

    /// Whether the next token is this punctuator.
    fn at_punctuator(&mut self, punctuator: &str) -> bool {
        matches!(self.peek(), Some(Lexed { token: Token::Punctuator(found), .. }) if *found == punctuator)
    }

    /// Whether the next token is this word.
    fn at_name(&mut self, word: &str) -> bool {
        matches!(self.peek(), Some(Lexed { token: Token::Name(found), .. }) if found == word)
    }

    fn punctuator(&mut self, punctuator: &str) -> Option<Lexed> {
        let lexed = self.next()?;
        matches!(&lexed.token, Token::Punctuator(found) if *found == punctuator).then_some(lexed)
    }

    fn word(&mut self, word: &str) -> Option<Lexed> {
        let lexed = self.next()?;
        matches!(&lexed.token, Token::Name(found) if found == word).then_some(lexed)
    }

    /// The text of a template literal up to its next `${` (true) or its end (false). A recipe's templates have no
    /// escapes and stay on their line.
    fn template_text(&mut self) -> Option<(String, bool)> {
        if self.peeked.is_some() {
            return None;
        }
        let bytes = self.source.as_bytes();
        let begin = self.at;
        loop {
            match *bytes.get(self.at)? {
                b'`' => {
                    let text = self.source.get(begin..self.at)?.to_owned();
                    self.at += 1;
                    return Some((text, false));
                }
                b'$' if bytes.get(self.at + 1) == Some(&b'{') => {
                    let text = self.source.get(begin..self.at)?.to_owned();
                    self.at += 2;
                    return Some((text, true));
                }
                b'\\' | b'\n' => return None,
                _ => self.at += 1,
            }
        }
    }
}

/// What acorn parses of a recipe's script.
#[derive(Debug)]
enum Syntax {
    Block(Vec<Node>),
    Return,
    Expression(Box<Node>),
    Const {
        name: String,
        init: Box<Node>,
    },
    If {
        test: Box<Node>,
        then: Box<Node>,
        otherwise: Option<Box<Node>>,
    },
    Name(String),
    Text(String),
    Number(f64),
    Member {
        object: Box<Node>,
        property: String,
        computed: bool,
    },
    Call {
        callee: Box<Node>,
        arguments: Vec<Node>,
    },
    Record(Vec<(String, Node)>),
    Template {
        quasis: Vec<String>,
        parts: Vec<Node>,
    },
    Not(Box<Node>),
    Binary {
        operator: &'static str,
        left: Box<Node>,
        right: Box<Node>,
    },
}

#[derive(Debug)]
struct Node {
    syntax: Syntax,
    start: Place,
    end: Place,
}

/// The words a statement starts with, which name nothing.
const KEYWORDS: [&str; 7] = [
    "if", "else", "return", "const", "export", "default", "function",
];

/// `export default function route(email, ctx) { … }`: its body.
fn parse_script(source: &str) -> Option<Node> {
    let mut lexer = Lexer::new(source);
    lexer.word("export")?;
    lexer.word("default")?;
    lexer.word("function")?;
    match lexer.next()?.token {
        Token::Name(name) if !KEYWORDS.contains(&name.as_str()) => {}
        _ => return None,
    }
    lexer.punctuator("(")?;
    lexer.word("email")?;
    lexer.punctuator(",")?;
    lexer.word("ctx")?;
    lexer.punctuator(")")?;
    let body = parse_block(&mut lexer)?;
    matches!(lexer.next()?.token, Token::End).then_some(body)
}

fn parse_block(lexer: &mut Lexer<'_>) -> Option<Node> {
    let open = lexer.punctuator("{")?;
    let mut body: Vec<Node> = Vec::new();
    while !lexer.at_punctuator("}") {
        body.push(parse_statement(lexer)?);
    }
    let close = lexer.punctuator("}")?;
    Some(Node {
        syntax: Syntax::Block(body),
        start: open.start,
        end: close.end,
    })
}

fn parse_statement(lexer: &mut Lexer<'_>) -> Option<Node> {
    if lexer.at_punctuator("{") {
        return parse_block(lexer);
    }
    if lexer.at_name("if") {
        let word = lexer.next()?;
        lexer.punctuator("(")?;
        let test = parse_expression(lexer)?;
        lexer.punctuator(")")?;
        let then = parse_statement(lexer)?;
        let otherwise = if lexer.at_name("else") {
            lexer.next()?;
            Some(Box::new(parse_statement(lexer)?))
        } else {
            None
        };
        let end = otherwise.as_ref().map_or(then.end, |node| node.end);
        return Some(Node {
            syntax: Syntax::If {
                test: Box::new(test),
                then: Box::new(then),
                otherwise,
            },
            start: word.start,
            end,
        });
    }
    if lexer.at_name("return") {
        let word = lexer.next()?;
        // A recipe returns nothing: what follows is the block's end, or on a later line.
        let next = lexer.peek()?;
        let ends = next.start.line > word.end.line
            || matches!(next.token, Token::Punctuator("}") | Token::End);
        return ends.then_some(Node {
            syntax: Syntax::Return,
            start: word.start,
            end: word.end,
        });
    }
    if lexer.at_name("const") {
        let word = lexer.next()?;
        let Token::Name(name) = lexer.next()?.token else {
            return None;
        };
        if KEYWORDS.contains(&name.as_str()) {
            return None;
        }
        lexer.punctuator("=")?;
        let init = parse_expression(lexer)?;
        let end = init.end;
        return Some(Node {
            syntax: Syntax::Const {
                name,
                init: Box::new(init),
            },
            start: word.start,
            end,
        });
    }
    let expression = parse_expression(lexer)?;
    let (start, end) = (expression.start, expression.end);
    Some(Node {
        syntax: Syntax::Expression(Box::new(expression)),
        start,
        end,
    })
}

/// One level of left-associative binary operators over `operand`.
fn parse_binary(
    lexer: &mut Lexer<'_>,
    operators: &[&'static str],
    operand: fn(&mut Lexer<'_>) -> Option<Node>,
) -> Option<Node> {
    let mut left = operand(lexer)?;
    loop {
        let Some(operator) = operators
            .iter()
            .copied()
            .find(|operator| lexer.at_punctuator(operator))
        else {
            return Some(left);
        };
        lexer.next()?;
        let right = operand(lexer)?;
        let (start, end) = (left.start, right.end);
        left = Node {
            syntax: Syntax::Binary {
                operator,
                left: Box::new(left),
                right: Box::new(right),
            },
            start,
            end,
        };
    }
}

fn parse_expression(lexer: &mut Lexer<'_>) -> Option<Node> {
    parse_binary(lexer, &["||"], parse_equality)
}

fn parse_equality(lexer: &mut Lexer<'_>) -> Option<Node> {
    parse_binary(lexer, &["==="], parse_relational)
}

fn parse_relational(lexer: &mut Lexer<'_>) -> Option<Node> {
    parse_binary(lexer, &[">=", ">"], parse_unary)
}

fn parse_unary(lexer: &mut Lexer<'_>) -> Option<Node> {
    if !lexer.at_punctuator("!") {
        return parse_postfix(lexer);
    }
    let operator = lexer.next()?;
    let argument = parse_unary(lexer)?;
    let end = argument.end;
    Some(Node {
        syntax: Syntax::Not(Box::new(argument)),
        start: operator.start,
        end,
    })
}

fn parse_postfix(lexer: &mut Lexer<'_>) -> Option<Node> {
    let mut node = parse_primary(lexer)?;
    loop {
        let start = node.start;
        if lexer.at_punctuator(".") {
            lexer.next()?;
            let property = lexer.next()?;
            let Token::Name(name) = property.token else {
                return None;
            };
            node = Node {
                syntax: Syntax::Member {
                    object: Box::new(node),
                    property: name,
                    computed: false,
                },
                start,
                end: property.end,
            };
        } else if lexer.at_punctuator("[") {
            lexer.next()?;
            let Token::Text(name) = lexer.next()?.token else {
                return None;
            };
            let close = lexer.punctuator("]")?;
            node = Node {
                syntax: Syntax::Member {
                    object: Box::new(node),
                    property: name,
                    computed: true,
                },
                start,
                end: close.end,
            };
        } else if lexer.at_punctuator("(") {
            lexer.next()?;
            let mut arguments: Vec<Node> = Vec::new();
            let close = loop {
                if lexer.at_punctuator(")") {
                    break lexer.next()?;
                }
                arguments.push(parse_expression(lexer)?);
                if lexer.at_punctuator(",") {
                    lexer.next()?;
                } else {
                    break lexer.punctuator(")")?;
                }
            };
            node = Node {
                syntax: Syntax::Call {
                    callee: Box::new(node),
                    arguments,
                },
                start,
                end: close.end,
            };
        } else {
            return Some(node);
        }
    }
}

fn parse_primary(lexer: &mut Lexer<'_>) -> Option<Node> {
    let first = lexer.next()?;
    let (start, mut end) = (first.start, first.end);
    let syntax = match first.token {
        Token::Name(name) if !KEYWORDS.contains(&name.as_str()) => Syntax::Name(name),
        Token::Text(text) => Syntax::Text(text),
        Token::Number(number) => Syntax::Number(number),
        Token::Backtick => {
            let mut quasis: Vec<String> = Vec::new();
            let mut parts: Vec<Node> = Vec::new();
            loop {
                let (text, more) = lexer.template_text()?;
                quasis.push(text);
                if !more {
                    break;
                }
                parts.push(parse_expression(lexer)?);
                lexer.punctuator("}")?;
            }
            end = lexer.place();
            Syntax::Template { quasis, parts }
        }
        Token::Punctuator("{") => {
            let mut members: Vec<(String, Node)> = Vec::new();
            let close = loop {
                if lexer.at_punctuator("}") {
                    break lexer.next()?;
                }
                let name = match lexer.next()?.token {
                    Token::Name(name) | Token::Text(name) => name,
                    _ => return None,
                };
                lexer.punctuator(":")?;
                members.push((name, parse_expression(lexer)?));
                if lexer.at_punctuator(",") {
                    lexer.next()?;
                } else {
                    break lexer.punctuator("}")?;
                }
            };
            end = close.end;
            Syntax::Record(members)
        }
        _ => return None,
    };
    Some(Node { syntax, start, end })
}

/// A literal's value in a compiled rule.
#[derive(Debug)]
enum Literal {
    Text(String),
    Number(f64),
}

/// engine.ts `I`: one instruction of a compiled rule.
#[derive(Debug)]
struct Instruction {
    op: &'static str,
    line: u32,
    key: Option<String>,
    args: Option<Vec<Instruction>>,
    value: Option<Literal>,
    span: Option<[u32; 4]>,
}

impl Instruction {
    fn new(op: &'static str, line: u32) -> Self {
        Self {
            op,
            line,
            key: None,
            args: None,
            value: None,
            span: None,
        }
    }

    fn keyed(mut self, key: &str) -> Self {
        self.key = Some(key.to_owned());
        self
    }

    fn with(mut self, args: Vec<Instruction>) -> Self {
        self.args = Some(args);
        self
    }

    fn text(line: u32, text: &str) -> Self {
        let mut literal = Self::new("literal", line);
        literal.value = Some(Literal::Text(text.to_owned()));
        literal
    }

    /// `JSON.stringify` of it: op, l, k, a, v, p.
    fn write(&self, out: &mut String) -> Option<()> {
        out.push_str("{\"op\":\"");
        out.push_str(self.op);
        out.push_str("\",\"l\":");
        out.push_str(&self.line.to_string());
        if let Some(key) = &self.key {
            out.push_str(",\"k\":");
            out.push_str(&quoted(key));
        }
        if let Some(args) = &self.args {
            out.push_str(",\"a\":[");
            for (position, arg) in args.iter().enumerate() {
                if position > 0 {
                    out.push(',');
                }
                arg.write(out)?;
            }
            out.push(']');
        }
        match &self.value {
            Some(Literal::Text(text)) => {
                out.push_str(",\"v\":");
                out.push_str(&quoted(text));
            }
            Some(Literal::Number(number)) => {
                out.push_str(",\"v\":");
                out.push_str(&number_json(*number)?);
            }
            None => {}
        }
        if let Some([line, column, end_line, end_column]) = self.span {
            out.push_str(&format!(",\"p\":[{line},{column},{end_line},{end_column}]"));
        }
        out.push('}');
        Some(())
    }
}

/// engine.ts `CallSite`.
#[derive(Debug)]
struct CallSite {
    reference: String,
    line: u32,
    column: u32,
    args: usize,
    fields: Option<Vec<String>>,
}

/// engine.ts `reserved`.
fn reserved(name: &str) -> bool {
    matches!(name, "__proto__" | "constructor" | "prototype")
}

/// engine.ts `dotted`: `a.b.c` of a chain of literal member reads, or nothing.
fn dotted(node: &Node) -> String {
    let mut path: Vec<&str> = Vec::new();
    let mut at = node;
    loop {
        match &at.syntax {
            Syntax::Name(name) => {
                path.push(name);
                path.reverse();
                return path.join(".");
            }
            Syntax::Member {
                object, property, ..
            } if path.len() <= NESTING_MAX => {
                path.push(property);
                at = object;
            }
            _ => return String::new(),
        }
    }
}

/// `/^[a-z0-9][a-z0-9<more>]{0,<max - 1>}$/`.
fn keyed_by(text: &str, more: &[u8], max: usize) -> bool {
    let bytes = text.as_bytes();
    (1..=max).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || more.contains(byte))
}

/// engine.ts `compileRitual`'s state.
struct Compiler {
    work: i64,
    refs: Vec<String>,
    sites: Vec<CallSite>,
    /// Each decision's name and question: every other option is the default.
    omens: Vec<(String, String)>,
    /// The decisions each `const` of `decisions(…)` holds.
    asked: HashMap<String, Vec<String>>,
}

impl Compiler {
    /// engine.ts `compile`.
    fn compile(&mut self, node: &Node, env: &mut Vec<String>, depth: usize) -> Option<Instruction> {
        let scoped = matches!(node.syntax, Syntax::Block(_) | Syntax::If { .. });
        self.work -= 1 + if scoped {
            i64::try_from(env.len()).ok()?
        } else {
            0
        };
        if self.work < 0 || depth > NESTING_MAX {
            return None;
        }
        let line = node.start.line;
        match &node.syntax {
            Syntax::Block(body) => {
                let mut names = env.clone();
                let mut statements: Vec<Instruction> = Vec::with_capacity(body.len());
                for statement in body {
                    statements.push(self.compile(statement, &mut names, depth + 1)?);
                }
                Some(Instruction::new("block", line).with(statements))
            }
            Syntax::Return => Some(Instruction::new("return", line).with(Vec::new())),
            Syntax::Expression(expression) => self.compile(expression, env, depth + 1),
            Syntax::Const { name, init } => {
                if env.contains(name) || reserved(name) {
                    return None;
                }
                let value = self.compile(init, env, depth + 1)?;
                if let Syntax::Call { callee, .. } = &init.syntax
                    && matches!(dotted(callee).as_str(), "decisions" | "omens")
                {
                    let names = value
                        .args
                        .iter()
                        .flatten()
                        .filter_map(|asked| asked.key.clone())
                        .collect();
                    self.asked.insert(name.clone(), names);
                }
                env.push(name.clone());
                Some(Instruction::new("bind", line).keyed(name).with(vec![value]))
            }
            Syntax::If {
                test,
                then,
                otherwise,
            } => {
                let mut args = vec![self.compile(test, env, depth + 1)?];
                args.push(self.compile(then, &mut env.clone(), depth + 1)?);
                if let Some(otherwise) = otherwise {
                    args.push(self.compile(otherwise, env, depth + 1)?);
                }
                let mut instruction = Instruction::new("if", line).with(args);
                instruction.span = Some([
                    test.start.line,
                    test.start.column + 1,
                    test.end.line,
                    test.end.column + 1,
                ]);
                Some(instruction)
            }
            Syntax::Name(name) => env
                .contains(name)
                .then(|| Instruction::new("load", line).keyed(name)),
            Syntax::Text(text) => Some(Instruction::text(line, text)),
            Syntax::Number(number) => {
                let mut literal = Instruction::new("literal", line);
                literal.value = Some(Literal::Number(*number));
                Some(literal)
            }
            Syntax::Member {
                object, property, ..
            } => {
                if property.is_empty() || reserved(property) {
                    return None;
                }
                if let Syntax::Name(holder) = &object.syntax
                    && let Some(names) = self.asked.get(holder)
                    && !names.contains(property)
                {
                    return None;
                }
                let object = self.compile(object, env, depth + 1)?;
                Some(
                    Instruction::new("get", line)
                        .keyed(property)
                        .with(vec![object]),
                )
            }
            Syntax::Record(members) => {
                let mut fields: Vec<Instruction> = Vec::with_capacity(members.len());
                for (name, value) in members {
                    if reserved(name) {
                        return None;
                    }
                    let value = self.compile(value, env, depth + 1)?;
                    fields.push(
                        Instruction::new("field", line)
                            .keyed(name)
                            .with(vec![value]),
                    );
                }
                Some(Instruction::new("record", line).with(fields))
            }
            Syntax::Template { quasis, parts } => {
                let mut pieces: Vec<Instruction> = Vec::with_capacity(quasis.len() + parts.len());
                for (position, quasi) in quasis.iter().enumerate() {
                    pieces.push(Instruction::text(line, quasi));
                    if let Some(part) = parts.get(position) {
                        pieces.push(self.compile(part, env, depth + 1)?);
                    }
                }
                Some(Instruction::new("template", line).with(pieces))
            }
            Syntax::Not(argument) => {
                let argument = self.compile(argument, env, depth + 1)?;
                Some(Instruction::new("not", line).with(vec![argument]))
            }
            Syntax::Binary {
                operator,
                left,
                right,
            } => {
                let left = self.compile(left, env, depth + 1)?;
                let right = self.compile(right, env, depth + 1)?;
                Some(
                    Instruction::new("binary", line)
                        .keyed(operator)
                        .with(vec![left, right]),
                )
            }
            Syntax::Call { callee, arguments } => self.call(node, callee, arguments, env, depth),
        }
    }

    fn compile_all(
        &mut self,
        first: Option<Instruction>,
        nodes: &[Node],
        env: &mut Vec<String>,
        depth: usize,
    ) -> Option<Vec<Instruction>> {
        let mut all: Vec<Instruction> = first.into_iter().collect();
        for node in nodes {
            all.push(self.compile(node, env, depth + 1)?);
        }
        Some(all)
    }

    /// engine.ts `call`, for what a recipe calls.
    fn call(
        &mut self,
        node: &Node,
        callee: &Node,
        arguments: &[Node],
        env: &mut Vec<String>,
        depth: usize,
    ) -> Option<Instruction> {
        let line = node.start.line;
        let name = dotted(callee);
        // endpoints.<name>(payload?)
        if let Syntax::Member {
            object, property, ..
        } = &callee.syntax
            && matches!(&object.syntax, Syntax::Name(holder) if holder == "endpoints")
        {
            if !keyed_by(property, b"-", 63) || reserved(property) || arguments.len() > 1 {
                return None;
            }
            let reference = format!("endpoint:{property}");
            if !self.refs.contains(&reference) {
                self.refs.push(reference.clone());
            }
            let fields = match arguments.first().map(|argument| &argument.syntax) {
                Some(Syntax::Record(members)) => {
                    if members.iter().any(|(member, _)| reserved(member)) {
                        return None;
                    }
                    Some(members.iter().map(|(member, _)| member.clone()).collect())
                }
                _ => None,
            };
            self.sites.push(CallSite {
                reference: reference.clone(),
                line,
                column: node.start.column + 1,
                args: arguments.len(),
                fields,
            });
            let target = Instruction::text(line, &reference);
            let args = self.compile_all(Some(target), arguments, env, depth)?;
            return Some(
                Instruction::new("action", line)
                    .keyed("endpoint")
                    .with(args),
            );
        }
        if name == "inbox.deliver" {
            let [argument] = arguments else {
                return None;
            };
            let Syntax::Text(key) = &argument.syntax else {
                return None;
            };
            if !keyed_by(key, b"_-", 64) {
                return None;
            }
            let reference = format!("inbox:{key}");
            if !self.refs.contains(&reference) {
                self.refs.push(reference.clone());
            }
            self.sites.push(CallSite {
                reference: reference.clone(),
                line: argument.start.line,
                column: argument.start.column + 1,
                args: 1,
                fields: None,
            });
            return Some(
                Instruction::new("action", line)
                    .keyed("inbox.deliver")
                    .with(vec![Instruction::text(line, &reference)]),
            );
        }
        if name == "decisions" || name == "omens" {
            let [email, questions] = arguments else {
                return None;
            };
            let Syntax::Record(questions) = &questions.syntax else {
                return None;
            };
            if dotted(email) != "email" || questions.is_empty() {
                return None;
            }
            let mut keys: Vec<Instruction> = Vec::with_capacity(questions.len());
            for (key, question) in questions {
                let named = key.len() <= 40
                    && key
                        .bytes()
                        .next()
                        .is_some_and(|byte| byte.is_ascii_lowercase())
                    && key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
                let Syntax::Text(prompt) = &question.syntax else {
                    return None;
                };
                if !named || reserved(key) || !(8..=500).contains(&prompt.len()) {
                    return None;
                }
                match self.omens.iter().find(|(asked, _)| asked == key) {
                    Some((_, asked)) if asked != prompt => return None,
                    Some(_) => {}
                    None => self.omens.push((key.clone(), prompt.clone())),
                }
                keys.push(Instruction::new("key", line).keyed(key));
            }
            return Some(Instruction::new("scores", line).with(keys));
        }
        // ritual-schema.ts builtins: the ones a recipe calls, with how many arguments each takes.
        let builtin = match name.as_str() {
            "block" | "drop" | "junk" => Some(("action", 0, 1)),
            "allow" => Some(("action", 0, 0)),
            "label" => Some(("action", 1, 1)),
            "email.headers.has" => Some(("builtin", 1, 1)),
            _ => None,
        };
        if let Some((op, least, most)) = builtin {
            if !(least..=most).contains(&arguments.len()) {
                return None;
            }
            if name == "label"
                && let Some(Syntax::Text(label)) =
                    arguments.first().map(|argument| &argument.syntax)
                && !keyed_by(&label.to_ascii_lowercase(), b":_-", 64)
            {
                return None;
            }
            let args = self.compile_all(None, arguments, env, depth)?;
            return Some(Instruction::new(op, line).keyed(&name).with(args));
        }
        // ritual-schema.ts stringMethods.
        if let Syntax::Member {
            object,
            property,
            computed: false,
        } = &callee.syntax
        {
            let takes = match property.as_str() {
                "includes" | "startsWith" | "endsWith" => 1,
                "toLowerCase" | "toUpperCase" | "trim" => 0,
                _ => return None,
            };
            if arguments.len() != takes {
                return None;
            }
            let object = self.compile(object, env, depth + 1)?;
            let args = self.compile_all(Some(object), arguments, env, depth)?;
            return Some(Instruction::new("builtin", line).keyed(property).with(args));
        }
        None
    }
}

/// engine.ts `compileRitual`'s credential check: `/hooks\.slack\.com\/services\/|discord\.com\/api\/webhooks\/|\b(?:ghp_|xox[bap]-|sk_live_)/i`.
fn has_credential(source: &str) -> bool {
    let lowered = source.to_ascii_lowercase();
    if lowered.contains("hooks.slack.com/services/")
        || lowered.contains("discord.com/api/webhooks/")
    {
        return true;
    }
    let bytes = lowered.as_bytes();
    ["ghp_", "xoxb-", "xoxa-", "xoxp-", "sk_live_"]
        .iter()
        .any(|token| {
            lowered.match_indices(token).any(|(at, _)| {
                at.checked_sub(1)
                    .and_then(|before| bytes.get(before))
                    .is_none_or(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'_'))
            })
        })
}

/// A compiled script: `JSON.stringify` of its `RitualIR`, and what the plan reads of it.
struct Script {
    json: String,
    refs: Vec<String>,
    sites: Vec<CallSite>,
    omens: Vec<(String, String)>,
}

/// engine.ts `compileRitual` of a script a recipe writes. Nothing for a script
/// the compiler refuses, or one written with more than a recipe writes.
fn compile_script(source: &str) -> Option<Script> {
    if source.len() > SOURCE_MAX_BYTES || !source.is_ascii() || has_credential(source) {
        return None;
    }
    let body = parse_script(source)?;
    let mut compiler = Compiler {
        work: COMPILE_WORK,
        refs: Vec::new(),
        sites: Vec::new(),
        omens: Vec::new(),
        asked: HashMap::new(),
    };
    let mut env = vec![String::from("email"), String::from("ctx")];
    let root = compiler.compile(&body, &mut env, 0)?;
    if compiler.omens.len() > 10 {
        return None;
    }
    let mut out = String::from("{\"v\":1,\"root\":");
    root.write(&mut out)?;
    out.push_str(",\"refs\":[");
    for (position, reference) in compiler.refs.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&quoted(reference));
    }
    out.push_str("],\"omens\":{");
    for (position, (name, prompt)) in compiler.omens.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&quoted(name));
        out.push_str(":{\"prompt\":");
        out.push_str(&quoted(prompt));
        out.push_str(",\"type\":\"score\",\"threshold\":0.5,\"onError\":0}");
    }
    out.push_str("},\"sites\":[");
    for (position, site) in compiler.sites.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str("{\"ref\":");
        out.push_str(&quoted(&site.reference));
        out.push_str(&format!(
            ",\"line\":{},\"column\":{},\"args\":{},\"fields\":",
            site.line, site.column, site.args
        ));
        match &site.fields {
            Some(fields) => {
                out.push('[');
                for (place, field) in fields.iter().enumerate() {
                    if place > 0 {
                        out.push(',');
                    }
                    out.push_str(&quoted(field));
                }
                out.push(']');
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("],\"lists\":[]}");
    (out.len() <= IR_MAX_BYTES).then_some(Script {
        json: out,
        refs: compiler.refs,
        sites: compiler.sites,
        omens: compiler.omens,
    })
}
/// `JSON.stringify` of a string.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// The text of a string literal written as `JSON.stringify` writes one.
fn unquoted(literal: &str) -> Option<String> {
    serde_json::from_str(literal).ok()
}

/// `JSON.stringify` of a number.
fn number_json(number: f64) -> Option<String> {
    js_number(number)
}

/// The compiled form `save` stores of the script a recipe writes, with what `save` checks a rule by.
fn compile_recipe(source: &str) -> Option<Ir> {
    let script = compile_script(source)?;
    let omens: BTreeMap<String, Omen> = script
        .omens
        .into_iter()
        .map(|(name, prompt)| {
            (
                name,
                Omen {
                    prompt: Some(prompt),
                },
            )
        })
        .collect();
    let sites: Vec<Site> = script
        .sites
        .into_iter()
        .map(|site| Site {
            reference: site.reference,
            line: u64::from(site.line),
            column: u64::from(site.column),
            args: u64::try_from(site.args).ok(),
            fields: site.fields,
        })
        .collect();
    Some(Ir {
        meta: IrMeta {
            refs: script.refs,
            omens,
            sites,
            lists: Vec::new(),
        },
        json: script.json,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn kinds() -> HashMap<String, Kind> {
        [
            ("s", Kind::Slack),
            ("d", Kind::Discord),
            ("f", Kind::Forward),
            ("w", Kind::Webhook),
            ("xoxb-team", Kind::Slack),
        ]
        .into_iter()
        .map(|(name, kind)| (name.to_owned(), kind))
        .collect()
    }

    fn create(recipe: &str, params: &str) -> Option<Written> {
        let body = format!(
            "{{\"recipe\":{},\"params\":{params},\"addresses\":[\"help@acme.io\"]}}",
            quoted(recipe)
        );
        written(body.as_bytes(), true, None)
    }

    fn rule(key: &str, recipe: Option<&str>) -> Ritual {
        Ritual {
            key: key.to_owned(),
            source: String::new(),
            recipe: recipe.map(|id| RecipeRef {
                id: id.to_owned(),
                params: Vec::new(),
            }),
            enabled: None,
        }
    }

    fn binding(ritual: &str, target: &str) -> Binding {
        Binding {
            ritual: ritual.to_owned(),
            target: target.to_owned(),
            next: true,
        }
    }

    /// Each recipe with fields, the script `buildRecipe` writes of them and `JSON.stringify(compileRitual(script))`,
    /// as api/src/ritual-schema.ts and api/src/rituals/engine.ts answer them.
    const VECTORS: &[(&str, &str, &str, &str)] = &[
        (
            r#"slack"#,
            r#"{"channel":"s"}"#,
            r#"export default function route(email, ctx) {
  if (ctx.junk) return
  endpoints.s({ text: `${email.from.address}: ${email.subject}` })
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"get","l":2,"k":"junk","a":[{"op":"load","l":2,"k":"ctx"}]},{"op":"return","l":2,"a":[]}],"p":[2,7,2,15]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:s"},{"op":"record","l":3,"a":[{"op":"field","l":3,"k":"text","a":[{"op":"template","l":3,"a":[{"op":"literal","l":3,"v":""},{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]},{"op":"literal","l":3,"v":": "},{"op":"get","l":3,"k":"subject","a":[{"op":"load","l":3,"k":"email"}]},{"op":"literal","l":3,"v":""}]}]}]}]}]},"refs":["endpoint:s"],"omens":{},"sites":[{"ref":"endpoint:s","line":3,"column":3,"args":1,"fields":["text"]}],"lists":[]}"#,
        ),
        (
            r#"discord"#,
            r#"{"channel":"d"}"#,
            r#"export default function route(email, ctx) {
  if (ctx.junk) return
  endpoints.d({ content: `${email.from.address}: ${email.subject}` })
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"get","l":2,"k":"junk","a":[{"op":"load","l":2,"k":"ctx"}]},{"op":"return","l":2,"a":[]}],"p":[2,7,2,15]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:d"},{"op":"record","l":3,"a":[{"op":"field","l":3,"k":"content","a":[{"op":"template","l":3,"a":[{"op":"literal","l":3,"v":""},{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]},{"op":"literal","l":3,"v":": "},{"op":"get","l":3,"k":"subject","a":[{"op":"load","l":3,"k":"email"}]},{"op":"literal","l":3,"v":""}]}]}]}]}]},"refs":["endpoint:d"],"omens":{},"sites":[{"ref":"endpoint:d","line":3,"column":3,"args":1,"fields":["content"]}],"lists":[]}"#,
        ),
        (
            r#"forward"#,
            r#"{"to":"f"}"#,
            r#"export default function route(email, ctx) {
  if (ctx.junk) return
  endpoints.f()
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"get","l":2,"k":"junk","a":[{"op":"load","l":2,"k":"ctx"}]},{"op":"return","l":2,"a":[]}],"p":[2,7,2,15]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:f"}]}]},"refs":["endpoint:f"],"omens":{},"sites":[{"ref":"endpoint:f","line":3,"column":3,"args":0,"fields":null}],"lists":[]}"#,
        ),
        (
            r#"webhook"#,
            r#"{"app":"w"}"#,
            r#"export default function route(email, ctx) {
  if (ctx.junk) return
  endpoints.w()
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"get","l":2,"k":"junk","a":[{"op":"load","l":2,"k":"ctx"}]},{"op":"return","l":2,"a":[]}],"p":[2,7,2,15]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:w"}]}]},"refs":["endpoint:w"],"omens":{},"sites":[{"ref":"endpoint:w","line":3,"column":3,"args":0,"fields":null}],"lists":[]}"#,
        ),
        (
            r#"junk-newsletters"#,
            r#"{}"#,
            r#"export default function route(email, ctx) {
  if (email.headers.has("list-unsubscribe") || email.flags.bulk) junk("newsletter")
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"||","a":[{"op":"builtin","l":2,"k":"email.headers.has","a":[{"op":"literal","l":2,"v":"list-unsubscribe"}]},{"op":"get","l":2,"k":"bulk","a":[{"op":"get","l":2,"k":"flags","a":[{"op":"load","l":2,"k":"email"}]}]}]},{"op":"action","l":2,"k":"junk","a":[{"op":"literal","l":2,"v":"newsletter"}]}],"p":[2,7,2,64]}]},"refs":[],"omens":{},"sites":[],"lists":[]}"#,
        ),
        (
            r#"block-senders"#,
            r#"{"senders":["a@b.com","@evil.com"]}"#,
            r#"export default function route(email, ctx) {
  if (email.from.address === "a@b.com" || email.from.domain === "evil.com") block("blocked sender")
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"||","a":[{"op":"binary","l":2,"k":"===","a":[{"op":"get","l":2,"k":"address","a":[{"op":"get","l":2,"k":"from","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"a@b.com"}]},{"op":"binary","l":2,"k":"===","a":[{"op":"get","l":2,"k":"domain","a":[{"op":"get","l":2,"k":"from","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"evil.com"}]}]},{"op":"action","l":2,"k":"block","a":[{"op":"literal","l":2,"v":"blocked sender"}]}],"p":[2,7,2,75]}]},"refs":[],"omens":{},"sites":[],"lists":[]}"#,
        ),
        (
            r#"allow-senders"#,
            r#"{"senders":["vip@b.com"]}"#,
            r#"export default function route(email, ctx) {
  if (email.from.address === "vip@b.com") {
    allow()
    label("vip")
  }
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"===","a":[{"op":"get","l":2,"k":"address","a":[{"op":"get","l":2,"k":"from","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"vip@b.com"}]},{"op":"block","l":2,"a":[{"op":"action","l":3,"k":"allow","a":[]},{"op":"action","l":4,"k":"label","a":[{"op":"literal","l":4,"v":"vip"}]}]}],"p":[2,7,2,41]}]},"refs":[],"omens":{},"sites":[],"lists":[]}"#,
        ),
        (
            r#"junk-failed-dmarc"#,
            r#"{}"#,
            r#"export default function route(email, ctx) {
  if (email.auth.dmarc === "fail") junk("DMARC failed")
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"===","a":[{"op":"get","l":2,"k":"dmarc","a":[{"op":"get","l":2,"k":"auth","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"fail"}]},{"op":"action","l":2,"k":"junk","a":[{"op":"literal","l":2,"v":"DMARC failed"}]}],"p":[2,7,2,34]}]},"refs":[],"omens":{},"sites":[],"lists":[]}"#,
        ),
        (
            r#"label-by-meaning"#,
            r#"{"meaning":"a refund request","label":"refund"}"#,
            r#"export default function route(email, ctx) {
  const asks = decisions(email, { match: "Does this email look like a refund request?" })
  if (asks.match >= 0.7) label("refund")
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"bind","l":2,"k":"asks","a":[{"op":"scores","l":2,"a":[{"op":"key","l":2,"k":"match"}]}]},{"op":"if","l":3,"a":[{"op":"binary","l":3,"k":">=","a":[{"op":"get","l":3,"k":"match","a":[{"op":"load","l":3,"k":"asks"}]},{"op":"literal","l":3,"v":0.7}]},{"op":"action","l":3,"k":"label","a":[{"op":"literal","l":3,"v":"refund"}]}],"p":[3,7,3,24]}]},"refs":[],"omens":{"match":{"prompt":"Does this email look like a refund request?","type":"score","threshold":0.5,"onError":0}},"sites":[],"lists":[]}"#,
        ),
        (
            r#"alert-by-meaning"#,
            r#"{"meaning":"an outage","channel":"s"}"#,
            r#"export default function route(email, ctx) {
  if (ctx.junk) return
  const asks = decisions(email, { match: "Does this email look like an outage?" })
  if (asks.match >= 0.7) endpoints.s({ text: `${email.from.address}: ${email.subject}` })
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"get","l":2,"k":"junk","a":[{"op":"load","l":2,"k":"ctx"}]},{"op":"return","l":2,"a":[]}],"p":[2,7,2,15]},{"op":"bind","l":3,"k":"asks","a":[{"op":"scores","l":3,"a":[{"op":"key","l":3,"k":"match"}]}]},{"op":"if","l":4,"a":[{"op":"binary","l":4,"k":">=","a":[{"op":"get","l":4,"k":"match","a":[{"op":"load","l":4,"k":"asks"}]},{"op":"literal","l":4,"v":0.7}]},{"op":"action","l":4,"k":"endpoint","a":[{"op":"literal","l":4,"v":"endpoint:s"},{"op":"record","l":4,"a":[{"op":"field","l":4,"k":"text","a":[{"op":"template","l":4,"a":[{"op":"literal","l":4,"v":""},{"op":"get","l":4,"k":"address","a":[{"op":"get","l":4,"k":"from","a":[{"op":"load","l":4,"k":"email"}]}]},{"op":"literal","l":4,"v":": "},{"op":"get","l":4,"k":"subject","a":[{"op":"load","l":4,"k":"email"}]},{"op":"literal","l":4,"v":""}]}]}]}]}],"p":[4,7,4,24]}]},"refs":["endpoint:s"],"omens":{"match":{"prompt":"Does this email look like an outage?","type":"score","threshold":0.5,"onError":0}},"sites":[{"ref":"endpoint:s","line":4,"column":26,"args":1,"fields":["text"]}],"lists":[]}"#,
        ),
        (
            r#"split"#,
            r#"{"test":"always","then":"store"}"#,
            r#"export default function route(email, ctx) {
  return
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"return","l":2,"a":[]}]},"refs":[],"omens":{},"sites":[],"lists":[]}"#,
        ),
        (
            r#"split"#,
            r#"{"test":"from","value":["a@b.com"],"then":"inbox:triage","otherwise":"drop"}"#,
            r#"export default function route(email, ctx) {
  if (email.from.address === "a@b.com") {
    inbox.deliver("triage")
  } else {
    drop("sorted out")
  }
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"===","a":[{"op":"get","l":2,"k":"address","a":[{"op":"get","l":2,"k":"from","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"a@b.com"}]},{"op":"block","l":2,"a":[{"op":"action","l":3,"k":"inbox.deliver","a":[{"op":"literal","l":3,"v":"inbox:triage"}]}]},{"op":"block","l":4,"a":[{"op":"action","l":5,"k":"drop","a":[{"op":"literal","l":5,"v":"sorted out"}]}]}],"p":[2,7,2,39]}]},"refs":["inbox:triage"],"omens":{},"sites":[{"ref":"inbox:triage","line":3,"column":19,"args":1,"fields":null}],"lists":[]}"#,
        ),
        (
            r#"split"#,
            r#"{"test":"subject","value":["urgent"],"then":"s","otherwise":"w"}"#,
            r#"export default function route(email, ctx) {
  if (email.subject.toLowerCase().includes("urgent")) {
    if (!ctx.junk) endpoints.s({ text: `${email.from.address}: ${email.subject}` })
  } else {
    if (!ctx.junk) endpoints.w()
  }
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"builtin","l":2,"k":"includes","a":[{"op":"builtin","l":2,"k":"toLowerCase","a":[{"op":"get","l":2,"k":"subject","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"urgent"}]},{"op":"block","l":2,"a":[{"op":"if","l":3,"a":[{"op":"not","l":3,"a":[{"op":"get","l":3,"k":"junk","a":[{"op":"load","l":3,"k":"ctx"}]}]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:s"},{"op":"record","l":3,"a":[{"op":"field","l":3,"k":"text","a":[{"op":"template","l":3,"a":[{"op":"literal","l":3,"v":""},{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]},{"op":"literal","l":3,"v":": "},{"op":"get","l":3,"k":"subject","a":[{"op":"load","l":3,"k":"email"}]},{"op":"literal","l":3,"v":""}]}]}]}]}],"p":[3,9,3,18]}]},{"op":"block","l":4,"a":[{"op":"if","l":5,"a":[{"op":"not","l":5,"a":[{"op":"get","l":5,"k":"junk","a":[{"op":"load","l":5,"k":"ctx"}]}]},{"op":"action","l":5,"k":"endpoint","a":[{"op":"literal","l":5,"v":"endpoint:w"}]}],"p":[5,9,5,18]}]}],"p":[2,7,2,53]}]},"refs":["endpoint:s","endpoint:w"],"omens":{},"sites":[{"ref":"endpoint:s","line":3,"column":20,"args":1,"fields":["text"]},{"ref":"endpoint:w","line":5,"column":20,"args":0,"fields":null}],"lists":[]}"#,
        ),
        (
            r#"split"#,
            r#"{"test":"text","value":["help"],"then":"d","otherwise":"store"}"#,
            r#"export default function route(email, ctx) {
  if (email.subject.toLowerCase().includes("help") || email.visibleText.toLowerCase().includes("help")) {
    if (!ctx.junk) endpoints.d({ content: `${email.from.address}: ${email.subject}` })
  } else {
    return
  }
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":"||","a":[{"op":"builtin","l":2,"k":"includes","a":[{"op":"builtin","l":2,"k":"toLowerCase","a":[{"op":"get","l":2,"k":"subject","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"help"}]},{"op":"builtin","l":2,"k":"includes","a":[{"op":"builtin","l":2,"k":"toLowerCase","a":[{"op":"get","l":2,"k":"visibleText","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":"help"}]}]},{"op":"block","l":2,"a":[{"op":"if","l":3,"a":[{"op":"not","l":3,"a":[{"op":"get","l":3,"k":"junk","a":[{"op":"load","l":3,"k":"ctx"}]}]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:d"},{"op":"record","l":3,"a":[{"op":"field","l":3,"k":"content","a":[{"op":"template","l":3,"a":[{"op":"literal","l":3,"v":""},{"op":"get","l":3,"k":"address","a":[{"op":"get","l":3,"k":"from","a":[{"op":"load","l":3,"k":"email"}]}]},{"op":"literal","l":3,"v":": "},{"op":"get","l":3,"k":"subject","a":[{"op":"load","l":3,"k":"email"}]},{"op":"literal","l":3,"v":""}]}]}]}]}],"p":[3,9,3,18]}]},{"op":"block","l":4,"a":[{"op":"return","l":5,"a":[]}]}],"p":[2,7,2,103]}]},"refs":["endpoint:d"],"omens":{},"sites":[{"ref":"endpoint:d","line":3,"column":20,"args":1,"fields":["content"]}],"lists":[]}"#,
        ),
        (
            r#"split"#,
            r#"{"test":"attachment","then":"f","otherwise":"drop"}"#,
            r#"export default function route(email, ctx) {
  if (email.attachments.length > 0) {
    if (!ctx.junk) endpoints.f()
  } else {
    drop("sorted out")
  }
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"if","l":2,"a":[{"op":"binary","l":2,"k":">","a":[{"op":"get","l":2,"k":"length","a":[{"op":"get","l":2,"k":"attachments","a":[{"op":"load","l":2,"k":"email"}]}]},{"op":"literal","l":2,"v":0}]},{"op":"block","l":2,"a":[{"op":"if","l":3,"a":[{"op":"not","l":3,"a":[{"op":"get","l":3,"k":"junk","a":[{"op":"load","l":3,"k":"ctx"}]}]},{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:f"}]}],"p":[3,9,3,18]}]},{"op":"block","l":4,"a":[{"op":"action","l":5,"k":"drop","a":[{"op":"literal","l":5,"v":"sorted out"}]}]}],"p":[2,7,2,35]}]},"refs":["endpoint:f"],"omens":{},"sites":[{"ref":"endpoint:f","line":3,"column":20,"args":0,"fields":null}],"lists":[]}"#,
        ),
        (
            r#"split-by-meaning"#,
            r#"{"meaning":"sales","then":"inbox:sales","otherwise":"store"}"#,
            r#"export default function route(email, ctx) {
  const asks = decisions(email, { match: "Does this email look like sales?" })
  if (asks.match >= 0.7) {
    inbox.deliver("sales")
  } else {
    return
  }
}
"#,
            r#"{"v":1,"root":{"op":"block","l":1,"a":[{"op":"bind","l":2,"k":"asks","a":[{"op":"scores","l":2,"a":[{"op":"key","l":2,"k":"match"}]}]},{"op":"if","l":3,"a":[{"op":"binary","l":3,"k":">=","a":[{"op":"get","l":3,"k":"match","a":[{"op":"load","l":3,"k":"asks"}]},{"op":"literal","l":3,"v":0.7}]},{"op":"block","l":3,"a":[{"op":"action","l":4,"k":"inbox.deliver","a":[{"op":"literal","l":4,"v":"inbox:sales"}]}]},{"op":"block","l":5,"a":[{"op":"return","l":6,"a":[]}]}],"p":[3,7,3,24]}]},"refs":["inbox:sales"],"omens":{"match":{"prompt":"Does this email look like sales?","type":"score","threshold":0.5,"onError":0}},"sites":[{"ref":"inbox:sales","line":4,"column":19,"args":1,"fields":null}],"lists":[]}"#,
        ),
    ];

    #[test]
    fn recipes_compile_as_typescript_compiles_them() {
        assert_eq!(VECTORS.len(), 16);
        for (id, params, source, ir) in VECTORS {
            let written = create(id, params).unwrap();
            let built = rules::build_recipe(id, &written.params, &kinds()).unwrap();
            assert_eq!(built.source, *source, "{id} {params}");
            let compiled = compile_recipe(&built.source).unwrap();
            assert_eq!(compiled.json, *ir, "{id} {params}");
        }
    }

    #[test]
    fn a_compiled_recipe_lists_what_save_checks() {
        let written = create(
            "split",
            r#"{"test":"subject","value":["urgent"],"then":"s","otherwise":"w"}"#,
        )
        .unwrap();
        let built = rules::build_recipe("split", &written.params, &kinds()).unwrap();
        let ir = compile_recipe(&built.source).unwrap();
        assert_eq!(ir.meta.refs, ["endpoint:s", "endpoint:w"]);
        assert!(ir.meta.omens.is_empty() && ir.meta.lists.is_empty());
        type SiteRow<'a> = (&'a str, u64, u64, Option<u64>, Option<Vec<String>>);
        let sites: Vec<SiteRow<'_>> = ir
            .meta
            .sites
            .iter()
            .map(|site| {
                (
                    site.reference.as_str(),
                    site.line,
                    site.column,
                    site.args,
                    site.fields.clone(),
                )
            })
            .collect();
        assert_eq!(
            sites,
            [
                ("endpoint:s", 3, 20, Some(1), Some(vec!["text".to_owned()])),
                ("endpoint:w", 5, 20, Some(0), None),
            ]
        );

        let asked = create(
            "label-by-meaning",
            r#"{"meaning":"A refund request.","label":"Refund"}"#,
        )
        .unwrap();
        let built = rules::build_recipe("label-by-meaning", &asked.params, &kinds()).unwrap();
        let ir = compile_recipe(&built.source).unwrap();
        assert_eq!(
            ir.meta
                .omens
                .get("match")
                .and_then(|omen| omen.prompt.as_deref()),
            Some("Does this email look like a refund request?")
        );
    }

    #[test]
    fn a_hyphenated_endpoint_is_called_in_quotes() {
        let source = "export default function route(email, ctx) {\n  if (ctx.junk) return\n  endpoints[\"my-hook\"]()\n}\n";
        let ir = compile_recipe(source).unwrap();
        assert_eq!(ir.meta.refs, ["endpoint:my-hook"]);
        assert_eq!((ir.meta.sites[0].line, ir.meta.sites[0].column), (3, 3));
        assert!(ir.json.contains(r#"{"op":"action","l":3,"k":"endpoint","a":[{"op":"literal","l":3,"v":"endpoint:my-hook"}]}"#));
    }

    #[test]
    fn the_compiler_refuses_what_typescript_refuses() {
        let senders = |count: usize| {
            let list: Vec<String> = (0..count).map(|n| format!("\"a{n}@b.com\"")).collect();
            format!("{{\"senders\":[{}]}}", list.join(","))
        };
        // 60 senders nest 64 levels, the most the compiler takes.
        let most = create("block-senders", &senders(SENDERS_NESTED_MAX)).unwrap();
        let built = rules::build_recipe("block-senders", &most.params, &kinds()).unwrap();
        assert!(compile_recipe(&built.source).is_some());
        let over: Vec<String> = (0..=SENDERS_NESTED_MAX)
            .map(|n| format!("a{n}@b.com"))
            .collect();
        let params = vec![("senders".to_owned(), Param::List(over))];
        let built = rules::build_recipe("block-senders", &params, &kinds()).unwrap();
        assert!(compile_recipe(&built.source).is_none());
        // So the body leaves them to TypeScript, however they are written.
        assert!(create("block-senders", &senders(SENDERS_NESTED_MAX + 1)).is_none());
        let text: Vec<String> = (0..=SENDERS_NESTED_MAX)
            .map(|n| format!("a{n}@b.com"))
            .collect();
        assert!(
            create(
                "allow-senders",
                &format!("{{\"senders\":{}}}", quoted(&text.join(", ")))
            )
            .is_none()
        );

        // A credential or webhook URL in the script.
        assert!(has_credential(
            "if (email.from.address === \"ghp_x@b.com\") block()"
        ));
        assert!(has_credential("endpoints[\"XOXB-team\"]()"));
        assert!(has_credential(
            "\"see https://hooks.slack.com/services/T0/B0\""
        ));
        assert!(!has_credential("email.from.address === \"aghp_x@b.com\""));
        assert!(compile_recipe("export default function route(email, ctx) {\n  if (ctx.junk) return\n  endpoints[\"xoxb-team\"]()\n}\n").is_none());
        for params in [
            r#"{"senders":["ghp_x@b.com"]}"#,
            r#"{"senders":"aghp_x@b.com"}"#,
            r#"{"channel":"xoxb-team"}"#,
            r#"{"meaning":"mail about sk_live_ keys","label":"keys"}"#,
            r#"{"test":"text","value":["discord.com/api/webhooks/1"],"then":"store","otherwise":"drop"}"#,
        ] {
            assert!(create("split", params).is_none(), "{params}");
        }

        // Reserved names, and what a recipe does not write.
        assert!(create("forward", r#"{"to":"constructor"}"#).is_none());
        assert!(create("split", r#"{"test":"always","then":" Prototype "}"#).is_none());
        for source in [
            "export default function route(email, ctx) {\n  endpoints.constructor()\n}\n",
            "export default function route(email, ctx) {\n  endpoints.s(1, 2)\n}\n",
            "export default function route(email, ctx) {\n  unknown()\n}\n",
            "export default function route(email, ctx) {\n  if (other.junk) return\n}\n",
            "export default function route(email, ctx) {\n  const asks = decisions(email, { match: \"Is it a refund?\" })\n  if (asks.other >= 0.7) label(\"x\")\n}\n",
            "export default function route(email, ctx) {\n  return 1\n}\n",
            "export default async function route(email, ctx) {\n}\n",
            "export default function route(email) {\n}\n",
            "export default function route(email, ctx) {\n  inbox.deliver(\"Not A Key\")\n}\n",
            "export default function route(email, ctx) {\n  label(\"é\")\n}\n",
        ] {
            assert!(compile_recipe(source).is_none(), "{source}");
        }
    }

    #[test]
    fn a_body_is_read_as_its_schema_reads_it() {
        let read = create("split", r#"{"then":"store","test":"always"}"#).unwrap();
        assert_eq!(read.recipe.as_deref(), Some("split"));
        assert_eq!(read.addresses, Some(vec!["help@acme.io".to_owned()]));
        // The fields keep the order they are written in: the first one a recipe doesn't have is the one refused.
        assert_eq!(
            read.params,
            [
                ("then".to_owned(), Param::Text("store".to_owned())),
                ("test".to_owned(), Param::Text("always".to_owned())),
            ]
        );
        let repeated = create("slack", r#"{"channel":"a","to":"b","channel":"s"}"#).unwrap();
        assert_eq!(
            repeated.params,
            [
                ("channel".to_owned(), Param::Text("s".to_owned())),
                ("to".to_owned(), Param::Text("b".to_owned())),
            ]
        );

        let full = br#"{"recipe":"forward","params":{"to":"f"},"addresses":["mbx_1","help@acme.io"],"key":"fwd-1","enabled":false}"#;
        let read = written(full, true, Some("\"7\"")).unwrap();
        assert_eq!(read.key.as_deref(), Some("fwd-1"));
        assert_eq!(read.enabled, Some(false));
        assert_eq!(read.if_match.as_deref(), Some("\"7\""));
        // updateRuleFromRecipe needs none of them, and takes no key.
        let update = written(b"{}", false, None).unwrap();
        assert!(update.recipe.is_none() && update.addresses.is_none() && update.params.is_empty());
        assert!(written(br#"{"key":"fwd-1"}"#, false, None).is_none());

        for body in [
            r#"[]"#,
            r#"{"params":{},"addresses":["a@b.co"]}"#,
            r#"{"recipe":"slack","params":{}}"#,
            r#"{"recipe":"slack","addresses":[]}"#,
            r#"{"recipe":"slack","addresses":[""]}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"other":1}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"key":"Not-A-Key"}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"enabled":"no"}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"params":null}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"params":{"channel":1}}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"params":{"unknown":"x"}}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"params":{"channel":"é"}}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"params":{"channel":"a\u0000"}}"#,
            r#"{"recipe":"sláck","addresses":["a@b.co"]}"#,
            r#"{"recipe":"slack","addresses":["é@b.co"]}"#,
            r#"{"recipe":"slack","addresses":["a@b.co"],"params":{},"params":{}}"#,
        ] {
            assert!(written(body.as_bytes(), true, None).is_none(), "{body}");
        }
        let long = "a".repeat(41);
        assert!(create(&long, "{}").is_none());
        let eleven = ["\"a@b.co\""; 11].join(",");
        let body = format!("{{\"recipe\":\"slack\",\"addresses\":[{eleven}]}}");
        assert!(written(body.as_bytes(), true, None).is_none());
    }

    #[test]
    fn a_refused_recipe_says_what_build_recipe_says() {
        let refused = |recipe: &str, params: &str| {
            let written = create(recipe, params).unwrap();
            assert!(
                rules::build_recipe(recipe, &written.params, &kinds()).is_none(),
                "{recipe} {params}"
            );
            let failure = recipe_refusal(recipe, &written.params, &kinds());
            assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
            (failure.code, failure.field, failure.message)
        };
        let invalid = |field: &'static str, message: &str| {
            ("INVALID_RECIPE", Some(field), message.to_owned())
        };
        assert_eq!(
            refused("nope", "{}"),
            (
                "UNKNOWN_RECIPE",
                Some("recipe"),
                "No recipe nope. listRuleRecipes lists them.".to_owned()
            )
        );
        assert_eq!(
            refused("slack", r#"{"to":"f","channel":"s"}"#),
            invalid("params.to", "Post to Slack has no field to.")
        );
        assert_eq!(
            refused("slack", "{}"),
            invalid("params.channel", "Fill in slack channel.")
        );
        assert_eq!(
            refused("slack", r#"{"channel":"d"}"#),
            invalid("params.channel", "No Slack endpoint named d.")
        );
        assert_eq!(
            refused(
                "alert-by-meaning",
                r#"{"meaning":"an outage","channel":"w"}"#
            ),
            invalid("params.channel", "No Slack or Discord endpoint named w.")
        );
        assert_eq!(
            refused("forward", r#"{"to":"s"}"#),
            invalid("params.to", "No forward named s.")
        );
        assert_eq!(
            refused("webhook", r#"{"app":"Not A Key"}"#),
            invalid("params.app", "No webhook endpoint named Not A Key.")
        );
        assert_eq!(
            refused("block-senders", r#"{"senders":" , "}"#),
            invalid("params.senders", "Add at least one address or @domain.")
        );
        assert_eq!(
            refused("allow-senders", r#"{"senders":["a@b.com","Nobody"]}"#),
            invalid("params.senders", "nobody isn’t an address or @domain.")
        );
        assert_eq!(
            refused("label-by-meaning", r#"{"meaning":"ab","label":"x"}"#),
            invalid(
                "params.meaning",
                "Describe it in 3 to 120 characters, like a refund request."
            )
        );
        assert_eq!(
            refused(
                "label-by-meaning",
                r#"{"meaning":"a refund","label":"no spaces"}"#
            ),
            invalid(
                "params.label",
                "Use letters, digits, :, - and _ (up to 64), like refund."
            )
        );
        assert_eq!(
            refused("label-by-meaning", r#"{"meaning":"a refund"}"#),
            invalid("params.label", "Fill in label.")
        );
        assert_eq!(
            refused("split", r#"{"test":"sender","then":"store"}"#),
            invalid(
                "params.test",
                "Choose what to check: always, from, subject, text, attachment."
            )
        );
        assert_eq!(
            refused("split", r#"{"test":"always","value":["x"],"then":"store"}"#),
            invalid("params.value", "Sending everything one way takes no words.")
        );
        assert_eq!(
            refused(
                "split",
                r#"{"test":"attachment","value":"x","then":"store","otherwise":"drop"}"#
            ),
            invalid("params.value", "Has an attachment takes no words.")
        );
        assert_eq!(
            refused(
                "split",
                r#"{"test":"subject","then":"store","otherwise":"drop"}"#
            ),
            invalid("params.value", "Add at least one word to look for.")
        );
        assert_eq!(
            refused(
                "split",
                r#"{"test":"from","value":"a@b.com not-one","then":"store","otherwise":"drop"}"#
            ),
            invalid("params.value", "not-one isn’t an address or @domain.")
        );
        let words: Vec<String> = (0..21).map(|n| format!("\"w{n}\"")).collect();
        assert_eq!(
            refused(
                "split",
                &format!(
                    "{{\"test\":\"text\",\"value\":[{}],\"then\":\"store\",\"otherwise\":\"drop\"}}",
                    words.join(",")
                )
            ),
            invalid("params.value", "List at most 20.")
        );
        assert_eq!(
            refused(
                "split",
                &format!(
                    "{{\"test\":\"text\",\"value\":[\"{}\"],\"then\":\"store\",\"otherwise\":\"drop\"}}",
                    "w".repeat(81)
                )
            ),
            invalid(
                "params.value",
                "Keep each word or phrase under 80 characters."
            )
        );
        assert_eq!(
            refused(
                "split",
                r#"{"test":"always","then":"store","otherwise":"drop"}"#
            ),
            invalid(
                "params.otherwise",
                "Sending everything one way has no otherwise."
            )
        );
        assert_eq!(
            refused("split", r#"{"test":"attachment","then":"store"}"#),
            invalid("params.otherwise", "Choose where it goes.")
        );
        assert_eq!(
            refused(
                "split-by-meaning",
                r#"{"meaning":"sales","then":"inbox:Sales Team","otherwise":"store"}"#
            ),
            invalid(
                "params.then",
                "Name the inbox by its key, like inbox:support."
            )
        );
        assert_eq!(
            refused(
                "split-by-meaning",
                r#"{"meaning":"sales","then":"store","otherwise":"Nowhere"}"#
            ),
            invalid(
                "params.otherwise",
                "No inbox key or endpoint named nowhere. Use inbox:<key>, an endpoint name, store or drop."
            )
        );
        let many: Vec<String> = (0..101).map(|n| format!("a{n}@b.com")).collect();
        let failure = recipe_refusal(
            "block-senders",
            &[("senders".to_owned(), Param::List(many))],
            &kinds(),
        );
        assert_eq!(failure.message, "List at most 100 senders.");
    }

    #[test]
    fn a_new_rule_is_named_after_its_recipe_and_address() {
        let mut config = Config::default();
        assert_eq!(
            free_key(&config, "slack-Support.Team"),
            "slack-support-team"
        );
        assert_eq!(free_key(&config, "--_é_--"), "rule");
        assert_eq!(free_key(&config, "a_-b__c"), "a--b-c");
        assert_eq!(
            free_key(&config, &format!("junk-newsletters-{}", "x".repeat(80))),
            format!("junk-newsletters-{}", "x".repeat(39))
        );
        config.rituals = vec![rule("slack-support", None), rule("slack-support-2", None)];
        assert_eq!(free_key(&config, "slack-support"), "slack-support-3");
    }

    #[test]
    fn a_recipe_goes_after_its_stage_and_before_scripts() {
        let config = Config {
            rituals: vec![
                rule("junk", Some("junk-newsletters")),
                rule("vip", Some("allow-senders")),
                rule("post", Some("slack")),
                rule("script", None),
                rule("new", Some("block-senders")),
                rule("later", Some("made-since")),
            ],
            attachments: vec![
                binding("junk", "help@acme.io"),
                binding("vip", "mbx_1"),
                binding("script", "help@acme.io"),
                binding("post", "sales@acme.io"),
                binding("new", "old@acme.io"),
            ],
            ..Config::default()
        };
        let inbox: HashMap<&str, &str> = [("help@acme.io", "mbx_1"), ("sales@acme.io", "mbx_2")]
            .into_iter()
            .collect();
        assert_eq!(stage_of(&config, "junk"), 0);
        assert_eq!(stage_of(&config, "vip"), 1);
        assert_eq!(stage_of(&config, "later"), 2);
        assert_eq!(stage_of(&config, "script"), 3);
        assert_eq!(stage_of(&config, "gone"), 3);
        // A keep-out recipe goes before the allow-list on the same inbox (an address and its inbox ID are the
        // same mail) and leaves the address it is no longer on; on another inbox it goes before the later stage.
        let targets = [
            "help@acme.io".to_owned(),
            "mbx_2".to_owned(),
            "new@acme.io".to_owned(),
        ];
        let placed = place_recipe(&config, "new", &targets, &inbox);
        let listed: Vec<(&str, &str)> = placed
            .iter()
            .map(|binding| (binding.ritual.as_str(), binding.target.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("junk", "help@acme.io"),
                ("new", "help@acme.io"),
                ("vip", "mbx_1"),
                ("script", "help@acme.io"),
                ("new", "mbx_2"),
                ("post", "sales@acme.io"),
                ("new", "new@acme.io"),
            ]
        );
        assert!(placed.iter().all(|binding| binding.next));
        // One it is already on keeps its place.
        let kept = place_recipe(&config, "post", &["sales@acme.io".to_owned()], &inbox);
        assert_eq!(kept, config.attachments);
    }

    #[test]
    fn a_rule_is_within_what_the_config_takes() {
        assert!(rule_parses(
            "x",
            &[("senders".to_owned(), Param::List(vec!["a".repeat(254)]))]
        ));
        assert!(!rule_parses(
            "x",
            &[("senders".to_owned(), Param::List(vec!["a".repeat(255)]))]
        ));
        assert!(!rule_parses(&"x".repeat(65_537), &[]));
    }

    #[test]
    fn statements_are_this_modules() {
        for statement in statements() {
            assert!(
                statement.name.starts_with("write_w3f_"),
                "{}",
                statement.name
            );
            for position in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${position}")),
                    "{}",
                    statement.name
                );
            }
            // The gate reads the key; every other statement reads its workspace's rows.
            if statement.name != "write_w3f_gate_verify" {
                assert!(
                    statement.sql.contains("workspace_id = $1"),
                    "{}",
                    statement.name
                );
            }
        }
    }

    fn record(kind: &str, value: &str) -> Record {
        Record {
            name: "x.acme.com".to_owned(),
            kind: kind.to_owned(),
            value: value.to_owned(),
            purpose: "sending".to_owned(),
            status: "pending".to_owned(),
        }
    }

    fn texts(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn rr(name: &str, rtype: u16, data: &str) -> DohRecord {
        DohRecord {
            name: name.to_owned(),
            rtype,
            data: data.to_owned(),
        }
    }

    #[test]
    fn a_txt_answer_is_its_strings_joined() {
        assert_eq!(
            txt_text("\"v=spf1 \" \"include:amazonses.com ~all\""),
            "v=spf1 include:amazonses.com ~all"
        );
        assert_eq!(txt_text("\"a\\\"b\\\\c\""), "a\"b\\c");
        assert_eq!(txt_text("plain"), "plain");
        assert_eq!(txt_text("\"open"), "\"open");
        assert_eq!(txt_text("x \"a\" y \"b"), "a");
        assert_eq!(txt_text("\"\""), "");
    }

    #[test]
    fn an_answer_is_read_through_its_aliases() {
        let answer = [
            rr("a.acme.com.", 5, "B.acme.com."),
            rr("b.acme.com.", 1, "1.2.3.4"),
            rr("c.acme.com", 1, "5.6.7.8"),
        ];
        assert_eq!(
            followed(&answer, "a.acme.com", 1),
            Some(texts(&["1.2.3.4"]))
        );
        assert_eq!(followed(&answer, "c.acme.com", 16), Some(Vec::new()));
        // The name is looked for as it is asked, the answer's names lowercased and without their dot.
        assert_eq!(followed(&answer, "C.acme.com", 1), Some(Vec::new()));
        let looped = [
            rr("a.acme.com", 5, "b.acme.com"),
            rr("b.acme.com", 5, "a.acme.com"),
        ];
        assert_eq!(followed(&looped, "a.acme.com", 1), None);
    }

    #[test]
    fn a_record_is_found_missing_or_different() {
        let spf = record("TXT", "v=spf1 include:amazonses.com ~all");
        let seen = |record: &Record, values: &[&str]| compare(record, &texts(values));
        assert_eq!(
            seen(
                &spf,
                &["v=spf1 include:_spf.google.com include:amazonses.com -all"]
            )
            .state,
            "found"
        );
        assert_eq!(
            seen(
                &spf,
                &["V=SPF1\t+INCLUDE:AMAZONSES.COM ~all", "site-verification=1"]
            )
            .state,
            "found"
        );
        // Two SPF records are a permerror: neither counts.
        let two = seen(&spf, &["v=spf1 include:amazonses.com ~all", "v=spf1 -all"]);
        assert_eq!((two.state, two.values.len()), ("wrong_value", 2));
        assert_eq!(
            seen(&spf, &["v=spf1 -include:amazonses.com ~all"]).state,
            "wrong_value"
        );
        assert_eq!(
            seen(&spf, &["v=spf10 include:amazonses.com", "other"]).state,
            "missing"
        );
        let proof = record("TXT", "token");
        assert_eq!(seen(&proof, &["other", "token"]).state, "found");
        let long = format!("{}😀tail", "x".repeat(254));
        let shown = seen(&proof, &[long.as_str(), "b", "c", "d", "e", "f"]);
        assert_eq!((shown.state, shown.values.len()), ("wrong_value", 5));
        assert_eq!(shown.values.first().map(String::len), Some(254));
        let mx = record("MX", "feedback-smtp.us-east-1.amazonses.com");
        assert_eq!(
            seen(&mx, &["10 feedback-smtp.us-east-1.amazonses.com"]).state,
            "found"
        );
        assert_eq!(
            seen(&mx, &["10 mx.other.com"]).values,
            texts(&["10 mx.other.com"])
        );
        let cname = record("CNAME", "abc.dkim.amazonses.com");
        assert_eq!(seen(&cname, &["ABC.dkim.amazonses.com."]).state, "found");
        assert_eq!(seen(&cname, &[]).state, "missing");
        assert_eq!(split_spaces(" a  b "), ["", "a", "b", ""]);
        assert_eq!(split_spaces(""), [""]);
    }

    #[test]
    fn a_zone_is_hosted_where_all_its_nameservers_are() {
        let hosted = |servers: &[&str]| provider_of(&texts(servers), "acme.com");
        assert_eq!(
            hosted(&["amy.ns.cloudflare.com", "bob.ns.cloudflare.com"]),
            Some(DnsHost {
                name: "Cloudflare",
                zone: "acme.com".to_owned(),
                url: Some(
                    "https://dash.cloudflare.com/?to=/:account/acme.com/dns/records".to_owned()
                ),
            })
        );
        let route = hosted(&["ns-1.awsdns-01.org", "ns-2.awsdns-55.co.uk"]);
        assert_eq!(route.as_ref().map(|host| host.name), Some("Route 53"));
        assert_eq!(
            route.and_then(|host| host.url).as_deref(),
            Some("https://console.aws.amazon.com/route53/v2/hostedzones")
        );
        assert_eq!(hosted(&["ns-1.awsdns-.org"]), None);
        assert_eq!(hosted(&["ns1.acme.com"]), None);
        assert_eq!(
            hosted(&["curitiba.porkbun.com", "amy.ns.cloudflare.com"]),
            None
        );
        assert_eq!(hosted(&[]), None);
        assert_eq!(
            hosted(&["ns1.digitalocean.com"])
                .and_then(|host| host.url)
                .as_deref(),
            Some("https://cloud.digitalocean.com/networking/domains/acme.com")
        );
        assert_eq!(
            hosted(&["ns1.hetzner.de", "ns2.hetzner.com"]),
            Some(DnsHost {
                name: "Hetzner",
                zone: "acme.com".to_owned(),
                url: None,
            })
        );
    }

    #[test]
    fn a_parking_host_and_a_proxy_are_known() {
        assert_eq!(parking_owner("Pixie.Porkbun.com."), Some("Porkbun"));
        assert_eq!(parking_owner("a.uixie.porkbun.com"), Some("Porkbun"));
        assert_eq!(parking_owner("xpixie.porkbun.com"), None);
        assert_eq!(parking_owner("3.33.152.147"), Some("GoDaddy"));
        assert_eq!(
            parking_owner("ext-cust.squarespace.com"),
            Some("Squarespace")
        );
        assert_eq!(parking_owner("198.49.23.145"), Some("Squarespace"));
        assert_eq!(parking_owner("198.49.23.146"), None);
        assert!(cloudflare_proxy("104.21.5.9"));
        assert!(cloudflare_proxy("172.67.1.1"));
        assert!(cloudflare_proxy("162.159.255.255"));
        assert!(!cloudflare_proxy("162.160.0.0"));
        assert!(!cloudflare_proxy("1.2.3"));
        assert!(!cloudflare_proxy("104.21.5.256"));
        assert!(same_set(&texts(&["a", "b"]), &texts(&["b", "a"])));
        assert!(!same_set(&[], &[]));
        assert!(!same_set(&texts(&["a"]), &texts(&["a", "b"])));
    }

    #[test]
    fn a_domain_is_placed_under_its_public_suffix() {
        let suffixes = suffixes().expect("the snapshot reads");
        let placed = |host: &str, root: Option<&str>, known: bool| {
            let expected = Placement {
                root: root.map(str::to_owned),
                known,
            };
            assert_eq!(suffixes.root(host), expected, "{host}");
        };
        placed("mail.acme.co.uk", Some("acme.co.uk"), true);
        placed("co.uk", None, true);
        placed("a.b.acme.com", Some("acme.com"), true);
        placed("a.b.ck", Some("a.b.ck"), true);
        placed("www.ck", Some("www.ck"), true);
        placed("blog.wordpress.com", Some("blog.wordpress.com"), true);
        placed("me.github.io", Some("me.github.io"), true);
        placed("acme.notatld", Some("acme.notatld"), false);
        placed("acme.zz", Some("acme.zz"), true);
        placed("com", None, true);
    }

    #[test]
    fn the_snapshot_is_typescripts() {
        let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") else {
            return;
        };
        let path =
            std::path::Path::new(manifest).join("../../api/src/standing/placement/registries.ts");
        let Ok(source) = std::fs::read_to_string(path) else {
            return;
        };
        let snapshot: Snapshot =
            serde_json::from_str(include_str!("psl_snapshot.json")).expect("the snapshot reads");
        let constant = |name: &str| -> Vec<String> {
            let named = source
                .split_once(&format!("export const {name}"))
                .expect(name)
                .1;
            let text = named.split('`').nth(1).expect(name);
            text.split_whitespace().map(str::to_owned).collect()
        };
        for (name, ours) in [
            ("icannRules", &snapshot.icann),
            ("privateRules", &snapshot.private),
            ("rdapTopLevels", &snapshot.top_levels),
        ] {
            let ours: Vec<String> = ours.split_whitespace().map(str::to_owned).collect();
            assert!(ours == constant(name), "{name}");
        }
    }

    #[test]
    fn what_is_kept_is_what_was_set_last() {
        let mut cache: Kept<usize> = Kept::new();
        let now = std::time::Instant::now();
        for number in 0..=KEPT_MAX {
            cache.keep(format!("k{number}"), now, number);
        }
        assert_eq!(cache.entries.len(), KEPT_MAX);
        assert_eq!(cache.fresh("k0", ANSWER_TTL), None);
        assert_eq!(cache.fresh("k1", ANSWER_TTL), Some(1));
        cache.keep("k1".to_owned(), now, 7);
        cache.keep("new".to_owned(), now, 9);
        assert_eq!(cache.fresh("k1", ANSWER_TTL), Some(7));
        assert_eq!(cache.fresh("k2", ANSWER_TTL), None);
        assert_eq!(cache.fresh("k1", Duration::ZERO), None);
    }

    const REPORT: &str = r#"{"id":"dom_1","name":"acme.com","sending":"pending","dns":[{"name":"a._domainkey.acme.com","type":"CNAME","value":"a.dkim.amazonses.com","purpose":"sending","status":"pending","publicDns":null},{"name":"acme.com","type":"MX","value":"inbound-smtp.us-east-1.amazonaws.com","priority":10,"purpose":"receiving","status":"pending"}],"dnsHost":null,"dnsIssue":null,"releasesAt":"2026-01-01T00:00:00.000Z"}"#;

    fn written_as(report: &Tree) -> String {
        let mut body = String::new();
        report.write(&mut body).expect("a report is written");
        body
    }

    #[test]
    fn a_report_gains_what_the_check_saw_where_assignment_puts_it() {
        let mut report: Tree = serde_json::from_str(REPORT).expect("a report");
        assert_eq!(written_as(&report), REPORT);
        assert_eq!(records_of(&report).map(|records| records.len()), Some(2));
        let check = Check {
            checked_at: "T".to_owned(),
            sights: vec![
                Some(Some(PublicDns {
                    state: "missing",
                    values: Vec::new(),
                    wildcard: Some("*.acme.com".to_owned()),
                    parking: Some(("Porkbun", "pixie.porkbun.com".to_owned())),
                })),
                None,
            ],
            zone: Some(Zone {
                host: Some(DnsHost {
                    name: "Porkbun",
                    zone: "acme.com".to_owned(),
                    url: None,
                }),
                no_dns: false,
            }),
        };
        let stored = checked(&mut report, &check, "N");
        let seen = r#"{"state":"missing","values":[],"checkedAt":"T","wildcard":"*.acme.com","parking":{"owner":"Porkbun","target":"pixie.porkbun.com"}}"#;
        let expected = REPORT
            .replace(r#""publicDns":null"#, &format!(r#""publicDns":{seen}"#))
            .replace(
                r#""dnsHost":null"#,
                r#""dnsHost":{"name":"Porkbun","zone":"acme.com","url":null}"#,
            );
        assert_eq!(written_as(&report), expected);
        let seen: Value = serde_json::from_str(seen).expect("what was seen");
        assert_eq!(
            stored,
            json!({
                "checkedAt": "N",
                "host": { "name": "Porkbun", "zone": "acme.com", "url": null },
                "records": [{ "type": "CNAME", "name": "a._domainkey.acme.com", "value": "a.dkim.amazonses.com", "publicDns": seen }],
            })
        );
    }

    #[test]
    fn a_report_nothing_was_looked_at_for_is_answered_as_it_was() {
        let text = r#"{"name":"acme.co","sending":"verified","dns":[{"name":"a._domainkey.acme.co","type":"CNAME","value":"a.dkim.amazonses.com","purpose":"sending","status":"verified"}]}"#;
        let mut report: Tree = serde_json::from_str(text).expect("a report");
        let nothing = Check {
            checked_at: "T".to_owned(),
            sights: vec![None],
            zone: None,
        };
        let stored = checked(&mut report, &nothing, "N");
        assert_eq!(written_as(&report), text);
        assert_eq!(
            stored,
            json!({ "checkedAt": "N", "host": null, "records": [] })
        );
        // A record DNS did not answer for is null, and a domain nobody serves says so, after what the report had.
        let unanswered = Check {
            checked_at: "T".to_owned(),
            sights: vec![Some(None)],
            zone: Some(Zone {
                host: None,
                no_dns: true,
            }),
        };
        let stored = checked(&mut report, &unanswered, "N");
        let expected = text.replace(
            r#""status":"verified"}]"#,
            r#""status":"verified","publicDns":null}],"dnsHost":null,"dnsIssue":{"code":"no_dns","message":"No DNS found for acme.co: check the spelling, or that the domain is registered."}"#,
        );
        assert_eq!(written_as(&report), expected);
        assert_eq!(stored.get("noDns"), Some(&Value::Bool(true)));
    }
}
