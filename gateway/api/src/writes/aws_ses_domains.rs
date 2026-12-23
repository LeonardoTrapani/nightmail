//! R6a `w3`: AWS SESv2 and domain lifecycle operations (6 operations).
//!
//! - `getSesSettings` (`GET /v1/settings/ses`, api/src/domains/routes.ts and api/src/domains/hosted.ts account)
//! - `configureRegionAutoValidation` (`PUT /v1/regions/{region}/auto-validation`, api/src/ses/regions.ts and
//!   api/src/ses/setup.ts setAutoValidation)
//! - `createDomain` (`POST /v1/domains`, api/src/domains/routes.ts, self-hosted)
//! - `deleteDomain` (`DELETE /v1/domains/{id}`, api/src/domains/routes.ts and api/src/domains/hosted.ts
//!   deleteClaimIdentity, releaseClaim; hosted)
//! - `configureDomainMailFrom` and `removeDomainMailFrom` (`POST` and `DELETE /v1/domains/{id}/mail-from`,
//!   api/src/domains/routes.ts putMailFrom; hosted)
//!
//! SES is called over its REST API (api/src/core/ses.ts and the SESv2 client's own paths), signed with SigV4 for
//! service `ses`, and its errors are answered as api/src/domains/hosted.ts sesCall and api/src/ses/setup.ts awsError
//! answer them. Every statement is scoped to the key's workspace.
//!
//! What only TypeScript can answer is left to it before the key is charged: by the body or the configuration
//! (`prepare` returns nothing), or by what the database holds (the key's gate). That is a workspace that sends through
//! its own AWS account (its sessions are assumed roles), a domain whose link host has a Cloudflare hostname to delete,
//! a key whose sender domains don't cover a new domain (the refusal names it), an installation whose domains carry a
//! link record, an SES endpoint the environment overrides, and a self-hosted MAIL FROM change: its answer reads the
//! domain's DMARC policy through the public suffix list (api/src/domains/dmarc.ts observeDmarc, placementRoot), which
//! this server does not have. A gate that a concurrent change overturns after the key was charged rolls back with
//! DATABASE_CONFLICT. The job a MAIL FROM change queues is a durable row: no worker is woken here.

use std::ffi::OsString;
use std::sync::OnceLock;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::{AwsCredentials, Owned};
use crate::db::{Database, READ_STATEMENT_DEADLINE, Statement, WriteTx, column};
use crate::emails::Read;
use crate::outbound::{self, AwsAuth, OutboundError};
use crate::reads::audience_campaigns::{Object, js_json, js_number};
use crate::reads::domains_campaigns::read_hosted_domain_json;
use crate::reads::not_found;
use crate::reads::workspace_identity::{discovery_target, region_settings_missing};
use crate::respond::{
    CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, CONFIGURATION_WRITE,
    CONFIGURATION_WRITE_WORKSPACE, Failure,
};

use super::{
    AuditMeta, AuthResult, AuthenticatedKey, AwsSesDomainsTarget, WriteOk, authenticate,
    authenticate_gated, begin_tx_with_timeout, finish_write, js_trim, map_db_error, new_id,
    record_audit,
};

/// api/src/core/errors.ts RESTRICTED_AREAS.
const REGIONS_AREA: &str = "Region settings need";
const SETTINGS_AREA: &str = "Workspace settings need";
/// api/src/brand.ts productName.
const PRODUCT_NAME: &str = "Nightmail";
/// api/src/core/ses.ts: one SES request of a domain route (abortingFetchHandler 15000).
const SES_TIMEOUT: Duration = Duration::from_secs(15);
/// api/src/ses/setup.ts clients: one request of a setup client, and setupContext's whole budget.
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const SETUP_BUDGET: Duration = Duration::from_secs(90);
const SES_MAX_RESPONSE: usize = 256 * 1024;
/// A transaction held across SES calls (the audit row first, or the claim's lock) outlasts them.
const HELD_TX: Duration = Duration::from_secs(100);
/// The SES calls of a held transaction end this long before it does, so its last statements and commit fit.
const HELD_TX_MARGIN: Duration = Duration::from_secs(10);
/// The SES calls of a request that holds no transaction.
const SES_BUDGET: Duration = Duration::from_secs(120);
/// api/src/ses/setup.ts POOL_INSTALLATION where TAG_PREFIX is `bane` (Node and self-hosted installations).
const POOL_INSTALLATION: &str = "bane:pool";
/// `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

// ---------- statements ----------

/// createDomain's key. `$4` the new domain. A key limited to sender domains that don't cover it is refused with the
/// domain's name in what it needs (hosted.ts allowedDomain named), which is TypeScript's.
static GATE_CREATE: Statement = crate::reads::read_statement_gated!(
    "write_w3e_gate_create",
    crate::reads::auth_params!(Type::TEXT),
    r"jsonb_array_length(credential.domains) = 0 OR EXISTS (
  SELECT 1 FROM jsonb_array_elements_text(credential.domains) p(parent)
  WHERE right('.' || $4::text, length(p.parent) + 1) = '.' || lower(p.parent))",
    "SELECT true AS gated"
);

/// deleteDomain's and a MAIL FROM change's key. `$4` the domain, `$5` whether deleting it may delete a Cloudflare
/// hostname. A domain on the workspace's own AWS account, and one whose link host has a hostname that was never
/// active, are TypeScript's.
static GATE_HOSTED: Statement = crate::reads::read_statement_gated!(
    "write_w3e_gate_hosted",
    crate::reads::auth_params!(Type::TEXT, Type::BOOL),
    r"NOT EXISTS (
  SELECT 1 FROM operation_domains d
  JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
  JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
  JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id
    AND pc.region = b.region AND pc.state = 'ready'
  WHERE d.workspace_id = credential.workspace_id AND d.id = $4::text AND pc.kind <> 'shared')
AND NOT ($5::bool AND EXISTS (
  SELECT 1 FROM operation_domains d
  JOIN link_hosts lh ON lh.workspace_id = d.workspace_id AND lh.domain = d.name
  WHERE d.workspace_id = credential.workspace_id AND d.id = $4::text
    AND lh.status NOT IN ('active', 'retired') AND lh.custom_hostname_id IS NOT NULL))",
    "SELECT true AS gated"
);

/// getSesSettings' key. `$4` the region asked for, `$5` whether the installation is hosted. Hosted, a workspace with
/// a ready connection of its own AWS account (api/src/ses/byo/credentials.ts workspaceConnection) is TypeScript's.
static GATE_ACCOUNT: Statement = crate::reads::read_statement_gated!(
    "write_w3e_gate_account",
    crate::reads::auth_params!(Type::TEXT, Type::BOOL),
    r"NOT $5::bool OR NOT EXISTS (
  SELECT 1 FROM provider_connections pc
  WHERE $4::text IS NULL AND pc.workspace_id = credential.workspace_id AND pc.state = 'ready' AND pc.kind <> 'shared'
  UNION ALL
  SELECT 1 FROM regional_connections rc
  WHERE $4::text IS NOT NULL AND rc.workspace_id = credential.workspace_id AND rc.region = $4::text
    AND (rc.legacy OR rc.sending_state = 'ready') AND rc.state = 'ready' AND rc.kind <> 'shared')",
    "SELECT true AS gated"
);

/// workspaceConnection: whether the workspace has a ready connection (for `$2`, when a region was asked for), and
/// whether one of them is not the shared account's. Nothing when it has none.
static ACCOUNT_CONNECTION: Statement = Statement::write(
    "write_w3e_account_connection",
    &[Type::TEXT, Type::TEXT],
    r"SELECT bool_or(c.kind <> 'shared') AS other FROM (
  SELECT pc.kind FROM provider_connections pc
  WHERE $2::text IS NULL AND pc.workspace_id = $1 AND pc.state = 'ready'
  UNION ALL
  SELECT rc.kind FROM regional_connections rc
  WHERE $2::text IS NOT NULL AND rc.workspace_id = $1 AND rc.region = $2::text
    AND (rc.legacy OR rc.sending_state = 'ready') AND rc.state = 'ready') c",
);

/// api/src/ses/region-state.ts getRegionSettings.
static REGION_SETTINGS: Statement = Statement::write(
    "write_w3e_region_settings",
    &[Type::TEXT],
    "SELECT installation_id, default_region, enabled_regions FROM ses_installation_settings \
     WHERE workspace_id = $1 LIMIT 1",
);

/// createDomain: the domain `$3` in region `$4`, made as `$1` when the workspace has none there.
static DOMAIN_SAVE: Statement = Statement::write(
    "write_w3e_domain_save",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO operation_domains(id, workspace_id, name, region) VALUES ($1, $2, $3, $4) \
     ON CONFLICT ON CONSTRAINT operation_domain_scope DO UPDATE SET updated_at = now() \
     RETURNING id, name, region, (xmax = 0) AS created",
);

/// domainReadiness: the domain's own receiving row.
static DOMAIN_MX: Statement = Statement::write(
    "write_w3e_domain_mx",
    &[Type::TEXT, Type::TEXT],
    "SELECT jsonb_typeof(m.mx) AS kind, (m.mx->'expected')::text AS expected, m.mx->>'state' AS state, \
     m.status::text AS status FROM mailbox_domains m \
     WHERE m.workspace_id = $1 AND m.domain_id = $2 AND m.parent_id IS NULL LIMIT 1",
);

/// putMailFrom: the domain `$2` of the workspace.
static DOMAIN_NAME: Statement = Statement::write(
    "write_w3e_domain_name",
    &[Type::TEXT, Type::TEXT],
    "SELECT name FROM operation_domains WHERE workspace_id = $1 AND id = $2 LIMIT 1",
);

/// hosted.ts hostedDomainSelect with its claim locked: the domain `$2` on a ready connection, with what a delete or a
/// MAIL FROM change reads of it.
static HOSTED_LOCK: Statement = Statement::write(
    "write_w3e_hosted_lock",
    &[Type::TEXT, Type::TEXT],
    r"SELECT d.id, d.name, d.region, pc.id AS connection_id, pc.kind::text AS kind,
  pc.aws_account_id::text AS aws_account_id, pc.pool_tenant_name::text AS pool_tenant_name,
  dc.token::text AS token, dc.identity, dc.receiving_host, dc.mx_host,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('host', coalesce(m.receiving_host, m.name), 'status', m.status)
      ORDER BY m.parent_id IS NOT NULL, m.created_at, m.id), '[]'::jsonb)
    FROM mailbox_domains m WHERE m.workspace_id = d.workspace_id AND m.domain_id = d.id) AS hosts
FROM operation_domains d
JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id
JOIN domain_sending_bindings b ON b.domain_id = d.id AND b.connection_id = dc.connection_id AND b.region = d.region
JOIN regional_connections pc ON pc.id = b.connection_id AND pc.workspace_id = dc.workspace_id
  AND pc.region = b.region AND pc.state = 'ready'
WHERE d.workspace_id = $1 AND d.id = $2
FOR UPDATE OF dc",
);

/// deleteDomain: a claim whose connection is gone, locked.
static DETACHED_LOCK: Statement = Statement::write(
    "write_w3e_detached_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT d.id, d.name, dc.token::text AS token FROM operation_domains d \
     JOIN domain_claims dc ON dc.name = d.name AND dc.workspace_id = d.workspace_id \
     WHERE d.workspace_id = $1 AND d.id = $2 AND dc.connection_id IS NULL FOR UPDATE OF dc",
);

/// hosted.ts releaseClaim: the claim `$2`, locked.
static CLAIM_LOCK: Statement = Statement::write(
    "write_w3e_claim_lock",
    &[Type::TEXT, Type::TEXT],
    "SELECT 1 AS held FROM domain_claims WHERE workspace_id = $1 AND token = $2::uuid FOR UPDATE",
);

/// hosted.ts releaseClaim with api/src/domains/claims.ts releasedClaimCleanup and api/src/core/states.ts
/// removedHosts: the claim `$2` of the domain `$3` and the domain go, its receiving hosts are turned off and
/// remembered as removed, and its pending checks are canceled.
static CLAIM_RELEASE: Statement = Statement::write(
    "write_w3e_claim_release",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    r"WITH released AS (
  DELETE FROM domain_claims dc WHERE dc.workspace_id = $1 AND dc.token = $2::uuid
    AND EXISTS (SELECT FROM operation_domains d WHERE d.workspace_id = dc.workspace_id AND d.name = dc.name AND d.id = $3)
  RETURNING dc.name, dc.token, dc.claim_scope, dc.connection_id, dc.receiving_host),
dropped AS (
  DELETE FROM operation_domains d USING released r WHERE d.workspace_id = $1 AND d.name = r.name
  RETURNING d.name, d.id),
retired AS (
  UPDATE mailbox_domains m SET status = 'disabled', lost_since = NULL, updated_at = now()
  FROM released r WHERE m.workspace_id = $1 AND m.status <> 'disabled'
    AND (m.name = r.name OR m.domain_id IN (SELECT d.id FROM dropped d WHERE d.name = r.name))
  RETURNING m.id, coalesce(m.receiving_host, m.name) AS host, m.domain_id, m.region),
removed_hosts AS (
  INSERT INTO mx_removed_hosts(host, workspace_id, domain_id, removed_at)
  SELECT host, $1, domain_id, clock_timestamp() FROM (SELECT DISTINCT host, domain_id FROM (
    SELECT m.host, m.domain_id FROM retired m
    JOIN mailbox_domains prior ON prior.id = m.id AND prior.workspace_id = $1
    WHERE m.region <> 'sandbox' AND prior.status <> 'disabling'
      AND (prior.parent_id IS NULL OR prior.receiving_host IS NOT NULL OR EXISTS
        (SELECT FROM mailbox_domains parent WHERE parent.id = prior.parent_id AND parent.workspace_id = $1
          AND parent.status IN ('provisioning', 'waiting_for_mx', 'active')))
    UNION ALL SELECT names.host, d.id FROM dropped d JOIN released r ON r.name = d.name
    CROSS JOIN LATERAL (VALUES (r.name), (r.receiving_host)) names(host)
    WHERE r.claim_scope <> 'account' AND names.host IS NOT NULL
      AND NOT EXISTS (SELECT FROM mx_removed_hosts h WHERE h.host = names.host AND h.workspace_id = $1 AND h.domain_id = d.id)
  ) candidates) h
  ORDER BY host, domain_id
  ON CONFLICT (host, workspace_id, domain_id) DO UPDATE SET removed_at = greatest(mx_removed_hosts.removed_at, excluded.removed_at)),
canceled AS (
  DELETE FROM jobs USING released r WHERE jobs.workspace_id = $1
    AND jobs.id IN ('domain.verify:' || r.token, 'domain.mx:' || r.token, 'domain.setupCheck:' || r.token, 'domain.linkCheck:' || r.token)
    AND jobs.type IN ('domain.verify', 'domain.mx', 'domain.setupCheck', 'domain.linkCheck')
    AND jobs.status IN ('pending', 'running'))
SELECT 1 AS done",
);

/// putMailFrom: the claim `$2` on connection `$3` holds the identity facts `$5`, and hosted.ts recheckJob
/// (supersede) checks the domain `$4` again now, whatever a running check last read.
static MAIL_FROM_SAVE: Statement = Statement::write(
    "write_w3e_mail_from_save",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    r"WITH saved AS (
  UPDATE domain_claims SET identity = $5::jsonb
  WHERE workspace_id = $1 AND token = $2::uuid AND connection_id = $3
  RETURNING $4::text AS id, token)
INSERT INTO jobs(id, type, workspace_id, payload)
SELECT 'domain.verify:' || r.token, 'domain.verify', $1, jsonb_build_object('domainId', r.id, 'token', r.token)
FROM (SELECT id, token FROM saved) r
ON CONFLICT (id) DO UPDATE SET status = 'pending', available_at = now(), lease_until = NULL, last_error = NULL,
  payload = excluded.payload, created_at = clock_timestamp()
RETURNING id",
);

/// api/src/domains/link-domains.ts forgetLinkHost, as far as it is the database's: an active link host of the
/// deleted domain `$2` retires, and one that never was goes. `$3` whether the installation has Cloudflare link hosts:
/// then a row whose hostname nothing else uses stays for cleanUpLinkHosts, which deletes the hostname with it.
static LINK_FORGET: Statement = Statement::write(
    "write_w3e_link_forget",
    &[Type::TEXT, Type::TEXT, Type::BOOL],
    r"WITH retired AS (
  UPDATE link_hosts SET status = 'retired', retired_at = now(), detail = NULL
  WHERE workspace_id = $1 AND domain = $2 AND status = 'active' RETURNING 1)
DELETE FROM link_hosts h WHERE h.workspace_id = $1 AND h.domain = $2 AND h.status NOT IN ('active', 'retired')
  AND NOT EXISTS (SELECT 1 FROM retired)
  AND (NOT $3::bool OR h.custom_hostname_id IS NULL OR EXISTS (
    SELECT 1 FROM link_hosts o WHERE o.custom_hostname_id = h.custom_hostname_id
      AND NOT (o.workspace_id = h.workspace_id AND o.domain = h.domain)))",
);

/// configureRegionAutoValidation: the region's cached discovery.
static DISCOVERY_REPORT: Statement = Statement::write(
    "write_w3e_discovery_report",
    &[Type::TEXT, Type::TEXT],
    "SELECT report FROM ses_region_discovery WHERE workspace_id = $1 AND region = $2 LIMIT 1",
);

/// api/src/ses/regions.ts saveDiscovery: the region's row, made when there is none.
static DISCOVERY_ROW: Statement = Statement::write(
    "write_w3e_discovery_row",
    &[Type::TEXT, Type::TEXT],
    "INSERT INTO ses_region_discovery(workspace_id, region) VALUES ($1, $2) ON CONFLICT DO NOTHING",
);

/// saveDiscovery: the report `$3` checked at `$6`, unless a later one is stored.
static DISCOVERY_SAVE: Statement = Statement::write(
    "write_w3e_discovery_save",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "UPDATE ses_region_discovery SET report = $3::jsonb, credentials_fingerprint = $4, public_url = $5, \
     last_discovered_at = $6::timestamptz \
     WHERE workspace_id = $1 AND region = $2 \
       AND (last_discovered_at IS NULL OR last_discovered_at <= $6::timestamptz) RETURNING region",
);

/// saveDiscovery: the account's identities the report lists become the workspace's domains, as `$3` names them.
static DISCOVERY_DOMAINS: Statement = Statement::write(
    "write_w3e_discovery_domains",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY, Type::TEXT_ARRAY],
    "INSERT INTO operation_domains(id, workspace_id, region, name) \
     SELECT u.id, $1, $2, u.name FROM unnest($3::text[], $4::text[]) AS u(id, name) ON CONFLICT DO NOTHING",
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &GATE_CREATE,
        &GATE_HOSTED,
        &GATE_ACCOUNT,
        &ACCOUNT_CONNECTION,
        &REGION_SETTINGS,
        &DOMAIN_SAVE,
        &DOMAIN_MX,
        &DOMAIN_NAME,
        &HOSTED_LOCK,
        &DETACHED_LOCK,
        &CLAIM_LOCK,
        &CLAIM_RELEASE,
        &MAIL_FROM_SAVE,
        &LINK_FORGET,
        &DISCOVERY_REPORT,
        &DISCOVERY_ROW,
        &DISCOVERY_SAVE,
        &DISCOVERY_DOMAINS,
    ]
}

// ---------- commands ----------

/// api/src/ses/regions.ts ValidationSettings stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stream {
    Transactional,
    Marketing,
}

impl Stream {
    fn of(text: &str) -> Option<Self> {
        match text {
            "transactional" => Some(Self::Transactional),
            "marketing" => Some(Self::Marketing),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::Marketing => "marketing",
        }
    }
}

/// api/src/ses/setup.ts AutoValidationModeSchema without `inherit` and `unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Off,
    Managed,
    Medium,
    High,
}

impl Mode {
    fn of(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "managed" => Some(Self::Managed),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Managed => "managed",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// setup.ts validationInput's ConditionThreshold.
    fn threshold(self) -> Value {
        match self {
            Self::Off => json!({ "ConditionThresholdEnabled": "DISABLED" }),
            Self::Managed | Self::Medium | Self::High => json!({
                "ConditionThresholdEnabled": "ENABLED",
                "OverallConfidenceThreshold": {
                    "ConfidenceVerdictThreshold": self.as_str().to_ascii_uppercase(),
                },
            }),
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Command {
    AutoValidation {
        region: String,
        stream: Stream,
        mode: Mode,
    },
    CreateDomain {
        name: String,
        region: Option<String>,
    },
    DeleteDomain {
        id: String,
    },
    /// `mail_from` nothing: the custom MAIL FROM is removed.
    MailFrom {
        id: String,
        mail_from: Option<String>,
    },
}

/// What the AWS SDK reads from the environment to send its calls somewhere other than the region's SES endpoint.
/// `configured`: an endpoint URL, which the self-hosted domain client follows (api/src/core/ses.ts; the hosted and
/// setup clients set ignoreConfiguredEndpointUrls). `variant`: the FIPS or dual-stack endpoint, which every client
/// follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Endpoints {
    pub(crate) configured: bool,
    pub(crate) variant: bool,
}

fn read_endpoints(env: impl Fn(&str) -> Option<OsString>) -> Endpoints {
    let set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    // Anything but an explicit false is taken as on: a value the SDK would refuse is not this server's to judge.
    let on = |name: &str| {
        env(name).is_some_and(|value| {
            !value.is_empty()
                && value
                    .to_str()
                    .is_none_or(|text| !text.eq_ignore_ascii_case("false"))
        })
    };
    Endpoints {
        configured: set("AWS_ENDPOINT_URL") || set("AWS_ENDPOINT_URL_SESV2"),
        variant: on("AWS_USE_FIPS_ENDPOINT") || on("AWS_USE_DUALSTACK_ENDPOINT"),
    }
}

pub(crate) fn endpoints() -> Endpoints {
    static READ: OnceLock<Endpoints> = OnceLock::new();
    *READ.get_or_init(|| read_endpoints(|name| std::env::var_os(name)))
}

fn json_object(body: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body).ok()? {
        Value::Object(members) => Some(members),
        _ => None,
    }
}

/// `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`.
fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let edge = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
        && bytes.iter().all(|byte| edge(byte) || *byte == b'-')
}

/// api/src/domains/claims.ts domainName: trimmed, lowercased, at most 253 characters of
/// `/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/`. Text outside ASCII is lowercased by JavaScript's
/// rules, so it is left to TypeScript.
fn domain_name(value: &str) -> Option<String> {
    let trimmed = js_trim(value);
    if !trimmed.is_ascii() {
        return None;
    }
    let name = trimmed.to_ascii_lowercase();
    let mut labels: Vec<&str> = name.split('.').collect();
    let top = labels.pop()?;
    let valid = name.len() <= 253
        && !labels.is_empty()
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_lowercase())
        && labels.iter().all(|label| is_label(label));
    valid.then_some(name)
}

/// The command a body asks for, or nothing when TypeScript answers: a body its schema refuses (a single label
/// included, which claims.ts claimName refuses as DOMAIN_NOT_ALLOWED), or a route of the other kind of installation.
/// `links`: the installation has link hosts, so a self-hosted domain's answer carries a link record.
fn command(target: AwsSesDomainsTarget, body: &[u8], hosted: bool, links: bool) -> Option<Command> {
    match target {
        AwsSesDomainsTarget::ConfigureRegionAutoValidation(region) => {
            if hosted {
                return None;
            }
            // ValidationSettings.extend({ confirm: z.literal(true) }).strict().
            let members = json_object(body)?;
            if members.len() != 3 || members.get("confirm") != Some(&Value::Bool(true)) {
                return None;
            }
            Some(Command::AutoValidation {
                region,
                stream: Stream::of(members.get("stream")?.as_str()?)?,
                mode: Mode::of(members.get("mode")?.as_str()?)?,
            })
        }
        AwsSesDomainsTarget::CreateDomain => {
            if hosted || links {
                return None;
            }
            // z.object({ name: claimName, region: z.string().optional() }): other members are dropped.
            let members = json_object(body)?;
            let region = match members.get("region") {
                None => None,
                Some(Value::String(region)) => Some(region.clone()),
                Some(_) => return None,
            };
            Some(Command::CreateDomain {
                name: domain_name(members.get("name")?.as_str()?)?,
                region,
            })
        }
        AwsSesDomainsTarget::DeleteDomain(id) => hosted.then_some(Command::DeleteDomain { id }),
        AwsSesDomainsTarget::ConfigureDomainMailFrom(id) => {
            if !hosted {
                return None;
            }
            // z.object({ mailFromDomain: domainName }).strict().
            let members = json_object(body)?;
            if members.len() != 1 {
                return None;
            }
            Some(Command::MailFrom {
                id,
                mail_from: Some(domain_name(members.get("mailFromDomain")?.as_str()?)?),
            })
        }
        AwsSesDomainsTarget::RemoveDomainMailFrom(id) => hosted.then_some(Command::MailFrom {
            id,
            mail_from: None,
        }),
    }
}

pub(crate) fn prepare(
    target: AwsSesDomainsTarget,
    body: &[u8],
    settings: &Owned,
) -> Option<Command> {
    let endpoints = endpoints();
    if endpoints.variant {
        return None;
    }
    // The self-hosted domain client follows a configured endpoint URL; the setup client does not.
    if endpoints.configured
        && !settings.multi_tenant
        && matches!(target, AwsSesDomainsTarget::CreateDomain)
    {
        return None;
    }
    command(
        target,
        body,
        settings.multi_tenant,
        settings.link_hosts.is_some(),
    )
}
// ---------- refusals ----------

/// What the key's gate left to TypeScript and a concurrent change brought back after the key was charged: the
/// write is rolled back and the caller retries, as after any conflicting change (core/errors.ts DATABASE_CONFLICT).
fn raced() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_CONFLICT",
        "The request conflicted with a concurrent change and was rolled back. Retry it.",
    )
    .retry("1")
}

fn conflict(code: &'static str, message: impl Into<String>) -> Failure {
    Failure::known(StatusCode::CONFLICT, code, message)
}

fn fielded(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: &'static str,
) -> Failure {
    let mut failure = Failure::known(status, code, message);
    failure.field = Some(field);
    failure
}

/// An ApiError that is retryable and names no wait: `retryable` without a Retry-After header.
fn retryable(mut failure: Failure) -> Failure {
    failure.retryable = true;
    failure
}

fn put<T: serde::Serialize + ?Sized>(
    object: &mut Object,
    name: &str,
    value: &T,
) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// api/src/core/ses.ts assertSesConfigured.
fn credentials(settings: &Owned) -> Result<&AwsCredentials, Failure> {
    match (&settings.aws_credentials, settings.live_enabled) {
        (Some(credentials), Some(true)) => Ok(credentials),
        _ => Err(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "SES_NOT_CONFIGURED",
            "Live SES access is disabled or AWS credentials are missing.",
        )),
    }
}

/// api/src/core/ses.ts region.
fn region_not_configured() -> Failure {
    fielded(
        StatusCode::UNPROCESSABLE_ENTITY,
        "REGION_NOT_CONFIGURED",
        "The requested region is not configured for this deployment.",
        "region",
    )
}

/// hosted.ts allowedDomain for a domain read by its ID.
fn allowed(key: &AuthenticatedKey, name: &str) -> Result<(), Failure> {
    if auth::sender_domain_allowed(&key.row.domains, name) {
        Ok(())
    } else {
        Err(auth::domain_not_allowed())
    }
}

/// api/src/domains/routes.ts builtinDomainFixed.
fn builtin_domain() -> Failure {
    conflict(
        "BUILTIN_DOMAIN",
        format!(
            "This is the workspace\u{2019}s built-in domain. {PRODUCT_NAME} manages it, so it can\u{2019}t be deleted or changed; add a domain of your own instead."
        ),
    )
}

/// hosted.ts hostedRefusal for the platform's own account: a denial there is the platform's to look into, so the
/// caller is told to try again.
fn hosted_refusal(failure: Failure, code: &'static str, what: &str) -> Failure {
    if failure.code != "SES_ACCESS_DENIED" {
        return failure;
    }
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        code,
        format!("Couldn\u{2019}t {what} just now. Try again in a minute."),
    )
    .retry_seconds(60)
}

// ---------- JSON as JavaScript reads it ----------

/// Whether JavaScript takes the value as true.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

fn state(verified: bool) -> &'static str {
    if verified { "verified" } else { "pending" }
}

// ---------- SES ----------

/// What a failed AWS call left: the HTTP status of AWS's answer, when it gave one, and the error's name as the AWS
/// SDK names it.
#[derive(Debug, PartialEq, Eq)]
struct AwsError {
    status: Option<u16>,
    name: String,
}

impl AwsError {
    fn named(name: &str) -> Self {
        Self {
            status: None,
            name: name.to_owned(),
        }
    }

    /// api/src/core/ses.ts abortingFetchHandler's TimeoutError, and an aborted wait.
    fn timeout() -> Self {
        Self::named("TimeoutError")
    }
}

/// api/src/ses/region-state.ts regionPattern: `/^[a-z]{2}(?:-[a-z]+)+-\d$/`.
fn is_region(region: &str) -> bool {
    let mut parts: Vec<&str> = region.split('-').collect();
    let (Some(last), true) = (parts.pop(), parts.len() >= 2) else {
        return false;
    };
    let letters = |part: &&str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase());
    last.len() == 1
        && last.bytes().all(|byte| byte.is_ascii_digit())
        && parts.first().is_some_and(|area| area.len() == 2)
        && parts.iter().all(letters)
}

/// The DNS suffix of the region's AWS partition, as the AWS SDK resolves it.
fn dns_suffix(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else if region.starts_with("eusc-") {
        "amazonaws.eu"
    } else if region.starts_with("us-isob-") {
        "sc2s.sgov.gov"
    } else if region.starts_with("us-isof-") {
        "csp.hci.ic.gov"
    } else if region.starts_with("us-iso-") {
        "c2s.ic.gov"
    } else if region.starts_with("eu-isoe-") {
        "cloud.adc-e.uk"
    } else {
        "amazonaws.com"
    }
}

/// The SESv2 endpoint of a region, for a path of its REST API. Nothing for text that is not a region.
pub(crate) fn ses_url(region: &str, path: &str) -> Option<String> {
    is_region(region).then(|| format!("https://email.{region}.{}{path}", dns_suffix(region)))
}

/// The AWS SDK's sanitizeErrorCode.
fn error_code(raw: &str) -> &str {
    let raw = raw.split(',').next().unwrap_or(raw);
    let raw = raw.split(':').next().unwrap_or(raw);
    raw.split('#').nth(1).unwrap_or(raw)
}

/// An SES answer as the AWS SDK's REST JSON protocol reads it: the body of one below 300, else the error it names
/// in its x-amzn-errortype header, its body's `code` or its body's `__type`. A body that is not JSON is the
/// SyntaxError the SDK throws, which carries no status.
fn answered(status: u16, error_type: Option<&str>, body: &[u8]) -> Result<Value, AwsError> {
    let data = if body.iter().all(u8::is_ascii_whitespace) {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice::<Value>(body).map_err(|_| AwsError::named("SyntaxError"))?
    };
    if status < 300 {
        return Ok(data);
    }
    let coded = |value: &Value| match value {
        Value::String(code) => Some(error_code(code).to_owned()),
        Value::Number(code) => Some(error_code(&code.to_string()).to_owned()),
        _ => None,
    };
    let name = error_type
        .map(|raw| error_code(raw).to_owned())
        .or_else(|| {
            let members = data.as_object()?;
            members
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("code"))
                .and_then(|(_, value)| coded(value))
                .or_else(|| members.get("__type").and_then(coded))
        })
        .unwrap_or_else(|| "Unknown".to_owned());
    Err(AwsError {
        status: Some(status),
        name,
    })
}

/// An SESv2 client of one region: one attempt per call (maxAttempts 1), each bounded by `timeout`, all of them
/// ending by `until`.
struct Ses<'a> {
    credentials: &'a AwsCredentials,
    region: &'a str,
    timeout: Duration,
    until: Instant,
}

impl Ses<'_> {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, AwsError> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(AwsError::timeout());
        }
        // A region the SDK finds no endpoint for, or a request that never left, is fetch's TypeError.
        let unsent = || AwsError::named("TypeError");
        let url = ses_url(self.region, path).ok_or_else(unsent)?;
        let (headers, bytes) = match body {
            Some(body) => (
                vec![("content-type".to_owned(), "application/json".to_owned())],
                serde_json::to_vec(body).map_err(|_| unsent())?,
            ),
            None => (Vec::new(), Vec::new()),
        };
        let auth = AwsAuth::from_creds(self.credentials, self.region, "ses");
        let answer = outbound::aws_signed_request(
            &auth,
            method,
            &url,
            &headers,
            bytes,
            self.timeout.min(left),
            SES_MAX_RESPONSE,
        )
        .await
        .map_err(|error| {
            if matches!(error, OutboundError::Timeout) {
                AwsError::timeout()
            } else {
                unsent()
            }
        })?;
        let error_type = answer
            .headers
            .get("x-amzn-errortype")
            .and_then(|value| value.to_str().ok());
        answered(answer.status, error_type, &answer.body)
    }
}

/// hosted.ts sesCall: what a failed SES call of a domain route answers. `operation` names the call in the log line
/// of a denial, which never carries the resource or AWS's message (they name the domain).
fn ses_failure(error: &AwsError, operation: &'static str) -> Failure {
    let name = error.name.as_str();
    let named = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
    let status = error.status;
    if status == Some(403)
        || named(&[
            "AccessDenied",
            "Unauthorized",
            "InvalidClientTokenId",
            "UnrecognizedClient",
            "ExpiredToken",
        ])
    {
        tracing::warn!(
            code = "SES_ACCESS_DENIED",
            operation,
            aws_error = name,
            http_status = ?status
        );
        return Failure::known(
            StatusCode::FORBIDDEN,
            "SES_ACCESS_DENIED",
            "AWS denied the SES operation. Check deployment credentials and IAM permissions.",
        );
    }
    if status == Some(429) || named(&["TooManyRequests", "Throttl", "LimitExceeded"]) {
        return retryable(Failure::known(
            StatusCode::TOO_MANY_REQUESTS,
            "SES_RATE_LIMITED",
            "The SES control-plane quota was exceeded. Retry after a short delay.",
        ));
    }
    if status == Some(404) || name == "NotFoundException" {
        return Failure::known(
            StatusCode::NOT_FOUND,
            "SES_IDENTITY_NOT_FOUND",
            "The requested identity does not exist in this SES region.",
        );
    }
    if status == Some(409) || name == "AlreadyExistsException" {
        return conflict(
            "SES_IDENTITY_EXISTS",
            "The identity already exists in this SES region.",
        );
    }
    if status == Some(400) || name == "BadRequestException" {
        return Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "SES_INVALID_REQUEST",
            "SES rejected the operation. Check the identity, region, and account configuration.",
        );
    }
    retryable(Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "SES_UNAVAILABLE",
        "SES could not complete the operation. Check service availability and deployment connectivity.",
    ))
}

/// api/src/ses/setup.ts awsError: what a failed call of a setup client answers, by the error's name alone.
fn setup_failure(error: &AwsError) -> Failure {
    let name = error.name.as_str();
    let named = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
    let unavailable = |code: &'static str, message: &'static str| {
        Failure::known(StatusCode::SERVICE_UNAVAILABLE, code, message)
    };
    if named(&["Abort", "Timeout"]) {
        return retryable(unavailable(
            "AWS_SETUP_TIMEOUT",
            "AWS setup timed out. Retry later.",
        ));
    }
    if named(&["AccessDenied", "AuthorizationError", "Unauthorized"]) {
        return Failure::known(
            StatusCode::FORBIDDEN,
            "AWS_ACCESS_DENIED",
            "AWS denied a required SES, SNS or STS permission. Check the setup IAM policy.",
        );
    }
    if named(&[
        "InvalidClientTokenId",
        "UnrecognizedClient",
        "ExpiredToken",
        "SignatureDoesNotMatch",
        "CredentialsProviderError",
        "InvalidAccessKeyId",
    ]) {
        return unavailable(
            "AWS_CREDENTIALS_INVALID",
            "AWS credentials are invalid or expired.",
        );
    }
    if named(&["Throttl", "TooManyRequests", "LimitExceeded"]) {
        return retryable(unavailable(
            "AWS_THROTTLED",
            "AWS rate-limited setup. Retry later.",
        ));
    }
    tracing::warn!(code = "AWS_SETUP_FAILED", aws_error = name, http_status = ?error.status);
    retryable(unavailable(
        "AWS_SETUP_FAILED",
        "AWS setup could not complete. Check regional service availability, network connectivity and the setup IAM policy.",
    ))
}

/// api/src/ses/setup.ts sesSend over a setup client: SES's control plane takes one request a second, so a request
/// waits a second after the one before it finished, and one that SES throttled is sent again, twice at most. The
/// waits end with the client's time budget.
struct Paced<'a> {
    ses: Ses<'a>,
    finished: Option<Instant>,
}

impl Paced<'_> {
    async fn wait_until(&self, at: Instant) -> Result<(), AwsError> {
        if at >= self.ses.until {
            tokio::time::sleep_until(self.ses.until).await;
            return Err(AwsError::timeout());
        }
        tokio::time::sleep_until(at).await;
        Ok(())
    }

    async fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, AwsError> {
        let mut attempt: u32 = 0;
        loop {
            if let Some(finished) = self.finished {
                self.wait_until(finished + Duration::from_secs(1)).await?;
            }
            let answer = self.ses.send(method.clone(), path, body).await;
            self.finished = Some(Instant::now());
            match answer {
                Err(error)
                    if attempt < 2
                        && (error.name.contains("Throttl")
                            || error.name.contains("TooManyRequests")) =>
                {
                    let wait = Duration::from_millis(1000 * 2_u64.pow(attempt) + jitter());
                    self.wait_until(Instant::now() + wait).await?;
                    attempt += 1;
                }
                answer => return answer,
            }
        }
    }
}

/// `Math.floor(Math.random() * 250)`: the spread of a throttled call's wait, which nothing depends on.
fn jitter() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    u64::from(nanos) % 250
}

pub(crate) fn identity_path(name: &str) -> String {
    format!(
        "/v2/email/identities/{}",
        outbound::aws_uri_encode(name, true)
    )
}

// ---------- SES identities ----------

/// api/src/core/resource-tags.ts name: a tag's key without its `nightmail:` or `bane:` prefix.
fn tag_name(key: &str) -> &str {
    for prefix in ["nightmail:", "bane:"] {
        if let Some(rest) = key.strip_prefix(prefix)
            && !rest.is_empty()
            && !rest.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        {
            return rest;
        }
    }
    key
}

/// resource-tags.ts hasTags for tags other than the owner's: whether the resource carries every wanted tag, under
/// either prefix.
fn has_tags(have: Option<&Value>, want: &[(&str, &str)]) -> bool {
    let have = have.and_then(Value::as_array);
    want.iter().all(|(key, value)| {
        have.is_some_and(|tags| {
            tags.iter().any(|tag| {
                text(tag, "Key").is_some_and(|held| tag_name(held) == tag_name(key))
                    && text(tag, "Value") == Some(*value)
            })
        })
    })
}

/// hosted.ts ownsIdentity: the identity carries this claim's tag.
fn owns_identity(identity: &Value, token: &str) -> bool {
    has_tags(identity.get("Tags"), &[("bane:domain-claim", token)])
}

fn copied(from: &Value, names: &[&str], keep: fn(&Value) -> bool) -> Map<String, Value> {
    let mut members = Map::new();
    for name in names {
        if let Some(value) = from.get(*name).filter(|value| keep(value)) {
            members.insert((*name).to_owned(), value.clone());
        }
    }
    members
}

/// hosted.ts sesFacts over GetEmailIdentity's answer as the AWS SDK reads it: the members its model names, each of
/// its own type, and the key's generation time (seconds since the epoch on the wire) as the ISO text JSON.stringify
/// writes a Date as.
fn ses_facts(identity: &Value) -> Map<String, Value> {
    let mut facts = copied(identity, &["VerificationStatus"], Value::is_string);
    facts.extend(copied(
        identity,
        &["VerifiedForSendingStatus"],
        Value::is_boolean,
    ));
    if let Some(dkim) = identity.get("DkimAttributes").filter(|v| v.is_object()) {
        let mut members = copied(dkim, &["SigningEnabled"], Value::is_boolean);
        members.extend(copied(
            dkim,
            &[
                "Status",
                "SigningHostedZone",
                "SigningAttributesOrigin",
                "NextSigningKeyLength",
                "CurrentSigningKeyLength",
            ],
            Value::is_string,
        ));
        if let Some(tokens) = dkim.get("Tokens").and_then(Value::as_array) {
            let tokens = tokens.iter().filter(|token| token.is_string()).cloned();
            members.insert("Tokens".to_owned(), Value::Array(tokens.collect()));
        }
        let generated = dkim
            .get("LastKeyGenerationTimestamp")
            .and_then(Value::as_f64)
            .map(|seconds| (seconds * 1000.0).round())
            .filter(|ms| ms.abs() <= 8.64e15);
        if let Some(at) = generated.and_then(|ms| clock::iso(ms as i64)) {
            members.insert("LastKeyGenerationTimestamp".to_owned(), Value::String(at));
        }
        facts.insert("DkimAttributes".to_owned(), Value::Object(members));
    }
    if let Some(mail) = identity.get("MailFromAttributes").filter(|v| v.is_object()) {
        let members = copied(
            mail,
            &[
                "MailFromDomain",
                "MailFromDomainStatus",
                "BehaviorOnMxFailure",
            ],
            Value::is_string,
        );
        facts.insert("MailFromAttributes".to_owned(), Value::Object(members));
    }
    facts
}

// ---------- self-hosted domain view ----------

/// hosted.ts readiness: `/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\.?$/`.
fn dkim_zone(zone: &str) -> bool {
    let zone = zone.strip_suffix('.').unwrap_or(zone);
    let mut labels: Vec<&str> = zone.split('.').collect();
    let Some(top) = labels.pop() else {
        return false;
    };
    !labels.is_empty()
        && (2..=63).contains(&top.len())
        && top.bytes().all(|byte| byte.is_ascii_alphabetic())
        && labels.iter().all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// hosted.ts readiness: the regions MAIL FROM instructions are written for.
fn commercial_region(region: &str) -> bool {
    let Some((area, number)) = region.rsplit_once('-') else {
        return false;
    };
    !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
        && matches!(
            area,
            "us-east"
                | "us-west"
                | "af-south"
                | "ap-east"
                | "ap-south"
                | "ap-northeast"
                | "ap-southeast"
                | "ca-central"
                | "ca-west"
                | "eu-central"
                | "eu-north"
                | "eu-south"
                | "eu-west"
                | "il-central"
                | "me-south"
                | "me-central"
                | "mx-central"
                | "sa-east"
        )
}

/// The domain's own receiving row (mailbox_domains), as domainReadiness reads it.
struct Stored {
    /// `jsonb_typeof(mx)`: nothing for SQL null.
    kind: Option<String>,
    /// `mx->'expected'` as Postgres writes it.
    expected: Option<String>,
    /// `mx->>'state'`.
    state: Option<String>,
    status: String,
}

impl Stored {
    fn read(row: &Row) -> Result<Self, Failure> {
        Ok(Self {
            kind: column(row, "kind")?,
            expected: column(row, "expected")?,
            state: column(row, "state")?,
            status: column(row, "status")?,
        })
    }

    /// `mx?.state === 'active'`.
    fn pointed(&self) -> bool {
        self.state.as_deref() == Some("active")
    }
}

fn record(
    name: &str,
    kind: &str,
    value: &str,
    priority: bool,
    purpose: &str,
    verified: bool,
) -> Result<String, Failure> {
    let mut record = Object::open();
    put(&mut record, "name", name)?;
    put(&mut record, "type", kind)?;
    put(&mut record, "value", value)?;
    if priority {
        record.raw("priority", "10");
    }
    put(&mut record, "purpose", purpose)?;
    put(&mut record, "status", state(verified))?;
    Ok(record.close())
}

/// readiness's receiving record of a domain with no MX hostname of its own: the stored check's expected record,
/// else api/src/mailbox/dns.ts expectedMx for the domain. A stored check without an expected record is the
/// TypeError `mx?.expected.name` throws.
fn receiving_record(stored: Option<&Stored>, name: &str, region: &str) -> Result<String, Failure> {
    let pointed = stored.is_some_and(Stored::pointed);
    let checked = stored.filter(|stored| stored.kind.as_deref().is_some_and(|kind| kind != "null"));
    let expected = match checked {
        None => None,
        Some(stored) => {
            let written = stored
                .expected
                .as_deref()
                .filter(|_| stored.kind.as_deref() == Some("object"))
                .ok_or_else(Failure::internal)?;
            let value: Value = serde_json::from_str(written).map_err(|_| Failure::internal())?;
            match value {
                Value::Null => return Err(Failure::internal()),
                Value::Object(members) => Some((written, members)),
                // `{...true}`, `{...7}`: nothing readiness ever stored.
                other if truthy(Some(&other)) => return Err(Failure::internal()),
                _ => None,
            }
        }
    };
    let Some((written, members)) = expected else {
        let mut record = Object::open();
        put(&mut record, "type", "MX")?;
        put(&mut record, "name", name)?;
        put(
            &mut record,
            "value",
            &format!("inbound-smtp.{region}.amazonaws.com"),
        )?;
        record.raw("priority", "10");
        put(&mut record, "purpose", "receiving")?;
        put(&mut record, "status", state(pointed))?;
        return Ok(record.close());
    };
    if members.contains_key("purpose") || members.contains_key("status") {
        let mut members = members;
        members.insert("purpose".to_owned(), Value::from("receiving"));
        members.insert("status".to_owned(), Value::from(state(pointed)));
        return serde_json::to_string(&members).map_err(|_| Failure::internal());
    }
    // `{...mx.expected, purpose, status}`, its members in the order Postgres keeps them.
    let stated = js_json(written).ok_or_else(Failure::internal)?;
    let open = stated.strip_suffix('}').ok_or_else(Failure::internal)?;
    let between = if members.is_empty() { "" } else { "," };
    Ok(format!(
        r#"{open}{between}"purpose":"receiving","status":"{}"}}"#,
        state(pointed)
    ))
}

/// hosted.ts readiness for a self-hosted domain as createDomain answers it (domainReadiness in create mode: no
/// DMARC lookup), over GetEmailIdentity's answer.
fn readiness(
    id: &str,
    name: &str,
    region: &str,
    identity: &Value,
    stored: Option<&Stored>,
) -> Result<String, Failure> {
    let dkim = identity.get("DkimAttributes").filter(|v| v.is_object());
    let signed = dkim.is_some_and(|dkim| {
        text(dkim, "Status") == Some("SUCCESS")
            && dkim.get("SigningEnabled") == Some(&Value::Bool(true))
    });
    let zone = dkim.and_then(|dkim| text(dkim, "SigningHostedZone"));
    let tokens = dkim
        .and_then(|dkim| dkim.get("Tokens"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut dns: Vec<String> = Vec::new();
    let mut unavailable: Option<&'static str> = None;
    if dkim.is_some_and(|dkim| text(dkim, "SigningAttributesOrigin") == Some("EXTERNAL")) {
        unavailable = Some("Bring-your-own DKIM records must be obtained from the identity owner.");
    } else if let Some(zone) = zone.filter(|zone| dkim_zone(zone))
        && !tokens.is_empty()
    {
        for token in tokens.iter().filter_map(Value::as_str) {
            dns.push(record(
                &format!("{token}._domainkey.{name}"),
                "CNAME",
                &format!("{token}.{zone}"),
                false,
                "sending",
                signed,
            )?);
        }
    } else {
        unavailable = Some(
            "SES did not return an authoritative DKIM signing zone and tokens; DNS records are unavailable.",
        );
    }
    let mail = identity.get("MailFromAttributes").filter(|v| v.is_object());
    let mail_from = mail.and_then(|mail| text(mail, "MailFromDomain"));
    let mail_status = mail.and_then(|mail| text(mail, "MailFromDomainStatus"));
    if let Some(host) = mail_from.filter(|host| !host.is_empty()) {
        if commercial_region(region) {
            let verified = mail_status == Some("SUCCESS");
            dns.push(record(
                host,
                "MX",
                &format!("feedback-smtp.{region}.amazonses.com"),
                true,
                "mail_from",
                verified,
            )?);
            dns.push(record(
                host,
                "TXT",
                "v=spf1 include:amazonses.com ~all",
                false,
                "mail_from",
                verified,
            )?);
        } else {
            unavailable =
                Some("MAIL FROM DNS instructions are supported only for commercial AWS regions.");
        }
    }
    dns.push(receiving_record(stored, name, region)?);
    let verified = identity.get("VerifiedForSendingStatus") == Some(&Value::Bool(true));
    let verification = text(identity, "VerificationStatus");
    let ready = verified && signed;
    // domainReadiness: a domain whose receiving row is not active does not receive, whatever its MX check read.
    let receiving = stored.is_some_and(|stored| stored.pointed() && stored.status == "active")
        && verification == Some("SUCCESS");
    let flag = |value: bool| if value { "true" } else { "false" };
    let mut report = Object::open();
    put(&mut report, "id", id)?;
    put(&mut report, "name", name)?;
    put(&mut report, "region", region)?;
    put(
        &mut report,
        "verificationStatus",
        verification.unwrap_or("NOT_STARTED"),
    )?;
    report.raw("verified", flag(verified));
    put(
        &mut report,
        "dkimStatus",
        dkim.and_then(|dkim| text(dkim, "Status"))
            .unwrap_or("NOT_STARTED"),
    )?;
    report.raw("dmarc", "null");
    report.raw("ready", flag(ready));
    put(&mut report, "sending", state(ready))?;
    put(&mut report, "receiving", state(receiving))?;
    put(&mut report, "mailFromDomain", &mail_from)?;
    put(&mut report, "mailFromStatus", &mail_status)?;
    put(
        &mut report,
        "dnsStatus",
        if unavailable.is_some() {
            "unavailable"
        } else {
            "available"
        },
    )?;
    put(&mut report, "dnsUnavailableReason", &unavailable)?;
    report.raw("dns", &format!("[{}]", dns.join(",")));
    Ok(report.close())
}

// ---------- the cached discovery report ----------

/// A Zod schema of api/src/ses/setup.ts SesDiscoverySchema, as far as its parse reads a stored report.
enum Shape {
    Text,
    Bool,
    Number,
    /// `z.number().int()`.
    Int,
    Enum(&'static [&'static str]),
    Nullable(&'static Shape),
    /// `.nullable().default(null)`.
    Defaulted(&'static Shape),
    List(&'static Shape),
    /// `z.object`: members outside the shape are dropped.
    Object(&'static [(&'static str, Shape)]),
}

const FLAG: Shape = Shape::Nullable(&Shape::Bool);
const RATE: Shape = Shape::Nullable(&Shape::Number);
const ISSUES: Shape = Shape::List(&Shape::Object(&[
    ("code", Shape::Text),
    ("message", Shape::Text),
]));
const CONFIGURATION_SET: Shape = Shape::Object(&[
    ("name", Shape::Text),
    ("exists", FLAG),
    ("owned", FLAG),
    ("sendingEnabled", FLAG),
    ("eventDestinationExists", FLAG),
    ("eventWired", FLAG),
    (
        "autoValidation",
        Shape::Defaulted(&Shape::Enum(&[
            "inherit", "off", "managed", "medium", "high", "unknown",
        ])),
    ),
]);
const DISCOVERY: Shape = Shape::Object(&[
    ("region", Shape::Text),
    ("checkedAt", Shape::Text),
    (
        "account",
        Shape::Nullable(&Shape::Object(&[
            ("id", Shape::Text),
            ("productionAccess", FLAG),
            ("sendingEnabled", FLAG),
            ("enforcementStatus", Shape::Nullable(&Shape::Text)),
            (
                "quota",
                Shape::Object(&[
                    ("max24HourSend", RATE),
                    ("maxSendRate", RATE),
                    ("sentLast24Hours", RATE),
                ]),
            ),
        ])),
    ),
    (
        "domains",
        Shape::List(&Shape::Object(&[
            ("name", Shape::Text),
            ("verificationStatus", Shape::Nullable(&Shape::Text)),
            ("sendingEnabled", FLAG),
        ])),
    ),
    ("identitiesTruncated", Shape::Bool),
    (
        "resources",
        Shape::Object(&[
            ("transactional", CONFIGURATION_SET),
            ("marketing", CONFIGURATION_SET),
            ("eventDestinationName", Shape::Text),
            (
                "topic",
                Shape::Object(&[
                    ("name", Shape::Text),
                    ("arn", Shape::Nullable(&Shape::Text)),
                    ("exists", FLAG),
                    ("owned", FLAG),
                    ("policyReady", FLAG),
                    (
                        "subscription",
                        Shape::Enum(&["unknown", "missing", "pending", "confirmed"]),
                    ),
                    ("rawMessageDelivery", FLAG),
                    ("subscriptionsTruncated", Shape::Bool),
                    ("staleSubscriptions", Shape::Int),
                ]),
            ),
        ]),
    ),
    ("feedbackUrl", Shape::Nullable(&Shape::Text)),
    (
        "status",
        Shape::Enum(&["ready", "needs_provisioning", "blocked"]),
    ),
    ("provisioned", Shape::Bool),
    ("blockers", ISSUES),
    ("warnings", ISSUES),
    (
        "reputation",
        Shape::Defaulted(&Shape::Object(&[
            ("available", Shape::Bool),
            ("reason", Shape::Nullable(&Shape::Text)),
            ("bounceRate", RATE),
            ("complaintRate", RATE),
            (
                "series",
                Shape::List(&Shape::Object(&[
                    ("at", Shape::Text),
                    ("bounceRate", RATE),
                    ("complaintRate", RATE),
                ])),
            ),
        ])),
    ),
]);

/// The number as JSON.stringify writes the double JSON.parse made of it: a whole one without a fraction.
fn js_number_value(number: &serde_json::Number) -> Option<Value> {
    if number.is_i64() || number.is_u64() {
        return Some(Value::Number(number.clone()));
    }
    let double = number.as_f64().filter(|double| double.is_finite())?;
    if double.fract() == 0.0 && double.abs() <= MAX_SAFE_INTEGER {
        return Some(Value::from(double as i64));
    }
    Some(Value::Number(number.clone()))
}

/// What the schema's parse makes of a value (nothing for a member that is missing), or nothing when it throws.
fn parsed(shape: &Shape, value: Option<&Value>) -> Option<Value> {
    match shape {
        Shape::Defaulted(inner) => match value {
            None | Some(Value::Null) => Some(Value::Null),
            Some(value) => parsed(inner, Some(value)),
        },
        Shape::Nullable(inner) => match value? {
            Value::Null => Some(Value::Null),
            value => parsed(inner, Some(value)),
        },
        Shape::Text => value.filter(|value| value.is_string()).cloned(),
        Shape::Bool => value.filter(|value| value.is_boolean()).cloned(),
        Shape::Number => match value? {
            Value::Number(number) => js_number_value(number),
            _ => None,
        },
        Shape::Int => match value? {
            Value::Number(number) => {
                let double = number.as_f64()?;
                (double.fract() == 0.0 && double.abs() <= MAX_SAFE_INTEGER)
                    .then(|| js_number_value(number))
                    .flatten()
            }
            _ => None,
        },
        Shape::Enum(names) => value
            .filter(|value| value.as_str().is_some_and(|name| names.contains(&name)))
            .cloned(),
        Shape::List(item) => value?
            .as_array()?
            .iter()
            .map(|value| parsed(item, Some(value)))
            .collect::<Option<Vec<Value>>>()
            .map(Value::Array),
        Shape::Object(members) => {
            let given = value?.as_object()?;
            let mut out = Map::new();
            for (name, shape) in *members {
                out.insert((*name).to_owned(), parsed(shape, given.get(*name))?);
            }
            Some(Value::Object(out))
        }
    }
}

/// The stored report with the stream's Auto Validation set to `mode`, checked at `now`: what
/// configureRegionAutoValidation saves after SES took the change. Nothing for a report SesDiscoverySchema refuses.
fn updated_discovery(report: &Value, stream: Stream, mode: Mode, now: &str) -> Option<Value> {
    let mut report = parsed(&DISCOVERY, Some(report))?;
    report
        .get_mut("resources")?
        .get_mut(stream.as_str())?
        .as_object_mut()?
        .insert("autoValidation".to_owned(), Value::from(mode.as_str()));
    report
        .as_object_mut()?
        .insert("checkedAt".to_owned(), Value::from(now));
    Some(report)
}

// ---------- execution ----------

/// Runs `$work` in one write transaction that ends within `$timeout`: committed when it succeeds, rolled back when
/// it refuses. The connection returns to the pool only after a clean commit or rollback.
macro_rules! within_tx {
    ($db:expr, $timeout:expr, |$tx:ident| $work:expr) => {{
        let (mut conn, deadline) = begin_tx_with_timeout($db, $timeout).await?;
        let mut $tx = conn.transaction(deadline).await?;
        let ran: Result<_, Failure> = $work.await;
        match ran {
            Ok(done) => {
                $tx.commit().await?;
                conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    conn.recycle();
                }
                Err(failure)
            }
        }
    }};
}

/// Authenticates the key (a sender's or an approval's is TypeScript's, uncharged) and runs the command. What a
/// route leaves to TypeScript by what the database holds is decided with the key, before it is charged.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    cmd: Command,
    audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let authenticated = match &cmd {
        Command::AutoValidation { .. } => authenticate(db, settings, key_hash).await,
        Command::CreateDomain { name, .. } => {
            let gate: [&(dyn ToSql + Sync); 1] = [name];
            authenticate_gated(db, settings, key_hash, &GATE_CREATE, &gate).await
        }
        Command::DeleteDomain { id } => {
            let hostnames = settings.link_hosts.is_some();
            let gate: [&(dyn ToSql + Sync); 2] = [id, &hostnames];
            authenticate_gated(db, settings, key_hash, &GATE_HOSTED, &gate).await
        }
        Command::MailFrom { id, .. } => {
            let gate: [&(dyn ToSql + Sync); 2] = [id, &false];
            authenticate_gated(db, settings, key_hash, &GATE_HOSTED, &gate).await
        }
    };
    let key = match authenticated {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = perform(db, settings, &key, &cmd, audit).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

async fn perform(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    cmd: &Command,
    audit: &AuditMeta,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::AutoValidation {
            region,
            stream,
            mode,
        } => auto_validation(db, settings, key, audit, region, *stream, *mode).await,
        Command::CreateDomain { name, region } => {
            create_domain(db, settings, key, audit, name, region.as_deref()).await
        }
        Command::DeleteDomain { id } => delete_domain(db, settings, key, audit, id).await,
        Command::MailFrom { id, mail_from } => {
            change_mail_from(db, settings, key, audit, id, mail_from.as_deref()).await
        }
    }
}

// ---------- region settings ----------

/// api/src/ses/region-state.ts getRegionSettings.
struct Regional {
    installation: String,
    default: String,
    enabled: Vec<String>,
}

impl Regional {
    async fn read(db: &Database, workspace: &str) -> Result<Self, Failure> {
        let rows = db.query(&REGION_SETTINGS, &[&workspace]).await?;
        let Some(row) = rows.first() else {
            return Err(region_settings_missing());
        };
        let enabled: Value = column(row, "enabled_regions")?;
        let enabled = enabled
            .as_array()
            .ok_or_else(Failure::internal)?
            .iter()
            .map(|region| region.as_str().map(str::to_owned))
            .collect::<Option<Vec<String>>>()
            .ok_or_else(Failure::internal)?;
        Ok(Self {
            installation: column(row, "installation_id")?,
            default: column(row, "default_region")?,
            enabled,
        })
    }

    /// region-state.ts orderedRegions (withRegionSettings): the regions a self-hosted request may name, the default
    /// first. The region one names, or the default, when it is among them.
    fn selected<'a>(&'a self, requested: Option<&'a str>) -> Result<&'a str, Failure> {
        let region = requested.unwrap_or(&self.default);
        if region == self.default || self.enabled.iter().any(|enabled| enabled == region) {
            Ok(region)
        } else {
            Err(region_not_configured())
        }
    }
}

// ---------- GET /v1/settings/ses ----------

pub(crate) async fn get_ses_settings(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    region: Option<&str>,
) -> Read {
    // Without live SES every key is answered SES_NOT_CONFIGURED after its own checks, and a self-hosted client
    // follows the endpoint the environment names: both are TypeScript's.
    let endpoints = endpoints();
    if settings.live_enabled != Some(true)
        || settings.aws_credentials.is_none()
        || (!settings.multi_tenant && (endpoints.configured || endpoints.variant))
    {
        return Read::Unowned;
    }
    let started = Instant::now();
    let gate: [&(dyn ToSql + Sync); 2] = [&region, &settings.multi_tenant];
    let key = match authenticate_gated(db, settings, key_hash, &GATE_ACCOUNT, &gate).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = account(db, settings, &key, region).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map(WriteOk::json)
            .map_err(|failure| (failure, Vec::new())),
    )
}

/// hosted.ts account behind app.ts unrestrictedRoute, selfHostedRegions and workspaceActor.
async fn account(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    requested: Option<&str>,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    auth::require_unrestricted(&key.row, SETTINGS_AREA, &CONFIGURATION_READ_WORKSPACE)?;
    let regional = if settings.multi_tenant {
        None
    } else {
        Some(Regional::read(db, workspace).await?)
    };
    auth::require_read(&key.row, &CONFIGURATION_READ)?;
    let credentials = credentials(settings)?;
    let Some(regional) = regional else {
        // workspaceConnection: hosted mail has no account of its own to show.
        let rows = db
            .query(&ACCOUNT_CONNECTION, &[&workspace, &requested])
            .await?;
        let other: Option<bool> = column(rows.first().ok_or_else(Failure::internal)?, "other")?;
        return Err(match other {
            None => conflict(
                "CONNECTION_REQUIRED",
                "Set up a sending connection for this workspace and region.",
            ),
            Some(true) => raced(),
            Some(false) => Failure::known(
                StatusCode::FORBIDDEN,
                "SHARED_ACCOUNT_PRIVATE",
                "Account-wide SES settings are not available on hosted mail.",
            ),
        });
    };
    let region = regional.selected(requested)?;
    let ses = Ses {
        credentials,
        region,
        timeout: SES_TIMEOUT,
        until: Instant::now() + SES_BUDGET,
    };
    let account = ses
        .send(Method::GET, "/v2/email/account", None)
        .await
        .map_err(|error| ses_failure(&error, "GetAccount"))?;
    let quota = account.get("SendQuota");
    let amount = |name: &str| {
        let amount = quota
            .and_then(|quota| quota.get(name))
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        js_number(amount).ok_or_else(Failure::internal)
    };
    let flag = |name: &str| {
        if account.get(name) == Some(&Value::Bool(true)) {
            "true"
        } else {
            "false"
        }
    };
    let mut sent = Object::open();
    sent.raw("max24HourSend", &amount("Max24HourSend")?);
    sent.raw("maxSendRate", &amount("MaxSendRate")?);
    sent.raw("sentLast24Hours", &amount("SentLast24Hours")?);
    let mut body = Object::open();
    put(&mut body, "region", region)?;
    body.raw("productionAccess", flag("ProductionAccessEnabled"));
    body.raw("sendingEnabled", flag("SendingEnabled"));
    put(
        &mut body,
        "enforcementStatus",
        text(&account, "EnforcementStatus").unwrap_or("UNKNOWN"),
    )?;
    body.raw("quota", &sent.close());
    Ok(body.close())
}

// ---------- PUT /v1/regions/{region}/auto-validation ----------

async fn auto_validation(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    region: &str,
    stream: Stream,
    mode: Mode,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    // app.ts unrestrictedRoute, then regions.ts access(c, true, true).
    auth::require_unrestricted(&key.row, REGIONS_AREA, &CONFIGURATION_WRITE_WORKSPACE)?;
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
    let credentials = credentials(settings)?;
    let regional = Regional::read(db, workspace).await?;
    if !regional.enabled.iter().any(|enabled| enabled == region) {
        return Err(fielded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "REGION_NOT_CONFIGURED",
            "Enable this SES region before configuring Auto Validation.",
            "region",
        ));
    }
    // The change is in SES, not in a database row: the audit row is written first and committed only once SES
    // took the change.
    within_tx!(db, HELD_TX, |tx| set_auto_validation(
        &mut tx,
        credentials,
        key,
        audit,
        &regional.installation,
        region,
        stream,
        mode
    ))?;
    let rows = db.query(&DISCOVERY_REPORT, &[&workspace, &region]).await?;
    let report: Option<Value> = match rows.first() {
        Some(row) => column(row, "report")?,
        None => None,
    };
    if let Some(report) = report.filter(|report| truthy(Some(report))) {
        // A stored report the schema refuses is the ZodError its parse throws.
        let report = updated_discovery(&report, stream, mode, &clock::now_iso())
            .ok_or_else(Failure::internal)?;
        within_tx!(db, READ_STATEMENT_DEADLINE, |tx| save_discovery(
            &mut tx, settings, workspace, &report
        ))?;
    }
    let mut body = Object::open();
    put(&mut body, "stream", stream.as_str())?;
    put(&mut body, "mode", mode.as_str())?;
    Ok(WriteOk::json(body.close()))
}

/// The route's transaction: its audit row, then api/src/ses/setup.ts setAutoValidation.
#[allow(clippy::too_many_arguments)]
async fn set_auto_validation(
    tx: &mut WriteTx<'_>,
    credentials: &AwsCredentials,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    installation: &str,
    region: &str,
    stream: Stream,
    mode: Mode,
) -> Result<(), Failure> {
    record_audit(
        tx,
        &key.row.workspace_id,
        &key.id,
        audit,
        "region.auto_validation",
        Some("region"),
        Some(region),
        &json!({ "after": { "stream": stream.as_str(), "mode": mode.as_str() } }),
    )
    .await
    .map_err(map_db_error)?;
    if installation == POOL_INSTALLATION {
        return Err(conflict(
            "POOL_SENDING_MANAGED",
            "Hosted pool configuration sets are managed by the operator.",
        ));
    }
    // setup.ts clients.
    if !is_region(region) {
        return Err(fielded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_REGION",
            "Use a valid AWS region.",
            "region",
        ));
    }
    // setup.ts setupResources.
    if installation.is_empty() {
        return Err(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "INSTALLATION_ID_REQUIRED",
            "The persisted installation ID is missing.",
        ));
    }
    let hash = outbound::sha256_hex(installation.as_bytes());
    let name = format!(
        "bane-{}-{}",
        hash.get(..20).ok_or_else(Failure::internal)?,
        stream.as_str()
    );
    let path = format!(
        "/v2/email/configuration-sets/{}",
        outbound::aws_uri_encode(&name, true)
    );
    let mut ses = Paced {
        ses: Ses {
            credentials,
            region,
            timeout: SETUP_TIMEOUT,
            until: Instant::now() + SETUP_BUDGET,
        },
        finished: None,
    };
    let set = ses
        .send(Method::GET, &path, None)
        .await
        .map_err(|error| setup_failure(&error))?;
    let owned = has_tags(
        set.get("Tags"),
        &[
            ("bane:installation-id", installation),
            ("bane:purpose", "ses-feedback"),
        ],
    );
    if !owned {
        return Err(conflict(
            "RESOURCE_OWNERSHIP_CONFLICT",
            "Refusing to update an SES configuration set without this installation\u{2019}s ownership tags.",
        ));
    }
    // setup.ts validationInput.
    let options = json!({
        "SuppressionScope": "ACCOUNT",
        "SuppressedReasons": ["BOUNCE", "COMPLAINT"],
        "ValidationOptions": { "ConditionThreshold": mode.threshold() },
    });
    ses.send(
        Method::PUT,
        &format!("{path}/suppression-options"),
        Some(&options),
    )
    .await
    .map_err(|error| setup_failure(&error))?;
    Ok(())
}

/// api/src/ses/regions.ts saveDiscovery for the installation's own account.
pub(crate) async fn save_discovery(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    workspace: &str,
    report: &Value,
) -> Result<(), Failure> {
    let region = text(report, "region").ok_or_else(Failure::internal)?;
    let checked = text(report, "checkedAt").ok_or_else(Failure::internal)?;
    let fingerprint = settings
        .aws_fingerprint
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let public_url = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    let target = discovery_target(public_url, settings.ses_feedback_url.as_deref())
        .ok_or_else(Failure::internal)?;
    let written = serde_json::to_string(report).map_err(|_| Failure::internal())?;
    tx.query(&DISCOVERY_ROW, &[&workspace, &region])
        .await
        .map_err(map_db_error)?;
    let saved = tx
        .query(
            &DISCOVERY_SAVE,
            &[
                &workspace,
                &region,
                &written,
                &fingerprint,
                &target,
                &checked,
            ],
        )
        .await
        .map_err(map_db_error)?;
    if saved.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = report
        .get("domains")
        .and_then(Value::as_array)
        .map(|domains| {
            domains
                .iter()
                .filter_map(|domain| text(domain, "name").map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = names.iter().map(|_| new_id("domain")).collect();
    tx.query(&DISCOVERY_DOMAINS, &[&workspace, &region, &ids, &names])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

// ---------- POST /v1/domains ----------

/// createDomain on a self-hosted installation, behind app.ts selfHostedRegions.
async fn create_domain(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    name: &str,
    requested: Option<&str>,
) -> Result<WriteOk, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let regional = Regional::read(db, workspace).await?;
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
    // The key's gate left a key that the domain is outside of to TypeScript.
    if !auth::sender_domain_allowed(&key.row.domains, name) {
        return Err(Failure::internal());
    }
    let credentials = credentials(settings)?;
    let region = regional.selected(requested)?;
    let ses = Ses {
        credentials,
        region,
        timeout: SES_TIMEOUT,
        until: Instant::now() + SES_BUDGET,
    };
    let path = identity_path(name);
    let mut identity = match read_identity(&ses, &path).await {
        Ok(identity) => Some(identity),
        Err(failure) if failure.code == "SES_IDENTITY_NOT_FOUND" => None,
        Err(failure) => return Err(failure),
    };
    if identity.is_none() {
        let wanted = json!({
            "EmailIdentity": name,
            "DkimSigningAttributes": { "NextSigningKeyLength": "RSA_2048_BIT" },
        });
        if let Err(error) = ses
            .send(Method::POST, "/v2/email/identities", Some(&wanted))
            .await
        {
            let failure = ses_failure(&error, "CreateEmailIdentity");
            if failure.code != "SES_IDENTITY_EXISTS" {
                return Err(failure);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let id = within_tx!(db, READ_STATEMENT_DEADLINE, |tx| save_domain(
        &mut tx, key, audit, name, region
    ))?;
    // domainReadiness in create mode.
    let rows = db.query(&DOMAIN_MX, &[&workspace, &id]).await?;
    let stored = rows.first().map(Stored::read).transpose()?;
    if identity.is_none() {
        identity = Some(read_identity(&ses, &path).await?);
    }
    let identity = identity.ok_or_else(Failure::internal)?;
    let body = readiness(&id, name, region, &identity, stored.as_ref())?;
    Ok(WriteOk::json(body).with_status(StatusCode::CREATED))
}

async fn read_identity(ses: &Ses<'_>, path: &str) -> Result<Value, Failure> {
    ses.send(Method::GET, path, None)
        .await
        .map_err(|error| ses_failure(&error, "GetEmailIdentity"))
}

/// The domain's row, made when the workspace had none in the region, with the audit row of a new one. Its ID.
async fn save_domain(
    tx: &mut WriteTx<'_>,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    name: &str,
    region: &str,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let made = new_id("dom");
    let rows = tx
        .query(&DOMAIN_SAVE, &[&made, &workspace, &name, &region])
        .await
        .map_err(map_db_error)?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let id: String = column(row, "id")?;
    if column::<bool>(row, "created")? {
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "domain.create",
            Some("domain"),
            Some(&id),
            &json!({ "after": { "name": name, "region": region } }),
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(id)
}

// ---------- hosted domains ----------

/// hosted.ts hostedDomainSelect's row with its claim locked, as far as a delete or a MAIL FROM change reads it.
struct Claim {
    id: String,
    name: String,
    region: String,
    connection: String,
    shared: bool,
    account: Option<String>,
    tenant: Option<String>,
    token: String,
    identity: Option<Value>,
    receiving_host: Option<String>,
    mx_host: Option<String>,
    hosts: Value,
}

impl Claim {
    async fn locked(
        tx: &mut WriteTx<'_>,
        workspace: &str,
        id: &str,
    ) -> Result<Option<Self>, Failure> {
        let rows = tx
            .query(&HOSTED_LOCK, &[&workspace, &id])
            .await
            .map_err(map_db_error)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(Self {
            id: column(row, "id")?,
            name: column(row, "name")?,
            region: column(row, "region")?,
            connection: column(row, "connection_id")?,
            shared: column::<String>(row, "kind")? == "shared",
            account: column(row, "aws_account_id")?,
            tenant: column(row, "pool_tenant_name")?,
            token: column(row, "token")?,
            identity: column(row, "identity")?,
            receiving_host: column(row, "receiving_host")?,
            mx_host: column(row, "mx_host")?,
            hosts: column(row, "hosts")?,
        }))
    }

    /// `identity?.<name>`, as JavaScript takes it.
    fn marked(&self, name: &str) -> bool {
        truthy(
            self.identity
                .as_ref()
                .and_then(|identity| identity.get(name)),
        )
    }

    /// api/src/core/ses.ts assertSharedAccount, then the SES client of the claim's region in the platform's
    /// account. A claim on the workspace's own AWS account is what the key's gate left to TypeScript.
    fn ses<'a>(&'a self, settings: &'a Owned, until: Instant) -> Result<Ses<'a>, Failure> {
        let credentials = credentials(settings)?;
        if !self.shared {
            return Err(raced());
        }
        if let (Some(platform), Some(account)) = (&settings.platform_aws_account, &self.account)
            && platform != account
        {
            return Err(retryable(Failure::known(
                StatusCode::SERVICE_UNAVAILABLE,
                "AWS_ACCOUNT_MISMATCH",
                "This Hosted binding belongs to a different platform account.",
            )));
        }
        Ok(Ses {
            credentials,
            region: &self.region,
            timeout: SES_TIMEOUT,
            until,
        })
    }
}

/// hosted.ts releaseClaim: the claim and its domain go, with what hangs on them.
async fn release_claim(
    tx: &mut WriteTx<'_>,
    workspace: &str,
    token: &str,
    id: &str,
) -> Result<(), Failure> {
    let held = tx
        .query(&CLAIM_LOCK, &[&workspace, &token])
        .await
        .map_err(map_db_error)?;
    if held.is_empty() {
        return Ok(());
    }
    tx.query(&CLAIM_RELEASE, &[&workspace, &token, &id])
        .await
        .map_err(map_db_error)?;
    Ok(())
}

// ---------- DELETE /v1/domains/{id} ----------

async fn delete_domain(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
) -> Result<WriteOk, Failure> {
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
    let workspace = key.row.workspace_id.as_str();
    let until = Instant::now() + HELD_TX.saturating_sub(HELD_TX_MARGIN);
    let name = within_tx!(db, HELD_TX, |tx| release_domain(
        &mut tx, settings, key, audit, id, until
    ))?;
    // link-domains.ts forgetLinkHost.
    let hostnames = settings.link_hosts.is_some();
    db.query(&LINK_FORGET, &[&workspace, &name, &hostnames])
        .await?;
    Ok(WriteOk::json(r#"{"deleted":true}"#.to_owned()))
}

/// deleteDomain's transaction: the claim's tagged identity leaves SES, then the claim is released. The deleted
/// domain's name.
async fn release_domain(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
    until: Instant,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let Some(claim) = Claim::locked(tx, workspace, id).await? else {
        // A claim whose connection is gone has no SES identity to own; releasing it only frees the name.
        let rows = tx
            .query(&DETACHED_LOCK, &[&workspace, &id])
            .await
            .map_err(map_db_error)?;
        let Some(row) = rows.first() else {
            return Err(not_found("Domain"));
        };
        let domain: String = column(row, "id")?;
        let name: String = column(row, "name")?;
        let token: String = column(row, "token")?;
        allowed(key, &name)?;
        release_claim(tx, workspace, &token, &domain).await?;
        record_audit(
            tx,
            workspace,
            &key.id,
            audit,
            "domain.delete",
            Some("domain"),
            Some(&domain),
            &json!({ "before": { "name": name } }),
        )
        .await
        .map_err(map_db_error)?;
        return Ok(name);
    };
    allowed(key, &claim.name)?;
    if claim.marked("builtin") {
        return Err(builtin_domain());
    }
    if !claim.shared {
        return Err(raced());
    }
    if !claim.marked("imported") {
        delete_identity(settings, workspace, &claim, until)
            .await
            .map_err(|failure| {
                hosted_refusal(failure, "DOMAIN_REMOVAL_UNAVAILABLE", "remove this domain")
            })?;
    }
    release_claim(tx, workspace, &claim.token, &claim.id).await?;
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        "domain.delete",
        Some("domain"),
        Some(&claim.id),
        &json!({ "before": {
            "name": claim.name,
            "region": claim.region,
            "receivingHost": claim.receiving_host,
        } }),
    )
    .await
    .map_err(map_db_error)?;
    Ok(claim.name)
}

/// hosted.ts deleteClaimIdentity in the platform's account: this claim's tagged identity, and its association with
/// the workspace's tenant, leave SES. An identity that is gone, or another claim's, is left alone.
async fn delete_identity(
    settings: &Owned,
    workspace: &str,
    claim: &Claim,
    until: Instant,
) -> Result<(), Failure> {
    let ses = claim.ses(settings, until)?;
    let path = identity_path(&claim.name);
    let missing = |answer: Result<Value, AwsError>, operation: &'static str| match answer {
        Ok(answer) => Ok(Some(answer)),
        Err(error) => {
            let failure = ses_failure(&error, operation);
            if failure.code == "SES_IDENTITY_NOT_FOUND" {
                Ok(None)
            } else {
                Err(failure)
            }
        }
    };
    let identity = missing(ses.send(Method::GET, &path, None).await, "GetEmailIdentity")?;
    if !identity.is_some_and(|identity| owns_identity(&identity, &claim.token)) {
        return Ok(());
    }
    if let Some(account) = claim
        .account
        .as_deref()
        .filter(|account| !account.is_empty())
    {
        // setup.ts claimTenantName: the connection's pool tenant, else the workspace's own (mxResourceName).
        let tenant = match &claim.tenant {
            Some(tenant) => tenant.clone(),
            None => {
                let plain = !workspace.is_empty()
                    && workspace
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
                if !plain {
                    return Err(Failure::internal());
                }
                format!("bane-{workspace}")
            }
        };
        let arn = format!(
            "arn:aws:ses:{}:{account}:identity/{}",
            claim.region, claim.name
        );
        let mut next: Option<String> = None;
        loop {
            let mut asked = Map::new();
            asked.insert("ResourceArn".to_owned(), Value::from(arn.as_str()));
            if let Some(next) = &next {
                asked.insert("NextToken".to_owned(), Value::from(next.as_str()));
            }
            let page = ses
                .send(
                    Method::POST,
                    "/v2/email/resources/tenants/list",
                    Some(&Value::Object(asked)),
                )
                .await
                .map_err(|error| ses_failure(&error, "ListResourceTenants"))?;
            let member = page
                .get("ResourceTenants")
                .and_then(Value::as_array)
                .is_some_and(|tenants| {
                    tenants
                        .iter()
                        .any(|held| text(held, "TenantName") == Some(tenant.as_str()))
                });
            if member {
                let binding = json!({ "TenantName": tenant, "ResourceArn": arn });
                missing(
                    ses.send(
                        Method::POST,
                        "/v2/email/tenants/resources/delete",
                        Some(&binding),
                    )
                    .await,
                    "DeleteTenantResourceAssociation",
                )?;
                break;
            }
            next = text(&page, "NextToken")
                .filter(|token| !token.is_empty())
                .map(str::to_owned);
            if next.is_none() {
                break;
            }
        }
    }
    missing(
        ses.send(Method::DELETE, &path, None).await,
        "DeleteEmailIdentity",
    )?;
    Ok(())
}

// ---------- POST and DELETE /v1/domains/{id}/mail-from ----------

/// putMailFrom on a hosted installation. `mail_from` nothing: the custom MAIL FROM is removed.
async fn change_mail_from(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
    mail_from: Option<&str>,
) -> Result<WriteOk, Failure> {
    auth::require_manage(&key.row, &CONFIGURATION_WRITE)?;
    let workspace = key.row.workspace_id.as_str();
    let rows = db.query(&DOMAIN_NAME, &[&workspace, &id]).await?;
    let Some(row) = rows.first() else {
        return Err(not_found("Domain"));
    };
    let name: String = column(row, "name")?;
    allowed(key, &name)?;
    if let Some(host) = mail_from
        && (host == name || !host.ends_with(&format!(".{name}")))
    {
        return Err(fielded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "MAIL_FROM_DOMAIN_INVALID",
            format!("Use a subdomain of {name}."),
            "mailFromDomain",
        ));
    }
    let until = Instant::now() + HELD_TX.saturating_sub(HELD_TX_MARGIN);
    let body = within_tx!(db, HELD_TX, |tx| set_mail_from(
        &mut tx, settings, key, audit, id, &name, mail_from, until
    ))?;
    Ok(WriteOk::json(body))
}

/// putMailFrom's transaction: the claim is held while SES takes the change, then the claim's identity facts follow
/// it and the domain is checked again. The domain as the route answers it.
#[allow(clippy::too_many_arguments)]
async fn set_mail_from(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    key: &AuthenticatedKey,
    audit: &AuditMeta,
    id: &str,
    name: &str,
    mail_from: Option<&str>,
    until: Instant,
) -> Result<String, Failure> {
    let workspace = key.row.workspace_id.as_str();
    let Some(claim) = Claim::locked(tx, workspace, id).await? else {
        return Err(not_found("Domain"));
    };
    if claim.marked("builtin") {
        return Err(builtin_domain());
    }
    // derivedReadiness(current), which is also the answer when nothing changes.
    let current = read_hosted_domain_json(tx, workspace, id, settings)
        .await?
        .ok_or_else(Failure::internal)?;
    if let Some(host) = mail_from {
        // The receiving host's MX points to where its mail is received; a MAIL FROM subdomain needs its own MX to
        // feedback-smtp. One name can't hold both.
        let view: Value = serde_json::from_str(&current).map_err(|_| Failure::internal())?;
        let shown = view
            .get("dns")
            .and_then(Value::as_array)
            .is_some_and(|records| {
                records.iter().any(|record| {
                    text(record, "purpose") == Some("receiving")
                        && text(record, "name") == Some(host)
                })
            });
        let receives = claim.hosts.as_array().is_some_and(|hosts| {
            hosts.iter().any(|held| {
                text(held, "status") != Some("disabled") && text(held, "host") == Some(host)
            })
        });
        if shown || receives {
            let region = claim.region.as_str();
            let points = claim
                .mx_host
                .clone()
                .unwrap_or_else(|| format!("inbound-smtp.{region}.amazonaws.com"));
            return Err(conflict(
                "MAIL_FROM_RECEIVING_CONFLICT",
                format!(
                    "{host} is one of {name}\u{2019}s receiving hosts, so its MX points to {points}. A custom MAIL FROM subdomain needs its own MX to feedback-smtp.{region}.amazonses.com. Use another subdomain, such as email.{name}."
                ),
            ));
        }
    }
    let ses = claim.ses(settings, until)?;
    if claim.marked("imported") {
        return Err(conflict(
            "IMPORTED_IDENTITY_READ_ONLY",
            "Manage this imported identity\u{2019}s MAIL FROM settings in AWS.",
        ));
    }
    let refused = |failure: Failure| {
        hosted_refusal(
            failure,
            "MAIL_FROM_UNAVAILABLE",
            "change this domain\u{2019}s MAIL FROM",
        )
    };
    let path = identity_path(name);
    let identity = ses
        .send(Method::GET, &path, None)
        .await
        .map_err(|error| refused(ses_failure(&error, "GetEmailIdentity")))?;
    if !owns_identity(&identity, &claim.token) {
        return Err(conflict(
            "DOMAIN_UNAVAILABLE",
            "This SES identity is unavailable for this domain claim.",
        ));
    }
    let known = claim
        .identity
        .as_ref()
        .filter(|identity| !identity.is_null());
    // `{...(current.identity?.ses ?? sesFacts(identity))}`.
    let mut observed = match known.and_then(|known| known.get("ses")) {
        None | Some(Value::Null) => ses_facts(&identity),
        Some(stored) => stored.as_object().cloned().unwrap_or_default(),
    };
    let set = |facts: Option<&Value>| truthy(facts.and_then(|facts| facts.get("MailFromDomain")));
    if mail_from.is_none()
        && !set(identity.get("MailFromAttributes"))
        && !set(observed.get("MailFromAttributes"))
    {
        return Ok(current);
    }
    let wanted = match mail_from {
        Some(host) => json!({ "MailFromDomain": host, "BehaviorOnMxFailure": "USE_DEFAULT_VALUE" }),
        None => json!({}),
    };
    ses.send(Method::PUT, &format!("{path}/mail-from"), Some(&wanted))
        .await
        .map_err(|error| refused(ses_failure(&error, "PutEmailIdentityMailFromAttributes")))?;
    // Changing MAIL FROM is a new fact, not a state change: ownership, sending and routing stay as they are.
    let mut facts = match known {
        Some(Value::Object(known)) => known.clone(),
        // states.ts identityOnly(sesFacts(identity)).
        _ => {
            let mut only = Map::new();
            only.insert("proven".to_owned(), Value::Bool(false));
            only.insert("mx".to_owned(), Value::Null);
            only.insert("note".to_owned(), Value::Null);
            only
        }
    };
    match mail_from {
        Some(host) => {
            observed.insert(
                "MailFromAttributes".to_owned(),
                json!({
                    "MailFromDomain": host,
                    "MailFromDomainStatus": "PENDING",
                    "BehaviorOnMxFailure": "USE_DEFAULT_VALUE",
                }),
            );
        }
        None => {
            observed.remove("MailFromAttributes");
            if let Some(Value::Object(dmarc)) = facts.get_mut("dmarc") {
                dmarc.insert("alignedMailFrom".to_owned(), Value::Null);
            }
        }
    }
    facts.insert("ses".to_owned(), Value::Object(observed));
    let written = serde_json::to_string(&facts).map_err(|_| Failure::internal())?;
    tx.query(
        &MAIL_FROM_SAVE,
        &[&workspace, &claim.token, &claim.connection, &id, &written],
    )
    .await
    .map_err(map_db_error)?;
    record_audit(
        tx,
        workspace,
        &key.id,
        audit,
        if mail_from.is_some() {
            "domain.mail_from"
        } else {
            "domain.mail_from_remove"
        },
        Some("domain"),
        Some(id),
        &json!({ "after": { "name": name, "mailFromDomain": mail_from } }),
    )
    .await
    .map_err(map_db_error)?;
    read_hosted_domain_json(tx, workspace, id, settings)
        .await?
        .ok_or_else(Failure::internal)
}
#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn statements_are_this_modules_own_and_name_their_parameters() {
        let all = statements();
        assert_eq!(all.len(), 18);
        let mut names = BTreeSet::new();
        for statement in &all {
            assert!(
                statement.name.starts_with("write_w3e_"),
                "{}",
                statement.name
            );
            assert!(names.insert(statement.name), "{}", statement.name);
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            let beyond = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&beyond), "{}", statement.name);
        }
    }

    #[test]
    fn every_statement_is_scoped_to_a_workspace() {
        for statement in statements() {
            let scoped = statement.sql.contains("workspace_id = $1")
                || statement.sql.contains("credential.workspace_id")
                || statement.sql.contains("VALUES ($1, $2")
                || statement.sql.contains("SELECT u.id, $1");
            assert!(scoped, "{}", statement.name);
        }
    }

    fn auto(region: &str) -> AwsSesDomainsTarget {
        AwsSesDomainsTarget::ConfigureRegionAutoValidation(region.to_owned())
    }

    #[test]
    fn auto_validation_takes_exactly_its_three_members_on_a_self_hosted_installation() {
        let body = br#"{"stream":"marketing","mode":"high","confirm":true}"#;
        assert_eq!(
            command(auto("eu-west-1"), body, false, false),
            Some(Command::AutoValidation {
                region: "eu-west-1".to_owned(),
                stream: Stream::Marketing,
                mode: Mode::High,
            })
        );
        assert_eq!(command(auto("eu-west-1"), body, true, false), None);
        for refused in [
            &br#"{"stream":"marketing","mode":"high","confirm":false}"#[..],
            br#"{"stream":"marketing","mode":"high"}"#,
            br#"{"stream":"marketing","mode":"inherit","confirm":true}"#,
            br#"{"stream":"both","mode":"high","confirm":true}"#,
            br#"{"stream":"marketing","mode":"high","confirm":true,"extra":1}"#,
            br#"[]"#,
            b"",
        ] {
            assert_eq!(command(auto("eu-west-1"), refused, false, false), None);
        }
    }

    #[test]
    fn a_new_domain_is_named_in_lower_case_and_other_members_are_dropped() {
        let create = || AwsSesDomainsTarget::CreateDomain;
        assert_eq!(
            command(
                create(),
                br#"{"name":" Example.COM ","region":"eu-west-1","extra":1}"#,
                false,
                false
            ),
            Some(Command::CreateDomain {
                name: "example.com".to_owned(),
                region: Some("eu-west-1".to_owned()),
            })
        );
        assert_eq!(
            command(create(), br#"{"name":"example.com"}"#, false, false),
            Some(Command::CreateDomain {
                name: "example.com".to_owned(),
                region: None,
            })
        );
        // Hosted claims, and an installation whose domains carry a link record, are TypeScript's.
        assert_eq!(
            command(create(), br#"{"name":"example.com"}"#, true, false),
            None
        );
        assert_eq!(
            command(create(), br#"{"name":"example.com"}"#, false, true),
            None
        );
        for refused in [
            &br#"{"name":"localhost"}"#[..],
            br#"{"name":"ex\u00e4mple.com"}"#,
            br#"{"name":"example.com","region":1}"#,
            br#"{"name":7}"#,
            br#"{}"#,
        ] {
            assert_eq!(command(create(), refused, false, false), None);
        }
    }

    #[test]
    fn hosted_routes_are_not_answered_for_a_self_hosted_installation() {
        let id = || "dom_1".to_owned();
        assert_eq!(
            command(AwsSesDomainsTarget::DeleteDomain(id()), b"", true, true),
            Some(Command::DeleteDomain { id: id() })
        );
        assert_eq!(
            command(AwsSesDomainsTarget::DeleteDomain(id()), b"", false, false),
            None
        );
        let set = br#"{"mailFromDomain":"Mail.Example.com"}"#;
        assert_eq!(
            command(
                AwsSesDomainsTarget::ConfigureDomainMailFrom(id()),
                set,
                true,
                false
            ),
            Some(Command::MailFrom {
                id: id(),
                mail_from: Some("mail.example.com".to_owned()),
            })
        );
        assert_eq!(
            command(
                AwsSesDomainsTarget::RemoveDomainMailFrom(id()),
                b"",
                true,
                false
            ),
            Some(Command::MailFrom {
                id: id(),
                mail_from: None,
            })
        );
        // A self-hosted MAIL FROM change answers with the domain's DMARC policy, read through the public suffix list.
        assert_eq!(
            command(
                AwsSesDomainsTarget::ConfigureDomainMailFrom(id()),
                set,
                false,
                false
            ),
            None
        );
        assert_eq!(
            command(
                AwsSesDomainsTarget::RemoveDomainMailFrom(id()),
                b"",
                false,
                false
            ),
            None
        );
        assert_eq!(
            command(
                AwsSesDomainsTarget::ConfigureDomainMailFrom(id()),
                br#"{"mailFromDomain":"mail.example.com","extra":1}"#,
                true,
                false
            ),
            None
        );
    }

    #[test]
    fn a_domain_name_is_dotted_labels_under_a_top_level_domain_of_letters() {
        for (given, name) in [
            ("example.com", "example.com"),
            ("\tA-1.B.Example.ORG\n", "a-1.b.example.org"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(domain_name(given).as_deref(), Some(name), "{given}");
        }
        let long = format!("{}.com", ["a".repeat(63).as_str(); 4].join("."));
        assert_eq!(long.len(), 259);
        for given in [
            "localhost",
            "example.c",
            "example.c0m",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            ".example.com",
            "example.com.",
            "a_b.example.com",
            "b\u{fc}cher.example",
            long.as_str(),
            &format!("{}.example.com", "a".repeat(64)),
            "",
        ] {
            assert_eq!(domain_name(given), None, "{given}");
        }
    }

    #[test]
    fn the_environment_names_the_endpoints_the_sdk_would_follow() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            }
        };
        assert_eq!(
            read_endpoints(env(&[])),
            Endpoints {
                configured: false,
                variant: false
            }
        );
        assert_eq!(
            read_endpoints(env(&[
                ("AWS_ENDPOINT_URL", ""),
                ("AWS_USE_FIPS_ENDPOINT", "false")
            ])),
            Endpoints {
                configured: false,
                variant: false
            }
        );
        assert!(read_endpoints(env(&[("AWS_ENDPOINT_URL", "http://localhost:4566")])).configured);
        assert!(
            read_endpoints(env(&[("AWS_ENDPOINT_URL_SESV2", "http://localhost:4566")])).configured
        );
        assert!(read_endpoints(env(&[("AWS_USE_FIPS_ENDPOINT", "true")])).variant);
        assert!(read_endpoints(env(&[("AWS_USE_DUALSTACK_ENDPOINT", "TRUE")])).variant);
        assert!(read_endpoints(env(&[("AWS_USE_DUALSTACK_ENDPOINT", "yes")])).variant);
    }

    #[test]
    fn a_region_has_its_partitions_endpoint() {
        for region in ["us-east-1", "eu-west-2", "ap-southeast-3", "us-gov-west-1"] {
            assert!(is_region(region), "{region}");
        }
        for region in [
            "us-east",
            "us-1",
            "useast-1",
            "US-east-1",
            "us-east-12",
            "us--1",
            "us-east-1/x",
            "us-east-1.evil.example",
            "",
        ] {
            assert!(!is_region(region), "{region}");
            assert_eq!(ses_url(region, "/v2/email/account"), None, "{region}");
        }
        assert_eq!(
            ses_url("eu-central-1", "/v2/email/account").as_deref(),
            Some("https://email.eu-central-1.amazonaws.com/v2/email/account")
        );
        assert_eq!(
            ses_url("cn-north-1", "/v2/email/account").as_deref(),
            Some("https://email.cn-north-1.amazonaws.com.cn/v2/email/account")
        );
        assert_eq!(dns_suffix("us-gov-west-1"), "amazonaws.com");
        assert_eq!(
            identity_path("mail.example.com"),
            "/v2/email/identities/mail.example.com"
        );
    }

    #[test]
    fn an_answer_is_read_as_the_sdk_reads_it() {
        assert_eq!(
            answered(200, None, br#"{"SendingEnabled":true}"#),
            Ok(json!({ "SendingEnabled": true }))
        );
        assert_eq!(answered(200, None, b""), Ok(json!({})));
        assert_eq!(
            answered(200, None, b"<html>"),
            Err(AwsError::named("SyntaxError"))
        );
        let failed = |status: u16, name: &str| {
            Err(AwsError {
                status: Some(status),
                name: name.to_owned(),
            })
        };
        assert_eq!(
            answered(
                404,
                Some("NotFoundException:http://internal.amazon.com/coral/"),
                br#"{"message":"gone"}"#
            ),
            failed(404, "NotFoundException")
        );
        assert_eq!(
            answered(
                400,
                None,
                br#"{"__type":"com.amazon.coral.service#ThrottlingException"}"#
            ),
            failed(400, "ThrottlingException")
        );
        assert_eq!(
            answered(
                403,
                None,
                br#"{"Code":"AccessDeniedException","__type":"x#Other"}"#
            ),
            failed(403, "AccessDeniedException")
        );
        assert_eq!(answered(500, None, b""), failed(500, "Unknown"));
        assert_eq!(
            answered(502, None, b"Bad Gateway"),
            Err(AwsError::named("SyntaxError"))
        );
    }

    #[test]
    fn a_failed_domain_call_answers_as_ses_call_does() {
        let of = |status: Option<u16>, name: &str| {
            let failure = ses_failure(
                &AwsError {
                    status,
                    name: name.to_owned(),
                },
                "GetEmailIdentity",
            );
            (
                failure.status.as_u16(),
                failure.code,
                failure.retryable,
                failure.retry_after,
            )
        };
        assert_eq!(
            of(Some(403), "Unknown"),
            (403, "SES_ACCESS_DENIED", false, None)
        );
        assert_eq!(
            of(Some(400), "ExpiredTokenException"),
            (403, "SES_ACCESS_DENIED", false, None)
        );
        assert_eq!(
            of(Some(429), "Unknown"),
            (429, "SES_RATE_LIMITED", true, None)
        );
        assert_eq!(
            of(Some(400), "LimitExceededException"),
            (429, "SES_RATE_LIMITED", true, None)
        );
        assert_eq!(
            of(Some(404), "NotFoundException"),
            (404, "SES_IDENTITY_NOT_FOUND", false, None)
        );
        assert_eq!(
            of(Some(409), "ConcurrentModificationException"),
            (409, "SES_IDENTITY_EXISTS", false, None)
        );
        assert_eq!(
            of(Some(400), "AlreadyExistsException"),
            (409, "SES_IDENTITY_EXISTS", false, None)
        );
        assert_eq!(
            of(Some(400), "BadRequestException"),
            (422, "SES_INVALID_REQUEST", false, None)
        );
        assert_eq!(
            of(Some(500), "InternalFailure"),
            (503, "SES_UNAVAILABLE", true, None)
        );
        assert_eq!(
            of(None, "TimeoutError"),
            (503, "SES_UNAVAILABLE", true, None)
        );
        assert_eq!(
            of(None, "SyntaxError"),
            (503, "SES_UNAVAILABLE", true, None)
        );
    }

    #[test]
    fn a_denial_in_the_platforms_account_asks_the_caller_to_try_again() {
        let denied = ses_failure(
            &AwsError {
                status: Some(403),
                name: "AccessDeniedException".to_owned(),
            },
            "DeleteEmailIdentity",
        );
        let refusal = hosted_refusal(denied, "DOMAIN_REMOVAL_UNAVAILABLE", "remove this domain");
        assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refusal.code, "DOMAIN_REMOVAL_UNAVAILABLE");
        assert_eq!(
            refusal.message,
            "Couldn\u{2019}t remove this domain just now. Try again in a minute."
        );
        assert!(refusal.retryable);
        assert_eq!(refusal.retry_after, Some("60"));
        let other = hosted_refusal(
            conflict("DOMAIN_UNAVAILABLE", "x"),
            "MAIL_FROM_UNAVAILABLE",
            "change this domain\u{2019}s MAIL FROM",
        );
        assert_eq!(other.code, "DOMAIN_UNAVAILABLE");
    }

    #[test]
    fn a_failed_setup_call_answers_as_aws_error_does() {
        let of = |name: &str| {
            let failure = setup_failure(&AwsError {
                status: Some(400),
                name: name.to_owned(),
            });
            (failure.status.as_u16(), failure.code, failure.retryable)
        };
        assert_eq!(of("TimeoutError"), (503, "AWS_SETUP_TIMEOUT", true));
        assert_eq!(of("AbortError"), (503, "AWS_SETUP_TIMEOUT", true));
        assert_eq!(
            of("AccessDeniedException"),
            (403, "AWS_ACCESS_DENIED", false)
        );
        assert_eq!(
            of("SignatureDoesNotMatch"),
            (503, "AWS_CREDENTIALS_INVALID", false)
        );
        assert_eq!(
            of("ExpiredTokenException"),
            (503, "AWS_CREDENTIALS_INVALID", false)
        );
        assert_eq!(of("ThrottlingException"), (503, "AWS_THROTTLED", true));
        assert_eq!(of("TooManyRequestsException"), (503, "AWS_THROTTLED", true));
        assert_eq!(of("NotFoundException"), (503, "AWS_SETUP_FAILED", true));
        assert_eq!(of("TypeError"), (503, "AWS_SETUP_FAILED", true));
    }

    #[test]
    fn a_tag_is_found_under_either_prefix() {
        assert_eq!(tag_name("bane:domain-claim"), "domain-claim");
        assert_eq!(tag_name("nightmail:purpose"), "purpose");
        assert_eq!(tag_name("bane:"), "bane:");
        assert_eq!(tag_name("other:purpose"), "other:purpose");
        let identity = json!({ "Tags": [
            { "Key": "team", "Value": "mail" },
            { "Key": "nightmail:domain-claim", "Value": "0b6f1f0e-0000-4000-8000-000000000001" },
        ] });
        assert!(owns_identity(
            &identity,
            "0b6f1f0e-0000-4000-8000-000000000001"
        ));
        assert!(!owns_identity(
            &identity,
            "0b6f1f0e-0000-4000-8000-000000000002"
        ));
        assert!(!owns_identity(&json!({}), "x"));
        let set = json!({ "Tags": [
            { "Key": "bane:installation-id", "Value": "inst_1" },
            { "Key": "bane:purpose", "Value": "ses-feedback" },
        ] });
        let wanted = |installation| {
            [
                ("bane:installation-id", installation),
                ("bane:purpose", "ses-feedback"),
            ]
        };
        assert!(has_tags(set.get("Tags"), &wanted("inst_1")));
        assert!(!has_tags(set.get("Tags"), &wanted("inst_2")));
        assert!(!has_tags(None, &wanted("inst_1")));
    }

    #[test]
    fn identity_facts_keep_what_the_sdks_model_names() {
        let facts = ses_facts(&json!({
            "IdentityType": "DOMAIN",
            "VerificationStatus": "SUCCESS",
            "VerifiedForSendingStatus": true,
            "DkimAttributes": {
                "SigningEnabled": true,
                "Status": "SUCCESS",
                "Tokens": ["a", "b", "c"],
                "SigningHostedZone": "dkim.amazonses.com",
                "LastKeyGenerationTimestamp": 1_700_000_000.5,
                "Unknown": 1,
            },
            "MailFromAttributes": { "MailFromDomain": "mail.example.com", "BehaviorOnMxFailure": "USE_DEFAULT_VALUE" },
            "Tags": [],
        }));
        assert_eq!(
            Value::Object(facts),
            json!({
                "VerificationStatus": "SUCCESS",
                "VerifiedForSendingStatus": true,
                "DkimAttributes": {
                    "SigningEnabled": true,
                    "Status": "SUCCESS",
                    "Tokens": ["a", "b", "c"],
                    "SigningHostedZone": "dkim.amazonses.com",
                    "LastKeyGenerationTimestamp": "2023-11-14T22:13:20.500Z",
                },
                "MailFromAttributes": { "MailFromDomain": "mail.example.com", "BehaviorOnMxFailure": "USE_DEFAULT_VALUE" },
            })
        );
        assert_eq!(Value::Object(ses_facts(&json!({}))), json!({}));
    }

    #[test]
    fn a_new_domain_answers_its_records() {
        let identity = json!({
            "VerificationStatus": "SUCCESS",
            "VerifiedForSendingStatus": true,
            "DkimAttributes": {
                "SigningEnabled": true,
                "Status": "SUCCESS",
                "Tokens": ["t1", "t2"],
                "SigningHostedZone": "dkim.amazonses.com",
                "SigningAttributesOrigin": "AWS_SES",
            },
            "MailFromAttributes": { "MailFromDomain": "mail.example.com", "MailFromDomainStatus": "PENDING" },
        });
        assert_eq!(
            readiness("dom_1", "example.com", "us-east-1", &identity, None).unwrap(),
            concat!(
                r#"{"id":"dom_1","name":"example.com","region":"us-east-1","verificationStatus":"SUCCESS","verified":true,"#,
                r#""dkimStatus":"SUCCESS","dmarc":null,"ready":true,"sending":"verified","receiving":"pending","#,
                r#""mailFromDomain":"mail.example.com","mailFromStatus":"PENDING","dnsStatus":"available","dnsUnavailableReason":null,"dns":["#,
                r#"{"name":"t1._domainkey.example.com","type":"CNAME","value":"t1.dkim.amazonses.com","purpose":"sending","status":"verified"},"#,
                r#"{"name":"t2._domainkey.example.com","type":"CNAME","value":"t2.dkim.amazonses.com","purpose":"sending","status":"verified"},"#,
                r#"{"name":"mail.example.com","type":"MX","value":"feedback-smtp.us-east-1.amazonses.com","priority":10,"purpose":"mail_from","status":"pending"},"#,
                r#"{"name":"mail.example.com","type":"TXT","value":"v=spf1 include:amazonses.com ~all","purpose":"mail_from","status":"pending"},"#,
                r#"{"type":"MX","name":"example.com","value":"inbound-smtp.us-east-1.amazonaws.com","priority":10,"purpose":"receiving","status":"pending"}]}"#
            )
        );
    }

    fn stored(expected: Option<&str>, state: &str, status: &str) -> Stored {
        Stored {
            kind: Some("object".to_owned()),
            expected: expected.map(str::to_owned),
            state: Some(state.to_owned()),
            status: status.to_owned(),
        }
    }

    #[test]
    fn a_domain_without_dkim_tokens_has_no_dns_instructions_but_its_stored_receiving_record() {
        let receiving = stored(
            Some(
                r#"{"name": "in.example.com", "type": "MX", "value": "inbound-smtp.us-east-1.amazonaws.com", "priority": 10}"#,
            ),
            "active",
            "active",
        );
        assert_eq!(
            readiness(
                "dom_1",
                "example.com",
                "us-east-1",
                &json!({}),
                Some(&receiving)
            )
            .unwrap(),
            concat!(
                r#"{"id":"dom_1","name":"example.com","region":"us-east-1","verificationStatus":"NOT_STARTED","verified":false,"#,
                r#""dkimStatus":"NOT_STARTED","dmarc":null,"ready":false,"sending":"pending","receiving":"pending","#,
                r#""mailFromDomain":null,"mailFromStatus":null,"dnsStatus":"unavailable","#,
                r#""dnsUnavailableReason":"SES did not return an authoritative DKIM signing zone and tokens; DNS records are unavailable.","dns":["#,
                r#"{"name":"in.example.com","type":"MX","value":"inbound-smtp.us-east-1.amazonaws.com","priority":10,"purpose":"receiving","status":"verified"}]}"#
            )
        );
    }

    #[test]
    fn a_domain_receives_once_its_row_is_active_and_ses_verified_it() {
        let verified = json!({ "VerificationStatus": "SUCCESS" });
        let receives = |stored: &Stored| {
            let report =
                readiness("dom_1", "example.com", "us-east-1", &verified, Some(stored)).unwrap();
            let report: Value = serde_json::from_str(&report).unwrap();
            report["receiving"] == "verified"
        };
        let expected =
            r#"{"name": "example.com", "type": "MX", "value": "mx.example.net", "priority": 10}"#;
        assert!(receives(&stored(Some(expected), "active", "active")));
        assert!(!receives(&stored(
            Some(expected),
            "active",
            "waiting_for_mx"
        )));
        assert!(!receives(&stored(Some(expected), "missing", "active")));
        // `mx?.expected.name` of a check without an expected record throws.
        assert!(
            receiving_record(
                Some(&stored(None, "active", "active")),
                "example.com",
                "us-east-1"
            )
            .is_err()
        );
        let unchecked = Stored {
            kind: None,
            expected: None,
            state: None,
            status: "provisioning".to_owned(),
        };
        assert_eq!(
            receiving_record(Some(&unchecked), "example.com", "eu-west-1").unwrap(),
            r#"{"type":"MX","name":"example.com","value":"inbound-smtp.eu-west-1.amazonaws.com","priority":10,"purpose":"receiving","status":"pending"}"#
        );
    }

    #[test]
    fn records_are_written_for_commercial_regions_and_external_dkim_has_none() {
        assert!(commercial_region("us-east-1"));
        assert!(commercial_region("me-central-1"));
        assert!(commercial_region("mx-central-1"));
        assert!(!commercial_region("us-gov-west-1"));
        assert!(!commercial_region("cn-north-1"));
        assert!(dkim_zone("dkim.amazonses.com"));
        assert!(dkim_zone("dkim.eu-west-1.amazonses.com."));
        assert!(!dkim_zone("amazonses"));
        assert!(!dkim_zone("dkim..com"));
        let report = |identity: Value, region: &str| -> Value {
            serde_json::from_str(
                &readiness("dom_1", "example.com", region, &identity, None).unwrap(),
            )
            .unwrap()
        };
        let external = report(
            json!({ "DkimAttributes": { "SigningAttributesOrigin": "EXTERNAL", "Status": "SUCCESS", "SigningEnabled": true } }),
            "us-east-1",
        );
        assert_eq!(
            external["dnsUnavailableReason"],
            "Bring-your-own DKIM records must be obtained from the identity owner."
        );
        assert_eq!(external["dnsStatus"], "unavailable");
        assert_eq!(external["dns"].as_array().map(Vec::len), Some(1));
        let government = report(
            json!({
                "DkimAttributes": { "Tokens": ["t"], "SigningHostedZone": "dkim.amazonses.com" },
                "MailFromAttributes": { "MailFromDomain": "mail.example.com" },
            }),
            "us-gov-west-1",
        );
        assert_eq!(
            government["dnsUnavailableReason"],
            "MAIL FROM DNS instructions are supported only for commercial AWS regions."
        );
        assert_eq!(government["dns"].as_array().map(Vec::len), Some(2));
        assert_eq!(government["mailFromStatus"], Value::Null);
    }

    fn report() -> Value {
        let set = json!({
            "name": "bane-0123456789abcdef0123-marketing",
            "exists": true,
            "owned": true,
            "sendingEnabled": true,
            "eventDestinationExists": true,
            "eventWired": null,
        });
        json!({
            "region": "us-east-1",
            "checkedAt": "2026-01-01T00:00:00.000Z",
            "account": {
                "id": "123456789012",
                "productionAccess": true,
                "sendingEnabled": true,
                "enforcementStatus": null,
                "quota": { "max24HourSend": 50000.0, "maxSendRate": 14.5, "sentLast24Hours": null },
            },
            "domains": [{ "name": "example.com", "verificationStatus": null, "sendingEnabled": true, "extra": 1 }],
            "identitiesTruncated": false,
            "resources": {
                "transactional": set,
                "marketing": set,
                "eventDestinationName": "bane-0123456789abcdef0123-events",
                "topic": {
                    "name": "bane-0123456789abcdef0123-feedback",
                    "arn": null,
                    "exists": null,
                    "owned": null,
                    "policyReady": null,
                    "subscription": "unknown",
                    "rawMessageDelivery": null,
                    "subscriptionsTruncated": false,
                    "staleSubscriptions": 0,
                },
            },
            "feedbackUrl": null,
            "status": "ready",
            "provisioned": true,
            "blockers": [],
            "warnings": [{ "code": "X", "message": "y" }],
            "unknown": true,
        })
    }

    #[test]
    fn a_stored_report_is_parsed_as_its_schema_parses_it_and_takes_the_new_mode() {
        let now = "2026-02-02T00:00:00.000Z";
        let updated = updated_discovery(&report(), Stream::Marketing, Mode::High, now).unwrap();
        assert_eq!(updated["resources"]["marketing"]["autoValidation"], "high");
        assert_eq!(
            updated["resources"]["transactional"]["autoValidation"],
            Value::Null
        );
        assert_eq!(updated["checkedAt"], now);
        assert_eq!(updated["region"], "us-east-1");
        assert_eq!(updated["reputation"], Value::Null);
        assert_eq!(updated["account"]["quota"]["max24HourSend"], json!(50000));
        assert_eq!(updated["account"]["quota"]["maxSendRate"], json!(14.5));
        assert!(updated.get("unknown").is_none());
        assert!(updated["domains"][0].get("extra").is_none());
        assert_eq!(updated["domains"][0]["name"], "example.com");
    }

    #[test]
    fn a_stored_report_the_schema_refuses_is_not_saved() {
        let refused = |change: fn(&mut Value)| {
            let mut report = report();
            change(&mut report);
            updated_discovery(&report, Stream::Transactional, Mode::Off, "now").is_none()
        };
        assert!(refused(|report| {
            report.as_object_mut().unwrap().remove("status");
        }));
        assert!(refused(|report| report["status"] = json!("unknown")));
        assert!(refused(|report| report["account"]["quota"] = json!({})));
        assert!(refused(|report| {
            report["resources"]["topic"]["staleSubscriptions"] = json!(1.5);
        }));
        assert!(refused(|report| report["domains"] = json!([{ "name": 1 }])));
        assert!(refused(|report| {
            report["resources"]["marketing"]["autoValidation"] = json!("strict");
        }));
        assert!(refused(|report| {
            report.as_object_mut().unwrap().remove("feedbackUrl");
        }));
        assert!(!refused(|report| report["account"] = Value::Null));
        assert!(!refused(|report| {
            report["reputation"] = json!({
                "available": false,
                "reason": "denied",
                "bounceRate": null,
                "complaintRate": null,
                "series": [],
            });
        }));
    }

    #[test]
    fn a_mode_is_the_threshold_ses_takes() {
        assert_eq!(
            Mode::Off.threshold(),
            json!({ "ConditionThresholdEnabled": "DISABLED" })
        );
        assert_eq!(
            Mode::Managed.threshold(),
            json!({
                "ConditionThresholdEnabled": "ENABLED",
                "OverallConfidenceThreshold": { "ConfidenceVerdictThreshold": "MANAGED" },
            })
        );
        assert!(jitter() < 250);
    }

    #[test]
    fn javascript_truth_decides_what_an_identity_is_marked() {
        for value in [json!(true), json!(1), json!("x"), json!({}), json!([])] {
            assert!(truthy(Some(&value)), "{value}");
        }
        for value in [json!(false), json!(0), json!(""), Value::Null] {
            assert!(!truthy(Some(&value)), "{value}");
        }
        assert!(!truthy(None));
    }
}
