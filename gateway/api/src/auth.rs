//! API keys: what one looks like, and what the statement's row says about it (api/src/auth/keys.ts bearerActor).

use axum::http::StatusCode;
use sha2::{Digest, Sha256};

use crate::clock;
use crate::emails::Found;
use crate::respond::{
    CONFIGURATION_ONLY, CONFIGURATION_READ, CONFIGURATION_READ_WORKSPACE, CONFIGURATION_WRITE,
    CONFIGURATION_WRITE_ADMIN, CONFIGURATION_WRITE_WORKSPACE, CREDENTIAL_SIGN_IN, Details, Failure,
    PERSON_ADMIN, RECEIVED_MAIL_DELIVERY, RECEIVED_MAIL_READ, RECEIVED_MAIL_READ_WORKSPACE,
    RECEIVING_RULES_READ, RECEIVING_RULES_READ_WORKSPACE, RECEIVING_RULES_WRITE,
    RECEIVING_RULES_WRITE_WORKSPACE, Required, SEND_EMAIL_ON, SENT_MAIL_READ,
    SENT_MAIL_READ_WORKSPACE,
};

/// The key in an Authorization header, exactly as sent: `^Bearer (.+)$` and API_KEY of api/src/auth/keys.ts. Anything else
/// is not this server's to answer.
pub fn bearer_key(authorization: &[u8]) -> Option<&str> {
    let value = str::from_utf8(authorization.trim_ascii()).ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && is_api_key(token)).then_some(token)
}

fn is_api_key(token: &str) -> bool {
    ["nm_", "bane_", "os_live_", "os_"].iter().any(|prefix| {
        let named = token
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix));
        let secret = token.as_bytes().get(prefix.len()..).unwrap_or_default();
        named && secret.len() == 64 && secret.iter().all(u8::is_ascii_hexdigit)
    })
}

/// api/src/core/http.ts digest: SHA-256 in lower-case hex.
pub fn digest(text: &str) -> String {
    use std::fmt::Write;
    Sha256::digest(text)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            // Writing to a String does not fail.
            write!(hex, "{byte:02x}").unwrap_or_default();
            hex
        })
}

/// The key statement's row.
#[derive(Debug)]
pub struct KeyRow {
    pub workspace_id: String,
    pub permissions: Vec<String>,
    pub domains: Vec<String>,
    pub grant_id: Option<String>,
    /// The child sender the key was made for: TypeScript's to answer, never charged, admitted or read for here.
    pub sender_id: Option<String>,
    pub agent_setup: bool,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revoked_via: Option<String>,
    pub ended: bool,
    pub max_requests: i32,
    /// Nothing for a key that has ended: it is not charged.
    pub used: Option<i32>,
    /// What the same statement read for a key no approval stands behind and that was not made for a sender.
    pub mail: Found,
}

impl KeyRow {
    pub fn manages(&self) -> bool {
        self.may("manage")
    }
    pub fn may(&self, permission: &str) -> bool {
        self.permissions.iter().any(|held| held == permission)
    }
}

/// The key, if it works now and is within its minute budget. The budget is judged first.
pub fn working_key(row: Option<KeyRow>) -> Result<KeyRow, Failure> {
    let Some(key) = row else {
        let message = "The API key is invalid or has been revoked.";
        return Err(Failure::unauthorized(message));
    };
    if key.used.is_some_and(|used| used > key.max_requests) {
        return Err(over_budget(key.max_requests));
    }
    ended(&key)?;
    Ok(key)
}

/// The minute budget used up.
pub fn over_budget(max_requests: i32) -> Failure {
    let message = format!(
        "This key exceeded its {max_requests}-request minute budget. Retry after the window resets."
    );
    let status = StatusCode::TOO_MANY_REQUESTS;
    Failure::new(status, "REQUEST_RATE_LIMITED", message).retry("60")
}

/// A key that was revoked or has expired.
pub fn ended(key: &KeyRow) -> Result<(), Failure> {
    if let Some(at) = &key.revoked_at {
        return Err(revoked(at, key.revoked_via.as_deref(), key.agent_setup));
    }
    if key.ended {
        return Err(expired(key.expires_at.as_deref()));
    }
    Ok(())
}

fn revoked(at: &str, via: Option<&str>, agent: bool) -> Failure {
    let Some(at) = clock::iso_from_postgres(at) else {
        return Failure::internal();
    };
    let via = match via {
        Some("dashboard") => " from the dashboard",
        Some("api") => " with an API key",
        Some("mcp") => " over MCP",
        _ => "",
    };
    let again = if agent {
        "get a new one by running setup again: a fresh agent prompt from the person, or a device code (POST /v1/agent/device)."
    } else {
        "use another key, or create one in the dashboard under API keys → Create key."
    };
    let message = format!(
        "This key was revoked on {} at {} UTC{via}; {again}",
        &at[..10],
        &at[11..19]
    );
    let mut failure = Failure::new(StatusCode::UNAUTHORIZED, "KEY_REVOKED", message);
    failure.details = Some(Box::new(Details::Json(
        serde_json::json!([{ "revokedAt": at }]),
    )));
    failure
}

fn expired(at: Option<&str>) -> Failure {
    let Some(at) = at.and_then(clock::iso_from_postgres) else {
        return Failure::internal();
    };
    Failure::unauthorized(format!(
        "This API key expired at {at}. A later expiry or none (API keys → Edit, or updateApiKey with expiresAt) brings it back with the same secret."
    ))
}

/// For a key whose approval ended, or no longer manages the key's workspace.
pub fn approval_ended() -> Failure {
    Failure::unauthorized("The originating management approval is no longer active.")
}

const FULL_ACCESS_KEY: &str = "create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys";

fn permission_label(permission: &str) -> &'static str {
    match permission {
        "sentMail" => "Sent mail",
        "audience" => "Audience & content",
        "configuration" => "Configuration",
        "sendEmail" => "Send email",
        "receivedMail" => "Received mail",
        "inboxes" => "Inboxes",
        "receivingRules" => "Receiving rules",
        _ => "Configuration",
    }
}

/// Refuses a key that may not read sent mail (api/src/core/access.ts missingPermission).
pub fn may_read(key: &KeyRow) -> Result<(), Failure> {
    require_read(key, &SENT_MAIL_READ)
}

/// Mirrors `api/src/core/errors.ts denied()`'s trailing `" Needs ..."` sentence (omitted when `permission` is `None`).
fn needs_suffix(required: &Required) -> String {
    let Some(permission) = required.permission else {
        return String::new();
    };
    let label = permission_label(permission);
    let level = match required.level {
        Some(lvl) if lvl != "on" => format!(": {lvl}"),
        _ => String::new(),
    };
    let scope = match required.scope {
        Some("workspace") => " on the whole workspace".to_owned(),
        Some("allAddresses") => " on every address".to_owned(),
        Some(other) => match other.split_once(':') {
            Some((_, rest)) => format!(" for {rest}"),
            None => String::new(),
        },
        None => String::new(),
    };
    format!(" Needs {label}{level}{scope}.")
}

/// Refuses a key that lacks `read` (or `manage`) for `required` (api/src/core/access.ts actor + missingPermission).
pub fn require_read(key: &KeyRow, required: &'static Required) -> Result<(), Failure> {
    if key.manages() || key.may("read") {
        return Ok(());
    }
    let message = format!(
        "{} Add Read to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}.{}",
        limits(key),
        needs_suffix(required)
    );
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "PERMISSION_DENIED", message);
    failure.required = Some(required);
    Err(failure)
}

/// Refuses a key that lacks `send` (or `manage`) for `required` (api/src/core/access.ts actor(c, 'send') + missingPermission).
pub fn require_send(key: &KeyRow, required: &'static Required) -> Result<(), Failure> {
    if key.manages() || key.may("send") {
        return Ok(());
    }
    let message = format!(
        "{} Add Send to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}.{}",
        limits(key),
        needs_suffix(required)
    );
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "PERMISSION_DENIED", message);
    failure.required = Some(required);
    Err(failure)
}

/// Refuses a key that lacks `manage` for `required` (api/src/core/access.ts actor(c, 'manage') + missingPermission).
pub fn require_manage(key: &KeyRow, required: &'static Required) -> Result<(), Failure> {
    if key.manages() {
        return Ok(());
    }
    let message = format!(
        "{} Make it Full access in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}.{}",
        limits(key),
        needs_suffix(required)
    );
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "PERMISSION_DENIED", message);
    failure.required = Some(required);
    Err(failure)
}

/// Refuses an ordinary API key on receiving-configuration write routes (`/v1/endpoints*`, etc.),
/// mirroring `api/src/core/access.ts receivingAdminRefusal(actor, change)`.
pub fn require_receiving_admin_write(key: &KeyRow) -> Result<(), Failure> {
    if !key.manages() {
        return require_manage(key, &RECEIVING_RULES_WRITE);
    }
    if !key.domains.is_empty() {
        let message = format!(
            "{} Receiving configuration covers every address in the workspace, so it needs a full-access key: {FULL_ACCESS_KEY}.{}",
            limits(key),
            needs_suffix(&RECEIVING_RULES_WRITE_WORKSPACE)
        );
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "ADMIN_REQUIRED", message);
        failure.required = Some(&RECEIVING_RULES_WRITE_WORKSPACE);
        return Err(failure);
    }
    Ok(())
}

/// Refusal for `POST /v1/agent-tokens` when called with an API key
/// (`api/src/core/access.ts agentTokenMintRefusal`).
pub fn agent_token_mint_refusal() -> Failure {
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "MCP_AUTHORIZATION_REQUIRED",
        "Temporary agent tokens can only be delegated directly from an MCP OAuth approval.",
    );
    failure.required = Some(&CREDENTIAL_SIGN_IN);
    failure
}

/// Refusal when a key created through agent setup tries to mint inbox keys or mail client passwords
/// (`api/src/core/access.ts agentCredentialRefusal`).
pub fn agent_credential_refusal() -> Failure {
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "PERMISSION_DENIED",
        "A key an agent received at setup can't create inbox keys or mail client passwords: they would outlive it when it is revoked. An owner or admin does that in the dashboard.",
    );
    failure.required = Some(&PERSON_ADMIN);
    failure
}

/// Refuses a sender-domain-restricted key on a workspace-wide route (api/src/app.ts unrestrictedRoute middleware).
/// Call BEFORE `require_read` / `require_manage`, matching the middleware ordering in api/src/app.ts:465-469.
pub fn require_unrestricted(
    key: &KeyRow,
    area: &str,
    required: &'static Required,
) -> Result<(), Failure> {
    if key.domains.is_empty() {
        return Ok(());
    }
    let message = format!(
        "{} {area} a full-access key: {FULL_ACCESS_KEY}.{}",
        limits(key),
        needs_suffix(required)
    );
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "UNRESTRICTED_KEY_REQUIRED", message);
    failure.required = Some(required);
    Err(failure)
}

/// Refuses an agent-setup key on `/v1/billing*` (api/src/core/access.ts agentSetupRefusal).
/// Call AFTER `require_unrestricted` and BEFORE `!multi_tenant` / `require_read` / `require_manage`.
pub fn require_not_agent_setup_billing(key: &KeyRow) -> Result<(), Failure> {
    if !key.agent_setup {
        return Ok(());
    }
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "PERMISSION_DENIED",
        "A key an agent received at setup can't read or change billing. An owner or admin does that in the dashboard (Settings → Billing).",
    );
    failure.required = Some(&PERSON_ADMIN);
    Err(failure)
}

/// Refusal for API keys on `/v1/activity`, `/v1/workspaces/current/members` and `/v1/workspaces/current/invitations`
/// (`api/src/core/access.ts memberAdminRefusal`).
pub fn dashboard_auth_required() -> Failure {
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "DASHBOARD_AUTH_REQUIRED",
        "Members, invitations and Activity are for an owner or admin in person: a signed-in dashboard session or their own MCP sign-in. API keys and agent tokens cannot.",
    );
    failure.required = Some(&PERSON_ADMIN);
    failure
}

/// Refuses an unrestricted API key without `manage` on `GET /v1/app-passwords`
/// (`api/src/mailbox/inboxes/passwords.ts managerRequired` + `fullAccessRefusal`).
/// Call AFTER `require_unrestricted`.
pub fn require_app_password_manager(key: &KeyRow, key_id: &str) -> Result<(), Failure> {
    if key.manages() {
        return Ok(());
    }
    let message = format!(
        "{} Mail client passwords need Full access: make this key Full access in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/{key_id} with {{\"permissions\":[\"read\",\"send\",\"manage\"]}}. Until then this key gets the same answer.{}",
        limits(key),
        needs_suffix(&CONFIGURATION_WRITE_WORKSPACE)
    );
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "ADMIN_REQUIRED", message);
    failure.required = Some(&CONFIGURATION_WRITE_WORKSPACE);
    Err(failure)
}

/// Refuses an API key that cannot read received mail on `GET /v1/logs` when `direction=received` or
/// `status` is `received`/`spam` (`api/src/logs/routes.ts logAccess`). Call AFTER `require_read`.
pub fn require_received_mail(key: &KeyRow) -> Result<(), Failure> {
    if key.domains.is_empty() && key.manages() {
        return Ok(());
    }
    if !key.domains.is_empty() {
        return require_unrestricted(key, "Received mail needs", &RECEIVED_MAIL_READ_WORKSPACE);
    }
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "ADMIN_REQUIRED",
        "Received mail requires a dashboard session or a manage credential. Needs Received mail: read.",
    );
    failure.required = Some(&RECEIVED_MAIL_READ);
    Err(failure)
}

/// Formats `key.domains` exactly like `credentialLimits` / `receivedMailRefusal`.
fn domain_list_phrase(domains: &[String]) -> String {
    match domains {
        [] => String::new(),
        [one] => one.clone(),
        [one, two] => format!("{one} and {two}"),
        [one, two, more @ ..] => format!("{one}, {two} and {} more", more.len()),
    }
}

/// Refuses an ordinary API key on receiving-configuration read routes (`/v1/routing*`, `/v1/rules*`),
/// mirroring `api/src/core/access.ts receivingAdminRefusal(actor)` (no `receivingConsent`, no `grantId`,
/// no `role`). Checks `manage` permission first, then sender-domain restriction.
pub fn require_receiving_admin(key: &KeyRow) -> Result<(), Failure> {
    if !key.manages() {
        return require_manage(key, &RECEIVING_RULES_READ);
    }
    if !key.domains.is_empty() {
        let message = format!(
            "{} Receiving configuration covers every address in the workspace, so it needs a full-access key: {FULL_ACCESS_KEY}.{}",
            limits(key),
            needs_suffix(&RECEIVING_RULES_READ_WORKSPACE)
        );
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "ADMIN_REQUIRED", message);
        failure.required = Some(&RECEIVING_RULES_READ_WORKSPACE);
        return Err(failure);
    }
    Ok(())
}

const ADDRESS_KEY_NOTE: &str =
    " For mail at some addresses only, a key limited to those addresses also works.";

/// Refuses an ordinary API key on admin-only `mailboxAuth` routes (all non-`receivedMailRead` routes
/// under `/v1/inbound/*` and `/v1/inboxes/*`), mirroring `api/src/mailbox/routes.ts mailboxAuth`.
/// Checks sender-domain restriction first (`UNRESTRICTED_KEY_REQUIRED`), then `manage` (`ADMIN_REQUIRED`).
pub fn require_mailbox_admin(
    key: &KeyRow,
    key_id: &str,
    area: &str,
    required: &'static Required,
    required_workspace: &'static Required,
) -> Result<(), Failure> {
    if !key.domains.is_empty() {
        let message = format!(
            "{} {area} a full-access key: {FULL_ACCESS_KEY}.{ADDRESS_KEY_NOTE}{}",
            limits(key),
            needs_suffix(required_workspace)
        );
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "UNRESTRICTED_KEY_REQUIRED", message);
        failure.required = Some(required_workspace);
        return Err(failure);
    }
    if !key.manages() {
        let message = format!(
            "{} {area} Full access: make this key Full access in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/{key_id} with {{\"permissions\":[\"read\",\"send\",\"manage\"]}}.{ADDRESS_KEY_NOTE} Until then this key gets the same answer.{}",
            limits(key),
            needs_suffix(required)
        );
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "ADMIN_REQUIRED", message);
        failure.required = Some(required);
        return Err(failure);
    }
    Ok(())
}

const ADDRESS_KEY_HOW: &str = "with a full-access key, find their IDs with GET /v1/inbound/addresses, then POST /v1/api-keys with {\"name\":\"Replies\",\"access\":{\"type\":\"addresses\",\"addressIds\":[\"mbx_…\"],\"mail\":[\"read\",\"send\"]}}; or in the dashboard, API keys → Create key → Mail at chosen addresses";

/// Checks `mailboxAuth` + `domainMailAccess` on `GET /v1/inbound/threads` and `GET /v1/inbound/messages`,
/// returning `Ok(true)` for unrestricted `manage` (workspace admin) and `Ok(false)` for a sender-domain-limited
/// key with `read` or `manage` (`domainMailAccess`). Refusals mirror `api/src/core/errors.ts receivedMailRefusal`.
pub fn require_domain_mail_read(key: &KeyRow, key_id: &str, origin: &str) -> Result<bool, Failure> {
    if key.domains.is_empty() {
        if key.manages() {
            return Ok(true);
        }
        let message = format!(
            "{} Received mail needs Full access, or a key limited to receiving addresses. Make this key Full access in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/{key_id} with {{\"permissions\":[\"read\",\"send\",\"manage\"]}}. Or, for replies at some addresses only, use a key limited to them: {ADDRESS_KEY_HOW}. Docs: {origin}/docs/operations/createApiKey.md{}",
            limits(key),
            needs_suffix(&RECEIVED_MAIL_READ)
        );
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "ADMIN_REQUIRED", message);
        failure.required = Some(&RECEIVED_MAIL_READ);
        return Err(failure);
    }
    if key.manages() || key.may("read") {
        return Ok(false);
    }
    let domains_phrase = domain_list_phrase(&key.domains);
    let mut perms = key.permissions.clone();
    perms.push("read".to_owned());
    let perms_json = serde_json::to_string(&perms).map_err(|_| Failure::internal())?;
    let domains_json = serde_json::to_string(&key.domains).map_err(|_| Failure::internal())?;
    let message = format!(
        "{} To read the replies to {domains_phrase}, it needs Read: add Read to it in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/{key_id} with {{\"permissions\":{perms_json}}}. Or create a key with Read and Send limited to {domains_phrase}, in the dashboard (API keys → Create key) or with a full-access key: POST /v1/api-keys with {{\"name\":\"Agent\",\"permissions\":[\"read\",\"send\"],\"domains\":{domains_json}}}. It reads only received mail addressed to {domains_phrase}. Docs: {origin}/docs/operations/createApiKey.md{}",
        limits(key),
        needs_suffix(&RECEIVED_MAIL_READ_WORKSPACE)
    );
    let mut failure = Failure::new(StatusCode::FORBIDDEN, "UNRESTRICTED_KEY_REQUIRED", message);
    failure.required = Some(&RECEIVED_MAIL_READ_WORKSPACE);
    Err(failure)
}

/// Refusal for `GET /v1/inbound/messages?includeDelivery=true` on a non-admin key
/// (`api/src/mailbox/inbound/threads.ts messageScope`).
pub fn delivery_details_refusal() -> Failure {
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "ADMIN_REQUIRED",
        "Delivery details require a workspace owner or admin session, or an API key with manage permission on all domains that wasn’t created over MCP. Needs Received mail: read on every address.",
    );
    failure.required = Some(&RECEIVED_MAIL_DELIVERY);
    failure
}

/// Checks `mailboxAuth` on `GET /v1/inbound/webhooks` and `GET /v1/inbound/webhooks/{id}`
/// (`api/src/core/access.ts workspaceMailAccess`). Unrestricted `manage` returns `Ok(true)` (header
/// hints shown), unrestricted `read` returns `Ok(false)` (header names only), and all other keys
/// fail with the exact `require_mailbox_admin` refusal for configuration read.
pub fn require_inbound_webhook_read(key: &KeyRow, key_id: &str) -> Result<bool, Failure> {
    if key.domains.is_empty() {
        if key.manages() {
            return Ok(true);
        }
        if key.may("read") {
            return Ok(false);
        }
    }
    require_mailbox_admin(
        key,
        key_id,
        "Received mail and inboxes need",
        &CONFIGURATION_READ,
        &CONFIGURATION_READ_WORKSPACE,
    )?;
    Ok(true)
}

/// `api/src/core/access.ts senderDomainAllowed`: empty `allowed` permits any domain; otherwise
/// `candidate` must equal or be a subdomain of one entry (case-insensitive ASCII).
pub fn sender_domain_allowed(allowed: &[String], candidate: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let domain = candidate.to_ascii_lowercase();
    allowed.iter().any(|value| {
        let parent = value.to_ascii_lowercase();
        domain == parent
            || (domain.len() > parent.len()
                && domain.ends_with(&parent)
                && domain.as_bytes()[domain.len() - parent.len() - 1] == b'.')
    })
}

/// `api/src/domains/hosted.ts allowedDomain(a, name, false)` refusal for `GET /v1/domains/{id}`.
pub fn domain_not_allowed() -> Failure {
    let mut failure = Failure::new(
        StatusCode::FORBIDDEN,
        "DOMAIN_NOT_ALLOWED",
        format!(
            "The API key is not authorized for this domain or its parent domain.{}",
            needs_suffix(&CONFIGURATION_ONLY)
        ),
    );
    failure.required = Some(&CONFIGURATION_ONLY);
    failure
}

/// `GET /v1/sender-score` refusal ordering: `unrestrictedRoute` (`app.ts:467`) before `actor(c, 'read')`.
pub fn require_sender_score_read(key: &KeyRow) -> Result<(), Failure> {
    require_unrestricted(
        key,
        "Workspace-wide numbers need",
        &SENT_MAIL_READ_WORKSPACE,
    )?;
    require_read(key, &SENT_MAIL_READ)
}

/// Refuses an API key that cannot administer keys or agent tokens (api/src/core/access.ts keyAdminRefusal + manageKeys).
pub fn require_key_admin(key: &KeyRow) -> Result<(), Failure> {
    if !key.manages() || !key.domains.is_empty() {
        let sentence = limits(key);
        let base = sentence.strip_suffix('.').unwrap_or(&sentence);
        let (required, where_clause) = if key.manages() {
            (&CONFIGURATION_WRITE_WORKSPACE, " on the whole workspace")
        } else {
            (&CONFIGURATION_WRITE, "")
        };
        let message = format!(
            "{base}, so it can't create, list or revoke API keys. Create keys in the dashboard under API keys → Create key, or with a full-access key via POST /v1/api-keys. Needs Configuration: write{where_clause}."
        );
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "PERMISSION_DENIED", message);
        failure.required = Some(required);
        return Err(failure);
    }
    if key.agent_setup {
        let message = "A key an agent received at setup can't create, list or revoke API keys. An owner or admin does that in the dashboard (API keys). Needs Configuration: write.";
        let mut failure = Failure::new(StatusCode::FORBIDDEN, "PERMISSION_DENIED", message);
        failure.required = Some(&CONFIGURATION_WRITE_ADMIN);
        return Err(failure);
    }
    Ok(())
}

/// Refuses a key that may not send (api/src/core/access.ts actor(c, 'send') and missingPermission): an ApiError of
/// TypeScript's own.
pub fn may_send(key: &KeyRow) -> Result<(), Failure> {
    if key.manages() || key.may("send") {
        return Ok(());
    }
    let message = format!(
        "{} Add Send to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}. Needs Send email.",
        limits(key)
    );
    let mut failure = Failure::known(StatusCode::FORBIDDEN, "PERMISSION_DENIED", message);
    failure.required = Some(&SEND_EMAIL_ON);
    Err(failure)
}

/// api/src/core/errors.ts credentialLimits, for an API key.
fn limits(key: &KeyRow) -> String {
    let domains = match key.domains.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [one, two] => format!("{one} and {two}"),
        [one, two, more @ ..] => format!("{one}, {two} and {} more", more.len()),
    };
    let plural = if key.domains.len() > 1 { "s" } else { "" };
    if key.manages() {
        return format!("This key is limited to the sender domain{plural} {domains}.");
    }
    match (key.may("send"), key.may("read"), domains.is_empty()) {
        (true, true, true) => "This key can only send and read what was sent.".to_owned(),
        (true, true, false) => {
            format!("This key can only send from {domains} and read what was sent from there.")
        }
        (true, false, true) => "This key can only send.".to_owned(),
        (true, false, false) => format!("This key can only send from {domains}."),
        (false, _, true) => "This key can only read.".to_owned(),
        (false, _, false) => format!("This key can only read mail sent from {domains}."),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::respond::RequestId;

    pub(crate) fn key(permissions: &[&str], domains: &[&str]) -> KeyRow {
        let owned = |list: &[&str]| list.iter().map(|text| (*text).to_owned()).collect();
        KeyRow {
            workspace_id: "ws_0".into(),
            permissions: owned(permissions),
            domains: owned(domains),
            grant_id: None,
            sender_id: None,
            agent_setup: false,
            expires_at: None,
            revoked_at: None,
            revoked_via: None,
            ended: false,
            max_requests: 1200,
            used: Some(1),
            mail: Ok(None),
        }
    }

    fn body(failure: &Failure) -> String {
        failure.body(&RequestId::from_u128(0)).replace(
            ",\"requestId\":\"req_00000000000000000000000000000000\"",
            "",
        )
    }

    fn refused(row: Option<KeyRow>) -> Failure {
        working_key(row).unwrap_err()
    }

    #[test]
    fn a_bearer_key_is_one_of_the_five_prefixes_and_64_hex() {
        let hex = "0123456789abcdefABCDEF".repeat(3)[..64].to_owned();
        for prefix in ["nm_", "bane_", "os_", "os_live_", "NM_", "Os_LiVe_"] {
            let key = format!("{prefix}{hex}");
            for scheme in ["Bearer", "bearer", "BEARER", "bEaReR"] {
                let value = format!("{scheme} {key}");
                assert_eq!(bearer_key(value.as_bytes()), Some(key.as_str()), "{value}");
            }
            let padded = format!(" \tBearer {key}\t ");
            assert_eq!(bearer_key(padded.as_bytes()), Some(key.as_str()));
        }
        let key = format!("nm_{hex}");
        for value in [
            String::new(),
            "Bearer".into(),
            "Bearer ".into(),
            key.clone(),
            format!("Bearer  {key}"),
            format!("Bearer\t{key}"),
            format!("Basic {key}"),
            format!("Bearer {key}, Bearer {key}"),
            format!("Bearer {key} x"),
            format!("Bearer {}", &key[..66]),
            format!("Bearer {key}0"),
            format!("Bearer nm_{}g", &hex[..63]),
            format!("Bearer nm_test_{hex}"),
            format!("Bearer os_test_{hex}"),
            format!("Bearer bane_live_{hex}"),
            format!("Bearer nm_live_{hex}"),
            format!("Bearer nm_mbx_{hex}"),
            format!("Bearer nm_setup_{hex}"),
            format!("Bearer nm_agent_{hex}"),
            format!("Bearer x{key}"),
            format!("Bearer nm-{hex}"),
            format!("Bearer {hex}"),
            format!("Bearer é{}", &key[2..]),
            format!("Bearer oſ_{hex}"),
        ] {
            assert_eq!(bearer_key(value.as_bytes()), None, "{value}");
        }
        assert_eq!(bearer_key(b"Bearer nm_\xff"), None);
    }

    #[test]
    fn the_hash_is_of_the_key_as_sent() {
        assert_eq!(
            digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_ne!(digest("nm_a"), digest("NM_A"));
    }

    #[test]
    fn an_unknown_key() {
        let failure = refused(None);
        assert_eq!(failure.status, 401);
        assert_eq!(failure.retry_after, None);
        assert_eq!(
            body(&failure),
            r#"{"error":{"code":"AUTH_INVALID","message":"The API key is invalid or has been revoked.","retryable":false}}"#
        );
    }

    #[test]
    fn the_minute_budget_is_judged_before_everything_else() {
        let over = KeyRow {
            used: Some(10_001),
            max_requests: 10_000,
            grant_id: Some("g".into()),
            revoked_at: Some("2026-11-29 14:30:00+00".into()),
            ended: true,
            ..key(&[], &[])
        };
        let failure = refused(Some(over));
        assert_eq!(failure.status, 429);
        assert_eq!(failure.retry_after, Some("60"));
        assert_eq!(
            body(&failure),
            r#"{"error":{"code":"REQUEST_RATE_LIMITED","message":"This key exceeded its 10000-request minute budget. Retry after the window resets.","retryable":true}}"#
        );
        for used in [Some(1), Some(1200), None] {
            let within = KeyRow {
                used,
                ..key(&["read"], &[])
            };
            assert!(working_key(Some(within)).is_ok());
        }
    }

    #[test]
    fn a_revoked_key_says_when_and_where() {
        let row = |via: Option<&str>, at: &str, agent_setup| KeyRow {
            ended: true,
            used: None,
            expires_at: Some("2020-01-01 00:00:00+00".into()),
            revoked_at: Some(at.into()),
            revoked_via: via.map(str::to_owned),
            agent_setup,
            ..key(&["manage"], &[])
        };
        for (via, words) in [
            (Some("dashboard"), " from the dashboard"),
            (Some("api"), " with an API key"),
            (Some("mcp"), " over MCP"),
            (Some("console"), ""),
            (Some("script"), ""),
            (None, ""),
        ] {
            let failure = refused(Some(row(via, "2026-11-29 14:30:12.9996+00", false)));
            assert_eq!(failure.status, 401);
            assert_eq!(
                body(&failure),
                format!(
                    r#"{{"error":{{"code":"KEY_REVOKED","message":"This key was revoked on 2026-11-29 at 14:30:12 UTC{words}; use another key, or create one in the dashboard under API keys → Create key.","retryable":false,"details":[{{"revokedAt":"2026-11-29T14:30:12.999Z"}}]}}}}"#
                )
            );
        }
        let agent = refused(Some(row(Some("api"), "2026-11-29 23:30:00-05:30", true)));
        assert_eq!(
            body(&agent),
            r#"{"error":{"code":"KEY_REVOKED","message":"This key was revoked on 2026-11-30 at 05:00:00 UTC with an API key; get a new one by running setup again: a fresh agent prompt from the person, or a device code (POST /v1/agent/device).","retryable":false,"details":[{"revokedAt":"2026-11-30T05:00:00.000Z"}]}}"#
        );
        assert_eq!(
            refused(Some(row(None, "infinity", false))),
            Failure::internal()
        );
    }

    #[test]
    fn an_expired_key_says_when() {
        let row = |at: Option<&str>| KeyRow {
            ended: true,
            used: None,
            expires_at: at.map(str::to_owned),
            ..key(&["manage"], &[])
        };
        let failure = refused(Some(row(Some("2026-11-29 20:00:00.0019+05:30"))));
        assert_eq!(failure.status, 401);
        assert_eq!(
            body(&failure),
            r#"{"error":{"code":"AUTH_INVALID","message":"This API key expired at 2026-11-29T14:30:00.001Z. A later expiry or none (API keys → Edit, or updateApiKey with expiresAt) brings it back with the same secret.","retryable":false}}"#
        );
        for at in [None, Some("-infinity")] {
            assert_eq!(refused(Some(row(at))), Failure::internal());
        }
    }

    #[test]
    fn an_approval_that_ended() {
        assert_eq!(approval_ended().status, 401);
        assert_eq!(
            body(&approval_ended()),
            r#"{"error":{"code":"AUTH_INVALID","message":"The originating management approval is no longer active.","retryable":false}}"#
        );
    }

    #[test]
    fn sending_needs_send_or_manage() {
        for permissions in [&["send"][..], &["manage"], &["send", "read"]] {
            assert_eq!(may_send(&key(permissions, &["acme.com"])), Ok(()));
        }
        for (permissions, domains, sentence) in [
            (&["read"][..], &[][..], "This key can only read."),
            (&[], &[], "This key can only read."),
            (&["other"], &[], "This key can only read."),
            (
                &["read"],
                &["acme.com"],
                "This key can only read mail sent from acme.com.",
            ),
            (
                &["read"],
                &["acme.com", "b.example"],
                "This key can only read mail sent from acme.com and b.example.",
            ),
            (
                &[],
                &["a.co", "b.co", "c.co"],
                "This key can only read mail sent from a.co, b.co and 1 more.",
            ),
        ] {
            let failure = may_send(&key(permissions, domains)).unwrap_err();
            assert_eq!(
                (failure.status.as_u16(), failure.retry_after, failure.known),
                (403, None, true)
            );
            assert_eq!(failure.required.unwrap().header, "send_email=on");
            assert_eq!(
                body(&failure),
                format!(
                    r#"{{"error":{{"code":"PERMISSION_DENIED","message":"{sentence} Add Send to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys. Needs Send email.","retryable":false,"required":{{"permission":"sendEmail","level":"on"}}}}}}"#
                )
            );
        }
    }

    #[test]
    fn reading_needs_read_or_manage() {
        for permissions in [
            &["read"][..],
            &["manage"],
            &["send", "read"],
            &["send", "manage"],
        ] {
            assert_eq!(may_read(&key(permissions, &["acme.com"])), Ok(()));
        }
        for (permissions, domains, sentence) in [
            (&["send"][..], &[][..], "This key can only send."),
            (
                &["send"],
                &["acme.com"],
                "This key can only send from acme.com.",
            ),
            (
                &["send"],
                &["acme.com", "b.example"],
                "This key can only send from acme.com and b.example.",
            ),
            (
                &["send"],
                &["a.co", "b.co", "c.co", "d.co"],
                "This key can only send from a.co, b.co and 2 more.",
            ),
            (&[], &[], "This key can only read."),
            (
                &[],
                &["acme.com"],
                "This key can only read mail sent from acme.com.",
            ),
        ] {
            let failure = may_read(&key(permissions, domains)).unwrap_err();
            assert_eq!(failure.status, 403);
            assert_eq!(failure.retry_after, None);
            assert_eq!(
                body(&failure),
                format!(
                    r#"{{"error":{{"code":"PERMISSION_DENIED","message":"{sentence} Add Read to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys. Needs Sent mail: read.","retryable":false,"required":{{"permission":"sentMail","level":"read"}}}}}}"#
                )
            );
        }
    }

    #[test]
    fn r2_refusal_helpers_match_ts_wording() {
        use crate::respond::PERSON_ADMIN_WORKSPACE;
        let scoped = key(&["send"], &["acme.com"]);
        let b_scope =
            require_unrestricted(&scoped, "Billing needs", &PERSON_ADMIN_WORKSPACE).unwrap_err();
        assert_eq!(b_scope.code, "UNRESTRICTED_KEY_REQUIRED");
        assert!(!b_scope.message.contains("Needs "));
        let send_only = key(&["send"], &[]);
        let b_read = require_read(&send_only, &PERSON_ADMIN).unwrap_err();
        assert_eq!(b_read.code, "PERMISSION_DENIED");
        assert!(!b_read.message.contains("Needs "));
        let read_only = key(&["read"], &[]);
        let b_mgr = require_manage(&read_only, &PERSON_ADMIN).unwrap_err();
        assert!(b_mgr.message.contains("Make it Full access"));
        assert!(!b_mgr.message.contains("Needs "));
        let mut agent = key(&["manage"], &[]);
        agent.agent_setup = true;
        assert_eq!(
            require_not_agent_setup_billing(&agent).unwrap_err().code,
            "PERMISSION_DENIED"
        );
        assert_eq!(dashboard_auth_required().code, "DASHBOARD_AUTH_REQUIRED");
        let app_pw = require_app_password_manager(&read_only, "key_123").unwrap_err();
        assert_eq!(app_pw.code, "ADMIN_REQUIRED");
        assert!(app_pw.message.contains("PATCH /v1/api-keys/key_123"));
        assert!(
            app_pw
                .message
                .ends_with("Needs Configuration: write on the whole workspace.")
        );
        let recv_ro = require_received_mail(&read_only).unwrap_err();
        assert_eq!(recv_ro.code, "ADMIN_REQUIRED");
        assert_eq!(recv_ro.required, Some(&RECEIVED_MAIL_READ));
        let recv_scoped = require_received_mail(&key(&["manage"], &["acme.com"])).unwrap_err();
        assert_eq!(recv_scoped.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(recv_scoped.required, Some(&RECEIVED_MAIL_READ_WORKSPACE));
    }

    #[test]
    fn r3_receiving_and_mailbox_auth_match_typescript() {
        use crate::respond::{INBOXES_READ, INBOXES_READ_WORKSPACE};
        let full = key(&["read", "send", "manage"], &[]);
        let read_only = key(&["read"], &[]);
        let dom_manage = key(&["manage"], &["a.com"]);
        let dom_rs = key(&["read", "send"], &["a.com"]);
        let dom_send = key(&["send"], &["a.com"]);

        assert!(require_receiving_admin(&full).is_ok());
        let ra_read = require_receiving_admin(&read_only).unwrap_err();
        assert_eq!(ra_read.code, "PERMISSION_DENIED");
        assert_eq!(
            ra_read.message,
            "This key can only read. Make it Full access in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys. Needs Receiving rules: read."
        );
        let ra_dom = require_receiving_admin(&dom_manage).unwrap_err();
        assert_eq!(ra_dom.code, "ADMIN_REQUIRED");
        assert_eq!(
            ra_dom.message,
            "This key is limited to the sender domain a.com. Receiving configuration covers every address in the workspace, so it needs a full-access key: create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys. Needs Receiving rules: read on the whole workspace."
        );

        assert!(
            require_mailbox_admin(
                &full,
                "key_1",
                "Inbound addresses need",
                &INBOXES_READ,
                &INBOXES_READ_WORKSPACE
            )
            .is_ok()
        );
        let ma_dom = require_mailbox_admin(
            &dom_rs,
            "key_1",
            "Inbound addresses need",
            &INBOXES_READ,
            &INBOXES_READ_WORKSPACE,
        )
        .unwrap_err();
        assert_eq!(ma_dom.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(
            ma_dom.message,
            "This key can only send from a.com and read what was sent from there. Inbound addresses need a full-access key: create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys. For mail at some addresses only, a key limited to those addresses also works. Needs Inboxes: read on the whole workspace."
        );
        let ma_read = require_mailbox_admin(
            &read_only,
            "key_1",
            "Inbound addresses need",
            &INBOXES_READ,
            &INBOXES_READ_WORKSPACE,
        )
        .unwrap_err();
        assert_eq!(ma_read.code, "ADMIN_REQUIRED");
        assert_eq!(
            ma_read.message,
            r#"This key can only read. Inbound addresses need Full access: make this key Full access in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/key_1 with {"permissions":["read","send","manage"]}. For mail at some addresses only, a key limited to those addresses also works. Until then this key gets the same answer. Needs Inboxes: read."#
        );

        assert_eq!(
            require_domain_mail_read(&full, "key_1", "https://mail.example"),
            Ok(true)
        );
        assert_eq!(
            require_domain_mail_read(&dom_rs, "key_1", "https://mail.example"),
            Ok(false)
        );
        assert_eq!(
            require_domain_mail_read(&dom_manage, "key_1", "https://mail.example"),
            Ok(false)
        );
        let rm_dom_send =
            require_domain_mail_read(&dom_send, "key_1", "https://mail.example").unwrap_err();
        assert_eq!(rm_dom_send.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(
            rm_dom_send.message,
            r#"This key can only send from a.com. To read the replies to a.com, it needs Read: add Read to it in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/key_1 with {"permissions":["send","read"]}. Or create a key with Read and Send limited to a.com, in the dashboard (API keys → Create key) or with a full-access key: POST /v1/api-keys with {"name":"Agent","permissions":["read","send"],"domains":["a.com"]}. It reads only received mail addressed to a.com. Docs: https://mail.example/docs/operations/createApiKey.md Needs Received mail: read on the whole workspace."#
        );
        let rm_read =
            require_domain_mail_read(&read_only, "key_1", "https://mail.example").unwrap_err();
        assert_eq!(rm_read.code, "ADMIN_REQUIRED");
        assert_eq!(
            rm_read.message,
            r#"This key can only read. Received mail needs Full access, or a key limited to receiving addresses. Make this key Full access in the dashboard (API keys → Edit; it keeps its secret) or with a full-access key: PATCH /v1/api-keys/key_1 with {"permissions":["read","send","manage"]}. Or, for replies at some addresses only, use a key limited to them: with a full-access key, find their IDs with GET /v1/inbound/addresses, then POST /v1/api-keys with {"name":"Replies","access":{"type":"addresses","addressIds":["mbx_…"],"mail":["read","send"]}}; or in the dashboard, API keys → Create key → Mail at chosen addresses. Docs: https://mail.example/docs/operations/createApiKey.md Needs Received mail: read."#
        );

        let del = delivery_details_refusal();
        assert_eq!(del.code, "ADMIN_REQUIRED");
        assert_eq!(
            del.required.unwrap().header,
            r#"received_mail=read; scope="allAddresses"; credential=not_delegated"#
        );
        assert!(body(&del).contains(r#""required":{"permission":"receivedMail","level":"read","scope":"allAddresses","credential":"notDelegated"}"#));
    }

    #[test]
    fn r4_inbound_webhook_domain_and_sender_score_auth_match_typescript() {
        let full = key(&["read", "send", "manage"], &[]);
        let read_only = key(&["read"], &[]);
        let send_only = key(&["send"], &[]);
        let dom_manage = key(&["read", "send", "manage"], &["a.com"]);
        let dom_read = key(&["read"], &["a.com"]);

        assert_eq!(require_inbound_webhook_read(&full, "key_1"), Ok(true));
        assert_eq!(require_inbound_webhook_read(&read_only, "key_1"), Ok(false));
        assert_eq!(
            require_inbound_webhook_read(&send_only, "key_1")
                .unwrap_err()
                .code,
            "ADMIN_REQUIRED"
        );
        let dom_err = require_inbound_webhook_read(&dom_manage, "key_1").unwrap_err();
        assert_eq!(dom_err.code, "UNRESTRICTED_KEY_REQUIRED");
        assert!(dom_err.message.contains("Received mail and inboxes need"));

        assert!(sender_domain_allowed(&[], "anything.example"));
        assert!(sender_domain_allowed(&["A.COM".into()], "a.com"));
        assert!(sender_domain_allowed(&["a.com".into()], "mail.a.com"));
        assert!(!sender_domain_allowed(&["a.com".into()], "bada.com"));
        let dna = domain_not_allowed();
        assert_eq!(dna.code, "DOMAIN_NOT_ALLOWED");
        assert_eq!(
            dna.message,
            "The API key is not authorized for this domain or its parent domain. Needs Configuration."
        );
        assert_eq!(dna.required.unwrap().header, "configuration");

        assert!(require_sender_score_read(&read_only).is_ok());
        let ss_dom = require_sender_score_read(&dom_read).unwrap_err();
        assert_eq!(ss_dom.code, "UNRESTRICTED_KEY_REQUIRED");
        assert!(ss_dom.message.contains("Workspace-wide numbers need"));
        assert_eq!(
            ss_dom.required.unwrap().header,
            r#"sent_mail=read; scope="workspace""#
        );
        assert_eq!(
            require_sender_score_read(&send_only).unwrap_err().code,
            "PERMISSION_DENIED"
        );
    }
}
