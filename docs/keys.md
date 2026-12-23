# Keys and tokens

Nightmail has four credential types. Secrets are shown once on creation, stored hashed (except signed short-lived agent tokens), and kept server-side.

| Credential | Secret prefix | ID prefix | Lifetime | Where to create |
| --- | --- | --- | --- | --- |
| **API key (workspace)** | `nm_` | `key_` | Never expires, or optional UTC `expiresAt` | Dashboard: **API keys → Create key** · `POST /v1/api-keys` |
| **API key (addresses / inbox)** | `nm_mbx_` | `mbk_` | Optional `expiresAt`; inbox keys end no later than their inbox | Dashboard: **API keys → Create key** · `POST /v1/api-keys` · `POST /v1/inboxes` (`credential`) · `POST /v1/inbox-connections` |
| **Agent token (MCP sign-in + script tokens)** | `nm_agent_` (script token) | `mcp_` (approval), `agt_` (token) | Approval: 30 days idle / 90 days max; script token: 30 s–24 h | Dashboard: **Connect your agent** (OAuth) · `POST /v1/agent-tokens` (MCP only) |
| **SMTP login** | `nm_` or `nm_mbx_` | `key_` or `mbk_` | Same as API key | Dashboard: **SMTP & IMAP → Outbound SMTP** · `POST /v1/api-keys` |
| **App password** | `xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx` (32 hex chars in 4-char groups) | `app_` | Until revoked | Dashboard: **SMTP & IMAP → Inbox IMAP & SMTP** · `POST /v1/inboxes/{id}/app-passwords` |

Earlier secret prefixes (`bane_`, `os_`, `os_live_`, `bane_mbx_`, `os_mbx_`, `bane_agent_`, `os_agent_`) remain accepted on existing credentials; new credentials always use `nm_*`.

Send API keys and agent tokens in the `Authorization: Bearer <secret>` header. Maximum accepted bearer token length is 16 KiB. Default per-credential rate limit is **1,200 requests/minute** (`API_RATE_LIMIT_PER_MINUTE`, configurable `60–100,000` on self-hosted installs). Agent tokens charge their originating MCP approval's minute budget.

## 1. API keys

Manage keys with [ApiKeys operations](/docs/tags/api-keys.md):

- `POST /v1/api-keys` (`createApiKey`) — create a workspace, address-scoped, inbox-scoped, or child-sender key.
- `GET /v1/api-keys` (`listApiKeys`) — list keys ordered by ID, each with `lastChange`. With `includeRevoked=false`, also hides expired keys and keys whose inbox ended.
- `PATCH /v1/api-keys/{id}` (`updateApiKey`) — edit name, permissions, domains, access, or expiry **on the same secret** (supports `Idempotency-Key`).
- `GET /v1/api-keys/{id}/changes` (`listApiKeyChanges`) — audit trail of changes (limit `1–100`, default `50`; kept for 1 year).
- `POST /v1/api-keys/{id}/revoke` (`revokeApiKey`) — revoke immediately; queued mail sent with the key is canceled (`ORIGIN_KEY_REVOKED`).

Key names must be **1–100 characters** after trimming and need not be unique. Key IDs show the kind prefix plus the first 8 characters after the last underscore (`prefix`).

### Access scopes

`POST /v1/api-keys` accepts `access` (discriminated union on `type`):

#### Workspace keys (`access: { "type": "workspace" }`, default)

Uses `permissions` (subset of `["read", "send", "manage"]`, default `["send"]`) and optional `domains` (up to **50** lowercase hostnames, matching subdomains too; `[]` = all domains):

- `read` — sent mail, logs, events, and settings. An unrestricted `read` key can also `GET /v1/inbound/webhooks` (not message contents).
- `send` — send email (`POST /v1/emails/send`, `POST /v1/emails/batch`).
- `manage` — all workspace resources including received mail, domains, webhooks, campaigns, audience, routing, rules, and (when `domains` is empty) key administration.

**Domain-restricted workspace keys (`domains` non-empty):**
- Cannot access workspace-wide routes (`403 UNRESTRICTED_KEY_REQUIRED`): contacts, lists, newsletters, segments, topics, imports, audience query, settings, webhooks, metrics, sender score, usage, billing, regions, app passwords, flows, child senders, or campaign audience/delivery actions. Campaign drafts remain editable.
- If the key has `read` or `manage`, it **can** read received mail addressed to its allowed domains via `GET /v1/inbound/messages` (and attachments/parts), `GET /v1/inbound/threads`, and `GET /v1/inbound/events`. All other `/v1/inbound` and `/v1/inboxes` routes remain restricted to unrestricted full-access keys. A `send`-only key cannot read any mail.

#### Address-scoped keys (`access: { "type": "addresses", "addressIds"?: string[], "mail": [...] }`)

Issues an `nm_mbx_` bearer secret (`mbk_` ID). Cannot specify top-level `permissions` or `domains` (`422 VALIDATION_FAILED`).

- `addressIds` — up to **500** receiving address IDs. Omit (or `null` on update) for every address in the workspace, including addresses added later. Pass `[]` together with `create` in `mail` to grant access **only** to agent inboxes this key creates. (`[]` without `create` is refused.)
- `mail` — 1–4 of:
  - `read` — list and read mail (including SPF/DKIM/DMARC verdicts and `junk` flag for its own addresses/inboxes).
  - `send` — reply and start conversations from its receiving addresses (reply-only on agent inboxes).
  - `modify` — mark read, archive, flags, folders, simulate (sandbox), delete inboxes it reaches.
  - `create` — create agent inboxes (the key automatically reaches every inbox it creates).

#### Single-inbox keys (`access: { "type": "inbox", "inboxId": "mbx_…", "mail": [...] }`)

Issues an `nm_mbx_` bearer secret tied to one active agent inbox. Its `expiresAt` cannot exceed the inbox's `deleteAfter`, and it stops working immediately when the inbox is deleted or its lease ends. With `create` in `mail`, it also reaches inboxes it creates until its own inbox ends.

Equivalent shortcuts:
- `POST /v1/inboxes` with `credential: { name, permissions }` (`read`, `modify`, `send`).
- `POST /v1/inbox-connections` (`inboxes`: 1–20 active inbox IDs, `client`: `opencode | claude | cursor | generic`, `auth: "key"`, `reply`: boolean) — returns a ready MCP client config with an embedded one-time `nm_mbx_` secret. `auth: "oauth"` is refused with `422`.

#### Child-sender keys (`senderId`)

Only on installations with child senders enabled. Send-only (`POST /v1/emails/send` and `/batch`) as that sender and from its assigned domains. Rejects any permission other than `send`, and rejects `domains` or `access`. Cannot sign in over SMTP. On `PATCH /v1/api-keys/{id}`, only `name` and `expiresAt` can change (`422 SENDER_KEY_FIXED` otherwise).

#### Agent-setup keys

Keys issued via `/v1/agent/setup` or `/v1/agent/device` carry `agent: { client }` (`read`, `send`, `manage` on all domains) but cannot administer API keys/agent tokens, create inbox keys/inbox connections/app passwords, or read/change billing. See [Give a coding agent its own key](/docs/agent-setup.md).

### Editing keys without rotating secrets (`PATCH /v1/api-keys/{id}`)

- At least one of `name`, `expiresAt`, `permissions`, `domains`, `addDomains`, `removeDomains`, or `access` must be provided (`422 VALIDATION_FAILED`).
- **A key cannot edit itself** (`403 PERMISSION_DENIED`).
- **Workspace vs limited keys cannot switch across the boundary** (workspace keys stay workspace keys; `addresses` and `inbox` keys can convert between each other via `access.type`).
- Removing the last domain via `removeDomains` is refused (since `[]` means all domains); pass `domains: []` explicitly.
- Removing a created inbox via `access.removeAddressIds` while `mail` still contains `create` returns `409 CREATED_INBOX_REACHABLE`; drop `create` in the same call.
- **Revoked keys** and keys whose inbox ended cannot be edited.
- **Expired keys can be reactivated** on the same secret by setting a future `expiresAt` (or `null`). Over MCP, an agent can only extend an untied key's expiry up to its own approval's end and cannot remove its expiry.
- Changes apply on the next request; already-queued mail is checked against the new scope before dispatch.

### Error codes (API keys)

| Status | `error.code` | Meaning |
| --- | --- | --- |
| `401` | `AUTH_INVALID` | Unknown key, malformed secret, expired key (message states expiry timestamp), or ended inbox key. |
| `401` | `KEY_REVOKED` | Revoked workspace API key. Includes `error.details[0].revokedAt` (UTC) and how it was revoked (dashboard, API, or MCP). |
| `403` | `PERMISSION_DENIED` | Key lacks required permission, tried to edit itself, or is an agent-setup key hitting a blocked route. |
| `403` | `UNRESTRICTED_KEY_REQUIRED` | Domain-restricted key called a workspace-wide endpoint. |
| `403` | `DASHBOARD_AUTH_REQUIRED` | Route requires a signed-in person (dashboard session or their MCP sign-in): members, invitations, Activity. |
| `409` | `CREATED_INBOX_REACHABLE` | Tried to remove a self-created inbox while `create` remains in `access.mail`. |
| `422` | `SENDER_KEY_FIXED` | Tried to edit `permissions` or `domains` on a child-sender key. |

### Keys created over MCP (approval ties)

Any API key, limited key, or app password created by an MCP OAuth sign-in (or by a key that was itself created over MCP) is tied to that approval:

- Works only while **every** owning approval is active: not revoked, agent connected within the last **30 days**, at most **90 days** since consent at the account service, and the user is still an owner or admin of the workspace.
- Create responses include `approval: { active, endsAt, owners }` and `nextStep`.
- Revoking the approval immediately revokes tied keys (and pauses tied webhooks until their URL is resubmitted).
- For a lasting key not tied to an approval, create it in the dashboard or with an untied workspace `manage` key.

## 2. Agent tokens (MCP sign-ins & short-lived script tokens)

An **agent token** covers two related objects under [Auth operations](/docs/tags/auth.md):

1. **MCP OAuth approval (`mcp_…`)** — a client (OpenCode, Claude Code, Codex, Cursor, etc.) signed in as you. Managed in the dashboard (`GET /v1/agents`, `POST /v1/agents/{id}/revoke`, `POST /v1/mcp-connections/{id}/workspace`, all dashboard-session only). See [Connect an agent (MCP)](/docs/mcp.md).
2. **Temporary script token (`nm_agent_…`, ID `agt_…`)** — a signed, HMAC-SHA256, non-refreshable bearer token minted **only** directly from an MCP OAuth approval (`403 MCP_AUTHORIZATION_REQUIRED` for API keys and dashboard sessions):
   - `POST /v1/agent-tokens` (`createAgentToken`):
     - `permissions`: non-empty unique array of `read`, `send`, `manage` — **must start with `read`**, and cannot exceed the originating MCP approval's scopes.
     - `expiresInSeconds`: **30 to 86,400** (30 seconds to 24 hours).
     - `domains`: optional array of up to **50** sender domains (default `[]`).
     - `purpose`: required trimmed string, **1–200 characters**.
   - `GET /v1/agent-tokens` (`listAgentTokens`, optional `includeInactive=true|false`).
   - `POST /v1/agent-tokens/{id}/revoke` (`revokeAgentToken`).

**Lasting-change block (`403 CREDENTIAL_DELEGATION_FORBIDDEN`):** Even with `manage`, a temporary `nm_agent_` token cannot make changes that outlive it:
- Create, list, or revoke API keys or inbox keys (or mint another agent token).
- Create, update, delete, rotate, or read signing secrets of sending or receiving webhooks, or test receiving webhooks.
- Create, update, or delete routes, rules, endpoints, inbox connections, or flows.
- Enable/disable receiving domains, change receiving hosts, or change catch-all.
- Create or revoke app passwords.

It **can** read those resources, test sending webhooks, retry deliveries, check domain MX, preview routing/rules, and connect to `/mcp` as a bearer credential. Revoking the originating MCP approval invalidates every `nm_agent_` token it minted.

## 3. SMTP logins (outbound SMTP relay)

Apps that send over SMTP authenticate directly against the installation's SMTP gateway (check `GET /v1/me` → `mailServers`; `null` if no gateway is configured). On hosted Nightmail: `smtp.nightmail.dev`.

| Setting | Value |
| --- | --- |
| **Host** | `smtp.<gateway-domain>` (hosted: `smtp.nightmail.dev`) |
| **Ports** | `465` (implicit TLS) or `587` (STARTTLS) |
| **Username** | `apikey` (case-insensitive) |
| **Password** | A qualifying send-only API key (`nm_…` or `nm_mbx_…`) |

**Qualifying keys:**
- **Workspace key (`nm_…`):** `permissions` must be **only** `["send"]` (no `read`, no `manage`), `domains` may be specific domains or `[]` (every domain the workspace may send from — its verified domains on Hosted, or the operator's SES account on self-hosted), and `senderId` must be `null` (child-sender keys cannot relay).
- **Address-scoped key (`nm_mbx_…`):** `inboxId` must be `null` (not a single-inbox key), and `access.mail` must be **only** `["send"]` (no `read`, `modify`, or `create`). Sends only from its assigned receiving addresses and their aliases (never agent inboxes).
- Any tied MCP approval must be active.

**Submission behavior:**
- Messages go through the same admission pipeline as `POST /v1/emails/send`: limits, screening, billing, suppressions, webhooks/events, and the key's minute rate budget (1 request per submission).
- IMAP login is always refused; SMTP logins have no folders and cannot read mail.
- Envelope, `From`, and optional `Sender` headers must all belong to the key's allowed domains or addresses (`403 SENDER_NOT_OWNED`).
- Envelopes over **50 recipients** are split into batches of up to 50 each (To and Cc first).
- Keys with >1,000 allowed addresses defer sender checks to submission time.
- Sessions close automatically when the key's `expiresAt` arrives or on revocation (`403 CREDENTIAL_REVOKED`).

## 4. App passwords (IMAP & SMTP for mail apps)

App passwords let standard mail apps (Apple Mail, Thunderbird, etc.) read and send as a single mailbox. Manage them under [Agent inboxes operations](/docs/tags/agent-inboxes.md):

- `POST /v1/inboxes/{id}/app-passwords` (`createInboxAppPassword`) — body: `{ name (1–100 chars), protocols: ("imap" | "smtp")[] (1–2 items) }`. Legacy `perDay` and `perMonth` fields are deprecated and ignored.
- `GET /v1/inboxes/{id}/app-passwords` (`listInboxAppPasswords`) — active passwords for one mailbox (no secrets).
- `GET /v1/app-passwords` (`listAppPasswords`, optional `?inboxId=…`) — newest **500** active passwords across the workspace (or all active passwords for one `inboxId`, oldest first).
- `DELETE /v1/inboxes/{id}/app-passwords/{passwordId}` (`revokeInboxAppPassword`) — revokes password and invalidates active sessions (`404 NOT_FOUND` if not active).

Requires an owner/admin dashboard session, unrestricted `manage` API key, or owner/admin MCP sign-in with `manage`. Refused for members, domain-restricted keys, temporary `nm_agent_` tokens, and agent-setup keys.

| Setting | Value |
| --- | --- |
| **IMAP server** | `imap.<gateway-domain>` (hosted: `imap.nightmail.dev`) — `993` (TLS) or `143` (STARTTLS) |
| **SMTP server** | `smtp.<gateway-domain>` (hosted: `smtp.nightmail.dev`) — `465` (TLS) or `587` (STARTTLS) |
| **Username** | The mailbox's full email address |
| **Password** | The generated app password (hyphens/spaces/case ignored during verification) |

### Eligible mailboxes & retention rules

- **Eligible:** any **permanent receiving address** (created via **New address** in Mail routing; list with `GET /v1/inbound/addresses?permanent=true`) **or** any **persistent agent inbox** (`type: "persistent"`). Pass its `mbx_…` ID as `{id}`.
- **Ineligible (`409 INBOX_UNAVAILABLE`):** expiring inboxes, sandbox inboxes, and temporary addresses.
- **Limit:** at most **20** active app passwords per mailbox (`409 INBOX_UNAVAILABLE` once reached).
- **Kept retention switch:** creating a permanent address's **first** app password permanently switches it to `forever` retention. New received and sent mail is stored whole, counts toward stored mail, and is erased if the address is deleted. Mail received *before* the first app password keeps its original 90-day full copy (listed in IMAP afterward with body unavailable) and is not erased if the address is deleted. **Revoking the last app password does not switch the address back.**
- **BYO AWS connections:** require the `kept-v1` receiving stack policy verified by the installation operator before issuing an app password (`409 BYO_KEPT_POLICY_REQUIRED`).
- **Mail store disabled:** returns `503 INBOXES_UNAVAILABLE`.

## See also

- [API reference — ApiKeys](/docs/tags/api-keys.md)
- [API reference — Auth (Agent tokens & setup)](/docs/tags/auth.md)
- [Connect an agent (MCP)](/docs/mcp.md)
- [Give a coding agent its own key](/docs/agent-setup.md)
- [Agent inboxes](/docs/inboxes.md)
