# Give a coding agent its own key

A coding agent can obtain its own lasting API key (`nm_…`) without a person creating one by hand, using either a **one-time setup token** embedded in the copied agent prompt or an **RFC 8628 device code** approved at `/connect`.

Only a workspace **owner or admin** can mint a setup token or approve a device code. Every secret consists of a row selector and a 256-bit verifier (`<prefix><32-hex-id>.<64-hex-verifier>`); only the SHA-256 hash of the verifier is stored, compared in constant time.

| Property | Setup token (`prompt` flow) | Device code (`device` flow, RFC 8628) |
| --- | --- | --- |
| **Secret prefix** | `nm_setup_` | `nm_device_` |
| **TTL** | **15 minutes** (single-use) | **15 minutes** (single-use; 900 s) |
| **Best for** | Person is in the dashboard and copies the agent prompt | Agent started without a prompt, or token expired |
| **Public endpoint** | `POST /v1/agent/setup` | `POST /v1/agent/device` + `POST /v1/agent/device/token` |
| **Replacement / renewal** | Copying the prompt again marks the prior unused token `replaced` | First `EXPIRED_TOKEN` poll returns one renewed device code in `error.details[0]` |
| **Audit actor** | Person who copied the prompt (`Agent setup (prompt)`) | Person who approved the code (`Agent setup (device code)`) |

## 1. Flow A: One-time setup token (preferred)

When a signed-in owner or admin clicks **Copy agent prompt** (onboarding, **Docs**, or **Connect your agent** in the sidebar), the dashboard calls `POST /v1/agent/setup-tokens` and embeds the returned `nm_setup_…` token into the copied text.

### Exchange the token

```sh
curl -sS -X POST https://nightmail.dev/v1/agent/setup \
  -H 'Content-Type: application/json' \
  -d '{"token":"nm_setup_<32hex>.<64hex>","client_name":"OpenCode"}'
```

- **Operation:** `exchangeAgentSetupToken` (`POST /v1/agent/setup`, unauthenticated).
- **Body (strict):**
  - `token` (`string`, 1–300 chars, required) — the `nm_setup_…` value from the prompt.
  - `client_name` (`string`, trimmed, max 100 chars, optional) — self-reported agent label used to name the key (`"<client_name>, set up YYYY-MM-DD"`, or `"Agent, set up YYYY-MM-DD"` when omitted; unverified claim).
- **Success (`201 Created`):** returns `AgentKey` (see §3).

### Expired or replaced token fallback (`410`)

If the token is **expired** (`SETUP_TOKEN_EXPIRED`) or was **replaced** by a newer copy (`SETUP_TOKEN_REPLACED`), the server returns **`410 Gone`** and (unless the global device-code cap is exhausted) attaches a pre-addressed device code in **`error.details[0]`** (same shape as `POST /v1/agent/device` response).

Because the token identifies the person and workspace that copied the prompt, their dashboard automatically shows the agent waiting (via `GET /v1/agent/device/waiting`, up to 5 newest pending requests) with a button to `/connect`. The agent should:
1. Ask the person for a fresh copy of the prompt (fastest), **or**
2. Print `error.details[0].verification_uri_complete` on its own line and poll `POST /v1/agent/device/token` with `error.details[0].device_code`.

## 2. Flow B: RFC 8628 device code

Use this when the agent starts without a setup token, or after a token was already used and its key was lost.

### Step 1: Start device authorization

```sh
curl -sS -X POST https://nightmail.dev/v1/agent/device \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"OpenCode"}'
```

- **Operation:** `startAgentDeviceAuthorization` (`POST /v1/agent/device`, unauthenticated).
- **Body (optional, strict):**
  - `client_name` (`string`, trimmed, max 100 chars, optional).
  - `setup_token` (`string`, 1–300 chars, optional) — pass an **unused** expired/replaced `nm_setup_…` token so the person's dashboard shows the agent waiting and pre-selects that workspace. Passing a **used** setup token is intentionally ignored for addressing and issues an unaddressed device code.
- **Response (`200 OK`, `AgentDeviceAuthorization`):**
  ```json
  {
    "device_code": "nm_device_…",
    "user_code": "BCDF-GHJK",
    "verification_uri": "https://nightmail.dev/connect",
    "verification_uri_complete": "https://nightmail.dev/connect?code=BCDF-GHJK",
    "expires_in": 900,
    "interval": 5,
    "nextStep": "Now show the person this link, on its own line, ..."
  }
  ```
- **User code format:** 8 uppercase consonants from the RFC 8628 §6.1 alphabet `BCDFGHJKLMNPQRSTVWXZ` (no vowels, no ambiguous characters), displayed as `XXXX-XXXX`. Lookup/approval accepts any case, with or without spaces/hyphens.

**Agent display rule:** Show `verification_uri_complete` on its **own line** with `user_code` so the person can click it directly and confirm the code matches. Keep `device_code` private.

### Step 2: Poll for the key

```sh
curl -sS -X POST https://nightmail.dev/v1/agent/device/token \
  -H 'Content-Type: application/json' \
  -d '{"device_code":"nm_device_<32hex>.<64hex>"}'
```

- **Operation:** `pollAgentDeviceToken` (`POST /v1/agent/device/token`, unauthenticated).
- **Body (strict):**
  - `device_code` (`string`, 1–300 chars, required).
  - `grant_type` (optional literal `"urn:ietf:params:oauth:grant-type:device_code"` for standard RFC 8628 clients).
- **Poll interval:** start at `interval` (**5 seconds**). Polling earlier triggers `400 SLOW_DOWN` and permanently increases that code's required interval by **+5 seconds** per violation (capped at **120 seconds**). Always honor the `Retry-After` header.
- **Success (`201 Created`):** returns `AgentKey` (once).

### Step 3: Automatic single renewal on expiry

When nobody approves a `pending` code within 15 minutes, the **first** poll after expiry returns `400 EXPIRED_TOKEN`, marks the old row `replaced`, and includes **one** newly issued `AgentDeviceAuthorization` object in `error.details[0]` (preserving any dashboard-waiting addressing). Show the new `verification_uri_complete` link and poll the new `device_code`. A renewed code is **not** renewed a second time; subsequent polls on the old code return `400 EXPIRED_TOKEN` without `error.details`.

## 3. Issued key (`AgentKey`) & permissions

Both `POST /v1/agent/setup` and `POST /v1/agent/device/token` return **`201 Created`**:

```json
{
  "key": "nm_…",
  "keyId": "key_…",
  "name": "OpenCode, set up 2026-12-05",
  "workspaceId": "ws_…",
  "workspaceName": "Acme",
  "permissions": ["read", "send", "manage"],
  "baseUrl": "https://nightmail.dev",
  "mcp": {
    "url": "https://nightmail.dev/mcp",
    "config": {
      "url": "https://nightmail.dev/mcp",
      "headers": { "Authorization": "Bearer ${NIGHTMAIL_API_KEY}" }
    }
  },
  "nextStep": "Tell the person the key is for the workspace \"Acme\"..."
}
```

- Tell the person `workspaceName` so they can confirm the key is in the right workspace.
- Save `key` as **`NIGHTMAIL_API_KEY`** in a gitignored `.env` or secret store — **never** in source code or commits. It is shown once.
- Send it as `Authorization: Bearer $NIGHTMAIL_API_KEY` on REST calls and `/mcp`.

### What the key can and cannot do

| Allowed (`read`, `send`, `manage` on all domains) | Blocked (`403 PERMISSION_DENIED` / `DASHBOARD_AUTH_REQUIRED`) |
| --- | --- |
| Send emails and batches | Create, list, edit, or revoke API keys (`/v1/api-keys*`) |
| Add, verify, and manage domains | Create, list, or revoke agent tokens (`/v1/agent-tokens*`) |
| Create, read, update, simulate, and delete agent inboxes (using its own key) | Create per-inbox keys (`createInbox` with `credential`) or inbox connections (`POST /v1/inbox-connections`) |
| Manage receiving domains, addresses, routes, rules, endpoints, and webhooks | Create or revoke IMAP/SMTP app passwords (`POST /v1/inboxes/{id}/app-passwords`) |
| Manage contacts, lists, segments, newsletters, templates, and campaigns | Read or modify billing (`/v1/billing*`) |
| Report friction (`POST /v1/feedback`) | Workspace members, invitations, Activity, sending connections, or workspace deletion |

**Why credential creation is blocked:** an agent-setup key cannot mint another credential that would stay active after the agent's key is revoked. Revoking the key in **API keys** ends all access immediately; subsequent calls return **`401 KEY_REVOKED`** (with `error.details[0].revokedAt`). Run setup again to get a new key.

## 4. Error codes & status matrix

| HTTP | `error.code` | Endpoint(s) | Meaning / Next step |
| --- | --- | --- | --- |
| `400` | `SETUP_TOKEN_INVALID` | `/v1/agent/setup` | Malformed or unknown token. Ask for a fresh prompt or start device flow. |
| `400` | `DEVICE_CODE_INVALID` | `/v1/agent/device/token` | Malformed or unknown device code. Start over with `POST /v1/agent/device`. |
| `400` | `AUTHORIZATION_PENDING` | `/v1/agent/device/token` | Waiting for approval. Repeats link + minutes left; wait `Retry-After` seconds. |
| `400` | `SLOW_DOWN` | `/v1/agent/device/token` | Polled too soon. `interval` increased by +5 s (max 120 s); honor `Retry-After`. |
| `400` | `ACCESS_DENIED` | `/v1/agent/device/token` | Person denied the request. **Stop polling.** |
| `400` | `EXPIRED_TOKEN` | `/v1/agent/device/token` | Code expired after 15 min. If `error.details[0]` is present, show the new link and poll it; otherwise call `POST /v1/agent/device`. |
| `401` | `KEY_REVOKED` | Any authenticated route | Key was revoked (`error.details[0].revokedAt`). Do not retry; run setup again. |
| `403` | `AGENT_SETUP_FORBIDDEN` | `/v1/agent/setup`, `/v1/agent/device/token` | Person who copied the prompt or approved the code is no longer an owner/admin. |
| `404` | `NOT_FOUND` | Dashboard setup/lookup routes | Unknown setup token ID or user code. |
| `409` | `SETUP_TOKEN_USED` | `/v1/agent/setup` | Token already issued its key. Never sends secret again; `error.details[0]` contains `{ keyId, name, prefix, issuedAt, revokedAt }`. |
| `409` | `DEVICE_CODE_USED` | `/v1/agent/device/token` | Device code already issued its key. `error.details[0]` contains `{ keyId, name, prefix, issuedAt, revokedAt }`. |
| `409` | `DEVICE_CODE_DECIDED` | Dashboard approve/deny | Code was already approved or denied. |
| `410` | `SETUP_TOKEN_EXPIRED` | `/v1/agent/setup` | Token older than 15 min. `error.details[0]` may carry a pre-addressed device code. |
| `410` | `SETUP_TOKEN_REPLACED` | `/v1/agent/setup` | A newer prompt copy replaced this token. `error.details[0]` may carry a pre-addressed device code. |
| `410` | `DEVICE_CODE_EXPIRED` | Dashboard approve/deny | Code expired (or was renewed to a newer code). |
| `422` | `VALIDATION_FAILED` | Lookup/approve/deny | `userCode` is not 8 valid RFC 8628 consonants. |
| `429` | `AGENT_SETUP_RATE_LIMITED` | All agent setup routes | Rate limit hit (`Retry-After: 60`). |
| `503` | `AGENT_SETUP_BUSY` | `/v1/agent/device` | Rare user-code collision after 5 attempts. Retry. |

## 5. Rate limits

Public routes are metered per client network (**IPv4 `/24`**, **IPv6 `/48`**); approval routes are metered per signed-in user.

| Lane | Limit | Scope |
| --- | --- | --- |
| `POST /v1/agent/setup` (`exchange`) | **30 / min** | Client network |
| `POST /v1/agent/device` (`device`) | **30 / min** | Client network |
| `POST /v1/agent/device` (global cap) | **600 / min** | All networks combined |
| `POST /v1/agent/device/token` (`poll`) | **120 / min** | Client network |
| User-code lookup / approve / deny (`userCode`) | **10 / min** | Signed-in user |

## 6. Dashboard-session endpoints (human approval UI)

These routes require a signed-in dashboard session cookie (`403 DASHBOARD_AUTH_REQUIRED` for API keys/MCP) and power the dashboard's prompt watcher and `/connect` page:

| Method & path | Operation | Role | Purpose |
| --- | --- | --- | --- |
| `POST /v1/agent/setup-tokens` | `createAgentSetupToken` | Owner/admin | Mint `nm_setup_…` token (replaces prior pending token for same user & workspace). |
| `GET /v1/agent/setup-tokens/{id}` | `getAgentSetupToken` | Owner/admin | Poll status: `waiting`, `connected` (with `keyId`, `keyName`, `connectedAt`), `expired`, or `replaced`. |
| `GET /v1/agent/device/waiting` | `listWaitingAgentDevices` | Owner/admin | Up to 5 newest pending device codes addressed to this user & workspace via a spent setup token. |
| `POST /v1/agent/device/lookup` | `lookUpAgentDevice` | Any member | Inspect a `userCode` before approving/denying (`suggestedWorkspaceId`, `promptCopiedAt`). |
| `POST /v1/agent/device/approve` | `approveAgentDevice` | Owner/admin | Approve `userCode` in the workspace selected by `X-Nightmail-Workspace`. |
| `POST /v1/agent/device/deny` | `denyAgentDevice` | Any member | Deny `userCode` (next poll returns `ACCESS_DENIED`). |

## See also

- [API reference — Auth](/docs/tags/auth.md)
- [Connect an agent (MCP)](/docs/mcp.md)
- [Keys and tokens](/docs/keys.md)
- [Agent index (`/llms.txt`)](/llms.txt)
