# Endpoints and routes

Named delivery destinations (`slack`, `discord`, `webhook`, `forward`), inbound webhook event subscriptions, explicit routing rules, catch-all behavior, forward confirmation, and delivery retry guarantees.

- [One model: endpoints and inbound webhooks](#one-model-endpoints-and-inbound-webhooks)
- [Storage and encryption](#storage-and-encryption)
- [Endpoint types](#endpoint-types)
- [Forward confirmation and delivery](#forward-confirmation-and-delivery)
- [Reply forwarding](#reply-forwarding)
- [Statuses, pause, approval ties and deletion](#statuses-pause-approval-ties-and-deletion)
- [Testing, redelivery and delivery logs](#testing-redelivery-and-delivery-logs)
- [Rate limits, retries and backoff](#rate-limits-retries-and-backoff)
- [Routes, precedence and rules](#routes-precedence-and-rules)
- [Catch-all](#catch-all)
- [API reference](#api-reference)
- [Examples](#examples)

## One model: endpoints and inbound webhooks

In the dashboard, endpoints appear under **Mail routing → Destinations** (`/receiving?tab=destinations`). In the API, every destination outside an inbox is stored in one table with one ID:

- **Webhooks** have IDs prefixed `mwh_`. A webhook with a `key` is also a named endpoint usable by rules (`endpoints.<key>(…)`) and routes (`webhook:<key>`).
- **Slack, Discord and forward** endpoints have IDs prefixed `con_`.

Both `/v1/endpoints` (named endpoints of any type, addressed by `name`) and `/v1/inbound/webhooks` (webhooks, named or unnamed, addressed by `id`) share the same validator, locks and workspace caps.

- **Name format:** `^[a-z0-9][a-z0-9-]{0,62}$` — lowercase letters, digits and hyphens, unique across **all four endpoint types** in a workspace (`409 ENDPOINT_NAME_TAKEN`). Hyphenated names are called in rules as `endpoints["support-hook"](…)`.
- **Workspace caps:**

| Category | Cap | Counts paused rows? | Error code |
| --- | ---: | --- | --- |
| Active webhooks with event subscriptions (`eventTypes` non-empty) | 32 | No | `409 MAILBOX_HOOK_LIMIT` |
| Active route-only webhooks (`eventTypes: []`) | 500 | No | `409 MAILBOX_HOOK_LIMIT` |
| Slack, Discord and forward endpoints (combined) | 500 | Yes | `409 ENDPOINT_LIMIT` |

## Storage and encryption

Applies to Hosted Nightmail (on top of provider at-rest encryption):

| Field | Application encryption (AES-256-GCM) | Returned by API? |
| --- | --- | --- |
| Slack incoming webhook URL | Yes | Masked to last 4 characters |
| Discord webhook URL | Yes | Masked to last 4 characters |
| Forward destination address | Yes (on the endpoint row) | Yes (shown to workspace admins); also stored in plain text on sent-mail and reply-forwarding records |
| Webhook signing secret | Yes | Shown **once** on create or rotation |
| Webhook custom header values | Yes | Write-only; readers see header names, managers also see masked hints and `updatedAt` |
| Webhook URL | **No** (plain text in database) | Masked to last 4 characters |

See [/docs/receiving.md#storage-and-encryption](/docs/receiving.md#storage-and-encryption) for transport TLS and mail storage details.

## Endpoint types

| Type | Rule call | Usable in routes? | Creation fields |
| --- | --- | --- | --- |
| `slack` | `endpoints.<name>({ text })` | No (rules only) | `name`, `url` |
| `discord` | `endpoints.<name>({ content })` | No (rules only) | `name`, `url` |
| `webhook` | `endpoints.<name>(payload?)` | Yes (`mwh_…` or `webhook:<name>`) | `name`, `url`, optional `headers`, `timeoutSeconds`, `retryAttempts` |
| `forward` | `endpoints.<name>()` | Yes (`con_…` or `forward:<name>`) | `name`, `address`, optional `from`, `preverify`, `createSender` |

### Slack (`slack`)

- **Pinned URL pattern:** `^https://hooks.slack.com/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$` (`422 INVALID_CONNECTOR`). Max length 2,048 characters.
- **Payload:** exactly `{ text: string }` (non-empty; `422 INVALID_CONNECTOR_MESSAGE`).
- **Sanitization:** `&`, `<`, `>` are HTML-escaped; truncated to **3,000 characters**; posted with `mrkdwn: false`, `unfurl_links: false`, `unfurl_media: false` (no mentions, markup or link previews).

### Discord (`discord`)

- **Pinned URL pattern:** `^https://discord.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+$` (`422 INVALID_CONNECTOR`). Max length 2,048 characters.
- **Payload:** exactly `{ content: string }` (non-empty; `422 INVALID_CONNECTOR_MESSAGE`).
- **Sanitization:** Markdown characters (`` \*_~`|>[]()# `` and leading list hyphens) are escaped; truncated to **2,000 characters**; posted with `allowed_mentions: { parse: [] }` and `flags: 4` (embeds suppressed, no mentions).

### Webhook (`webhook`)

Creating a webhook via `POST /v1/endpoints` creates a route-only webhook (`eventTypes: []`) in `nightmail` format and returns `secret` once. To configure `eventTypes`, `addressIds`, `format`, `junk`, `include`, or an unnamed webhook, use `POST /v1/inbound/webhooks`.

- **URL rules (`422 INVALID_WEBHOOK_URL`):** Public HTTPS DNS names only (max 2,048 chars). Rejects non-`https:`, embedded username/password, `#fragment`, IP literals, hostnames without a dot, trailing dots, internal TLDs (`localhost`, `local`, `internal`, `invalid`, `test`, `home`, `lan`, `arpa`), and the installation's own hosts.
- **Custom headers (`headers`):** Up to **10** headers, unique case-insensitively. Name: 1–64 valid HTTP token chars. Value: up to 2,048 single-line HTTP field bytes. Total across all names and values: **8,192 UTF-8 bytes**. Reserved headers rejected: `host`, `content-length`, `content-type`, `content-encoding`, `transfer-encoding`, `connection`, `keep-alive`, `te`, `trailer`, `upgrade`, `http2-settings`, `expect`, `cookie`, `user-agent`, `webhook-id`, `webhook-timestamp`, `webhook-signature`, `nightmail-test`, `bane-test`, `opensend-test`, and any `proxy-*`. Omit `headers` on update to keep them; pass `[]` to clear. **Replacing a webhook's `url` drops its custom headers unless `headers` is supplied in the same update.**
- **Timeouts and retries:** `timeoutSeconds` 1–30 (default **5**). `retryAttempts` 0–10 (default **9** for `nightmail`, **3** for `inbound`).
- **Formats (`format`):**
  - `nightmail` (default; earlier name `bane` is still accepted): thin signed JSON event. Default `junk: "skip"`.
  - `inbound`: inbound.new-compatible `email.received` payload with `X-Webhook-Verification-Token`, `X-Endpoint-ID`, `X-Webhook-Event`, `X-Webhook-Timestamp` (and `X-Message-ID` when printable ASCII), plus Nightmail's signature headers. Default `junk: "include"`. Allowed `eventTypes`: `["message.received"]`, `["message.junk"]`, both, or `[]` (`422 INVALID_EVENT_SCOPE`).
- **Embedded content (`include`, `nightmail` format only):** `["message"]`, `["raw"]`, or both. Embeds message text/HTML up to 256 KiB and attachment metadata (or raw MIME). Signed request body is capped at **512 KiB** (`413 WEBHOOK_BODY_TOO_LARGE` if metadata alone exceeds 512 KiB; otherwise `raw` is nulled and then `text`/`html` are cleared with `bodyTruncated: true`).
- **Junk handling (`junk`):** `"skip"` or `"include"`. Setting `junk: "include"` delivers junk mail as `message.junk` (or with `spam.isJunk` in `inbound` format) and automatically enables routing for the workspace. Changing `format` resets `junk` to the new format's default unless `junk` is passed in the same request.
- **Event types (`eventTypes`):** `message.received`, `message.junk`, `message.stored`, `message.queued`, `message.sent`, `message.delivered`, `message.delayed`, `message.bounced`, `message.complained`, `message.failed`, `thread.updated`, `address.created`, `address.deleted`, `inbox.created`, `inbox.deleted`, `message.held`, `inbox.quota_exceeded`. Default on `createInboundWebhook` is `["message.received"]`; pass `[]` for route-only.
- **Address filter (`addressIds`):** `null` for all addresses (default), or 1–500 existing receiving address IDs (`422 MAILBOX_NOT_FOUND`). `message.stored` requires `addressIds: null` (`422 INVALID_EVENT_SCOPE`).
- **Rule payload override:** Calling `endpoints.<name>(customObject)` from a rule sends `customObject` directly as the signed JSON body instead of the `message.received` envelope. Calling `endpoints.<name>()` sends the standard event.
- **Delivery headers:**
  - `User-Agent: Nightmail-Webhooks/1.0`
  - `Webhook-Id`: event ID (`mev_…`), or the delivery ID (`mwd_…`) when a rule called the webhook: rules run once per recipient, so one email can make several calls, each with its own ID
  - `Webhook-Timestamp`: Unix epoch seconds
  - `Webhook-Signature`: `v1,<hmac>` over `${Webhook-Id}.${timestamp}.${body}` (see [/docs/webhook-signatures.md](/docs/webhook-signatures.md))
  - `Idempotency-Key`: delivery ID (`mwd_…`), included on routed and rule deliveries
  - Inbound webhook test deliveries do **not** send `Nightmail-Test` (that header is sent on email-event `/v1/webhooks` tests only). Instead, `nightmail`-format tests set `data: { test: true }` and `inbound`-format tests use synthetic `msg_example` / `Test delivery` payloads.
- **Secret rotation:** Call `rotateInboundWebhookSecret` to issue a new `secret` (and `verificationToken` for `inbound` format), shown once. Moving an `inbound`-format webhook to a new `url`, or switching a webhook to or from `inbound` format, rotates its secret automatically and returns the new secret once.
- **Attachment and raw URLs in payloads:** `downloadUrl` (`inbound` format) / `url` (`nightmail` format) calls `downloadInboundAttachment` and answers `307` to a 5-minute download URL for any credential that can read the message (including an address-scoped inbound key). `rawUrl` exposes full raw MIME (all recipients) and requires an owner/admin session or unrestricted manage API key.

## Forward confirmation and delivery

Forward endpoints send received mail whole to an external email address. The recipient address is **immutable** after creation (create a new forward to change it). Forwarding to one of the workspace's own receiving hosts is refused (`422 FORWARD_LOOP`).

### Confirmation lifecycle

1. `createEndpoint` (`type: "forward"`) sets status `pending` and emails a single-use link containing a random 256-bit `fwd_…` token (stored only as a hash, valid **24 hours**).
2. **`preverify`:** `false` (default) always emails. `true` skips confirmation only if `address` is on a domain verified by this workspace (`422 PREVERIFY_NOT_ALLOWED` otherwise). `"auto"` skips where allowed and emails everywhere else. The response includes `confirmation: "skipped" | "emailed"`.
3. **Sender address (`from` / `createSender`):** Defaults to the workspace's oldest permanent receiving address (preferring active receiving hosts; persistent inboxes come after permanent addresses). With `createSender: true`, if none can send, Nightmail creates `forward@<host>` (or `forward-2@…`) on an already-active receiving host in the same request — never enabling receiving on an inactive host — and returns `createdSender`.
4. **Recipient confirmation:** No Nightmail account required. Opening the link displays the request (`GET`); a same-origin `POST` records **Allow** (`ready`) or **Decline** (`declined`), so email link scanners cannot confirm. The confirmation email is **sealed** in sent mail, threads and content APIs (the link is withheld from the workspace).
5. **Pending forwards on routes and rules:** A route or rule **may** reference a `pending` forward. Nothing is forwarded until the recipient chooses **Allow**, and only mail received **after** that moment is ever forwarded. Routes and rules refuse a `declined` forward (`422 FORWARD_NOT_CONFIRMED` on routes).
6. **Stopping & resending:** Every forwarded email contains a one-click stop page link (same-origin `POST`) that moves the forward to `declined` immediately. `sendEndpointVerification` resends a new link (invalidating the previous one) when `pending`, `expired`, or `declined` after the 30-day cooldown (`409 ALREADY_CONFIRMED`, `422 VERIFICATION_NOT_NEEDED`).

### Confirmation abuse limits

| Scope | Limit | Error code |
| --- | ---: | --- |
| Workspace confirmation requests | 20 / day | `429 FORWARD_LIMIT` |
| Requests per target address per workspace | 3 / day | `429 FORWARD_LIMIT` |
| Requests per target address across all workspaces | 5 / day | `429 FORWARD_LIMIT` |
| Cooldown after recipient declines or clicks Stop | 30 days | `409 FORWARD_DECLINED` |

### What gets forwarded

- **Eligibility (`verdicts.forwardEligible`):** Only mail that passed the virus scan, is parsed, is not junk, automated or a mailing list, passes DMARC forwardability, and carries no loop header (`X-Nightmail-Loop`, `X-Bane-Loop`, `X-OpenSend-Loop`). Ineligible mail fails delivery with `422 FORWARD_BLOCKED`.
- **Loop & volume guard:** Each forward endpoint sends at most **1,000 messages per hour** (`429 FORWARD_LIMIT`). Forwarded copies are not subject to the sending mailbox's per-recipient or per-thread reply-loop limits and do not count against that mailbox's ordinary sends; forwards still count against and are billed under the workspace's normal sending limits.
- **Deduplication:** Each message is forwarded at most once per endpoint, even if matched by both a route and a rule (deduplicated inside the send transaction).
- **Content and attachments:** Text body, allow-listed HTML (preserving formatting, links, tables and inline `cid:` images; stripping scripts, forms, styles and remote embeds), and up to **100 files / 25 MiB decoded total** in order (filename control chars and slashes replaced with `_`, max 200 chars). Overflow files, SES-blocked extensions (e.g. `.exe`), files exceeding attachment storage quota, or (on Hosted Nightmail) files failing the content screen's attachment check are listed by name at the end of the forward instead of blocking delivery.
- **Sender selection:** `From` is the permanent receiving address matching the addressed recipient (or its plus base), else `requestFrom`, else the workspace's oldest permanent sender. When that sender's domain can no longer send (such as a built-in domain after the workspace verifies its own domain), Nightmail falls back to: (1) the same mailbox rules restricted to usable domains, then (2) the addressed recipient itself when its domain is an own verified sending domain (so bare routes, patterns, catch-alls and persistent inboxes keep working without writing to an inbox's Sent folder). If no usable sender exists, delivery fails with `422 FORWARD_SENDER_REQUIRED` (surfaced in `getEndpoint`'s `nextStep` and warned in `POST /v1/routing/test`).
- **Headers:** `From` is the selected workspace address with the original sender as the display name (`<fromName>` when author-verified, otherwise `<fromAddress>` with `@` replaced by ` at `); `Reply-To` is the original `Reply-To` or `From` (when reply forwarding is off). Keeps the original `Subject` (`(no subject)` when empty). Adds `Auto-Submitted: auto-generated` and a signed `X-Nightmail-Loop` token.

## Reply forwarding

In workspaces where an operator has enabled reply forwarding (otherwise `404 REPLY_FORWARDING_UNAVAILABLE`), `setEndpointReplyForwarding` lets a forward's recipient hit Reply / Reply all from their own inbox and relay the response out from the business address.

- **States:** `off` | `testing` | `on` (read with `getEndpointReplyForwarding`).
- **Activation:** `PUT /v1/endpoints/{name}/reply-forwarding` with `{ "enabled": true }` sends one test email to the recipient (max **5/hour** per forward, `429 REPLY_TEST_LIMIT`; only a reply to the latest test counts). Only **one** forward per business address can have reply forwarding on (`409 REPLY_FORWARDING_CONFLICT`).
- **Setup test failure codes:** `OTHER_ADDRESS`, `DKIM_MISSING`, `DKIM_FAILED`, `DKIM_COVERAGE`, `DKIM_UNATTRIBUTED`, `SPF_FALLBACK_REFUSED`, `FROM_MISMATCH`, `DUPLICATE_HEADERS`, `MALFORMED_HEADERS`, `CONFLICT`, `FORWARD_OFF`.
- **Full privacy, header, recipient, quote-rewriting and retention contract:** [/docs/receiving.md#privacy-when-replying-from-a-forwarded-address](/docs/receiving.md#privacy-when-replying-from-a-forwarded-address).

## Statuses, pause, approval ties and deletion

- **Statuses (`Endpoint.status`):** `ready`, `pending`, `expired`, `declined`, `paused`. Every endpoint response includes `nextStep`.
- **Pausing:** `updateEndpoint { "paused": true }` (or `updateInboundWebhook`) holds deliveries as `status: "paused"` (`last_error: "ENDPOINT_PAUSED"`). Unpausing resumes paused deliveries created within the last **30 days**, keeping their prior attempt count (a pause does not refill retries).
- **Switching types:** `updateEndpoint` can switch `slack` ↔ `discord` if a new `url` is supplied (`422 ENDPOINT_URL_REQUIRED`) and no attached rule calls the endpoint (`409 ENDPOINT_IN_USE`). `webhook` and `forward` types cannot be changed.
- **Renaming:** Refused while an attached rule calls `endpoints.<name>` (`409 ENDPOINT_IN_USE`).
- **MCP approval ties:** Endpoints created or modified under an MCP approval stop delivering and enter `paused` when that approval is revoked (`reconfirm: true`). Because URLs are write-only, resuming a Slack, Discord or webhook endpoint held this way requires resending its URL: `{ "url": "…", "paused": false }` (`ENDPOINT_URL_REQUIRED` otherwise, including on tests unless `overrideUrl` is passed to `testInboundWebhook`). A held forward resumes with `{ "paused": false }`.
- **Ownership:** An MCP approval can edit, test, rotate the secret of, or delete only endpoints **it created** and that no other owner's rule or route uses (`403 ENDPOINT_NOT_OWNED`). Temporary agent tokens cannot create, edit, delete or test webhooks.
- **Deletion:**
  - `deleteEndpoint` (`DELETE /v1/endpoints/{name}`) refuses if any attached rule **or** route references the endpoint (`409 ENDPOINT_IN_USE`).
  - `deleteInboundWebhook` (`DELETE /v1/inbound/webhooks/{id}`) refuses if any route references it (`409 REFERENCED`) unless `?detach=true` is passed, which removes it from all routes in one routing version. Delegated MCP credentials cannot pass `?detach=true` (`403 ADMIN_REQUIRED`). Deletion still fails with `409 ENDPOINT_IN_USE` if an attached rule calls the webhook.

## Testing, redelivery and delivery logs

- **`testEndpoint`** (`POST /v1/endpoints/{name}/test`): synchronous test post for `slack`, `discord` or `webhook`. Capped at **10 tests/hour** per endpoint (`ENDPOINT_TEST_LIMIT`). Forwards are refused (`422 FORWARD_TEST_UNAVAILABLE` — use `testRules` for dry runs). Returns `{ ok, status, error }` where `error` may be `HTTP <code>`, `WEBHOOK_COOLING_DOWN`, a 4xx API code, or `NETWORK_ERROR`.
- **`testInboundWebhook`** (`POST /v1/inbound/webhooks/{id}/test`): posts a synthetic `message.received` event (optionally with `format` or `overrideUrl`). `overrideUrl` signs with a throwaway secret and omits custom headers. Returns `{ statusCode }`, or `503 WEBHOOK_COOLING_DOWN` (after 3 consecutive timeouts or overloaded responses: `429`, `502`, `503`, `504`) / `503 WEBHOOK_UNREACHABLE`.
- **`redeliverInboundMessage`** (`POST /v1/inbound/messages/{messageId}/redeliver`): requeues routed deliveries for a message (all active endpoints or one `destination`). Failed deliveries requeue immediately; already-delivered copies enforce a **10-minute cooldown**.
- **`retryInboundWebhookDelivery`** (`POST /v1/inbound/webhooks/{id}/deliveries/{deliveryId}/retry`): retries one `failed` delivery (`409 ENDPOINT_PAUSED`, `409 DELIVERY_NOT_FAILED`). Receivers must deduplicate by `Webhook-Id`.
- **`listInboundWebhookDeliveries`** (`GET /v1/inbound/webhooks/{id}/deliveries`): paginated history (`pending`, `delivered`, `failed`, `paused`). Inbound events and webhook deliveries are retained for **30 days**.

## Rate limits, retries and backoff

Every endpoint delivery (rule calls, routed webhooks, forwards, and event subscriptions) runs through one delivery pipeline: **grant check → gate (pause & lease fence) → per-action fence → per-endpoint rate slot → send → retry**.

| Type | Default `perMinute` | Range | Default `retryOnTimeout` | Default `idempotent` |
| --- | ---: | --- | --- | --- |
| `slack` | 60 | 1–6,000 | `false` | `false` |
| `discord` | 30 | 1–6,000 | `false` | `false` |
| `webhook` | 600 | 1–6,000 | `false` | `false` |
| `forward` | 60 | 1–6,000 | `true` (always) | `true` (always) |

Calls exceeding `perMinute` wait for the next minute slot.

- **Status handling:**
  - `2xx`: delivered.
  - `408`, `429`, `5xx`: retried.
  - `3xx` (redirects are never followed) and all other `4xx`: failed permanently, not retried.
  - Pre-send connection errors (DNS failure, connection refused, TLS certificate errors on Node): known not sent, retried.
  - Timeout, dropped connection, or lost worker: ambiguous outcome — replayed **only** if `retryOnTimeout` or `idempotent` is `true` (always `true` for forwards).
- **Backoff schedule:** starts at **15 seconds**, multiplies by **×4** per attempt, capped at **12 hours**, with uniform **±25% jitter** (at the cap, spread across `[0.75 × cap, cap]`).
- **`Retry-After`:** honors integer/decimal delta seconds or HTTP dates, capped at **7 days**. Wait is `max(backoff, Retry-After)`.
- **Total attempts:** `1 + retryAttempts` (default **10** attempts for `nightmail` webhooks, **4** for `inbound` webhooks).
- **Timeout circuit breaker:** after 3 consecutive timeouts or overloaded responses (`429`, `502`, `503`, `504`), the endpoint cools down before the next attempt (`WEBHOOK_COOLING_DOWN`); deferrals do not consume attempt budget.

## Routes, precedence and rules

A **route** maps a recipient address, pattern or catch-all to whole-message destinations. A **rule** runs scripts per recipient to choose destinations, modify disposition (`junk`, `block`, `drop`, `allow`, `label`), or send custom payloads (required for Slack and Discord).

### Route fields

- `key`: optional stable identifier (`^[a-z0-9][a-z0-9-]{0,62}$`).
- `match`: case-insensitive exact address (`support@acme.com`), local-part wildcard (`reply+*@acme.com`, `*-invoices@acme.com`), or catch-all (`*@acme.com` / `@acme.com`).
- `to`: array of up to **10** destinations (`mbx_…`, `inbox:<key>`, `mwh_…`, `webhook:<key>`, `con_…`, `forward:<name>`), `[]` (keep stored **30 days** without an inbox, readable by message ID), or `"drop"` (discard without reading or storing raw MIME when every recipient drops). **An explicit route for an inbox's own address replaces its default inbox delivery — include the inbox in `to` to keep it.**
- `subaddresses`: match `user+tag@host` when nothing more specific matches (default `true`).
- `enabled`: disabled routes are skipped and fall through to the next tier (default `true`).
- `note`: optional text up to 500 characters.

### Precedence order (`ctx.route.tier`)

1. `exact` — explicit route matching the exact address.
2. `address` — an inbox's own primary address or alias (implicit; no route needed; send-only public addresses do not receive).
3. `pattern` — wildcard route (`*`) matching the address, most literal characters first (anchored glob, no backtracking).
4. `subaddress` — `user+tag@host` falls back to `user@host` unless `subaddresses: false`. *(Workspaces whose patterns predate routing check `subaddress` ahead of `pattern`.)*
5. `catchall` — explicit `*@host` route.
6. `default` — the domain's catch-all setting.

### Route & fan-out limits

| Limit | Value | Error code / behavior |
| --- | ---: | --- |
| Total / exact routes per workspace | 10,000 | `409` / `422 ROUTE_LIMIT` |
| Pattern routes per host | 64 | `409 ROUTE_LIMIT` |
| Destinations per route (`to`) | 10 | Validation error |
| Distinct destinations per apply/test request | 1,000 | `422 DESTINATION_LIMIT` |
| Total serialized routing config | 2 MiB | `422 ROUTE_CONFIG_TOO_LARGE` |
| Routes in `testRouting` preview | 1,000 | `422 TEST_CONFIG_LIMIT` |
| Extra inboxes per message (across all recipients) | 10 | Excess skipped with warning (implicit owning inbox excluded) |
| Webhooks per message (across all recipients) | 20 | Excess skipped with warning |
| Rule endpoint calls per endpoint per recipient | 3 | Excess skipped with warning |

- **`requireDmarc`:** if the addressed inbox or any inbox in `to` has `requireDmarc` enabled and DMARC ≠ `PASS`, webhooks for that recipient are skipped.
- **Route + rule + subscription overlap:**
  - If a webhook is delivered to via a route or rule for a message, duplicate `message.received` / `message.junk` event subscriptions for that same webhook are suppressed.
  - If a rule calls a webhook that the route also delivers to, the rule's action(s) replace the route's bare delivery (sending the rule's custom payload if provided; up to 3 calls per recipient).
  - Forwards always deliver at most once per message per endpoint.
- **Versioning:** Routing configs are versioned (`ETag` / `If-Match`). `GET /v1/routing?format=config` exports portable `inbox:<key>`, `webhook:<key>`, `forward:<name>` references ready for `PUT /v1/routing` (`applyRouting`, supports `?dryRun=true`). Version history is kept for **1 year**.

## Catch-all

Set per receiving domain with `updateInboundDomain` (`catchAll`) or on the domain's page under **Domains**:

| Value | Behavior |
| --- | --- |
| `store` | Stored **30 days** without an inbox (readable by message ID; pruned after 30 days). |
| `create_address` | Creates a new auto-created address for each unknown recipient. |

An explicit `*@host` route takes precedence over the domain's `catchAll`.

## API reference

### Endpoints (`/v1/endpoints` & `/v1/inbound/endpoints`)

| Method & path | `operationId` | Purpose |
| --- | --- | --- |
| `GET /v1/endpoints` | `listEndpoints` | List named endpoints (`type`, `cursor`, `limit` ≤ 200, default 100) |
| `GET /v1/inbound/endpoints` | `listInboundEndpoints` | List all endpoints, named or unnamed (`addressId`, `cursor`, `limit` ≤ 100, default 50) |
| `GET /v1/endpoints/{name}` | `getEndpoint` | Read one named endpoint, its status and `nextStep` |
| `POST /v1/endpoints` | `createEndpoint` | Create a named `slack`, `discord`, `webhook` or `forward` endpoint |
| `PATCH /v1/endpoints/{name}` | `updateEndpoint` | Rename, switch `slack`↔`discord`, replace URL/headers, pause/resume, set policy |
| `DELETE /v1/endpoints/{name}` | `deleteEndpoint` | Delete an unused named endpoint (`409 ENDPOINT_IN_USE` if referenced) |
| `POST /v1/endpoints/{name}/verification` | `sendEndpointVerification` | Resend a forward confirmation email (`202`) |
| `POST /v1/endpoints/{name}/test` | `testEndpoint` | Synchronous test post (Slack, Discord, webhook; 10/hr cap) |
| `GET /v1/endpoints/{name}/reply-forwarding` | `getEndpointReplyForwarding` | Read a forward's reply forwarding status and test failure |
| `PUT /v1/endpoints/{name}/reply-forwarding` | `setEndpointReplyForwarding` | Enable (sends test email) or disable reply forwarding |

### Inbound webhooks (`/v1/inbound/webhooks`)

| Method & path | `operationId` | Purpose |
| --- | --- | --- |
| `GET /v1/inbound/webhooks` | `listInboundWebhooks` | List webhooks (`cursor`, `limit`, `addressId`, `eventType`) |
| `GET /v1/inbound/webhooks/{id}` | `getInboundWebhook` | Read one webhook |
| `POST /v1/inbound/webhooks` | `createInboundWebhook` | Create a subscribed or route-only webhook (returns `secret` once) |
| `PATCH /v1/inbound/webhooks/{id}` | `updateInboundWebhook` | Update webhook fields (rotates secret on `inbound` URL/format switch) |
| `DELETE /v1/inbound/webhooks/{id}` | `deleteInboundWebhook` | Delete a webhook (`?detach=true` removes it from routes in one version) |
| `POST /v1/inbound/webhooks/{id}/test` | `testInboundWebhook` | Send a synthetic `message.received` (`format`, `overrideUrl`) |
| `POST /v1/inbound/webhooks/{id}/rotate-secret` | `rotateInboundWebhookSecret` | Rotate signing secret (returns new `secret` once) |
| `GET /v1/inbound/webhooks/{id}/deliveries` | `listInboundWebhookDeliveries` | List deliveries (30-day history) |
| `POST /v1/inbound/webhooks/{id}/deliveries/{deliveryId}/retry` | `retryInboundWebhookDelivery` | Retry a failed delivery (`202`) |
| `POST /v1/inbound/messages/{messageId}/redeliver` | `redeliverInboundMessage` | Redeliver routed copies of a message |

### Routing (`/v1/routing`)

| Method & path | `operationId` | Purpose |
| --- | --- | --- |
| `GET /v1/routing` | `getRouting` | Read full routing config and version (`?format=config` for portable keys) |
| `PUT /v1/routing` | `applyRouting` | Declaratively replace all routes (requires `If-Match`; `?dryRun=true` diffs) |
| `GET /v1/routing/routes` | `listRoutes` | Paginate routes (`cursor`, `limit` ≤ 100, default 50) |
| `POST /v1/routing/routes` | `createRoute` | Create a route |
| `GET /v1/routing/routes/{id}` | `getRoute` | Read a route by ID or `key` |
| `PATCH /v1/routing/routes/{id}` | `updateRoute` | Update a route |
| `DELETE /v1/routing/routes/{id}` | `deleteRoute` | Delete a route |
| `POST /v1/routing/test` | `testRouting` | Dry-run routing against addresses or preview config |
| `GET /v1/routing/audit` | `getRoutingAudit` | Read routing change audit log |
| `GET /v1/routing/versions` | `listRoutingVersions` | List routing versions (1-year retention) |
| `GET /v1/routing/versions/{v}` | `getRoutingVersion` | Read a specific routing version |
| `POST /v1/routing/versions/{v}/restore` | `restoreRoutingVersion` | Restore a prior routing version |

## Examples

```sh
# Create a named route-only webhook endpoint (prints signing secret once)
curl -X POST "https://nightmail.dev/v1/endpoints" \
  -H "Authorization: Bearer $NIGHTMAIL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"type":"webhook","name":"crm","url":"https://app.example.com/hooks/mail","timeoutSeconds":10,"retryAttempts":5}'

# Create a forward endpoint (auto-preverifies if on your own verified domain)
curl -X POST "https://nightmail.dev/v1/endpoints" \
  -H "Authorization: Bearer $NIGHTMAIL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"type":"forward","name":"team","address":"ops@partner.example","preverify":"auto"}'

# Route support@reply.example.com to both its inbox and the webhook + forward
curl -X POST "https://nightmail.dev/v1/routing/routes" \
  -H "Authorization: Bearer $NIGHTMAIL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"match":"support@reply.example.com","to":["inbox:support","webhook:crm","forward:team"]}'
```

```ts
import { createEndpoint, createRoute } from '@nightmail/sdk'
import { createClient } from '@nightmail/sdk/client'

const client = createClient({
  baseUrl: 'https://nightmail.dev',
  auth: () => process.env.NIGHTMAIL_API_KEY,
})

const { data: hook } = await createEndpoint({
  client,
  body: { type: 'webhook', name: 'crm', url: 'https://app.example.com/hooks/mail' },
})
// Store hook.secret securely; it is only returned once.

await createRoute({
  client,
  body: { match: 'support@reply.example.com', to: ['inbox:support', 'webhook:crm'] },
})
```
