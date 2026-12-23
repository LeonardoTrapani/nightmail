# Send from the built-in domain

Every Hosted workspace starts with its own subdomain (for example `acme-k7.nightmail.email`). It requires no DNS setup, sends immediately until the workspace verifies a domain of its own, receives at every address, and cannot be edited or deleted (`409 BUILTIN_DOMAIN`).

## Inspecting your built-in domain

- **`GET /v1/me` (`connection.builtinDomain`):** returns the domain record plus:
  - `sending`: status (`"closed"` once the workspace has verified at least one own domain; `"off"` if disabled)
  - `scope`: `"members"` or `"anyone"`
  - `perDay`, `perMinute`: recipient caps
  - `repliesToSenders`: `true` when present (single-reply exception enabled under `members` scope)
- **`GET /v1/domains/{id}` / `GET /v1/domains` (`listDomains`):** marks the built-in domain with `builtIn: true` and includes `limits`: `{ scope, perDay, perMinute, unsupported, summary }`.

## Scopes and rate caps

Caps are controlled by the installation's `NIGHTMAIL_BUILTIN_SEND_SCOPE`:

| `scope` | Who may receive mail | Rolling 24-hour cap | Per-minute cap |
| --- | --- | ---: | ---: |
| `members` (Hosted default) | Workspace members' own **verified** sign-in addresses only | `10` recipients | `3` recipients |
| `anyone` | Any eligible recipient | `100` recipients | `10` recipients |

All sends from a built-in domain are content-screened like a new sender's mail.

## Unsupported fields (`BUILTIN_UNSUPPORTED`)

Built-in domains send only plain, immediate transactional mail. If a request uses one or more blocked features, the API refuses **once** with `422 BUILTIN_DOMAIN_UNSUPPORTED` and lists every violation in `error.details[0].unsupported` (in the order below):

| Key | Blocked usage |
| --- | --- |
| `from` | Sending from a **subdomain** of the built-in domain (e.g. `x@news.acme-k7.nightmail.email`). Any local part at the built-in domain itself (`support@acme-k7.nightmail.email`) is allowed. |
| `replyTo` | A `Reply-To` address at any domain other than the `From` address's domain. |
| `headers` | Any custom header. |
| `attachments` | Any attachment. |
| `template` | Any stored template. |
| `scheduledAt` | Scheduling a send for later. |
| `kind` | `kind: "marketing"`. |
| `campaign` | Sending a campaign from the built-in domain. |

**Forwarding:** a built-in domain cannot forward mail (`422 BUILTIN_DOMAIN_UNSUPPORTED`) because it has no link host for the stop link every forwarded message carries.

## Receiving and default inbox

- Every local part at the built-in domain receives mail.
- Mail sent to an address without its own inbox or route is delivered by catch-all to the default inbox, `hello@<builtin-domain>`.
- **Parent apex (platform workspace only):** the built-in parent domain itself accepts only `abuse@`, `postmaster@`, `dmarc@`, and `tls-reports@`. Mail to any other address at the parent apex is dropped.

## Replies to outside senders (`repliesToSenders`)

Replies sent with `POST /v1/inbound/threads/{threadId}/reply` ([`replyToInboundThread`](/docs/api/replyToInboundThread)) follow the same rules and caps as direct sends. Under `scope: "members"`, replying to an outside address fails with `422 BUILTIN_DOMAIN_RECIPIENT` **unless** `connection.builtinDomain.repliesToSenders` is `true` and **all** of the following hold (single-message, non-batch reply only):

1. Exactly **one** recipient (no extra `to`, `cc`, or `bcc`), matching the `From` address of the inbound message being answered.
2. The inbound message was received at this inbox (`direction: "inbound"`) and addressed to this built-in domain (in `To` or `Cc`).
3. The sender passed inbound authentication (`DMARC`, or aligned `SPF` or `DKIM`) and is not labeled `unverified`.
4. The inbound message's `Reply-To` (if any) stays on the sender's own domain.
5. The message is not automated, spam, or from a `no-reply` sender.
6. The sender is not at another built-in domain or at a Nightmail platform domain — **except** Nightmail's own support addresses (when support replies are enabled).
7. The recipient is not suppressed in this workspace.
8. This inbound message has not already been answered once from the built-in domain.
9. Daily reply allowances have not been reached: per-workspace, per-recipient across all workspaces, or (for support) the global daily support allowance.

When a reply fails the exception, `error.details[0].reply` returns a plain-English explanation of which condition failed (numeric cap values are omitted). Request logs record the corresponding reason code: `replies_off`, `extra_recipient`, `not_received`, `not_sender`, `reply_to_elsewhere`, `own_address`, `automated`, `unverified`, `not_addressed`, `suppressed`, `already_answered`, `daily_cap`, `recipient_cap`, or `support_cap`.

## Switching to your own domain

1. Add a domain with `POST /v1/domains` (`{"name":"yourdomain.com"}`) or **Domains → Add domain**.
2. Publish the returned DNS records and wait for verification.
3. Once a domain of your own reaches `verified` (even if it later transitions to `lost`), the built-in domain **permanently stops sending** and keeps receiving.
4. Any subsequent send from the built-in domain fails with `409 OWN_DOMAIN_VERIFIED`. Update `From` to `error.details[0].suggestedFrom` (the same local part at your verified domain).

## Error codes

| Status | Code | Retryable | Details payload |
| --- | --- | --- | --- |
| `422` | `BUILTIN_DOMAIN_RECIPIENT` | No | `details[]`: `{ index?, notMembers, sendsTo: "workspaceMembers", nextStep: { operationId: "createDomain", method: "POST", path: "/v1/domains" }, reply? }` |
| `422` | `BUILTIN_DOMAIN_UNSUPPORTED` | No | `details[0]`: `{ unsupported: BuiltinUnsupported[] }` |
| `429` | `BUILTIN_DOMAIN_LIMIT` | Yes | Top-level `error.resetAt` (ISO-8601 timestamp when window resets) |
| `409` | `OWN_DOMAIN_VERIFIED` | No | `details[]`: `{ index?, from, suggestedFrom, verifiedDomains }` |
| `409` | `BUILTIN_DOMAIN` | No | Attempted to edit or delete the built-in domain |
| `503` | `BUILTIN_DOMAIN_SETTING_UP` | Yes | Initial provisioning still in progress; retry after a few seconds |
| `503` | `BUILTIN_DOMAIN_SES_FAILED` | Yes | SES setup failed; retried automatically |
| `409` | `BUILTIN_DOMAIN_UNAVAILABLE` | Yes | Provisioning stalled or sending temporarily unavailable |
| `403` | `BUILTIN_DOMAIN_REVOKED` | No | Turned off for abuse (label is never re-issued); verify your own domain |
