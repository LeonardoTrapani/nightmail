# Verify webhook signatures

Every webhook delivery — both email-event webhooks (`/v1/webhooks`) and inbound webhooks (`/v1/inbound/webhooks`, in both native `nightmail` and `inbound` formats) — is signed following the [Standard Webhooks](https://www.standardwebhooks.com/) specification.

## Headers

| Header | Description |
| --- | --- |
| `Webhook-Id` | Unique identifier (e.g. `event_…`, `evt_ses_…`, `evt_test_…`, or `mev_…` for inbound webhooks), the same on every retry. A webhook called by a rule gets one `mwd_…` ID per call, so one email to several recipients isn't mistaken for a retry. Store processed IDs to deduplicate retries. |
| `Webhook-Timestamp` | Unix timestamp in integer **seconds** when the attempt was signed. |
| `Webhook-Signature` | Space-separated list of versioned signatures, e.g. `v1,<base64>`. Multiple signatures may appear during rotation; accept if **any** `v1` signature matches. |
| `User-Agent` | `Nightmail-Webhooks/1.0`. |
| `Nightmail-Test` | `"true"` on email-event (`/v1/webhooks`) synthetic test deliveries only (legacy `Bane-Test: true` is also sent during rename transition). Inbound webhook tests omit this header and mark tests in the payload. |

Inbound webhooks created with `format: "inbound"` also include `X-Webhook-Verification-Token`, `X-Endpoint-ID`, `X-Webhook-Event`, and `X-Webhook-Timestamp` alongside the Standard Webhooks headers above. Prefer verifying `Webhook-Signature`.

## Signing algorithm

1. **Signing secret format:** `whsec_` followed by `32` cryptographically random bytes encoded as standard Base64. Reject secrets that do not start with `whsec_` or do not decode to 32 bytes.
2. **Timestamp check:** confirm `Webhook-Timestamp` consists solely of ASCII digits (`/^\d+$/`) and is within `±300` seconds (5 minutes) of current UTC time.
3. **Signed payload:** exact UTF-8 concatenation `{Webhook-Id}.{Webhook-Timestamp}.{raw body}` using the **unparsed request bytes** (before `JSON.parse` or middleware re-serialization).
4. **MAC:** `HMAC-SHA256(key = base64_decode(secret.slice(6)), message = signed_payload)`.
5. **Comparison:** split `Webhook-Signature` on whitespace. For each entry starting with `v1,`, Base64-decode the remainder, check equal byte length (`32` bytes), and compare in constant time (`timingSafeEqual` / Web Crypto `subtle.verify`).

Any Standard Webhooks library (such as the `standardwebhooks` npm package) verifies these deliveries.

## Verification examples

### TypeScript / JS (`@nightmail/sdk/webhooks` — recommended)

Uses Web Crypto; works in Node, Bun, Deno, and Cloudflare Workers. Accepts Fetch `Headers` or Node `req.headers`, and `string` or `Uint8Array` bodies. Returns `false` on any mismatch or malformed input (never throws).

```ts
import { verifyWebhook } from '@nightmail/sdk/webhooks'

export async function POST(request: Request) {
  const body = await request.text()
  const ok = await verifyWebhook(body, request.headers, process.env.NIGHTMAIL_WEBHOOK_SECRET!, {
    toleranceSeconds: 300, // default
  })
  if (!ok) return new Response(null, { status: 401 })
  // Parse body after verification succeeds
  const event = JSON.parse(body)
  return new Response(null, { status: 204 })
}
```

### Node.js (`node:crypto`, zero dependencies)

```js
import { createHmac, timingSafeEqual } from 'node:crypto'

export function verifyNightmailWebhook(secret, headers, body) {
  const id = headers['webhook-id'], ts = headers['webhook-timestamp']
  if (!id || !ts || !/^\d+$/.test(ts) || !secret.startsWith('whsec_')) return false
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false
  const key = Buffer.from(secret.slice('whsec_'.length), 'base64')
  if (key.length !== 32) return false
  const expected = createHmac('sha256', key).update(`${id}.${ts}.${body}`).digest()
  return String(headers['webhook-signature'] ?? '').split(/\s+/).some(part => {
    const [version, signature = ''] = part.split(',')
    const given = Buffer.from(signature, 'base64')
    return version === 'v1' && given.length === expected.length && timingSafeEqual(given, expected)
  })
}
```

### Python (`hmac` + `hashlib`)

```python
import base64, hashlib, hmac, time

def verify_nightmail_webhook(secret: str, headers: dict[str, str], raw_body: bytes, tolerance: int = 300) -> bool:
    h = {k.lower(): v for k, v in headers.items()}
    wid, ts, sig = h.get("webhook-id"), h.get("webhook-timestamp"), h.get("webhook-signature", "")
    if not wid or not ts or not (ts.isascii() and ts.isdigit()) or not secret.startswith("whsec_"):
        return False
    if abs(time.time() - int(ts)) > tolerance:
        return False
    key = base64.b64decode(secret[len("whsec_"):])
    if len(key) != 32:
        return False
    expected = hmac.new(key, f"{wid}.{ts}.".encode() + raw_body, hashlib.sha256).digest()
    for part in sig.split():
        if part.startswith("v1,"):
            try:
                given = base64.b64decode(part[3:], validate=True)
            except ValueError:
                continue
            if len(given) == len(expected) and hmac.compare_digest(given, expected):
                return True
    return False
```

## Managing signing secrets

Signing secrets are encrypted at rest with AES-256-GCM and returned once when a webhook is created. Recovery and rotation rules differ between email-event and inbound webhooks:

| Capability | Email-event webhooks (`/v1/webhooks`) | Inbound webhooks (`/v1/inbound/webhooks`) |
| --- | --- | --- |
| Dashboard page | **Settings → Webhooks** | **Mail routing → Destinations** |
| Read secret back later | Yes: `GET /v1/webhooks/{id}/secret` ([`revealWebhookSecret`](/docs/api/revealWebhookSecret)), `Cache-Control: no-store`. Capped at `10` reads/min per workspace (`429 REVEAL_RATE_LIMITED`, `Retry-After: 60`). | **No** — shown once on creation or rotation only. |
| Rotate secret | `POST /v1/webhooks/{id}/rotate-secret` ([`rotateWebhookSecret`](/docs/api/rotateWebhookSecret)). Old secret stops immediately. | `POST /v1/inbound/webhooks/{id}/rotate-secret` ([`rotateInboundWebhookSecret`](/docs/api/rotateInboundWebhookSecret)). For `format: "inbound"`, also returns a new `verificationToken`. |
| Automatic rotation | Resubmitting `url` after an approval-revocation hold (`409 WEBHOOK_URL_REQUIRED`). | Changing the URL of an `inbound`-format webhook, or switching `format` to/from `inbound`. |
| MCP approvals (and keys made by one) | Cannot reveal (`403 CREDENTIAL_DELEGATION_FORBIDDEN`). Rotating ties the webhook to that approval; revoking the approval holds deliveries until a lasting credential re-submits `url`. | Cannot reveal. Can change, delete, test, or rotate **only** webhooks that approval created, and never one used by another owner's rule or route (`403 ENDPOINT_NOT_OWNED`). |
| Temporary agent tokens | Cannot reveal, rotate, create, update, or delete (`403 CREDENTIAL_DELEGATION_FORBIDDEN`). May read deliveries and test email-event webhooks. | Cannot rotate, create, update, delete, or test (`403 CREDENTIAL_DELEGATION_FORBIDDEN`). |
| Audit logging | Every creation, reveal, and rotation is recorded in the workspace audit log. | Every creation and rotation is recorded in the workspace audit log. |

## Transport, timeouts, circuit breaker, and retries

- **URLs & redirects:** public HTTPS URLs only. HTTP `3xx` redirects are **never followed** (`redirect: "manual"`) and count as terminal failures. Response bodies are discarded.
- **Timeouts:** email-event webhooks time out at `5 s`. Inbound webhooks default to `5 s`, configurable from `1–30 s` (`timeoutSeconds`).
- **Circuit breaker:** three consecutive timeouts or overloaded responses hold all deliveries to that endpoint for `30 s + timeoutSeconds` (or its `Retry-After`, up to `15 min`). Manual tests during cooldown return `503 WEBHOOK_COOLING_DOWN`.
- **Retryable outcomes:** HTTP `408`, `429`, `5xx`, or network/timeout errors. Other `3xx` and `4xx` responses fail permanently without retry.
- **Backoff schedule:** `15 s × 4^(attempt - 1)` capped at `12 h`, spread uniformly over **±25% jitter** (nominal sequence: `15 s`, `1 min`, `4 min`, `16 min`, `64 min`, `~4.3 h`, then `12 h` for remaining retries). Honors `Retry-After` (delta seconds, integer or decimal, or HTTP-date), capped at `7 days`.
- **Attempt counts:**
  - **Email-event webhooks:** `10` total attempts (`WEBHOOK_ATTEMPTS = 10`).
  - **Inbound webhooks:** `1 + retryAttempts` total attempts (`retryAttempts` is `0–10`; defaults to `9` [10 total] for native `nightmail`, `3` [4 total] for `inbound` format).
- **Manual retries:**
  - Email-event delivery: `POST /v1/webhooks/{id}/deliveries/{deliveryId}/retry` ([`retryWebhookDelivery`](/docs/api/retryWebhookDelivery)).
  - Inbound delivery (failed only): `POST /v1/inbound/webhooks/{id}/deliveries/{deliveryId}/retry` ([`retryInboundWebhookDelivery`](/docs/api/retryInboundWebhookDelivery)).
  - Inbound message redelivery: `POST /v1/inbound/messages/{messageId}/redeliver` ([`redeliverInboundMessage`](/docs/api/redeliverInboundMessage); `10 min` cooldown on already-delivered copies).
