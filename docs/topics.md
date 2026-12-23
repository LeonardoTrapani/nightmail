# Topics and unsubscribes

Topics are categories of marketing email (for example `Product updates`, `Events`, or `Newsletter`). Tagging a marketing send or campaign with a topic lets recipients unsubscribe from that topic alone while continuing to receive other marketing email.

Unsubscribing from all marketing always overrides topic choices. Transactional email never carries a topic or unsubscribe link.

## Limits and data model

- **ID prefix:** `top_`
- **Active limit:** up to `100` unarchived topics per workspace (`TOPICS_MAX = 100`). Exceeding this returns `409 TOPIC_LIMIT_REACHED`.
- **Name:** `1–100` trimmed characters. Case-insensitive unique among active (unarchived) topics (`409 TOPIC_EXISTS`). Shown on the preference page.
- **Description:** `0–300` trimmed characters (default `""`). Shown beneath the name on the preference page.
- **`subscribedByDefault`:** boolean (default `true`). Fixed when the topic is created; cannot be changed by `updateTopic`.
  - `true` (opt-out): every contact subscribed to marketing receives the topic until they explicitly opt out.
  - `false` (opt-in): only contacts who explicitly opted in receive the topic.
- **Archiving (no delete):** topics are never deleted. Setting `archived: true` hides the topic from the default list and preference page, and blocks new sends/campaigns from naming it (`422 TOPIC_NOT_FOUND`), while already-launched sends and existing unsubscribe links continue honoring its opt-outs. Setting `archived: false` restores the topic with all recorded choices intact (subject to the 100-active-topic limit).

## Eligibility matrix

| Contact state | `subscribedByDefault: true` | `subscribedByDefault: false` | Refusal / campaign behavior |
| --- | --- | --- | --- |
| Subscribed to marketing, no topic choice | Receives | Skipped | Direct send: `422 RECIPIENT_INELIGIBLE` (`reason: "topic_unsubscribed"`) |
| Subscribed to marketing, opted in | Receives | Receives | — |
| Subscribed to marketing, opted out | Skipped | Skipped | Direct send: `422 RECIPIENT_INELIGIBLE` (`reason: "topic_unsubscribed"`) |
| Unsubscribed from all marketing | Never | Never | Direct send: `reason: "unsubscribed"` |
| Suppressed (`hard_bounce`, `complaint`, `email_validation`) | Never | Never | Direct send: suppression reason |
| Deleted contact | Never | Never | Direct send: `reason: "contact_deleted"` |

- **Campaigns:** ineligible contacts are excluded from audience counts and dispatch before sending. Anyone who opts out after launch but before dispatch is skipped and logged as `suppressed`.
- **Required notices:** a campaign with `requiredNotice: true` has no unsubscribe link and cannot carry a `topicId` (`422 TOPIC_REQUIRES_MARKETING`).

## Sending with a topic

- **Dashboard:** select a topic under **Recipients** when reviewing a campaign draft (hidden for required notices).
- **Direct API:** set `topicId` on `POST /v1/emails/send` ([`sendEmail`](/docs/api/sendEmail)) or on individual items in `POST /v1/emails/batch` ([`sendEmailBatch`](/docs/api/sendEmailBatch)) with `kind: "marketing"`. Passing `topicId` on a transactional send returns `422 TOPIC_REQUIRES_MARKETING`.
- **Campaign draft:** set `topicId` on the campaign draft. Passing an unknown or archived topic ID returns `422 TOPIC_NOT_FOUND`.

## Unsubscribe links and preference page

Each marketing email receives a unique token (`^u_[a-f0-9]{64}$`) served on the mail's link host at `/unsubscribe/{token}` with `Cache-Control: no-store, max-age=0`, `Referrer-Policy: no-referrer`, and `X-Robots-Tag: noindex, nofollow`.

- **`GET /unsubscribe/{token}` (`unsubscribeByLink`):** read-only — never changes consent (safe against link scanners and security gateways). If the workspace has topics (or the link belongs to a topic), renders the **Email preferences** HTML page (no login, no JS, shows only this address's topics). Without topics, renders a plain unsubscribe confirmation form. Invalid tokens return `404` (HTML for browsers sending `Accept: text/html`, JSON otherwise).
- **`POST /unsubscribe/{token}` (`unsubscribeOneClick`):**
  - **RFC 8058 one-click** (no `preferences` or `confirm` form fields): source `rfc8058-post`. Opts out of the token's `topicId` alone, or all marketing when untagged. Never redirects (`200`, per RFC 8058 §3.1).
  - **Footer confirmation (`confirm=footer`):** source `footer-confirm`. Records the opt-out for the token's topic (or all marketing). If the campaign configured `unsubscribePageUrl`, responds `303 See Other` redirecting to `unsubscribePageUrl` with a single `unsubscribe_token=<token>` query parameter (any pre-existing `unsubscribe_token` parameter is stripped; other query params and fragments are preserved).
  - **Preference page save (`preferences=save`):** opt-out only. Records opt-outs for `shown` topics left unchecked in `topic`. Attempting to turn a previously opted-out or unjoined opt-in topic *on* is ignored and writes nothing. Rate-limited to `10` saves per minute per token link (`429`, `Retry-After: 60`). Global/one-click opt-outs are never rate-limited.
  - **Unsubscribe from all (`preferences=all`):** source `preferences`. Sets `marketingConsent` to `unsubscribed`.
- **Custom unsubscribe pages:** a campaign's own unsubscribe page can POST the received `unsubscribe_token` back to `/unsubscribe/{token}` to record the topic opt-out.
- **Re-subscribing:** recipients cannot re-enable an opted-out or unjoined opt-in topic from the preference page. Record renewed consent via the dashboard or `updateContactConsent`.

## API reference

| Operation | Method & path | Scope / notes |
| --- | --- | --- |
| [`listTopics`](/docs/api/listTopics) | `GET /v1/topics` | Oldest first. Query: `archived=true\|false` (default `false`), `counts=true\|false` (default `false`), `cursor`, `limit`. With `counts=true`, adds `counts: { optedIn, optedOut }` (includes deleted contacts' recorded choices); returns `null` if the 1,000 ms count query times out. |
| [`createTopic`](/docs/api/createTopic) | `POST /v1/topics` | Requires `manage`. Body: `{ name, description?, subscribedByDefault? }`. |
| [`updateTopic`](/docs/api/updateTopic) | `PATCH /v1/topics/{id}` | Requires `manage`. Body: `{ name?, description?, archived? }`. Cannot change `subscribedByDefault`. |
| [`getContact`](/docs/api/getContact) | `GET /v1/contacts/{id}` | Returns `topics: ContactTopic[]` for every active topic: `{ topicId, name, subscribed, chosen, updatedAt }`. `chosen: false` means `subscribed` reflects `subscribedByDefault`. |
| [`updateContactConsent`](/docs/api/updateContactConsent) | `POST /v1/contacts/{id}/consent` | Body: `{ status: "subscribed" \| "unsubscribed", topicId?, source?, policyVersion?, evidence?, occurredAt?, confirmResubscribe? }`. Setting `status: "subscribed"` for a topic the contact previously opted out of (`chosen: true, subscribed: false`) returns `409 RESUBSCRIBE_CONFIRMATION_REQUIRED` unless `confirmResubscribe: true`. Does not lift delivery suppressions or change global `marketingConsent`. |

## Webhook event: `contact.subscription_changed`

Emitted (and logged in consent audit) whenever a topic choice changes whether sends reach the contact:

```json
{
  "id": "cns_…",
  "type": "contact.subscription_changed",
  "createdAt": "2026-12-05T09:14:03.123+00:00",
  "workspaceId": "ws_…",
  "region": null,
  "data": {
    "contactId": "con_…",
    "status": "unsubscribed",
    "source": "rfc8058-post",
    "topicId": "top_…"
  }
}
```

Global marketing consent changes emit the same event type without `topicId`.

## Error codes

| Status | Code | Cause |
| --- | --- | --- |
| `409` | `TOPIC_LIMIT_REACHED` | Workspace already has `100` active (unarchived) topics (on create or restore). |
| `409` | `TOPIC_EXISTS` | Another active topic has the same name (case-insensitive). |
| `409` | `RESUBSCRIBE_CONFIRMATION_REQUIRED` | Re-subscribing a contact who previously opted out without `confirmResubscribe: true`. |
| `422` | `TOPIC_NOT_FOUND` | Topic ID does not exist in this workspace or is archived. |
| `422` | `TOPIC_REQUIRES_MARKETING` | `topicId` passed on a transactional send or a `requiredNotice: true` campaign. |
| `422` | `RECIPIENT_INELIGIBLE` | Recipient opted out of the topic or never opted in (`reason: "topic_unsubscribed"`). |
