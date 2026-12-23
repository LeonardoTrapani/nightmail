# Support chat protocol (v1)

The contract between the dashboard's Help panel and the support Worker (`support.nightmail.dev`, dev `support.dev.nightmail.dev`). The panel never talks to the model or to Nightmail's support routes: it talks to one conversation over one WebSocket, and the Worker does the rest.

Everything here is JSON. Unknown fields must be ignored and unknown `type`s skipped, so the server can add fields and message types without breaking an older panel. A breaking change bumps `v`.

| Stage | Support origin | Dashboard origin allowed |
| --- | --- | --- |
| production | `https://support.nightmail.dev` | `https://nightmail.dev` |
| dev | `https://support.dev.nightmail.dev` | `https://dev.nightmail.dev` (and `http://localhost:5173` when the Worker runs locally) |

## 1. Opening a conversation

```
panel ── POST /v1/contact-support (dashboard session) ──▶ nightmail.dev           → { token }        (handoff JWS, 10 min)
panel ── POST /chat/start { handoff } ─────────────────▶ support.nightmail.dev   → { conversationId, chatToken, socketUrl, expiresAt }
panel ══ WebSocket socketUrl ══════════════════════════▶ support.nightmail.dev   (this protocol)
```

1. **Handoff.** `POST https://nightmail.dev/v1/contact-support` with the signed-in session (any role), as today: `{ kind: "support", page, requestIds, shareContent }`. Leave `message` empty: the panel opens with its own line (§3). A non-empty `message` (an API client's) becomes the conversation's first message. Read `token` from the response (the support URL's `#handoff=` fragment carries the same value).
2. **Start.** `POST {support}/chat/start`, `content-type: application/json`, body `{ "handoff": "<token>" }`. CORS allows the dashboard origin only; no cookies.

   | Status | Body | Meaning |
   | --- | --- | --- |
   | `200` | `{ conversationId, chatToken, socketUrl, expiresAt }` | `socketUrl` already carries the token. `expiresAt` is ISO 8601 (15 minutes; renew with `/chat/resume`). |
   | `400` | `{ error: { code: "INVALID_REQUEST" } }` | No handoff in the body |
   | `401` | `{ error: { code: "HANDOFF_INVALID" } }` | Bad signature, wrong audience or expired: get a fresh handoff and retry once |
   | `409` | `{ error: { code: "HANDOFF_USED" } }` | This handoff already opened a conversation: get a fresh one |
   | `429` | `{ error: { code: "RATE_LIMITED", retryAfter } }` | Too many conversations today (10 per person), or 10 still open |

3. **Connect.** `new WebSocket(socketUrl)`, i.e. `wss://support.nightmail.dev/c/<conversationId>?token=<chatToken>`. The Worker checks the token (bound to this conversation and this person) and the `Origin`, and before anything is sent the conversation checks that it is still open and still has the access it last ran with (a lost workspace, a lower role or lost content access ends it). A refused upgrade is a plain `401`/`403`/`404`/`503` with no body; get a fresh handoff and call `/chat/resume`.

Keep `conversationId`, `socketUrl` and `expiresAt` in `sessionStorage`, keyed by the signed-in user and the workspace; an account change or sign-out in the tab ends the panel's conversation and forgets cached tab state. The server is the source of truth: on open without a cached socket, the panel asks `GET /v1/support-conversations/current` for that user and workspace's open chat conversation and resumes it via `/chat/resume`, only creating a new one (with `POST /chat/start { handoff, resume: true }`) when none exists and the person writes or attaches something. Switching workspace switches to that workspace's own continuous conversation (the handoff's workspace is the conversation's scope).

## 2. Resuming

`POST {support}/chat/resume` with `{ "conversationId", "handoff" }` returns the same shape as `/chat/start`: a new chat token, nothing else. Account access never expires mid-conversation (Nightmail reads it from the conversation on every request), so there is nothing to renew. Use it when:

A chat Nightmail opened from a message the dashboard filed (the chat couldn't take it) resumes the same way, by its ID: the Worker adopts it for that person on the first resume. Its `history` then includes every filed message, as the customer's, and nothing answers them until staff do (the agent is paused for the ticket). A message filed into a chat the Worker already holds shows in `history` from the next resume or connection.

- the chat token expired (connect refused, or `expiresAt` passed);
- the dashboard was opened with `?support=<conversationId>` for a chat conversation.

An email conversation continues by email, never in the panel: `/chat/resume` answers `409 { error: { code: "EMAIL_CONVERSATION" } }`, and the panel starts a conversation of its own with `/chat/start`. An email support couldn't verify carries a link to the dashboard's `/support/continue/<conversationId>/<messageId>`, where the person sees which email it is (its subject and when it arrived, from Nightmail's `GET /v1/support-conversations/{id}/claim`) and confirms that one email signed in (`POST` the same path); that page talks to Nightmail only, never to this protocol, and the answer goes by email.

The handoff's user must be the conversation's user (`403 { error: { code: "NOT_YOUR_CONVERSATION" } }` otherwise; a conversation with no user is nobody's). `404 { error: { code: "CONVERSATION_NOT_FOUND" } }` means it ended, or its access shrank: start a new one. `503 SUPPORT_UNAVAILABLE`: Nightmail couldn't confirm its access just now; try again.

## 3. Message flow at a glance

```
panel  : "Hey, what's up? How can we help?"  (its own fixed opening line, shown the moment it opens; no model call)
server → hello                      (always first, on every connect)
server → history                    (on reconnect; empty on a new conversation)
client → user.message               (the panel takes it at once and sends it after history; §5)
server → message.start  kind=reply
server → tool.start / tool.end …    (zero or more)
server → consent.request            (optional)
server → action.request             (optional)
server → ticket.filed               (optional)
server → text.delta                 (repeated: the answer as it is written, through the output gate)
server → message.end
```

Every server message has `v: 1`, a `type` and a `seq`: a per-conversation counter that only increases. After a reconnect, `history` replaces what the panel shows and the stream continues from there.

## 4. Server → panel

### 4.1 Session

```jsonc
{ "v": 1, "type": "hello", "seq": 0,
  "conversationId": "conv_7m2k…",
  "channel": "chat",                               // or "email" (view only: §2)
  "status": "open",                                // "open" | "ticketed" | "closed"
  "agent": { "name": "Nightmail support", "ai": true }, // show "AI support agent" in the header
  "customer": { "firstName": "Ada" },
  "workspace": { "id": "ws_…", "name": "Acme Prod" },
  "contentAccess": false,                          // true once the person allowed content (§4.3)
  "busy": false }                                  // true while a turn is running (a reconnect mid-answer)

{ "v": 1, "type": "history", "seq": 1,
  "messages": [
    { "id": "msg_…", "role": "assistant", "kind": "first", "text": "Hi Ada, …", "at": "2026-11-12T10:00:00Z" },
    { "id": "msg_…", "role": "user", "text": "Why did …", "at": "…" },
    { "id": "msg_…", "role": "assistant", "kind": "reply", "text": "…", "at": "…",
      "tools": [{ "id": "call_…", "label": "Checked your Gmail bounces", "ok": true }] }
  ],
  "pending": { "consent": null, "ticket": null, "actions": [] } } // re-show an open consent card, a filed ticket, open proposals (§4.4)

{ "v": 1, "type": "status", "seq": 9, "busy": true }   // a turn started (false when it ended)
```

### 4.2 An answer

```jsonc
{ "v": 1, "type": "message.start", "seq": 2, "messageId": "msg_…", "kind": "first" }  // "first" | "reply" | "notice" | "staff"
{ "v": 1, "type": "text.delta",    "seq": 7, "messageId": "msg_…", "delta": "Hi Ada, I see you sent …" }  // the next words of the answer
{ "v": 1, "type": "message.end",   "seq": 8, "messageId": "msg_…",
  "text": "Hi Ada, I see you sent …",  // the final text: replace any text shown with this
  "redacted": false }                  // true when the output gate replaced it (§6)
```

The server sends the answer as the model writes it, a word behind, in `text.delta` messages: append them as they arrive. Each has passed the output gate (§6) before it is sent. `message.end` carries the whole checked answer: when it differs from what the deltas made (the gate held the rest, the model declined, the turn was stopped), it replaces them.

- The server writes no greeting: the panel opens every conversation with its own fixed line, "Hey, what's up? How can we help?", and the customer writes first. Nothing else arrives unasked: a renewal (`/chat/resume`) adds no message, only allowing content access does ("Content access allowed for this conversation."). `kind: "first"` appears only in the history of conversations opened before Nov 16, 2026, when the agent wrote a greeting.
- `kind: "notice"` is a short line from the harness, not the model (for example "Account access renewed"). Render it smaller.
- `kind: "staff"` is a reply someone on the team wrote in the staff inbox, with their name as `author`; it arrives whole (`message.start` then `message.end`, no deltas) and never takes the place of an answer under way. In `history` it is `role: "staff"` with `author`. While staff are handling the conversation the agent doesn't answer: a message gets one `notice` ("Someone from the Nightmail team is handling this conversation and will reply here.") and no `status` or answer until they hand back.
- Text is **Markdown, restricted**: paragraphs, `**bold**`, `` `code` ``, fenced code, numbered and bulleted lists, links. Render links only to `https://nightmail.dev`, `https://dev.nightmail.dev`, `https://support.nightmail.dev`, `https://support.dev.nightmail.dev` and `https://github.com/anomalyco/nightmail`; show any other URL as plain text. Never render images or raw HTML.
- Always use `message.end.text` as the stored text. When `redacted` is true, it is a replacement such as "I've sent this to the team to check". When the model declines to answer, the text is a fixed, polite decline (`redacted: false`), never an error or a partial answer.

### 4.3 Tool activity, consent and tickets

```jsonc
{ "v": 1, "type": "tool.start", "seq": 4, "messageId": "msg_…", "toolCallId": "call_…",
  "tool": "bounce_reasons", "label": "Checking your Gmail bounces…" }
{ "v": 1, "type": "tool.end", "seq": 5, "toolCallId": "call_…",
  "ok": true, "label": "Checked your Gmail bounces" }   // ok:false → "Couldn't check …"; keep going
```

While an answer is being worked on, the panel shows one status line in the message: the running step's `label` ("Checking your domain’s DNS…"), "Working on it…" before the first step and between steps, and the answer's text in its place once it arrives (all at once, after the output gate). Labels are fixed text written for people, never arguments or IDs; `tool` is for tests and analytics only. The panel never sees tool arguments or results.

```jsonc
{ "v": 1, "type": "consent.request", "seq": 6, "requestId": "cns_…",
  "workspace": { "id": "ws_…", "name": "Acme Prod" },
  "why": "To check why the screen rejected your Nov 3 promo, I need to read its HTML." }
{ "v": 1, "type": "consent.resolved", "seq": 7, "requestId": "cns_…", "decision": "allow" }  // or "deny"
```

Render a card: "Let support read emails in **Acme Prod**?" with the `why` and two buttons, **Allow for this chat** and **Not now**.

- **Allow for this chat:** call `POST /v1/support-conversations/{conversationId}/content-access` on Nightmail (the dashboard session), then send `consent.respond` with `decision: "allow"` (§5), even if that call failed. Nightmail decides: the Worker allows content only when the conversation's scope says the person allowed it in the card's workspace.
- **Not now:** send `consent.respond` with `decision: "deny"`.

The agent finishes its current answer by saying it has asked, and continues on its own once the person decides: after `consent.resolved` a new `message.start` follows. A card whose request was resolved elsewhere (another tab) closes.

```jsonc
{ "v": 1, "type": "ticket.filed", "seq": 10, "ticketId": "tkt_…",
  "ticketType": "billing",         // billing | bug | deliverability | account | abuse_report | privacy | legal | feature_request | other
  "category": "refund",            // the topic within the type when there is one, else the type (kept for v1 panels)
  "replyTo": "a…@acme.com",        // masked: where the team will reply
  "expect": "usually within one business day" }
```

Show a small card: "Passed to the Nightmail team as **tkt_…**. Someone will reply by email to a…@acme.com, usually within one business day." After a ticket the conversation stays open: the person can keep asking, and the agent keeps answering what it can.

### 4.4 Proposed changes

```jsonc
{ "v": 1, "type": "action.request", "seq": 8, "actionId": "sac_…", "kind": "retry_webhook_delivery",
  "summary": "Retry the email.bounced delivery from Nov 21, 09:14 UTC to your sending webhook \"Order events\" at \"acme.com\", in the workspace \"Acme Prod\". It failed after 3 attempts." }
{ "v": 1, "type": "action.resolved", "seq": 9, "actionId": "sac_…" }   // decided somewhere: read it again
```

The agent can propose a few changes (retry or redeliver webhook mail, test a webhook, pause a campaign; `api/README.md` "Support actions") but never makes one. Nightmail writes each proposal's sentence from its own records and keeps it open 24 hours; only the person it is for, signed in to the dashboard, decides it.

Render a card titled by `kind` ("Retry a webhook delivery?") with **Decline** and the change's own verb (**Retry delivery**, **Send test**, **Redeliver**, **Pause campaign**), in that order. Left alone, the proposal stays open until it expires:

- **What it shows comes from Nightmail, not the frame.** Read `GET /v1/support-actions/{actionId}` with the dashboard session and show its `parts`: the `template` with each name in `labels` put in as text and set apart, never as Markdown or HTML. The buttons wait for that read. `summary` is for the transcript and screen readers.
- **The verb** or **Decline:** `POST /v1/support-actions/{actionId}/confirm` or `…/decline` with the dashboard session. Its answer is the outcome; show it on the card, then send `action.resolved` (§5), which carries no outcome. `done` for a test or retry only means it was queued: show its `delivery` (queued, delivered, or not accepted with the endpoint's HTTP status) and read again until it answers. `failed` with `SUPPORT_ACTION_OUTCOME_UNKNOWN` is not "didn't run": the test may have arrived, so say the outcome is unknown and what to check. `declined` changed nothing.
- **A read that fails** for a passing reason (a 5xx, the network) keeps both buttons, with the frame's `summary` and **Try again**; Nightmail checks the proposal again when the person decides.
- A proposal for another account, or in a workspace the person has left, answers `404`: say it isn't available to this account (and the same for any other refusal of the request itself, such as a malformed ID).

The agent ends its answer with the proposal and carries on once it is decided: on the panel's `action.resolved` it reads the outcome from Nightmail (`GET /v1/support/actions/{id}`), never from the frame, and a new `message.start` follows. The server sends `action.resolved` to every open panel of the conversation, so a card in another tab reads it again. Hints are paced: repeats within a few seconds are one read. `history.pending.actions` lists the proposals still open, as Nightmail returns them when the panel joins, to show their cards again after a reconnect. Only a chat proposes changes; email never does.

### 4.5 Errors and the end

```jsonc
{ "v": 1, "type": "error", "seq": 11, "code": "GRANT_EXPIRED", "message": "…", "retryable": true }
{ "v": 1, "type": "closed", "seq": 12, "reason": "idle" }   // "idle" | "limit" | "ended"
```

| `code` | What the panel does |
| --- | --- |
| `GRANT_EXPIRED` | No longer sent (access doesn't expire mid-conversation). An older Worker sent it: get a fresh handoff, call `/chat/resume`, reconnect. |
| `RATE_LIMITED` | Show the message; the input stays disabled until `retryAfter` (seconds) passes. |
| `TURN_FAILED` | No longer sent for a turn: a message the agent can't answer (a daily cap, the conversation's limits, the model failing) goes to the team instead, as a `ticket.filed` (when a ticket opens) and a `notice` saying so; the input stays enabled. An older Worker sent it: show the message with a **Try again** button that resends the last `user.message` with the same `clientMessageId`. |
| `BAD_MESSAGE` | A bug in the panel: log it. |
| `BUDGET_EXHAUSTED` | The conversation holds its maximum of messages: that one went to the team with its ticket, not into the transcript (20 such messages at most; past them, the message is refused and `message` says it wasn't sent). Disable the input. (A conversation past its turn or token limit stays open and passes each message to the team, as above.) |

`closed` means the conversation ended (24 hours idle, its access changed, or the person ended it). Disable the input and offer "Start a new conversation".

## 5. Panel → server

```jsonc
{ "type": "user.message", "clientMessageId": "c_…", "text": "Why are Gmail opens down?" }  // ≤ 8,000 characters
{ "type": "user.message", "clientMessageId": "c_…", "text": "This is what I see", "attachments": ["att_…"] }  // uploaded first (§5.1); text may be empty
{ "type": "consent.respond", "requestId": "cns_…", "decision": "allow" }
{ "type": "consent.respond", "requestId": "cns_…", "decision": "deny" }
{ "type": "action.resolved", "actionId": "sac_…" }   // after the person decides (§4.4): read what came of it from Nightmail
{ "type": "human.request" }                     // "Talk to a person": files a ticket (once per conversation)
{ "type": "cancel" }                            // stop the answer being written: it ends empty (message.end text ""), nothing of it is kept
{ "type": "feedback", "rating": "up" }          // or "down"; optional, once per conversation
{ "type": "end" }                               // the person closed the conversation
{ "type": "ping" }                              // server answers { "type": "pong" }; send every 30 s while open
```

- `clientMessageId` makes resends safe: the server ignores a `user.message` it has already accepted.
- `attachments` are IDs from §5.1 that no earlier message used; an unknown or reused ID gets `BAD_MESSAGE`.
- Messages sent while a turn is running are queued and answered in order.
- The panel takes messages from the moment it opens. One typed before the socket is open waits in the panel and goes out once `history` has arrived (so `history` can't overwrite it).
- The server answers `pong` to `ping`, and closes the socket with `1000` when the conversation ends. If the socket drops, reconnect with the same `socketUrl` until `expiresAt`, then renew through `/chat/resume`.

### 5.1 Screenshots

The person can attach images: PNG, JPEG or WebP, up to 5 MB each and 5 per conversation. They're uploaded over HTTP, not the socket: socket frames stay small (16 KB), and a plain request gets a size limit, a status code and its own retry.

```
POST {support}/c/<conversationId>/attachments
Authorization: Bearer <chatToken>
Content-Type: image/png | image/jpeg | image/webp
X-Filename: <URI-encoded file name, optional>
<the raw image bytes>
```

| Status | Body | Meaning |
| --- | --- | --- |
| `201` | `{ attachment: { id: "att_…", type, size, width, height, name } }` | Stored. Send its `id` in the next `user.message.attachments`. |
| `401` | `{ error: { code: "CHAT_TOKEN_INVALID" } }` | Renew through `/chat/resume` |
| `409` | `{ error: { code: "TOO_MANY_ATTACHMENTS" \| "CONVERSATION_CLOSED" } }` | 5 already, or the conversation ended |
| `413` | `{ error: { code: "ATTACHMENT_TOO_LARGE" } }` | Over 5 MB |
| `415` | `{ error: { code: "UNSUPPORTED_TYPE" } }` | Not PNG, JPEG or WebP. The bytes decide, not the header or the name. |
| `422` | `{ error: { code: "INVALID_IMAGE" } }` | A damaged file, or more than 8,000 pixels on a side |

- **What the server does:** it checks the type from the file's own bytes, and removes metadata (EXIF, XMP, text chunks, comments) before storing. The panel never gets the image back from the server, so show your own local preview.
- **In `history`:** user messages carry `attachments: [{ id, type, width, height, name }]`. After a reload, show a placeholder such as "Screenshot · name".
- **What the agent does:** it sees the images with the message and treats their content as untrusted. They attach to any ticket.
- **Email:** image attachments on support emails are handled the same way.

## 6. What the panel can rely on

- It never receives credentials, tool arguments, raw tool results, internal IDs other than the ones above, or other customers' data.
- Every assistant text it receives has passed the output gate. The server checks an answer as it is written and sends only whole words the gate has passed (`text.delta`), then the whole checked answer (`message.end`). When the gate trips, nothing more is sent and `message.end` carries the replacement, with `redacted: true`, in place of what was shown: the words before the blocked text may have reached the panel, the blocked text (a credential, harness markup, a confirm link) never does.
- One conversation, one person: a chat token for one conversation is refused on another.

## 7. Testing without a model

`support/test/fakes.ts` has the scripted model and the fake Nightmail the Worker's tests use. The model script decides its next move from the request: a reply with a tool step (`bounce_reasons`), a consent card ("look at the content"), a ticket ("refund"), a gated answer ("leak please", and "leak in pieces" over several deltas) and a refusal ("Refusal probe: none" or "partway"). A chat turn's request never offers `reply`, so its answer is its text; an email turn answers through `reply` instead. The fake Nightmail binds an email sender to an account only after a test registers one (`/__account`), and `/__claim` stands in for that person's sign-in. `bun run test` in `support/` drives the real bundle through these, so the frame sequences in §3 are exactly what the tests assert.
