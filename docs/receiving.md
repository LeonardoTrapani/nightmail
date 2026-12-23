# Receiving

Receiving is where mail that arrives at your domains is received, processed and delivered. Every screen uses one model, in that order:

- an **address** is where mail is received (the API's **routes**: addresses, wildcards, catch-alls and agent inboxes);
- a **rule** is where it is processed;
- a **destination** is where it is delivered (the API's **endpoints**: an inbox, Slack, Discord, a webhook or a forward).

The API keeps its names (`routes`, `endpoints`, `catchAll`, `store`); the dashboard uses **Addresses**, **Rules** and **Destinations** under **Mail routing** (URLs remain under `/receiving`).

![Receiving: the Addresses tab, each address reading left to right from the address to its rules to where its mail goes](images/receiving/routes.png)

- [Concepts](#concepts)
- [Receiving host and setup](#receiving-host-and-setup)
- [Kinds of address](#kinds-of-address)
- [What happens to mail](#what-happens-to-mail)
- [New address and where its mail goes](#new-address-and-where-its-mail-goes)
- [The flow panel](#the-flow-panel)
- [An address's page](#an-addresss-page)
- [Catch-all](#catch-all)
- [Test and Try it](#test-and-try-it)
- [Where everything is](#where-everything-is)
- [Privacy when replying from a forwarded address](#privacy-when-replying-from-a-forwarded-address)
- [Storage and encryption](#storage-and-encryption)
- [API, SDK and MCP](#api-sdk-and-mcp)

## Concepts

| | What it is | Example |
|---|---|---|
| **Addresses** (routes) | Every address that receives mail, and where its mail goes. | `support@acme.com → triage → Inbox, Slack support` |
| **Rules** | Short scripts that run on an address's mail: label it, filter it, or send it on. | If the subject mentions a refund, label it and post it to Slack. |
| **Destinations** (endpoints) | Places mail can be delivered: Slack, Discord, a webhook or a forward. A rule calls one by name; an address can deliver to a webhook or a forward, and a webhook can also subscribe to events. | `endpoints.support({ text: email.subject })` |

Rules are described in full in [/docs/rules.md](/docs/rules.md), destinations and routing in [/docs/endpoints.md](/docs/endpoints.md), and agent inboxes in [/docs/inboxes.md](/docs/inboxes.md). A destination is listed by its name, its type and where it points (`crm · Webhook · ••••/crm`), never by the call a rule makes; a webhook subscribed to received mail is used by *All new mail*.

## Receiving host and setup

- **Subdomain (default):** Hosted Nightmail suggests a free subdomain, usually `reply.yourdomain.com`, so existing mailboxes on `yourdomain.com` keep working untouched.
- **Root domain:** moves all mail for `yourdomain.com` to Nightmail. Only used when its MX already points here or when you explicitly pick it on the domain's page in **Domains**.

To set up receiving: publish the domain's **Receiving** MX record in **Domains**, create an address in **Mail routing → New address**, send a test email, and read it on the address's **Mail** tab.

Replies from the Hosted **built-in domain** reach verified workspace members only — or one reply to an authenticated, non-automated sender when `connection.builtinDomain.repliesToSenders` is `true` (see [/docs/built-in-domain.md](/docs/built-in-domain.md)). Add your own domain to reply to anyone else.

## Kinds of address

The Addresses tab lists every kind in one table and filters by kind (one row of filters at every width, scrolling sideways on a phone; a kind with nothing in it is left out). Each row is one line: **Address | Rules | Destinations | Last mail** (Rules leaves the table while the flow panel sits beside it, since the panel says them). Rules are their plain sentences (the first, and how many more); an address without one offers **Add a rule**, on a phone too.

| Filter | What it shows | Example |
|---|---|---|
| All | Every address that receives mail, and where its mail goes. | `support@acme.com → triage → Inbox, Slack support` |
| Exact | Each keeps its own mail, on its page; it can send its mail elsewhere instead. | `support@acme.com` |
| Wildcards | A wildcard (the API's pattern) catches many addresses with `*`. | `reply+*@acme.com` catches `reply+4821@acme.com` |
| Catch-alls | What happens to mail for an address that doesn't exist. | `*@acme.com` |
| Agent inboxes | Expiring addresses that agents and tests create and read over the API or MCP. | |
| Auto-created | Addresses a catch-all created for new recipients. | |

Under each address, a few words say what the row is: *No inbox of its own* (a route for an address without an inbox), *Wildcard*, *Catch-all*, *Agent inbox* or *Created by the catch-all*.

An address that has no rule yet says so in its row (**No rule · add**), so what an address could do is always visible next to what it does.

## What happens to mail

**Destinations** lists where an address's mail ends up: routing first, then what its rules can send it to, marked *via a rule* (a rule may send only some mail there).

| On screen | Meaning | API (`to[].type`) |
|---|---|---|
| Inbox | The address keeps the thread. | `inbox` |
| Webhook, Slack, Discord, Forward | A destination. | `webhook`, `slack`, `discord`, `forward` |
| Stored 30 days, no inbox | Kept for 30 days and readable over the API by message ID, then pruned. | `store` |
| Dropped | Not stored. | `drop` |
| New address per recipient | The domain's catch-all creates an address for each new recipient. | `create_address` |

A route can deliver to inboxes, webhooks and forwards (`forward:<name>` or the endpoint's `con_…` ID), a forward still waiting for its recipient included: it forwards mail received from the moment they choose Allow, never mail received before, and a forward from a route sends each message whole, as a rule's call does ([/docs/endpoints.md#forward-confirmation-and-delivery](/docs/endpoints.md#forward-confirmation-and-delivery)). Slack and Discord posts are sent by a rule, which writes the message they post. A route refuses a forward its recipient has declined or stopped (`422 FORWARD_NOT_CONFIRMED`); one stopped later stays on the route and receives nothing.

The list is complete: routing targets and rule targets always show, and webhooks subscribed to an address's received mail show active ones first, then paused ones. An address with more than 50 subscribers shows the first 50 and says how many more there are, with a link to every one (the Destinations tab, filtered to that address).

## New address and where its mail goes

**New address** asks for the address (and, folded away, its lifetime and reply-as address), then where its mail goes, drawn as the flow is:

- **One destination:** picked from its inbox, another inbox, a destination (Slack, Discord, a webhook, a forward), stored with no inbox, dropped, or a new inbox, Slack, Discord, webhook or forward made right there. Slack's and Discord's fields say where their URL comes from.
- **Split it two ways:** a rule checks one thing (the subject mentions, the email mentions, the sender is, it has an attachment, or it looks like something, which the AI checks for free) and the flow forks: **If yes** to one destination, **Otherwise** to another.

Save shows the result, titled with the address, with **Test**. New address turns away an address that exists (with **Open it**), and a `*` (a catch-all or wildcard) gets a button to that route's editor. Closing it with something typed asks first.

**Edit** (the flow panel's, a row's, or an address's Where mail goes tab) opens the same builder when it can draw the address's flow: one destination, or one two-way rule (the route's other destinations, if any, shown under it as **Also** and kept), and a route that isn't paused. Anything more (several two-way rules, a paused route, a route to several places with no rule) opens the address's steps instead; with several two-way rules they say so, and each rule there (or on the Rules tab) opens the builder on that rule alone: its condition and sides, never the route. A rule another address shares is said so, and a change gives this address its own copy. New rule's **Split by words** or **Split by meaning** on an address that already splits its mail asks **Replace the existing split?** first; Cancel changes nothing.

New Slack, Discord and webhook destinations are made with the flow, in its one write (`flow.endpoints`). A new inbox (`createInboundAddress`) and a new forward (`createEndpoint`, which its recipient confirms) are made first, and a retry reuses them. A new address is one `createInboundAddress` with its `flow`: if any of it fails, nothing is created, and Save again (the same request and `Idempotency-Key`) runs it again. An address that exists is `setInboundAddressFlow` with only what changed (an unchanged Save writes nothing) and the version the builder read: when the address's flow changed meanwhile, Save says so and keeps the draft, with **Show the saved flow**; a change elsewhere in the workspace doesn't stop it.

## The flow panel

Choosing a row opens its flow, the same diagram everywhere: **Address** (the address, and what else it catches: aliases, wildcards, or the catch-all) → **Rules** (each rule as a sentence: a ready-made rule in its own words, a script as *Custom code rule*) → **Destinations** (each destination with its health: Ready, Awaiting recipient, Paused, Declined). From 1180 px it sits beside the list and shows the first row until another is chosen; below that it opens over the page, a full-height sheet on a phone.

| Action | What it does |
|---|---|
| **Test** | Sends a sample email (a refund request unless changed under *Sample*, where it can carry an attachment) through the saved rules with the dry run (`testRules`). It shows what the dry run reports: the rules that acted, ticked, and where the mail went. Nothing is sent or saved, and the AI isn't asked: when a rule reads an AI decision, nothing is ticked for it and Destinations says "Decided by AI when real mail arrives", unless *Sample* → **The AI says** picks Yes or No for the test (sent as `scores` keyed by each decision's question, which the overview lists as `questions`): Yes takes **If yes**, No the other side. |
| **Edit** | Opens the builder, or the address's steps when the builder can't draw its flow; a wildcard or catch-all opens "Where should this mail go?", which saves with the version it read (`If-Match`): a change made meanwhile to that route is said and kept, one elsewhere doesn't stop it. |
| **Mail** | The address's Mail tab. |

Typing a full address in the search opens its row. One with no row of its own shows where its mail would go (a wildcard, the catch-all, or stored), from a test, with **Create this address**.

## An address's page

An address's page has three tabs:

| Tab | What's there |
|---|---|
| **Mail** | Its conversations: search, the view picker (Inbox, Starred, Archive, Spam, Trash, All), reading, replying and New message. A message sent from another address opens on that address's page. |
| **Where mail goes** | The flow panel's diagram, with Test. **Edit** opens the builder (as above), or its steps: the rules that run, in order, in plain words (attach, detach with Undo, New rule) and where its mail is delivered (**Change**, "Where should this mail go?": Deliver to these destinations, store it or drop it). |
| **Settings** | Its domain and dates, display name, aliases and wildcards (edited here only), and Delete address (its rule attachments go with it: a two-way rule it alone ran is deleted, other rules stay unattached, and a rule shared with another address keeps running there). An alias can't have a `*`, as New address can't: `*@domain` points to the catch-all, any other `*` to Wildcards (the API refuses a new one with `INVALID_ADDRESS`). |

Switching tabs keeps the open conversation and a reply being written.

Mail is the first tab: opening an address shows its mail. On a received message, **Why it went here** ("Replayed with today's rules") replays it through today's rules (`testRules` with its message ID and its recorded AI answers) and draws the path it took. Every address's received mail together is in Logs, filtered to Received; `/receiving/inbox` opens there, and `/receiving/inbox?address=…` opens that address's Mail tab.

![An address's page](images/receiving/address.png)

## Catch-all

Catch-all: what happens to mail for an address that doesn't exist on this domain. It is set per domain on its Domains page, and the Addresses tab shows it as a Catch-alls row.

| Option | API (`catchAll`) |
|---|---|
| Stored 30 days, no inbox (pruned after 30 days) | `store` |
| Create an address | `create_address` |

An explicit `*@host` route takes precedence over the domain's catch-all. Domains show sending and receiving on one page; Receiving doesn't list domains of its own.

![A domain's page: sending status, then receiving status, its addresses and the catch-all](images/receiving/domain.png)

## Test and Try it

**Test** (the flow panel's) is described above. **Try it**, in the rule editor, runs an email through your routes and rules with the dry run (`testRules`). Pick recent mail, a sample email (when nothing has arrived yet, the sample stands in) or paste a message. Each rule's source appears with its conditions; one at a time they light up true or false, AI decision answers fill in, then the actions (`→ junk`, `→ Slack support`) and the result: which inboxes and endpoints get the mail, its labels, and whether it's junk.

![Try it: a rule's conditions evaluated true and false, the AI decision score, its actions and where the mail ends up](images/receiving/trace.png)

It runs the rule you're writing, unsaved, as if it were attached to the address the email was sent to. Each AI decision gets a slider (default 0.5) for the answer the AI would give; the AI is never asked. Nothing is sent or saved in either. With reduced motion, the whole trace shows at once.

## Where everything is

Everything is at most two clicks from **Mail routing** (URLs remain under `/receiving`).

| Task | Where |
|---|---|
| See every address and where its mail goes | Mail routing → Addresses |
| Create an address | Mail routing → New address |
| Read and answer an address's mail | Mail routing → the address → Mail |
| Read every address's mail | Logs → Received |
| Add an alias or wildcard | Mail routing → the address → Settings |
| Attach a rule or change where mail is delivered | Mail routing → the address → Where mail goes |
| Add a ready-made rule or write one | Mail routing → Rules → New rule |
| Turn a rule off, edit or delete it | Mail routing → Rules → its switch or ⋯ menu |
| Edit, attach or try a rule | Mail routing → Rules → the rule |
| Create, test, pause or delete a destination | Mail routing → Destinations |
| Subscribe a webhook to inbound events | Mail routing → Destinations → the webhook |
| See every webhook that gets an address's mail | Mail routing → the address → Where mail goes → Destinations → more webhooks |
| Create an agent inbox | Mail routing → Addresses → Agent inboxes → New agent inbox |
| Test what would happen to an email | Mail routing → the address (or type one) → Test |
| See why a message went where it did | Mail routing → the address → Mail → the message → Why it went here |
| Set up receiving or change a catch-all | Domains → the domain |

Older links keep working: `/receiving/routing` and `?tab=routes` open Addresses, `/receiving/endpoints`, `/receiving/webhooks` and `?tab=endpoints` open the Destinations tab, `/receiving/inbox` opens Logs' received mail (or with `?address=` that address's Mail tab), `/receiving/trace` opens Receiving, and every `/receiving/rituals…` link (and `?tab=rituals`) opens the same page under `/receiving/rules`.

## Privacy when replying from a forwarded address

With reply forwarding on for a forward (`setEndpointReplyForwarding`, in workspaces Nightmail has turned it on for), forwarded mail comes from the business address it was sent to, and your Reply or Reply all goes back through Nightmail, which sends it on from that address. Replies come from your business address; strict hiding of your personal address isn't guaranteed from your own mail app.

| Part | What the people on the email get |
|---|---|
| From | The business address. Its name is the display name of the business address's own mailbox, when it has one; otherwise the part before the @ (`support`). |
| Headers | Written new: To, Cc, your Subject, Date, `In-Reply-To` and `References` naming only the email you answered and its earlier messages (never the forwarded copy's own IDs), and a `Message-ID` from Amazon SES. None of your mail app's headers are copied: not your address, the `Received` lines with your IP address, `X-Mailer` or any other. |
| Recipients | The email's Reply-To (or its sender) and everyone on its To and Cc, minus you, the business address, addresses at your workspace's receiving domains and anyone on your reply's To or Cc (your mail app already sent it to them). When the business address got the email only by Bcc, the reply goes to its Reply-To or sender alone. More than 50 people: it isn't sent. |
| Your new text and signature | Your words are unchanged, apart from the stop link below. HTML is rebuilt through an allow-list of safe formatting, or sent as plain text alone when it can't be. |
| Quoted text | Your forwarding address, written as the whole address or in a `mailto:` link, becomes the business address. Only inside the quoted part: `>` lines, the lines after an Outlook "Original Message" separator, the "On … wrote:" line, and HTML quote blocks. Names, phone numbers and other addresses stay as they are. |
| Forwarding footer | The "Forwarded by …" footer and the "Reply or Reply all goes to …" line are taken out of the quoted part, and the "Stop these forwards" link is taken out everywhere. |
| Attachments | Sent as attached, with control characters and slashes in their names replaced (on Hosted Nightmail, invisible characters removed too). Their content is not changed: photo EXIF data and document author properties go with them. |

Not sent on:

- Automatic mail, without a notice: auto-replies (`Auto-Submitted`, `Precedence` bulk, list or junk, `X-Autoreply`), bounces and read receipts, messages an Outlook rule sent, and calendar `REPLY` and `COUNTER` answers.
- With one notice to you saying why (at most one an hour and three a day per forward), for example: a reply from another address or one that fails the sender check, a signed or encrypted reply (S/MIME, PGP/MIME), one with an attachment that can't be sent, a new email to the business address rather than a reply, and a reply to a copy more than two years old.

Your personal address still reaches people when:

- you add someone to To, Cc or Bcc yourself: your mail app sends to them directly, from your own address;
- your address is in your new text or your signature;
- you write to the sender's own address instead of replying to the forwarded email.

What is kept:

- Your reply as your mail app sent it, headers included, is stored as received mail at the business address (30 days when that address only forwards and has no inbox of its own), and the relayed reply as sent mail of the address that sends for the forward. Your workspace can read both, quoted text included, for as long as each is kept.
- A record of each forwarded copy: you, the business address and who was on the email (From, Reply-To, To, Cc, its Message-ID, References and subject). Replies to it are accepted for two years; the record is deleted 30 days after that, so a late reply is still told it is too old.
- What was decided about each reply (your address, its Message-ID, the outcome): 90 days. Once a reply from your address passes DKIM for its domain, that domain is recorded with no expiry, so it is never accepted without DKIM for that domain again.

## Storage and encryption

What this says is true of Hosted Nightmail.

In transit:

- Between mail servers, mail is encrypted with TLS when the other server supports it. Receiving offers STARTTLS and still accepts mail from a server that doesn't use it; Amazon SES sends with TLS when the receiving server offers it.
- The API, the dashboard and webhook deliveries use HTTPS, and a webhook URL must be HTTPS. IMAP and SMTP need TLS before sign-in: ports 993 and 465, or STARTTLS on 143 and 587.

At rest:

- Our providers encrypt stored data: Amazon S3 and Cloudflare R2 hold raw mail and attachments (S3, where Amazon SES first writes received mail, with its default server-side encryption, SSE-S3, AES-256), and PlanetScale Postgres holds message text, addresses and settings.
- On top of that, Nightmail encrypts these in its database with AES-256-GCM: webhook signing secrets and custom webhook headers, Slack and Discord URLs, and forward destination addresses. A webhook's URL is not encrypted (it is shown only as its last four characters). A forward's address is also in plain text on the sent-mail records of mail sent to it (forwards, its confirmation request, reply forwarding's test and notices) and, with reply forwarding on, on the records above.
- Stored mail isn't end-to-end or zero-knowledge encrypted, and you can't bring your own key: Nightmail reads stored mail to search it, run rules and AI decisions, forward it and screen it.

## API, SDK and MCP

The Mail routing screen is a single paginated read: `getInboundOverview` (`GET /v1/inbound/overview`) returns a page of routes merged across kinds, each with the rules that run on it and where its mail goes, plus counts per kind, the rules, up to 100 endpoints and 100 inbound webhooks (`endpointsTruncated` says when there are more; read them all with `listInboundEndpoints`, following `nextCursor`) and the domains. Each route's `to` is complete except for webhook subscribers beyond 50; then `toTruncated` is true, `toTotal` counts every target and `toMore` is the `listInboundWebhooks?addressId=…&eventType=message.received` path that lists them all. Filter with `kind` (`address`, `inbox`, `route`, `pattern`, `catch_all`, comma-separated), `origin` (address rows only: `api` or `auto`), `domain` and `q`; page with `cursor`. 

Access matches the other receiving reads: members and scoped keys see only their own addresses; the full view needs a manage credential, and with an MCP sign-in (approval) an owner or admin. Over MCP it is offered exactly to the approvals REST allows. Webhook, Slack and Discord URLs are write-only: only the last four characters are returned.

| Task | Operation (also the MCP tool name) |
|---|---|
| Everything on the Addresses tab | `getInboundOverview` |
| Addresses, aliases, patterns and flow | `listInboundAddresses`, `createInboundAddress`, `updateInboundAddress` (`aliases`, `rules`), `setInboundAddressFlow`; address operations are deprecated aliases, see below |
| Threads and replies | `listInboundThreads`, `getInboundThread`, `replyToInboundThread` |
| An address's mail and folders | `listInboxMessages`, `getInboxMessage`, `listInboxFolders`, `moveInboxMessage` and the other inbox mail operations, with the address ID |
| Routes | `listRoutes`, `createRoute`, `updateRoute`, `deleteRoute`, `testRouting` |
| Catch-all | `updateInboundDomain` (`catchAll`) |
| Rules and Try it | `saveRule`, `attachRules`, `testRules` (trace rows carry a step-by-step `timeline`) |
| Destinations (endpoints) | `listInboundEndpoints` (every endpoint, named or not, a page at a time; `addressId` keeps the webhooks that get an address's received mail), `listEndpoints`, `createEndpoint`, `updateEndpoint`, `testEndpoint`, `deleteEndpoint`, `getEndpointReplyForwarding`, `setEndpointReplyForwarding` |
| Inbound webhooks | `listInboundWebhooks` (`cursor`, `limit`, `addressId`, `eventType`), `getInboundWebhook`, `createInboundWebhook`, `updateInboundWebhook` |

Every address is an inbox. It has folders, UIDs and one writer for its thread and message state, like an agent inbox, so the inbox mail and folder operations (`/v1/inboxes/{id}/messages`, `/v1/inboxes/{id}/folders`) take an address ID too. A temporary address (`ttlSeconds`) is an inbox whose lease is `expiresAt` alone: it stops receiving then and is kept. An address can still start threads and keep its own send limits, which an agent inbox can't. The address operations (`listInboundAddresses`, `createInboundAddress`, `getInboundAddress`, `updateInboundAddress`, `deleteInboundAddress`) are deprecated aliases; use the inbox mail and folder operations for an address's mail. `/v1/inboxes` and `getInbox` currently list agent inboxes only. Deleting an address releases it: its threads and folders go, and its stored mail is kept.

Endpoints and webhooks are one model. Every endpoint, whatever its type, is one row with one ID (`mwh_…` for a webhook, `con_…` for Slack, Discord and forwards); a webhook's `key` is its endpoint name. `/v1/endpoints` lists and changes named endpoints of every type, and `/v1/inbound/webhooks` lists and changes webhooks, named or not. Both share the same validation, locks, caps (32 active webhooks with event subscriptions and 500 active route-only webhooks — paused webhooks don't count; 500 Slack, Discord and forward endpoints — paused rows do count), in-use checks, and pause/resume behavior. See [/docs/endpoints.md](/docs/endpoints.md).

Attachments follow their message. A webhook payload's attachment link (`downloadUrl` in the inbound format, `url` in a nightmail message's attachments) is `downloadInboundAttachment`: it answers `307` to a download link that works for five minutes. Any credential that can read the message can follow it, by the same rule as `getInboundAttachment`: an inbound key for the address the mail reached, a member's session or an agent token. `rawUrl` is the delivery record (raw MIME names every recipient), so it needs access to every address: an owner or admin session, or an unrestricted manage API key.

```sh
curl "$NIGHTMAIL/v1/inbound/overview?kind=address,route&origin=api&q=support" -H "Authorization: Bearer $KEY"
```
