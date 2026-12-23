// Concise browser guides before the API reference. Every guide also publishes a full Markdown reference
// at /docs/<id>.md (GUIDE_NAMES[].markdown, emitted by app/site-pages.ts).
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { CodeBlock } from '../../components/ui'
import { builtins, endpointPayloads, RITUALS_PER_ADDRESS } from '../../../../api/src/ritual-schema'
import { webhookSignatureGuide } from '../../../../api/src/webhook-signature-guide'
import { agentSetupGuide } from '../../../../api/src/agent/setup-guide'
import { BUILTIN_CAPS, builtinDomainGuide } from '../../../../api/src/domains/builtin-limits'
import { GUIDE_NAMES } from './guide-names'
import { McpSetup } from './agent-setup'
import { credentials } from './credentials'
import { imapPorts, smtpPorts, useMailServers } from './mail-settings'
import { usePublicOrigin } from '../../data/context'
import { addresses, apiKeyEnv, hostedDomain, productName, publicOrigin, sdkPackage } from '../../../../api/src/brand'

export type Guide = { id: string; title: string; summary: string; body: () => ReactNode }

// Examples are written for the hosted origin; this installation's own goes in their place, as in the API reference.
function Code({ children: raw, label }: { children: string; label: string }) {
  const origin = usePublicOrigin(), children = origin ? raw.replaceAll(publicOrigin, origin) : raw
  return <CodeBlock code={children} label={label} />
}
const slug = (title: string) => title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
// Each section has an anchor (/docs/rules#sender-lists); a # beside the heading shows on hover and focus.
function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = slug(title)
  return <section id={id} className="docs-section"><h2><Link className="docs-anchor" to={{ hash: id }}>{title}</Link></h2>{children}</section>
}
function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return <div className="docs-table-scroll"><table className="docs-table"><thead><tr>{head.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead><tbody>{rows.map((row, i) => <tr key={i}>{row.map((cell, j) => <td key={j}>{cell}</td>)}</tr>)}</tbody></table></div>
}

// What a mail app or an app's SMTP settings take. Only where the installation has an IMAP/SMTP gateway.
function MailServers() {
  const servers = useMailServers()
  if (!servers) return null
  return <Section title="IMAP and SMTP">
    <Table head={['Setting', 'App password', 'SMTP login']} rows={[
      ['Server', <><code>{servers.imap}</code> (IMAP), <code>{servers.smtp}</code> (SMTP)</>, <code key="s">{servers.smtp}</code>],
      ['Port', `IMAP ${imapPorts}, SMTP ${smtpPorts}`, smtpPorts],
      ['Username', 'Address', <code key="u">apikey</code>],
      ['Password', 'App password', 'SMTP login'],
    ]} />
    <p>SMTP logins are API keys that only send, from chosen domains, every domain or chosen addresses; API keys marks them SMTP. App passwords keep new mail forever. <Link to="/api-keys?create=smtp">Create SMTP login</Link> · <Link to="/smtp-imap">SMTP &amp; IMAP</Link></p>
  </Section>
}

const ruleExample = `export default function route(email, ctx) {
  if (email.headers.has("list-unsubscribe") || email.flags.bulk) {
    junk("newsletter")
    return
  }
  const asks = decisions(email, { refund: "Is the sender asking for a refund?" })
  if (asks.refund >= 0.7) {
    label("refund")
    endpoints.support({ text: \`Refund from \${email.from.address}: \${email.subject}\` })
  }
}`

const emailEventExample = `{
  "id": "event_…",
  "type": "email.bounced",
  "createdAt": "2026-12-05T09:14:03.123+00:00",
  "workspaceId": "ws_…",
  "region": "us-east-2",
  "data": { "emailId": "email_…", "providerId": "0100019…", "simulated": false, "bounceType": "Permanent", "bounceSubType": "General" }
}`

const migrateRunCode = `export INBOUND_API_KEY=…
export ${apiKeyEnv}=…
npx -y ${sdkPackage}@latest migrate-inbound
npx -y ${sdkPackage}@latest migrate-inbound --apply --secrets-out ./nightmail-secrets.json`

const migrateAgentPrompt = `Migrate this project from inbound.new to ${productName} using ${publicOrigin}/docs/migrate-from-inbound.md.
Dry-run \`npx -y ${sdkPackage}@latest migrate-inbound\` first; wait for approval before \`--apply --secrets-out ./nightmail-secrets.json\`.
Swap \`inboundemail\` for \`${sdkPackage}\`, verify webhooks with \`verifyWebhook\`, never print secrets or delete from inbound.new, and list skipped items.`

const migrateImapsyncCode = `imapsync \\
  --host1 imap.inboundemail.com --port1 993 --ssl1 --user1 'me@example.com' --passfile1 ./inbound.pass \\
  --host2 imap.${hostedDomain} --port2 993 --ssl2 --user2 'me@example.com' --passfile2 ./nightmail.pass \\
  --automap --syncinternaldates --useuid --maxmessagespersecond 4 --exclude '^Scopes'`

const migrateWebhookCode = `import { verifyWebhook, type InboundWebhookPayload } from '${sdkPackage}/webhooks'

export async function POST(request: Request) {
  const body = await request.text()
  if (!(await verifyWebhook(body, request.headers, process.env.NIGHTMAIL_WEBHOOK_SECRET!))) {
    return new Response(null, { status: 401 })
  }
  const payload: InboundWebhookPayload = JSON.parse(body)
  return new Response(null, { status: 204 })
}`

const named = (id: string) => GUIDE_NAMES.find(guide => guide.id === id)!
export const guides: Guide[] = [
  {
    ...named('receiving'),
    body: () => <>
      <Section title="What happens to an email">
        <p>Mail arrives via your MX record, matches a route, runs its rules, and delivers to the address’s Mail tab and endpoints. See all received mail in <Link to="/logs?view=received">Logs → Received</Link>.</p>
        <Table head={['Term', 'Role', 'Example']} rows={[
          ['Address', 'Receives mail; keeps its threads.', <code key="e">support@acme.com</code>],
          ['Route', 'Maps addresses to destinations.', <code key="e">support@acme.com → Inbox, webhook</code>],
          ['Rule', 'Filters, labels, forwards or posts mail.', 'Post to Slack'],
          ['Endpoint', 'Slack, Discord, webhook or forward target.', <code key="e">endpoints.support({'{'} text {'}'})</code>],
          ['Catch-all', 'Unknown addresses: store 30 days or create address.', <code key="e">*@acme.com</code>],
          ['Agent inbox', 'Expiring address for agents and tests.', <Link key="e" to="/docs/inboxes">Agent inboxes</Link>],
        ]} />
      </Section>
      <Section title="Receiving host">
        <ul className="docs-steps">
          <li><strong>Subdomain (default):</strong> <code>reply.yourdomain.com</code> — leaves existing mail on <code>yourdomain.com</code> untouched.</li>
          <li><strong>Root domain:</strong> moves all mail for <code>yourdomain.com</code> here. Only when its MX already points here or you pick it on the domain’s page.</li>
        </ul>
      </Section>
      <Section title="Set it up">
        <ol className="docs-steps">
          <li>Publish the domain’s <strong>Receiving</strong> MX record in <Link to="/domains">Domains</Link>.</li>
          <li>Create an address in <Link to="/receiving">Mail routing → New address</Link>.</li>
          <li>Send a test email; read it on the address’s <strong>Mail</strong> tab.</li>
          <li>Optional: add an <Link to="/docs/endpoints">endpoint</Link> and a <Link to="/docs/rules">rule</Link>.</li>
        </ol>
      </Section>
      <Section title="Over the API">
        <p>Use <Link to="/docs/api/createInboundAddress">createInboundAddress</Link>, <Link to="/docs/api/listInboundThreads">listInboundThreads</Link>, <Link to="/docs/api/replyToInboundThread">replyToInboundThread</Link>, and <Link to="/docs/api/createInboundWebhook">createInboundWebhook</Link> (<code>message.received</code>).</p>
        <p>Built-in domain replies reach workspace members only — or one reply to an authenticated, non-automated sender when <code>connection.builtinDomain.repliesToSenders</code> is <code>true</code> (<Link to={`/docs/${builtinDomainGuide.id}`}>limits</Link>). Add your domain to reply to anyone else.</p>
      </Section>
      {/* Keep aligned with docs/receiving.md; OpenAPI links to #privacy-when-replying-from-a-forwarded-address. */}
      <Section title="Privacy when replying from a forwarded address">
        <p>With reply forwarding on (<Link to="/docs/api/setEndpointReplyForwarding">setEndpointReplyForwarding</Link>, operator-enabled workspaces), replies relay from the business address. Strict hiding of your personal address is not guaranteed.</p>
        <Table head={['Part', 'Relayed reply']} rows={[
          ['From', <>Business address; mailbox display name or local part (<code>support</code>).</>],
          ['Headers', <>Rebuilt (original <code>In-Reply-To</code> / <code>References</code>, SES <code>Message-ID</code>). No mail-app headers copied.</>],
          ['Recipients', 'Reply-To (or sender) plus To/Cc, excluding you, business address, workspace receiving domains, and your reply’s To/Cc. Bcc-only goes to Reply-To/sender. Over 50: not sent.'],
          ['Body', 'Text unchanged (stop link stripped). HTML sanitized via allow-list or sent plain.'],
          ['Quotes', <>Exact forward address and <code>mailto:</code> swapped for business address inside quotes only.</>],
          ['Footer', 'Forwarding footer stripped from quotes; stop link stripped everywhere.'],
          ['Attachments', 'Unchanged bytes (EXIF and author metadata kept); unsafe filename chars cleaned.'],
        ]} />
        <ul className="docs-steps">
          <li><strong>Not relayed:</strong> auto-replies, bounces, receipts, Outlook-rule mail, calendar answers (silent); wrong sender, failed auth, S/MIME, PGP/MIME, disallowed attachments, non-replies, copies &gt; 2 years (notice: max 1/hr, 3/day).</li>
          <li><strong>Personal address still shows when:</strong> you add To/Cc/Bcc (sent directly by your app), include it in body or signature, or email the sender directly.</li>
          <li><strong>Retention:</strong> raw reply (30 days if forward-only) and relayed reply kept in workspace; copy records 2 years + 30 days; reply decisions 90 days; passed DKIM domain pinned with no expiry.</li>
        </ul>
      </Section>
      <Section title="Storage and encryption">
        <p>Hosted {productName}:</p>
        <Table head={['Layer', 'Protection']} rows={[
          ['SMTP', 'Opportunistic TLS (STARTTLS offered; plaintext still accepted).'],
          ['API, dashboard, webhooks', 'HTTPS required.'],
          ['IMAP / SMTP clients', 'TLS before sign-in: 993 / 465, or STARTTLS 143 / 587.'],
          ['At rest (providers)', 'S3 (SSE-S3 AES-256), R2, PlanetScale Postgres.'],
          ['At rest (AES-256-GCM)', 'Webhook secrets/headers, Slack/Discord URLs, forward addresses.'],
          ['Plain text in DB', 'Webhook URLs (last 4 chars shown); forward addresses on sent-mail and relay records.'],
        ]} />
        <p>No end-to-end, zero-knowledge, or BYOK encryption — {productName} reads mail for search, rules, AI decisions, forwarding and screening.</p>
      </Section>
    </>,
  },
  {
    ...named('rules'),
    body: () => <>
      <Section title="What a rule is">
        <p>A deterministic script per recipient: no loops, clock or network calls.</p>
        <Code label="rule example">{ruleExample}</Code>
      </Section>
      <Section title="Ready-made rules">
        <p>Pick a template in <Link to="/receiving/rules/new">Mail routing → Rules → New rule</Link>. Slack/Discord URLs are stored encrypted; webhook URLs are plain text (last 4 chars) with encrypted secrets and headers. Editing a template’s code makes it a script. AI rules are free.</p>
      </Section>
      <Section title="Writing a script">
        <p>Open <Link to="/receiving/rules/new/script">New rule → Write code</Link>. <strong>⌘↵</strong> dry-runs on recent mail; <strong>⌘S</strong> saves code, addresses and on/off state.</p>
      </Section>
      <Section title="Where it runs">
        <p>Up to {RITUALS_PER_ADDRESS} rules attach per address, in order. First acting rule stops the rest unless <strong>Run the next one too</strong> is on (always on for ready-made rules, which run first).</p>
      </Section>
      <Section title="What it can do">
        <Table head={['Call', 'What it does']} rows={Object.values(builtins).map(b => [<code key="c">{b.signature}</code>, b.doc.replace('the AI', `${productName}’s AI`)])} />
        <Table head={['Endpoint call', 'What it does']} rows={Object.entries(endpointPayloads).map(([type, p]) => [<code key="c">{p.signature(type === 'webhook' ? 'crm' : type === 'forward' ? 'team' : type === 'discord' ? 'alerts' : 'support')}</code>, p.doc])} />
      </Section>
      <Section title="What it can read">
        <p>Sender fields are untrusted: check <code>email.auth.fromVerified</code> before trusting <code>email.from</code>.</p>
        <ul className="docs-steps">
          <li><code>email</code>: <code>subject</code>, <code>text</code>, <code>visibleText</code>, <code>hiddenContent</code>, <code>html</code>, <code>from</code>, <code>to</code>, <code>cc</code>, <code>replyTo</code>, <code>envelope</code>, <code>headers</code>, <code>attachments</code>, <code>images</code>, <code>links</code>, <code>auth</code>, <code>spam</code>, <code>flags</code>, <code>thread</code>, <code>id</code>, <code>messageId</code>, <code>date</code>, <code>receivedAt</code>, <code>size</code>, <code>parsed</code>, <code>truncated</code>.</li>
          <li><code>ctx</code>: <code>recipient</code>, <code>local</code>, <code>host</code>, <code>subaddress</code>, <code>route</code>, <code>defaults</code>, <code>junk</code>, <code>now</code>.</li>
        </ul>
        <p>Autocomplete and <Link to="/docs/api/getRuleTypings">getRuleTypings</Link> list nested fields.</p>
      </Section>
      <Section title="AI decisions">
        <p><code>decisions(email, {'{'} name: &quot;question&quot; {'}'})</code> returns 0–1 scores (or booleans with <code>threshold</code>). One free request per email covers up to 10 distinct questions across rules.</p>
        <p>Runs only on opted-in hosts/routes (<strong>AI decisions can read mail at</strong>); elsewhere and in default dry runs, returns the default. Pass <code>evaluateDecisions: true</code> (or click <strong>Run AI</strong> / choose <strong>Ask AI (live)</strong> in the dashboard) to evaluate dry runs live, capped at 20/min and 500/day per workspace.</p>
      </Section>
      <Section title="Sender lists">
        <p>Edit below the rule (<code>vip: ceo@example.com, @partner.example</code>). Check with <code>lists.has(&quot;vip&quot;, email.from.address)</code>.</p>
      </Section>
    </>,
  },
  {
    ...named('topics'),
    body: () => <>
      <Section title="What a topic is">
        <p>Topics group marketing mail (<em>Product updates</em>, <em>Events</em>, <em>Newsletter</em>) so recipients opt out of one kind and keep the rest. Unsubscribing from all marketing always wins. Transactional mail has no topic. Create topics in <Link to="/audience/topics">Audience → Topics</Link>; <code>subscribedByDefault</code> is fixed at creation.</p>
      </Section>
      <Section title="Who gets it">
        <Table head={['State', 'Gets it?']} rows={[
          ['Subscribed, no choice', 'Yes, unless opt-in only'],
          ['Opted in', 'Yes'],
          ['Opted out', 'No'],
          ['Unsubscribed from all', 'Never'],
          ['Suppressed (bounce, complaint, validation)', 'Never'],
        ]} />
        <p>Ineligible sends fail with <code>topic_unsubscribed</code>. Campaigns exclude them up front and log late opt-outs as suppressed. Archiving keeps opt-outs.</p>
      </Section>
      <Section title="Sending">
        <ul className="docs-steps">
          <li><strong>Dashboard:</strong> pick a topic under <strong>Recipients</strong> on the campaign review.</li>
          <li><strong>API:</strong> pass <code>topicId</code> on <Link to="/docs/api/sendEmail">sendEmail</Link>, <Link to="/docs/api/sendEmailBatch">sendEmailBatch</Link> (<code>kind: &quot;marketing&quot;</code>), or a campaign draft. Not allowed on required notices.</li>
        </ul>
      </Section>
      <Section title="Unsubscribes">
        <ul className="docs-steps">
          <li><strong>One-click (<code>List-Unsubscribe</code>):</strong> stops that topic alone (or all marketing without one).</li>
          <li><strong>Footer link:</strong> opens an opt-out-only preference page. Re-subscribes happen on the contact.</li>
          <li><strong>Custom page:</strong> records the topic opt-out when posting the token back.</li>
        </ul>
      </Section>
      <Section title="API">
        <ul className="docs-steps">
          <li><Link to="/docs/api/listTopics">listTopics</Link>, <Link to="/docs/api/createTopic">createTopic</Link>, <Link to="/docs/api/updateTopic">updateTopic</Link> — manage and archive topics.</li>
          <li><Link to="/docs/api/getContact">getContact</Link> — read <code>topics</code> choices.</li>
          <li><Link to="/docs/api/updateContactConsent">updateContactConsent</Link> — record <code>topicId</code> (<code>confirmResubscribe</code> after an opt-out).</li>
          <li>Webhook: <code>contact.subscription_changed</code> includes <code>topicId</code>.</li>
        </ul>
      </Section>
    </>,
  },
  {
    ...named('endpoints'),
    body: () => <>
      <Section title="Endpoints">
        <p>Create and test in <Link to="/receiving?tab=destinations">Mail routing → Destinations</Link>.</p>
        <Table head={['Type', 'Call', 'Notes']} rows={[
          ['Slack', <code key="c">{endpointPayloads.slack.signature('support')}</code>, 'Encrypted URL; plain text, no mentions or previews.'],
          ['Discord', <code key="c">{endpointPayloads.discord.signature('alerts')}</code>, 'Encrypted URL; plain text, no mentions.'],
          ['Webhook', <code key="c">{endpointPayloads.webhook.signature('crm')}</code>, <>Signed HTTPS JSON; secret shown once, URL plain text (last 4 chars). Defaults to <code>message.received</code>.</>],
          ['Forward', <code key="c">{endpointPayloads.forward.signature('team')}</code>, 'Whole email with attachments; needs recipient confirmation. Encrypted address.'],
        ]} />
      </Section>
      <Section title="Routes or rules?">
        <ul className="docs-steps">
          <li><strong>Route:</strong> sends every message whole (default: its own inbox) to inboxes, webhooks or forwards. Edit under <strong>Where mail goes → Change</strong>.</li>
          <li><strong>Rule:</strong> picks messages and payloads; required for Slack/Discord. A rule payload to a routed webhook replaces the route’s whole-message post.</li>
        </ul>
      </Section>
      <Section title="Catch-all">
        <p>Unknown addresses follow <Link to="/domains">Domains</Link> → catch-all: store 30 days or create an address. <code>*@domain</code> routes win.</p>
      </Section>
    </>,
  },
  {
    ...named('inboxes'),
    body: () => <>
      <Section title="Overview">
        <p>Random addresses on your receiving domain; codes and links are extracted automatically.</p>
        <ul className="docs-steps">
          <li><strong>Lifetime:</strong> 10 min–30 days (dashboard) or 60 s–30 days (<code>ttlSeconds</code>). Set <code>type: &quot;persistent&quot;</code> for no expiry.</li>
          <li><strong>Limits:</strong> 200 messages or 25 MiB; overflow is held (<code>include=held</code>).</li>
          <li><strong>Sandbox:</strong> <code>type: &quot;sandbox&quot;</code> receives simulated mail only—no DNS.</li>
          <li><strong>Replies:</strong> opt in via <code>send.enabled</code>. Expiring inboxes reply only to verified senders.</li>
        </ul>
        <Table head={['Stage', 'Behavior']} rows={[
          ['Active', 'Delivered to inbox, waiters, webhooks.'],
          ['Expired', '24 h grace (0–168 h via API): mail held.'],
          ['Deleted', 'Address, mail, and keys erased.'],
        ]} />
      </Section>
      <Section title="Create one">
        <p>Open <Link to="/receiving/inboxes">Mail routing → Agent inboxes → New agent inbox</Link> or call <Link to="/docs/api/createInbox">createInbox</Link>. Tick <strong>Create an API key for this inbox</strong>, or click <strong>Connect your agent</strong> later.</p>
        <Code label="create inbox example">{`curl --request POST "${publicOrigin}/v1/inboxes" \\\n  --header "Authorization: Bearer $${apiKeyEnv}" \\\n  --header 'Content-Type: application/json' \\\n  --data '{"name":"Sign-up test","ttlSeconds":3600,"credential":{"name":"Sign-up test key","permissions":["read"]}}'`}</Code>
        <p>Wait with <Link to="/docs/api/listInboxMessages">listInboxMessages</Link> (<code>wait=30</code>) or MCP <code>waitForMessage</code>; delete with <Link to="/docs/api/deleteInbox">deleteInbox</Link>.</p>
      </Section>
    </>,
  },
  {
    ...named('mcp'),
    body: () => <>
      <Section title="Ways to connect">
        <Table head={['Method', 'Access', 'Set up']} rows={[
          [<strong key="p">Agent prompt</strong>, 'Own workspace key (send & manage). No keys, passwords, members or billing.', <Link key="l" to={`/docs/${agentSetupGuide.id}`}>How it works</Link>],
          [<strong key="a">Sign in as you</strong>, 'Approved OAuth scopes intersected with your role. Default workspace in Settings → Account.', 'Setup below'],
          [<strong key="k">API key</strong>, 'Key’s exact permissions in one workspace (accepts agent tokens).', <Link key="l" to="/api-keys?create=read_send">Create key</Link>],
          [<strong key="b">One inbox</strong>, 'Single inbox: read and optional reply only.', <Link key="c" to="/api-keys?connect=1">Connect your agent</Link>],
        ]} />
      </Section>
      <McpSetup />
      <Section title="Feedback">
        <p>Agents report friction via <Link to="/docs/api/sendFeedback">sendFeedback</Link> on any readable connection. Questions are answered by email to the account owner, never returned in the tool.</p>
      </Section>
    </>,
  },
  {
    ...named('keys'),
    body: () => <>
      <Section title="Credentials">
        <Table head={['Credential', 'Scope', 'Where']} rows={credentials.map(c => [<strong key="n">{c.name}</strong>, c.line, c.where])} />
        <p>Secrets are shown once; keep server-side. Edit scope or expiry without rotating, or revoke, in <Link to="/api-keys">API keys</Link>.</p>
      </Section>
      <MailServers />
    </>,
  },
  {
    ...named(agentSetupGuide.id),
    body: () => <>
      <Section title="Two ways to connect">
        <Table head={['Flow', 'How it works', 'TTL', 'Endpoint']} rows={[
          [<strong key="s">Setup token</strong>, 'Copy the agent prompt; agent exchanges it directly.', '15 min, once', <code key="se">POST /v1/agent/setup</code>],
          [<strong key="d">Device code</strong>, 'Agent starts alone; you approve at /connect.', '15 min, poll 5 s', <code key="de">POST /v1/agent/device</code>],
        ]} />
        <p>Copy the prompt from <Link to="/docs#agent-prompt">Overview</Link> or <strong>Connect your agent</strong>. Copying again replaces an unused token.</p>
      </Section>
      <Section title="Key permissions">
        <ul className="docs-steps">
          <li><strong>Allowed:</strong> <code>read</code>, <code>send</code>, and <code>manage</code> on all domains (emails, domains, inboxes, receiving, webhooks, audience, campaigns).</li>
          <li><strong>Blocked:</strong> creating API keys, agent tokens, inbox keys, or app passwords; members and billing.</li>
          <li><strong>Storage:</strong> shown once; saved as <code>{apiKeyEnv}</code> and named <code>&lt;client_name&gt;, set up &lt;date&gt;</code>. Revoke in <Link to="/api-keys">API keys</Link>.</li>
        </ul>
      </Section>
      <Section title="Commands">
        <Code label="agent setup">{agentSetupGuide.code}</Code>
        <p>Approve a code at <Link to="/connect">/connect</Link>.</p>
      </Section>
    </>,
  },
  {
    ...named(builtinDomainGuide.id),
    body: () => <>
      <Section title="Limits">
        <p>Every Hosted workspace starts with a subdomain (e.g. <code>acme-k7.nightmail.email</code>) in <Link to="/domains">Domains</Link>, no DNS needed. Active scope: <code>GET /v1/me</code> or <code>GET /v1/domains/{'{id}'}</code>.</p>
        <Table head={['Rule', 'Limit']} rows={[
          ['Recipients', `Verified workspace members only (${BUILTIN_CAPS.members.perDay}/day, ${BUILTIN_CAPS.members.perMinute}/min; ${BUILTIN_CAPS.anyone.perDay}/day, ${BUILTIN_CAPS.anyone.perMinute}/min when scope is anyone)`],
          ['Sender replies', <>If <code>repliesToSenders</code> is true: one reply per authenticated, non-automated inbound message (sender alone; daily caps; support allowed)</>],
          ['Blocked fields', <>Subdomain <code>from</code>, external <code>replyTo</code>, <code>headers</code>, <code>attachments</code>, <code>template</code>, <code>scheduledAt</code>, <code>kind: &quot;marketing&quot;</code>, <code>campaign</code>, forwarding</>],
          ['Receiving', <>All addresses work; unmatched mail goes to <code>hello@</code></>],
        ]} />
      </Section>
      <Section title="After your domain verifies">
        <p>The built-in domain stops sending and keeps receiving. Switch <code>From</code> to your own domain.</p>
      </Section>
      <Section title="Errors">
        <Table head={['Code', 'Meaning']} rows={[
          [<code key="c">422 BUILTIN_DOMAIN_RECIPIENT</code>, <>Outside workspace members (<code>notMembers</code>)</>],
          [<code key="c">422 BUILTIN_DOMAIN_UNSUPPORTED</code>, <>Blocked field(s) (<code>unsupported</code>)</>],
          [<code key="c">429 BUILTIN_DOMAIN_LIMIT</code>, <>Per-minute or 24-hour cap (<code>resetAt</code>)</>],
          [<code key="c">409 OWN_DOMAIN_VERIFIED</code>, <>Switch to <code>suggestedFrom</code></>],
        ]} />
        <p>{productName} may revoke a built-in domain for abuse.</p>
      </Section>
    </>,
  },
  {
    ...named(webhookSignatureGuide.id),
    body: () => <>
      <Section title="Headers">
        <Table head={['Header', 'Value']} rows={[
          [<code key="h">Webhook-Id</code>, 'Same on every retry; deduplicate on this'],
          [<code key="h">Webhook-Timestamp</code>, 'Unix seconds; reject older than 5 min'],
          [<code key="h">Webhook-Signature</code>, <><code>v1,&lt;base64 HMAC-SHA256&gt;</code> of <code>{'{id}.{timestamp}.{raw body}'}</code></>],
        ]} />
      </Section>
      <Section title="Verify">
        <p>Use <code>verifyWebhook</code> from <code>{sdkPackage}/webhooks</code>, a Standard Webhooks library, or Node crypto with the base64 bytes after <code>whsec_</code>:</p>
        <Code label="webhook signature check">{webhookSignatureGuide.code}</Code>
      </Section>
      <Section title="Secrets">
        <ul className="docs-steps">
          <li><strong>Email events</strong> (<Link to="/settings#webhooks">Settings → Webhooks</Link>): <Link to="/docs/api/revealWebhookSecret">revealWebhookSecret</Link> or <Link to="/docs/api/rotateWebhookSecret">rotateWebhookSecret</Link>.</li>
          <li><strong>Inbound</strong> (<Link to="/receiving?tab=destinations">Mail routing → Destinations</Link>): shown once; <Link to="/docs/api/rotateInboundWebhookSecret">rotateInboundWebhookSecret</Link> only.</li>
        </ul>
        <p>MCP approvals can’t reveal secrets (and rotate only inbound webhooks they made). Temporary agent tokens do neither. All access is audited.</p>
      </Section>
      <Section title="Retries">
        <p><code>408</code>, <code>429</code>, <code>5xx</code>, and network errors retry (15 s–12 h, honoring <code>Retry-After</code>): 10 attempts for email events; inbound defaults to 10 (native) or 4 (<code>inbound</code>).</p>
      </Section>
    </>,
  },
  {
    ...named('email-events'),
    body: () => <>
      <Section title="Payload and matching">
        <p>Deliveries are signed JSON events (<Link to={`/docs/${webhookSignatureGuide.id}`}>Verify webhook signatures</Link>). Every event carries <code>data.emailId</code>, <code>data.simulated</code>, and <code>data.providerId</code> (once SES accepts it), plus <code>data.senderId</code> for child senders.</p>
        <Code label="email event example">{emailEventExample}</Code>
        <ul className="docs-steps">
          <li>Match sends with <code>data.emailId</code> (from <Link to="/docs/api/sendEmail">sendEmail</Link> or <Link to="/docs/api/sendEmailBatch">sendEmailBatch</Link>), not the event <code>id</code>.</li>
          <li>No recipient address is included. Read <code>to</code>, <code>cc</code>, and <code>bcc</code> with <Link to="/docs/api/getEmail">getEmail</Link> — or send one recipient per email when attribution matters.</li>
          <li><code>@simulator.amazonses.com</code> mail uses real SES (<code>simulated: false</code>).</li>
        </ul>
      </Section>
      <Section title="Event types">
        <Table head={['Event', 'Extra data fields', 'Default']} rows={[
          [<code key="e">email.sent</code>, '—', 'Yes'],
          [<code key="e">email.delivered</code>, '—', 'Yes'],
          [<code key="e">email.bounced</code>, <><code>bounceType</code>, <code>bounceSubType</code>, <code>diagnosticCode</code>, <code>suppressionReason</code> (<code>email_validation</code>)</>, 'Yes'],
          [<code key="e">email.complained</code>, <><code>complaintFeedbackType</code> (<code>not-spam</code> sends no event)</>, 'Yes'],
          [<code key="e">email.delivery_delayed</code>, <><code>delayType</code>, <code>expirationTime</code>, <code>diagnosticCode</code></>, 'Yes'],
          [<code key="e">email.rejected</code>, <><code>code</code>, <code>status</code> (<code>rejected</code>, <code>suppressed</code>, <code>canceled</code>, <code>acceptance_unknown</code>)</>, 'Yes'],
          [<code key="e">email.rendering_failed</code>, '—', 'Yes'],
          [<code key="e">email.opened</code>, <><code>isBotEvent</code> (tracking on)</>, 'No'],
          [<code key="e">email.clicked</code>, <><code>isBotEvent</code>, <code>link</code> (tracking on)</>, 'No'],
        ]} />
        <p>Treat <code>diagnosticCode</code> as untrusted text. Webhooks redact addresses and IPs and cut at 160 chars; <Link to="/docs/api/listEmailEvents">listEmailEvents</Link> keeps 500. Pick non-default events in <Link to="/settings#webhooks">Settings → Webhooks</Link> or <Link to="/docs/api/createWebhook">createWebhook</Link>. Don’t resend on <code>acceptance_unknown</code>.</p>
      </Section>
      <Section title="Suppressions">
        <Table head={['Trigger', 'suppressionReason']} rows={[
          [<>Hard bounce (<code>Permanent</code>)</>, <code key="r">hard_bounce</code>],
          [<>Complaint (excluding <code>not-spam</code>)</>, <code key="r">complaint</code>],
          ['SES address validation drop', <code key="r">email_validation</code>],
        ]} />
        <p>Soft bounces and delays do not suppress.</p>
        <ul className="docs-steps">
          <li><strong>Workspace-wide:</strong> blocks transactional, marketing, campaigns, and SMTP (<code>422 RECIPIENT_INELIGIBLE</code>; queued mail emits <code>email.rejected</code> with <code>status: &quot;suppressed&quot;</code>). No bypass flag.</li>
          <li><strong>Exception:</strong> transactional reply to a sender in that thread suppressed only by <code>email_validation</code> and not unsubscribed.</li>
          <li><strong>Listing and lifting:</strong> query <Link to="/docs/api/listContacts">listContacts</Link> (<code>suppressed=true</code>). No lift API; on Hosted, email <code>{addresses.support}</code> for bounces or validation drops. Complaints are never lifted.</li>
        </ul>
      </Section>
    </>,
  },
  {
    ...named('migrate-from-inbound'),
    body: () => <>
      <Section title="Steps">
        <ol className="docs-steps">
          <li>Create an unrestricted <code>manage</code> API key in <Link to="/api-keys">API keys → Create key</Link>.</li>
          <li>Run the migration script as a dry run, then with <code>--apply</code>.</li>
          <li>Publish the printed DNS records beside inbound.new’s, then re-run <code>--apply</code> until nothing is waiting. For <code>--sending-only</code>, publish the ownership, DKIM and (if configured) <code>mail_from</code> records without changing your receiving MX, re-run until they show <code>✓</code>, test sending and stop here.</li>
          <li>Deploy the new webhook secret, copy IMAP mailboxes with <code>imapsync</code>, and replace the MX record with the one on the domain’s page.</li>
          <li>Test each address in <Link to="/logs?view=received">Logs → Received</Link>, then remove the domain from inbound.new.</li>
        </ol>
      </Section>
      <Section title="Migration script">
        <Code label="command">{migrateRunCode}</Code>
        <p>Use <code>--sending-only</code> to skip receiving setup and receiving MX records for domains that receive elsewhere.</p>
        <Table head={['inbound.new', productName]} rows={[
          ['Domain', 'Domain receiving at the same host'],
          ['Email address', 'Persistent inbox + route (when attached to webhook/forward)'],
          ['Webhook endpoint', <>Route-only webhook (<code>format: &quot;inbound&quot;</code>, 30 s timeout, custom headers)</>],
          ['Email / group endpoint', 'One forward per recipient (unverified domains confirm by email)'],
          ['Slack / Discord endpoint', 'Endpoint + Post to Slack/Discord rule'],
          ['Catch-all', <><code>*@domain</code> route</>],
          ['IMAP mailbox', <>Persistent inbox (+ app password with <code>--create-app-passwords</code>)</>],
        ]} />
        <ul className="docs-steps">
          <li>Safe to re-run: skips existing resources, flags mismatched or paused ones, never deletes or edits DNS.</li>
          <li>Secrets are shown once: <code>--secrets-out</code> writes atomically (mode <code>0600</code>) per secret as it is created.</li>
        </ul>
      </Section>
      <Section title="Hand to your coding agent">
        <Code label="prompt for your agent">{migrateAgentPrompt}</Code>
      </Section>
      <Section title="Copy IMAP mailboxes">
        <p>Persistent inboxes hold unlimited mail. Create an app password in <Link to="/smtp-imap">SMTP &amp; IMAP</Link> (or pass <code>--create-app-passwords</code>), save passwords in <code>inbound.pass</code> and <code>nightmail.pass</code>, and re-run until nothing new copies:</p>
        <Code label="command">{migrateImapsyncCode}</Code>
        <Table head={['Setting', 'IMAP', 'SMTP']} rows={[
          ['Server', <code key="i">{`imap.${hostedDomain}`}</code>, <code key="s">{`smtp.${hostedDomain}`}</code>],
          ['Port', '993 (TLS) / 143 (STARTTLS)', '465 (TLS) / 587 (STARTTLS)'],
          ['Username', 'Inbox address', 'Inbox address'],
          ['Password', 'App password', 'App password'],
        ]} />
        <p>Keeps dates, folders, and flags (up to 40 MiB/message, 1,000 folders, 300 messages/min). Copied mail never triggers webhooks, forwards, or rules.</p>
      </Section>
      <Section title="Webhooks and SDK">
        <p>Migrated webhooks use <code>format: &quot;inbound&quot;</code> so existing <code>email.received</code> handlers keep working. IDs change to <code>msg_</code>, <code>thr_</code>, and <code>mwh_</code>; bodies cap at 512 KiB (longer ones set <code>email.bodyTruncated</code> with <code>messageUrl</code> / <code>rawUrl</code>).</p>
        <p>Update <code>X-Webhook-Verification-Token</code> or switch to signature verification (<code>verifyWebhookFromHeaders</code> doesn’t work here):</p>
        <Code label="webhook handler">{migrateWebhookCode}</Code>
        <p>Replace <code>inboundemail</code> with <code>{sdkPackage}</code> and <code>INBOUND_API_KEY</code> with <code>{apiKeyEnv}</code>. Full 13-call SDK mapping table and CLI flags: <a href="/docs/migrate-from-inbound.md#webhooks-and-the-sdk">migrate-from-inbound.md</a>.</p>
      </Section>
      <Section title="What doesn’t transfer">
        <ul className="docs-steps">
          <li><code>*.inbnd.dev</code> addresses (use your own domain; <Link to={`/docs/${builtinDomainGuide.id}`}>built-in domains</Link> send to workspace members only by default)</li>
          <li>API/dashboard history outside IMAP mailboxes</li>
          <li><code>tags</code> on sends</li>
          <li>Raw MIME sends over HTTP (use SMTP on <code>{`smtp.${hostedDomain}`}</code>)</li>
          <li>Guard rules, mailbox filters, IP allowlists, and forward prefixes / custom From (recreate as <Link to="/docs/rules">rules</Link>)</li>
        </ul>
      </Section>
      <Section title="Pricing and limits">
        <ul className="docs-steps">
          <li><strong>Free:</strong> 5,000 sent + 20,000 received/month, then $0.20/1,000 (AI rules, IMAP, SMTP free; mail &gt; 90 days is $0.25/GB-month past 1 GB). See <Link to="/pricing">Pricing</Link>.</li>
          <li><strong>Domains:</strong> 100 per workspace (10 unverified at once). Write to <code>{addresses.support}</code> for more.</li>
          <li><strong>New workspace ramp:</strong> 500-recipient evaluation, then 24 h growth starting at 1,000 recipients/hour.</li>
        </ul>
      </Section>
    </>,
  },
]
