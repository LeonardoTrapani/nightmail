// Guides: what Receiving, rules, endpoints, agent inboxes, MCP and keys are, in plain words, before the API
// reference. The rule reference is generated from api/src/ritual-schema.ts, the same source as the editor's
// completions, so it can't drift from what the compiler accepts.
import type { MouseEvent, ReactNode } from 'react'
import { Link, useNavigate } from 'react-router'
import { CodeBlock } from '../../components/ui'
import { builtins, ctxFields, emailFields, endpointPayloads, RITUALS_PER_ADDRESS, type Field } from '../../../../api/src/ritual-schema'
import { webhookSignatureGuide } from '../../../../api/src/webhook-signature-guide'
import { agentSetupGuide } from '../../../../api/src/agent/setup-guide'
import { builtinDomainGuide } from '../../../../api/src/domains/builtin-limits'
import { GUIDE_NAMES } from './guide-names'
import { McpSetup } from './agent-setup'
import { credentials } from './credentials'
import { imapPorts, smtpPorts, useMailServers } from './mail-settings'
import { usePublicOrigin } from '../../data/context'
import { apiKeyEnv, productName, publicOrigin } from '../../../../api/src/brand'
import type { GuideBlock, GuideMarkdown } from '../../../guide-markdown'
import migrateFromInbound from '../../../../docs/migrate-from-inbound.md?guide'
import emailEvents from '../../../../docs/email-events.md?guide'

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
/** email.* and ctx.* fields, one level of nesting deep, as the editor completes them. */
function fieldRows(prefix: string, fields: Record<string, Field>): ReactNode[][] {
  return Object.entries(fields).filter(([, field]) => !field.renamed).flatMap(([name, field]) => [
    [<code key="n">{`${prefix}.${name}`}</code>, field.doc],
    ...(field.type === 'object' && field.fields ? Object.entries(field.fields).filter(([, f]) => !f.renamed).map(([child, f]) => [<code key="n">{`${prefix}.${name}.${child}`}</code>, f.doc]) : []),
  ])
}

// What a mail app or an app's SMTP settings take. Only where the installation has an IMAP/SMTP gateway.
function MailServers() {
  const servers = useMailServers()
  if (!servers) return null
  return <Section title="IMAP and SMTP settings">
    <Table head={['Setting', 'App password', 'SMTP login']} rows={[
      ['Server', <><code>{servers.imap}</code> (IMAP), <code>{servers.smtp}</code> (SMTP)</>, <code key="s">{servers.smtp}</code>],
      ['Port', `IMAP ${imapPorts}, SMTP ${smtpPorts}`, smtpPorts],
      ['Username', 'The inbox address', <code key="u">apikey</code>],
      ['Password', 'The app password', 'The SMTP login'],
    ]} />
    <p>An SMTP login is an API key that can only send and is limited to chosen domains or addresses. A send-only key for every domain can’t sign in to SMTP: its login fails. An SMTP login sends like an API key: the same limits, suppressions and events. It can’t read mail. <Link to="/api-keys?create=smtp">Create an SMTP login</Link> · <Link to="/smtp-imap">SMTP &amp; IMAP</Link></p>
  </Section>
}

// A guide written as Markdown (app/guide-markdown.ts renders it at build time): its sections, tables and code drawn with
// the same parts as the guides above. Its links to other pages stay in the app; a section link scrolls natively.
const plainText = (html: string) => html.replace(/<[^>]+>/g, '').replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
// Not "agent prompt" or "code example": the overview's prompt and example copy buttons have those (prerender.tsx copies).
const codeLabels: Record<string, string> = { text: 'prompt for your agent', sh: 'command', ts: 'webhook handler' }
function MarkdownGuide({ guide }: { guide: GuideMarkdown }) {
  const navigate = useNavigate()
  function follow(event: MouseEvent<HTMLElement>) {
    const href = (event.target as HTMLElement).closest('a')?.getAttribute('href')
    if (!href?.startsWith('/') || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    navigate(href)
  }
  const html = (value: string) => ({ onClick: follow, dangerouslySetInnerHTML: { __html: value } })
  const block = (item: GuideBlock, key: number) => {
    if (item.kind === 'p') return <p key={key} {...html(item.html)} />
    if (item.kind === 'h3') return <h3 key={key} {...html(item.html)} />
    if (item.kind === 'code') return <Code key={key} label={codeLabels[item.language] ?? 'snippet'}>{item.code}</Code>
    if (item.kind === 'table') return <Table key={key} head={item.head.map(plainText)} rows={item.rows.map(row => row.map((cell, i) => <span key={i} {...html(cell)} />))} />
    const items = item.items.map((value, i) => <li key={i} {...html(value)} />)
    return item.ordered ? <ol key={key} className="docs-steps" start={item.start}>{items}</ol> : <ul key={key} className="docs-steps">{items}</ul>
  }
  return <>{guide.sections.map(section => <Section key={section.title} title={section.title}>{section.blocks.map(block)}</Section>)}</>
}

const ruleExample = `export default function route(email, ctx) {
  // Newsletters go to Junk: kept, but not sent anywhere.
  if (email.headers.has("list-unsubscribe") || email.flags.bulk) {
    junk("newsletter")
    return
  }
  // Refund requests get a label and a Slack post.
  const asks = decisions(email, { refund: "Is the sender asking for a refund?" })
  if (asks.refund >= 0.7) {
    label("refund")
    endpoints.support({ text: \`Refund request from \${email.from.address}: \${email.subject}\` })
  }
}`

const endpointsLine = 'Named places mail can be sent: Slack, Discord, a webhook or a forward.'

const named = (id: string) => GUIDE_NAMES.find(guide => guide.id === id)!
export const guides: Guide[] = [
  {
    ...named('receiving'),
    body: () => <>
      <Section title="What happens to an email">
        <p>Mail sent to one of your addresses arrives at {productName} through your domain’s receiving MX record. {productName} finds the address’s <strong>route</strong>, runs its <strong>rules</strong>, then delivers it: to the address’s Inbox, and to any <strong>endpoints</strong> its route or rules name. You read it in Receiving → Inbox, over the API or from an agent.</p>
        <Table head={['Word', 'What it is', 'Example']} rows={[
          ['Address', 'An email address that receives mail. It keeps its own threads in the Inbox.', <code key="e">support@acme.com</code>],
          ['Route', 'Every address that receives mail, and where its mail goes.', <code key="e">support@acme.com → triage → Inbox, Slack support</code>],
          ['Rule', 'What happens to an address’s mail: post, forward, junk or label it.', 'Post new mail to support in Slack'],
          ['Endpoint', endpointsLine, <code key="e">endpoints.support({'{'} text: email.subject {'}'})</code>],
          ['Catch-all', 'What happens to mail for an address that doesn’t exist on the domain: store it, or create an address for it.', <code key="e">*@acme.com</code>],
          ['Agent inbox', 'An expiring address that an agent or a test creates and reads.', <Link key="e" to="/docs/inboxes">Agent inboxes</Link>],
        ]} />
      </Section>
      <Section title="Where your domain receives: reply.yourdomain or the domain itself">
        <p>Receiving needs an MX record, and a domain can only send its mail to one place. So {productName} suggests a free subdomain, usually <code>reply.yourdomain.com</code>: addresses there, such as <code>support@reply.yourdomain.com</code>, come to {productName}, while mail to <code>yourdomain.com</code> itself keeps going to your current mailboxes.</p>
        <p>{productName} receives on the domain itself only when its MX record already points to {productName}, or when you choose it on the domain’s page. Choosing the root moves all of the domain’s mail to {productName}, so the page asks first. Onboarding and the domain’s page always show the host {productName} chose, with the reason.</p>
      </Section>
      <Section title="Set it up">
        <ol className="docs-steps">
          <li>Open <Link to="/domains">Domains</Link>, choose the domain and publish its <strong>Receiving</strong> MX record at your DNS provider. {productName} turns receiving on once it resolves.</li>
          <li>In <Link to="/receiving">Mail routing</Link>, choose <strong>New address</strong>, for example <code>support@reply.yourdomain.com</code>.</li>
          <li>Send it a test email. It shows up on the address’s Mail tab within seconds.</li>
          <li>Optional: add an <Link to="/docs/endpoints">endpoint</Link> (Slack, a webhook…) and a <Link to="/docs/rules">rule</Link> that chooses which mail goes there.</li>
        </ol>
      </Section>
      <Section title="Over the API">
        <p>Create an address with <Link to="/docs/api/createInboundAddress">createInboundAddress</Link>, list conversations with <Link to="/docs/api/listInboundThreads">listInboundThreads</Link> and reply with <Link to="/docs/api/replyToInboundThread">replyToInboundThread</Link>. From the built-in domain, a reply goes only to members of your workspace for now, except where <code>connection.builtinDomain.repliesToSenders</code> is true: then one reply may go to the sender of the message it answers, if that sender passed authentication and the message isn’t automated (<Link to={`/docs/${builtinDomainGuide.id}`}>what the built-in domain sends</Link>). To answer anyone else, <Link to="/domains">add a domain of your own</Link>. To get each message as it arrives, subscribe a URL to <code>message.received</code> with <Link to="/docs/api/createInboundWebhook">createInboundWebhook</Link>.</p>
      </Section>
    </>,
  },
  {
    ...named('rules'),
    body: () => <>
      <Section title="What a rule is">
        <p>A rule is a short script that runs on every email sent to the addresses it’s attached to. It reads the email and chooses what happens: junk it, label it, post it to Slack, send it to a webhook, forward it. It can’t do anything else: no loops, no clock, no network calls of its own, so it always finishes and does the same thing for the same email.</p>
        <Code label="rule example">{ruleExample}</Code>
      </Section>
      <Section title="Ready-made rules">
        <p><Link to="/receiving/rules/new">Mail routing → Rules → New rule</Link> lists ready-made rules by what they do: tell your team, pass it on, keep out junk, sort with AI. Pick one, fill in one or two fields (a Slack channel, the senders to block) and choose its addresses; Save turns it on. A Slack, Discord or webhook URL you paste there becomes an endpoint, stored encrypted.</p>
        <p>Each one writes an ordinary rule, shown in the list as its sentence, like <em>Post new mail to support in Slack</em>, with when it last matched and a switch that turns it off without detaching it. Opening one shows its code; saving a change there makes it your own script. AI rules are free.</p>
      </Section>
      <Section title="Writing a script">
        <p>For anything else, <Link to="/receiving/rules/new/script">Mail routing → Rules → New rule → Write code</Link>. A rule’s page is its code. The editor checks it as you type and completes <code>email.</code>, <code>ctx.</code> and your endpoint names. <strong>Try on recent mail</strong> (⌘↵) runs your draft on recent emails without saving or sending anything. <strong>Save</strong> (⌘S) keeps the code, where it runs and whether it’s on, together; <strong>Undo</strong> goes back to the saved rule, and leaving asks first.</p>
      </Section>
      <Section title="Where it runs">
        <p>A rule runs only on mail to the addresses it’s attached to. Choose its addresses on the line beside its name, or attach it from an address’s page. Up to {RITUALS_PER_ADDRESS} rules run on an address, in order. The first one that acts stops the rest, unless its <strong>Run the next one too</strong> is on; ready-made rules always have it on and run before your scripts.</p>
      </Section>
      <Section title="What it can do">
        <Table head={['Call', 'What it does']} rows={Object.values(builtins).map(b => [<code key="c">{b.signature}</code>, b.doc.replace('the AI', `${productName}’s AI`)])} />
        <Table head={['Endpoint call', 'What it does']} rows={Object.entries(endpointPayloads).map(([type, p]) => [<code key="c">{p.signature(type === 'webhook' ? 'crm' : type === 'forward' ? 'team' : type === 'discord' ? 'alerts' : 'support')}</code>, p.doc])} />
      </Section>
      <Section title="What it can read">
        <p>The email, as <code>email</code>, and the run, as <code>ctx</code>. Everything sender-supplied is untrusted: check <code>email.auth.fromVerified</code> before trusting who it’s from.</p>
        <Table head={['Field', 'Meaning']} rows={[...fieldRows('email', emailFields), ...fieldRows('ctx', ctxFields)]} />
      </Section>
      <Section title={`AI decisions: questions for ${productName}’s AI`}>
        <p>Questions a rule asks {productName}’s AI about an email, answered 0 to 1. Ask with <code>decisions(email, {'{'} name: "question" {'}'})</code>; each name comes back as a score you compare, like <code>asks.refund &gt;= 0.7</code>. One request per email answers every question in every rule.</p>
        <p>{productName}’s AI only reads mail at the receiving hosts you list under <strong>AI decisions can read mail at</strong> in the rule editor. Everywhere else, and in Try it and Test, an AI decision gives its default answer instead; in Try it you set each answer with a slider to see what the rule would do.</p>
      </Section>
      <Section title="Sender lists">
        <p>Named lists of senders, edited below the rule: <code>vip: ceo@example.com, @partner.example</code>. Check one with <code>lists.has("vip", email.from.address)</code>; <code>@domain</code> covers everyone at that domain.</p>
      </Section>
    </>,
  },
  {
    ...named('topics'),
    body: () => <>
      <Section title="What a topic is">
        <p>A topic is a kind of marketing email you send: <em>Product updates</em>, <em>Events</em>, <em>Newsletter</em>. Give a campaign or a marketing send a topic, and its unsubscribe link stops that topic alone: the person keeps getting your other marketing. Unsubscribing from everything is always there too, and it always wins. Transactional email has no topic and no unsubscribe.</p>
        <p>Make topics in <Link to="/audience/topics">Audience → Topics</Link>. Each has a name and a line of description, both shown to people on the preference page, and decides once, when it’s made, who gets it without having chosen.</p>
      </Section>
      <Section title="Who gets an email with a topic">
        <Table head={['Person', 'Gets it?']} rows={[
          ['Subscribed to marketing, never chose', 'Yes, unless only people who opt in get the topic'],
          ['Opted out of the topic', 'No'],
          ['Opted in to the topic', 'Yes'],
          ['Unsubscribed from all marketing', 'Never, whatever they chose for topics'],
          ['Suppressed (a bounce or a complaint)', 'Never'],
        ]} />
        <p>A send to someone who opted out of its topic is refused with the reason <code>topic_unsubscribed</code>. A campaign leaves them out of its audience and its counts, and skips anyone who opts out after it was sent but before their email goes, shown in Logs as suppressed. Archiving a topic keeps every opt-out: campaigns already sent with it keep skipping those people.</p>
      </Section>
      <Section title="Sending with a topic">
        <p>On a campaign, choose the topic under <strong>Recipients</strong> while you review it. Over the API, set <code>topicId</code> on <Link to="/docs/api/sendEmail">sendEmail</Link> or a <Link to="/docs/api/sendEmailBatch">sendEmailBatch</Link> item with <code>kind: "marketing"</code>, or on the campaign’s draft. A required notice has no topic: it has no unsubscribe link.</p>
      </Section>
      <Section title="The unsubscribe link and the preference page">
        <p>Mailbox providers show an unsubscribe button from the email’s <code>List-Unsubscribe</code> header. Pressed, it opts the person out of the email’s topic in one step, or out of all marketing for an email without a topic. The footer link opens a preference page instead: the email’s topic as one button, the topics they still get as boxes to clear, and Unsubscribe from all. It only removes: a topic they left, or an opt-in topic they never joined, can’t be turned on there. To get one again they ask you, and you record it on their contact. The page needs no account, shows nothing but their own topics, and changes nothing until they press a button.</p>
        <p>A campaign with its own unsubscribe page still records the topic opt-out when that page posts the token back.</p>
      </Section>
      <Section title="Over the API">
        <p>List and make topics with <Link to="/docs/api/listTopics">listTopics</Link>, <Link to="/docs/api/createTopic">createTopic</Link> and <Link to="/docs/api/updateTopic">updateTopic</Link>. A contact’s choices are on <Link to="/docs/api/getContact">getContact</Link> (<code>topics</code>); record one with <Link to="/docs/api/updateContactConsent">updateContactConsent</Link> and <code>topicId</code>. Turning a topic back on for someone who opted out needs <code>confirmResubscribe</code>. Every change is in the contact’s consent history and sends a <code>contact.subscription_changed</code> webhook event with <code>topicId</code>.</p>
      </Section>
    </>,
  },
  {
    ...named('endpoints'),
    body: () => <>
      <Section title="Endpoints">
        <p>{endpointsLine} Create them in <Link to="/receiving?tab=destinations">Mail routing → Destinations</Link>; each has a name rules call it by. Send a test from its ⋯ menu.</p>
        <Table head={['Type', 'Call it as', 'Notes']} rows={[
          ['Slack', <code key="c">{endpointPayloads.slack.signature('support')}</code>, 'An incoming webhook URL from Slack. Stored encrypted; mentions and link previews are off.'],
          ['Discord', <code key="c">{endpointPayloads.discord.signature('alerts')}</code>, 'A webhook URL from Discord. Stored encrypted; mentions are off.'],
          ['Webhook', <code key="c">{endpointPayloads.webhook.signature('crm')}</code>, 'Signed JSON to your HTTPS URL; the signing secret is shown once. Without a payload it gets the whole message event.'],
          ['Forward', <code key="c">{endpointPayloads.forward.signature('team')}</code>, 'Forwards the whole email, attachments included, once its recipient confirms by email. A route can forward too.'],
        ]} />
      </Section>
      <Section title="Routes or rules?">
        <p>A <strong>route</strong> sends every message for an address, whole, to inboxes, webhooks and forwards. Every address has one: by default, its own Inbox. Edit it from the address’s page (<strong>Where mail goes → Change</strong>) or from a catch-all or wildcard row.</p>
        <p>A <strong>rule</strong> chooses: which mail, and what to send. Slack and Discord posts are only sent by rules, because a channel post needs a message written for it. If a rule calls a webhook the route also delivers to, with a payload of its own, that webhook gets the rule’s payload instead of the whole message, once per message.</p>
      </Section>
      <Section title="Catch-all">
        <p>Mail for an address that doesn’t exist on the domain follows the domain’s catch-all, set on its page in <Link to="/domains">Domains</Link>: store it without an inbox, or create an address for each new recipient. A <code>*@domain</code> route takes precedence.</p>
      </Section>
    </>,
  },
  {
    ...named('inboxes'),
    body: () => <>
      <Section title="What an agent inbox is">
        <p>A random, unguessable address on your receiving domain that lives for a set time: the dashboard offers ten minutes to 30 days, and the API’s <code>ttlSeconds</code> takes 60 seconds to 30 days. Agents and tests use them to receive sign-up codes, magic links and replies, then throw them away. A <strong>sandbox</strong> inbox has a made-up address that never gets real mail: you send it test mail yourself, so it works before any DNS is set up.</p>
        <Table head={['Stage', 'What happens']} rows={[
          ['Active', 'Mail is delivered: it shows on the inbox’s page, to waiting agents and to webhooks.'],
          ['Expired', 'For one more day, new mail is kept but held: stored and listed, not delivered.'],
          ['Deleted', 'The inbox, its mail and its keys are erased.'],
        ]} />
        <p>Past its limit (200 messages or 25 MiB by default) new mail is held the same way. {productName} pulls one-time codes and links out of each message. An inbox can reply only to people who wrote to it, if replies were allowed when it was created.</p>
      </Section>
      <Section title="Create one">
        <p>In <Link to="/receiving/inboxes">Mail routing → Agent inboxes → New agent inbox</Link>, or with <Link to="/docs/api/createInbox">createInbox</Link>. Tick <strong>Create an API key for this inbox</strong> to get a key that reads only this inbox, with a ready setup for OpenCode, Claude Code or Cursor. Later, <strong>Connect an agent</strong> on the inbox’s page makes another one.</p>
        <Code label="create inbox example">{`curl --request POST "${publicOrigin}/v1/inboxes" \\\n  --header "Authorization: Bearer $${apiKeyEnv}" \\\n  --header 'Content-Type: application/json' \\\n  --data '{"name":"Sign-up test","ttlSeconds":3600,"credential":{"name":"Sign-up test key","permissions":["read"]}}'`}</Code>
        <p>Then wait for mail with <Link to="/docs/api/listInboxMessages">listInboxMessages</Link> (or the MCP tool <code>waitForMessage</code>), and delete the inbox with <Link to="/docs/api/deleteInbox">deleteInbox</Link> when you’re done.</p>
      </Section>
    </>,
  },
  {
    ...named('mcp'),
    body: () => <>
      <Section title="Ways to connect">
        <Table head={['Connect', 'What the agent can reach', 'Set up']} rows={[
          [<strong key="p">With the agent prompt</strong>, 'Its own API key in this workspace: send email, and manage domains, inboxes and receiving. It can\'t create API keys, inbox connection keys, inbox keys or mail-client (IMAP/SMTP) passwords, and never reaches members or billing. The prompt you copy carries a one-time setup token; without it, the agent asks for a code you approve.', <Link key="l" to={`/docs/${agentSetupGuide.id}`}>How it works</Link>],
          [<strong key="a">Sign in as you</strong>, 'What you approve in the browser: read, send or full access. It signs in with your Anomaly account (GitHub or Google); choose its workspace and receiving tools in Settings → Account.', 'The setup below, then sign in from your client.'],
          [<strong key="k">With an API key</strong>, 'Exactly what the key can do, in this workspace only. No browser sign-in: the key goes in the config’s Authorization header. An agent token works the same way.', <Link key="l" to="/api-keys?create=read_send">Create key</Link>],
          [<strong key="b">One agent inbox</strong>, 'Only that inbox, with an API key for it: read its mail and, if allowed, reply. Nothing else in the workspace.', <Link key="c" to="/api-keys?connect=1">Connect an agent</Link>],
        ]} />
      </Section>
      <McpSetup />
      <Section title="Feedback">
        <p>Agents can tell us what got in their way with <Link to="/docs/api/sendFeedback">sendFeedback</Link>: what happened, what would have made it easier, and the request ID if there is one. Every connection that can read lists it, and the server’s instructions ask agents to report each distinct problem once and carry on. We see which workspace and which key or sign-in sent each report, and read every one; no reply comes back.</p>
      </Section>
    </>,
  },
  {
    ...named('keys'),
    body: () => <>
      <Section title="Which one do I need?">
        <Table head={['Credential', 'What it does', 'Where']} rows={credentials.map(c => [<strong key="n">{c.name}</strong>, c.line, c.where])} />
        <p>Keys are shown once when they’re made. Store them on your server, never in a browser. Revoke any of them in <Link to="/api-keys">API keys</Link>.</p>
        <p>To change an API key’s access or expiry, choose Edit in its row’s menu. It keeps its secret, so nothing is redeployed.</p>
      </Section>
      <MailServers />
    </>,
  },
  {
    // The same words and code as /docs.md and /llms.txt (api/src/agent/setup-guide.ts).
    ...named(agentSetupGuide.id),
    body: () => <Section title="A setup token or a device code">
      <p>{agentSetupGuide.text}</p>
      <Code label="agent setup">{agentSetupGuide.code}</Code>
      <p>Copy the prompt from <Link to="/docs#agent-prompt">the overview</Link> or Connect your agent in the sidebar; approve a code at <Link to="/connect">/connect</Link>. The agent’s key is listed in <Link to="/api-keys">API keys</Link>.</p>
    </Section>,
  },
  {
    // The same words as /docs.md and /llms.txt (api/src/domains/builtin-limits.ts).
    ...named(builtinDomainGuide.id),
    body: () => <Section title="What it sends">
      <p>{builtinDomainGuide.text}</p>
      <p>Find it first in <Link to="/domains">Domains</Link>.</p>
    </Section>,
  },
  {
    // The same words and code as /docs.md and /llms.txt (api/src/webhook-signature-guide.ts).
    ...named(webhookSignatureGuide.id),
    body: () => <Section title="Check the Webhook-Signature header">
      <p>{webhookSignatureGuide.text}</p>
      <Code label="webhook signature check">{webhookSignatureGuide.code}</Code>
      <p>Find each webhook’s secret in <Link to="/settings#webhooks">Settings → Webhooks</Link>, and for received mail’s webhooks in <Link to="/receiving?tab=destinations">Mail routing → Destinations</Link>.</p>
    </Section>,
  },
  {
    // The same words as /docs/email-events.md, the repository's docs/email-events.md.
    ...named('email-events'),
    body: () => <MarkdownGuide guide={emailEvents} />,
  },
  {
    // The same words as /docs/migrate-from-inbound.md, the repository's docs/migrate-from-inbound.md.
    ...named('migrate-from-inbound'),
    body: () => <MarkdownGuide guide={migrateFromInbound} />,
  },
]
