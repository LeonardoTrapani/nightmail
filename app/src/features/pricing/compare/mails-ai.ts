import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, gap, readOn, type Entry, type Offer } from '../prices.ts'

// Nightmail vs Mails.ai (/compare/mails-ai): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// Mails.ai's own pages on CHECKED.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const MAILSAI = 'https://mails.ai/pricing'
// Each plan's agents (one address each), and its sent emails and inbound replies a month, each counted on its own
// ("Every plan counts two things, emails and inbound replies, each with its own monthly allowance"). Scale's agents are
// unlimited. Prices are for monthly billing (a year is $200 on Pro, $990 on Scale). Sending stops at a plan's cap: there
// is no overage.
const offer: Offer = {
  id: 'mails-ai', vendor: 'Mails.ai', name: 'Mails.ai', pricing: MAILSAI, checked: CHECKED, unit: 'inboxes', ladder: 'complete',
  counts: 'agents, sent emails and inbound replies',
  plans: [
    { name: 'Free', tiers: [{ size: 1, cents: 0, sends: 3_000, receives: 3_000, source: read(MAILSAI, 'Free $0 / mo 3,000 emails / month 3,000 inbound replies / month 1 agent') }] },
    { name: 'Pro', tiers: [{ size: 5, cents: 2_000, sends: 50_000, receives: 50_000, source: read(MAILSAI, 'Pro $20 / mo 50K emails / month 50K inbound replies / month Send from your own domain (agent@yourcompany.com) 5 agents') }] },
    { name: 'Scale', tiers: [{ size: Infinity, cents: 9_900, sends: 250_000, receives: 500_000, source: read(MAILSAI, 'Scale $99 / mo 250K emails / month 500K inbound replies / month Unlimited agents — no per-inbox pricing') }] },
  ],
}

const sizes: Entry['sizes'] = [10, 100, 1_000]
export const mailsAi: Entry = {
  slug: 'mails-ai',
  vendor: 'Mails.ai',
  focus: 'agents',
  offer,
  model: { per: 'inbox', receivedPerInbox: 100, sentPerInbox: 50 },
  sizes,
  // From 5 inboxes (all Pro holds; Scale from 6) to 1,000. At 1 both are free.
  steps: [5, 10, 25, 50, 100, 250, 500, 1_000],
  lead: 'Mails.ai sells monthly plans by agents and email allowances. Free holds 1 agent, Pro holds 5 at $20 a month and Scale any number at $99. Nightmail charges for each email, not each inbox.',
  assume: 'Each inbox receives 100 emails and sends 50 a month, one agent each. Mails.ai’s cheapest plan that holds them; its Free plan holds 1 agent. List prices before tax.',
  rows: [
    fact('Receive at your own domain', 'Receive at your own domain.', 'Mails.ai’s DNS records cover sending only; mail to your domain reaches an agent only if your mail service forwards it.', read('https://mails.ai/docs/inbound.md', 'The DNS records mails.ai asks for cover sending only: mail written straight to `billing@acme.com` goes wherever that domain’s mail is delivered today, unless the agent is in forwarding mode and your mail service forwards it to the agent’s `forwarding_address`.'), { shared: 'domains' }),
    fact('Campaigns and newsletters too', 'Campaigns and newsletters on the same account.', 'Mails.ai refuses bulk marketing at its API.', read(MAILSAI, 'cold outreach and bulk marketing are refused at the API with a 422 cold_email_prohibited'), { shared: 'campaigns' }),
  ],
  // Mails.ai's readers first see the agents' inboxes, receiving and the domain.
  panels: ['agent', 'receive', 'domain', 'free', 'campaign', 'send', 'route'],
  // What Mails.ai offers that Nightmail doesn't, read on its pricing page on CHECKED (prices.ts, Gap).
  gaps: [
    gap('a dedicated IP', 'Mails.ai offers a dedicated IP on request on its Scale plan.', /\bdedicated IPs?\b/i, read(MAILSAI, 'What does a dedicated IP cost? It is available on request on the Scale plan rather than as a priced add-on'), NO_DEDICATED_IP),
    gap('a client library for Python', 'Mails.ai has a Python SDK beside its TypeScript one, on every plan.', LANGUAGES, read(MAILSAI, 'TypeScript and Python SDKs @mailsai/sdk on npm and mailsai on PyPI. Included Included Included Included'), TYPESCRIPT_SDK),
  ],
}
