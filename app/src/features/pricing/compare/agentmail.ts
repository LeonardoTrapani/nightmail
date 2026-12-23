import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, gap, readOn, type Entry, type Offer } from '../prices.ts'

// Nightmail vs AgentMail (/compare/agentmail): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// AgentMail's own pages (pricing.md is its pricing page's text) on CHECKED.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const AGENTMAIL = 'https://www.agentmail.to/pricing'
const PLANS = 'https://www.agentmail.to/pricing.md'
// The script of the pricing page's calculator, which holds how many inboxes a plan can add: 20 on Developer (30 in all) and
// 150 on Startup (300 in all). Past that it shows Enterprise, "Custom". Its blog says the same without the numbers: "Each
// plan has a ceiling on extra inboxes" (https://www.agentmail.to/blog/pay-as-you-go).
const CALCULATOR = 'https://www.agentmail.to/_next/static/immutable/chunks/3tzncznjtl6ji.js'
const ceilings = read(CALCULATOR, 'let o={free:{},developer:{inboxes:20},startup:{inboxes:150}}')
// Each plan's inboxes and emails a month, and more inboxes at $1 each on Developer and Startup. Free counts received
// mail too ("AgentMail Free likewise budgets 3,000 emails/month and 100/day across the inbox workload", its blog);
// whether Developer's 10,000 do isn't stated, so only its sends are counted here, which never prices it higher.
// Startup's pricing table names no monthly cap ("No separate cap"); its rate-limits page
// says 150,000, more than any size here sends. (Developer sells more emails too, $2 per 1,000; no
// size here needs them.) Startup is listed before Developer: where two plans cost the same, AgentMail's own calculator
// shows the larger one. AgentMail also sells its API per request with no subscription ("creating an inbox costs $2.00",
// https://docs.agentmail.to/integrations/x402.md); that page gives no price for a message, so it isn't priced here.
const inboxes = { per: 1, cents: 100, name: 'inboxes', source: read(PLANS, 'Inboxes: $1/month per inbox ($9.60/year on yearly plans). One more inbox, with its own address. … Available on Developer and Startup and billed with your plan, monthly or yearly.') }
const offer: Offer = {
  id: 'agentmail', vendor: 'AgentMail', name: 'AgentMail', pricing: AGENTMAIL, checked: CHECKED, unit: 'inboxes', ladder: 'complete',
  counts: 'inboxes, emails, domains and seats',
  beyond: { text: 'Enterprise, custom pricing', source: read(PLANS, '### Enterprise — Custom pricing For tailored solutions. - Everything in Startup tier - Unlimited inboxes available - Bulk discounts') },
  plans: [
    { name: 'Free', tiers: [{ size: 3, cents: 0, emails: 3_000, source: read(PLANS, '### Free — $0/month For getting started. - No credit card required - 3 inboxes - 1 custom domain - 3,000 emails/month - 100 emails/day') }] },
    { name: 'Startup', max: { size: 300, source: ceilings }, tiers: [{ size: 150, cents: 20_000, extra: inboxes, source: read(PLANS, '### Startup — $200/month For scaling teams. - 150 inboxes - 15,000 emails/day - 1,500 emails/5 minutes - 150 custom domains - 10 organization seats') }] },
    { name: 'Developer', max: { size: 30, source: ceilings }, tiers: [{ size: 10, cents: 2_000, sends: 10_000, extra: inboxes, source: read(PLANS, '### Developer — $20/month For individual developers. - 10 inboxes - 10,000 emails/month - 1,000 emails/day - 100 emails/5 minutes - 10 GB storage - 10 custom domains - 2 organization seats') }] },
  ],
}

const sizes: Entry['sizes'] = [10, 100, 300]
export const agentmail: Entry = {
  slug: 'agentmail',
  vendor: 'AgentMail',
  leastOf: 'AgentMail’s plans list',
  focus: 'agents',
  offer,
  model: { per: 'inbox', receivedPerInbox: 100, sentPerInbox: 50 },
  sizes,
  // From 10 inboxes (Developer) to 300 (Startup and 150 more, the most it sells).
  steps: [10, 25, 50, 100, 150, 250, 300],
  lead: 'AgentMail sells inboxes in plans, and more at $1 each. Nightmail charges for each email, not each inbox.',
  assume: 'Each inbox receives 100 emails and sends 50 a month. AgentMail’s cheapest plan, with more inboxes at $1 each where it needs them: up to 30 in all on Developer, and 300 on Startup. Its Free plan stops at 3 inboxes. AgentMail also takes payment per request, without a plan; that isn’t counted here. List prices before tax.',
  rows: [
    fact('Inboxes at no charge', 'No charge per inbox.', 'AgentMail’s Developer plan includes 10 and charges $1 a month for each one after that.', read(PLANS, '- 10 inboxes … Inboxes: $1/month per inbox')),
    fact('Domains at no charge', 'No charge per domain.', 'AgentMail’s Developer plan includes 10 custom domains and charges $2 a month for each one after that.', read(PLANS, '- 10 custom domains … Domains: $2/month per domain')),
    fact('Teammates at no charge', 'No charge for teammates.', 'AgentMail’s Developer plan includes 2 seats and charges $5 a month for each one after that.', read(PLANS, '- 2 organization seats … Seats: $5/month per seat'), { shared: 'teammates' }),
  ],
  // AgentMail's readers first see the agents' inboxes, receiving and the API.
  panels: ['agent', 'receive', 'send', 'free', 'domain', 'team', 'route'],
  // What AgentMail offers that Nightmail doesn't, read on its own pages (prices.ts, Gap).
  gaps: [
    gap('dedicated IPs', 'AgentMail offers dedicated IPs on its Enterprise plan.', /\bdedicated IPs?\b/i, read(PLANS, '### Enterprise — Custom pricing … - Dedicated IPs'), NO_DEDICATED_IP),
    gap('a client library for Python', 'AgentMail has a client library for Python.', LANGUAGES, read('https://www.agentmail.to/auth.md', 'SDKs: Python (`pip install agentmail`) and TypeScript (`npm install agentmail`) both read AGENTMAIL_API_KEY from the environment.'), TYPESCRIPT_SDK),
  ],
}
