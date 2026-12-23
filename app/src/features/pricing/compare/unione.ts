import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs UniOne (/compare/unione): a comparison's whole entry (prices.ts, Entry). Every figure was read on UniOne's
// own pricing page on CHECKED, or on the Markdown copy that page links to, which lists every Standard size in a table
// (the page itself shows one at a time, on a slider): its price, and the rate for each 1,000 past it.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const UNIONE = 'https://unione.io/en/pricing'
const PRICES = 'https://unione.io/pricing.md'
const tier = (size: number, cents: number, overage: number, row: string): Tier => ({ size, cents, overage, source: read(PRICES, `| Emails / month | Monthly price | Extra emails, per 1,000 | … ${row}`) })
// Every size UniOne sells Standard at. Past a plan's emails UniOne charges each extra 1,000 at the plan's rate, so a
// smaller plan plus that can cost less than the next one up (700,000 plus 300 × $0.50 is $450 at 1,000,000, against
// $600 for 1.5 million). Its 4-month trial isn't a plan, and StartUp 6K (what the trial becomes: 6,000 emails for $4,
// then $0.75 per 1,000) is below every size here and costs more than Standard at each of them.
const offer: Offer = {
  id: 'unione', vendor: 'UniOne', name: 'UniOne', pricing: UNIONE, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails sent', payg: ' plus overage',
  beyond: { text: 'Individual, contact sales', source: read(PRICES, '| 5,000,000+ | Individual | Individual | Individual | … Book a call to get the best price') },
  plans: [
    { name: 'Standard', tiers: [
      tier(10_000, 600, 75, '| 10,000 | $6 | $0.75 |'),
      tier(20_000, 1_100, 75, '| 20,000 | $11 | $0.75 |'),
      tier(50_000, 2_500, 75, '| 50,000 | $25 | $0.75 |'),
      tier(100_000, 4_000, 75, '| 100,000 | $40 | $0.75 |'),
      tier(150_000, 7_500, 70, '| 150,000 | $75 | $0.70 |'),
      tier(300_000, 15_000, 60, '| 300,000 | $150 | $0.60 |'),
      tier(700_000, 30_000, 50, '| 700,000 | $300 | $0.50 |'),
      tier(1_500_000, 60_000, 45, '| 1,500,000 | $600 | $0.45 |'),
      tier(3_000_000, 85_000, 30, '| 3,000,000 | $850 | $0.30 |'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [10_000, 100_000, 1_000_000]
export const uniOne: Entry = {
  slug: 'unione',
  vendor: 'UniOne',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  // Every size UniOne sells Standard at, from 10,000 to 3,000,000.
  steps: tierSizes(offer, 10_000, 3_000_000),
  lead: 'UniOne sells a monthly allowance of email and charges for each 1,000 past it. Nightmail charges for each email.',
  assume: 'One recipient each, nothing received, UniOne’s cheapest Standard plan, or a smaller one plus its overage where that costs less. Below these sizes, UniOne’s StartUp plan is 6,000 emails for $4 a month. List prices before tax.',
  rows: [
    // Its free trial: /free-email-api lists it (docs/free.ts).
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, 'UniOne’s free trial is four months of 6,000 emails a month, and needs a card.', read(UNIONE, 'Check out all our email delivery features with a four-month free trial. You\'ll get access to 6,000 monthly emails … A credit or debit card is required to activate the trial'), { shared: 'free' }),
    fact('Charged per email', 'Each email is charged as it’s sent, with no plan size to pick.', 'UniOne’s Standard plan starts at $6 a month for 10,000 emails.', read(UNIONE, 'Standard For 10,000 emails/month $6 / month 10 000 emails/month'), 'Pay for the emails you send, with no plan size to pick'),
  ],
  // UniOne's readers first see the API, the allowances and receiving.
  panels: ['send', 'free', 'receive', 'agent', 'campaign', 'domain', 'route'],
  // What UniOne offers that Nightmail doesn't, read on its pricing page (prices.ts, Gap).
  gaps: [
    gap('dedicated IPs', 'UniOne sells a dedicated IP for $40 a month, plus $20 once to set it up.', /\bdedicated IPs?\b/i, read(UNIONE, 'Dedicated IP $40/month + $20 one-time set-up fee per 1 dedicated IP address'), NO_DEDICATED_IP),
    gap('client libraries for seven more languages', 'UniOne has client libraries for Ruby, PHP, C#, Python, Java, Go and Rust, as well as Node.js.', LANGUAGES, read(UNIONE, 'Integration libraries for Ruby, PHP, C#, Node.js, Python, Java, Go, Rust'), TYPESCRIPT_SDK),
  ],
}
