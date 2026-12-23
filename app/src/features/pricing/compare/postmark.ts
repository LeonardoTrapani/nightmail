import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs Postmark (/compare/postmark): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// Postmark's own pages on CHECKED: the plans and their overage in the script its pricing page draws them from, whose
// address has a hash that changes when Postmark deploys.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const POSTMARK = 'https://postmarkapp.com/pricing'
// Its free Developer plan, below every size here: /free-email-api lists it (docs/free.ts).
const FREE = read(POSTMARK, 'Everyone starts on our free Developer plan, which includes 100 emails every month. And it never expires or runs out.')
const SCRIPT = 'https://postmarkapp.com/dist/js/pricing.b5d20d2216d25281b3ea.js'
const tier = (size: number, cents: number, overage: number, quote: string): Tier => ({ size, cents, overage, source: read(SCRIPT, quote) })
const users = (count: number | null) => ({ count, source: read(POSTMARK, 'Number of Users Up to 6 users Up to 4 users Up to 6 users Unlimited users') })
// Every size Postmark's pricing page sells each plan at. Past a plan's emails Postmark bills each extra 1,000 at the
// plan's rate ("Extra emails"), so a smaller plan plus that can cost less than the next one up. Its free plan's 100
// emails a month is below every size here.
const offer: Offer = {
  id: 'postmark', vendor: 'Postmark', name: 'Postmark', pricing: POSTMARK, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails sent and received', payg: ' plus extra emails',
  beyond: { text: 'Custom pricing', source: read(POSTMARK, 'Hey Big Sender! Let’s work together to improve your deliverability. Contact our sales team to discuss custom pricing options.') },
  plans: [
    { name: 'Free', tiers: [{ size: 100, cents: 0, source: FREE }] },
    { name: 'Basic', seats: users(4), tiers: [
      tier(10_000, 1_500, 180, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Basic",volume:[… {amount:X.range[0],min:X.range[0],max:X.range[1],base_price:15,overagesPrice:1.8}'),
      tier(50_000, 5_500, 180, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Basic",volume:[… {amount:X.range[1],min:X.range[1],max:X.range[2],base_price:55,overagesPrice:1.8}'),
      tier(125_000, 11_500, 180, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Basic",volume:[… {amount:X.range[2],min:X.range[2],max:X.range[3],base_price:115,overagesPrice:1.8}'),
      tier(300_000, 24_500, 170, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Basic",volume:[… {amount:X.range[3],min:X.range[3],max:X.range[4],base_price:245,overagesPrice:1.7}'),
      tier(700_000, 45_500, 170, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Basic",volume:[… {amount:X.range[4],min:X.range[4],max:X.range[5],base_price:455,overagesPrice:1.7}'),
      tier(1_500_000, 77_500, 170, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Basic",volume:[… {amount:X.range[5],min:X.range[5],max:X.range[6],base_price:775,overagesPrice:1.7}'),
    ] },
    { name: 'Pro', seats: users(6), tiers: [
      tier(10_000, 1_650, 130, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Pro",volume:[… {amount:X.range[0],min:X.range[0],max:X.range[1],base_price:16.5,overagesPrice:1.3}'),
      tier(50_000, 6_050, 130, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Pro",volume:[… {amount:X.range[1],min:X.range[1],max:X.range[2],base_price:60.5,overagesPrice:1.3}'),
      tier(125_000, 12_650, 130, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Pro",volume:[… {amount:X.range[2],min:X.range[2],max:X.range[3],base_price:126.5,overagesPrice:1.3}'),
      tier(300_000, 26_950, 125, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Pro",volume:[… {amount:X.range[3],min:X.range[3],max:X.range[4],base_price:269.5,overagesPrice:1.25}'),
      tier(700_000, 50_050, 125, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Pro",volume:[… {amount:X.range[4],min:X.range[4],max:X.range[5],base_price:500.5,overagesPrice:1.25}'),
      tier(1_500_000, 85_250, 120, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Pro",volume:[… {amount:X.range[5],min:X.range[5],max:X.range[6],base_price:852.5,overagesPrice:1.2}'),
    ] },
    { name: 'Platform', seats: users(null), tiers: [
      tier(10_000, 1_800, 120, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Platform",volume:[… {amount:X.range[0],min:X.range[0],max:X.range[1],base_price:18,overagesPrice:1.2}'),
      tier(50_000, 6_600, 120, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Platform",volume:[… {amount:X.range[1],min:X.range[1],max:X.range[2],base_price:66,overagesPrice:1.2}'),
      tier(125_000, 13_800, 120, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Platform",volume:[… {amount:X.range[2],min:X.range[2],max:X.range[3],base_price:138,overagesPrice:1.2}'),
      tier(300_000, 29_400, 115, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Platform",volume:[… {amount:X.range[3],min:X.range[3],max:X.range[4],base_price:294,overagesPrice:1.15}'),
      tier(700_000, 54_600, 115, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Platform",volume:[… {amount:X.range[4],min:X.range[4],max:X.range[5],base_price:546,overagesPrice:1.15}'),
      tier(1_500_000, 93_000, 115, 'range:[1e4,5e4,125e3,3e5,7e5,15e5,3e6] … name:"Platform",volume:[… {amount:X.range[5],min:X.range[5],max:X.range[6],base_price:930,overagesPrice:1.15}'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [10_000, 125_000, 1_500_000]
export const postmark: Entry = {
  slug: 'postmark',
  vendor: 'Postmark',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  // Every size Postmark's page sells, from 10,000 (its smallest paid plan) to 1,500,000 (past it, extra emails at the plan's rate, and
  // custom pricing from 3,000,000).
  steps: tierSizes(offer, 10_000, Infinity),
  lead: 'Postmark sells a monthly allowance of email and charges for each 1,000 past it. Nightmail charges for each email.',
  assume: 'One recipient each, nothing received, Postmark’s cheapest plan, or a smaller one plus its extra emails where that costs less. Postmark’s Free plan is 100 emails a month, below every size here. List prices before tax.',
  rows: [
    fact('A free allowance for received email', `Received email has its own ${formatCount(nightmail.freeReceived)} free a month.`, 'Postmark counts each processed inbound message as an email.', read('https://postmarkapp.com/support/article/1107-how-does-monthly-pricing-work', 'A sent Transactional or Broadcast message, a Sandboxed test message, and a processed Inbound message all count as 1 email.'), { shared: 'free' }),
    // The plans' feature table marks the Inbound Email row with icons: the quote gives each cell's mark in brackets.
    fact('Receiving on every account', 'Receiving on every account.', 'Postmark’s Basic plan doesn’t include inbound processing; its Free, Pro and Platform plans do.', read(POSTMARK, 'Features Free Basic Pro Platform … Inbound Email [Free: included] [Basic: not-included] - [Pro: included] [Platform: included]'), 'Every account can receive email'),
    fact('Teammates at no charge', 'No charge for teammates.', 'Postmark Basic allows up to 4 users and Pro up to 6; Platform has no limit.', users(4).source, { shared: 'teammates' }),
  ],
  // Postmark's readers first see the API, receiving and the allowances.
  panels: ['send', 'receive', 'free', 'team', 'agent', 'domain', 'campaign'],
  // What it offers that Nightmail doesn't, read on its own pages on GAPS_READ (prices.ts, Gap).
  gaps: [
    gap('dedicated IPs', 'Postmark sells dedicated IPs from $50 a month each, on Pro and Platform, to customers sending 300,000 emails a month or more.', /\bdedicated IPs?\b/i, GAPS_READ(POSTMARK, 'Dedicated IPs Starts at $50 /month per IP Our fully managed dedicated IPs are available to customers sending 300,000 emails per month or more. Only available on Pro plans or higher'), NO_DEDICATED_IP),
    gap('weekly DMARC report digests', 'Postmark’s DMARC monitoring sends a free weekly email that summarizes the DMARC reports for your domains.', /\bDMARC (?:reports?|digests?|monitoring)\b/i, GAPS_READ('https://dmarc.postmarkapp.com/', 'A free weekly email to help monitor & implement DMARC')),
    gap('libraries for Python, Ruby, .NET, Java and PHP', 'Postmark has official libraries for Python, Ruby (and Rails), .NET, Java and PHP.', LANGUAGES, GAPS_READ('https://postmarkapp.com/developer/integration/official-libraries', 'Official libraries - TypeScript - Python SDK - Rails gem - Ruby gem - .NET - Java - PHP'), TYPESCRIPT_SDK),
  ],
}
