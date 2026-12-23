import { mailchimp } from './mailchimp.ts'
import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, money, nightmail, readOn, type Entry, type Offer, type Plan } from '../prices.ts'

// Nightmail vs Mandrill (/compare/mandrill): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// Mailchimp's own pages on CHECKED. Mandrill is Mailchimp's transactional email (now called Mailchimp
// Transactional: `aside`, below), sold in blocks of 25,000 emails a month on top of a Mailchimp Standard or Premium
// plan, which these prices leave out. They are list prices: the page also offers new customers 50% off 40 blocks or more
// for 12 months.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const MANDRILL = 'https://mailchimp.com/pricing/transactional-email/'
const FEATURES = 'https://mailchimp.com/features/transactional-email/'
const BLOCK = 25_000
// Every block is priced at the rate for the number bought (its calculator: 20 blocks $400, 21 blocks $378, 40 blocks
// $720, 80 blocks $1,280), so more blocks can cost less than fewer: each number of blocks is a plan of its own here,
// and the cheapest one that holds a size is its price.
const BANDS = [
  { upTo: 20, cents: 2_000, source: read(MANDRILL, '1 to 20 blocks 1 to 500k emails $20/block $20 per block') },
  { upTo: 40, cents: 1_800, source: read(MANDRILL, '21 to 40 blocks 500k to 1M emails $18/block $18 per block') },
  { upTo: 80, cents: 1_600, source: read(MANDRILL, '41 to 80 blocks 1M to 2M emails $16/block $16 per block') },
  { upTo: 120, cents: 1_400, source: read(MANDRILL, '81 to 120 blocks 2M to 3M emails $14/block $14 per block') },
  { upTo: 160, cents: 1_200, source: read(MANDRILL, '121 to 160 blocks 3M to 4M emails $12/block $12 per block') },
  { upTo: Infinity, cents: 1_000, source: read(MANDRILL, '161+ blocks 4M+ emails $10/block $10 per block') },
]
const blocks = (n: number): Plan => {
  const band = BANDS.find(b => n <= b.upTo)!
  return { name: `${n} block${n === 1 ? '' : 's'}`, tiers: [{ size: n * BLOCK, cents: n * band.cents, source: band.source }] }
}
// Up to 161 blocks (4,025,000 emails), the first number at the page's last rate: 161 × $10 = $1,610 costs less than 135 to
// 160 blocks at $12, so it is the price from 3,350,001 emails, and every number past it costs more.
const offer: Offer = {
  id: 'mandrill', vendor: 'Mandrill', name: 'Mandrill', pricing: MANDRILL, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails sent, in blocks of 25,000',
  plans: Array.from({ length: 161 }, (_, i) => blocks(i + 1)),
}

// The Mailchimp plan it needs, at its smallest: the Standard plan's price for 500 contacts, from Mailchimp's own entry.
const standard = mailchimp.offer.plans.find(plan => plan.name === 'Standard')!.tiers.find(tier => tier.size === 500)!

const sizes: Entry['sizes'] = [10_000, 100_000, 1_000_000]
export const mandrill: Entry = {
  slug: 'mandrill',
  vendor: 'Mandrill',
  aka: 'Mailchimp Transactional',
  aside: { text: 'Mandrill was renamed Mailchimp Transactional in fall 2025.', source: read(FEATURES, 'Mandrill was the original name for Mailchimp\'s transactional email service. It was rebranded in fall 2025 to Mailchimp Transactional') },
  needs: 'the Mailchimp plan it needs',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  alternativesSizes: [50_000, 500_000, 1_000_000],
  // 10,000 emails (one block), then sizes up to 4,000,000 (161 blocks).
  steps: [10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 4_000_000],
  lead: 'Mandrill sells email in blocks of 25,000 a month, on top of a Mailchimp plan. Nightmail charges for each email.',
  assume: `One recipient each, nothing received, Mandrill’s cheapest number of blocks, without the Mailchimp plan it needs. With the smallest Mailchimp Standard plan, ${money(standard.cents)} a month for ${formatCount(standard.size)} contacts, one block comes to ${money(standard.cents + BANDS[0]!.cents)} a month. List prices before tax.`,
  rows: [
    fact('No plan to buy first', 'No plan to buy first.', 'Mandrill is an add-on to Mailchimp’s Standard and Premium plans.', read(MANDRILL, 'Transactional Email is available as an add-on to Mailchimp’s Standard and Premium plans, or the legacy Monthly Plan.'), { text: 'Works on its own, with no other plan to buy', brief: 'No plan to buy first' }),
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, 'Mandrill’s demo is 500 emails, once, to your own domain.', read('https://mailchimp.com/help/transactional-email-demo/', 'You can send up to 500 transactional emails to any email address on your verified domain. … The emails included with the demo do not expire or renew.'), { shared: 'free' }),
  ],
  // Mandrill's readers first see the API, the allowances and the campaigns it leaves to Mailchimp.
  panels: ['send', 'free', 'campaign', 'receive', 'agent', 'domain', 'route'],
  // What Mandrill offers that Nightmail doesn't, read on its own pages on GAPS_READ's day (prices.ts, Gap).
  gaps: [
    gap('a dedicated IP', 'Mandrill sells a dedicated IP for $29.95 a month.', /\bdedicated IPs?\b/i, GAPS_READ(MANDRILL, 'Add dedicated IP for $29.95 / month (Optional)'), NO_DEDICATED_IP),
    gap('transactional SMS', 'Mandrill sends SMS messages too, with an SMS Marketing plan as well as its email plan.', /\bSMS\b|\btext messages?\b/i, GAPS_READ('https://mailchimp.com/help/add-or-remove-transactional-email/', 'To use transactional SMS you’ll need both the Mailchimp Transactional email plan add-on and an SMS Marketing plan.')),
    gap('client libraries for PHP, Ruby and Python', 'Mandrill has client libraries for PHP, Ruby and Python.', LANGUAGES, GAPS_READ('https://mailchimp.com/developer/transactional/guides/quick-start/', 'To install the client library for your preferred language: cURL Node PHP Ruby Python'), TYPESCRIPT_SDK),
  ],
}
