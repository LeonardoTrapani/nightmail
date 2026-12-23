import { NO_DEDICATED_IP, fact, gap, readOn, tierSizes, type Entry, type Offer } from '../prices.ts'

// Nightmail vs CloudMailin (/compare/cloudmailin): a comparison's whole entry (prices.ts, Entry), on received email,
// which CloudMailin is for. Every figure was read on CloudMailin's own pages on CHECKED.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const CLOUDMAILIN = 'https://www.cloudmailin.com/plans-and-pricing'
// Each plan's received emails a month (the Corporate tiers from the data its pricing page draws them from). No overage
// is published: past a plan, it's the next one up. Plans also differ in message size (512 KB on Free, 2 MB on Starter,
// 10 MB on Professional, 50 MB from Premium), which these prices don't weigh. Dedicated lists a starting price and no
// number of emails, so it is no tier here.
const corporate = (size: number, cents: number, quote: string) => ({ size, cents, source: read(CLOUDMAILIN, quote) })
const offer: Offer = {
  id: 'cloudmailin', vendor: 'CloudMailin', name: 'CloudMailin', pricing: CLOUDMAILIN, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails received',
  beyond: { text: 'Dedicated from $1,499, or custom', source: read(CLOUDMAILIN, 'Dedicated From $1,499 /mo Dedicated cluster … Need something bespoke? Custom volumes, SLAs, or integration support') },
  plans: [
    { name: 'Free', tiers: [{ size: 10_000, cents: 0, source: read(CLOUDMAILIN, 'Free Plan 10,000 emails/mo · 512KB per message · No card required') }] },
    { name: 'Starter', tiers: [{ size: 10_000, cents: 2_500, source: read(CLOUDMAILIN, 'Starter $25 /mo 10,000 emails/mo 2MB per message') }] },
    { name: 'Professional', tiers: [{ size: 20_000, cents: 4_500, source: read(CLOUDMAILIN, 'Professional $45 /mo 20,000 emails/mo 10MB per message') }] },
    { name: 'Premium', tiers: [{ size: 40_000, cents: 8_500, source: read(CLOUDMAILIN, 'Premium $85 /mo 40,000 emails/mo 50MB per message') }] },
    { name: 'Corporate', tiers: [
      corporate(100_000, 20_000, '"title":"Corporate 100k","emails":100000,"priceLabel":"$200"'),
      corporate(500_000, 40_000, '"title":"Corporate 500k","emails":500000,"priceLabel":"$400"'),
      corporate(2_000_000, 80_000, '"title":"Corporate 2M","emails":2000000,"priceLabel":"$800"'),
      corporate(5_000_000, 129_900, '"title":"Corporate 5M","emails":5000000,"priceLabel":"$1,299"'),
      corporate(7_000_000, 179_900, '"title":"Corporate 7M","emails":7000000,"priceLabel":"$1,799"'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [20_000, 100_000, 2_000_000]
export const cloudMailin: Entry = {
  slug: 'cloudmailin',
  vendor: 'CloudMailin',
  focus: 'developer',
  offer,
  model: { per: 'received' },
  sizes,
  // From 20,000 received (up to its free 10,000 both cost $0; Nightmail receives 20,000 free) to 7,000,000, its last tier.
  steps: tierSizes(offer, 20_000, Infinity),
  lead: 'CloudMailin sells monthly allowances of received email, delivered to your app. Nightmail charges for each email received past its free allowance.',
  assume: 'Emails received, nothing sent, CloudMailin’s cheapest plan that lists the volume; message size limits not weighed. CloudMailin is free up to 10,000 received a month at 512 KB a message; Starter is $25 for the same 10,000 at 2 MB. CloudMailin also lists Dedicated from $1,499 a month, with no email volume given, so it isn’t priced here. List prices before tax.',
  rows: [
    fact('Your own domain on every workspace', 'Receive at your own domains on every workspace.', 'CloudMailin’s custom domains and catch-all receiving come with its paid plans.', read(CLOUDMAILIN, 'All paid plans include Custom Domains Use your own domain Catch-All Receiving *@yourdomain.com'), 'Your own domains on every account, even a free one'),
    fact('Campaigns and newsletters too', 'Campaigns and newsletters in the same account.', 'CloudMailin’s sending is for transactional email only.', read('https://docs.cloudmailin.com/outbound/', 'The CloudMailin outbound system only allows you to send transactional email messages. Marketing or bulk messages are not permitted.'), { shared: 'campaigns' }),
  ],
  // CloudMailin's readers first see receiving, routing and the allowances.
  panels: ['receive', 'route', 'free', 'agent', 'domain', 'send', 'campaign'],
  // What CloudMailin offers that Nightmail doesn't, read on its own page on CHECKED (prices.ts, Gap).
  gaps: [
    gap('dedicated IPs', 'CloudMailin lists access to dedicated IPs for high volume, at 100K+.', /\bdedicated IPs?\b/i, read('https://www.cloudmailin.com/solutions/email-api-for-high-volume-email', '100K+ High Volume Access to dedicated IPs, priority support, and enhanced deliverability monitoring for growing businesses.'), NO_DEDICATED_IP),
  ],
}
