import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs SMTP2GO (/compare/smtp2go): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// SMTP2GO's own pages on CHECKED. The prices are
// the monthly ones in the plan data embedded in its pricing page ($15 for 10,000); the static cards beside it show other
// figures for Starter ($10), which aren't used, and "Custom" for Premier, whose $1,300 for 5,000,000 is only in that data.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const SMTP2GO = 'https://www.smtp2go.com/pricing/'
const QUESTIONS = 'https://www.smtp2go.com/blog/smtp2go-questions-answered'
const tier = (size: number, cents: number, overage: number, quote: string): Tier => ({ size, cents, overage, source: read(SMTP2GO, quote) })
const free = read(SMTP2GO, 'Free Plan … For testing & sending low volumes. Limited to 200 emails/day. … 1,000 emails/mo … Extra emails not permitted')
// Every size in that data, by emails a month, with the monthly price ("1") and the price per extra email. Past a paid
// plan's emails SMTP2GO bills each extra 1,000 at the tier's rate (up to three times the plan's emails, which no price here
// reaches), so a smaller plan plus that can cost less than the next one up. Its page puts Premier over 3,000,000, so
// 5,000,000 is Premier and 3,000,000 is still Professional.
const offer: Offer = {
  id: 'smtp2go', vendor: 'SMTP2GO', name: 'SMTP2GO', pricing: SMTP2GO, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails sent', payg: ' plus overage',
  // Its support site refuses a direct read: this is a copy of 7 Dec 2026.
  beyond: { text: 'Custom plan, over 5,000,000 a month', source: read('https://support.smtp2go.com/hc/en-gb/articles/20483715021081-Billing-Pricing-and-Plans-FAQ', 'ranging from 10,000 emails per month, to 5 million emails per month. If a higher monthly volume is needed, please reach out to our support team … to discuss options for a custom plan to suit your sending needs.') },
  plans: [
    { name: 'Free', note: '200 a day', tiers: [{ size: 1_000, cents: 0, source: free }] },
    { name: 'Starter', tiers: [
      tier(10_000, 1_500, 120, '"10000":{"1":{"record_id":202,"price":15,"has_private_ip":false,"price_per_extra_email":0.0012}'),
      tier(50_000, 3_000, 100, '"50000":{"1":{"record_id":206,"price":30,"has_private_ip":false,"price_per_extra_email":0.001}'),
    ] },
    { name: 'Professional', tiers: [
      tier(100_000, 7_500, 85, '"100000":{"1":{"record_id":225,"price":75,"has_private_ip":true,"price_per_extra_email":0.00085}'),
      tier(250_000, 17_000, 70, '"250000":{"1":{"record_id":230,"price":170,"has_private_ip":true,"price_per_extra_email":0.0007}'),
      tier(500_000, 28_000, 60, '"500000":{"1":{"record_id":235,"price":280,"has_private_ip":true,"price_per_extra_email":0.0006}'),
      tier(1_000_000, 52_000, 50, '"1000000":{"1":{"record_id":240,"price":520,"has_private_ip":true,"price_per_extra_email":0.0005}'),
      tier(3_000_000, 90_000, 40, '"3000000":{"1":{"record_id":245,"price":900,"has_private_ip":true,"price_per_extra_email":0.0004}'),
    ] },
    { name: 'Premier', tiers: [
      tier(5_000_000, 130_000, 35, '"5000000":{"1":{"record_id":250,"price":1300,"has_private_ip":true,"price_per_extra_email":0.00035} … Premier Custom … Over 3,000,000 emails/mo'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [10_000, 100_000, 1_000_000]
export const smtp2go: Entry = {
  slug: 'smtp2go',
  vendor: 'SMTP2GO',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  // Every paid plan size in the page's data, 10,000 to 5,000,000.
  steps: tierSizes(offer, 10_000, Infinity),
  lead: 'SMTP2GO sells a monthly allowance of email and charges for each 1,000 past it. Nightmail charges for each email.',
  assume: 'One recipient each, nothing received, SMTP2GO’s cheapest plan, or a smaller one plus its overage where that costs less. Its free plan is 1,000 emails a month, 200 a day. List prices before tax.',
  rows: [
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, 'SMTP2GO’s free plan is 1,000 emails a month, 200 a day.', free, { shared: 'free' }),
    fact('Campaigns and contacts', 'Campaigns and newsletters, with no charge for contacts.', 'SMTP2GO doesn’t manage contacts.', read(QUESTIONS, 'Can I upload contacts? We do not cater to contact management at this point in time.'), [{ shared: 'campaigns' }, { shared: 'contacts' }]),
  ],
  // SMTP2GO's readers first see the API, the allowances and the campaigns it leaves out.
  panels: ['send', 'free', 'campaign', 'contacts', 'receive', 'agent', 'domain'],
  // What SMTP2GO offers that Nightmail doesn't, read on its own pages on GAPS_READ (prices.ts, Gap).
  gaps: [
    gap('a dedicated IP', 'SMTP2GO includes a dedicated IP address on plans from 100,000 emails a month.', /\bdedicated IPs?\b/i, GAPS_READ(QUESTIONS, 'A dedicated IP address is included automatically on all plans from 100,000 emails per month and above.'), NO_DEDICATED_IP),
    gap('SMS', 'SMTP2GO sends SMS messages from its API on paid plans, at an additional charge.', /\bSMS\b|\btext messages?\b/i, GAPS_READ('https://developers.smtp2go.com/docs/api-features-guide', 'Customers on paid-level plans can send SMS messages to single or multiple recipients, up to a maximum of 100 destination addresses at a time. … Sending SMS messages does incur additional charges.')),
    gap('client libraries for .NET, Go, Python, PHP, Ruby and Rust', 'SMTP2GO has client libraries for .NET, Go, Python, PHP, Ruby and Rust.', LANGUAGES, GAPS_READ('https://developers.smtp2go.com/docs/official-libraries', 'The available libraries include: .NET (Visual Studio NuGet) Go Python Node.js PHP Ruby / Ruby on Rails Rust'), TYPESCRIPT_SDK),
  ],
}
