import { AUTOMATION, LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, gap, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs Mailjet (/compare/mailjet): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// Mailjet's own pages: on CHECKED: the monthly prices in its help centre's price update of 9 September 2026 (its pricing
// page opens on annual billing; its monthly figures there are the same), and each plan's overage and account sharing in
// its help centre.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const MAILJET = 'https://www.mailjet.com/pricing/'
const PRICES = 'https://documentation.mailjet.com/hc/en-us/articles/25750983876763-Mailjet-Subscription-Pricing-Update-September-9-2026'
const OVERAGE = 'https://documentation.mailjet.com/hc/en-us/articles/8625025643803-Mailjet-Subscription-Management'
const tier = (size: number, cents: number, row: string, overage: number, overageRow: string): Tier =>
  ({ size, cents, overage, source: read(PRICES, `Plan | USD Monthly / Annual | … ${row}`), overageSource: read(OVERAGE, `The price per additional 1,000 emails beyond any plan limit is: … ${overageRow}`) })
const free = read(MAILJET, 'Free $ 0 /month 6,000 emails/month 200 emails per day … 1,000 contacts')
// Every size Mailjet sells its plans at. Past a plan's emails Mailjet bills each extra 1,000 at the plan's rate, so a
// smaller plan plus that can cost less than the next one up.
const offer: Offer = {
  id: 'mailjet', vendor: 'Mailjet', name: 'Mailjet', pricing: MAILJET, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails sent', payg: ' plus overage',
  beyond: { text: 'Custom, by quote', source: read(MAILJET, 'Custom Custom Enterprise Plans for high-volume senders … Get a quote') },
  plans: [
    { name: 'Free', note: '200 a day', tiers: [{ size: 6_000, cents: 0, source: free }] },
    { name: 'Starter', tiers: [tier(8_000, 900, 'Starter | $9.00 / $8.10', 258, 'Starter 8k | $2.58')] },
    { name: 'Essential', tiers: [
      tier(15_000, 1_900, 'Essential 15k | $19.00 / $17.10', 258, 'Essential 15k | $2.58'),
      tier(50_000, 4_000, 'Essential 50k | $40.00 / $36.00', 152, 'Essential 50k | $1.52'),
    ] },
    { name: 'Premium', tiers: [
      tier(15_000, 2_900, 'Premium 15k | $29.00 / $26.10', 258, 'Premium 15k | $2.58'),
      tier(50_000, 5_900, 'Premium 50k | $59.00 / $53.10', 152, 'Premium 50k | $1.52'),
      tier(100_000, 11_200, 'Premium 100k | $112.00 / $100.80', 139, 'Premium 100k | $1.39'),
      tier(250_000, 26_500, 'Premium 250k | $265.00 / $238.50', 125, 'Premium 250k | $1.25'),
      tier(500_000, 49_900, 'Premium 500k | $499.00 / $449.10', 120, 'Premium 500k | $1.20'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [10_000, 100_000, 500_000]
export const mailjet: Entry = {
  slug: 'mailjet',
  vendor: 'Mailjet',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  // 8,000 (Mailjet's smallest paid plan; its free plan holds up to 6,000, where Nightmail costs up to $0.20), 10,000,
  // then every size Mailjet's page sells up to its last (500,000; past it Mailjet quotes).
  steps: [8_000, 10_000, ...tierSizes(offer, 15_000, Infinity)],
  lead: 'Mailjet sells a monthly allowance of email and charges for each 1,000 past it. Nightmail charges for each email.',
  assume: 'One recipient each, nothing received, Mailjet’s cheapest plan, or a smaller one plus its overage where that costs less. Starter’s prices are for up to 2,000 stored contacts, and Mailjet saves each new recipient as one. Mailjet’s free plan sends up to 6,000 emails a month, 200 a day. List prices before tax.',
  rows: [
    fact('Receiving on every account', 'Receiving email on every account.', 'Mailjet’s Parse API starts on Premium 50k.', read('https://dev.mailjet.com/docs/email-api/parse-api/basic-setup', 'Parse API is available only for users on paid Mailjet plans (Premium 50k and above).'), 'Every account can receive email'),
    fact('Teammates at no charge', 'No charge for teammates.', 'Mailjet shares an account with other users on Premium and Custom only.', read('https://documentation.mailjet.com/hc/en-us/articles/360043000173-Account-Sharing', 'This feature is included in the following plans. X Free X Starter X Essential ✓ Premium ✓ Custom'), { shared: 'teammates' }),
    fact('Contacts at no charge', 'No charge for contacts.', 'Mailjet’s free plan holds 1,000 contacts and Starter 2,000; Essential and up have no limit.', read(MAILJET, 'Features include: 1,000 contacts … Everything from Free, plus: 2,000 contacts … Everything from Starter, plus: Unlimited contacts'), { shared: 'contacts' }),
  ],
  // Mailjet's readers first see the API, receiving and the team.
  panels: ['send', 'receive', 'team', 'contacts', 'free', 'agent', 'campaign'],
  // What Mailjet offers that Nightmail doesn't, read on its own pages on CHECKED (prices.ts, Gap).
  gaps: [
    gap('a dedicated IP', 'Mailjet offers one dedicated IP on request on its plans from 100,000 emails a month, and sells more on Custom.', /\bdedicated IPs?\b/i, read(MAILJET, 'Dedicated IP 1 IP available upon request, starting 100k plan 1 IP, option to buy more'), NO_DEDICATED_IP),
    gap('libraries for PHP, Ruby, Python, Go, Java and C#', 'Mailjet maintains libraries for PHP, Ruby, Python, Go, Java and C#.', LANGUAGES, read('https://dev.mailjet.com/docs/email-api/language-libraries/language-libraries', 'Mailjet maintains several wrappers and resources to make your life easier: … PHP NodeJS Ruby Python Golang Java C# / .NET'), TYPESCRIPT_SDK),
    gap('automations', 'Mailjet has automations on its plans above Essential.', AUTOMATION, read(MAILJET, 'Premium … Everything from Essential, plus: Advanced Statistics Automations … Custom … Everything from Premium, plus:')),
  ],
}
