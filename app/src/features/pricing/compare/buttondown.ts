import { AUTOMATION, fact, formatCount, gap, nightmail, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs Buttondown (/compare/buttondown): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// Buttondown's own pages on CHECKED: the paid prices from the table in its llms.txt, which the pricing page's calculator
// charges too (its script: /_next/static/chunks/).
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const BUTTONDOWN = 'https://buttondown.com/pricing'
const LLMS = 'https://buttondown.com/llms.txt'
const tier = (size: number, cents: number, quote: string): Tier => ({ size, cents, source: read(LLMS, quote) })
const free = read(BUTTONDOWN, 'Buttondown will cost you: Absolutely nothing for your first 100 subscribers. That price includes: Rich text or markdown editor Send from a custom domain Hosted newsletter archives Privacy-first')
const contactUs = read(LLMS, '| Custom quote | 100,000+ | — |')
const LARGE = '| $239 / $319 / $379 / $459 | Up to 40,000 / 60,000 / 80,000 / 100,000 | — |'
// One price per list size, or a bigger tier's price where a feature needs that tier (automations $29, teams and
// white-labeling $79). The calculator names no plans, so the paid one is "Paid" here. The prices assume at most one email
// a day to the whole list; four a month fits. At 100,000 subscribers the calculator asks you to get in touch, so the last
// size is 99,999.
const offer: Offer = {
  id: 'buttondown', vendor: 'Buttondown', name: 'Buttondown', pricing: BUTTONDOWN, checked: CHECKED, unit: 'contacts', ladder: 'complete',
  counts: 'active subscribers',
  beyond: { text: 'A custom quote', source: contactUs },
  plans: [
    { name: 'Free', max: { size: 100, source: free }, tiers: [{ size: 100, cents: 0, source: free }] },
    { name: 'Paid', max: { size: 99_999, source: contactUs }, tiers: [
      tier(1_000, 900, '| $9 | Up to 1,000 | Tags and segmentation, paid subscriptions, comments and surveys, analytics, RSS-to-email, email attachments |'),
      tier(5_000, 2_900, '| $29 | Up to 5,000 | Automations, sponsorships, archives on a custom domain, multiple newsletters |'),
      tier(10_000, 7_900, '| $79 | Up to 10,000 | Teams, white-labeling (remove Buttondown branding) |'),
      tier(20_000, 13_900, '| $139 | Up to 20,000 | — |'),
      tier(40_000, 23_900, LARGE),
      tier(60_000, 31_900, LARGE),
      tier(80_000, 37_900, LARGE),
      tier(99_999, 45_900, LARGE),
    ] },
  ],
}

const sizes: Entry['sizes'] = [1_000, 10_000, 80_000]
export const buttondown: Entry = {
  slug: 'buttondown',
  vendor: 'Buttondown',
  focus: 'newsletter',
  offer,
  model: { per: 'contact', sendsPerContact: 4, seats: 1 },
  sizes,
  // Buttondown is free to 100 subscribers, so the fader starts at its next list size and runs through every one it
  // prices up to 80,000.
  steps: tierSizes(offer, 1_000, 80_000),
  // The feature rule and its figures: LLMS, "The monthly price depends on your number of subscribers and the features you
  // use. You pay the higher of the two tiers.", read on CHECKED.
  lead: 'Buttondown prices by subscribers. Features can raise the price: you pay the higher of the subscriber tier and the feature tier, with automations from $29 and teams from $79 a month. Nightmail prices by email.',
  assume: 'Four emails a month to each subscriber, 1 teammate, Buttondown’s cheapest plan that holds them. Buttondown is free up to 100 subscribers. List prices before tax.',
  rows: [
    fact('No tiers', `One rate past the free allowance: ${nightmail.perThousand} per 1,000 emails, with no tiers.`, 'Buttondown’s price goes up in tiers as your subscribers do.', read(LLMS, 'The monthly price depends on your number of subscribers and the features you use. You pay the higher of the two tiers.')),
    fact('Teammates at no charge', 'No charge for teammates.', 'Buttondown’s teams feature starts at its $79 a month tier.', read(LLMS, '| $79 | Up to 10,000 | Teams, white-labeling (remove Buttondown branding) |'), { shared: 'teammates' }),
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent free every month.`, 'Buttondown is free for the first 100 subscribers.', free, { shared: 'free' }),
  ],
  // A newsletter's readers first see the list, the contacts and what keeps it clean.
  panels: ['campaign', 'contacts', 'hygiene', 'ready', 'team', 'free', 'domain'],
  // What it offers that Nightmail doesn't, read on its own pages on GAPS_READ (prices.ts, Gap).
  gaps: [
    gap('signup forms', 'Buttondown has signup forms you can embed on a webpage.', /\bforms?\b/i, GAPS_READ('https://docs.buttondown.com/building-your-subscriber-base', 'There are three main ways you can grow your subscriber base without writing a single line of code: sharing your newsletter\'s unique Buttondown URL embedding an HTML form on a webpage embedding an iFrame on a webpage')),
    gap('landing pages', 'Buttondown includes a landing page on every plan, the free one too, and more from its $29 a month tier.', /\blanding pages?\b/i, GAPS_READ('https://buttondown.com/features/landing-pages', 'Every Buttondown plan (including the free plan) includes landing pages. … Every newsletter gets the subscribe page above for free. When you want more than one — a standalone page built around a single campaign, book launch, or giveaway, each with its own styling, custom URL, and automatic tagging — that\'s Forms , available on the Standard plan and above.')),
    gap('a web archive', 'Buttondown has a web archive, where every issue gets its own page.', /\barchives?\b/i, GAPS_READ('https://buttondown.com/features/archives', 'Archives give every issue a permanent home on the web, so subscribers can browse your back catalog … Every email gets its own URL')),
    gap('automations', 'Buttondown has automations from its $29 a month tier.', AUTOMATION, GAPS_READ(LLMS, '| $29 | Up to 5,000 | Automations, sponsorships, archives on a custom domain, multiple newsletters |')),
    gap('paid subscriptions', 'Buttondown lets you charge for your newsletter through Stripe, from its $9 a month tier.', /\bpaid (?:subscriptions?|newsletters?)\b/i, GAPS_READ(LLMS, '| $9 | Up to 1,000 | Tags and segmentation, paid subscriptions, comments and surveys, analytics, RSS-to-email, email attachments | … Paid subscriptions via Stripe have no revenue share.')),
  ],
}
