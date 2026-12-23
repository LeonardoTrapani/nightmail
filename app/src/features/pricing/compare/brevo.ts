import { AUTOMATION, fact, gap, readOn, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs Brevo (/compare/brevo): a comparison's whole entry (prices.ts, Entry). Every figure was read on Brevo's
// own pages on CHECKED: the paid tiers and the contacts each stores on pricing.md, the Markdown copy its pricing page
// links to (the page itself prints each plan's first price, the same ones), and the free plan's daily limit on the
// pricing page.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const BREVO = 'https://www.brevo.com/pricing/'
const MD = 'https://www.brevo.com/pricing.md'
const FEATURES = 'https://www.brevo.com/pricing/see-all-features/'
// Brevo sells emails a month, and each tier stores so many contacts: here a tier's size is the contacts it stores and
// its sends the emails it includes, so the cheapest tier that holds both the list and four emails to each is its price.
// A tier's price is its plan's base price plus its row of the plan's recurring email credits, so its quote is the row
// with its contacts, the base price and that credits row. Professional's base is $350: the $499 pricing.md gives is its entry
// price, with the first credits ($149) in it.
const plan = (base: string) => (contacts: number, cents: number, sends: number, credits: string, holds: string): Tier =>
  ({ size: contacts, cents, sends, source: read(MD, `${holds} … ${base} … Recurring email credits … ${credits}`) })
const starter = plan('| Starter | `starter` | \\$9.00 |')
const STARTER_HOLDS = '| Starter | 20,000 to 100,000 emails | 500,000 |'
const standard = plan('| Standard | `business` | \\$18.00 |')
const STANDARD_HOLDS = '| Standard | 20,000 to 500,000 emails | 500,000 |'
const FIRST_CREDITS = '| 1–150,000 | \\$149.00 |'
const professional = plan('the Professional price is the entry price, i.e. the base plan price plus the first Recurring email credits tier (1–150,000 emails per month). … | Professional | `pro` | \\$499.00 |')
const pro = (contacts: number, cents: number, sends: number, credits: string) =>
  professional(contacts, cents, sends, credits === FIRST_CREDITS ? credits : `${FIRST_CREDITS} … ${credits}`, '| Professional | All tiers | 2,000,000 |')
const daily = read(BREVO, 'Free forever, no credit card needed … When you create an account, you will automatically have a Free plan to upload your contacts. Once we approve your account for sending, you can start sending up to 300 emails per day.')
const freeStores = read(MD, 'Plan id: `marketing-plan-free` … Marketing contacts … Pricing model: `per_unit` (included quantity: 100,000)')
// Free stores 100,000 contacts but sends at most 300 emails a day, and an issue goes to the whole list in a day: so it
// holds a newsletter of at most 300 subscribers (size), and stores is Brevo's own limit.
const offer: Offer = {
  id: 'brevo', vendor: 'Brevo', name: 'Brevo', pricing: BREVO, checked: CHECKED, unit: 'contacts', ladder: 'complete',
  counts: 'emails a month and contacts stored',
  beyond: { text: 'Enterprise, custom pricing', source: read(MD, '| Enterprise | `enterprise` | Custom / contact sales | Custom / contact sales |') },
  plans: [
    { name: 'Free', note: '300 emails a day', tiers: [{ size: 300, stores: { size: 100_000, source: freeStores }, cents: 0, source: daily }] },
    { name: 'Starter', tiers: [
      starter(500, 900, 5_000, '| 1–5,000 | \\$0 |', '| Starter | 5,000 emails | 500 |'),
      starter(1_500, 1_700, 10_000, '| 5,001–10,000 | \\$8.00 |', '| Starter | 10,000 emails | 1,500 |'),
      starter(2_500, 2_500, 15_000, '| 10,001–15,000 | \\$16.00 |', '| Starter | 15,000 emails | 2,500 |'),
      starter(500_000, 3_200, 20_000, '| 15,001–20,000 | \\$23.00 |', STARTER_HOLDS),
      starter(500_000, 3_900, 30_000, '| 20,001–30,000 | \\$30.00 |', STARTER_HOLDS),
      starter(500_000, 4_600, 40_000, '| 30,001–40,000 | \\$37.00 |', STARTER_HOLDS),
      starter(500_000, 5_600, 50_000, '| 40,001–50,000 | \\$47.00 |', STARTER_HOLDS),
      starter(500_000, 6_500, 60_000, '| 50,001–60,000 | \\$56.00 |', STARTER_HOLDS),
      starter(500_000, 7_400, 80_000, '| 60,001–80,000 | \\$65.00 |', STARTER_HOLDS),
      starter(500_000, 8_200, 100_000, '| 80,001–100,000 | \\$73.00 |', STARTER_HOLDS),
    ] },
    { name: 'Standard', tiers: [
      standard(500, 1_800, 5_000, '| 1–5,000 | \\$0 |', '| Standard | 5,000 emails | 500 |'),
      standard(1_500, 3_500, 10_000, '| 5,001–10,000 | \\$17.00 |', '| Standard | 10,000 emails | 1,500 |'),
      standard(2_500, 4_900, 15_000, '| 10,001–15,000 | \\$31.00 |', '| Standard | 15,000 emails | 2,500 |'),
      standard(500_000, 6_900, 20_000, '| 15,001–20,000 | \\$51.00 |', STANDARD_HOLDS),
      standard(500_000, 7_900, 30_000, '| 20,001–30,000 | \\$61.00 |', STANDARD_HOLDS),
      standard(500_000, 8_900, 40_000, '| 30,001–40,000 | \\$71.00 |', STANDARD_HOLDS),
      standard(500_000, 9_700, 50_000, '| 40,001–50,000 | \\$79.00 |', STANDARD_HOLDS),
      standard(500_000, 10_400, 60_000, '| 50,001–60,000 | \\$86.00 |', STANDARD_HOLDS),
      standard(500_000, 11_900, 80_000, '| 60,001–80,000 | \\$101.00 |', STANDARD_HOLDS),
      standard(500_000, 13_900, 100_000, '| 80,001–100,000 | \\$121.00 |', STANDARD_HOLDS),
      standard(500_000, 17_900, 150_000, '| 100,001–150,000 | \\$161.00 |', STANDARD_HOLDS),
      standard(500_000, 24_900, 250_000, '| 150,001–250,000 | \\$231.00 |', STANDARD_HOLDS),
      standard(500_000, 30_900, 350_000, '| 250,001–350,000 | \\$291.00 |', STANDARD_HOLDS),
      standard(500_000, 42_900, 500_000, '| 350,001–500,000 | \\$411.00 |', STANDARD_HOLDS),
    ] },
    { name: 'Professional', tiers: [
      pro(2_000_000, 49_900, 150_000, FIRST_CREDITS),
      pro(2_000_000, 59_900, 250_000, '| 150,001–250,000 | \\$249.00 |'),
      pro(2_000_000, 69_900, 500_000, '| 250,001–500,000 | \\$349.00 |'),
      pro(2_000_000, 99_900, 1_000_000, '| 500,001–1,000,000 | \\$649.00 |'),
      pro(2_000_000, 147_900, 2_000_000, '| 1,000,001–2,000,000 | \\$1,129.00 |'),
      pro(2_000_000, 186_300, 3_000_000, '| 2,000,001–3,000,000 | \\$1,513.00 |'),
      pro(2_000_000, 217_000, 4_000_000, '| 3,000,001–4,000,000 | \\$1,820.00 |'),
      pro(2_000_000, 244_700, 5_000_000, '| 4,000,001–5,000,000 | \\$2,097.00 |'),
      pro(2_000_000, 286_600, 6_000_000, '| 5,000,001–6,000,000 | \\$2,516.00 |'),
      pro(2_000_000, 328_500, 7_000_000, '| 6,000,001–7,000,000 | \\$2,935.00 |'),
      pro(2_000_000, 370_500, 8_000_000, '| 7,000,001–8,000,000 | \\$3,355.00 |'),
      pro(2_000_000, 454_300, 10_000_000, '| 8,000,001–10,000,000 | \\$4,193.00 |'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [1_000, 10_000, 100_000]
export const brevo: Entry = {
  slug: 'brevo',
  vendor: 'Brevo',
  aka: 'Sendinblue',
  aside: { text: 'Brevo used to be called Sendinblue.', source: read('https://www.brevo.com/blog/becoming-brevo/', 'From Sendinblue to Brevo: Introducing our new name & brand') },
  focus: 'newsletter',
  offer,
  model: { per: 'contact', sendsPerContact: 4, seats: 1 },
  sizes,
  // Every list size where Brevo's price changes, past the 300 subscribers its Free plan reaches: the most each tier
  // holds (its contacts, or a quarter of its emails), to the 125,000 that Standard's 500,000 emails reach.
  steps: [...new Set([...offer.plans.flatMap(plan => plan.tiers.map(t => Math.min(t.size, (t.sends ?? Infinity) / 4))), ...sizes])].filter(size => size > 300 && size <= 125_000).sort((a, b) => a - b),
  lead: 'Brevo prices by emails a month, with a cap on contacts. Nightmail prices by email.',
  assume: 'Four emails a month to each subscriber, each issue sent in one day, 1 teammate, Brevo’s cheapest plan that holds them. Its free plan stores up to 100,000 contacts and sends up to 300 emails a day. List prices before tax.',
  rows: [
    fact('Contacts at no charge', 'No charge for contacts.', 'Brevo’s 5,000-email tier stores 500 contacts, its 10,000-email tier 1,500 and its 15,000-email tier 2,500; from 20,000 emails, Starter and Standard store 500,000 and Professional 2,000,000.', read(MD, '| Starter | 5,000 emails | 500 | | Starter | 10,000 emails | 1,500 | | Starter | 15,000 emails | 2,500 | | Starter | 20,000 to 100,000 emails | 500,000 | | Standard | 5,000 emails | 500 | | Standard | 10,000 emails | 1,500 | | Standard | 15,000 emails | 2,500 | | Standard | 20,000 to 500,000 emails | 500,000 | | Professional | All tiers | 2,000,000 |'), { shared: 'contacts' }),
  ],
  // A newsletter's readers first see the list, the contacts and what keeps it clean.
  panels: ['campaign', 'contacts', 'hygiene', 'ready', 'team', 'free', 'send'],
  // What Brevo offers that Nightmail doesn't, read on its pricing and feature pages on GAPS_READ's day (prices.ts, Gap).
  gaps: [
    gap('signup forms', 'Brevo has branded forms that capture leads, on every plan, Free included.', /\bforms?\b/i, GAPS_READ(FEATURES, 'Custom signup forms Create branded forms to capture leads and grow your list. Automatically trigger follow-up emails as soon as someone signs up. Included Included Included Included Included')),
    gap('landing pages', 'Brevo has landing pages, with 1 page included on Standard.', /\blanding pages?\b/i, GAPS_READ(BREVO, 'Landing pages Create standalone campaign pages without a developer. 1 page included')),
    gap('marketing automation', 'Brevo has multi-step marketing automations, for up to 2,000 contacts on Free and Starter and any number from Standard up.', AUTOMATION, GAPS_READ(FEATURES, 'Multichannel automation Create multi-step marketing automations that connect email, SMS and more—so you can engage customers seamlessly across their entire journey. Limited to 2,000 contacts Limited to 2,000 contacts Unlimited Unlimited Unlimited')),
  ],
}
