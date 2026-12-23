import { AUTOMATION, fact, formatCount, gap, nightmail, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs AWeber (/compare/aweber): a comparison's whole entry (prices.ts, Entry). Every figure was read on AWeber's
// own pages on CHECKED.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const AWEBER = 'https://www.aweber.com/pricing.htm'
const COST = 'https://docs.aweber.com/getting-started-with-aweber/aweber-information/how-much-does-aweber-cost'
const tier = (size: number, cents: number, sends: number, quote: string): Tier => ({ size, cents, sends, source: read(AWEBER, quote) })
const freePlan = read(COST, 'Up to 500 subscribers, with 3,000 sends included each month')
// Lite sends up to 10 times its tier's subscribers a month and Plus 12 times; past either, AWeber moves the account up a
// tier. Done For You is Plus with a setup fee, so it isn't a cheaper plan and isn't here. AWeber's help pages also name an
// Unlimited plan, but its pages gave no price on CHECKED, so it isn't here either and the fader stops at 100,000.
const offer: Offer = {
  id: 'aweber', vendor: 'AWeber', name: 'AWeber', pricing: AWEBER, checked: CHECKED, unit: 'contacts', ladder: 'complete',
  counts: 'subscribers and emails sent',
  beyond: { text: 'A quote from AWeber', source: read(AWEBER, 'Have a list of 100,000+ subscribers? Contact us or call us at 1-877-293-2371') },
  plans: [
    { name: 'Free', max: { size: 500, source: read(COST, 'Growing beyond 500 subscribers prompts an upgrade to a paid plan.') }, tiers: [{ size: 500, cents: 0, sends: 3_000, source: freePlan }] },
    { name: 'Lite', tiers: [
      tier(500, 1_500, 5_000, '500 5,000 $15.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(1_000, 2_500, 10_000, '1,000 10,000 $25.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(2_500, 3_500, 25_000, '2,500 25,000 $35.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(5_000, 6_000, 50_000, '5,000 50,000 $60.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(7_500, 8_500, 75_000, '7,500 75,000 $85.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(10_000, 10_000, 100_000, '10,000 100,000 $100.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(15_000, 15_000, 150_000, '15,000 150,000 $150.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(20_000, 18_500, 200_000, '20,000 200,000 $185.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(25_000, 21_000, 250_000, '25,000 250,000 $210.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(35_000, 27_500, 350_000, '35,000 350,000 $275.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(50_000, 37_500, 500_000, '50,000 500,000 $375.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(75_000, 50_000, 750_000, '75,000 750,000 $500.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(100_000, 60_000, 1_000_000, '100,000 1,000,000 $600.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(150_000, 92_000, 1_500_000, '150,000 1,500,000 $920.00 (Subscribers / Email Sends / Monthly Cost)'),
    ] },
    { name: 'Plus', tiers: [
      tier(500, 3_000, 6_000, '500 6,000 $30.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(1_000, 4_500, 12_000, '1,000 12,000 $45.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(2_500, 5_500, 30_000, '2,500 30,000 $55.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(5_000, 9_000, 60_000, '5,000 60,000 $90.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(7_500, 12_000, 90_000, '7,500 90,000 $120.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(10_000, 13_500, 120_000, '10,000 120,000 $135.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(15_000, 18_000, 180_000, '15,000 180,000 $180.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(20_000, 21_500, 240_000, '20,000 240,000 $215.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(25_000, 25_000, 300_000, '25,000 300,000 $250.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(35_000, 35_000, 420_000, '35,000 420,000 $350.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(50_000, 40_000, 600_000, '50,000 600,000 $400.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(75_000, 60_000, 900_000, '75,000 900,000 $600.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(100_000, 75_000, 1_200_000, '100,000 1,200,000 $750.00 (Subscribers / Email Sends / Monthly Cost)'),
      tier(150_000, 105_000, 1_800_000, '150,000 1,800,000 $1,050.00 (Subscribers / Email Sends / Monthly Cost)'),
    ] },
  ],
}

const sizes: Entry['sizes'] = [1_000, 10_000, 100_000]
export const aweber: Entry = {
  slug: 'aweber',
  vendor: 'AWeber',
  focus: 'newsletter',
  offer,
  model: { per: 'contact', sendsPerContact: 4, seats: 1 },
  sizes,
  // AWeber's Free plan holds 500 subscribers, so the fader starts at its next list size and runs through every one it
  // prices, to 100,000.
  steps: tierSizes(offer, 1_000, 100_000),
  lead: 'AWeber prices by subscribers. Nightmail prices by email.',
  assume: 'Four emails a month to each subscriber, 1 teammate, the cheapest of AWeber’s Free, Lite and Plus plans that holds them, billed monthly. Its Free plan holds up to 500 subscribers and 3,000 emails a month. List prices before tax.',
  rows: [
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent free every month.`, 'AWeber’s free plan is 3,000 emails a month, for up to 500 subscribers.', freePlan, { shared: 'free' }),
    fact('Teammates at no charge', 'No charge for teammates.', 'AWeber Lite includes 3 users.', read(AWEBER, 'Users Ultd Unlimited Ultd Unlimited 3'), { shared: 'teammates' }),
    fact('No send allowance', `One rate past the free allowance: ${nightmail.perThousand} per 1,000 emails, with no tiers.`, 'AWeber’s tiers include sends of 10 times their subscribers a month on Lite and 12 times on Plus.', read('https://docs.aweber.com/getting-started-with-aweber/aweber-information/how-many-messages-can-i-send-per-day', 'AWeber Plus: Each subscriber tier includes monthly sends equal to 12 times the number of subscribers in that tier. … AWeber Lite: Each subscriber tier includes monthly sends equal to 10 times the number of subscribers in that tier.'), `Every email is ${nightmail.perThousand} per 1,000, with no plan to outgrow`),
  ],
  // A newsletter's readers first see the list, the contacts and what keeps it clean.
  panels: ['campaign', 'contacts', 'hygiene', 'ready', 'team', 'free', 'domain'],
  // What AWeber offers that Nightmail doesn't, read on its own pages on GAPS_READ's day (prices.ts, Gap). The pricing
  // page's columns are Done For You, Plus and Lite.
  gaps: [
    gap('signup forms', 'AWeber makes signup forms to embed on your website, show as a pop-up or share as a hosted page.', /\bforms?\b/i, GAPS_READ('https://www.aweber.com/ai/signup-form.htm', 'Choose where the form shows on your website. Embed, pop-up, or hosted page.')),
    gap('landing pages', 'AWeber has landing pages: 3 on Lite, unlimited on Plus.', /\blanding pages?\b/i, GAPS_READ(AWEBER, 'Landing pages Ultd Unlimited Ultd Unlimited 3')),
    gap('a web archive', 'AWeber’s Newsletter Hub is a web archive where visitors can read the messages you’ve sent.', /\barchives?\b/i, GAPS_READ('https://docs.aweber.com/message-editors/messages/how-do-i-save-my-broadcast-messages-to-my-newslett', 'This feature allows visitors to access your previously sent messages and even sign up for your mailing list if they aren\'t already subscribed! The Newsletter Hub was previously named the Broadcast Archive.')),
    gap('automations', 'AWeber has email automations: 3 on Lite, unlimited on Plus.', AUTOMATION, GAPS_READ(AWEBER, 'Email automations Ultd Unlimited Ultd Unlimited 3')),
    gap('paid subscriptions', 'AWeber’s landing pages can sell subscriptions, paid through Stripe.', /\bpaid (?:subscriptions?|newsletters?)\b|\bsell subscriptions?\b/i, GAPS_READ('https://www.aweber.com/solutions/ecommerce.htm', 'The Ecommerce element in the AWeber drag-and-drop landing page editor supports one-time, subscription, and split payments through Stripe.')),
  ],
}
