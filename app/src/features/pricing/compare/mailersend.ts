import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, tierSizes, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs MailerSend (/compare/mailersend): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// MailerSend's own pages on CHECKED: each plan's price and overage on its pricing page (monthly billing; the page opens
// on yearly, 10% less), and its help centre for domains and inbound mail.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const MAILERSEND = 'https://www.mailersend.com/pricing'
const PRICES = 'https://www.mailersend.com/pricing.md'
const ADD_ONS = 'https://www.mailersend.com/help/plan-add-ons'
const tier = (size: number, cents: number, overage: number, quote: string): Tier => ({ size, cents, overage, source: read(MAILERSEND, quote) })
// Every size MailerSend's pricing page sells its plans at. Past a plan's emails MailerSend bills each extra 1,000 at the
// tier's rate, so a smaller plan plus that can cost less than the next one up (10,000 emails: Hobby's 5,000 plus 5 × $1.50).
// Starter's and Professional's quotes are the price list in the page's own HTML, which its slider reads.
const offer: Offer = {
  id: 'mailersend', vendor: 'MailerSend', name: 'MailerSend', pricing: MAILERSEND, checked: CHECKED, unit: 'emails', ladder: 'complete',
  counts: 'emails sent', payg: ' plus overage',
  beyond: { text: 'Enterprise, custom pricing', source: read(PRICES, 'Enterprise Price: Custom pricing — contact sales') },
  plans: [
    { name: 'Free', tiers: [{ size: 500, cents: 0, source: read(MAILERSEND, 'Free … Get started for free — includes: 500 emails /month Email API and SMTP relay') }] },
    { name: 'Hobby', tiers: [tier(5_000, 700, 150, 'Hobby … $7.00 /month 5,000 emails /month Extra usage $1.50 /1,000 emails')] },
    { name: 'Starter', tiers: [
      tier(50_000, 3_500, 130, "tooltip:'50K', starter_price:'35' … emails:'50000', starter_extra:'1.30'"),
      tier(100_000, 6_800, 130, "tooltip:'100K', starter_price:'68' … emails:'100000', starter_extra:'1.30'"),
      tier(250_000, 16_250, 110, "tooltip:'250K', starter_price:'162.50' … emails:'250000', starter_extra:'1.10'"),
      tier(500_000, 32_500, 110, "tooltip:'500K', starter_price:'325' … emails:'500000', starter_extra:'1.10'"),
      tier(1_000_000, 60_000, 100, "tooltip:'1M', starter_price:'600' … emails:'1000000', starter_extra:'1.00'"),
    ] },
    { name: 'Professional', tiers: [
      tier(50_000, 11_000, 130, "tooltip:'50K' … pro_price:'110' … emails:'50000' … pro_extra:'1.30'"),
      tier(100_000, 14_000, 130, "tooltip:'100K' … pro_price:'140' … emails:'100000' … pro_extra:'1.30'"),
      tier(250_000, 27_500, 100, "tooltip:'250K' … pro_price:'275' … emails:'250000' … pro_extra:'1.00'"),
      tier(500_000, 52_500, 80, "tooltip:'500K' … pro_price:'525' … emails:'500000' … pro_extra:'0.80'"),
      tier(1_000_000, 100_000, 60, "tooltip:'1M' … pro_price:'1000' … emails:'1000000' … pro_extra:'0.60'"),
      tier(1_500_000, 135_000, 60, "tooltip:'1.5M' … pro_price:'1350' … emails:'1500000' … pro_extra:'0.60'"),
      tier(2_000_000, 160_000, 50, "tooltip:'2M' … pro_price:'1600' … emails:'2000000' … pro_extra:'0.50'"),
    ] },
  ],
}

const sizes: Entry['sizes'] = [10_000, 100_000, 1_000_000]
export const mailerSend: Entry = {
  slug: 'mailersend',
  vendor: 'MailerSend',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  // Hobby's 5,000 emails, then 10,000, then every plan size MailerSend's page lists from 50,000 to its last
  // (Professional's 2,000,000; past it MailerSend quotes).
  steps: [5_000, 10_000, ...tierSizes(offer, 50_000, Infinity)],
  lead: 'MailerSend sells a monthly allowance of email and charges for each 1,000 past it. Nightmail charges for each email.',
  // The free plan's 100 a day: https://www.mailersend.com/help/plans-features-and-limits, read on CHECKED ("send up to 500
  // emails a month for free, with a daily limit of 100 emails").
  assume: 'One recipient each, nothing received, MailerSend’s cheapest plan, or a smaller one plus its overage where that costs less. MailerSend limits each account’s overage a month; its support can remove the limit. MailerSend’s free plan is 500 emails a month, at most 100 a day. List prices before tax.',
  rows: [
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, 'MailerSend’s free plan is 500 emails a month.', offer.plans[0]!.tiers[0]!.source, { shared: 'free' }),
    fact('A free allowance for received email', `Received email has its own ${formatCount(nightmail.freeReceived)} free a month.`, 'MailerSend counts each received email it forwards or posts to your endpoint as a sent email.', read('https://www.mailersend.com/help/inbound-route', 'Inbound emails are free to receive but are counted towards your monthly usage when forwarded or posted to your endpoint URL. One forward is equivalent to one sent email.'), { shared: 'free' }),
    fact('Domains at no charge', 'No charge per domain.', 'MailerSend’s Starter includes 10 domains, and each extra one costs $4 a month.', read(ADD_ONS, 'Each plan includes a number of domains that you can add and verify for sending with your account. … Starter 10 … Starter plans and above can purchase up to 50 additional domains through the Domain spaces add-on. Each additional domain costs $4/month.')),
  ],
  // MailerSend's readers first see the API, the allowances and receiving.
  panels: ['send', 'free', 'receive', 'domain', 'route', 'agent', 'campaign'],
  // What MailerSend offers that Nightmail doesn't, read on its own pages on GAPS_READ (prices.ts, Gap).
  gaps: [
    gap('dedicated IPs', 'MailerSend sells dedicated IPs for $50 a month each, on request, on Professional and Enterprise; Enterprise includes one.', /\bdedicated IPs?\b/i, GAPS_READ(ADD_ONS, 'The dedicated IP add-on is available to Professional (excluding the Professional trial) and Enterprise plans (Enterprise plans also have 1 dedicated IP included) for $50/month per IP. If you are a high-volume sender with at least 1 authenticated domain, you can request a dedicated IP by contacting our customer support team'), NO_DEDICATED_IP),
    gap('an SMS API', 'MailerSend has an SMS API for the USA and Canada, on Starter and above.', /\bSMS\b|\btext messages?\b/i, GAPS_READ(PRICES, 'Starter … SMS API (USA and Canada)')),
    gap('SDKs for PHP, Python, Go, Ruby and Java', 'MailerSend has SDKs for PHP, Python, Go, Ruby and Java, as well as Node.js.', LANGUAGES, GAPS_READ('https://developers.mailersend.com/general', 'Install a MailerSend SDK, configure your API token, and send your first email in PHP, Node.js, Python, Go, Ruby, or Java.'), TYPESCRIPT_SDK),
  ],
}
