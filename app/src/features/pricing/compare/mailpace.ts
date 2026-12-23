import { LANGUAGES, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs MailPace (/compare/mailpace): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// MailPace's own pages on CHECKED, and its rates in the Paddle prices its calculator loads. Its pricing page shows one
// plan (Scaling in Paddle): $10 a month covers the first 10,000 emails sent or received, and each 1,000 after that is $1 (the
// calculator's script: "this.emailsSent>1e4?this.basePrice+this.pricePerThousand*(this.emailsSent-1e4)/1e3:
// this.basePrice"). So 'points': the three sizes MailPace's comparison pages print a price for (10,000, 100,000 and
// 1,000,000), and between them that rate. The calculator stops at 1,000,000, and no page read prices more, so nothing
// past it is here. The homepage also has a smaller size, with no exact price: `aside` says it; no tier does.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const MAILPACE = 'https://mailpace.com/pricing'
const RATE = read('https://checkout.paddle.com/api/2.0/prices?product_ids=687241%2C%20687246&customer_country=US', '"product_title":"Scaling - Monthly","currency":"USD" … "list_price":{"gross":10.0,"net":10.0 … "product_title":"Scaling - 1k Add On (For landing page)","currency":"USD" … "list_price":{"gross":1.0,"net":1.0')
// MailPace's own price table: its Resend, Postmark and SendGrid comparison pages print the same one.
const TABLE = read('https://mailpace.com/compare/resend-alternative', 'Emails 10,000 100,000 1 Million MailPace $10 $100 $1000')
const PRINTED = [10_000, 100_000, 1_000_000]
const scaling = (size: number): Tier => ({ size, cents: 1_000 + (size - 10_000) / 1000 * 100, source: PRINTED.includes(size) ? TABLE : RATE })
const SIZES = [10_000, 20_000, 50_000, 100_000, 250_000, 500_000, 1_000_000]
// The same rate at sizes only the alternatives pages show (docs/alternatives.ts).
const PRICED = [...SIZES, 125_000, 300_000]
const offer: Offer = {
  id: 'mailpace', vendor: 'MailPace', name: 'MailPace', pricing: MAILPACE, checked: CHECKED, unit: 'emails', ladder: 'points',
  counts: 'emails sent and received',
  plans: [{ name: 'Scaling', tiers: PRICED.map(scaling) }],
}

const sizes: Entry['sizes'] = [10_000, 100_000, 1_000_000]
export const mailPace: Entry = {
  slug: 'mailpace',
  vendor: 'MailPace',
  aside: { text: 'MailPace’s homepage also lists 1,000 emails a month for under $4.', source: read('https://mailpace.com/', '1000 emails/month for under $4/month. Scaling plans from $10/month (10,000+ emails).') },
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  // From 10,000 emails (the first $10 covers them) to 1,000,000, where MailPace's calculator stops.
  steps: SIZES,
  lead: 'MailPace charges $10 a month for 10,000 emails, then $1 for each 1,000. It counts emails sent and received. Nightmail charges for each email.',
  assume: 'One recipient each, nothing received, MailPace’s Scaling plan: $10 for the first 10,000 emails and $1 for each 1,000 after that. MailPace’s free plan, up to 100 emails a month on request, is below every size here. List prices before tax.',
  rows: [
    { short: 'A free allowance for received email', text: `Received email has its own ${formatCount(nightmail.freeReceived)} free a month. MailPace bills it like sent email.`, source: read(MAILPACE, 'Pay only for emails you send or receive … We calculate the amount of emails you\'ve sent/received every billing period and add them onto your bill automatically.'), line: { shared: 'free' } },
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, 'MailPace’s free plan is up to 100 emails a month, on request.', read(MAILPACE, 'Is there a free trial? Yes! We have a secret free plan. Contact us via email if you\'d like to try us out (up to 100 emails/month).'), { shared: 'free' }),
    fact('Campaigns and newsletters', 'Campaigns and newsletters as well as transactional email.', 'MailPace allows transactional email only.', read('https://docs.mailpace.com/', 'MailPace can only be used for Transactional Email. Sending marketing emails, bulk newsletters or other non-transactional content is strictly prohibited.'), { shared: 'campaigns' }),
  ],
  // MailPace's readers first see the API, the allowances and receiving.
  panels: ['send', 'free', 'receive', 'campaign', 'agent', 'route', 'domain'],
  // What MailPace offers that Nightmail doesn't, read on its pricing page on CHECKED (prices.ts, Gap).
  gaps: [
    gap('libraries for Rails, Laravel, Python and Go', 'MailPace has libraries for Rails, Laravel, Python and Go.', LANGUAGES, read(MAILPACE, 'We have libraries for all the latest frameworks and languages (including Rails, Laravel, Node.js, Python, Go, and more).'), TYPESCRIPT_SDK),
  ],
}
