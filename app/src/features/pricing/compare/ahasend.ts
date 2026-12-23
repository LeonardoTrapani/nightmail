import { AUTOMATION, LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, type Entry, type Offer, type Tier } from '../prices.ts'

// Nightmail vs AhaSend (/compare/ahasend): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// AhaSend's own pages on CHECKED (pricing.md is its pricing page's text). Pro is $10 a month with 25,000 emails, then
// $0.50 per 1,000 up to 1,000,000; its calculator shows the totals rounded up to whole dollars (50,000: $23), so these
// are the rates' exact sums (50,000: $10 + 25 × $0.50 = $22.50). Max costs more at every size here ($80 with 100,000,
// then the same $0.50). Past 1,000,000 AhaSend's page doesn't say whether its lower rates apply to every email or only
// to those past each band, so no price past it is here. So 'points': only these sizes.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const AHASEND = 'https://ahasend.com/pricing'
const PRICES = 'https://ahasend.com/pricing.md'
const RATES = read(PRICES, 'Pro … $10 / €9 / £8 per month, includes 25,000 emails per month. … 25,000 to 1,000,000 emails: $10 / €9 / £8 base, plus $0.50 / €0.45 / £0.40 per 1000 emails')
const pro = (size: number): Tier => ({ size, cents: 1_000 + Math.max(0, size - 25_000) / 1000 * 50, source: RATES })
const free = read(PRICES, 'Yes: 3 domains (Limited to 3 sending domains in the free plan) … Includes 1000 emails per month, up to a maximum of 1000 emails.')
const SIZES = [10_000, 20_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000]
// The same rate at sizes only the alternatives pages show (docs/alternatives.ts).
const PRICED = [...SIZES, 125_000, 300_000]
const offer: Offer = {
  id: 'ahasend', vendor: 'AhaSend', name: 'AhaSend', pricing: AHASEND, checked: CHECKED, unit: 'emails', ladder: 'points',
  counts: 'emails sent and received',
  plans: [
    { name: 'Free', startsAtZero: true, max: { size: 1_000, source: free }, tiers: [{ size: 1_000, cents: 0, source: free }] },
    { name: 'Pro', tiers: PRICED.map(pro) },
  ],
}

const sizes: Entry['sizes'] = [10_000, 100_000, 1_000_000]
export const ahasend: Entry = {
  slug: 'ahasend',
  vendor: 'AhaSend',
  focus: 'developer',
  offer,
  model: { per: 'email' },
  sizes,
  steps: SIZES,
  lead: 'AhaSend charges a monthly base with 25,000 emails, then for each 1,000 past it. Nightmail charges for each email.',
  assume: 'One recipient each, nothing received, AhaSend’s Pro: $10 a month with 25,000 emails, then $0.50 per 1,000. Its free plan stops at 1,000 emails a month. List prices before tax.',
  rows: [
    fact('A free allowance for received email', `Received email has its own ${formatCount(nightmail.freeReceived)} free a month.`, 'AhaSend counts each received email against the same allowance as sent.', read(PRICES, 'We count both outbound and inbound emails. … **Inbound emails:** Each email received by your domain counts as one email.'), { shared: 'free' }),
    fact('Free every month', `${formatCount(nightmail.freeSent)} sent and ${formatCount(nightmail.freeReceived)} received free every month.`, 'AhaSend’s free plan is 1,000 emails a month.', read(PRICES, 'you can start with a free account and send up to 1000 emails per month without providing your credit card information. … We offer a forever **free plan** that includes 1000 emails per month'), { shared: 'free' }),
  ],
  // AhaSend's readers first see the API, the allowances and receiving.
  panels: ['send', 'free', 'receive', 'route', 'agent', 'campaign', 'domain'],
  // What AhaSend offers that Nightmail doesn't, read on its own pages on CHECKED (prices.ts, Gap).
  gaps: [
    gap('dedicated IPs', 'AhaSend’s Pro plan includes a dedicated IP from 300,000 emails a month, and AhaSend sells one as an add-on from 100,000.', /\bdedicated IPs?\b/i, read('https://ahasend.com/docs/scale/dedicated-ips.md', 'Pro has an add-on from 100,000 emails a month; one IP is included from 300,000 emails a month on Pro or Max.'), NO_DEDICATED_IP),
    gap('a Go SDK', 'AhaSend has an official SDK for Go, and packages for Ruby on Rails, Symfony and Laravel.', LANGUAGES, read('https://ahasend.com/docs/index.md', 'the official Node.js and Go SDKs … Install ahasend-rails and send ActionMailer email through the API. … Install ahasend/symfony-mailer and send Symfony Mailer email through the API or SMTP. … Install ahasend/laravel-mailer and send Laravel mail through the API or SMTP.'), TYPESCRIPT_SDK),
    gap('automations, in beta', 'AhaSend’s automations, in beta and switched on by its support on request, take each contact through steps such as sending an email or waiting.', AUTOMATION, read('https://ahasend.com/docs/automations.md', 'Automations are in beta. To use automations and events, ask [support](mailto:support@ahasend.com) to switch them on for your account. … An AhaSend automation takes one contact at a time through a series of steps: it sends email, waits, checks conditions, waits for events and changes the contact.')),
  ],
}
