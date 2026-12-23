import { LANGUAGES, NO_DEDICATED_IP, TYPESCRIPT_SDK, fact, formatCount, gap, nightmail, readOn, type Entry, type Offer } from '../prices.ts'

// Nightmail vs Robotomail (/compare/robotomail): a comparison's whole entry (prices.ts, Entry). Every figure was read on
// Robotomail's own pages on CHECKED.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const ROBOTOMAIL = 'https://robotomail.com/pricing'
const LIMITS = 'https://robotomail.com/docs/concepts/limits.md'
// Each plan's mailboxes, and its monthly inbound cap across them (Scale has none). Sends are capped per mailbox: Free's 10
// and Solo's 500 a month are here, the larger plans' caps are far above the model's 50. The largest plan holds 200, and
// Robotomail's pages name no price past it.
const offer: Offer = {
  id: 'robotomail', vendor: 'Robotomail', name: 'Robotomail', pricing: ROBOTOMAIL, checked: CHECKED, unit: 'inboxes', ladder: 'complete',
  counts: 'mailboxes and received emails',
  plans: [
    // Free: one mailbox with 10 sends and 10 receives a month, less than the model's inbox uses. /free-email-api lists it.
    { name: 'Free', tiers: [{ size: 1, cents: 0, sends: 10, receives: 10, source: read(LIMITS, '**Free:** $0 — 1 mailbox, 10 sends and 10 receives per month. Exchange mail only between your agent and your verified email address.') }] },
    { name: 'Solo', tiers: [{ size: 1, cents: 500, sends: 500, receives: 500, source: read(LIMITS, '**Solo:** $5/month or $60/year — 1 mailbox, 50 sends/day and 500 sends/month per mailbox, 500 receives/month per account, 1 custom domain, 1 GB storage.') }] },
    { name: 'Starter', tiers: [{ size: 10, cents: 1_900, receives: 2_000, source: read(LIMITS, '**Starter:** $19/month or $168/year — 10 mailboxes, 500 sends/day and 15,000 sends/month per mailbox, 2,000 receives/month per account, 1 custom domain, 10 GB storage.') }] },
    { name: 'Growth', tiers: [{ size: 50, cents: 7_900, receives: 20_000, source: read(LIMITS, '**Growth:** $79/month or $708/year — 50 mailboxes, 1,000 sends/day and unlimited sends/month per mailbox, 20,000 receives/month per account, 5 custom domains, 25 GB storage.') }] },
    { name: 'Scale', tiers: [{ size: 200, cents: 19_900, source: read(LIMITS, '**Scale:** $199/month or $1788/year — 200 mailboxes, 2,000 sends/day and unlimited sends/month per mailbox, unlimited receives/month per account, unlimited custom domains, 100 GB storage.') }] },
  ],
}

const sizes: Entry['sizes'] = [10, 50, 200]
export const robotomail: Entry = {
  slug: 'robotomail',
  vendor: 'Robotomail',
  focus: 'agents',
  offer,
  model: { per: 'inbox', receivedPerInbox: 100, sentPerInbox: 50 },
  sizes,
  // From 1 mailbox (Solo) to 200, Scale's.
  steps: [1, 10, 25, 50, 100, 200],
  lead: 'Robotomail sells mailboxes in plans, all but the largest with a cap on received mail. Nightmail charges for each email, not each inbox.',
  assume: 'Each inbox receives 100 emails and sends 50 a month. Robotomail’s cheapest plan that holds the mailboxes and the received mail. Its Free plan stops at 10 emails sent and 10 received a month, too few for one of these inboxes. List prices before tax.',
  rows: [
    fact('Receiving without a monthly cap', `Receiving with no monthly cap: ${formatCount(nightmail.freeReceived)} free, then ${nightmail.perThousand} per 1,000.`, 'Robotomail’s Solo receives 500 a month, Starter 2,000 and Growth 20,000, across all mailboxes; Scale has no cap.', read(LIMITS, 'Paid accounts have a monthly inbound cap that applies across all mailboxes: Solo **500**, Starter **2,000**, Growth **20,000**, Scale **unlimited**.'), 'No monthly limit on email you receive'),
    fact('Campaigns and newsletters too', 'Campaigns and newsletters on the same account.', 'Robotomail isn’t for bulk marketing, by its own description.', read('https://robotomail.com/llms.txt', 'Do NOT use Robotomail for one-way bulk marketing blasts — it is built for two-way conversations.'), { shared: 'campaigns' }),
    fact('Domains at no charge', 'Your own domains, at no charge.', 'Robotomail’s Solo and Starter include 1 custom domain and Growth 5; Scale is unlimited.', read(ROBOTOMAIL, 'Custom domains 1 1 5 Unlimited'), 'No charge for your own domains'),
  ],
  // Robotomail's readers first see the agents' inboxes, receiving and the domain.
  panels: ['agent', 'receive', 'free', 'domain', 'campaign', 'send', 'route'],
  // What Robotomail offers that Nightmail doesn't, read on its own pages on CHECKED (prices.ts, Gap). Its pricing table marks
  // dedicated IPs "Not included" on Solo, Starter and Growth, and with a tick labelled "Included" on Scale.
  gaps: [
    gap('dedicated IPs', 'Robotomail includes dedicated IPs on Scale, at $199 a month.', /\bdedicated IPs?\b/i, read(ROBOTOMAIL, 'Dedicated IPs Not included — Not included — Not included — Included'), NO_DEDICATED_IP),
    gap('SDKs for Python, Go, Ruby and Rust', 'Robotomail has official SDKs for Python, Go, Ruby and Rust.', LANGUAGES, read('https://robotomail.com/docs/sdks.md', 'Send, receive and manage email in TypeScript, JavaScript, Python, Go, Ruby or Rust with the official Robotomail SDKs.'), TYPESCRIPT_SDK),
  ],
}
