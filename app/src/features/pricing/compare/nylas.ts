import { LANGUAGES, TYPESCRIPT_SDK, fact, gap, readOn, type Entry, type Offer } from '../prices.ts'

// Nightmail vs Nylas (/compare/nylas): a comparison's whole entry (prices.ts, Entry), of Nylas's Agent Accounts, its
// inboxes for AI agents (not its email and calendar sync API). Every figure was read on Nylas's own pages on CHECKED.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)
const GAPS_READ = readOn('2026-12-22')

const NYLAS = 'https://www.nylas.com/pricing/'
// Each plan's accounts and sent emails a month. Received mail isn't counted ("The send count tracks outbound messages
// only", https://developer.nylas.com/docs/v3/agent-accounts/send-limits.md), so a plan here caps only what's sent. Free
// and Essentials stop at their limits. Pro is priced as billed monthly, with more accounts at $0.40 each (billed
// annually: $43 a month, and $0.20 each); its storage and bandwidth past 50 GB each, which depend on the size of the
// mail, aren't in these prices.
const offer: Offer = {
  id: 'nylas', vendor: 'Nylas', name: 'Nylas', pricing: NYLAS, checked: CHECKED, unit: 'inboxes', ladder: 'complete',
  counts: 'agent accounts, sent emails, storage and bandwidth',
  beyond: { text: 'Enterprise, custom pricing', source: read(NYLAS, 'Enterprise For when you’re ready to scale. Custom Let’s talk! Includes Volume band pricing') },
  plans: [
    { name: 'Free', tiers: [{ size: 3, cents: 0, sends: 3_000, source: read(NYLAS, 'Free For proving it works. $0 /month … AGENT ACCOUNTS 3 Accounts 3K emails/month, 3 GB storage & bandwidth') }] },
    { name: 'Essentials', tiers: [{ size: 10, cents: 1_500, sends: 10_000, source: read(NYLAS, 'Essentials For your first users. $15 /month … AGENT ACCOUNTS 10 Agent Accounts 10K emails/month, 10 GB storage & bandwidth 1 custom sending domain') }] },
    { name: 'Pro', tiers: [{
      size: 50, cents: 4_900, sends: 50_000, source: read(NYLAS, 'Pro … Monthly Annual For unpredictable volume. $49 /month $43 /month … 50 Agent accounts 50K emails/month 50 GB storage 50 GB bandwidth 10 custom sending domains'),
      extra: { per: 1, cents: 40, name: 'accounts', source: read(NYLAS, 'Agent accounts 3 Agent Accounts 10 Agent Accounts Monthly: 50 Agent Accounts +$0.40/additional account') },
    }] },
  ],
}

const sizes: Entry['sizes'] = [10, 100, 1_000]
export const nylas: Entry = {
  slug: 'nylas',
  vendor: 'Nylas',
  focus: 'agents',
  offer,
  model: { per: 'inbox', receivedPerInbox: 100, sentPerInbox: 50 },
  sizes,
  // From 10 inboxes (Essentials) to 1,000, where Pro's 50,000 sent emails a month are all used.
  steps: [10, 25, 50, 100, 250, 500, 1_000],
  lead: 'Nylas sells Agent Accounts in plans, and more at $0.40 each on Pro billed monthly. Nightmail charges for each email, not each inbox.',
  assume: 'Nylas’s Agent Accounts only; its connected email and calendar accounts and Notetaker aren’t compared. Each inbox receives 100 emails and sends 50 a month. Nylas’s cheapest plan billed monthly, with more accounts on Pro where it needs them (Pro costs less billed annually); storage and bandwidth past Pro’s 50 GB each not included. List prices before tax.',
  rows: [
    fact('Inboxes at no charge', 'No charge per inbox.', 'Nylas Pro, billed monthly, includes 50 agent accounts and charges $0.40 a month for each one after that.', offer.plans[2]!.tiers[0]!.extra!.source),
    fact('No bandwidth charge', 'No charge for bandwidth.', 'Nylas Pro, billed monthly, includes 50 GB a month and charges $0.80 per GB after that.', read(NYLAS, 'Agent bandwidth (GB/month) 3 GB/month 10 GB/month Monthly: 50 GB/month +$0.80/additional GB')),
    fact('IMAP and SMTP on inboxes you keep', 'IMAP and SMTP for mail apps on the inboxes you keep.', 'Nylas includes them from Essentials, not on Free.', read(NYLAS, 'IMAP access & SMTP submission Access mailboxes over IMAP and send via SMTP. Not included Included Monthly: Included'), 'Inboxes you keep work in mail apps, over IMAP and SMTP'),
  ],
  // Nylas's readers first see the agents' inboxes, receiving and the domain.
  panels: ['agent', 'receive', 'domain', 'free', 'send', 'team', 'route'],
  // What Nylas offers that Nightmail doesn't, read on its own page on GAPS_READ's day (prices.ts, Gap).
  gaps: [
    gap('a calendar for each agent', 'Nylas gives each agent account a calendar, on every plan, to create events and send invitations.', /\bcalendars?\b/i, GAPS_READ(NYLAS, 'Primary Calendar Each agent account is provisioned with a primary calendar automatically. Included Included Monthly: Included Annual: Included Included Create & Manage events Create, update, and delete events and send invitations.')),
    gap('SDKs for Python, Ruby and Kotlin/Java', 'Nylas has SDKs for Node.js, Python, Ruby and Kotlin/Java.', LANGUAGES, GAPS_READ('https://developer.nylas.com/docs/v3/sdks/', 'Start working with the Nylas Node.js SDK. … Start working with the Nylas Python SDK. … Start working with the Nylas Ruby SDK. … Start working with the Nylas Kotlin/Java SDK.'), TYPESCRIPT_SDK),
  ],
}
