import { fact, readOn, type Entry, type Offer } from '../prices.ts'

// Nightmail vs Agent Identity (/compare/agent-identity): a comparison's whole entry (prices.ts, Entry). Every figure was
// read on Agent Identity's own pages on CHECKED. Its pricing page, llms.txt and changelog give the same plans: 3
// identities on Free, 10 on Builder and 100 on Team.
const CHECKED = '2026-12-22'
const read = readOn(CHECKED)

const AI = 'https://www.agent-identity.dev/pricing'
const LLMS = 'https://www.agent-identity.dev/llms.txt'
// Each plan's identities, an inbox each. Its pages state no cap on emails received and no charge for them, only a cap on
// stored mail (1, 2 and 3 GiB a mailbox), and its daily send caps (100, 1,000 and 10,000) are far above these sizes' sends.
const offer: Offer = {
  id: 'agent-identity', vendor: 'Agent Identity', name: 'Agent Identity', pricing: AI, checked: CHECKED, unit: 'inboxes', ladder: 'complete',
  counts: 'agent identities, an inbox each',
  beyond: { text: 'Enterprise, custom pricing', source: read(AI, 'Enterprise is for custom limits and dedicated support. Book a 15-minute call .') },
  plans: [
    { name: 'Free', tiers: [{ size: 3, cents: 0, source: read(AI, 'The Free plan has no time limit and includes 3 agent identities, each with its own inbox, public URL, A2A channel, contacts and vault, plus 1 GiB of stored mail per mailbox and 100 emails a day.') }] },
    { name: 'Builder', tiers: [{ size: 10, cents: 1_900, source: read(LLMS, 'Builder: $19. 10 agent identities, 2 GiB per mailbox, 10 custom email domains, no email footer watermark, 1,000 outbound emails a day, 10,000 A2A tasks a day.') }] },
    { name: 'Team', tiers: [{ size: 100, cents: 14_900, source: read(LLMS, 'Team: $149. 100 agent identities, 3 GiB per mailbox, 100 custom email domains, 10,000 outbound emails a day, 100,000 A2A tasks a day.') }] },
  ],
}

const sizes: Entry['sizes'] = [10, 25, 100]
export const agentIdentity: Entry = {
  slug: 'agent-identity',
  vendor: 'Agent Identity',
  focus: 'agents',
  offer,
  model: { per: 'inbox', receivedPerInbox: 100, sentPerInbox: 50 },
  sizes,
  // 10 (all Builder holds) and 25 to 100 (Team, up to all it holds).
  steps: [10, 25, 50, 100],
  lead: 'Agent Identity sells agent identities, an inbox each, in plans. Nightmail charges for each email, not each inbox.',
  assume: 'Each inbox receives 100 emails and sends 50 a month. Agent Identity’s cheapest plan that holds the identities. Its free plan holds 3. List prices before tax.',
  rows: [
    fact('IMAP and SMTP', 'IMAP and SMTP for mail apps.', 'Agent Identity’s IMAP and SMTP access isn’t available yet.', read(LLMS, 'Not available yet - IMAP/SMTP mail-client access.'), 'Inboxes you keep work in mail apps, over IMAP and SMTP'),
    fact('No branding in your mail', 'No Nightmail branding in your mail, free allowance included.', 'Agent Identity’s free plan adds a footer watermark.', read(AI, 'Email footer watermark Yes Removed Removed Removed'), 'No Nightmail branding in your mail, free or paid'),
  ],
  // Its readers first see the agents' inboxes, receiving and the domain.
  panels: ['agent', 'receive', 'domain', 'free', 'send', 'route', 'team'],
}
