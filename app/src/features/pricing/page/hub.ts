// (With extensions: the build's config imports this file, app/price-pages.ts.)
import { productName, publicOrigin } from '../../../../../api/src/brand.ts'
import { fitWords, formatCount, PREPAID, type Comparison } from '../prices.ts'
import { billAt, GROUPS, leftOut, ORDERED } from './comparison.ts'
import { START } from '../start.ts'
import { ALTERNATIVES_VENDORS, PRICING_VENDORS } from '../docs/registry.ts'
import { checkedOn, DASH } from '../docs/alternatives.ts'
import { factsSection } from './facts.ts'
import type { CardWords } from '../../../../link-card.ts'
import { plain, type PageDoc, type Table, type Text } from './shape.ts'

// /compare, every comparison on one page (shape.ts, drawn by page.tsx like a comparison): a line, then each group's
// services in a table at three sizes, Nightmail's row first and the rest by their price at the middle size, each a link
// to its comparison. What it says of Nightmail is what the tables show (Ryan, 26 Nov: only providers it costs less than,
// and never "the cheapest"): it costs less than each, at every size shown, which the build checks cell by cell.

/** A table's services: one way of counting, its three sizes, and the comparisons that count that way. A group can hold
 *  two (the developer APIs: sending, and CloudMailin's receiving). */
const TABLES: { group: (typeof GROUPS)[number]['id']; per: Comparison['model']['per']; unit: string; sizes: number[] }[] = [
  { group: 'developer', per: 'email', unit: 'Emails sent a month', sizes: [10_000, 100_000, 1_000_000] },
  { group: 'developer', per: 'received', unit: 'Emails received a month', sizes: [20_000, 100_000, 2_000_000] },
  // (Not below 5,000 contacts: beehiiv, EmailOctopus and Loops are free there too, so Nightmail costs no less.)
  { group: 'newsletter', per: 'contact', unit: 'Contacts, 4 emails each a month', sizes: [5_000, 10_000, 100_000] },
  { group: 'agents', per: 'inbox', unit: 'Agent inboxes, 100 in and 50 out each a month', sizes: [10, 50, 100] },
]

function table(spec: (typeof TABLES)[number]): Table {
  const priced = ORDERED.filter(c => c.model.per === spec.per).map(c => ({ c, bills: spec.sizes.map(size => billAt(c, size, 1)) }))
  const mid = (row: (typeof priced)[number]) => row.bills[1]!.theirsCents ?? Infinity
  priced.sort((a, b) => mid(a) - mid(b))
  // The page says Nightmail costs less than each service at every size it shows: the build stops where that isn't so.
  for (const { c, bills } of priced) for (const b of bills) if (b.theirsCents !== null && !(b.oursUc < BigInt(b.theirsCents) * 1_000_000n))
    throw new Error(`/compare's ${spec.unit} column at ${formatCount(b.size)} shows Nightmail at ${b.ours} and ${c.offer.vendor} at ${b.theirs}: pick sizes where Nightmail costs less (page/hub.ts, TABLES).`)
  const ours: Text[] = priced[0]!.bills.map(b => [{ ours: b.ours, sent: b.u.sent, received: b.u.received }])
  return {
    kind: 'table', numeric: [1, 2, 3],
    caption: [`By the price at ${formatCount(spec.sizes[1]!)}${spec.per === 'contact' ? ', for 1 teammate' : ''}.${leftOut(priced.map(row => row.c))}${priced.some(row => row.bills.some(b => b.theirsCents === null)) ? DASH : ''}`],
    head: [spec.unit, ...spec.sizes.map(formatCount)],
    rows: [{ cells: [[productName], ...ours] }, ...priced.map(({ c, bills }) => ({ cells: [[{ text: c.offer.vendor, href: c.path }], ...bills.map(b => [b.theirs ?? '—'])] }))],
  }
}

const vendorOf = (slug: string) => ORDERED.find(c => c.slug === slug)!.offer.vendor

export function hubDoc(): PageDoc {
  const modified = ORDERED.map(c => c.offer.checked).sort().at(-1)!, when = checkedOn(ORDERED.map(c => c.offer.checked))
  const counts = GROUPS.map(group => `${ORDERED.filter(c => c.focus === group.focus).length} ${group.noun}`)
  const sections = [...GROUPS.map(group => ({ id: group.id, title: group.title, blocks: TABLES.filter(spec => spec.group === group.id).map(table) })), factsSection()]
  return {
    path: '/compare', title: 'Compare', searchTitle: 'Email API alternatives and pricing compared',
    description: fitWords([`Email service pricing, read ${when}: ${productName} beside ${ORDERED.length} developer APIs, newsletter services and agent-inbox services, at up to three sizes each.`, `Email service pricing, read ${when}: ${productName} beside ${ORDERED.length} developer APIs, newsletter and agent-inbox services, at three sizes.`], 160),
    h1: [[`${productName} costs less`], [`than each of these ${ORDERED.length}.`]],
    answer: [[`At every size shown · checked ${when.replaceAll(' ', '\u00a0')}`]],
    sections,
    // The vendors' alternatives and pricing pages (docs/registry.ts), then the pages by use, which link back here.
    questions: [], sources: [], related: [...ALTERNATIVES_VENDORS.map(slug => ({ title: `${vendorOf(slug)} alternatives`, path: `/alternatives/${slug}`, line: `${productName}, ${vendorOf(slug)} and six other services, at three sizes.` })),
      ...PRICING_VENDORS.map(slug => ({ title: `${vendorOf(slug)} pricing`, path: `/pricing/${slug}`, line: `What ${vendorOf(slug)}’s plans cost, and a month at each size.` })),
      { title: 'Email for AI agents', path: '/email-for-ai-agents', line: `${productName} and the ${ORDERED.filter(c => c.focus === 'agents').length} agent-inbox services it has compared itself with, a month at three numbers of inboxes.` },
      { title: 'Email API prices', path: '/cheapest-email-api', line: `${productName} and the email APIs it has compared itself with, a month at three sizes.` },
      { title: 'Free email API plans', path: '/free-email-api', line: `${productName}’s free allowance beside the compared email APIs’ smaller free plans.` }],
    crumbs: [{ name: productName, path: '/' }, { name: 'Compare', path: '/compare' }],
    modified,
    llms: `What a month costs on ${productName} and on ${counts.join(', ')}, at up to three sizes each, read ${when}.`,
  }
}

/** /compare in Markdown (/compare.md): its heading and caption, then each group's tables with every service linked to its
 *  comparison's twin. */
export function hubMarkdown(doc = hubDoc()): string {
  const cell = (text: Text) => text.map(part => typeof part === 'string' ? part : 'href' in part ? `[${part.text}](${publicOrigin}${part.href}.md)` : part.ours).join('').replaceAll('|', '\\|')
  return [
    `# ${(typeof doc.h1 === 'string' ? [[doc.h1]] : doc.h1).map(plain).join(' ')}`, `> ${doc.answer.map(plain).join(' ')}`, `Canonical page: ${publicOrigin}${doc.path}`, START,
    `Monthly list prices before tax, each service’s least expensive plan for the size. Each recipient counts as one email. ${PREPAID}. Each comparison names the pages its prices were read on.`,
    ...doc.sections.flatMap(section => [`## ${section.title}`, ...section.blocks.flatMap(block => block.kind === 'list' ? [block.items.map(item => `- ${plain(item)}`).join('\n')] : block.kind !== 'table' ? [] : [plain(block.caption), [
      `| ${block.head.join(' | ')} |`, `| --- | ${block.head.slice(1).map(() => '---:').join(' | ')} |`, ...block.rows.map(row => `| ${row.cells.map(cell).join(' | ')} |`),
    ].join('\n')])]),
    // (Before More, which llms-full.txt leaves out to the end: readable.ts, llmsFull.)
    'Product names belong to their owners and only identify their products. Nightmail isn’t affiliated with them.',
    ...doc.related.length ? ['## More', doc.related.map(page => `- [${page.title}](${publicOrigin}${page.path}.md): ${page.line}`).join('\n')] : [],
  ].join('\n\n') + '\n'
}

/** /compare's link-preview card (link-card.ts draws it): how many services it prices, and the days they were read, as the
 *  page says them. */
export function hubCard(): CardWords {
  return { name: 'compare', lines: [`${ORDERED.length} email services,`, 'priced side by side.'], caption: `Each price from the service’s own pages, checked ${checkedOn(ORDERED.map(c => c.offer.checked))}.` }
}
