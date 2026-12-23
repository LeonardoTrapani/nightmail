import README from '../../../README.md';
import SDK from '../../../sdk/README.md';
import SENDING_LIMITS from '../../../docs/sending-limits.md';
import RECEIVING from '../../../docs/receiving.md';
import RULES from '../../../docs/rules.md';
import TOPICS from '../../../docs/topics.md';
import ENDPOINTS from '../../../docs/endpoints.md';
import INBOXES from '../../../docs/inboxes.md';
import MCP from '../../../docs/mcp.md';
import MCP_COVERAGE from '../../../docs/mcp-coverage.md';
import KEYS from '../../../docs/keys.md';
import AGENT_SETUP from '../../../docs/agent-setup.md';
import BUILTIN_DOMAIN from '../../../docs/built-in-domain.md';
import WEBHOOK_SIGNATURES from '../../../docs/webhook-signatures.md';
import EMAIL_EVENTS from '../../../docs/email-events.md';
import LIST_HYGIENE from '../../../docs/list-hygiene.md';
import MIGRATE_INBOUND from '../../../docs/migrate-from-inbound.md';
import PRIVACY from '../../../app/src/features/legal/content/privacy.md';
import TERMS from '../../../app/src/features/legal/content/terms.md';
import SUBPROCESSORS from '../../../app/src/features/legal/content/subprocessors.md';
import ACCEPTABLE_USE from '../../../app/src/features/legal/content/acceptable-use.md';
import { publicOrigin, repositoryUrl } from '../../../api/src/brand.js';
import { isPolicyChange, POLICY_CHANGES, policyDay, policyInEffect } from '../../../api/src/policy-changes.js';

// search_docs: the agent's search over Nightmail's published customer docs, API/MCP coverage table, SDK guide and
// published legal pages (privacy, terms, subprocessors, acceptable use). Bundled as text (wrangler's Text rule for
// *.md), so the index is what this deploy ships: no network, no model, no store. Only published customer-facing pages:
// never internal runbooks (operations.md, ci.md, dispatch-scaling.md, receiving-operations.md, receiving-measurements.md,
// analytics.md), AWS SES research notes, or legal drafts. Each heading's section is one entry; a query's words rank
// them (BM25, the heading's words counting three times), and the best matches come back as excerpts with links.

type Source = { path: string; text: string; title?: string; legalSlug?: string };
const SOURCES: readonly Source[] = [
  { path: 'README.md', text: README, title: 'Nightmail' },
  { path: 'sdk/README.md', text: SDK },
  { path: 'docs/sending-limits.md', text: SENDING_LIMITS },
  { path: 'docs/receiving.md', text: RECEIVING },
  { path: 'docs/rules.md', text: RULES },
  { path: 'docs/topics.md', text: TOPICS },
  { path: 'docs/endpoints.md', text: ENDPOINTS },
  { path: 'docs/inboxes.md', text: INBOXES },
  { path: 'docs/mcp.md', text: MCP },
  { path: 'docs/mcp-coverage.md', text: MCP_COVERAGE },
  { path: 'docs/keys.md', text: KEYS },
  { path: 'docs/agent-setup.md', text: AGENT_SETUP },
  { path: 'docs/built-in-domain.md', text: BUILTIN_DOMAIN },
  { path: 'docs/webhook-signatures.md', text: WEBHOOK_SIGNATURES },
  { path: 'docs/email-events.md', text: EMAIL_EVENTS },
  { path: 'docs/list-hygiene.md', text: LIST_HYGIENE },
  { path: 'docs/migrate-from-inbound.md', text: MIGRATE_INBOUND },
  { path: 'app/src/features/legal/content/privacy.md', text: PRIVACY, legalSlug: 'privacy' },
  { path: 'app/src/features/legal/content/terms.md', text: TERMS, legalSlug: 'terms' },
  { path: 'app/src/features/legal/content/subprocessors.md', text: SUBPROCESSORS, legalSlug: 'subprocessors' },
  { path: 'app/src/features/legal/content/acceptable-use.md', text: ACCEPTABLE_USE, legalSlug: 'acceptable-use' },
];
/** Results per search, and an excerpt's length. */
const RESULTS = 6, EXCERPT = 1400;
const STOP = new Set(['a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'can', 'do', 'does', 'for', 'from', 'how', 'i', 'if', 'in', 'is', 'it', 'its', 'my', 'of', 'on', 'or', 'our', 'so', 'that', 'the',
  'their', 'there', 'this', 'to', 'was', 'what', 'when', 'where', 'which', 'who', 'why', 'will', 'with', 'you', 'your']);

/** Words, lower case, a plural's s dropped. */
const words = (text: string) => (text.toLowerCase().match(/[\p{L}\p{N}_]+/gu) ?? []).filter(w => w.length > 1 && !STOP.has(w)).map(w => w.length > 3 && w.endsWith('s') && !w.endsWith('ss') ? w.slice(0, -1) : w);
/** Markdown as plain reading text: images, HTML comments and inline HTML tags gone, links as their words. */
const plain = (text: string) => text
  .replace(/<!--[\s\S]*?-->/g, '')
  .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
  .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
  .replace(/<\/?(?:h1|p|picture|source|img|a|br|div|span|details|summary)(?:\s[^>]*)?>/gi, '');
/** GitHub's anchor for a heading: lower case, punctuation gone, spaces as hyphens; a repeat gets -1, -2. */
const githubSlug = (heading: string) => heading.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').trim().replace(/\s/g, '-');
/** Legal page anchor matching app/legal-markdown.ts (drops leading section numbers like "5.7 "). */
const legalSlugOf = (heading: string) => plain(heading).replace(/[*_`]/g, '').toLowerCase()
  .replace(/^(\d+(\.\d+)*\.?|\([a-z]\))\s+/, '').replace(/['’]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'section';

const DAY_WORD = /\{\{(date|announced) (\w+)\}\}/g;
const SIDE = /\{\{(before|after) (\w+): ?([\s\S]*?)\}\}/g;
/** Strips YAML front matter (extracting its title) and resolves announced policy-change tokens (api/src/policy-changes.ts). */
function prepareLegal(raw: string, now = Date.now()): { title?: string; body: string } {
  const normalized = raw.replace(/\r\n/g, '\n');
  const match = /^---\n([\s\S]*?)\n---\n/.exec(normalized);
  let title: string | undefined;
  let body = normalized;
  if (match) {
    body = normalized.slice(match[0].length);
    for (const line of match[1]!.split('\n')) {
      const at = line.indexOf(':');
      if (at > 0 && line.slice(0, at).trim() === 'title') title = line.slice(at + 1).trim();
    }
  }
  body = body
    .replace(DAY_WORD, (_w, kind: string, name: string) => isPolicyChange(name) ? policyDay(kind === 'date' ? POLICY_CHANGES[name].from : POLICY_CHANGES[name].announced) : '')
    .replace(SIDE, (_w, side: string, name: string, text: string) => isPolicyChange(name) && (side === 'after') === policyInEffect(name, now) ? text : '');
  return { title, body };
}

type Entry = { path: string; legalSlug?: string; page: string; section: string; anchor: string; body: string; terms: Map<string, number>; length: number };
let index: { entries: Entry[]; frequency: Map<string, number>; average: number } | null = null;

function build() {
  const entries: Entry[] = [];
  for (const source of SOURCES) {
    const prepared = source.legalSlug ? prepareLegal(source.text) : { title: source.title, body: source.text };
    let page = prepared.title ?? source.path, section = '', anchor = '', body: string[] = [], fence = false;
    const seen = new Map<string, number>();
    const flush = () => {
      const content = plain(body.join('\n')).trim();
      if (content || section) {
        const terms = new Map<string, number>(), all = [...words(`${section} ${section} ${section} ${page}`), ...words(content)];
        for (const w of all) terms.set(w, (terms.get(w) ?? 0) + 1);
        entries.push({ path: source.path, legalSlug: source.legalSlug, page, section: section || page, anchor, body: content, terms, length: all.length });
      }
      body = [];
    };
    for (const line of prepared.body.split('\n')) {
      if (/^\s*(```|~~~)/.test(line)) fence = !fence;
      const heading = !fence && /^(#{1,3})\s+(.+?)\s*#*$/.exec(line);
      if (!heading) { body.push(line); continue; }
      flush();
      const title = heading[2]!.replace(/`/g, '');
      if (heading[1] === '#' && page === source.path) { page = title; section = ''; anchor = ''; continue; }
      const base = source.legalSlug ? legalSlugOf(title) : githubSlug(title), n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      section = title;
      anchor = n ? `${base}-${source.legalSlug ? n + 1 : n}` : base;
    }
    flush();
  }
  const frequency = new Map<string, number>();
  for (const entry of entries) for (const term of entry.terms.keys()) frequency.set(term, (frequency.get(term) ?? 0) + 1);
  return { entries, frequency, average: entries.reduce((sum, e) => sum + e.length, 0) / Math.max(1, entries.length) };
}

/**
 * The part of a section about the query: its block (a paragraph, a list item or a whole table) with the most of the
 * query's different words, the earliest on a tie, then the blocks after it while they fit.
 */
function excerpt(body: string, query: Set<string>) {
  const blocks = body.replace(/\*\*/g, '').split(/\n\s*\n|\n(?=\s*(?:[-*+]|\d+\.)\s)/).map(b => b.trim()).filter(Boolean);
  if (!blocks.length) return '';
  const covered = blocks.map(b => new Set(words(b).filter(w => query.has(w))).size), best = covered.indexOf(Math.max(...covered));
  let text = blocks[best]!;
  for (let i = best + 1; i < blocks.length && text.length + blocks[i]!.length < EXCERPT; i++) text += `\n${blocks[i]}`;
  text = text.replace(/[ \t]+/g, ' ');
  return `${best > 0 ? '… ' : ''}${text.length > EXCERPT ? `${text.slice(0, EXCERPT).replace(/\s+\S*$/, '')} …` : text}`;
}

function entryUrl(entry: Entry): string {
  const hash = entry.anchor ? `#${entry.anchor}` : '';
  return entry.legalSlug
    ? `${publicOrigin}/legal/${entry.legalSlug}${hash}`
    : `${repositoryUrl}/blob/production/${entry.path}${hash}`;
}

/** The sections of the published docs and legal pages that best match a query, each an excerpt with its page, section and link. */
export function searchDocs(query: string) {
  index ??= build();
  const asked = [...new Set(words(query.slice(0, 200)))].slice(0, 12), n = index.entries.length;
  const scored = index.entries.map(entry => {
    let score = 0;
    for (const term of asked) {
      const tf = entry.terms.get(term) ?? 0;
      if (!tf) continue;
      const df = index!.frequency.get(term) ?? 0, idf = Math.log(1 + (n - df + 0.5) / (df + 0.5));
      score += idf * (tf * 2.2) / (tf + 1.2 * (0.25 + 0.75 * entry.length / index!.average));
    }
    return { entry, score };
  }).filter(r => r.score > 0).sort((a, b) => b.score - a.score).slice(0, RESULTS);
  const results = scored.map(({ entry }) => ({ page: entry.page, section: entry.section, url: entryUrl(entry), text: excerpt(entry.body, new Set(asked)) }));
  return results.length ? { query, results }
    : { query, results, note: 'Nothing in the published docs matches. Try other words once; otherwise say you don’t know, point to https://nightmail.dev/docs and offer a ticket.' };
}
