import { serialize, type DefaultTreeAdapterMap } from 'parse5';
import { boundedHtmlFragment } from '../../sending/bounded-html.js';
import { RELAY_RECIPIENT_LIMIT, type CopySnapshot, type RelayRecipients } from './contract.js';

/** The exact sentences the forwarded copy carries, so writing and removing them use one definition. */
export const COPY_REPLY_LINE = 'Reply or Reply all goes to everyone on this email: ';
export const COPY_STOP_LABEL = 'Stop these forwards';
export const COPY_FORWARDED_BY = 'Forwarded by ';

type Node = DefaultTreeAdapterMap['node']; type Parent = DefaultTreeAdapterMap['parentNode'];
type Element = DefaultTreeAdapterMap['element']; type Text = DefaultTreeAdapterMap['textNode'];
const clean = (address: string) => address.trim().toLowerCase();

/** Who the relayed reply goes to: the copy's Reply-To or sender, minus everyone the owner's mail app already reached. */
export function relayRecipients(snapshot: CopySnapshot, reply: { to: string[]; cc: string[] }, exclude: (address: string) => boolean): RelayRecipients {
  const answered = new Set([...reply.to, ...reply.cc].map(clean)), seen = new Set<string>();
  const collect = (list: string[]) => {
    const kept: string[] = [];
    for (const address of list) {
      const value = clean(address);
      if (value && !answered.has(value) && !seen.has(value) && !exclude(value)) { seen.add(value); kept.push(value); }
    }
    return kept;
  };
  let to = collect(snapshot.replyTo.length ? snapshot.replyTo : [snapshot.from]);
  let cc = collect(snapshot.bccOnly ? [] : [...snapshot.to, ...snapshot.cc]);
  // A message still needs a To: when the copy went to the business address Bcc-only, everyone is on Cc.
  if (!to.length && cc.length) [to, cc] = [cc, []];
  return { to, cc, over: to.length + cc.length > RELAY_RECIPIENT_LIMIT };
}

// Whole addresses only: xowner@x, owner@x.evil.test and owner@x-shop stay as they are.
const regexEscape = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function relayAddress(text: string, owner: string, business: string) {
  if (!owner) return text;
  const pattern = new RegExp(`(?<![A-Za-z0-9.!#$%&'*+/=?^_\`{|}~-])${regexEscape(owner)}(?![A-Za-z0-9-])(?!\\.[A-Za-z0-9])`, 'gi');
  return text.replace(pattern, () => business);
}

const SEPARATOR = /^(?:-----Original Message-----|_{20,}|-{5,} ?(?:Original|Forwarded) [Mm]essage ?-{5,})$/;
const quoteBare = (line: string) => line.replace(/^[ >]*/, '');

/** The copy's plain text: footer lines out of the quoted part and the owner's address made the business one. */
export function relayText(text: string, owner: string, business: string): string {
  const lines = text.split('\n');
  const bodies = lines.map(line => line.endsWith('\r') ? line.slice(0, -1) : line), endings = lines.map(line => line.endsWith('\r') ? '\r' : '');
  // An Outlook separator quotes itself and everything after it; a > line quotes only itself, so bottom posting stays new text.
  const quoted: boolean[] = [];
  let tail = false;
  for (const body of bodies) { tail = tail || SEPARATOR.test(body.trim()); quoted.push(tail || /^ *>/.test(body)); }
  // "On <date> Ana <ana@x> wrote:" is quoted, and so is the "On " line a mail app wrapped it onto (within 200 characters together).
  for (let i = 0; i < bodies.length; i++) {
    if (quoted[i] || !bodies[i].trim().endsWith('wrote:')) continue;
    let next = i + 1;
    while (next < bodies.length && !bodies[next].trim()) next++;
    if (next === bodies.length || !quoted[next]) continue;
    quoted[i] = true;
    if (i > 0 && !quoted[i - 1] && bodies[i - 1].trim().startsWith('On ') && bodies[i - 1].trim().length + bodies[i].trim().length <= 200) quoted[i - 1] = true;
  }
  // The copy's own footer, and the signature separator directly above it, never reach the customer.
  // A line already claimed by a footer run is not the start of another, so each run is scanned once.
  const drop = new Set<number>();
  bodies.forEach((body, index) => {
    if (!quoted[index] || drop.has(index)) return;
    const content = quoteBare(body);
    if (!content.includes(COPY_STOP_LABEL) && !content.startsWith(COPY_REPLY_LINE) && !content.startsWith(COPY_FORWARDED_BY)) return;
    drop.add(index);
    if (index > 0 && quoted[index - 1] && quoteBare(bodies[index - 1]) === '--') drop.add(index - 1);
    // The footer is last in the copy: the quoted lines under it are its hard-wrapped continuation.
    for (let next = index + 1; next < bodies.length && quoted[next] && quoteBare(bodies[next]).trim(); next++) drop.add(next);
  });
  return bodies.flatMap((body, index) => drop.has(index) ? [] : [(quoted[index] ? relayAddress(body, owner, business) : body) + endings[index]]).join('\n');
}

const QUOTE_CLASSES = new Set(['gmail_quote', 'gmail_quote_container', 'gmail_attr', 'moz-cite-prefix', 'yahoo_quoted', 'protonmail_quote']);
const QUOTE_IDS = new Set(['divRplyFwdMsg', 'appendonsend', 'mail-editor-reference-message-container']);
const FOOTER_BLOCKS = new Set(['div', 'p', 'td', 'li', 'blockquote']);
const STOP_LINK = '/v1/forwarding/stop/', FOOTER_TEXT_LIMIT = 1200;
const attr = (element: Element, name: string) => element.attrs.find(attribute => attribute.name === name)?.value ?? '';
// A quoted region starts at a blockquote, a class mail apps mark, or Outlook's id (whose later siblings are quoted too).
function quoteMark(element: Element) {
  if (QUOTE_IDS.has(attr(element, 'id'))) return 'outlook';
  return element.tagName === 'blockquote' || attr(element, 'class').split(/\s+/).some(name => QUOTE_CLASSES.has(name)) ? 'region' : null;
}
function detach(node: Element | Text) {
  const parent = node.parentNode, at = parent ? parent.childNodes.indexOf(node) : -1;
  if (!parent || at < 0) return;
  parent.childNodes.splice(at, 1);
  node.parentNode = null;
}
function textLength(root: Element) {
  let total = 0;
  const pending: Node[] = [root];
  while (pending.length) {
    const node = pending.pop()!;
    if ('value' in node) { total += node.value.length; if (total > FOOTER_TEXT_LIMIT) return total; }
    else if ('childNodes' in node) for (const child of node.childNodes) pending.push(child);
  }
  return total;
}

/** The copy's HTML with the same footer and address edits inside the quoted part; null when the parser cannot take it. */
export function relayHtml(html: string, owner: string, business: string): string | null {
  let fragment: ReturnType<typeof boundedHtmlFragment>;
  try { fragment = boundedHtmlFragment(html); } catch { return null; }
  if (!fragment) return null;
  // One pass marks the quoted region and edits what the quote may carry; the footer and stop links come out after.
  const regions = new Map<Text, Element | null>(), footer: Text[] = [], links: Element[] = [];
  const marking: Array<{ parent: Parent; root: Element | null }> = [{ parent: fragment, root: null }];
  while (marking.length) {
    const { parent, root } = marking.pop()!;
    let after = false;
    for (const child of parent.childNodes) {
      if (!('tagName' in child)) {
        if ((!root && !after) || !('value' in child)) continue;
        regions.set(child, root ?? ('tagName' in parent ? parent : null));
        const value = child.value;
        if (value.includes(COPY_STOP_LABEL) || value.includes(COPY_REPLY_LINE) || value.trimStart().startsWith(COPY_FORWARDED_BY)) footer.push(child);
        else child.value = relayAddress(value, owner, business);
        continue;
      }
      const mark = quoteMark(child), region = mark || after ? child : root;
      if (region && child.tagName === 'a') {
        const href = child.attrs.find(attribute => attribute.name === 'href');
        if (href && href.value.includes(STOP_LINK)) links.push(child);
        else if (href && /^mailto:/i.test(href.value)) href.value = relayAddress(href.value, owner, business);
      }
      marking.push({ parent: child, root: region });
      if (mark === 'outlook') after = true;
    }
  }
  // A footer goes with the nearest block that holds it whole, never with the element that starts the quote.
  for (const text of footer) {
    const limit = regions.get(text) ?? null;
    let at: Node = text, block: Element | null = null;
    while (true) {
      if (at === limit) break;
      if ('tagName' in at && FOOTER_BLOCKS.has(at.tagName)) { block = at; break; }
      if (!('parentNode' in at) || !at.parentNode) break;
      at = at.parentNode;
    }
    if (block && textLength(block) <= FOOTER_TEXT_LIMIT) { detach(block); continue; }
    const parent = text.parentNode;
    detach(text);
    if (parent && 'tagName' in parent && parent.tagName === 'a') detach(parent);
  }
  for (const link of links) detach(link);
  return serialize(fragment);
}
