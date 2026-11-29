import { boundedHtmlFragment } from '../../sending/bounded-html.js';
import type { DefaultTreeAdapterMap } from 'parse5';

// Normalise the text shown to an agent, not the canonical MIME or stored headers. Characters no reader sees are
// stripped. A joiner survives inside a word or emoji sequence, and a variation selector after the emoji it belongs to;
// a bidi mark does not, since it can reorder how the text after it displays.
const STRIPPED = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFFA0\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;
const INVISIBLE = new RegExp(STRIPPED.source, 'gu');
// What may sit before and after a joiner for it to belong to a word or emoji, and before a variation selector.
const BEFORE_JOINER = /[\p{L}\p{M}\p{Extended_Pictographic}\p{Emoji_Modifier}\uFE0F]/u;
const AFTER_JOINER = /[\p{L}\p{M}\p{Extended_Pictographic}]/u;
const PICTOGRAPH = /\p{Extended_Pictographic}/u;
const KEYCAP_BASE = /^[0-9#*]$/;
const ASCII_LETTER = /^[A-Za-z]$/;
/** The code point before index i as text ('' at the start), a surrogate pair read as a whole. */
function codePointBefore(s: string, i: number) {
  if (i <= 0) return '';
  const low = s.charCodeAt(i - 1), high = i > 1 && low >= 0xdc00 && low <= 0xdfff ? s.charCodeAt(i - 2) : 0;
  return high >= 0xd800 && high <= 0xdbff ? s.slice(i - 2, i) : s[i - 1]!;
}
/** The code point starting at index i as text ('' at the end). */
function codePointAfter(s: string, i: number) {
  const cp = i < s.length ? s.codePointAt(i) : undefined;
  return cp === undefined ? '' : String.fromCodePoint(cp);
}
export const displayText = (s: string) => s.replace(INVISIBLE, (ch, i, whole: string) => {
  const cp = ch.codePointAt(0)!;
  // A joiner belongs to the word or emoji sequence it joins, unless it sits inside an ASCII word, where it hides one.
  if (cp === 0x200c || cp === 0x200d) {
    const before = codePointBefore(whole, i), after = codePointAfter(whole, i + ch.length);
    // A neighbour that is stripped itself does not count; the variation selector of an emoji still counts before a ZWJ.
    const countedBefore = !STRIPPED.test(before) || cp === 0x200d && before === '\uFE0F' && PICTOGRAPH.test(codePointBefore(whole, i - 1));
    return countedBefore && !STRIPPED.test(after) && BEFORE_JOINER.test(before) && AFTER_JOINER.test(after) && !(ASCII_LETTER.test(before) && ASCII_LETTER.test(after)) ? ch : '';
  }
  // A variation selector belongs to the emoji whose presentation it chooses, or to the base of a keycap.
  if (cp === 0xfe0e || cp === 0xfe0f) {
    const before = codePointBefore(whole, i);
    return PICTOGRAPH.test(before) || KEYCAP_BASE.test(before) && codePointAfter(whole, i + ch.length) === '\u20E3' ? ch : '';
  }
  return '';
});
function normalizedCss(value:string){
  return value.replace(/\/\*[\s\S]*?(?:\*\/|$)/g,'').replace(/\\([0-9a-f]{1,6})\s?|\\([^\r\n])/gi,(_,h,c)=>h?String.fromCodePoint(Math.min(0x10ffff,parseInt(h,16))):c).toLowerCase();
}
const WHITE = '#ffffff', BLACK = '#000000';
const NO_COLOUR = new Set(['transparent', 'none', 'inherit', 'initial', 'unset', 'currentcolor']);
/** One colour as a declaration writes it, or undefined when the value is not one colour (a function, a keyword, a
 *  shorthand): only white and black are named, and a colour's own text is kept for an unknown name to match itself. */
function wholeColour(value: string): string | undefined {
  const v = value.trim().toLowerCase();
  if (!v || NO_COLOUR.has(v)) return undefined;
  const hex = /^#([0-9a-f]{3,8})$/.exec(v);
  if (hex) {
    const digits = hex[1]!;
    if (digits.length === 3) return '#' + [...digits].map(d => d + d).join('');
    if (digits.length === 4) return digits[3] === 'f' ? '#' + [...digits.slice(0, 3)].map(d => d + d).join('') : undefined;
    if (digits.length === 6) return '#' + digits;
    if (digits.length === 8) return digits.slice(6) === 'ff' ? '#' + digits.slice(0, 6) : undefined;
    return undefined;
  }
  const rgb = /^rgb\(\s*(\d{1,3})\s*[, ]\s*(\d{1,3})\s*[, ]\s*(\d{1,3})\s*\)$/.exec(v);
  if (rgb) {
    const channels = [rgb[1]!, rgb[2]!, rgb[3]!].map(n => Number(n));
    return channels.some(n => n > 255) ? undefined : '#' + channels.map(n => n.toString(16).padStart(2, '0')).join('');
  }
  if (v.includes('(') || v.includes(' ')) return undefined;
  return v === 'white' ? WHITE : v === 'black' ? BLACK : v;
}
// Stands for more colours than are worth comparing one by one (a sheet can declare thousands): it matches any colour.
const MANY = '*', MANY_COLOURS = 32;
// A colour whose light output this can measure and compare.
const HEX = /^#[0-9a-f]{6}$/;
/** What one sRGB channel contributes to luminance, after its transfer function. */
const channel = (value: number) => { const s = value / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
/** The relative luminance of a #rrggbb colour. */
function luminance(hex: string) {
  const value = parseInt(hex.slice(1), 16);
  return 0.2126 * channel((value >> 16) & 255) + 0.7152 * channel((value >> 8) & 255) + 0.0722 * channel(value & 255);
}
/** Whether text of one colour is too close to a background to read: the same text where a colour cannot be measured,
 *  and under a 2:1 WCAG contrast ratio between two that can. */
function unreadable(text: string, background: string) {
  if (text === background || text === MANY || background === MANY) return true;
  if (!HEX.test(text) || !HEX.test(background)) return false;
  const a = luminance(text), b = luminance(background);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05) < 2;
}
/** The property and value of every declaration in a normalised block, in order. */
function declarations(css: string) {
  const list: [string, string][] = [];
  for (const part of css.split(';')) {
    const colon = part.indexOf(':');
    if (colon > 0) list.push([part.slice(0, colon).trim(), part.slice(colon + 1).split('!')[0]!.trim()]);
  }
  return list;
}
/** What an element paints with: the colours its text may be and the backgrounds it may sit on, and whether every
 *  background it declares is one solid colour. */
type Paint = { texts: Set<string>; backgrounds: Set<string>; solid: boolean };
/** A rule, or what the sheets say of one name: what it paints, and whether it hides the element. */
type Rule = Paint & { hide: boolean };
const blank = (): Paint => ({ texts: new Set(), backgrounds: new Set(), solid: true });
/** Add a background declaration: one solid colour paints over the parent, anything else may leave the parent showing. */
function paintBackground(paint: Paint, value: string) {
  const colour = wholeColour(value);
  if (colour === undefined) { paint.solid = false; return; }
  paint.backgrounds.add(colour);
  // Only a colour whose light output this can measure is solid: a name, or a hex without its #, may be anything a client
  // reads.
  if (!HEX.test(colour)) paint.solid = false;
}
/** Everything a declaration block says of the colours it paints. */
function paintOf(css: string) {
  const paint = blank();
  for (const [name, value] of declarations(css)) {
    if (name === 'color') { const colour = wholeColour(value); if (colour !== undefined) paint.texts.add(colour); }
    else if (name === 'background' || name === 'background-color') paintBackground(paint, value);
  }
  return paint;
}
/** The backgrounds an element's text may sit on: its own when it paints one solid colour, else those and the inherited. */
function paintedOver(paint: Paint, inherited: Set<string>) {
  if (paint.backgrounds.size === 0) return inherited;
  if (paint.backgrounds.size === 1 && paint.solid) return paint.backgrounds;
  if (paint.backgrounds.size + inherited.size > MANY_COLOURS) return new Set([MANY]);
  return new Set([...paint.backgrounds, ...inherited]);
}
/** Whether a normalised declaration block hides its element: off the page, invisible, transparent, or collapsed. */
function hides(css: string) {
  // Every property is read at the start of a declaration, never inside a longer property name: border-width, min-width
  // and line-height say nothing about whether the text is shown. One vendor prefix still names the same property.
  if (/(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|color\s*:\s*transparent|(?:-webkit-|-moz-|-ms-|-o-)?(?:clip|clip-path)\s*:|(?:text-indent|left|right|top|bottom)\s*:\s*-\d{2,}|margin(?:-(?:left|right|top|bottom))?\s*:[^;!}]*-\d{3,}|(?:width|height|max-width|max-height)\s*:\s*0(?:[a-z%]+)?\s*(?:;|!|$))/.test(css)) return true;
  for (const m of css.matchAll(/(?:^|;)\s*(?:-webkit-|-moz-|-ms-|-o-)?opacity\s*:\s*(\d*\.?\d+)\s*([a-z%]*)/g)) if (Number(m[1]) < (m[2] === '%' ? 10 : .1)) return true;
  return false;
}
// An absolute unit, in pixels, for the sizes a reader can compare.
const UNITS: Record<string, number> = { px: 1, pt: 1.333, pc: 16, in: 96, cm: 37.8, mm: 3.78, q: 0.945, rem: 16 };
/** What a normalised declaration block says of its text's size: 'tiny' (zero, or under 2px), 'shown', or nothing, when
 *  it declares none or one relative to the size it inherits (em, %, ex), which stays what that size is. Any tiny
 *  declaration counts, whichever comes last. Unlike the properties in hides() a size is inherited, not final: a
 *  template sets font-size:0 on a wrapper to close the gaps between its columns, and each column sets its own. */
function textSize(css: string): 'tiny' | 'shown' | undefined {
  let size: 'tiny' | 'shown' | undefined;
  for (const m of css.matchAll(/(?:^|;)\s*font-size\s*:\s*(\d*\.?\d+)\s*([a-z%]*)/g)) {
    const n = Number(m[1]), scale = UNITS[m[2] ?? ''];
    if (n === 0) return 'tiny';
    if (scale === undefined) continue;
    if (n * scale < 2) return 'tiny';
    size = 'shown';
  }
  return size;
}
/** What a message's own stylesheets can select: per class, id and tag, whether a rule hides it and what it paints it
 *  with; `any` when a sheet cannot be read, and the style rules counted so far. */
type Hidden = { classes: Map<string, Rule>; ids: Map<string, Rule>; tags: Map<string, Rule>; any: boolean; rules: number };
// At-rules whose block styles something other than the message's text, so its rules are not read.
const SKIPPED_AT = /^@(?:(?:-webkit-|-moz-|-o-)?keyframes|font-face|page|property|counter-style|font-feature-values|font-palette-values|viewport|-ms-viewport)\b/;
// A pseudo-element styles generated content, never the element's own text.
const GENERATED = /:(?:before|after|first-line|first-letter)\b/;
const HIDDEN_RULES = 4_000, HIDDEN_STYLE_LENGTH = 262_144;
/** The index of the '}' closing the block that opens at `open` (the length when it never closes), and whether a block
 *  opens inside it. */
function blockEnd(css: string, open: number) {
  let depth = 0, nested = false;
  for (let i = open; i < css.length; i++) {
    if (css[i] === '{') { if (depth) nested = true; depth++; }
    else if (css[i] === '}' && --depth === 0) return { close: i, nested };
  }
  return { close: css.length, nested };
}
/** A sheet with the contents of every quoted string removed, or undefined when a string is left open. */
function withoutStrings(css: string) {
  let out = '', i = 0;
  while (i < css.length) {
    const quote = css[i]!;
    if (quote !== '"' && quote !== "'") { out += quote; i++; continue; }
    out += quote + quote;
    i++;
    while (i < css.length && css[i] !== quote) i += css[i] === '\\' ? 2 : 1;
    if (i >= css.length) return undefined;
    i++;
  }
  return out;
}
/** A selector list with the contents of every (...) and [...] group removed, or undefined when one is left open. */
function withoutGroups(text: string) {
  const open: string[] = [];
  let out = '';
  for (const ch of text) {
    if (ch === '(' || ch === '[') { open.push(ch === '(' ? ')' : ']'); continue; }
    if (!open.length) { out += ch; continue; }
    if (ch === open[open.length - 1]) open.pop();
  }
  return open.length ? undefined : out;
}
/** The URLs a sheet's @import statements name, read before their strings are removed. */
function imported(sheet: string) {
  const urls: string[] = [], lower = sheet.toLowerCase();
  for (let at = lower.indexOf('@import'); at >= 0; at = lower.indexOf('@import', at + 7)) {
    let end = sheet.length;
    for (const stop of [';', '}']) { const found = sheet.indexOf(stop, at); if (found >= 0 && found < end) end = found; }
    const url = /url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"\s]*))\s*\)|"([^"]*)"|'([^']*)'/.exec(sheet.slice(at + 7, end));
    urls.push(url?.[1] ?? url?.[2] ?? url?.[3] ?? url?.[4] ?? url?.[5] ?? '');
  }
  return urls;
}
/** Record a rule against a name, merging it with what earlier rules said of that name. */
function record(map: Map<string, Rule>, name: string, rule: Rule) {
  const known = map.get(name);
  if (!known) { map.set(name, { hide: rule.hide, texts: new Set(rule.texts), backgrounds: new Set(rule.backgrounds), solid: rule.solid }); return; }
  known.hide ||= rule.hide;
  for (const colour of rule.texts) known.texts.add(colour);
  for (const colour of rule.backgrounds) known.backgrounds.add(colour);
  known.solid &&= rule.solid;
}
/** Record what a rule can select: the classes and ids of its subject, else its subject's tag, else doubt. An ancestor's
 *  or a sibling's names select nothing: they are not the element the rule hides. */
function collect(selector: string, rule: Rule, hidden: Hidden) {
  const subject = selector.trim().split(/[\s>+~]+/).pop() ?? '';
  if (subject.includes('::') || GENERATED.test(subject)) return;
  let named = false;
  for (const m of subject.matchAll(/[.#]([^\s.#:[\]>+~,()*'"]+)/g)) {
    record(m[0][0] === '.' ? hidden.classes : hidden.ids, m[1]!.toLowerCase(), rule);
    named = true;
  }
  if (named) return;
  const tag = /^[a-z][a-z0-9-]*/.exec(subject)?.[0];
  if (tag) record(hidden.tags, tag, rule); else hidden.any = true;
}
/** Walk one normalised sheet, recording what its rules hide and paint. */
function hidingRules(css: string, hidden: Hidden) {
  let i = 0, depth = 0;
  while (i < css.length) {
    if (css[i] === '}') { if (depth > 0) depth--; i++; continue; }
    if (css[i] === ';') { i++; continue; }
    let end = i;
    while (end < css.length && css[end] !== '{' && css[end] !== ';') end++;
    if (end >= css.length) break;
    const prelude = css.slice(i, end).trim();
    if (css[end] === ';') { i = end + 1; continue; }
    if (prelude.startsWith('@')) {
      // Rules inside every other at-rule's block count as if unconditional; the groups in SKIPPED_AT are not read.
      if (SKIPPED_AT.test(prelude)) i = blockEnd(css, end).close + 1;
      else { depth++; i = end + 1; }
      continue;
    }
    const { close, nested } = blockEnd(css, end);
    // CSS nesting hides text in a way this does not follow.
    if (nested) { hidden.any = true; return hidden; }
    if (++hidden.rules > HIDDEN_RULES) { hidden.any = true; return hidden; }
    const body = css.slice(end + 1, close), rule: Rule = { ...paintOf(body), hide: hides(body) || textSize(body) === 'tiny' };
    const selectors = withoutGroups(prelude);
    if (selectors === undefined) { hidden.any = true; return hidden; }
    for (const selector of selectors.split(',')) collect(selector, rule, hidden);
    i = close + 1;
  }
  return hidden;
}
/** The classes, ids and tag names a message's own stylesheets hide or paint; `any` when a sheet cannot be read. */
function stylesheet(root: DefaultTreeAdapterMap['parentNode'] | null): Hidden {
  const hidden: Hidden = { classes: new Map(), ids: new Map(), tags: new Map(), any: false, rules: 0 };
  if (!root) return hidden;
  const sheets: string[] = [];
  let length = 0;
  const visit = (n: DefaultTreeAdapterMap['childNode']) => {
    if (!('tagName' in n)) return;
    if (n.tagName === 'style') {
      const sheet = n.childNodes.map(child => 'value' in child ? child.value : '').join('');
      sheets.push(sheet);
      length += sheet.length;
    }
    // External CSS is never fetched: a stylesheet this cannot read leaves every class and id subtree in doubt.
    if (n.tagName === 'link' && /\bstylesheet\b/i.test(n.attrs.find(a => a.name === 'rel')?.value ?? '')) {
      let host = '';
      try { host = new URL(n.attrs.find(a => a.name === 'href')?.value ?? '').host.toLowerCase(); } catch { /* Not an absolute URL. */ }
      if (host !== 'fonts.googleapis.com' && host !== 'use.typekit.net') hidden.any = true;
    }
    for (const child of n.childNodes) visit(child);
  };
  for (const child of root.childNodes) visit(child);
  // Sheets this large are not read, and are doubted like one that cannot be parsed.
  if (length > HIDDEN_STYLE_LENGTH) { hidden.any = true; return hidden; }
  for (const sheet of sheets) {
    // An escaped name or a namespace is not read, and neither is what a fetched sheet hides.
    if (/[\\|]/.test(sheet)) { hidden.any = true; return hidden; }
    for (const url of imported(sheet)) {
      let host = '';
      try { host = new URL(url).host.toLowerCase(); } catch { /* Relative or unparsable: not fetched. */ }
      if (host !== 'fonts.googleapis.com' && host !== 'use.typekit.net') { hidden.any = true; return hidden; }
    }
    // A string or a block left open is a sheet this does not read.
    const text = withoutStrings(sheet);
    if (text === undefined) { hidden.any = true; return hidden; }
    hidingRules(normalizedCss(text), hidden);
    if (hidden.any) return hidden;
  }
  return hidden;
}
/** What the sheets say of an element's tag and, when it has them, its classes and its id. */
function sheetRules(hidden: Hidden, classes: string | undefined, id: string | undefined, tag: string) {
  const rules = [hidden.tags.get(tag)];
  if (classes !== undefined) for (const name of classes.toLowerCase().split(/\s+/)) rules.push(hidden.classes.get(name));
  if (id !== undefined) rules.push(hidden.ids.get(id.toLowerCase()));
  return rules;
}
/** Whether a rule recorded for this element's tag, classes or id hides it. */
function sheetHides(hidden: Hidden, classes: string | undefined, id: string | undefined, tag: string) {
  return sheetRules(hidden, classes, id, tag).some(rule => rule?.hide === true);
}
/** Add what the sheets say of an element to what it paints. Their backgrounds are candidates for every element, since a
 *  rule this cannot follow may match an ancestor; their text colours are read only for an element with a class or id. */
function paintFromSheet(paint: Paint, hidden: Hidden, classes: string | undefined, id: string | undefined, tag: string) {
  const named = classes !== undefined || id !== undefined;
  for (const rule of sheetRules(hidden, classes, id, tag)) {
    if (!rule) continue;
    if (rule.backgrounds.size > MANY_COLOURS) paint.backgrounds.add(MANY); else for (const colour of rule.backgrounds) paint.backgrounds.add(colour);
    // A sheet's background is never solid: a rule is recorded by its subject, which may match an ancestor or nothing.
    if (rule.backgrounds.size > 0 || !rule.solid) paint.solid = false;
    if (named) { if (rule.texts.size > MANY_COLOURS) paint.texts.add(MANY); else for (const colour of rule.texts) paint.texts.add(colour); }
  }
}
/** HTML is parsed locally and never rendered, visited, or treated as instructions. */
export function visibleMail(text: string | null, html: string | null, extract = '') {
  let hiddenContent = false;
  const strip=(s:string)=>{const out=displayText(s);if(out!==s)hiddenContent=true;return out;};
  const links: { text: string; href: string; mismatch: boolean }[] = [];
  function walk(n: DefaultTreeAdapterMap['childNode'], backgrounds: Set<string>, tiny: boolean): string {
    // Text at a size nobody reads is hidden; an element inside that sets a readable size of its own is read (textSize).
    if (n.nodeName === '#text' && 'value' in n) { if (!tiny) return strip(n.value); if (n.value.trim()) hiddenContent = true; return ''; }
    // An Outlook conditional comment ([if mso], or [if !mso]><!-- that reveals markup to everyone else, cut short or
    // not) shows Outlook other markup than this reads: flagged, never read as text.
    if (!('tagName' in n)) { if ('data' in n && /^\[if\b/i.test(n.data.trim())) hiddenContent = true; return ''; }
    const attr = (k: string) => n.attrs.find((a) => a.name === k)?.value;
    const css = normalizedCss(attr('style')??'');
    const classes = attr('class'), id = attr('id'), named = classes !== undefined || id !== undefined;
    const paint = paintOf(css);
    paintFromSheet(paint, sheet, classes, id, n.tagName);
    if (attr('bgcolor') !== undefined) paintBackground(paint, attr('bgcolor')!);
    // A sheet in doubt may repaint anything, so nothing the element paints is solid.
    if (sheet.any) paint.solid = false;
    const against = paintedOver(paint, backgrounds);
    // A readable size it sets itself undoes an inherited tiny one only when no rule could cover it.
    const declared = textSize(css), covered = sheet.any || sheetHides(sheet, classes, id, n.tagName);
    const small = declared === 'tiny' || (declared === 'shown' ? tiny && covered : tiny);
    if (
      // A frame shows another document (or its srcdoc), and a client that plays or embeds the element shows none of its fallback text.
      ['script', 'style', 'template', 'noscript', 'head', 'title', 'svg', 'math', 'iframe', 'noembed', 'noframes', 'object', 'applet', 'canvas', 'audio', 'video'].includes(n.tagName) || (n.tagName==='details' && attr('open')===undefined) ||
      // A sheet drops an element it names by class or id, never one it cannot select that way.
      (named && covered) ||
      attr('hidden') !== undefined ||
      attr('aria-hidden') === 'true' ||
      hides(css) ||
      (paint.texts.size > 0 && [...paint.texts].some(colour => [...against].some(background => unreadable(colour, background))))
    ) {
      hiddenContent = true;
      return '';
    }
    const s = n.childNodes.map(child => walk(child, against, small)).join('');
    if (n.tagName === 'a' && !small && links.length < 20 && extract.includes('links')) {
      try {
        const url = new URL(attr('href') ?? '');
        if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password) {
          const claimed = s.trim().match(/^(?:https?:\/\/)?([\w-]+(?:\.[\w-]+)+)(?:[/:?#]|$)/i)?.[1];
          links.push({ text: s.trim(), href: url.href, mismatch: !!claimed && claimed.toLowerCase() !== url.hostname });
        }
      } catch {
        /* Not an absolute web link. */
      }
    }
    return ['div', 'p', 'br', 'li', 'tr'].includes(n.tagName) ? `\n${s}\n` : s;
  }
  const fragment = html ? boundedHtmlFragment(html) : null;
  // No CSS engine: an element is dropped only when a rule in the message's own <style> text hides it, and a sheet that
  // cannot be read (too large, too many rules, external) falls back to omitting every class and id subtree. Never
  // fetch CSS.
  const sheet = stylesheet(fragment);
  const hasStylesheet=!!html && /<(?:style|link)\b/i.test(html);if(hasStylesheet)hiddenContent=true;
  const white = new Set([WHITE]);
  const visible = fragment ? fragment.childNodes.map(child => walk(child, white, false)).join('') : strip(text ?? '');
  if (html && !fragment) hiddenContent = true;
  const PLAIN_URL = /\bhttps?:\/\/[^\s<>"'`]+/gi;
  if (extract.includes('links') && links.length < 20) {
    const seen = new Set(links.map(l => l.href));
    for (const match of visible.matchAll(PLAIN_URL)) {
      if (links.length >= 20) break;
      let raw = match[0];
      while (raw.length > 8) {
        const last = raw[raw.length - 1]!;
        if ('.,;:!?\'"'.includes(last)) { raw = raw.slice(0, -1); continue; }
        if (last === ')' && (raw.match(/\)/g)?.length ?? 0) > (raw.match(/\(/g)?.length ?? 0)) { raw = raw.slice(0, -1); continue; }
        if (last === ']' && (raw.match(/\]/g)?.length ?? 0) > (raw.match(/\[/g)?.length ?? 0)) { raw = raw.slice(0, -1); continue; }
        if (last === '}' && (raw.match(/\}/g)?.length ?? 0) > (raw.match(/\{/g)?.length ?? 0)) { raw = raw.slice(0, -1); continue; }
        break;
      }
      try {
        const url = new URL(raw);
        if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !seen.has(url.href)) {
          seen.add(url.href);
          links.push({ text: raw, href: url.href, mismatch: false });
        }
      } catch {
        /* Not an absolute web link. */
      }
    }
  }
  const codes = new Set<string>();
  if (extract.includes('codes')) {
    const codeText = visible.replace(PLAIN_URL, ' ');
    for (const kw of codeText.matchAll(/\b(?:code|verification|verify|otp|passcode|one[- ]time|pin)\b/gi)) {
      const around = codeText.slice(Math.max(0, kw.index! - 80), kw.index! + kw[0].length + 80);
      for (const m of around.matchAll(/\b[A-Z0-9]{4,10}\b/gi))
        if (/\d/.test(m[0])) {
          codes.add(m[0]);
          if (codes.size === 5) break;
        }
      if (codes.size === 5) break;
    }
  }
  return { text: visible.trim(), hiddenContent, extract: { codes: [...codes], links } };
}
/** Visible plain text of a stored message: invisible Unicode stripped from plain text, or CSS-hidden HTML and invisible Unicode stripped when there is no plain text. */
export function safeMailText(text: string | null | undefined, html: string | null | undefined): { text: string; hiddenContent: boolean } {
  if (text != null) {
    const cleaned = displayText(text);
    return { text: cleaned, hiddenContent: cleaned !== text };
  }
  if (!html) return { text: '', hiddenContent: false };
  const visible = visibleMail(null, html);
  return { text: visible.text, hiddenContent: visible.hiddenContent };
}
