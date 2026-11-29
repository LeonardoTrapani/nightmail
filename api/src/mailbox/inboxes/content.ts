import { boundedHtmlFragment } from '../../sending/bounded-html.js';
import type { DefaultTreeAdapterMap } from 'parse5';

// Normalise the text shown to an agent, not the canonical MIME or stored headers. Characters no reader sees are
// stripped, except the ones a reader sees the effect of: a joiner between the letters or emoji of a real word, the
// variation selector that picks an emoji's presentation, and the bidi marks and isolates that order Hebrew and Arabic.
const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFFA0\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
// What may sit before and after a joiner for it to belong to a word or emoji, and before a variation selector.
const BEFORE_JOINER = /[\p{L}\p{M}\p{Extended_Pictographic}\p{Emoji_Modifier}\uFE0F]/u;
const AFTER_JOINER = /[\p{L}\p{M}\p{Extended_Pictographic}]/u;
const EMOJI = /\p{Emoji}/u;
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
  // A mark that orders text the reader does see is not hidden content.
  if (cp === 0x061c || cp === 0x200e || cp === 0x200f || (cp >= 0x2066 && cp <= 0x2069)) return ch;
  // A joiner belongs to the word or emoji sequence it joins, unless it sits inside an ASCII word, where it hides one.
  if (cp === 0x200c || cp === 0x200d) {
    const before = codePointBefore(whole, i), after = codePointAfter(whole, i + ch.length);
    return BEFORE_JOINER.test(before) && AFTER_JOINER.test(after) && !(ASCII_LETTER.test(before) && ASCII_LETTER.test(after)) ? ch : '';
  }
  // A variation selector belongs to the emoji whose presentation it chooses.
  if (cp === 0xfe0e || cp === 0xfe0f) return EMOJI.test(codePointBefore(whole, i)) ? ch : '';
  return '';
});
function normalizedCss(value:string){
  return value.replace(/\/\*[\s\S]*?(?:\*\/|$)/g,'').replace(/\\([0-9a-f]{1,6})\s?|\\([^\r\n])/gi,(_,h,c)=>h?String.fromCodePoint(Math.min(0x10ffff,parseInt(h,16))):c).toLowerCase();
}
const WHITE = '#ffffff';
/** A colour as written, normalised for comparison: the spellings of white collapse to one. */
const colour = (value: string | undefined) => value?.trim().replace(/\s+/g, '').toLowerCase().replace(/^(?:white|#fff|rgb\(255,255,255\))$/, WHITE);
/** A property's value in a normalised block, undefined when it is not declared there. */
const declared = (css: string, name: string) => colour(new RegExp('(?:^|;)\\s*' + name + '\\s*:\\s*([^;!}]+)').exec(css)?.[1]);
/** The background an element's text is read against: its own, else the one it inherits. */
const backgroundOf = (css: string, bgcolor: string | undefined, inherited: string) =>
  declared(css, 'background-color') ?? declared(css, 'background') ?? colour(bgcolor) ?? inherited;
/** Whether a normalised declaration block hides its element, read against the background its text would sit on. */
function hides(css: string, background: string) {
  // Every property is read at the start of a declaration, never inside a longer property name: border-width, min-width
  // and line-height say nothing about whether the text is shown.
  if (/(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|color\s*:\s*transparent|(?:clip|clip-path)\s*:|(?:text-indent|left|right|top|bottom)\s*:\s*-\d{2,}|margin(?:-(?:left|right|top|bottom))?\s*:[^;!}]*-\d{3,}|(?:width|height|max-width|max-height)\s*:\s*0(?:[a-z%]+)?\s*(?:;|!|$))/.test(css)) return true;
  for (const m of css.matchAll(/(?:^|;)\s*opacity\s*:\s*(\d*\.?\d+)\s*([a-z%]*)/g)) if (Number(m[1]) < (m[2] === '%' ? 10 : .1)) return true;
  const fg = declared(css, 'color');
  return !!fg && fg === background;
}
/** What a normalised declaration block says of its text's size: 'tiny' (zero, or under 2px), 'shown', or nothing, when
 *  it declares none or one relative to the size it inherits (em, %), which stays what that size is. Any tiny
 *  declaration counts, whichever comes last. Unlike the properties in hides() a size is inherited, not final: a
 *  template sets font-size:0 on a wrapper to close the gaps between its columns, and each column sets its own. */
function textSize(css: string): 'tiny' | 'shown' | undefined {
  let size: 'tiny' | 'shown' | undefined;
  for (const m of css.matchAll(/(?:^|;)\s*font-size\s*:\s*(\d*\.?\d+)\s*([a-z%]*)/g)) {
    const n = Number(m[1]);
    if (n === 0 || m[2] === 'px' && n < 2) return 'tiny';
    if (m[2] !== 'em' && m[2] !== '%') size = 'shown';
  }
  return size;
}
type Hidden = { classes: Set<string>; ids: Set<string>; tags: Set<string>; any: boolean };
// At-rules whose blocks hold ordinary rules, which count as if unconditional.
const RULES_AT = /^@(?:media|supports|layer|container|document)\b/;
const HIDDEN_RULES = 4_000, HIDDEN_STYLE_LENGTH = 262_144;
/** The index after the block opening at `open`. */
function skipBlock(css: string, open: number) {
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === '{') depth++;
    else if (css[i] === '}' && --depth === 0) return i + 1;
  }
  return css.length;
}
/** Record what a hiding selector names: the classes and ids of the compound nearest its subject that has any (the
 *  element the rule hides, else its nearest named ancestor: `table.body .preheader` hides .preheader, not every
 *  table.body), else the tag its last compound starts with, else doubt. A functional pseudo-class (:not, :is, :has)
 *  can turn the names around, so it is doubt, with the subject's tag. */
function collect(selector: string, hidden: Hidden) {
  // An attribute selector's value is not a class the selector names.
  const doubted = selector.includes('('), compounds = selector.replace(/\([^)]*\)/g, '').replace(/\[[^\]]*\]/g, '').trim().split(/[\s>+~]+/).filter(Boolean);
  if (doubted) hidden.any = true;
  else for (let i = compounds.length - 1; i >= 0; i--) {
    let named = false;
    for (const m of compounds[i]!.matchAll(/[.#]([^\s.#:[\]>+~,()*'"]+)/g)) { (m[0][0] === '.' ? hidden.classes : hidden.ids).add(m[1]!.toLowerCase()); named = true; }
    if (named) return;
  }
  const tag = /^[a-z][a-z0-9-]*/.exec(compounds.at(-1) ?? '')?.[0];
  if (tag) hidden.tags.add(tag); else hidden.any = true;
}
/** Walk a normalised stylesheet, recording the classes, ids and tags its hiding rules name. */
function hidingRules(css: string, hidden: Hidden) {
  let i = 0, count = 0, depth = 0;
  while (i < css.length) {
    if (css[i] === '}') { if (depth > 0) depth--; i++; continue; }
    if (css[i] === ';') { i++; continue; }
    let end = i;
    while (end < css.length && css[end] !== '{' && css[end] !== ';') end++;
    if (end >= css.length) break;
    const prelude = css.slice(i, end).trim();
    if (css[end] === ';') { i = end + 1; continue; }
    if (prelude.startsWith('@')) {
      // Rules inside a conditional group count as if unconditional; any other at-rule's block is skipped.
      if (RULES_AT.test(prelude)) { depth++; i = end + 1; } else i = skipBlock(css, end);
      continue;
    }
    const close = css.indexOf('}', end);
    if (++count > HIDDEN_RULES) { hidden.any = true; return hidden; }
    const declarations = css.slice(end + 1, close < 0 ? css.length : close);
    // A sheet's sizes are not followed down the tree as an element's own are: a rule that makes text tiny hides its element.
    if (hides(declarations, backgroundOf(declarations, undefined, WHITE)) || textSize(declarations) === 'tiny') for (const selector of prelude.split(',')) collect(selector, hidden);
    i = close < 0 ? css.length : close + 1;
  }
  return hidden;
}
/** The classes, ids and tag names a message's own stylesheets hide; `any` when the sheet cannot be read. */
function stylesheet(root: DefaultTreeAdapterMap['parentNode'] | null): Hidden {
  const hidden: Hidden = { classes: new Set(), ids: new Set(), tags: new Set(), any: false };
  if (!root) return hidden;
  const sheets: string[] = [];
  const visit = (n: DefaultTreeAdapterMap['childNode']) => {
    if (!('tagName' in n)) return;
    if (n.tagName === 'style') sheets.push(n.childNodes.map(child => 'value' in child ? child.value : '').join(''));
    // External CSS is never fetched: a stylesheet this cannot read leaves every class and id subtree in doubt.
    if (n.tagName === 'link' && /\bstylesheet\b/i.test(n.attrs.find(a => a.name === 'rel')?.value ?? '')) {
      let host = '';
      try { host = new URL(n.attrs.find(a => a.name === 'href')?.value ?? '').host.toLowerCase(); } catch { /* Not an absolute URL. */ }
      if (host !== 'fonts.googleapis.com' && host !== 'use.typekit.net') hidden.any = true;
    }
    for (const child of n.childNodes) visit(child);
  };
  for (const child of root.childNodes) visit(child);
  const css = sheets.join('\n');
  // A sheet this large is not read, and is doubted like one that cannot be parsed.
  if (css.length > HIDDEN_STYLE_LENGTH) { hidden.any = true; return hidden; }
  return hidingRules(normalizedCss(css), hidden);
}
/** Whether a stylesheet rule hides an element with these classes, id and tag name. */
function stylesheetHides(classes: string | undefined, id: string | undefined, tag: string, hidden: Hidden) {
  return !!classes?.toLowerCase().split(/\s+/).some(name => hidden.classes.has(name)) ||
    (id !== undefined && hidden.ids.has(id.toLowerCase())) || hidden.tags.has(tag) ||
    (hidden.any && (classes !== undefined || id !== undefined));
}
/** HTML is parsed locally and never rendered, visited, or treated as instructions. */
export function visibleMail(text: string | null, html: string | null, extract = '') {
  let hiddenContent = false;
  const strip=(s:string)=>{const out=displayText(s);if(out!==s)hiddenContent=true;return out;};
  const links: { text: string; href: string; mismatch: boolean }[] = [];
  function walk(n: DefaultTreeAdapterMap['childNode'], background: string, tiny: boolean): string {
    // Text at a size nobody reads is hidden; an element inside that sets a readable size of its own is read (textSize).
    if (n.nodeName === '#text' && 'value' in n) { if (!tiny) return strip(n.value); if (n.value.trim()) hiddenContent = true; return ''; }
    // An Outlook conditional comment ([if mso], or [if !mso]><!-- that reveals markup to everyone else, cut short or
    // not) shows Outlook other markup than this reads: flagged, never read as text.
    if (!('tagName' in n)) { if ('data' in n && /^\[if\b/i.test(n.data.trim())) hiddenContent = true; return ''; }
    const attr = (k: string) => n.attrs.find((a) => a.name === k)?.value;
    const css = normalizedCss(attr('style')??''), bg = backgroundOf(css, attr('bgcolor'), background), small = (textSize(css) ?? (tiny ? 'tiny' : 'shown')) === 'tiny';
    if (
      // A frame shows another document (or its srcdoc), and a client that plays or embeds the element shows none of its fallback text.
      ['script', 'style', 'template', 'noscript', 'head', 'title', 'svg', 'math', 'iframe', 'noembed', 'noframes', 'object', 'applet', 'canvas', 'audio', 'video'].includes(n.tagName) || (n.tagName==='details' && attr('open')===undefined) || stylesheetHides(attr('class'), attr('id'), n.tagName, sheet) ||
      attr('hidden') !== undefined ||
      attr('aria-hidden') === 'true' ||
      hides(css, bg)
    ) {
      hiddenContent = true;
      return '';
    }
    const s = n.childNodes.map(child => walk(child, bg, small)).join('');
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
  const visible = fragment ? fragment.childNodes.map(child => walk(child, WHITE, false)).join('') : strip(text ?? '');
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
