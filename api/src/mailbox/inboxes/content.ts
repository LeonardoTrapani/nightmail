import { boundedHtmlFragment } from '../../sending/bounded-html.js';
import { htmlToPlain } from '../store.js';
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
function hides(style:string){
  const css=normalizedCss(style);
  if(/(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|color\s*:\s*transparent|(?:clip|clip-path)\s*:|(?:text-indent|left|right|top|bottom)\s*:\s*-\d{2,}|(?:width|height)\s*:\s*0(?:[a-z%]+)?\s*(?:;|!|$))/.test(css))return true;
  for(const m of css.matchAll(/(?:font-size|opacity)\s*:\s*(\d*\.?\d+)\s*([a-z%]*)/g)){
    const n=Number(m[1]);if(m[0].startsWith('opacity')?n<(m[2]==='%'?10:.1):n===0||m[2]==='px'&&n<2)return true;
  }
  const color=(property:string)=>new RegExp('(?:^|[;{])\\s*'+property+'\\s*:\\s*([^;!}]+)').exec(css)?.[1].trim().replace(/\s+/g,'').replace(/^(?:white|#fff|rgb\(255,255,255\))$/,'#ffffff');
  const fg=color('color');return !!fg && (fg===(color('background-color')??color('background')) || fg==='#ffffff');
}
/** HTML is parsed locally and never rendered, visited, or treated as instructions. */
export function visibleMail(text: string | null, html: string | null, extract = '') {
  let hiddenContent = false;
  const strip=(s:string)=>{const out=displayText(s);if(out!==s)hiddenContent=true;return out;};
  const links: { text: string; href: string; mismatch: boolean }[] = [];
  function walk(n: DefaultTreeAdapterMap['childNode']): string {
    if (n.nodeName === '#text' && 'value' in n) return strip(n.value);
    // An Outlook conditional comment ([if mso], or [if !mso]><!-- that reveals markup to everyone else, cut short or
    // not) shows Outlook other markup than this reads: flagged, never read as text.
    if (!('tagName' in n)) { if ('data' in n && /^\[if\b/i.test(n.data.trim())) hiddenContent = true; return ''; }
    const attr = (k: string) => n.attrs.find((a) => a.name === k)?.value;
    if (
      // A frame shows another document (or its srcdoc), and a client that plays or embeds the element shows none of its fallback text.
      ['script', 'style', 'template', 'noscript', 'head', 'title', 'svg', 'math', 'iframe', 'noembed', 'noframes', 'object', 'applet', 'canvas', 'audio', 'video'].includes(n.tagName) || (n.tagName==='details' && attr('open')===undefined) || (hasStylesheet && (attr('class')!==undefined || attr('id')!==undefined)) ||
      attr('hidden') !== undefined ||
      attr('aria-hidden') === 'true' ||
      hides(attr('style')??'')
    ) {
      hiddenContent = true;
      return '';
    }
    const s = n.childNodes.map(walk).join('');
    if (n.tagName === 'a' && links.length < 20 && extract.includes('links')) {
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
  // No CSS engine: when a stylesheet exists, conservatively omit class/id-styled subtrees
  // rather than trusting text whose visibility depends on the cascade. Never fetch CSS.
  const hasStylesheet=!!html && /<(?:style|link)\b/i.test(html);if(hasStylesheet)hiddenContent=true;
  const visible = fragment ? fragment.childNodes.map(walk).join('') : strip(text ?? '');
  if (html && !fragment) hiddenContent = true;
  const PLAIN_URL = /\bhttps?:\/\/[^\s<>"'`]+/gi;
  if (extract.includes('links') && links.length < 20) {
    const seen = new Set(links.map(l => l.href));
    for (const match of visible.matchAll(PLAIN_URL)) {
      if (links.length >= 20) break;
      let raw = match[0], end = raw.length, paren = 0, bracket = 0, brace = 0;
      for (let i = 0; i < end; i++) {
        const c = raw[i];
        if (c === ')') paren++; else if (c === '(') paren--;
        else if (c === ']') bracket++; else if (c === '[') bracket--;
        else if (c === '}') brace++; else if (c === '{') brace--;
      }
      while (end > 8) {
        const last = raw[end - 1]!;
        if ('.,;:!?\'"'.includes(last)) { end--; continue; }
        if (last === ')' && paren > 0) { paren--; end--; continue; }
        if (last === ']' && bracket > 0) { bracket--; end--; continue; }
        if (last === '}' && brace > 0) { brace--; end--; continue; }
        break;
      }
      if (end !== raw.length) raw = raw.slice(0, end);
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
/**
 * The plain text of a stored message, as it was read before hidden-content stripping was tried on it: its text part as
 * written, or its HTML as text (htmlToPlain) when it has none. Nothing is removed. `hiddenContent` only reports what
 * the stricter reading (displayText, visibleMail) would have removed, as a warning to treat the text as untrusted:
 * that reading blanked ordinary HTML mail and broke non-English text, so it no longer decides what is returned.
 */
export function safeMailText(text: string | null | undefined, html: string | null | undefined): { text: string; hiddenContent: boolean } {
  if (text != null) return { text, hiddenContent: displayText(text) !== text };
  if (!html) return { text: '', hiddenContent: false };
  return { text: htmlToPlain(html), hiddenContent: visibleMail(null, html).hiddenContent };
}
