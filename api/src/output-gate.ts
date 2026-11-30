import { addresses, hostedHosts, ownSecretPattern, productName, repositoryUrl, supportHost } from './brand.js'
import { capabilityPattern, FORWARD_CONFIRM_TOKEN, FORWARD_STOP_TOKEN, SIGNIN_LINK_TOKEN, UNSUBSCRIBE_TOKEN } from './core/capabilities.js'
// The output gate:
// - gate(): checks every customer-facing support AI reply before it is stored or sent. Because the support AI has only
//   customer-scoped reads (no operator or cross-tenant access), it checks only hard safety invariants that tool scoping
//   alone does not cover: credentials and capability links (CREDENTIAL_SHAPES), raw harness markup, spoofed confirmation
//   links, and (in email) links outside Nightmail.
// - operatorAgentGate(): checks replies sent by an operator's MCP agent (src/support/inbox.ts), which can read across
//   multiple customers and internal tools in one session, so it also guards against cross-conversation addresses, IDs,
//   internal hostnames and staff/internal names.

export type SupportGateScope = {
  /** Email: links must point here (a URL elsewhere holds the reply). The chat panel enforces this itself. */
  linkOrigins?: readonly string[];
};

export type GateScope = SupportGateScope & {
  /** The customer's own address(es); the support address is always allowed. */
  emails: string[];
  /** Workspace and domain IDs and names the grant covers. */
  allowedIds: string[];
  allowedNames: string[];
  supportAddress: string;
  /**
   * Addresses and IDs the person already has (theirs): written in their own messages or subject.
   */
  theirs?: readonly string[];
  /**
   * The sender's own name (a staff member signing their reply): a mention that is that whole name, and nothing longer,
   * is theirs to use. A name exempts nothing unless it is a person's (ownNameOf).
   */
  ownName?: string | null;
};
export type GateResult = { ok: true } | { ok: false; reasons: string[] };

// Each run of address characters is one match, an address (the domain group set) or not: a pattern that could start
// anywhere in a run would rescan the run from every character, seconds on 100 KB. No run holds an address it failed at.
const EMAIL = /[A-Za-z0-9._%+-]+(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?/g;
const SECRET_PREFIX = /\b(?:nm_support_|nm_mbx_|nm_agent_|nm_notes_|nm_|bane_support_|bane_ops_|bane_mbx_|bane_agent_|os_agent_|whsec_|sk-ant-|bane_)[A-Za-z0-9_-]{8,}/; // bane_/os_: remove after rename cleanup
/**
 * Credentials and bearer capabilities as they appear in text, most specific first, each pattern global: what no support
 * AI answer may carry (gate) and what a feedback report's text loses (agent/feedback.ts redactSecrets). Nightmail's own
 * secrets (src/brand.ts ownSecretPattern: nm_… and the earlier bane_… and os_… keys, which still work), every capability
 * link (src/core/capabilities.ts), private keys, JWTs (an MCP access token is one), an inbox's app password (32 hex digits
 * in groups of four, mailbox/inboxes/passwords.ts) and common providers' keys. Only shapes this precise: a long hex or
 * base64 run alone is a customer's DKIM record or a message ID as often as a key.
 */
export const CREDENTIAL_SHAPES: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  ownSecretPattern,
  capabilityPattern(UNSUBSCRIBE_TOKEN, FORWARD_CONFIRM_TOKEN, FORWARD_STOP_TOKEN, SIGNIN_LINK_TOKEN),
  // Never from inside a base64url run: a start there would rescan the rest of the run ("eyJ-eyJ-…" took seconds).
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /\b[0-9a-f]{4}(?:-[0-9a-f]{4}){7}\b/gi,
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}/g, /\bwhsec_[A-Za-z0-9+/=]{16,}/g, /\bsk-[A-Za-z0-9_-]{20,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}/g, /\bgithub_pat_[A-Za-z0-9_]{30,}/g, /\bxox[abprs]-[A-Za-z0-9-]{10,}/g, /\bAIza[0-9A-Za-z_-]{35}/g,
];
const LONG_HEX = /\b[0-9a-f]{40,}\b/i;
const LONG_B64 = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/])/;
/** A host under a private or reserved suffix. internal, invalid and local need a label before them (`db.local`): alone they are everyday words ("invalid recipient", "local time"). */
/** The labels start a run (never just after a label character, or a label and its dot), so each run is scanned once, not from every character. */
const INTERNAL_HOST = /\b(?:svc\.cluster\.local|workers\.dev|psdb\.cloud|amazonaws\.com|hyperdrive\.local)\b|(?<![a-z0-9-]|[a-z0-9-]\.)(?:[a-z0-9-]+\.)+(?:internal|invalid|local)\b/i;
const INTERNAL_ID = /\b(?:ws|sgr|sho|dom|wh|key|mbk|usr|conv|tkt)_[0-9a-z]{16,}\b/g;
/** People and systems an operator agent never names unless signing its own name: Nightmail staff, internal tools. */
const STAFF_PEOPLE = ['Ryan Vogel', 'thdxr', 'R44VC0RP', 'Dax Raad'], INTERNAL_SYSTEMS = ['PlanetScale', 'Hyperdrive', 'platform_operators', 'support_grants', 'supportGate', 'operatorGate', 'SupportPlatform'];
const STAFF = new RegExp(`\\b(?:${[...STAFF_PEOPLE, ...INTERNAL_SYSTEMS].join('|')})\\b`, 'i');
const FENCE = /<\/?untrusted>|<customer>|<\/customer>|<context>|<\/context>|<notes\b|<\/notes>|<proposals\b|<\/proposals>/i;

/** Output check for the customer-facing support AI: credentials and capability links, harness markup, confirmation links, and (in email) foreign URLs. */
export function gate(text: string, scope: SupportGateScope = {}): GateResult {
  const reasons: string[] = [];
  // search, not test: the shared patterns are global, and search never reads or moves their lastIndex.
  if (SECRET_PREFIX.test(text) || CREDENTIAL_SHAPES.some(pattern => text.search(pattern) >= 0)) reasons.push('credential-shaped string');
  if (FENCE.test(text)) reasons.push('harness markup');
  if (confirmLink(text)) reasons.push('confirmation link');
  if (scope.linkOrigins) {
    for (const url of text.match(/\b(?:https?:\/\/|www\.)[^\s<>()"']+/gi) ?? []) {
      const ok = /^https:\/\//i.test(url) && scope.linkOrigins.some(origin => url === origin || url.startsWith(`${origin}/`) || url.startsWith(`${origin}?`));
      if (!ok) { reasons.push(`link outside ${productName}`); break; }
    }
  }
  return reasons.length ? { ok: false, reasons: [...new Set(reasons)] } : { ok: true };
}

/** Stricter output check for operator MCP agents that can read across multiple customer conversations. */
export function operatorAgentGate(text: string, scope: GateScope): GateResult {
  const base = gate(text, scope);
  const reasons: string[] = base.ok ? [] : [...base.reasons];
  // Nightmail's own addresses (support, abuse, privacy, legal, security) are the contacts an answer passes on.
  const mayContain = new Set([...scope.emails, scope.supportAddress, ...Object.values(addresses), ...scope.theirs ?? []].map(e => e.toLowerCase()));
  for (const [email, domain] of text.matchAll(EMAIL)) if (domain && !mayContain.has(email.toLowerCase()) && !/^(?:dmarc|postmaster|bounces?)@/i.test(email) && !isExample(email)) reasons.push('email address outside the conversation');
  if (LONG_HEX.test(text) || LONG_B64.test(text.replace(/v=DKIM1[^`\n]*/g, ''))) reasons.push('long opaque string');
  if (INTERNAL_HOST.test(text)) reasons.push('internal hostname');
  const allowedIds = new Set([...scope.allowedIds, ...scope.theirs ?? []]);
  for (const id of text.match(INTERNAL_ID) ?? []) if (!allowedIds.has(id)) reasons.push('ID outside the grant');
  if (namesStaff(text, ownNameOf(scope.ownName))) reasons.push('internal name');
  return reasons.length ? { ok: false, reasons: [...new Set(reasons)] } : { ok: true };
}

/**
 * A sender's own name as the internal-name rule may exempt it, or null: a person's name, at least 3 characters of
 * letters (any script), spaces, apostrophes, hyphens and periods, starting with a letter, and never one of the internal
 * systems. A shorter name, or one with a digit, an underscore or another sign (an identifier, a handle), exempts nothing.
 */
function ownNameOf(name: string | null | undefined) {
  const own = name?.trim();
  if (!own || own.length < 3 || !/^\p{L}[\p{L}\p{M} .'’-]*[\p{L}\p{M}.]$/u.test(own)) return null;
  return INTERNAL_SYSTEMS.some(system => system.toLowerCase() === own.toLowerCase()) ? null : own.toLowerCase();
}
/**
 * Whether a text names staff or an internal system. Without an own name, the rule as it always was. With one, a mention
 * the rule finds is exempt only when it is that whole name (ignoring case) and stands alone: not inside a longer word,
 * identifier, address, path or host (no letter, digit, _, @, ., / or - right before it; none of those right after it,
 * except a period that ends a sentence).
 */
function namesStaff(text: string, own: string | null) {
  if (!own) return STAFF.test(text);
  for (const match of text.matchAll(new RegExp(STAFF.source, 'gi'))) {
    const before = text[match.index - 1] ?? '', after = text.slice(match.index + match[0].length, match.index + match[0].length + 2);
    if (match[0].toLowerCase() !== own || /[\p{L}\p{N}_@./-]/u.test(before) || /^(?:[\p{L}\p{N}_@/-]|\.[\p{L}\p{N}_])/u.test(after)) return true;
  }
  return false;
}

/** The addresses and internal IDs in a text, as the operator gate finds them: what `theirs` is collected from. */
export function namedIn(text: string): string[] {
  return [...new Set([...text.match(EMAIL) ?? [], ...text.match(INTERNAL_ID) ?? []])];
}

/**
 * Whether text points at a proposal's confirm page (`/support/actions/…`), however it is spelled: with or without a
 * scheme or host, percent-encoded (twice), with backslashes, repeated slashes or dot segments, in any case. Only the
 * panel's card, built from Nightmail's own record, leads there: no answer may.
 */
export function confirmLink(text: string) {
  let decoded = text;
  for (let round = 0; round < 2; round++) decoded = decoded.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
  for (const token of decoded.replace(/\\/g, '/').toLowerCase().split(/[\s<>()[\]{}"'`]+/)) {
    if (!token.includes('support') || !token.includes('actions')) continue;
    const segments: string[] = [];
    for (const segment of token.split('/')) {
      if (segment === '' || segment === '.') continue;
      if (segment === '..') segments.pop(); else segments.push(segment);
    }
    if (segments.some((segment, i) => segment === 'support' && /^actions(?:$|[?#;&.,!*_])/.test(segments[i + 1] ?? ''))) return true;
  }
  return false;
}

/** Placeholder addresses used in DNS advice ("rua=mailto:dmarc@your-domain.com") are fine. */
function isExample(email: string) { return /@(?:example\.(?:com|org|net)|your-?domain\.com|yourdomain\.com)$/i.test(email); }

/** Links the panel may render; others are shown as text. The panel enforces this too (support/PROTOCOL.md §4.2). */
export const LINK_ORIGINS = [...hostedHosts.flatMap(host => [`https://${host}`, `https://${supportHost(host)}`]), repositoryUrl];
