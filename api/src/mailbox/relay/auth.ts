import type { RelayHeader, SenderCheck, SenderCheckFailure, SenderCheckInput } from './contract.js';

/**
 * Consumer mailboxes never use the SPF fallback: their mail leaves through the provider's own default signature (or none),
 * for a domain the mailbox holder does not control.
 */
export const CONSUMER_DOMAINS: ReadonlySet<string> = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'ymail.com', 'aol.com', 'icloud.com',
  'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'pm.me', 'fastmail.com', 'gmx.com', 'gmx.net', 'mail.com', 'zoho.com',
  'yandex.com', 'hey.com',
]);

const FIELD_NAME = /^[\x21-\x39\x3b-\x7e]+$/;
const FIELD_LIMIT = 16 * 1024;
const withinFieldLimit = (value: string) => value.length <= FIELD_LIMIT;
type SignatureTags = { domain: string | null; headers: string[] | null; limited: boolean };
const domainOf = (address: string | null) => address?.split('@')[1]?.toLowerCase() ?? null;
const refuse = (reason: SenderCheckFailure): SenderCheck => ({ ok: false, reason });
/** Whether a From field is exactly `address` (lower case): one literal addr-spec, optionally with a display name. */
const literalFrom = (value: string, address: string) => {
  if (!withinFieldLimit(value)) return false;
  const field = value.trim().toLowerCase(), angle = `<${address}>`;
  if (field === address) return true;
  if (!field.endsWith(angle)) return false;
  const display = field.slice(0, -angle.length).trim();
  return !/[()<>@,;:\\"\[\]\x00-\x1f]/.test(display) || /^"(?:[^"\\\r\n]|\\[^\r\n])*"$/.test(display);
};
/** One DKIM-Signature value's d= and h= tags, each null when its tag is missing, repeated or the value is over the limit,
 * plus whether it carries an l= body length limit (content can be appended to such a message and the signature still holds). */
function signatureTags(value: string): SignatureTags {
  const tags = withinFieldLimit(value) ? value.split(';').map(tag => tag.trim()) : [];
  const domains = tags.filter(tag => /^d\s*=/i.test(tag)), signed = tags.filter(tag => /^h\s*=/i.test(tag));
  const d = domains.length === 1 ? /^d[ \t]*=[ \t]*([^\s]+)$/i.exec(domains[0]!)?.[1] : undefined;
  const h = signed.length === 1 ? /^h[ \t]*=[ \t]*(.+)$/i.exec(signed[0]!)?.[1] : undefined;
  return { domain: d?.toLowerCase() ?? null, headers: h?.toLowerCase().split(':').map(name => name.trim()) ?? null, limited: tags.some(tag => /^l\s*=/i.test(tag)) };
}
/**
 * Whether Amazon's own Authentication-Results, above the message's From and signatures, reports a dkim=pass for `domain`,
 * with no other signature that could have produced that line: every signature must be usable, and none may sign a parent
 * of `domain`, whose identity can name `domain` while the parent's signature is the one that passed.
 */
function amazonAttribution(headers: RelayHeader[], signatures: SignatureTags[], domain: string) {
  if (!signatures.every(signature => signature.domain !== null && signature.headers !== null)
    || signatures.some(signature => signature.domain !== null && domain.endsWith(`.${signature.domain}`))) return false;
  const index = headers.findIndex(header => header.key === 'authentication-results');
  if (index < 0) return false;
  const value = headers[index]!.value;
  if (!withinFieldLimit(value) || index > headers.findIndex(header => header.key === 'dkim-signature') || index > headers.findIndex(header => header.key === 'from')) return false;
  const parts = value.split(';').map(part => part.trim()), identity = new RegExp(`(?:header\\.i=@|header\\.d=)${domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=$|[\\s;])`, 'i');
  return parts[0]?.toLowerCase() === 'amazonses.com' && parts.slice(1).some(part => /^dkim=pass\b/i.test(part) && identity.test(part));
}
/** A provider-default signature the SPF fallback can rest on: usable, and for a tenant's own onmicrosoft.com or gappssmtp.com name. */
const isProvider = (signature: SignatureTags): signature is SignatureTags & { domain: string; headers: string[] } => signature.domain !== null && signature.headers !== null
  && (signature.domain.endsWith('.onmicrosoft.com') || signature.domain.endsWith('.gappssmtp.com'));
/**
 * Whether a received message is really from `expected`: one From, Date and Message-ID, a DKIM-Signature strictly aligned
 * to the From domain that signed from, to, date and message-id (and the reply headers when present) without limiting the
 * body, and either it is the only signature on the message or Amazon's own Authentication-Results attributes the pass to
 * it. For a business domain instead: exactly one provider-default signature with aligned SPF and the same header
 * coverage that is attributable the same way, returned as the signer. Doubt refuses.
 */
export function senderCheck(input: SenderCheckInput): SenderCheck {
  const { headers, verdicts } = input, expected = input.expected.toLowerCase();
  if (headers.length >= 200 || headers.some(header => !FIELD_NAME.test(header.key))) return refuse('MALFORMED_HEADERS');
  const count = (key: string) => headers.filter(header => header.key === key).length, ccs = count('cc'), replies = count('in-reply-to'), refs = count('references');
  if (count('from') !== 1 || count('date') !== 1 || count('message-id') !== 1 || count('to') > 1 || ccs > 1 || replies > 1 || refs > 1) return refuse('DUPLICATE_HEADERS');
  const domain = expected.split('@')[1] ?? '';
  if (!/^[^\s@]+@[^\s@]+$/.test(expected)) return refuse('FROM_MISMATCH');
  const from = headers.find(header => header.key === 'from')!.value;
  if (!literalFrom(from, expected) || (input.sesFrom && (input.sesFrom.length !== 1 || !literalFrom(input.sesFrom[0]!, expected)))) return refuse('FROM_MISMATCH');
  const signatures = headers.filter(header => header.key === 'dkim-signature').map(header => signatureTags(header.value)), aligned = signatures.filter(signature => signature.domain === domain && signature.headers !== null);
  const names = ['from', 'to', 'date', 'message-id', ...(replies ? ['in-reply-to'] : []), ...(refs ? ['references'] : [])];
  if (aligned.length) {
    if (verdicts.dkim !== 'PASS' || verdicts.dmarc === 'FAIL') return refuse('DKIM_FAILED');
    if (!aligned.every(signature => !signature.limited && names.every(name => signature.headers?.includes(name)))) return refuse('DKIM_COVERAGE');
    if (signatures.length === 1 || (input.amazon && amazonAttribution(headers, signatures, domain))) return { ok: true, mode: 'dkim' };
    return refuse('DKIM_UNATTRIBUTED');
  }
  if (!signatures.length || CONSUMER_DOMAINS.has(domain)) return refuse('DKIM_MISSING');
  const providers = signatures.filter(isProvider), provider = providers.length === 1 ? providers[0] : null;
  if (verdicts.spf === 'PASS' && domainOf(input.envelopeFrom) === domain && verdicts.dkim === 'PASS' && verdicts.dmarc !== 'FAIL'
    && provider && !provider.limited && names.every(name => provider.headers.includes(name))
    && (signatures.length === 1 || (input.amazon && amazonAttribution(headers, signatures, provider.domain)))) return { ok: true, mode: 'spf_fallback', signer: provider.domain };
  return refuse('SPF_FALLBACK_REFUSED');
}
/** Whether a message must be treated as automatic on top of the caller's checks: an Exchange rule loop header, or a calendar reply or counter proposal. */
export function relayAutomatic(headers: RelayHeader[], calendarMethods: string[]): boolean {
  return headers.some(header => header.key === 'x-ms-exchange-inbox-rules-loop') || calendarMethods.some(method => /^(reply|counter)$/i.test(method));
}