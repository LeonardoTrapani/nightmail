import type { MxReport } from '../db/mailbox.js';
import { productName } from '../brand.js';
import { log } from '../log.js';

// Known inbound mail hosts. Used only to name what currently receives a domain's mail.
const PROVIDERS: [RegExp, string][] = [
  [/(?:^|\.)(?:aspmx\.l\.google\.com|googlemail\.com|google\.com|smtp\.google\.com)$/, 'Google Workspace'],
  [/\.mail\.protection\.outlook\.com$/, 'Microsoft 365'],
  [/(?:^|\.)zoho(?:mail)?\.(?:com|eu|in|com\.au|jp|com\.cn)$/, 'Zoho Mail'],
  [/(?:^|\.)(?:protonmail\.ch|proton\.me)$/, 'Proton Mail'],
  [/(?:^|\.)messagingengine\.com$/, 'Fastmail'],
  [/(?:^|\.)mail\.icloud\.com$/, 'iCloud Mail'],
  [/(?:^|\.)mx\.cloudflare\.net$/, 'Cloudflare Email Routing'],
  [/(?:^|\.)mailgun\.org$/, 'Mailgun'],
  [/(?:^|\.)sendgrid\.net$/, 'SendGrid'],
  [/(?:^|\.)postmarkapp\.com$/, 'Postmark'],
  [/(?:^|\.)improvmx\.com$/, 'ImprovMX'],
  [/(?:^|\.)forwardemail\.net$/, 'Forward Email'],
  [/(?:^|\.)secureserver\.net$/, 'GoDaddy'],
  [/(?:^|\.)(?:privateemail\.com|registrar-servers\.com)$/, 'Namecheap'],
  [/(?:^|\.)mimecast\.com$/, 'Mimecast'],
  [/(?:^|\.)(?:pphosted\.com|ppe-hosted\.com)$/, 'Proofpoint'],
  [/(?:^|\.)barracudanetworks\.com$/, 'Barracuda'],
  [/(?:^|\.)yahoodns\.net$/, 'Yahoo'],
  [/(?:^|\.)migadu\.com$/, 'Migadu'],
  [/(?:^|\.)mxrouting\.net$/, 'MXroute'],
  [/^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/, 'Amazon SES'],
];

export const inboundHost = (region: string) => `inbound-smtp.${region}.amazonaws.com`;
/**
 * The one MX record a receiving host publishes. `mxHost` is its domain's claim's own MX hostname (domain_claims.mx_host),
 * set when the domain was added while NIGHTMAIL_RECEIVING_MX was on; null for every other domain, which points at Amazon
 * SES's inbound host in the host's region.
 */
export const expectedMx = (domain: string, region: string, mxHost: string | null): MxReport['expected'] => ({ type: 'MX', name: domain, value: mxHost ?? inboundHost(region), priority: 10 });
const provider = (host: string, mxHost: string | null) => host === mxHost ? productName : PROVIDERS.find(([pattern]) => pattern.test(host))?.[1] ?? null;
/** Whether a report found exactly one MX record, `host`: a domain moving off Amazon SES (checkMx transitionMxHost) now points at our own MX hostname alone. */
export const onlyMatchesHost = (report: MxReport, host: string) => report.state === 'active' && report.records.length === 1 && report.records[0]!.host === host;
/** Who a report's expected record names: Amazon SES, or the product (productName) for our own MX hostname. */
export const expectedProvider = (report: Pick<MxReport, 'expected'>) => PROVIDERS.find(([pattern]) => pattern.test(report.expected.value))?.[1] ?? productName;

type DohAnswer = { name: string; type: number; data: string };
// `signal` lets a caller share one time budget across several lookups; alone, each lookup gets 5 seconds.
async function resolve(name: string, type: 'MX' | 'CNAME' | 'NS', signal?: AbortSignal): Promise<{ status: number; answers: DohAnswer[] }> {
  const response = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' }, signal: signal ?? AbortSignal.timeout(5000) });
  if (!response.ok) { await response.body?.cancel(); throw new Error(`DNS_HTTP_${response.status}`); }
  const body = await response.json() as { Status?: number; TC?: boolean; Answer?: DohAnswer[] };
  return { status: body.TC ? -1 : body.Status ?? -1, answers: (body.Answer ?? []).filter(rr=>rr.name.toLowerCase().replace(/\.$/,'')===name) };
}

/** True when `name` has NS records of its own (a delegated zone), false when it has none, null when DNS failed. */
export async function delegatedZone(name: string, signal?: AbortSignal): Promise<boolean | null> {
  try {
    const ns = await resolve(name, 'NS', signal);
    return ns.status === 0 || ns.status === 3 ? ns.status === 0 && ns.answers.some(answer => answer.type === 2) : null;
  } catch { return null; }
}

/**
 * What the check of a host of a domain on our own MX hostname found that keeps its setup from being complete, counted
 * with no name: no record, a record that points elsewhere (or refuses mail, or a CNAME), or ours beside another record.
 * Only for the host a check settles on (observeReceiving, Check MX now), never for the candidates it probed on the way.
 */
const OWN_MX_REASONS: Partial<Record<MxReport['state'], string>> = { missing: 'mx_missing', null_mx: 'mx_wrong_target', cname: 'mx_wrong_target', conflict: 'mx_wrong_target', mixed: 'mx_extra' };
export function countOwnMxCheck(report: MxReport, mxHost: string | null) {
  const reason = mxHost ? OWN_MX_REASONS[report.state] : undefined;
  if (reason) log('info', { code: 'RECEIVING_MX_CHECK', reason });
}
/**
 * Reads public MX/CNAME records over DNS-over-HTTPS and classifies who receives the domain's mail. Read-only.
 * `transitionMxHost`: for a domain on Amazon SES (no `mxHost`) that may move to our own MX hostname, that hostname is
 * accepted beside or instead of SES's (active); the expected record stays SES's until the claim adopts it.
 */
export async function checkMx(domain: string, region: string, mxHost: string | null, signal?: AbortSignal, transitionMxHost: string | null = null): Promise<MxReport> {
  const expected = expectedMx(domain, region, mxHost), moving = mxHost ? null : transitionMxHost;
  const base = { expected, checkedAt: new Date().toISOString() };
  let mx: { status: number; answers: DohAnswer[] };
  try { mx = await resolve(domain, 'MX', signal); }
  catch { return { ...base, state: 'error', records: [], providers: [], message: 'DNS lookup failed. Retry the check.' }; }
  if (mx.status !== 0 && mx.status !== 3) return { ...base, state: 'error', records: [], providers: [], message: `DNS lookup returned status ${mx.status}. Retry the check.` };
  // DoH follows a CNAME at the name and reports it in the answer; an MX cannot coexist with it.
  const cname = mx.answers.find(answer => answer.type === 5);
  if (cname) {
    const target = cname.data.trim().replace(/\.$/, '').toLowerCase();
    return { ...base, state: 'cname', records: [], providers: [], target, message: `${domain} is a CNAME to ${target}, so it can’t also have an MX record (RFC 1034). Use a different subdomain for inbound mail.` };
  }
  const records = mx.answers.filter(answer => mx.status===0 && answer.type === 15).map(answer => {
    const [priority, host = ''] = answer.data.trim().split(/\s+/);
    const name = host.replace(/\.$/, '').toLowerCase();
    return { priority: Number(priority) || 0, host: name, provider: provider(name, mxHost ?? moving) };
  }).sort((a, b) => a.priority - b.priority);
  const providers = [...new Set(records.map(record => record.provider ?? record.host))];
  if (!records.length) return { ...base, state: 'missing', records, providers, message: `No MX record yet. Add ${expected.value} (priority ${expected.priority}) to start receiving.` };
  if (records.length === 1 && !records[0]!.host) return { ...base, state: 'null_mx', records, providers, message: `${domain} publishes a null MX, which tells senders it accepts no mail. Replace it with ${expected.value}.` };
  const ours = records.filter(record => record.host === expected.value || record.host === moving);
  // On our own hostname, setup is complete with the one record it asks for; more of ours still take the mail (live).
  if (ours.length === records.length && mxHost && records.length > 1) return { ...base, state: 'mixed', records, providers, message: `Keep one MX record, ${expected.value} (priority ${expected.priority}), and remove the other ${records.length - 1}.` };
  if (ours.length === records.length) return { ...base, state: 'active', records, providers, message: mxHost ? `MX matches ${expected.value}.`
    : records.every(record => record.host === moving) ? `MX points to ${moving}. Mail is being received.`
    : records.some(record => record.host === moving) ? `MX points to Amazon SES in this region and to ${moving}. Mail is being received.` : 'MX points to Amazon SES in this region. Mail is being received.' };
  const others = records.filter(record => record.host !== expected.value && record.host !== moving);
  if (ours.length) {
    // Senders try the lowest preference first: another host at the same or a lower value takes part of the mail; a higher one is a backup.
    const best = Math.min(...ours.map(record => record.priority));
    return { ...base, state: 'mixed', records, providers, ...(others.some(record => record.priority <= best) ? { split: true } : {}), message: mixedMessage(others, best) };
  }
  if (!mxHost && records.every(record => /^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/.test(record.host))) return { ...base, state: 'wrong_region', records, providers, message: `MX points to Amazon SES in another region. Change it to ${expected.value}.` };
  const split = records.length > 1;
  return { ...base, state: 'conflict', records, providers, ...(split ? { split } : {}), message: `${providers.join(', ')} currently receives mail for ${domain}${split ? ` through ${records.length} MX records` : ''}. Changing the MX record moves all of its mail to ${productName}; use a subdomain to keep the existing mailboxes.` };
}

/**
 * One sentence naming only the providers that decide where mail goes first: those ahead of Amazon SES (a staged move),
 * else those tied with its best priority (split), else all of them (every one is behind: the backup).
 */
function mixedMessage(others: MxReport['records'], best: number) {
  const names = (records: MxReport['records']) => [...new Set(records.map(record => record.provider ?? record.host))];
  const ahead = names(others.filter(record => record.priority < best)), tied = names(others.filter(record => record.priority === best));
  if (ahead.length) return `Mail goes to ${ahead.join(', ')} first. Remove ${ahead.length > 1 ? 'their' : 'its'} MX records to finish the move.`;
  if (tied.length) return `Mail is split with ${tied.join(', ')}.`;
  const behind = names(others);
  return behind.length > 1 ? `${behind.join(', ')} are the backups.` : `${behind[0]} is the backup.`;
}

export const mxBlocksEnable = (report: MxReport) => ['conflict', 'mixed', 'wrong_region', 'null_mx', 'cname'].includes(report.state);
