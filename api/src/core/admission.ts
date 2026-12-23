import { legacySlugs, productSlug } from '../brand.js';
import { log } from '../log.js';
import { SECURITY_HEADERS } from './security-headers.js';

// Everything needed to admit a request before choosing the origin or loading the local API.
/** A random ID: the prefix, `_` and 32 hex characters (a UUIDv4, 122 random bits). Anything that must be unguessable uses this. */
export function id(prefix: string) { return `${prefix}_${crypto.randomUUID().replaceAll('-', '')}`; }
export async function digest(value: string) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), n => n.toString(16).padStart(2, '0')).join('');
}
export function applySecurityHeaders(headers: Headers): Headers {
  // Route-specific policies (notably OAuth form redirects) take precedence.
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) if (!headers.has(name)) headers.set(name, value);
  return headers;
}
export function secureResponse(response: Response): Response {
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers: applySecurityHeaders(new Headers(response.headers)) });
}
// Keep recognizing old session cookies during migration.
const sessionCookie = new RegExp(String.raw`(?:^|;\s*)(?:__Host-)?(?:${productSlug}|${legacySlugs[0]})\.session_token(?:\.\d+)?=[^;\s]`);
export function hasSessionCookie(headers: Headers): boolean {
  const cookie = headers.get('cookie');
  return Boolean(cookie && sessionCookie.test(cookie));
}
/** The routes Amazon SNS posts signed notifications to: SES feedback, connected accounts' stack requests and inbound MX health. */
export const snsIngress = (path: string) => path === '/v1/events/ses' || path === '/v1/events/cloudformation' || path === '/v1/events/mx';
export function publicFailureBucket(path: string, status: number, headers?: Headers): 'auth' | 'unsubscribe' | null {
  // SNS callers share egress addresses; reject untrusted topics/signatures without charging that pool.
  if (status < 400 || status >= 500 || snsIngress(path)) return null;
  if (/^\/unsubscribe(?:\/|$)/.test(path) || /^\/v1\/forwarding\//.test(path)) return 'unsubscribe';
  if (status !== 401 || !/^\/v1(?:\/|$)/.test(path)) return null;
  return headers && !headers.has('authorization') && !hasSessionCookie(headers) ? null : 'auth';
}
export function admissionPeer(address: string): string {
  if (!address.includes(':')) return address;
  try {
    const canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1);
    const mapped = /^::ffff:([\da-f]+):([\da-f]+)$/.exec(canonical);
    if (mapped) return mapped.slice(1).flatMap(v => [parseInt(v,16) >>> 8, parseInt(v,16) & 255]).join('.');
    const [left, right] = canonical.split('::');
    const a = left ? left.split(':') : [], b = right ? right.split(':') : [];
    return [...a, ...Array(8-a.length-b.length).fill('0'), ...b].slice(0,4).join(':') + '::';
  } catch { return 'unknown'; }
}
// Cloudflare gives every cross-zone Worker subrequest the same client address and names the calling
// zone in CF-Worker, so callers on Workers (OpenCode Console among them) would otherwise share one
// admission bucket and one failure budget with every other Worker on the Internet. Only that egress
// address may choose a bucket this way; any other client keeps its own address.
const WORKER_EGRESS = admissionPeer('2a06:98c0:3600::103');
export function admissionKey(address: string, worker: string | null) {
  const zone = worker?.trim().toLowerCase();
  return address === WORKER_EGRESS && zone && /^[a-z0-9.-]{1,253}$/.test(zone) ? `worker:${zone}` : address;
}

// Identity entry has a request budget; authenticated API routes have a failure
// budget. Check completed failures before dispatch, never charge concurrency.
const failureCounts = new Map<string, number>();
let failureMinute = 0;
export function allowMalformedSns(peer: string) {
  const minute=Math.floor(Date.now()/60000);
  if(minute!==failureMinute){failureCounts.clear(); failureMinute=minute;}
  const key=`malformed-sns:${peer}`, count=failureCounts.get(key)??0;
  if(count>=40 || (!count && failureCounts.size>=4096)) return false;
  failureCounts.set(key,count+1); return true;
}
export async function guardPublicRequest(path: string, headers: Headers, peer: string, work: () => Promise<Response>) {
  const entry = /^\/(?:api\/auth|\.well-known)(?:\/|$)/.test(path) || path==='/mcp/login' || path==='/mcp/consent';
  const lane = entry ? 'identity-entry' : publicFailureBucket(path, 401, headers);
  if (!lane) return work();
  const minute = Math.floor(Date.now()/60000);
  if (minute !== failureMinute) { failureCounts.clear(); failureMinute = minute; }
  const key = `${lane}:${peer}`;
  // At capacity, rely on edge admission for unknown peers. Never share either
  // a penalty or an in-flight reservation between unrelated credentials.
  if (!failureCounts.has(key) && failureCounts.size >= 4096) return entry ? publicFailureDenied() : work();
  const count = failureCounts.get(key) ?? 0;
  if (count >= 40) return publicFailureDenied();
  if(entry) failureCounts.set(key,count+1);
  const response=await work();
  if(!entry && minute===failureMinute && publicFailureBucket(path,response.status,headers) && (failureCounts.has(key) || failureCounts.size<4096)) {
    failureCounts.set(key,Math.min(40,(failureCounts.get(key)??0)+1));
  }
  return response;
}
/** The admission guard's 429. `detail` (which limiter, and on Node which counters) goes on its log line; a caller that counts its refusals
 * instead passes `logged` false (src/protocol/admission.ts laneAdmission). */
export function admissionDenied(detail: { limiter: string, map?: string } | null = null, logged = true): Response {
  const requestId = id('req');
  if (logged) log('warn', { requestId, code: 'ADMISSION_RATE_LIMITED', operation: 'admission', ...detail });
  return secureResponse(Response.json({ error: { code: 'ADMISSION_RATE_LIMITED', message: 'Too many requests from this connection. Retry after one minute.', requestId, retryable: true } }, { status: 429, headers: { 'x-request-id': requestId, 'retry-after': '60', 'cache-control': 'no-store' } }));
}
export function publicFailureDenied(): Response {
  const requestId = id('req');
  log('warn', { requestId, code: 'PUBLIC_RATE_LIMITED', operation: 'public-failure' });
  return secureResponse(Response.json({ error: { code: 'PUBLIC_RATE_LIMITED', message: 'Too many failed public requests from this connection. Retry after one minute.', requestId, retryable: true } }, { status: 429, headers: { 'x-request-id': requestId, 'retry-after': '60', 'cache-control': 'no-store' } }));
}
