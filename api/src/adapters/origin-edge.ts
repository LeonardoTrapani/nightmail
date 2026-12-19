import { runtimeLine } from '../protocol/admission.js';
import { digest, id, secureResponse } from '../core/admission.js';
import { log } from '../log.js';
import { apiKeyBearer, clientIpHeader, clientNetworkHeader, legacyClientIpHeaders, requestHeaderNames, setting } from '../brand.js';

export function clientHeaders(request: Request, address: string) {
  const headers = new Headers(request.headers);
  for (const name of legacyClientIpHeaders) headers.delete(name);
  headers.set(clientIpHeader, address);
  // The network Cloudflare resolved the client to, never a value the request carried.
  headers.delete(clientNetworkHeader);
  const cf = (request as Request & { cf?: { asn?: unknown; country?: string } }).cf;
  // Use the same fields as requestNetwork. Non-country codes (e.g. T1) are not a country.
  const asn = typeof cf?.asn === 'number' && /^\d{1,10}$/.test(String(cf.asn)) ? `AS${cf.asn}` : '';
  const country = typeof cf?.country === 'string' && /^[A-Z]{2}$/.test(cf.country) ? cf.country : '';
  if (asn || country) headers.set(clientNetworkHeader, `${asn};${country}`);
  return headers;
}

function stripOriginHeaders(responseHeaders: Headers) {
  responseHeaders.delete('x-nightmail-origin-token');
  responseHeaders.delete('x-nightmail-front-token');
  responseHeaders.delete('x-nightmail-not-forwarded');
  responseHeaders.delete('x-nightmail-origin-unowned');
  responseHeaders.delete('x-nightmail-origin-live');
  responseHeaders.delete(clientIpHeader);
  responseHeaders.delete(clientNetworkHeader);
}

export function workerResponse(response: Response, admissionMs: number, runtimeMs: number, routed: boolean, feedbackIngress = false) {
  const result = secureResponse(response);
  const { headers, status } = result;
  if (routed) stripOriginHeaders(headers);
  if (headers.get('server-timing')) headers.append('server-timing', `admission;dur=${admissionMs.toFixed(1)}, runtime;dur=${runtimeMs.toFixed(1)}`);
  if (runtimeLine(headers, status, feedbackIngress)) log('info', {
    requestId: headers.get('x-request-id'), operation: 'worker-runtime', status,
    admissionMs: Number(admissionMs.toFixed(1)), runtimeMs: Number(runtimeMs.toFixed(1)),
  });
  return result;
}

type OriginService = Pick<Fetcher, 'fetch'>;
type OriginRead = { service: OriginService; request: Request };

const defaultSampleRate = 0.01;

let sampleRateOverride: { origin: string; rate: number; expiresAt: number } | undefined;
/** Updates the isolate-local cached `origin.read_sample_rate` override populated by loadRuntimeOverrides. */
export function setOriginSampleRateOverride(origin: string, rate: number | undefined, expiresAt = 0) {
  if (rate === undefined || !Number.isFinite(rate) || rate < 0 || rate > 1 || Date.now() >= expiresAt) {
    if (!origin || sampleRateOverride?.origin === origin) sampleRateOverride = undefined;
    return;
  }
  sampleRateOverride = { origin, rate, expiresAt };
}

function originSampleRate(env: object): number {
  const origin = 'PUBLIC_URL' in env && typeof env.PUBLIC_URL === 'string' ? env.PUBLIC_URL : '';
  if (sampleRateOverride && sampleRateOverride.origin === origin && Date.now() < sampleRateOverride.expiresAt) return sampleRateOverride.rate;
  const raw = setting(env, 'ORIGIN_SAMPLE_RATE');
  if (raw === undefined) return defaultSampleRate;
  if (!raw || raw.trim() !== raw) return 0;
  const rate = Number(raw);
  return Number.isFinite(rate) && rate >= 0 && rate <= 1 ? rate : 0;
}

// The reads the dedicated read slot answers (NIGHTMAIL_ORIGIN_MODE=reads): getEmail plus every route
// gateway/api/src/reads/mod.rs marks reads_slot_eligible. The slot refuses any other path or query with
// a 403 the edge can't tell from a failure, so each entry accepts a subset of what its match_route arm
// does. Parameters it has to decode (signed cursors, dates, comma lists) stay with the ordinary API.
const segment = '[A-Za-z0-9_-]';
const slotPath = (template: string) => new RegExp(`^${template
  .replace(/\{id(\d*)\}/g, (_, max: string) => `${segment}{1,${max || 120}}`)
  .replace('{key}', '[a-z0-9][a-z0-9-]{0,62}')
  .replace('{version}', '(?:0|[1-9][0-9]{0,8})')}$`);
const plain = (max: number) => new RegExp(`^${segment}{1,${max}}$`);
const choice = (...values: string[]) => new RegExp(`^(?:${values.join('|')})$`);
const limit = /^(?:[1-9][0-9]?|100)$/, flag = choice('true', 'false'), id120 = plain(120), id200 = plain(200);
const stream = choice('transactional', 'marketing');
const emailStatuses = ['queued', 'attempting', 'accepted', 'sent', 'delivered', 'bounced', 'complained', 'rejected',
  'rendering_failed', 'delayed', 'suppressed', 'canceled', 'acceptance_unknown', 'simulated', 'scheduled'];
const idPage = { cursor: id200, limit };
const members = { ...idPage, consent: choice('unknown', 'subscribed', 'unsubscribed'), suppressed: flag, risky: /^true$/ };
type SlotQuery = Readonly<Record<string, RegExp>>;
type SlotRead<Path> = readonly [path: Path, query?: SlotQuery, refine?: (params: Map<string, string>) => boolean];
const slotReads = ([
  // getEmail (the only read this edge forwarded before) keeps its canonical ID.
  ['/v1/emails/email_[a-z0-9]{32}'],
  // R1
  ['/v1/emails', { limit, campaignId: id120, status: choice(...emailStatuses), kind: stream }],
  ['/v1/emails/{id}/events', { limit }],
  ['/v1/settings/workspace'],
  ['/v1/agent-tokens', { ...idPage, includeInactive: flag }],
  ['/v1/webhooks/{id}/deliveries', { limit }],
  ['/v1/webhooks/{id}/deliveries/{id}'],
  ['/v1/contacts', members],
  ['/v1/contacts/{id}'],
  ['/v1/contacts/{id}/consent', idPage],
  ['/v1/lists', { ...idPage, counts: flag }],
  ['/v1/lists/{id}'],
  ['/v1/topics', { ...idPage, archived: flag, counts: /^false$/ }],
  ['/v1/segments', idPage],
  ['/v1/segments/{id}'],
  ['/v1/template-assets/{id}'],
  ['/v1/campaigns/{id}/state'],
  // R2
  ['/v1/billing/usage', { granularity: choice('hour', 'day', 'month'), meter: choice('send', 'receive', 'omen', 'decision', 'storage', 'byo_send', 'byo_receive') }],
  ['/v1/billing/ledger', { cursor: /^[0-9]{1,18}$/, limit }],
  ['/v1/billing/payments', { limit }],
  ['/v1/billing/payments/{id100}'],
  ['/v1/usage'],
  ['/v1/activity'],
  ['/v1/workspaces/current/invitations'],
  ['/v1/workspaces/current/members'],
  ['/v1/app-passwords'],
  ['/v1/regions'],
  ['/v1/me'],
  ['/v1/campaign-content-guide'],
  ['/v1/templates', { limit, archived: flag, publishedOnly: flag }],
  ['/v1/templates/{id}'],
  ['/v1/newsletters', { limit }],
  ['/v1/contact-imports', idPage],
  ['/v1/lists/{id}/members', members],
  ['/v1/metrics', { stream, granularity: choice('day', 'hour', '10m') }],
  ['/v1/logs', { limit, direction: choice('all', 'sent', 'received'), status: choice(...emailStatuses, 'received', 'spam'), kind: stream, campaignId: id120, counts: /^false$/ },
    // LogQuery's refinements: the slot refuses the combinations TypeScript answers with a 422.
    params => {
      const direction = params.get('direction'), status = params.get('status'), received = status === 'received' || status === 'spam';
      const sending = params.has('kind') || params.has('campaignId');
      return !(direction === 'received' && ((status && !received) || sending)) && !(received && (direction === 'sent' || sending));
    }],
  // R3
  ['/v1/inbound/policy'],
  ['/v1/inbound/webhooks/{id}/deliveries', { limit }],
  ['/v1/inbound/domains'],
  ['/v1/inbound/domains/{id}'],
  ['/v1/inbound/domains/{id}/hosts'],
  ['/v1/inbound/domains/{id}/subdomains', { status: choice('active', 'disabled', 'all'), cursor: /^[A-Za-z0-9._-]{1,200}$/, limit }],
  ['/v1/inbound/domains/{id}/subdomains/{id}'],
  ['/v1/inbound/addresses', { domain: /^[A-Za-z0-9.-]{1,200}$/, origin: choice('api', 'auto'), kind: choice('address', 'inbox'), permanent: /^true$/, cursor: id200, limit }],
  ['/v1/inbound/addresses/{id}'],
  ['/v1/inboxes', { type: choice('ephemeral', 'sandbox', 'persistent'), status: choice('active', 'expired', 'deleting'), cursor: id120, limit }],
  ['/v1/inboxes/{id}'],
  ['/v1/inboxes/{id}/folders'],
  ['/v1/inboxes/{id}/changes', { since: /^(?:0|[1-9][0-9]{0,17})$/ }, params => params.has('since')],
  ['/v1/inbound/threads', { addressId: id120, view: choice('all', 'inbox', 'archive', 'starred', 'trash', 'spam'), limit }],
  ['/v1/inbound/messages', { addressId: id120, includeDelivery: flag, region: plain(40), threadId: id120, direction: choice('inbound', 'outbound'), limit }],
  ['/v1/routing', { format: /^config$/ }],
  ['/v1/routing/routes', { limit }],
  ['/v1/routing/routes/{id128}'],
  ['/v1/routing/audit', { resource: plain(128), limit }],
  ['/v1/routing/versions', { cursor: /^(?:0|[1-9][0-9]{0,8})$/, limit }],
  ['/v1/routing/versions/{version}', { cursor: /^(?:0|[1-9][0-9]{0,4})$/, limit }],
  ['/v1/rules', { version: /^[1-9][0-9]{0,8}$/ }],
  ['/v1/rules/scripts/{key}'],
  ['/v1/rules/history', { cursor: /^[1-9][0-9]{0,8}$/, limit }],
  ['/v1/rules/recipes'],
  ['/v1/rules/templates'],
  ['/v1/rules/typings'],
  // R4
  ['/v1/domains', { cursor: id200, limit: /^(?:[1-9]|10)$/, refresh: flag }],
  ['/v1/domains/{id}'],
  ['/v1/campaigns', { limit, archived: flag, state: choice('draft', 'preparing', 'scheduled', 'sending', 'paused', 'done', 'failed', 'canceled'), newsletter: flag }],
  ['/v1/contact-imports/{id}'],
  // Long polls (wait above 0) stay with the ordinary API.
  ['/v1/inbound/events', { wait: /^0$/, after: /^(?:0|[1-9][0-9]{0,14})$/, limit, addressId: id120 }],
  ['/v1/sender-score'],
  ['/v1/public/stats'],
] satisfies SlotRead<string>[]).map(([path, query, refine]): SlotRead<RegExp> => [slotPath(path), query, refine]);

/** Whether the read slot answers this exact path and query rather than refusing it. */
function slotRead(pathname: string, search: string) {
  const read = slotReads.find(([path]) => path.test(pathname));
  if (!read) return false;
  const [, query = {}, refine] = read;
  const params = new Map<string, string>();
  for (const part of search ? search.slice(1).split('&') : []) {
    const at = part.indexOf('='), name = part.slice(0, at), value = part.slice(at + 1);
    if (at < 0 || !Object.hasOwn(query, name) || params.has(name) || !query[name]!.test(value)) return false;
    params.set(name, value);
  }
  return !refine || refine(params);
}

// A conditional request may expect a 304 the read slot never sends.
const conditional = ['if-none-match', 'if-modified-since', 'if-match', 'if-unmodified-since', 'if-range'];

// Only canonical API-key reads the read slot answers. Leave cookies, cross-environment requests,
// conditional requests, WebSockets and other credentials to the ordinary API with their original headers.
export function originRequest(env: object, request: Request, url: URL, headers: Headers): OriginRead | undefined {
  if (setting(env, 'ORIGIN_TRAFFIC') !== 'canary' || request.method !== 'GET' || request.body ||
      !('PUBLIC_URL' in env) || url.origin !== env.PUBLIC_URL || url.protocol !== 'https:' ||
      !slotRead(url.pathname, url.search) || headers.has('cookie') || headers.has('upgrade') ||
      conditional.some(name => headers.has(name)) || requestHeaderNames('environment').some(name => headers.has(name))) return;
  const bearer = headers.get('authorization')?.match(/^Bearer (.+)$/i);
  if (!bearer?.[1] || !apiKeyBearer.test(bearer[1])) return;
  const rate = originSampleRate(env);
  if (rate === 0 || (rate < 1 && Math.random() >= rate)) return;

  const service = (env as { NIGHTMAIL_ORIGIN_VPC?: OriginService }).NIGHTMAIL_ORIGIN_VPC;
  const target = setting(env, 'ORIGIN_URL');
  const token = setting(env, 'ORIGIN_TOKEN');
  if (typeof service?.fetch !== 'function' || !target || !/^http:\/\/127\.0\.0\.1:(8789|8889)$/.test(target) ||
      !token || !/^[a-f0-9]{64}$/.test(token)) throw new Error('Invalid Nightmail origin configuration');
  const ip = request.headers.get('CF-Connecting-IP');
  if (!ip) {
    log('warn', { code: 'ORIGIN_READ_FALLBACK', reason: 'missing_client_ip' });
    return;
  }
  // Keep caller-supplied routing headers out of the private hop. Unrelated client
  // metadata can also exceed the gate's HTTP/1 header limit.
  const outgoing = new Headers({ authorization: bearer[0] });
  const network = headers.get(clientNetworkHeader);
  if (network) outgoing.set(clientNetworkHeader, network);
  outgoing.set(clientIpHeader, ip);
  outgoing.set('x-nightmail-origin-token', token);
  outgoing.set('x-nightmail-origin-live', 'ENABLE_LIVE_SES' in env && env.ENABLE_LIVE_SES === 'true' ? 'true' : 'false');
  return { service, request: new Request(target + url.pathname + url.search, {
    headers: outgoing, redirect: 'manual', signal: request.signal, cache: 'no-store',
  }) };
}

// A tunnel exception can mean the read spent its budget and only the response was lost.
// Share a short negative hint with other isolates in this colo. Cache access is best effort;
// the slot's independent readiness gate handles even the first wave and other colos.
const cooldown = 10_000;
let unavailable: { origin: string; until: number } | undefined;

async function readCircuit(origin: string, env: object) {
  const open = () => unavailable?.origin === origin && Date.now() < unavailable.until;
  if (open()) return;
  const cache = (globalThis as { caches?: { default?: Cache } }).caches?.default;
  const key = cache && 'PUBLIC_URL' in env && typeof env.PUBLIC_URL === 'string'
    ? new Request(new URL(`/__cache/origin/${await digest(origin)}`, env.PUBLIC_URL)) : undefined;
  if (cache && key) {
    const hint = await cache.match(key).catch(() => undefined);
    const until = Number(hint?.headers.get('x-nightmail-down-until'));
    if (until > Date.now() && until <= Date.now() + cooldown) {
      unavailable = { origin, until };
      return;
    }
    if (open()) return;
  }
  return async () => {
    const until = Date.now() + cooldown;
    unavailable = { origin, until };
    if (cache && key) await cache.put(key, new Response(null, { headers: {
      'cache-control': `max-age=${cooldown / 1000}`, 'x-nightmail-down-until': String(until),
    } })).catch(() => {});
  };
}

async function fetchOrigin({ request, service }: OriginRead, env: object): Promise<Response | undefined> {
  const trip = await readCircuit(new URL(request.url).origin, env);
  if (!trip) return;
  const signal = AbortSignal.any([request.signal, AbortSignal.timeout(5000)]);
  let response: Response;
  try {
    // Only the private binding can carry the proof to the loopback listener.
    response = await service.fetch(request, { signal });
  } catch (error) {
    if (!request.signal.aborted) await trip();
    throw error;
  }
  // A private handoff is the only empty response that authorizes an immediate local read.
  const { status, headers } = response;
  const requestId = headers.get('x-request-id');
  if (status === 204 && requestId === null && headers.get('x-nightmail-origin-unowned') === '1') return;

  // Every routed API read returns JSON with a Nightmail request ID, even on refusal.
  // A tunnel error page or empty acknowledgement is not an API result. Keep the body streaming.
  if ((status === 200 || status >= 400) && response.body && /^req_[0-9a-f]{32}$/.test(requestId ?? '') &&
      /^application\/json(?:\s*;|$)/i.test(headers.get('content-type') ?? '')) return response;

  // Only the gate can prove that the read never reached the backend. Every other failure
  // may already have charged the read, so never replay this request.
  void response.body?.cancel().catch(() => {});
  await trip();
  if (status === 503 && requestId === null && headers.get('x-nightmail-not-forwarded') === '1') return;
  throw new Error('Unexpected origin response');
}

export async function originOrLocal(origin: OriginRead, env: object, runtimeStarted: number, local: () => Promise<Response>) {
  const duration = () => Math.round(performance.now() - runtimeStarted);
  let answer: Response | undefined;
  try { answer = await fetchOrigin(origin, env); }
  catch {
    const requestId = id('req');
    const code = 'ORIGIN_UNAVAILABLE';
    log('error', { code, requestId, status: 503, method: 'GET', durationMs: duration() });
    const message = 'The API is briefly unavailable. Retry the request.';
    return Response.json({ error: { code, message, requestId, retryable: true } },
      { status: 503, headers: { 'x-request-id': requestId, 'cache-control': 'no-store' } });
  }
  if (!answer) {
    log('warn', { code: 'ORIGIN_READ_FALLBACK', durationMs: duration() });
    return local();
  }
  log(answer.ok ? 'info' : 'warn', { code: 'ORIGIN_RESPONSE', requestId: answer.headers.get('x-request-id'),
    status: answer.status, method: 'GET', durationMs: duration() });
  return answer;
}
