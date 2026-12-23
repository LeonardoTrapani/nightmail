import { runtimeLine } from '../protocol/admission.js';
import { digest, id, secureResponse } from '../core/admission.js';
import { log } from '../log.js';
import { routeTemplate } from '../analytics-events.js';
import { apiKeyBearer, clientIpHeader, clientNetworkHeader, legacyClientIpHeaders, requestHeaderNames, setting } from '../brand.js';

const dispatchWakeHeader = 'x-nightmail-dispatch-wake';
const jobWakeHeader = 'x-nightmail-job-wake';
const shadowSendHeader = 'x-nightmail-shadow-send';
const tsDigestPrefix = 'x-nightmail-ts-';
// Private hop headers shared with gateway/api/src/origin.rs (stripped on inbound requests and outbound responses).
const privateOriginHeaders = [
  'x-nightmail-origin-token',
  'x-nightmail-front-token',
  'x-nightmail-not-forwarded',
  'x-nightmail-origin-unowned',
  'x-nightmail-origin-live',
  'x-nightmail-key-hash',
  shadowSendHeader,
  `${tsDigestPrefix}status`,
  `${tsDigestPrefix}code`,
  `${tsDigestPrefix}screen`,
  `${tsDigestPrefix}hash`,
  dispatchWakeHeader,
  jobWakeHeader,
] as const;

function stripPrivateHeaders(headers: Headers) {
  for (const name of privateOriginHeaders) headers.delete(name);
  const tsHeaders: string[] = [];
  for (const name of headers.keys()) if (name.startsWith(tsDigestPrefix)) tsHeaders.push(name);
  for (const name of tsHeaders) headers.delete(name);
}

function hasOriginHeader(headers: Headers): boolean {
  if (headers.has(clientIpHeader) || headers.has(clientNetworkHeader)) return true;
  for (const name of privateOriginHeaders) if (headers.has(name)) return true;
  for (const name of headers.keys()) if (name.startsWith(tsDigestPrefix)) return true;
  return false;
}

export function clientHeaders(request: Request, address: string) {
  const headers = new Headers(request.headers);
  stripPrivateHeaders(headers);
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
  stripPrivateHeaders(responseHeaders);
  responseHeaders.delete(clientIpHeader);
  responseHeaders.delete(clientNetworkHeader);
}

function withoutOriginHeaders(response: Response): Response {
  if (!hasOriginHeader(response.headers)) return response;
  const headers = new Headers(response.headers);
  stripOriginHeaders(headers);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export function workerResponse(response: Response, admissionMs: number, runtimeMs: number, _routed: boolean, feedbackIngress = false) {
  const result = secureResponse(response);
  const { headers, status } = result;
  // Strip unconditionally so wake, shadow, digest, and origin-hop headers can never leak publicly.
  stripOriginHeaders(headers);
  if (headers.get('server-timing')) headers.append('server-timing', `admission;dur=${admissionMs.toFixed(1)}, runtime;dur=${runtimeMs.toFixed(1)}`);
  if (runtimeLine(headers, status, feedbackIngress)) log('info', {
    requestId: headers.get('x-request-id'), operation: 'worker-runtime', status,
    admissionMs: Number(admissionMs.toFixed(1)), runtimeMs: Number(runtimeMs.toFixed(1)),
  });
  return result;
}

type OriginService = Pick<Fetcher, 'fetch'>;
type OriginMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type OriginSendsMode = 'off' | 'shadow' | 'on';
export type OriginDispatchWake = {
  accountId: string;
  region: string;
  count: number;
  priority: boolean;
};
export type OriginWake = {
  requestId: string | null;
  dispatch: OriginDispatchWake[];
  jobs: number;
};
export type OriginHooks = {
  onWake?: (wake: OriginWake) => void | Promise<void>;
  waitUntil?: (promise: Promise<unknown>) => void;
};
type OriginForward = {
  service: OriginService;
  target: string;
  method: OriginMethod;
  headers: Headers;
  // Present only on no-upstream hops (reads and owned modes); fetchOrigin hashes it into x-nightmail-key-hash.
  bearerKey?: string;
  expectedLength: number;
  source: Request;
  timeoutMs: number;
  shadow?: boolean;
  previewImage?: boolean;
};

const defaultSampleRate = 0.01;
const maxPathLength = 512;
const maxSearchLength = 2048;
const maxBodyBytes = 65_536; // Matches gateway/api/src/writes/mod.rs MAX_BODY.
const maxShadowResponseBytes = 131_072;
// Matches api/src/core/idempotency.ts validIdempotencyKey and gateway/api/src/writes/mod.rs (1-200 visible ASCII).
const validIdempotencyKey = /^[\x21-\x7e]{1,200}$/;
const maxUserAgentLength = 512;
const readTimeoutMs = 5_000;
const previewTimeoutMs = 20_000; // Above Rust's 10s CDP RENDER_TIMEOUT plus inline-image S3 I/O.
const writeTimeoutMs = 8_000; // Above Rust's 5s WRITE_LOCK_TIMEOUT so lock failures return JSON.
const sendTimeoutMs = 20_000; // Above Rust's 15s STATEMENT_DEADLINE (14s statement_timeout) so send refusals return JSON.
const wakeSegment = /^[a-z0-9-]{1,40}$/; // Matches gateway/api/src/sends/hosted_direct.rs wake().
const positiveInt = /^[1-9]\d{0,9}$/;
const plainErrorCode = /^[A-Z0-9_]{1,64}$/; // Matches gateway/api/src/sends/hosted_direct.rs plain_code().
const maxDispatchWakes = 64;
const maxJobWake = 10_000;

// NIGHTMAIL_ORIGIN_SENDS=off|shadow|on (default off; invalid values fail closed to off).
// shadow and on must only target origin slots running R8a+ binaries. shadow is also limited to
// NIGHTMAIL_ORIGIN_MODE=owned (no Node upstream) so a pre-R8a active reverse-proxy slot cannot
// forward a tagged shadow copy to Node as a second live send.
function originSendsMode(env: object): OriginSendsMode {
  const raw = setting(env, 'ORIGIN_SENDS');
  return raw === 'shadow' || raw === 'on' ? raw : 'off';
}

function parseDispatchWake(raw: string | null): OriginDispatchWake[] {
  if (!raw) return [];
  const merged = new Map<string, OriginDispatchWake>();
  for (const part of raw.split(',', maxDispatchWakes)) {
    const fields = part.trim().split(':');
    if (fields.length !== 4) continue;
    const [accountId, region, rawCount, rawPriority] = fields as [string, string, string, string];
    if (!wakeSegment.test(accountId) || !wakeSegment.test(region) || !positiveInt.test(rawCount) || (rawPriority !== '0' && rawPriority !== '1')) continue;
    const count = Number(rawCount);
    const priority = rawPriority === '1';
    const key = `${accountId}:${region}`;
    const existing = merged.get(key);
    if (existing) {
      existing.count += count;
      existing.priority = existing.priority || priority;
    } else {
      merged.set(key, { accountId, region, count, priority });
    }
  }
  return [...merged.values()];
}

function parseJobWake(raw: string | null): number {
  const trimmed = raw?.trim() ?? '';
  return positiveInt.test(trimmed) ? Math.min(Number(trimmed), maxJobWake) : 0;
}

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
// gateway/api/src/reads/mod.rs marks reads_slot_eligible. The slot refuses any other path, query, or
// non-GET method with a 403 carrying no x-request-id, which the edge cannot distinguish from an origin
// failure, so each entry accepts a subset of what its match_route arm does. Parameters it has to decode
// (signed cursors, dates, comma lists) stay with the ordinary API.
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

const allowedMethods = new Set<string>(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const directSendPaths = new Set(['/v1/emails/send', '/v1/emails/batch']);
// Matches the 6 R8b extended hosted-send POST routes in gateway/api/src/sends/mod.rs.
const extendedSendPattern = /^\/v1\/(?:campaigns\/[^/]+\/(?:send|schedule|test)|endpoints\/[^/]+\/verification|inbound\/threads(?:\/[^/]+\/reply)?)$/;
const previewImagePattern = /^\/v1\/(?:templates|campaigns)\/[^/]+\/preview-image$/;
const excludedPostPaths = new Set(['/v1/emails', '/v1/attachments', '/v1/attachments/upload']);
// WebSocket, attachment download, redirect (303/307), and binary endpoints. With redirect:'manual' and the
// JSON-or-204 check in fetchOrigin, forwarding a 3xx or non-JSON 2xx would return 503 and trip the circuit.
// GET /v1/{campaigns,templates}/{id}/preview-image is allowed in owned mode and validated in fetchOrigin.
const excludedPattern = /^\/v1\/(?:campaigns\/[^/]+\/room|attachments\/[^/]+\/content|inbound\/messages\/[^/]+\/(?:raw|attachments\/[^/]+|parts\/[^/]+)|domains\/[^/]+\/dns-setup\/return\/[^/]+|objects\/[^/]+|ui-notes\/screenshots\/[^/]+)$/;
const unsafePath = /\.\.|%2[ef]|%5c|%00|[\\\0]/i;
// A conditional request may expect a 304/412 the origin never sends.
const conditional = ['if-none-match', 'if-modified-since', 'if-match', 'if-unmodified-since', 'if-range'];

function rawPathname(rawUrl: string): string {
  const scheme = rawUrl.indexOf('://');
  if (scheme < 0) return '';
  const start = rawUrl.indexOf('/', scheme + 3);
  if (start < 0) return '';
  const rest = rawUrl.slice(start);
  const end = rest.search(/[?#]/);
  return end < 0 ? rest : rest.slice(0, end);
}

// Paths kept directly on the Worker in owned and active modes: hosted sends unless enabled by
// NIGHTMAIL_ORIGIN_SENDS (R8a direct/batch support shadow in owned mode or on; R8b extended routes require on),
// streaming/long-poll, WebSocket, SNS ingress, attachment endpoints, and 3xx/non-JSON responses (except
// GET preview-image in owned mode). Other /v1/ requests go to Rust, which answers owned ones natively and emits
// 204 x-nightmail-origin-unowned: 1 in owned/reads modes (no upstream) or proxies to Node in active mode.
function excludedPath(method: OriginMethod, path: string, mode: 'owned' | 'active', sends: OriginSendsMode): boolean {
  if (method === 'POST') {
    if (excludedPostPaths.has(path)) return true;
    if (directSendPaths.has(path)) return sends === 'off' || (sends === 'shadow' && mode !== 'owned');
    if (extendedSendPattern.test(path)) return sends !== 'on';
  }
  if (previewImagePattern.test(path)) return method !== 'GET' || mode !== 'owned';
  return path === '/v1/inbound/events' || path.startsWith('/v1/events/') || excludedPattern.test(path);
}

// Defaults to reads mode (matching infra/origin/compose.yaml NIGHTMAIL_ORIGIN_MODE=reads): only the 70
// reads-slot GETs are forwarded (authenticated with x-nightmail-key-hash, never raw Authorization) and
// writes stay off. NIGHTMAIL_ORIGIN_MODE=owned targets a no-upstream Rust origin answering both reads and
// small JSON or bodiless writes (also authenticated with x-nightmail-key-hash, never raw Authorization,
// with unowned requests returning 204 x-nightmail-origin-unowned: 1). NIGHTMAIL_ORIGIN_MODE=active targets
// a reverse-proxy Rust origin backed by Node (keeping Authorization: Bearer for the Node upstream).
// Synchronous and never reads the body; originOrLocal buffers the body only after sampling and the circuit check pass.
export function originRequest(env: object, request: Request, url: URL, headers: Headers): OriginForward | undefined {
  if (setting(env, 'ORIGIN_TRAFFIC') !== 'canary' || !allowedMethods.has(request.method)) return;
  const mode = setting(env, 'ORIGIN_MODE') ?? 'reads';
  if (mode !== 'reads' && mode !== 'owned' && mode !== 'active') return;
  const reverseProxy = mode === 'active';
  const broad = mode === 'owned' || mode === 'active';
  const method = request.method as OriginMethod;
  if (!broad && method !== 'GET') return;
  if (!('PUBLIC_URL' in env) || url.origin !== env.PUBLIC_URL || url.protocol !== 'https:' ||
      headers.has('cookie') || headers.has('upgrade') ||
      conditional.some(name => headers.has(name)) || requestHeaderNames('environment').some(name => headers.has(name))) return;
  const path = url.pathname;
  if (!path.startsWith('/v1/') || path.length > maxPathLength || url.search.length > maxSearchLength ||
      rawPathname(request.url) !== path || unsafePath.test(path)) return;
  const sends = broad ? originSendsMode(env) : 'off';
  if (broad ? excludedPath(method, path, mode, sends) : !slotRead(path, url.search)) return;
  const isDirectSend = method === 'POST' && directSendPaths.has(path);
  const isSend = isDirectSend || (method === 'POST' && extendedSendPattern.test(path));
  const shadow = isDirectSend && sends === 'shadow';
  const previewImage = mode === 'owned' && method === 'GET' && previewImagePattern.test(path);
  // Rust's send_head and send_extended_head require no query string and a non-empty JSON body.
  if (isSend && url.search) return;

  let expectedLength = 0;
  let contentType: string | undefined;
  if (method === 'GET') {
    const rawLen = headers.get('content-length');
    if (request.body || (rawLen !== null && rawLen !== '0')) return;
  } else {
    if (headers.has('transfer-encoding') || headers.has('expect') || headers.has('content-encoding')) return;
    const rawLen = headers.get('content-length');
    if (rawLen === null || rawLen === '0') {
      if (request.body || isSend) return;
    } else {
      if (!/^[1-9]\d*$/.test(rawLen)) return;
      const parsed = Number(rawLen);
      if (!Number.isSafeInteger(parsed) || parsed > maxBodyBytes) return;
      const trimmedType = headers.get('content-type')?.trim();
      const lowerType = trimmedType?.toLowerCase();
      if (lowerType !== 'application/json' && lowerType !== 'application/json; charset=utf-8') return;
      expectedLength = parsed;
      contentType = trimmedType;
    }
  }

  // Headers.get joins multiple Idempotency-Key headers with commas; skip origin on invalid or multi-value keys.
  let idempotencyKey: string | undefined;
  if (method !== 'GET') {
    const rawIdempotency = headers.get('idempotency-key');
    if (rawIdempotency !== null) {
      const trimmed = rawIdempotency.trim();
      if (!validIdempotencyKey.test(trimmed) || trimmed.includes(',')) return;
      idempotencyKey = trimmed;
    }
  }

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
    log('warn', { code: 'ORIGIN_READ_FALLBACK', method, reason: 'missing_client_ip' });
    return;
  }
  // Keep caller-supplied routing headers (including any spoofed x-nightmail-key-hash, shadow, ts-digest, or
  // wake headers) out of the private hop; unrelated client metadata can also exceed the gate's HTTP/1 header
  // limit. In active (reverse-proxy) mode, the gateway strips x-nightmail-key-hash and forwards unowned
  // requests to Node, so keep sending Authorization: Bearer. In reads and owned modes (no upstream,
  // !has_upstream()), omit Authorization and let fetchOrigin/sendShadow send only x-nightmail-key-hash.
  const outgoing = reverseProxy ? new Headers({ authorization: bearer[0] }) : new Headers();
  const network = headers.get(clientNetworkHeader);
  if (network) outgoing.set(clientNetworkHeader, network);
  outgoing.set(clientIpHeader, ip);
  outgoing.set('x-nightmail-origin-token', token);
  outgoing.set('x-nightmail-origin-live', 'ENABLE_LIVE_SES' in env && env.ENABLE_LIVE_SES === 'true' ? 'true' : 'false');
  if (shadow) outgoing.set(shadowSendHeader, '1');
  if (idempotencyKey) outgoing.set('idempotency-key', idempotencyKey);
  const userAgent = headers.get('user-agent');
  if (userAgent && userAgent.length <= maxUserAgentLength) outgoing.set('user-agent', userAgent);
  if (expectedLength > 0 && contentType) {
    outgoing.set('content-type', contentType);
    outgoing.set('content-length', String(expectedLength));
  }
  const timeoutMs = isSend ? sendTimeoutMs : previewImage ? previewTimeoutMs : method === 'GET' ? readTimeoutMs : writeTimeoutMs;
  return {
    service, target: target + path + url.search, method, headers: outgoing, expectedLength, source: request, timeoutMs,
    ...(reverseProxy ? {} : { bearerKey: bearer[1] }),
    ...(shadow ? { shadow: true } : {}),
    ...(previewImage ? { previewImage: true } : {}),
  };
}

// A tunnel exception can mean the request already ran and only the response was lost.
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

type OriginOutcome =
  | { kind: 'response'; response: Response }
  | { kind: 'fallback'; body?: ArrayBuffer };

// Why the origin gave no usable answer, for the log line only: the caller gets the same 503 for each.
class OriginFailure extends Error {
  constructor(readonly reason: 'timeout' | 'client_closed' | 'unreachable' | 'unexpected_response', readonly originStatus?: number) {
    super(`Origin failure: ${reason}`);
  }
}

async function fetchOrigin(origin: OriginForward, env: object): Promise<OriginOutcome> {
  const trip = await readCircuit(new URL(origin.target).origin, env);
  if (!trip) return { kind: 'fallback' };

  let body: ArrayBuffer | undefined;
  if (origin.expectedLength > 0) {
    body = await origin.source.arrayBuffer();
    if (body.byteLength !== origin.expectedLength) return { kind: 'fallback', body };
  }

  let outgoingHeaders = origin.headers;
  if (origin.bearerKey !== undefined) {
    outgoingHeaders = new Headers(origin.headers);
    outgoingHeaders.delete('authorization');
    outgoingHeaders.set('x-nightmail-key-hash', await digest(origin.bearerKey));
  }
  const deadline = AbortSignal.timeout(origin.timeoutMs);
  const signal = AbortSignal.any([origin.source.signal, deadline]);
  // Copy the buffered ArrayBuffer for the subrequest so detachment in workerd cannot corrupt local fallback.
  const outgoing = new Request(origin.target, {
    method: origin.method, headers: outgoingHeaders, redirect: 'manual', signal, cache: 'no-store',
    ...(body !== undefined ? { body: body.slice(0) } : {}),
  });
  let response: Response;
  try {
    // Only the private binding can carry the proof to the loopback listener.
    response = await origin.service.fetch(outgoing, { signal });
  } catch {
    if (origin.source.signal.aborted) throw new OriginFailure('client_closed');
    const reason = deadline.aborted ? 'timeout' : 'unreachable';
    await trip();
    throw new OriginFailure(reason);
  }
  // A private handoff (emitted by proxy.rs in reads/owned modes for unowned requests) is the
  // only empty response that authorizes an immediate local call without tripping the circuit.
  // In active (reverse-proxy) mode, the gateway proxies unowned requests to Node instead.
  const { status, headers } = response;
  const requestId = headers.get('x-request-id');
  if (status === 204 && requestId === null && headers.get('x-nightmail-origin-unowned') === '1') {
    void response.body?.cancel().catch(() => {});
    return { kind: 'fallback', body };
  }

  // Every routed API response carries a Nightmail request ID, even on refusal, and JSON unless 204.
  // Preview-image GETs in owned mode also allow 302/303/307 redirects whose Location targets
  // `${PUBLIC_URL}/v1/preview-images/<token>` (R7 emits 303 + JSON PreviewImageLink) and 200 image/png streams.
  const validStatus = (status >= 200 && status < 300) || status >= 400;
  const hasReqId = /^req_[0-9a-f]{32}$/.test(requestId ?? '');
  const contentType = headers.get('content-type') ?? '';
  const isJson = Boolean(response.body) && /^application\/json(?:\s*;|$)/i.test(contentType);
  const isPreviewPng = origin.previewImage === true && status === 200 && Boolean(response.body) && /^image\/png(?:\s*;|$)/i.test(contentType);
  const publicUrl = 'PUBLIC_URL' in env && typeof env.PUBLIC_URL === 'string' ? env.PUBLIC_URL.replace(/\/$/, '') : '';
  const previewPrefix = publicUrl.startsWith('https://') ? `${publicUrl}/v1/preview-images/` : '';
  const location = headers.get('location')?.trim() ?? '';
  const previewToken = previewPrefix && location.startsWith(previewPrefix) ? location.slice(previewPrefix.length) : '';
  const isPreviewRedirect = origin.previewImage === true
    && (status === 302 || status === 303 || status === 307)
    && previewToken.length <= 1024
    && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(previewToken)
    && (!response.body || isJson);
  if (hasReqId && ((validStatus && (status === 204 || isJson)) || isPreviewPng || isPreviewRedirect)) {
    return { kind: 'response', response };
  }

  // Only the gate can prove that the request never reached the backend. Every other failure
  // may already have charged or executed the request, so never replay this request.
  void response.body?.cancel().catch(() => {});
  await trip();
  if (status === 503 && requestId === null && headers.get('x-nightmail-not-forwarded') === '1') return { kind: 'fallback', body };
  throw new OriginFailure('unexpected_response', status);
}

function cancelUnusedBody(response: Response | undefined) {
  if (response?.body && !response.bodyUsed && !response.body.locked) void response.body.cancel().catch(() => {});
}

// Reads the optional TypeScript outcome digest for gateway/api/src/origin.rs parse_shadow_digest.
// x-nightmail-ts-hash is omitted here because Rust compares it against the Zod-normalized canonical
// request hash (gateway/api/src/send.rs), not a digest of raw request bytes.
async function readShadowDigest(status: number, pathname: string, response: Response): Promise<{ code?: string; screen?: string }> {
  const rawLen = response.headers.get('content-length');
  if (rawLen !== null && (!/^\d+$/.test(rawLen) || Number(rawLen) > maxShadowResponseBytes)) return {};
  let parsed: unknown;
  try { parsed = await response.json(); } catch { return {}; }
  if (!parsed || typeof parsed !== 'object') return {};
  if (status >= 400) {
    const code = (parsed as { error?: { code?: unknown } }).error?.code;
    return typeof code === 'string' && plainErrorCode.test(code) ? { code } : {};
  }
  if (status === 202 && pathname === '/v1/emails/send') {
    const screen = (parsed as { screen?: { status?: unknown } }).screen?.status;
    return screen === 'passed' || screen === 'skipped' || screen === 'held' ? { screen } : {};
  }
  return {};
}

async function sendShadow(origin: OriginForward, env: object, body: ArrayBuffer, status: number, responseCopy?: Response) {
  try {
    if (origin.bearerKey === undefined) return;
    const targetUrl = new URL(origin.target);
    if (!await readCircuit(targetUrl.origin, env)) return;
    const outgoingHeaders = new Headers(origin.headers);
    outgoingHeaders.delete('authorization');
    outgoingHeaders.set(shadowSendHeader, '1');
    outgoingHeaders.set('x-nightmail-key-hash', await digest(origin.bearerKey));
    if (status >= 100 && status <= 599) outgoingHeaders.set(`${tsDigestPrefix}status`, String(status));
    if (responseCopy) {
      const { code, screen } = await readShadowDigest(status, targetUrl.pathname, responseCopy);
      if (code) outgoingHeaders.set(`${tsDigestPrefix}code`, code);
      if (screen) outgoingHeaders.set(`${tsDigestPrefix}screen`, screen);
    }
    const signal = AbortSignal.timeout(origin.timeoutMs);
    const outgoing = new Request(origin.target, {
      method: 'POST', headers: outgoingHeaders, body, redirect: 'manual', signal, cache: 'no-store',
    });
    const res = await origin.service.fetch(outgoing, { signal });
    await res.body?.cancel().catch(() => {});
  } catch {
    // Shadow verification is strictly fire-and-forget: never retry, throw, or trip the live circuit.
  } finally {
    cancelUnusedBody(responseCopy);
  }
}

export async function originOrLocal(
  origin: OriginForward,
  env: object,
  runtimeStarted: number,
  local: (body?: ArrayBuffer) => Promise<Response>,
  hooks?: OriginHooks,
) {
  if (origin.shadow) {
    if (!hooks?.waitUntil || origin.expectedLength <= 0) return local();
    const targetUrl = new URL(origin.target);
    if (unavailable?.origin === targetUrl.origin && Date.now() < unavailable.until) return local();
    const body = await origin.source.arrayBuffer();
    if (body.byteLength !== origin.expectedLength) return local(body);
    const shadowBody = body.slice(0);
    const response = await local(body);
    const isJson = Boolean(response.body) && /^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '');
    const wantDigestBody = isJson && (response.status >= 400 || (response.status === 202 && targetUrl.pathname === '/v1/emails/send'));
    let responseCopy: Response | undefined;
    try {
      responseCopy = wantDigestBody ? response.clone() : undefined;
      hooks.waitUntil(sendShadow(origin, env, shadowBody, response.status, responseCopy));
    } catch {
      cancelUnusedBody(responseCopy);
    }
    return response;
  }
  const duration = () => Math.round(performance.now() - runtimeStarted);
  const { pathname } = new URL(origin.target);
  const route = routeTemplate(pathname) ?? undefined;
  let outcome: OriginOutcome;
  try { outcome = await fetchOrigin(origin, env); }
  catch (error) {
    const requestId = id('req');
    const write = origin.method !== 'GET';
    // A write may already have executed before the failure; only mark it retryable when an Idempotency-Key was forwarded.
    const retryable = !write || origin.headers.has('idempotency-key');
    const code = write ? 'ORIGIN_RESULT_UNKNOWN' : 'ORIGIN_UNAVAILABLE';
    const message = !write
      ? 'The API is briefly unavailable. Retry the request.'
      : retryable
        ? 'The request result is unknown. Check whether it took effect, or retry with the same Idempotency-Key.'
        : 'The request result is unknown. Check whether it took effect before retrying.';
    // Anything but an OriginFailure happened before the request was sent.
    const { reason, originStatus } = error instanceof OriginFailure ? error : { reason: 'not_sent', originStatus: undefined };
    log('error', { code, requestId, status: 503, method: origin.method, route, reason, originStatus, retryable, durationMs: duration() });
    return Response.json({ error: { code, message, requestId, retryable } },
      { status: 503, headers: { 'x-request-id': requestId, 'cache-control': 'no-store' } });
  }
  if (outcome.kind === 'fallback') {
    log('warn', { code: 'ORIGIN_READ_FALLBACK', method: origin.method, route, durationMs: duration() });
    return local(outcome.body);
  }
  const raw = outcome.response;
  const requestId = raw.headers.get('x-request-id');
  if (raw.status === 202 && hooks?.onWake) {
    const dispatch = parseDispatchWake(raw.headers.get(dispatchWakeHeader));
    const jobs = parseJobWake(raw.headers.get(jobWakeHeader));
    if (dispatch.length > 0 || jobs > 0) {
      try { void Promise.resolve(hooks.onWake({ requestId, dispatch, jobs })).catch(() => {}); }
      catch { /* Wake is best-effort; queued work is durable and recovered by cron. */ }
    }
  }
  const answer = withoutOriginHeaders(raw);
  let originCode: string | undefined;
  if (answer.status >= 400) {
    const copy = answer.clone();
    originCode = (await readShadowDigest(answer.status, pathname, copy)).code;
    cancelUnusedBody(copy);
  }
  log(answer.status < 400 ? 'info' : 'warn', { code: 'ORIGIN_RESPONSE', requestId,
    status: answer.status, method: origin.method, route, originCode, durationMs: duration() });
  return answer;
}
