import { OpenAPIHono } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import type { MiddlewareHandler } from 'hono';
import { allowMalformedSns, snsIngress } from './core/http.js';
import { notFound } from './core/errors.js';
import { boundRequestBody } from './core/request-body.js';
import { reserveMemory, runInMemoryScope, type MemoryLease } from './core/isolate-memory.js';
import { IMPORT_PREVIEW_RATE_PER_MINUTE, importPreviewReservationBytes } from './audience/schemas.js';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import { getPath } from 'hono/utils/url';
import { actor, agentSetupRefusal, filteredInboxPasswords, mailboxRoute, memberRefused, receivingConsentRoute, unrestrictedRoute } from './core/access.js';
import { budgetExhausted, id, secureResponse, timed } from './core/http.js';
import { restrictedArea, ApiError, apiFailureBody, describeApiFailure, denied, requiredHeader, requiredHeaderValue, requiredOf, unrestrictedRequired, databaseCodeOf, lazyModule, logError, ModuleLoadError, wrapModuleLoad } from './core/errors.js';
import { errorCodeOf, log } from './log.js';
import { newRequestId } from './core/types.js';
import { SECURITY_HEADERS } from './core/security-headers.js';
import type { App, Runtime } from './core/types.js';
import type { AppEnv, Ctx } from './core/types.js';
import { authenticate, registerAuth, requireReceivingConsent } from './auth/keys.js';
import { withRegionSettings } from './ses/region-state.js';
import { countEnqueued } from './core/jobs.js';
import { noticeResponse, noticeText, retiringOperations } from './docs/deprecation.js';
import { countProbe, countRequest } from './operator/health/counters.js';
import { SLOW_REQUEST_MS } from './log.js';
import { authenticatedCreates } from './core/idempotency.js';
import { oldDashboardReference } from './docs/dashboard-reference.js';
import { addresses, clientIpHeader, headerPrefix, healthService, productName, requestHeaderNames } from './brand.js';
import { FORWARD_CONFIRM_TOKEN, FORWARD_STOP_TOKEN } from './core/capabilities.js';
import { flowsRoute } from './flows/gate.js';
import { senderKeyRefusal, senderKeyRoute, sendersRoute } from './senders/gate.js';

type RouteGroup = 'linked-images' | 'analytics' | 'disk-alert' | 'auth-ui' | 'mcp' | 'auth' | 'agent-setup' | 'feedback' | 'operator' | 'support' | 'audience' | 'flows' | 'audience-query' | 'newsletters' | 'templates' | 'sending-emails' | 'sending-other' | 'ops-domains' | 'ops-events' | 'ops-other' | 'ses-regions' | 'mailbox' | 'workspaces' | 'provider-connections' | 'public-stats' | 'overview' | 'billing' | 'senders';
// Internal areas: /v1/operator/* answers only Nightmail operators and /v1/support/* only support grants (src/support/routes.ts).
const operatorPath = (pathname: string) => pathname === '/v1/operator' || pathname.startsWith('/v1/operator/');
const supportPath = (pathname: string) => pathname === '/v1/support' || pathname.startsWith('/v1/support/');
function routeGroupFor(pathname: string): RouteGroup | null {
  if (pathname.startsWith('/i/')) return 'linked-images';
  if(pathname==='/internal/v1/mail' || pathname==='/internal/v1/mx')return 'mailbox';
  if (pathname === '/internal/v1/analytics' || pathname === '/internal/v1/analytics/export') return 'analytics';
  if (pathname === '/internal/v1/database-disk') return 'disk-alert';
  if (pathname === '/v1/public/stats' || pathname === '/v1/public/signups') return 'public-stats';
  // Billing: balance, usage, ledger, payments, the Stripe webhook and the operator's billing tools (behind the operator gate).
  if (pathname === '/v1/billing' || pathname.startsWith('/v1/billing/') || pathname.startsWith('/v1/operator/billing/')) return 'billing';
  if (operatorPath(pathname) || pathname.startsWith('/v1/ui-notes/')) return 'operator';
  if (pathname.startsWith('/v1/support-actions/')) return 'support';
  if (supportPath(pathname) || pathname === '/v1/activity' || pathname === '/v1/contact-support' || pathname === '/v1/public/support-keys' || pathname.startsWith('/v1/support-conversations/')) return 'support';
  if (pathname === '/v1/me' || pathname.startsWith('/v1/mcp-connections/') || pathname === '/v1/agents' || pathname.startsWith('/v1/agents/') || pathname === '/api/auth' || pathname.startsWith('/api/auth/') || pathname.startsWith('/.well-known/') || pathname === '/mcp/login' || pathname === '/mcp/consent') return 'auth-ui';
  if (pathname === '/mcp' || pathname.startsWith('/mcp/')) return 'mcp';
  if (pathname === '/v1/api-keys' || pathname.startsWith('/v1/api-keys/') || pathname === '/v1/agent-tokens' || pathname.startsWith('/v1/agent-tokens/')) return 'auth';
  if (pathname.startsWith('/v1/agent/')) return 'agent-setup';
  if (pathname === '/v1/feedback') return 'feedback';
  if (snsIngress(pathname)) return 'ops-events';
  if (pathname === '/v1/domains' || pathname.startsWith('/v1/domains/')) return 'ops-domains';
  if (/^\/v1\/(?:settings|webhooks|metrics|sender-score|usage)(?:\/|$)/.test(pathname) || pathname === '/unsubscribe' || pathname.startsWith('/unsubscribe/')) return 'ops-other';
  if (pathname === '/v1/emails' || pathname.startsWith('/v1/emails/')) return 'sending-emails';
  if (/^\/v1\/(?:attachments|campaigns|campaign-content-guide|preview-images)(?:\/|$)/.test(pathname)) return 'sending-other';
  if (/^\/v1\/(?:contacts|lists|segments|contact-imports|topics)(?:\/|$)/.test(pathname)) return 'audience';
  // Flows (src/flows/): their own routes, and while NIGHTMAIL_FLOWS is off the 404 of a path no route answers (flows/gate.ts).
  if (/^\/v1\/(?:flows|app-events)(?:\/|$)/.test(pathname)) return 'flows';
  if (pathname === '/v1/audience-query' || pathname.startsWith('/v1/audience-query/')) return 'audience-query';
  if (pathname === '/v1/newsletters' || pathname.startsWith('/v1/newsletters/')) return 'newsletters';
  if (/^\/v1\/(?:templates|template-assets)(?:\/|$)/.test(pathname)) return 'templates';
  if (/^\/v1\/(?:rules|endpoints|forwarding|inbox-connections|inboxes|objects|logs|app-passwords)(?:\/|$)/.test(pathname)) return 'mailbox';
  if (pathname === '/v1/regions' || pathname.startsWith('/v1/regions/')) return 'ses-regions';
  if (pathname === '/v1/routing' || pathname.startsWith('/v1/routing/') || pathname === '/v1/inbound' || pathname.startsWith('/v1/inbound/')) return 'mailbox';
  if (pathname === '/v1/workspaces' || pathname.startsWith('/v1/workspaces/')) return 'workspaces';
  if (pathname === '/v1/connection' || pathname.startsWith('/v1/connection/')) return 'provider-connections';
  if (pathname === '/v1/overview' || pathname.startsWith('/v1/overview/')) return 'overview';
  // Senders (src/senders/): while NIGHTMAIL_SENDERS is off, the 404 of a path no route answers (senders/gate.ts).
  if (sendersRoute(pathname)) return 'senders';
  return null;
}

function allowPathFor(group: Exclude<RouteGroup, 'mcp'>): ((path: string) => boolean) | undefined {
  switch (group) {
    case 'ops-events': return snsIngress;
    case 'ops-domains': return p => p === '/v1/domains' || p.startsWith('/v1/domains/');
    case 'ops-other': return p => !snsIngress(p) && p !== '/v1/domains' && !p.startsWith('/v1/domains/');
    case 'sending-emails': return p => p === '/v1/emails' || p.startsWith('/v1/emails/');
    case 'sending-other': return p => p !== '/v1/emails' && !p.startsWith('/v1/emails/');
    case 'operator': return operatorPath;
    case 'support': return p => !operatorPath(p);
    default: return undefined;
  }
}

const groupRegistrars: Partial<Record<RouteGroup, Promise<(app: App) => void>>> = {};
function loadGroupRegistrar(group: Exclude<RouteGroup, 'mcp'>): Promise<(app: App) => void> {
  return groupRegistrars[group] ??= wrapModuleLoad(async () => {
    switch (group) {
      case 'linked-images': return (await import('./sending/linked-images.js')).registerLinkedImages;
      case 'analytics': return (await import('./analytics/routes.js')).registerAnalytics;
      case 'disk-alert': return (await import('./operator/disk-alert.js')).registerDiskAlert;
      case 'auth': return registerAuth;
      case 'agent-setup': return (await import('./agent/setup.js')).registerAgentSetup;
      case 'feedback': return (await import('./agent/feedback.js')).registerFeedback;
      case 'auth-ui': {
        const [{ registerMcpAuth }, { registerDashboardAuth }] = await Promise.all([import('./mcp/auth.js'), import('./auth/dashboard-session.js')]);
        return (target: App) => { registerMcpAuth(target); registerDashboardAuth(target); };
      }
      case 'audience': {
        const [{ registerAudience }, { registerTopics }, { registerFlowInputs }] = await Promise.all([import('./audience/routes.js'), import('./audience/topics.js'), import('./flows/inputs.js')]);
        return (target: App) => { registerAudience(target); registerTopics(target); registerFlowInputs(target); };
      }
      case 'flows': {
        const [{ registerAppEvents }, { registerFlows }] = await Promise.all([import('./flows/events.js'), import('./flows/routes.js')]);
        return (target: App) => { registerAppEvents(target); registerFlows(target); };
      }
      case 'audience-query': return (await import('./audience/query.js')).registerAudienceQuery;
      case 'newsletters': return (await import('./campaigns/newsletters.js')).registerNewsletters;
      case 'templates': return (await import('./sending/templates.js')).registerTemplates;
      case 'sending-emails':
      case 'sending-other': return (await import('./sending/routes.js')).registerSending;
      case 'ops-domains':
      case 'ops-events':
      case 'ops-other': return (await import('./webhooks/operations.js')).registerOperations;
      case 'ses-regions': return (await import('./ses/regions.js')).registerSesRegions;
      case 'mailbox': return (await import('./mailbox/routes.js')).registerMailbox;
      case 'workspaces': return (await import('./auth/workspaces.js')).registerWorkspaces;
      case 'provider-connections': return (await import('./ses/byo/connections.js')).registerProviderConnections;
      case 'public-stats': return (await import('./analytics/public-stats.js')).registerPublicStats;
      case 'overview': return (await import('./domains/overview-setup.js')).registerOverviewSetup;
      case 'senders': return (await import('./senders/routes.js')).registerSenders;
      case 'operator':
      case 'support': {
        const [{ registerOperator }, { registerAudit }, { registerSupport, registerSupportOperator }, { registerSupportConversations }, { registerSupportInbox }, { registerUiNotes }] = await Promise.all([import('./operator/routes.js'), import('./auth/audit.js'), import('./support/routes.js'), import('./support/conversations.js'), import('./support/inbox.js'), import('./operator/ui-notes.js')]);
        const [{ registerSupportNotes }, { registerSupportActions }, { registerAbuse }, { registerAbuseAlerts }, { registerSenderObservations }, { registerHealth }, { registerGlass }, { registerSupportStaffMail }, { registerFeedbackTriage }, { registerSupportAgents }] = await Promise.all([import('./support/notes.js'), import('./support/actions.js'), import('./operator/abuse/clusters.js'), import('./operator/abuse/alerts.js'), import('./operator/abuse/sender-observations.js'), import('./operator/health/routes.js'), import('./operator/glass.js'), import('./support/staff-mail.js'), import('./agent/feedback-triage.js'), import('./support/agents.js')]);
        return (target: App) => { registerOperator(target); registerHealth(target); registerGlass(target); registerAbuse(target); registerAbuseAlerts(target); registerSenderObservations(target); registerAudit(target); registerSupport(target); registerSupportOperator(target); registerSupportConversations(target); registerSupportInbox(target); registerUiNotes(target); registerSupportNotes(target); registerSupportActions(target); registerSupportStaffMail(target); registerFeedbackTriage(target); registerSupportAgents(target); };
      }
      case 'billing': {
        const [{ registerBilling }, { registerStripeWebhook }] = await Promise.all([import('./billing/routes.js'), import('./billing/stripe/webhook.js')]);
        return (target: App) => { registerBilling(target); registerStripeWebhook(target); };
      }
    }
  }).catch(error => { delete groupRegistrars[group]; throw error; });
}

// The route template that answered (`/v1/emails/:id`), never the raw path: paths carry IDs, addresses and capability
// tokens. Middleware is registered before handlers, so the last match that is a handler names the route: a
// method-specific route, or an `app.all` handler such as /mcp (a handler takes the context alone; middleware also
// takes `next`). Wildcard prefixes (`/api/auth/*`) are the last resort, and a request that reached notFound is unmatched.
function routeOf(c: Ctx) {
  // A flows or senders route while it is off is a path no route answers, in the log and the counters too, however it was refused.
  if (c.get('failure')?.unmatched || featureOff(c)) return 'unmatched';
  const routes = c.req.matchedRoutes, exact = routes.filter(route => !route.path.endsWith('*'));
  return (exact.findLast(route => route.method !== 'ALL') ?? exact.findLast(route => route.handler.length < 2)
    ?? routes.findLast(route => route.method !== 'ALL'))?.path ?? 'unmatched';
}
/**
 * An unmatched API path as a template, so the request log shows which endpoints agents guess at without what they put in
 * them: the query is dropped, and each segment that isn't a short plain word becomes a placeholder: {mbx_id} for a
 * prefixed ID, {email}, {uuid}, {n}, {host} for a dotted name, {token} for anything long or random, {value} for the rest.
 */
/** The endpoint an unmatched request most likely meant: the routes agents guessed at in production, and where they are. */
const ROUTE_HINTS: [RegExp, RegExp, string][] = [
  [/^DELETE$/, /^\/v1\/api-keys\/[^/]+$/, 'Revoke a key with POST /v1/api-keys/{id}/revoke.'],
  [/./, /^\/v1\/inbound\/messages\/[^/]+\/deliver(?:y|ies)$/, 'A message\'s delivery details: GET /v1/inbound/messages/{id}?includeDelivery=true.'],
  [/./, /^\/v1\/(?:inbound\/routes|forwarding|forwards|inbound\/forwarding)(?:\/|$)/, 'Receiving routes: GET /v1/routing/routes; forward and webhook destinations: GET /v1/endpoints.'],
  [/./, /^\/v1\/(?:inbound\/rules|automations|inbound\/automations)(?:\/|$)/, 'Receiving rules: GET /v1/rules; routes: GET /v1/routing/routes.'],
  [/./, /^\/v1\/webhook-endpoints(?:\/|$)/, 'Sending event webhooks: GET /v1/webhooks; received mail webhooks: GET /v1/inbound/webhooks; forward destinations: GET /v1/endpoints.'],
];
/** A flows route while flows are off (flows/gate.ts), or a senders route while senders are (senders/gate.ts): it answers as a
 *  path no route answers. */
const featureOff = (c: Ctx) => (!c.env?.config?.flows && flowsRoute(c.req.method, c.req.path)) || (!c.env?.config?.senders && sendersRoute(c.req.path));
/** The routes a request may be told of: none of a switch that is off. */
const offered = (config: Runtime['config'] | undefined, route: { method: string; template: string }) => (config?.flows || !flowsRoute(route.method, route.template)) && (config?.senders || !sendersRoute(route.template));
// Matched routes whose raw body is bounded below the 12 MiB default before anything parses it ('*' is any method). A
// route switched off is not matched, so it keeps the unknown-route bound.
const BODY_LIMITS: [method: string, path: RegExp, bytes: number][] = [
  // An app event is at most 8 KiB of JSON (flows/events.ts): its raw body is bounded as an unknown route's is.
  ['POST', /^\/v1\/app-events$/, 64 * 1024],
  // A flow definition is at most 64 KiB of JSON (flows/routes.ts boundedDraft): no flows route, now or later, takes more than this.
  ['*', /^\/v1\/flows(?:\/|$)/, 256 * 1024],
];
const bodyLimit = (c: Ctx) => BODY_LIMITS.find(([method, path]) => (method === '*' || method === c.req.method) && path.test(c.req.path))?.[2];
const routeHint = (method: string, path: string) => { const hint = ROUTE_HINTS.find(([m, p]) => m.test(method) && p.test(path)); return hint ? ` ${hint[2]}` : ''; };
export function unmatchedTemplate(path: string) {
  // Empty segments stay (a trailing or doubled slash is often the whole mistake: POST /v1/domains/ matches nothing).
  const segments = path.split(/[?#]/)[0]!.split('/').slice(1);
  const shown = segments.slice(0, 12).map(raw => {
    if (!raw) return '';
    let s: string; try { s = decodeURIComponent(raw); } catch { return '{value}'; }
    if (s.includes('@')) return '{email}';
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return '{uuid}';
    const prefixed = /^([a-z]{2,10})_[A-Za-z0-9]{6,}$/.exec(s);
    if (prefixed) return `{${prefixed[1]}_id}`;
    if (/^\d+$/.test(s)) return '{n}';
    if (/^[a-z0-9-]+\.(?:md|json|txt|xml|yaml|html)$/i.test(s) && s.length <= 40) return s.toLowerCase();
    if (s.includes('.')) return '{host}';
    if (s.length > 32 || (/\d/.test(s) && /[a-z]/i.test(s) && s.length >= 16)) return '{token}';
    return /^[a-z][a-z0-9_-]{0,31}$/i.test(s) ? s.toLowerCase() : '{value}';
  });
  const template = `/${shown.join('/')}${segments.length > 12 ? '/…' : ''}`;
  return template.length > UNMATCHED_MAX ? `${template.slice(0, UNMATCHED_MAX)}…` : template;
}
// A forward recipient's emailed links (src/webhooks/endpoints.ts), the only credential their routes take.
const FORWARD_LINK = new RegExp(`^/v1/forwarding/(?:confirm/${FORWARD_CONFIRM_TOKEN.source}|stop/${FORWARD_STOP_TOKEN.source})$`);
const UNMATCHED_MAX = 200;
type RouteRow = { method: string; template: string; segments: (string | null)[] };
const routeTables = new WeakMap<object, { size: number; rows: RouteRow[] }>();
/** The app's own routes as public templates (/v1/domains/{id}), from its route table; never from a request. Groups of
 *  routes register on first use, so the table is read again whenever the app has more routes than last time. */
function routeTable(app: { routes: { method: string; path: string }[] }) {
  const cached = routeTables.get(app);
  let rows = cached?.size === app.routes.length ? cached.rows : undefined;
  if (!rows) {
    rows = app.routes.filter(r => r.method !== 'ALL' && !r.path.includes('*') && r.path.startsWith('/v1/')).map(r => {
      const segments = r.path.split('/').slice(1).map(s => s.startsWith(':') ? null : s);
      return { method: r.method, template: '/' + r.path.split('/').slice(1).map(s => s.startsWith(':') ? `{${s.slice(1).replace(/\{.*$/, '')}}` : s).join('/'), segments };
    });
    rows = [...new Map(rows.map(r => [r.method + ' ' + r.template, r])).values()];
    routeTables.set(app, { size: app.routes.length, rows });
  }
  return rows;
}
/**
 * What an unmatched request most likely meant, from the routes this app answers: the same route without a trailing or
 * doubled slash, the methods a path that exists does take, or the closest route for this method (the most leading
 * segments in common, at least the resource after /v1). Only templates from the route table go back, never the path sent.
 */
export function unmatchedAdvice(routes: RouteRow[], method: string, path: string): { message: string; details: Record<string, unknown> } | null {
  const sent = path.split(/[?#]/)[0]!.split('/').slice(1), tidy = sent.filter(Boolean);
  const fits = (r: RouteRow, parts: string[]) => r.segments.length === parts.length && r.segments.every((s, i) => s === null ? !!parts[i] : s === parts[i]);
  const here = routes.filter(r => fits(r, tidy));
  const same = here.find(r => r.method === method);
  if (same && tidy.length !== sent.length) return { message: `${method} ${same.template} exists: send it without the extra slash.`, details: { closest: { method, path: same.template } } };
  if (here.length && !same) {
    const allowed = [...new Set(here.map(r => r.method))].sort();
    return { message: `${here[0]!.template} doesn’t take ${method}; it takes ${allowed.join(', ')}.`, details: { path: here[0]!.template, allowedMethods: allowed } };
  }
  const score = (r: RouteRow) => { let n = 0; while (n < r.segments.length && n < tidy.length && (r.segments[n] === null || r.segments[n] === tidy[n])) n++; return n; };
  const best = routes.filter(r => r.method === method).map(r => ({ r, n: score(r) })).filter(x => x.n >= 2)
    .sort((a, b) => b.n - a.n || Math.abs(a.r.segments.length - tidy.length) - Math.abs(b.r.segments.length - tidy.length) || a.r.template.localeCompare(b.r.template))[0];
  return best ? { message: `The closest is ${method} ${best.r.template}.`, details: { closest: { method, path: best.r.template } } } : null;
}
// At most UNMATCHED_PER_WINDOW unmatched paths per workspace (or per anonymous caller) every 10 minutes per isolate: a
// burst of guesses shows its shape, a crawler doesn't fill the log. The request line itself is written either way.
const UNMATCHED_PER_WINDOW = 20, UNMATCHED_WINDOW_MS = 10 * 60_000;
const unmatchedSeen = new Map<string, { since: number; n: number }>();
function unmatchedPath(c: Ctx, workspace: string | undefined) {
  if (!/^\/(?:v1|mcp|api)(?:\/|$)/.test(c.req.path)) return undefined;
  const key = workspace || 'anonymous', now = Date.now(), seen = unmatchedSeen.get(key);
  const slot = seen && now - seen.since < UNMATCHED_WINDOW_MS ? seen : { since: now, n: 0 };
  if (slot.n >= UNMATCHED_PER_WINDOW) return undefined;
  slot.n++; unmatchedSeen.delete(key); unmatchedSeen.set(key, slot);
  while (unmatchedSeen.size > 1000) unmatchedSeen.delete(unmatchedSeen.keys().next().value!);
  return unmatchedTemplate(c.req.path);
}
function principalOf(c: Ctx, route: string) {
  const actor = c.get('actor') as Ctx['var']['actor'] | undefined;
  if (route === '/internal/v1/mail' || route === '/internal/v1/mx') return 'gateway';
  return c.get('principal')?.type ?? actor?.credential ?? (actor ? 'internal' : c.get('mailboxAccess') ? 'inboxKey' : 'anonymous');
}
// One line per request: what the nightly report (scripts/nightly-report.ts) counts. Successes are sampled (core.log).
// A request that took SLOW_REQUEST_MS or longer is marked `slow` and always written (src/log.ts), like every 5xx. A long
// poll's sleeps are not work: `durationMs` is the time the request was busy and `pollWaitMs` the time it slept, so an idle
// 30-second poll is a routine (sampled) success, not a slow one, and the report's p95 measures work, not `wait`. Each
// request is also counted for the health tick (src/operator/health/counters.ts): its route's latency, its workspace's reads, its
// error code and SQLSTATE, so those exist without a log search. Counting is in memory; the Worker (src/worker.ts) and the
// Node server (src/server.ts) write the counts afterwards, on their own, so nothing here waits for or schedules that.
// Attach per-request Worker DB timing totals on requests at or above 3 s.
const SLOW_DB_TIMING_MS = 3_000;
function logRequest(c: Ctx, durationMs: number, startMono: number, retiringRoutes: ReadonlyMap<string, string>) {
  const status = c.res.status, route = routeOf(c), failure = c.get('failure');
  const timings = c.get('serverTimings'), code = failure ? errorCodeOf(failure.code) : undefined;
  const timingFields = timings.length ? Object.fromEntries(timings.map(item => [item.name, Number(item.durationMs.toFixed(1))])) : undefined;
  const pollWaitMs = c.get('pollWaitMs'), activeMs = Math.max(0, durationMs - (pollWaitMs ?? 0));
  const db = activeMs >= SLOW_DB_TIMING_MS ? c.env?.dbTiming?.(startMono) : undefined;
  const refusedOrigin = route === '/internal/v1/analytics' && code === 'ORIGIN_NOT_ALLOWED';
  const origin = refusedOrigin ? c.req.header('origin') : undefined;
  const workspace = c.get('principal')?.workspace ?? (c.get('actor') as Ctx['var']['actor'] | undefined)?.workspaceId ?? c.get('mailboxAccess')?.workspaceId;
  const notice = retiringRoutes.get(c.req.method + ' ' + route);
  const noticeDay = notice ? new Date().toISOString().slice(0, 10) : undefined;
  if (notice && noticeDay) noticeResponse(c, notice, workspace || c.get('rateLimitedWorkspace'), noticeDay);
  const periodic = c.get('probe');
  if (periodic) {
    countProbe(periodic, { status, durationMs: activeMs, code, databaseCode: failure?.databaseCode });
    if (status < 400) return;
    log(status >= 500 ? 'error' : 'warn', { event: periodic, route, method: c.req.method, status, durationMs, code, reason: failure?.reason, steps: failure?.steps, databaseCode: failure?.databaseCode, ...(durationMs >= SLOW_DB_TIMING_MS ? { timings: timingFields, db } : {}) });
    return;
  }
  countRequest({ route, method: c.req.method, status, durationMs: activeMs, workspace: workspace || undefined, code, databaseCode: failure?.databaseCode });
  log(status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info', {
    event: 'request', requestId: c.get('requestId'), route, method: c.req.method, status, durationMs: activeMs, slow: activeMs >= SLOW_REQUEST_MS || undefined,
    pollWaitMs: pollWaitMs ? Math.round(pollWaitMs) : undefined,
    ...(noticeDay && { deprecationDay: noticeDay, deprecationEvent: 'attempt' }),
    ...(failure?.mcpStale ? { protocolEra: 'legacy', staleReason: failure.mcpStale } : {}),
    code, field: failure?.field, reason: failure?.reason, steps: failure?.steps, databaseCode: failure?.databaseCode, attachment: failure?.attachmentTypes,
    // Which endpoint a caller expected, scrubbed (unmatchedTemplate): only for a path no route answered.
    path: route === 'unmatched' ? unmatchedPath(c, workspace || undefined) : undefined,
    originClass: refusedOrigin ? !origin ? 'missing' : origin === 'null' ? 'null' : 'cross-site' : failure?.origin?.originClass, fetchSite: failure?.origin?.fetchSite,
    workspace, principal: principalOf(c, route),
    accountStart: (c.req.method === 'POST' && c.req.path === '/api/auth/sign-in/account') || undefined,
    ...c.get('accountRequestMetrics'),
    timings: timingFields,
    db,
  });
}

// The first segment of each reported field (`to` of `to.0.email`), when it reads like a schema key.
function schemaFields(field?: string) {
  return [...new Set((field ?? '').split(', ').map(item => item.split('.')[0]!).filter(key => /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(key)))].join(', ') || undefined;
}

// Names the first invalid field and why, so a person can fix it. Zod messages carry types, limits and schema
// options, never submitted values; unknown keys are quoted as field names, truncated.
type Issue = { code: string; path: PropertyKey[]; message: string; keys?: string[] };
function invalidFields(issues: readonly Issue[]) {
  const described = issues.map(issue => {
    const path = issue.path.map(String).join('.');
    if (issue.code === 'unrecognized_keys' && issue.keys?.length) {
      const fields = issue.keys.slice(0, 3).map(key => [path, key.slice(0, 64)].filter(Boolean).join('.'));
      return { fields, text: `${fields.join(', ')} ${fields.length > 1 ? 'are not supported fields' : 'is not a supported field'}` };
    }
    if (issue.code === 'invalid_type' && /received undefined$/.test(issue.message)) return { fields: [path], text: `${path || 'The request body'} is required` };
    return { fields: [path], text: path ? `${path}: ${issue.message}` : issue.message };
  });
  const first = described[0];
  // For the log: top-level field names the schema defines. An unsupported key names its parent object instead, since
  // the key itself is whatever the caller sent (an IP address, a token).
  const logField = [...new Set(issues.map(issue => issue.path[0]).filter((key): key is string => typeof key === 'string'))].join(', ');
  return { logField, message: first ? `Request fields are invalid: ${first.text}${described.length > 1 ? ` (and ${described.length - 1} more)` : ''}.` : 'Request fields are invalid.', field: [...new Set(described.flatMap(item => item.fields).filter(Boolean))].join(', ') };
}

function createShell(loadDocs: () => Promise<{ doc: Record<string, any>; createLlmsText: (doc: Record<string, any>) => string; createMarkdownDocs: (doc: Record<string, any>, operationId?: string) => string | null; createTagMarkdownDocs: (doc: Record<string, any>, slug: string) => string | null }>, registerOpenApi = false, allowPath?: (path: string) => boolean): App {
  const app = new OpenAPIHono<AppEnv>({ defaultHook(result) {
    if (!result.success) { const invalid = invalidFields(result.error.issues as readonly Issue[]); throw Object.assign(new ApiError(422, 'VALIDATION_FAILED', invalid.message, invalid.field), { logField: invalid.logField }); }
  } });
  if (registerOpenApi) {
    app.openAPIRegistry.registerComponent('securitySchemes', 'bearerAuth', { type: 'http', scheme: 'bearer', description: `A ${productName} API key. Credentials never belong in URLs.` });
    app.openAPIRegistry.registerComponent('securitySchemes', 'dashboardSession', { type: 'apiKey', in: 'cookie', name: 'nightmail.session_token', description: 'OIDC-authenticated HttpOnly session for local development. Unsafe requests require the canonical dashboard Origin. A browser holds one session per connected account (nightmail.session_token, then nightmail.session_token.1 to .4); X-Nightmail-Account (the account ID from getCurrentIdentity) chooses the one a request acts as, otherwise the browser default. A named account without a live session gets 401 ACCOUNT_SIGNED_OUT, never another account.' });
    app.openAPIRegistry.registerComponent('securitySchemes', 'secureDashboardSession', { type: 'apiKey', in: 'cookie', name: '__Host-nightmail.session_token', description: 'OIDC-authenticated Secure HttpOnly host-only session in production. Unsafe requests require the canonical dashboard Origin. A browser holds one session per connected account (__Host-nightmail.session_token, then __Host-nightmail.session_token.1 to .4); X-Nightmail-Account (the account ID from getCurrentIdentity) chooses the one a request acts as, otherwise the browser default. A named account without a live session gets 401 ACCOUNT_SIGNED_OUT, never another account.' });
  }
  const retiringRoutes = new Map<string, string>();
  const rawOpenapi = app.openapi;
  app.openapi = ((route, handler, hook) => {
    if (allowPath && !allowPath(route.path)) return app;
    const replacement = retiringOperations.get(route.operationId ?? '');
    if (route.operationId && replacement !== undefined) {
      retiringRoutes.set(route.method.toUpperCase() + ' ' + route.path.replace(/\{([^}]+)\}/g, ':$1'), route.operationId);
      route = { ...route, deprecated: true, description: [noticeText(replacement), route.description].filter(Boolean).join(' ') };
    }
    return rawOpenapi(registerOpenApi ? route : { ...route, hide: true }, handler, hook);
  }) as typeof app.openapi;
  app.use('*', async (c, next) => {
    const requestId = newRequestId(c.env);
    c.set('requestId', requestId); c.set('serverTimings', []); c.header('x-request-id', requestId); c.header('cache-control', 'no-store');
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) c.header(name, value);
    const start = Date.now(), startMono = performance.now();
    const enqueued = await countEnqueued(next);
    // Auth handlers return native Responses, so apply correlation/cache policy after dispatch too. The public docs
    // (OpenAPI, Markdown, llms.txt) keep the five-minute public cache their routes set, whether sign-ups are open
    // (public-stats.ts) its minute, and a linked campaign image (src/sending/linked-images.ts) its year; everything else is no-store.
    const publicDoc = c.res.headers.get('cache-control')?.startsWith('public, ') && (c.req.method === 'GET' && c.res.status === 200 && /^\/(?:openapi\.json|llms\.txt|docs\.md|docs\/(?:operations|tags)\/|v1\/public\/signups$)/.test(c.req.path)
      || ['GET', 'HEAD'].includes(c.req.method) && [200, 304].includes(c.res.status) && c.req.path.startsWith('/i/'));
    c.header('x-request-id', requestId); if (!publicDoc && !c.res.headers.get('cache-control')?.includes('no-store')) c.header('cache-control','no-store');
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) if (!c.res.headers.has(name)) c.header(name, value);
    const timings = c.get('serverTimings');
    if (c.get('actor') && timings.length) c.header('server-timing', timings.map(item => `${item.name};dur=${item.durationMs.toFixed(1)}`).join(', '));
    if (!(snsIngress(c.req.path) && [400,429].includes(c.res.status))) logRequest(c, Date.now() - start, startMono, retiringRoutes);
    // Wake only after this request committed jobs: each wake locks the shared job_schedule row and starts a drain.
    // SES owns its two lanes: a newly queued inbound receipt starts ingest; sending feedback uses its own queue.
    const wakeJobs = c.get('actor')?.wakeJobs;
    const wake = (wakeJobs || (enqueued > 0 && !['GET', 'HEAD', 'OPTIONS'].includes(c.req.method))) && c.req.path !== '/v1/events/ses' && c.req.path !== '/v1/events/mx' && !/^\/mcp(?:\/|$)/.test(c.req.path) && c.res.status < 300 ? c.env.wake : undefined;
    const actor = c.get('actor'), targets = actor?.dispatchTargets;
    const dispatch = targets?.size && c.res.status < 300 ? c.env.dispatch : undefined;
    if (!wake && !dispatch) return;
    const nudge = async (runtime: Runtime) => {
      if (wake) try { await runtime.wake?.(wakeJobs, actor?.wakeJobPool ?? (/^\/v1\/(?:inbound\/)?webhooks\//.test(c.req.path) ? 'webhook' : undefined)); } catch { log('warn', { requestId, code: 'QUEUE_WAKE_FAILED', message: 'The job is durable in Postgres; scheduler will recover it.' }); }
      if (dispatch && targets) for (const [region, { count, priority }] of targets) {
        try { await runtime.dispatch?.(region, actor.dispatchAccount?.aws_account_id, count, actor.dispatchAccount?.kind, priority, actor.dispatchAccount?.maxSendRate); } catch { log('warn', { requestId, code: 'DISPATCH_WAKE_FAILED', message: 'Queued mail is durable; the dispatcher polls and the scheduler pings it.' }); }
      }
    };
    if (c.env.deferNudge) c.env.deferNudge(nudge); else await nudge(c.env);
  });
  // After the request line's middleware, so a refused request is logged like any other.
  app.use('*', (c, next) => {
    if (requestHeaderNames('environment').some(name => { const v = c.req.raw.headers.get(name); return v !== null && v.trim().toLowerCase() !== 'live'; })) throw new ApiError(400, 'ENVIRONMENT_REMOVED', `Remove ${headerPrefix}Environment. SES simulation is configured for the deployment, not the request.`);
    return next();
  });
  app.use('/v1/*', async (c, next) => {
    // Operators and support grants only: every other caller gets the same 403 for any path here, real or not.
    if (operatorPath(c.req.path)) return (await wrapModuleLoad(() => import('./support/routes.js'))).operatorGate(c, next);
    if (supportPath(c.req.path)) return (await wrapModuleLoad(() => import('./support/routes.js'))).supportGate(c, next);
    if (c.req.path === '/v1/public/support-keys') return next();
    // Inbound authenticates its own address-scoped keys as well as live administrators.
    if (/^\/v1\/inboxes(?:\/|$)/.test(c.req.path) || c.req.path.startsWith('/v1/inbound/') || filteredInboxPasswords(c) || c.req.method === 'GET' && c.req.path.startsWith('/v1/objects/')) return next();
    // A UI note's screenshot link is its own short-lived credential (src/operator/ui-notes.ts), as is a stored preview's (src/sending/preview-images.ts).
    if (['GET', 'HEAD'].includes(c.req.method) && /^\/v1\/preview-images\/[^/]+$/.test(c.req.path)) return next();
    if (c.req.method === 'GET' && /^\/v1\/ui-notes\/screenshots\/[^/]+$/.test(c.req.path)) return next();
    // An agent's setup token and device code are its credentials (src/agent/setup.ts); the routes check them themselves.
    if (c.req.method === 'POST' && /^\/v1\/agent\/(?:setup|device|device\/token)$/.test(c.req.path)) return next();
    // The homepage's installation-wide aggregates, and whether sign-ups are open, are public; neither returns anything
    // workspace-scoped.
    if (c.req.path === '/v1/public/stats' || c.req.path === '/v1/public/signups') return next();
    // Forward recipients answer with the emailed link alone; the routes check the token themselves.
    if (['GET','HEAD','POST'].includes(c.req.method) && FORWARD_LINK.test(c.req.path)) return next();
    // Joining requires a verified session, not an existing membership. This endpoint
    // authenticates the invitation recipient directly and cannot authorize resource access.
    if (c.req.method === 'POST' && /^\/v1\/workspaces\/invitations\/[^/]+\/accept$/.test(c.req.path)) return next();
    // Reviewing that invitation before joining authenticates the same way and changes nothing.
    if (c.req.method === 'GET' && /^\/v1\/workspaces\/invitations\/[^/]+$/.test(c.req.path)) return next();
    // Reading and confirming an emailed support message authenticate the same way: its sender may have no workspace yet.
    // So does asking for a sign-in link to its address, the way through when the session's sign-in proves no mailbox.
    if ((c.req.method === 'GET' || c.req.method === 'POST') && /^\/v1\/support-conversations\/[^/]+\/claim$/.test(c.req.path)) return next();
    if (c.req.method === 'POST' && /^\/v1\/support-conversations\/[^/]+\/sign-in-link$/.test(c.req.path)) return next();
    // Being answered by email instead takes only the emailed link: the holder reads the conversation's mailbox (signed in or not).
    if (c.req.method === 'POST' && /^\/v1\/support-conversations\/[^/]+\/answer-by-email$/.test(c.req.path)) return next();
    // A support action is confirmed by the person it was proposed to, in its own workspace (src/support/actions.ts).
    if (c.req.method === 'GET' ? /^\/v1\/support-actions\/[^/]+$/.test(c.req.path) : c.req.method === 'POST' && /^\/v1\/support-actions\/[^/]+\/(?:confirm|decline)$/.test(c.req.path)) return next();
    // Provider redirects cannot carry a workspace header. This route authenticates the OIDC
    // session itself, then authorizes and selects the workspace from the signed return token.
    if (c.req.method === 'GET' && /^\/v1\/domains\/[^/]+\/dns-setup\/return\/[^/]+$/.test(c.req.path)) return next();
    if (snsIngress(c.req.path)) return next();
    // Stripe's webhook authenticates with its own signature (billing/stripe-webhook.ts).
    if (c.req.method === 'POST' && c.req.path === '/v1/billing/stripe') return next();
    return authenticate(c, next);
  });
  app.use('*', async (c, next) => {
    // MCP has its own streaming reader after OAuth; inbound authenticates its
    // own scoped keys. Unknown routes and public forms are not upload routes.
    if (c.req.path!=='/internal/v1/mail' && c.req.path!=='/internal/v1/mx' && c.req.path!=='/mcp' && !/^\/v1\/inboxes(?:\/|$)/.test(c.req.path) && !c.req.path.startsWith('/v1/inbound/')) {
      const matched=c.req.matchedRoutes.some(r=>r.method===c.req.method && !r.path.endsWith('*')) && !featureOff(c);
      // The raw-byte attachment upload reads and bounds its own body (a whole file, up to 25 MiB) once it holds the
      // isolate memory for it (sending/mime.ts), so it is not buffered here first.
      if (!(c.req.method==='POST' && c.req.path==='/v1/attachments/upload' && c.get('actor')))
        await boundRequestBody(c,snsIngress(c.req.path)||c.req.path==='/v1/billing/stripe'?512*1024:matched && c.get('actor')?bodyLimit(c):64*1024);
    }
    // Reserve isolate memory for contact-import previews before Hono parses the 5 MiB JSON body (after boundRequestBody
    // finished reading the wire bytes, so stalled slow uploads never hold a lease). Check domain scope, editContent
    // permission, and the per-minute preview limit first so rejected callers never queue other workspaces behind them.
    if (c.req.method === 'POST' && c.req.path === '/v1/contact-imports' && c.get('actor')) {
      if (c.get('actor')?.domains.length) throw unrestrictedRequired(c.get('actor'), restrictedArea(c.req.path), requiredOf(c));
      const identity = actor(c, 'editContent');
      if (await budgetExhausted(c.env, identity.workspaceId, 'imports:preview', IMPORT_PREVIEW_RATE_PER_MINUTE)) {
        c.header('Retry-After', '60');
        throw new ApiError(429, 'IMPORT_PREVIEW_RATE_LIMITED', `This workspace allows ${IMPORT_PREVIEW_RATE_PER_MINUTE} contact import previews per minute. Retry after the window resets.`, undefined, true);
      }
      const len = Number(c.req.raw.headers.get('content-length'));
      const bytes = importPreviewReservationBytes(Number.isFinite(len) && len > 0 ? len : 5 * 1024 * 1024);
      let lease: MemoryLease;
      try {
        lease = await reserveMemory(bytes, { route: 'import.preview', workspaceId: identity.workspaceId, signal: c.req.raw.signal, idleMs: 15_000, maxMs: 45_000, wsBusyCode: 'IMPORT_CONCURRENCY_LIMIT', busyCode: 'IMPORT_CONCURRENCY_LIMIT' });
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') { c.res = new Response(null, { status: 499 }); return; }
        if (err instanceof ApiError && (err.status === 429 || err.status === 503)) c.header('Retry-After', '1');
        throw err;
      }
      c.set('importLease', lease);
      try {
        await runInMemoryScope(bytes, async () => {
          if (c.req.raw.signal?.aborted) { c.res = new Response(null, { status: 499 }); return; }
          await next();
        }, () => lease.touch());
      } finally {
        if (!c.get('importLeaseTransferred')) lease.release();
      }
      return;
    }
    await next();
  });
  // Audience records have no sender domain; guard mutations as well, since their responses can contain the saved record.
  // A sender-domain grant can edit untargeted drafts, not operate on a workspace audience. Check before idempotency:
  // recorded launch responses also contain audience counts. The MCP listing uses the same predicate (core/access.ts).
  app.use('/v1/*', (c, next) => {
    const flows = c.env.config.flows === true;
    if (unrestrictedRoute(c.req.path, flows, c.env.config.senders === true) && c.get('actor')?.domains.length) throw unrestrictedRequired(c.get('actor'), restrictedArea(c.req.path, flows), requiredOf(c));
    return next();
  });
  // A key bound to a child sender only sends, as that sender (senders/gate.ts): every other path refuses it, before anything
  // reads or writes for the route.
  app.use('/v1/*', (c, next) => { const a = c.get('actor'); if (a?.senderId && !senderKeyRoute(c.req.method, c.req.path)) throw senderKeyRefusal(a.senderId); return next(); });
  app.use('/v1/*', (c, next) => { const refusal = agentSetupRefusal(c.get('actor'), c.req.path, c.req.method); if (refusal) throw refusal; return next(); });
  // Path guards are shared with the MCP listing (core/access.ts). Mailbox paths check receiving consent after mailboxAuth.
  app.use('/v1/*', (c, next) => receivingConsentRoute(c.req.path) && !mailboxRoute(c.req.path) && !filteredInboxPasswords(c) ? requireReceivingConsent(c, next) : next());
  // While flows or senders are off their routes are paths no route answers: after authentication and the refusals every path
  // gets (a sender-domain key's 403 on /v1/contacts/*), before anything that reads or writes for a route (idempotency claims).
  app.use('/v1/*', async (c, next) => featureOff(c) ? unmatched(c) : next());
  // Idempotency-Key on every create that does not handle it itself (inbound paths register their own after inbox auth).
  app.use('/v1/*', (c, next) => mailboxRoute(c.req.path) ? next() : authenticatedCreates(c, next));
  // These areas have read or send routes as well as manage routes. An MX member's
  // read/send scopes do not confer access to infrastructure or campaign delivery controls.
  app.use('/v1/*', (c, next) => {
    if (memberRefused(c.get('actor'), c.req.method, c.req.path)) throw denied('PERMISSION_DENIED', 'This operation requires a workspace owner or admin.', { ...requiredOf(c), person: 'admin' });
    return next();
  });
  const regions = async (c: Ctx, next: () => Promise<void>) => {
    c.env = await timed(c, 'region-db', () => withRegionSettings(c.env, c.get('actor').workspaceId));
    await next();
  };
  // Discovery, provisioning and the catalog load persisted settings themselves.
  app.on('GET', ['/v1/emails', '/v1/campaigns', '/v1/logs', '/v1/logs/facets'], (c, next) => c.req.query('region') ? regions(c, next) : next());
  const selfHostedRegions = (c: Ctx, next: () => Promise<void>) => c.env.config.multiTenant ? next() : regions(c, next);
  app.on('GET', ['/v1/settings/ses', '/v1/domains/:id'], selfHostedRegions);
  app.on('GET', '/v1/domains', (c, next) => c.req.query('region') !== undefined ? regions(c, next) : selfHostedRegions(c, next));
  app.on('POST', ['/v1/domains', '/v1/domains/:id/mail-from', '/v1/domains/:id/verify'], selfHostedRegions);
  app.on('DELETE', '/v1/domains/:id/mail-from', selfHostedRegions);
  // A campaign test needs none: the admission decision reads the workspace's regions in its own statement.
  app.on('POST', ['/v1/campaigns', ...['reviews', 'send', 'schedule', 'cancel', 'pause', 'resume', 'pacing'].map(action => `/v1/campaigns/:id/${action}`)], regions);
  app.on('PATCH', ['/v1/campaigns/:id', '/v1/campaigns/:id/archive'], regions);
  app.on('DELETE', '/v1/campaigns/:id', regions);
  app.onError(async (error, c) => {
    const requestId = c.get('requestId');
    const { known, invalidJson, conflict, transient, responseError: classified } = describeApiFailure(error);
    let responseError = classified;
    if(invalidJson && snsIngress(c.req.path)) {
      const peer=c.req.header(clientIpHeader)??'unknown';
      if(!allowMalformedSns(peer) || c.env.allowMalformedSns && !await c.env.allowMalformedSns(peer)) responseError=new ApiError(429,'PUBLIC_RATE_LIMITED','Too many malformed requests.',undefined,true);
    }
    // Messages, record keys and unsupported keys are caller text: log only the schema's own top-level field names.
    const field = responseError.logField !== undefined ? responseError.logField || undefined : schemaFields(responseError.field);
    // The request line (logRequest) carries the code; an unexpected failure also logs its stack.
    c.set('failure', { code: responseError.code, field, databaseCode: databaseCodeOf(error), origin: responseError.origin, attachmentTypes: responseError.attachmentTypes, reason: responseError.logReason, steps: responseError.logSteps });
    // Best effort, and never this request's failure: limitReached and dailyLimitAlert log what they could not queue.
    if (responseError.limitReachedFor) {
      await (await import('./auth/notices.js')).limitReached(c.env, responseError.limitReachedFor).catch(() => {});
      await (await import('./operator/alerts.js')).dailyLimitAlert(c.env, responseError.limitReachedFor).catch(() => {});
    }
    if (!known && responseError.status >= 500) logError(error, { requestId, route: routeOf(c), code: responseError.code, status: responseError.status });
    if (responseError.required) c.header(requiredHeader, requiredHeaderValue(responseError.required));
    if (responseError.resetAt) c.header('Retry-After', new Date(responseError.resetAt).toUTCString());
    else if (responseError.retryAfterSeconds !== undefined) c.header('Retry-After', String(Math.max(1, Math.ceil(responseError.retryAfterSeconds))));
    else if (transient || conflict || responseError.code === 'IDEMPOTENCY_IN_PROGRESS') c.header('Retry-After', '1');
    return c.json({ error: apiFailureBody(responseError, requestId) }, responseError.status as ContentfulStatusCode);
  });
  // An agent's guess gets what it needs to try again once, not again and again: that no route answers this, the closest
  // one or the methods this path takes (from this app's route table), and where every operation is listed. Not retryable.
  // Flows routes are not offered while flows are off, so no advice names one (flows/gate.ts).
  function unmatched(c: Ctx) {
    c.set('failure', { code: 'NOT_FOUND', unmatched: true });
    const routes = routeTable(app).filter(r => offered(c.env?.config, r));
    const advice = /^\/v1\//.test(c.req.path) ? unmatchedAdvice(routes, c.req.method, c.req.path) : null;
    if (advice?.details.allowedMethods) c.header('Allow', (advice.details.allowedMethods as string[]).join(', '));
    return c.json({ error: { code: 'NOT_FOUND', message: `Route not found: no endpoint answers ${c.req.method} on this path.${routeHint(c.req.method, c.req.path)}${advice ? ` ${advice.message}` : ''} Public operations are listed in /openapi.json, /llms.txt and /docs.md.`, requestId: c.get('requestId'), retryable: false, ...(advice ? { details: [advice.details] } : {}) } }, 404);
  }
  app.notFound(unmatched);
  // origin is PUBLIC_URL's, never the request's Host: the dashboard and Docs build every example and connection URL from it.
  // analytics: whether a signed-out dashboard page records its use (DASHBOARD_ANALYTICS); signed in, /v1/me says so.
  // security.txt (RFC 9116) for the hosted service; a self-hosted installation has its own contact, so it has none.
  // Renew Expires (at most a year ahead) before it passes.
  app.get('/.well-known/security.txt', c => {
    if (!c.env.config.multiTenant) notFound('Endpoint');
    c.header('content-type', 'text/plain; charset=utf-8');
    return c.body(`Contact: mailto:${addresses.security}\nExpires: 2027-11-20T00:00:00.000Z\nPreferred-Languages: en\nCanonical: ${new URL('/.well-known/security.txt', c.env.config.publicUrl).href}\n`);
  });
  app.get('/health', c => c.json({status:'ok',service:healthService,multiTenant:c.env.config.multiTenant,origin:new URL(c.env.config.publicUrl).origin,analytics:c.env.config.dashboardAnalytics===true}));
  // Deep readiness check: unlike /health (which answers in worker.ts without loading app modules or Postgres),
  // this exercises the full Worker bundle and runs a bounded read-only query against PostgreSQL.
  app.get('/health/ready', async c => {
    c.header('cache-control', 'no-store');
    try {
      await c.env.db.transaction(async tx => {
        await tx.execute(sql`SET LOCAL statement_timeout = '3s'`);
        await tx.execute(sql`SELECT 1`);
      }, { accessMode: 'read only' });
      return c.json({ status: 'ok', service: healthService, multiTenant: c.env.config.multiTenant, database: 'ok' }, 200);
    } catch {
      return c.json({ status: 'unready', service: healthService, multiTenant: c.env.config.multiTenant, database: 'unavailable' }, 503);
    }
  });
  app.get('/health/receiving', async c => {const h=await (await import('./domains/receiving/health.js')).cachedHealth(c.env);return c.json(h,h.status==='ok'?200:503);});
  app.get('/openapi.json', async c => { const { doc } = await loadDocs(); c.header('cache-control', 'public, max-age=300'); return c.json(doc); });
  const markdown = (c: Ctx, value: string) => { c.header('content-type', 'text/markdown; charset=utf-8'); c.header('cache-control', 'public, max-age=300'); return c.body(value); };
  app.get('/llms.txt', async c => { const { doc, createLlmsText } = await loadDocs(); return markdown(c, createLlmsText(doc)); });
  app.get('/docs.md', async c => { const { doc, createMarkdownDocs } = await loadDocs(); return markdown(c, createMarkdownDocs(doc)!); });
  app.get('/docs/operations/*', async c => {
    const old = oldDashboardReference(c.req.path, c.req.method);
    if (old) return old;
    const { doc, createMarkdownDocs } = await loadDocs(); const file = c.req.path.slice('/docs/operations/'.length); const operation = /^[A-Za-z][A-Za-z0-9_]{0,63}\.md$/.test(file) ? file.slice(0, -3) : ''; const value = operation ? createMarkdownDocs(doc, operation) : null; return value ? markdown(c, value) : c.json({ error: { code: 'NOT_FOUND', message: 'Documented operation not found.', requestId: c.get('requestId'), retryable: false } }, 404); });
  app.get('/docs/tags/*', async c => { const { doc, createTagMarkdownDocs } = await loadDocs(); const file = c.req.path.slice('/docs/tags/'.length); const value = /^[a-z0-9-]{1,64}\.md$/.test(file) ? createTagMarkdownDocs(doc, file.slice(0, -3)) : null; return value ? markdown(c, value) : c.json({ error: { code: 'NOT_FOUND', message: 'Documented tag not found.', requestId: c.get('requestId'), retryable: false } }, 404); });
  return app;
}

export async function createOpenApiApp(): Promise<App> {
  const full = createShell(lazyModule(() => import('./docs/openapi-docs.js').then(({ createOpenApiDocument, createLlmsText, createMarkdownDocs, createTagMarkdownDocs }) => ({
    doc: createOpenApiDocument(full), createLlmsText, createMarkdownDocs, createTagMarkdownDocs,
  }))), true);
  const [
    { registerMcpAuth }, { registerDashboardAuth }, { registerAudience }, { registerAudienceQuery },
    { registerTemplates }, { registerSending }, { registerOperations }, { registerSesRegions },
    { registerMailbox }, { registerWorkspaces }, { registerProviderConnections }, { registerMcp }, { registerPublicStats }, { registerOverviewSetup }, { registerOperator },
    { registerAudit }, { registerSupport, registerSupportOperator }, { registerSupportConversations }, { registerSupportInbox }, { registerUiNotes },
  ] = await wrapModuleLoad(() => Promise.all([
    import('./mcp/auth.js'), import('./auth/dashboard-session.js'), import('./audience/routes.js'), import('./audience/query.js'),
    import('./sending/templates.js'), import('./sending/routes.js'), import('./webhooks/operations.js'), import('./ses/regions.js'),
    import('./mailbox/routes.js'), import('./auth/workspaces.js'), import('./ses/byo/connections.js'), import('./mcp/server.js'), import('./analytics/public-stats.js'), import('./domains/overview-setup.js'), import('./operator/routes.js'),
    import('./auth/audit.js'), import('./support/routes.js'), import('./support/conversations.js'), import('./support/inbox.js'), import('./operator/ui-notes.js'),
  ]));
  const [{ registerBilling }, { registerStripeWebhook }, { registerNewsletters }, { registerAgentSetup }, { registerFeedback }, { registerTopics }, { registerFlowInputs }, { registerAppEvents }, { registerFlows }, { registerSenders }] = await wrapModuleLoad(() => Promise.all([import('./billing/routes.js'), import('./billing/stripe/webhook.js'), import('./campaigns/newsletters.js'), import('./agent/setup.js'), import('./agent/feedback.js'), import('./audience/topics.js'), import('./flows/inputs.js'), import('./flows/events.js'), import('./flows/routes.js'), import('./senders/routes.js')]));
  registerMcpAuth(full); registerDashboardAuth(full); registerAuth(full); registerAgentSetup(full); registerAudience(full); registerTopics(full); registerFlowInputs(full); registerAppEvents(full); registerFlows(full); registerAudienceQuery(full); registerNewsletters(full);
  registerTemplates(full); registerSending(full); registerOperations(full); registerSesRegions(full); registerMailbox(full);
  registerWorkspaces(full); registerProviderConnections(full); registerMcp(full); registerPublicStats(full); registerOverviewSetup(full); registerOperator(full);
  registerAudit(full); registerSupport(full); registerSupportOperator(full); registerSupportConversations(full); registerSupportInbox(full); registerUiNotes(full);
  registerBilling(full); registerStripeWebhook(full); registerFeedback(full); registerSenders(full);
  const [{ registerSupportNotes }, { registerSupportActions }, { registerAnalytics }, { registerAbuse }, { registerAbuseAlerts }, { registerSenderObservations }, { registerDiskAlert }, { registerHealth }, { registerGlass }, { registerLinkedImages }, { registerSupportStaffMail }, { registerFeedbackTriage }, { registerSupportAgents }] = await wrapModuleLoad(() => Promise.all([import('./support/notes.js'), import('./support/actions.js'), import('./analytics/routes.js'), import('./operator/abuse/clusters.js'), import('./operator/abuse/alerts.js'), import('./operator/abuse/sender-observations.js'), import('./operator/disk-alert.js'), import('./operator/health/routes.js'), import('./operator/glass.js'), import('./sending/linked-images.js'), import('./support/staff-mail.js'), import('./agent/feedback-triage.js'), import('./support/agents.js')]));
  registerSupportNotes(full); registerSupportActions(full); registerSupportStaffMail(full); registerFeedbackTriage(full); registerSupportAgents(full); registerAnalytics(full); registerAbuse(full); registerAbuseAlerts(full); registerSenderObservations(full); registerDiskAlert(full); registerHealth(full); registerGlass(full); registerLinkedImages(full);
  return full;
}

export type HttpApp = Pick<App, 'fetch'>;

export function createApp(options: { fallback?: MiddlewareHandler<AppEnv> } = {}): HttpApp {
  const getFullApp = lazyModule(() => createOpenApiApp());
  const loadDocs = lazyModule(() => Promise.all([getFullApp(), import('./docs/openapi-docs.js')]).then(([full, { createOpenApiDocument, createLlmsText, createMarkdownDocs, createTagMarkdownDocs }]) => ({
    doc: createOpenApiDocument(full), createLlmsText, createMarkdownDocs, createTagMarkdownDocs,
  })));
  let base: App | undefined;
  const getBase = () => {
    if (!base) {
      base = createShell(loadDocs);
      if (options.fallback) base.use('*', options.fallback);
    }
    return base;
  };
  const groupApps = new Map<RouteGroup, Promise<App>>();
  const getGroupApp = (group: RouteGroup): Promise<App> => {
    if (group === 'mcp') return getFullApp();
    let pending = groupApps.get(group);
    if (!pending) {
      pending = loadGroupRegistrar(group).then(register => {
        const sub = createShell(loadDocs, false, allowPathFor(group));
        register(sub);
        return sub;
      }).catch(error => { groupApps.delete(group); throw error; });
      groupApps.set(group, pending);
    }
    return pending;
  };
  return {
    fetch: (async (request: Request, env?: Runtime, executionCtx?: import('hono').ExecutionContext) => {
      const pathname = getPath(request);
      const group = routeGroupFor(pathname);
      // While flows or senders are off their group is not even loaded: the base shell answers, as for a path no route answers.
      if (!group || (group === 'flows' && env?.config?.flows !== true) || (group === 'senders' && env?.config?.senders !== true)) return getBase().fetch(request, env, executionCtx);
      let target: App;
      try { target = await getGroupApp(group); }
      catch (error) {
        if (!(error instanceof ModuleLoadError)) throw error;
        const requestId = id('req');
        // Log the route group, never the path: paths can carry bearer tokens (e.g. /unsubscribe/{token}).
        logError(error.cause ?? error, { event: 'request', requestId, route: `group:${group}`, method: request.method, status: 503, code: error.code });
        return secureResponse(Response.json(
          { error: { code: error.code, message: 'Server runtime is unavailable; use the request ID to inspect logs.', requestId, retryable: true } },
          { status: 503, headers: { 'x-request-id': requestId, 'cache-control': 'no-store' } },
        ));
      }
      return target.fetch(request, env, executionCtx);
    }) as App['fetch'],
  };
}
export const app: HttpApp = createApp();
