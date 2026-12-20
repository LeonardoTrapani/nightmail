import {mxCredentials,mxRingSetting} from './protocol/mx-keys.js';
import {gatewayLane,mxRequestLane} from './protocol/admission.js';
import { getPath } from 'hono/utils/url';
import { WorkerEntrypoint } from 'cloudflare:workers';
import type { Config, FeedbackItem, Runtime } from './core/types.js';
import { DispatcherShard, dispatcherName, shardCount, shardsForRate } from './sending/dispatcher-do.js';
import { CampaignRoom } from './campaigns/room.js';
import { durableInboxWake } from './mailbox/inboxes/wake.js';
import { ROOM_PEER_HEADER } from './campaigns/room-protocol.js';
import type { PlatformReply, SupportPlatformApi, SupportPlatformRpc } from './support/platform.js';
import * as admission from './core/admission.js';
import * as logging from './log.js';
import { healthService, legacySlugs, requestHeaderNames, setting } from './brand.js';
import { oldDashboardReference } from './docs/dashboard-reference.js';
import { isMissingComparePage, isMissingDocsPage, isMissingLegalPage, isPublicPage, movedPage, SITE_INDEX, withSiteIndex } from './docs/site-index.js';
import { linkHostRequest, sharedLinkPage } from './domains/link-hosts.js';
import { clientHeaders, originOrLocal, originRequest, workerResponse } from './adapters/origin-edge.js';
export { DispatcherShard, CampaignRoom };

// Keep top-level evaluation empty so cold-started isolates answer /health without
// loading OpenAPI/Zod schemas, Better Auth, MCP, Drizzle, pg or AWS SDK clients.
const fastSecure = admission.secureResponse;
// Edge rate limiters fail open on Cloudflare binding outages (matching allowPreview/allowAnalytics) so a limiter fault
// does not 503-brick auth or SNS ingress; per-key DB budgets and per-isolate caps still apply.
const allowLimit = (limiter: RateLimit, options: RateLimitOptions, code: string) =>
  limiter.limit(options).then(r => r.success, () => { logging.log('warn', { code }); return true; });

// A page this Worker answers from the static assets (the homepage, a dashboard route's shell, a page not found), as
// Workers Assets sent it but never transformed on the way, and compressed here, which no-transform stops Cloudflare
// doing: a Content-Encoding the client accepts has the runtime encode the body (brotli, else gzip). (no-transform kept
// Cloudflare's analytics beacon off these pages; Web Analytics is now off for the zone. The pages served before the
// Worker, the price, docs and legal pages, are compressed by Cloudflare.)
function untransformed(response: Response, request: Request, status = response.status): Response {
  const headers = new Headers(response.headers), cache = headers.get('cache-control') ?? 'public, max-age=0, must-revalidate';
  if (!/\bno-transform\b/.test(cache)) headers.set('cache-control', `${cache}, no-transform`);
  if ((response.status === 200 || response.status === 304) && !headers.has('content-encoding')) {
    const encoding = clientEncoding(request), etag = headers.get('etag');
    headers.append('vary', 'accept-encoding');
    // The encoded body is another representation of the file: its validator is weak (on the 304 too), as Cloudflare makes
    // it when it compresses. Workers Assets matches If-None-Match either way.
    if (encoding && etag?.startsWith('"')) headers.set('etag', `W/${etag}`);
    if (encoding && response.status === 200) { headers.set('content-encoding', encoding); headers.delete('content-length'); }
  }
  return fastSecure(new Response(response.body, { status, statusText: status === response.status ? response.statusText : '', headers }));
}

// What the client accepts. Cloudflare tells every Worker "br, gzip" and keeps the client's own header in
// cf.clientAcceptEncoding; with no-transform nothing on the way decodes a body for a client that can't, so the choice
// is made from the client's header (q=0 refuses a coding).
function clientEncoding(request: Request): 'br' | 'gzip' | null {
  const header = request.cf ? (typeof request.cf.clientAcceptEncoding === 'string' ? request.cf.clientAcceptEncoding : '') : request.headers.get('accept-encoding') ?? '';
  const accepted = new Set(header.toLowerCase().split(',').map(part => part.split(';'))
    .filter(([, ...params]) => !params.some(param => /^\s*q\s*=\s*0(?:\.0*)?\s*$/.test(param))).map(([coding]) => coding!.trim()));
  return accepted.has('br') ? 'br' : accepted.has('gzip') ? 'gzip' : null;
}

// Our own inbound mail server's key (protocol/mx.ts), only while it is on, as loadConfig decides: no lane of its own otherwise.
const mxInboundKey = (env: Env) => 'MULTI_TENANT' in env && env.MULTI_TENANT === 'true' && /^[a-z]{2}(?:-[a-z]+)+-\d$/.test(setting(env,'MX_INBOUND_REGION') ?? '')
  ? mxCredentials('MX_INBOUND_TOKEN' in env ? env.MX_INBOUND_TOKEN : undefined, mxRingSetting(env), 'PUBLIC_URL' in env ? env.PUBLIC_URL : undefined) : undefined;

// /llms.txt: the API's, with the website's own pages under its title when the dashboard build lists them (site-index.ts).
async function withSitePages(response: Response, assets: Fetcher, url: URL): Promise<Response> {
  const site = await assets.fetch(new Request(new URL(SITE_INDEX, url))).catch(() => null);
  if (!site?.ok || !site.headers.get('content-type')?.startsWith('text/plain')) return response;
  const headers = new Headers(response.headers);
  headers.delete('content-length');
  return new Response(withSiteIndex(await response.text(), await site.text()), { status: response.status, statusText: response.statusText, headers });
}

function initRuntimeDeps() {
  return Promise.all([
    import('pg'), import('drizzle-orm/node-postgres'), import('drizzle-orm/sql'),
    import('./config.js'), import('./adapters/storage.js'),
    import('./core/jobs.js'), import('./core/errors.js'), import('./core/http.js'), import('./log.js'),
    import('./adapters/browser-rendering.js'), import('./adapters/public-image.js'), import('./adapters/feedback-queue.js'),
  ]).then(([{ Pool }, { drizzle }, { sql }, { CONFIG_KEYS, loadConfig }, { r2Storage }, { followDueJobs, jobConcurrency, WAKE_SCHEDULE_KEY }, errors, http, logging, { browserImageRenderer }, { publicImageImporter }, { feedbackSink, settleFeedbackBatch, legacyFeedbackCutover, workWake, batchFirstDeliveryLag, metricsEffectiveLagMs }]) => ({
    Pool, drizzle, sql, CONFIG_KEYS, loadConfig, r2Storage, followDueJobs, jobConcurrency, WAKE_SCHEDULE_KEY, core: { ...errors, ...http, ...logging }, browserImageRenderer, publicImageImporter, feedbackSink, settleFeedbackBatch, legacyFeedbackCutover, workWake, batchFirstDeliveryLag, metricsEffectiveLagMs,
  }));
}
async function toModuleLoadError(error: unknown): Promise<never> {
  const core = await import('./core/errors.js').catch(() => null);
  throw core ? (error instanceof core.ModuleLoadError ? error : new core.ModuleLoadError(error)) : error;
}
let runtimeDepsPromise: ReturnType<typeof initRuntimeDeps> | undefined;
function loadRuntimeDeps() {
  return runtimeDepsPromise ??= initRuntimeDeps().catch(error => { runtimeDepsPromise = undefined; return toModuleLoadError(error); });
}
let appPromise: Promise<typeof import('./app.js')> | undefined;
function loadApp() {
  return appPromise ??= import('./app.js').catch(error => { appPromise = undefined; return toModuleLoadError(error); });
}
function loadHttpDeps() {
  return Promise.all([loadRuntimeDeps(), loadApp()]).then(([runtimeDeps, { app }]) => ({ ...runtimeDeps, app }));
}

// Derive mail-room shard count from the SES account's MaxSendRate (TARGET_SHARD_RATE = 25/s per shard), cached 60 s per isolate.
let nextShard: number | undefined;
let lastPriorityLagWrite = 0, lastPriorityLagHigh = false;
const rateCache = new Map<string, { rate: number; until: number }>();
const RATE_CACHE_MS = 60_000;
async function lookupDispatchRate(db: Runtime['db'], sql: Awaited<ReturnType<typeof loadRuntimeDeps>>['sql'], region: string, accountId?: string) {
  const { rows: [lim] } = await db.execute<{ rate: number | null }>(accountId
    ? sql`SELECT max_send_rate AS rate FROM provider_account_limits WHERE aws_account_id=${accountId} AND region=${region} AND max_send_rate>0`
    : sql`SELECT max(max_send_rate) AS rate FROM sending_region_limits WHERE region=${region} AND max_send_rate>0`);
  return typeof lim?.rate === 'number' && lim.rate > 0 ? lim.rate : undefined;
}
async function wakeDispatchers(env: Env, region: string, accountId?: string, emails?: number, kind?: 'shared' | 'byo', priority = false, maxSendRate?: number, lookupRate?: (region: string, accountId?: string) => Promise<number | undefined>, checkOwner = false, defaultRustPartitions: readonly string[] = []) {
  let ownerRows: readonly import('./operator/overrides.js').CachedOverride[] = [];
  let defaultRust: readonly string[] = [];
  let ownerMod: Pick<typeof import('./operator/overrides.js'), 'dispatchPartitionKey' | 'resolveDispatchOwner' | 'peekLiveDispatchLease'> | undefined;
  if (checkOwner && kind === 'shared' && accountId && env.HYPERDRIVE) {
    const ov = await import('./operator/overrides.js').catch(() => undefined);
    if (ov) {
      const now = Date.now();
      ownerRows = ov.peekDispatchOwnerOverrides(env.HYPERDRIVE, now);
      if (defaultRustPartitions.length && ov.hasFreshRuntimeOverrides(env.HYPERDRIVE, now)) {
        defaultRust = defaultRustPartitions;
      }
      if (ownerRows.length || defaultRust.length) {
        ownerMod = ov;
        const base = ov.dispatchPartitionKey(region, accountId);
        const hasShardRule = Boolean(base) && (
          ownerRows.some(r => r.scope && 'partition' in r.scope && r.scope.partition.startsWith(`${base}:`))
          || defaultRust.some(p => p.startsWith(`${base}:`))
        );
        if (base && !hasShardRule && ov.resolveDispatchOwner(ownerRows, base, now, defaultRust) === 'rust' && ov.peekLiveDispatchLease(env.HYPERDRIVE, base, now)) return;
      }
    }
  }
  const cacheKey = `${accountId ?? ''}:${region}`, now = Date.now();
  let rate = typeof maxSendRate === 'number' && Number.isFinite(maxSendRate) && maxSendRate > 0 ? maxSendRate : undefined;
  if (rate !== undefined) {
    if (rateCache.size > 256) rateCache.clear();
    rateCache.set(cacheKey, { rate, until: now + RATE_CACHE_MS });
  } else {
    const cached = rateCache.get(cacheKey);
    if (cached && cached.until > now) rate = cached.rate;
    else if (lookupRate) {
      const fetched = await lookupRate(region, accountId).catch(() => undefined);
      if (typeof fetched === 'number' && Number.isFinite(fetched) && fetched > 0) {
        rate = fetched;
        if (rateCache.size > 256) rateCache.clear();
        rateCache.set(cacheKey, { rate, until: now + RATE_CACHE_MS });
      }
    }
  }
  const fallback = kind === 'byo' ? 1 : shardCount('DISPATCH_SHARDS' in env ? env.DISPATCH_SHARDS : undefined);
  const count = shardsForRate(rate, fallback);
  let candidates = Array.from({ length: count }, (_, i) => i);
  if ((ownerRows.length || defaultRust.length) && ownerMod && accountId && env.HYPERDRIVE) {
    const now = Date.now();
    candidates = candidates.filter(index => {
      const key = ownerMod.dispatchPartitionKey(region, accountId, { index, count });
      return !key || ownerMod.resolveDispatchOwner(ownerRows, key, now, defaultRust) !== 'rust' || !ownerMod.peekLiveDispatchLease(env.HYPERDRIVE, key, now);
    });
    if (!candidates.length) return;
  }
  nextShard ??= Math.floor(Math.random() * 0x100000000);
  const indexes = emails !== undefined && emails <= 6 ? [candidates[nextShard++ % candidates.length]!] : candidates;
  for (let i = 0; i < indexes.length; i += 4) {
    await Promise.all(indexes.slice(i, i + 4).map(async index => {
      const identity = { accountId, region, shard: { index, count }, autoScale: true };
      const stub = env.DISPATCHER.get(env.DISPATCHER.idFromName(dispatcherName(identity)), { locationHint: 'enam' });
      const res = await stub.fetch(`https://dispatcher/wake?region=${encodeURIComponent(region)}&shard=${index}&count=${count}${accountId ? `&account=${encodeURIComponent(accountId)}` : ''}${kind ? `&kind=${kind}` : ''}${priority ? '&priority=1' : ''}&auto=1`);
      await res.body?.cancel();
    }));
  }
}

// An agent's read or save, told to the campaign's room (src/campaigns/room.ts) beside the request, never in its way. A
// room that says nobody is in it isn't asked again from this isolate for half a minute, so an agent polling a draft
// nobody has open wakes it at most twice a minute here and costs no query or storage. Names are kept for ten minutes,
// so a room with people in it takes one call; the first needs one lookup on a connection of its own. An agent the room
// heard from lately isn't reported again from here for a quarter of a minute (it stays on screen for two), unless it saved:
// a save (saved, its revision) always reaches a room with people in it, who read it at once.
const quietRooms = new Map<string, number>(), agentNames = new Map<string, { name: string; until: number }>(), reported = new Map<string, number>();
const QUIET_MS = 30_000, NAME_MS = 600_000, REPORTED_MS = 15_000;
async function roomVisit(env: Env, rooms: NonNullable<Env['CAMPAIGN_ROOMS']>, room: string, credential: string, lookup: (runtime: Runtime) => Promise<string | null>, saved?: number) {
  const now = Date.now(), visit = `${room}|${credential}`;
  if ((quietRooms.get(room) ?? 0) > now || (saved === undefined && (reported.get(visit) ?? 0) > now)) return;
  try {
    const stub = rooms.getByName(room);
    const id = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${room}:${credential}`))), n => n.toString(16).padStart(2, '0')).join('').slice(0, 16);
    let known = agentNames.get(credential);
    if (!known || known.until <= now) {
      if (!await stub.visit({ id })) { quiet(room, now); return; }
      known = { name: await withRuntime(env, lookup).catch(() => null) ?? 'An agent', until: now + NAME_MS };
      if (agentNames.size > 1000) agentNames.clear();
      agentNames.set(credential, known);
    }
    if (!await stub.visit({ id, name: known.name }, saved)) { quiet(room, now); return; }
    if (reported.size > 1000) reported.clear();
    reported.set(visit, now + REPORTED_MS);
  } catch { /* Presence is best-effort: the request it follows has already answered. */ }
}
function quiet(room: string, now: number) { if (quietRooms.size > 1000) quietRooms.clear(); quietRooms.set(room, now + QUIET_MS); }

// Every line names the Worker and the commit it runs (DEPLOY_SHA, set by .github/scripts/deploy-worker.sh).
function stampLogs(env: Env, core: Pick<typeof import('./log.js'), 'setLogContext'>) {
  core.setLogContext({ service: 'worker', deploy: (env as unknown as Record<string, unknown>).DEPLOY_SHA });
}

let cachedConfig: { key: string; config: Config } | undefined;
function configFor(env: Env, keys: readonly string[], loadConfig: (input: Record<string, unknown>) => Config): Config {
  const input: Record<string, unknown> = {};
  const record = env as unknown as Record<string, unknown>;
  for (const name of keys) if (name in record) input[name] = record[name];
  const key = JSON.stringify(input);
  if (cachedConfig?.key === key) return { ...cachedConfig.config };
  const config = loadConfig(input);
  cachedConfig = { key, config };
  return { ...config };
}

const queueName = (env: Env, key: 'FEEDBACK_QUEUE_NAME' | 'FEEDBACK_PRIORITY_QUEUE_NAME' | 'LEGACY_FEEDBACK_QUEUE_NAME' | 'FEEDBACK_DLQ_NAME' | 'LEGACY_FEEDBACK_DLQ_NAME' | 'WORK_QUEUE_NAME', fallback: string) => {
  const value: unknown = (env as unknown as Record<string, unknown>)[key];
  return typeof value === 'string' && value ? value : fallback;
};
/** Database connections for a drain of `concurrency` jobs, leaving `reserve` slots inside the six simultaneous
 *  outbound connections a Worker invocation may open for outbound HTTP/DO calls and background work. */
const poolSize = (concurrency: number, reserve = 2) => Math.max(1, Math.min(6 - reserve, concurrency + 1));
// Tracks wall time inside one Worker request's pg Pool (numbers only; never inspects SQL or parameters).
// Intervals and query timestamps are kept (bounded) so snapshot(since) scopes each internal or detached read
// (e.g. mcp/events.ts long-poll loops and nested /mcp calls) to [since, now] without mutating outer request totals.
const MAX_DB_TIMING_RECORDS = 2048;
const trimTiming = <T>(list: T[]) => { if (list.length >= MAX_DB_TIMING_RECORDS) list.splice(0, MAX_DB_TIMING_RECORDS >> 1); };
function dbTimer() {
  const span = () => {
    let active = 0, started = 0;
    const intervals: [number, number][] = [];
    return {
      enter: () => { if (active++ === 0) started = performance.now(); },
      leave: () => {
        const now = performance.now();
        if (active > 0 && --active === 0) {
          trimTiming(intervals);
          intervals.push([started, now]);
        }
        return now;
      },
      ms: (since: number, now: number) => {
        let busy = 0;
        for (let i = intervals.length - 1; i >= 0; i--) {
          const [s, e] = intervals[i]!;
          if (e <= since) break;
          busy += Math.min(e, now) - Math.max(s, since);
        }
        if (active > 0 && now > since) busy += now - Math.max(started, since);
        return Math.max(0, Math.round(busy));
      },
    };
  };
  const total = span(), connect = span();
  const queries: { startedAt: number; returnedAt?: number }[] = [];
  const attach = (pool: import('pg').Pool) => {
    const rawConnect = pool.connect.bind(pool);
    pool.connect = ((cb?: (err: Error | undefined, conn: import('pg').PoolClient | undefined, release: (release?: unknown) => void) => void) => {
      total.enter(); connect.enter();
      let settled = false;
      const done = () => { if (settled) return; settled = true; connect.leave(); total.leave(); };
      if (typeof cb === 'function') {
        try { return rawConnect((err, conn, release) => { done(); cb(err, conn, release); }); }
        catch (err) { done(); throw err; }
      }
      let res: Promise<import('pg').PoolClient>;
      try { res = rawConnect(); }
      catch (err) { done(); throw err; }
      res.then(done, done);
      return res;
    }) as typeof pool.connect;
    pool.on('connect', conn => {
      const pending = new Set<() => void>();
      conn.once('end', () => { for (const finish of [...pending]) finish(); });
      const rawQuery = conn.query.bind(conn) as (...args: unknown[]) => unknown;
      conn.query = ((...args: unknown[]) => {
        const record: { startedAt: number; returnedAt?: number } = { startedAt: performance.now() };
        trimTiming(queries);
        queries.push(record);
        total.enter();
        let settled = false;
        const finish = (returned: boolean) => {
          if (settled) return;
          settled = true;
          pending.delete(onEnd);
          const now = total.leave();
          if (returned) record.returnedAt = now;
        };
        const onEnd = () => finish(false);
        pending.add(onEnd);
        const last = args.length > 0 ? args[args.length - 1] : undefined;
        if (typeof last === 'function') {
          const cb = last as (...a: unknown[]) => unknown;
          args[args.length - 1] = (...a: unknown[]) => { finish(true); return cb(...a); };
          try { return rawQuery(...args); }
          catch (err) { finish(true); throw err; }
        }
        let res: unknown;
        try { res = rawQuery(...args); }
        catch (err) { finish(true); throw err; }
        if (res && typeof (res as Promise<unknown>).then === 'function') {
          (res as Promise<unknown>).then(() => finish(true), () => finish(true));
        } else {
          finish(true);
        }
        return res;
      }) as typeof conn.query;
    });
  };
  const snapshot = (since: number) => {
    const now = performance.now();
    let calls = 0, firstReturnedAt: number | undefined;
    for (let i = queries.length - 1; i >= 0; i--) {
      const q = queries[i]!;
      if (q.startedAt < since) break;
      calls++;
      if (q.returnedAt !== undefined && (firstReturnedAt === undefined || q.returnedAt < firstReturnedAt)) firstReturnedAt = q.returnedAt;
    }
    return {
      totalMs: total.ms(since, now),
      connectMs: connect.ms(since, now),
      ...(firstReturnedAt !== undefined ? { firstMs: Math.max(0, Math.round(firstReturnedAt - since)) } : {}),
      calls,
    };
  };
  return { attach, snapshot };
}
async function withRuntime<T>(env: Env, work: (runtime: Runtime) => Promise<T>, max = 1, ctx?: ExecutionContext): Promise<T> {
  const { Pool, drizzle, sql, CONFIG_KEYS, loadConfig, r2Storage, jobConcurrency, WAKE_SCHEDULE_KEY, core, browserImageRenderer, publicImageImporter, feedbackSink, workWake } = await loadRuntimeDeps();
  // Optional Worker variable, default two active jobs; six matches the platform's
  // simultaneous outbound-connection ceiling while the shared SES gate limits rate.
  const concurrency = jobConcurrency('JOB_CONCURRENCY' in env ? env.JOB_CONCURRENCY : undefined, 6);
  const config = configFor(env, CONFIG_KEYS, loadConfig);
  // Defer Hyperdrive/Pool creation until a handler actually touches db: missing-auth,
  // validation and cached responses never allocate a pool or touch Hyperdrive.
  let client: InstanceType<typeof Pool> | undefined;
  let instance: Runtime['db'] | undefined;
  const dbTiming = dbTimer();
  const getDb = () => {
    if (!instance) {
      client = new Pool({ connectionString: env.HYPERDRIVE.connectionString, connectionTimeoutMillis: 10000, max });
      dbTiming.attach(client);
      client.on('error', () => { /* An idle reset surfaces on the next query; teardown ignores it. */ });
      instance = drizzle(client);
    }
    return instance;
  };
  const db = new Proxy({} as Runtime['db'], {
    get(_target, prop) {
      const target = getDb();
      const value: unknown = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
    has(_target, prop) {
      return Reflect.has(getDb(), prop);
    },
  });
  const nudges: ((runtime: Runtime) => Promise<void>)[] = [];
  const rooms = env.CAMPAIGN_ROOMS;
  try {
    const notify = workWake(env.WAKE_QUEUE, concurrency);
    return await work({ db, dbTiming: dbTiming.snapshot, storage: r2Storage(env.ATTACHMENTS), config, mailR2: env.MAIL && { bucket:env.MAIL,name:setting(env,'MAIL_BUCKET')!,write:setting(env,'MAIL_STORE')==='r2' }, jwksCacheScope: env.HYPERDRIVE,
      allowSnsCertMiss: async peer => allowLimit(env.SNS_CERT_MISSES, { key: `bane:sns-miss:${await core.digest(peer)}` }, 'SNS_RATE_LIMIT_UNAVAILABLE'),
      allowMalformedSns: async peer => allowLimit(env.ADMISSION, { key: `bane:sns-malformed:${await core.digest(peer)}` }, 'ADMISSION_RATE_LIMIT_UNAVAILABLE'),
      // Weighted so a peer's 20 failed SNS verifications a minute spend the limiter's 6,000 (ses/sns-ingress.ts SnsFailureBudget).
      allowSnsFailure: async peer => allowLimit(env.ADMISSION, { key: `bane:sns-invalid:${await core.digest(peer)}`, delta: 300 } as RateLimitOptions, 'ADMISSION_RATE_LIMIT_UNAVAILABLE'),
      // 6,000 units of 16 KiB a minute per workspace in each location: about 94 MiB of preview memory, eight previews at the limit.
      // The per-isolate budget is the memory bound, so a limiter that rejects the weight fails open.
      allowPreview:(workspaceId,bytes)=>env.ADMISSION.limit({key:`bane:preview:${workspaceId}`,delta:Math.max(1,Math.ceil(bytes/16384))} as RateLimitOptions).then(r=>r.success,()=>{core.log('warn',{code:'PREVIEW_RATE_LIMIT_UNAVAILABLE'});return true;}),
      allowFeedbackTopic: arn => allowLimit(env.ADMISSION, { key: `feedback:${arn}` }, 'ADMISSION_RATE_LIMIT_UNAVAILABLE'),
      // Dashboard analytics (src/analytics/routes.ts): their own bucket and limiter where the config binds them. A limiter that
      // fails lets the batch through; the per-process cap still applies.
      analyticsStorage: env.ANALYTICS ? r2Storage(env.ANALYTICS) : undefined,
      allowAnalytics: env.ANALYTICS_INGEST ? peer => env.ANALYTICS_INGEST!.limit({ key: `analytics:${peer}` }).then(r => r.success, () => true) : undefined,
      // The database disk alert (src/operator/disk-alert.ts): one card a minute per threshold. A limiter that fails lets the card through.
      allowDiskAlert: env.DISK_ALERT ? key => env.DISK_ALERT!.limit({ key: `disk-alert:${key}` }).then(r => r.success, () => true) : undefined,
      // Campaign rooms (src/campaigns/room.ts). A room answers the upgrade itself; the person rides in a header only this builds.
      campaignRooms: rooms && {
        connect: (name, person) => { quietRooms.delete(name); return rooms.getByName(name).fetch('https://room/connect', { headers: { upgrade: 'websocket', [ROOM_PEER_HEADER]: encodeURIComponent(JSON.stringify(person)) } }); },
        visit: (name, credential, lookup, saved) => { const visit = roomVisit(env, rooms, name, credential, lookup, saved); if (ctx) ctx.waitUntil(visit); },
      },
      startLogFacetFold: ctx ? slot => afterwards(env,ctx,async independent => { await (await import('./logs/fold.js')).foldLogFacetSlot(independent,slot); }) : undefined,
      startLogFacetAggregate: ctx ? workspace => afterwards(env,ctx,async independent => {
        try { await (await import('./logs/worker.js')).runFacetAggregateTurn(independent.db,workspace); }
        catch { core.log('warn',{code:'LOG_FACET_AGGREGATE_FAILED',workspaceId:workspace}); }
      }) : undefined,
      placementEdge:{probesPerJob:Math.min(3,Math.floor(6/concurrency))}, deferNudge: ctx ? pending => { nudges.push(pending); } : undefined,
      // Inbox long polls wait on their workspace's object in the dispatcher namespace and end as mail is stored.
      inboxWake: durableInboxWake(env.DISPATCHER),
      deprecatedCallScope: env.HYPERDRIVE,
      detach: ctx ? detached => { const run = withRuntime(env, detached, 1, ctx); ctx.waitUntil(run.catch(() => {})); return run; } : undefined, wake: async (readyJobs = 1, immediate) => {
      if (immediate === 'webhook' && env.WEBHOOK_QUEUE) return workWake(env.WEBHOOK_QUEUE,concurrency)(readyJobs);
      if (immediate || readyJobs > concurrency) return notify(readyJobs);
      // Only orchestration singletons coalesce. Delay past the window so the signal cannot
      // be consumed before a later coalesced commit; callback delivery never waits here.
      const reserved = await db.execute<{ wake_not_before: string }>(sql`INSERT INTO job_schedule(workspace_id, wake_not_before)
        VALUES (${WAKE_SCHEDULE_KEY}, clock_timestamp() + interval '1 second')
        ON CONFLICT (workspace_id) DO UPDATE SET wake_not_before = clock_timestamp() + interval '1 second'
        WHERE job_schedule.wake_not_before IS NULL OR job_schedule.wake_not_before <= clock_timestamp()
        RETURNING wake_not_before::text`);
      const fence = reserved.rows[0]?.wake_not_before;
      if (!fence) { core.log('info', { code: 'QUEUE_WAKE_COALESCED', readyJobs }); return; }
      try { await env.WAKE_QUEUE.send({ kind: 'wake' }, { delaySeconds: 1 }); }
      catch (error) {
        try { await db.execute(sql`UPDATE job_schedule SET wake_not_before = NULL WHERE workspace_id = ${WAKE_SCHEDULE_KEY} AND wake_not_before = ${fence}::timestamptz`); }
        catch { /* Preserve the send error; this reservation also expires on its own. */ }
        throw error;
      }
      core.log('info', { code: 'QUEUE_WAKE', readyJobs, messages: 1 });
    // Local Worker dispatch queues residual mail (mcp_, attachments, raw, deferredCampaign, v5, etc.)
    // that Rust skips, so wake shards even while dispatch.owner === 'rust'.
    }, dispatch: (region, accountId, emails, kind, priority, maxSendRate) => wakeDispatchers(env, region, accountId, emails, kind, priority, maxSendRate, (r, a) => lookupDispatchRate(db, sql, r, a)), feedback: feedbackSink(env.FEEDBACK_QUEUE, config.authSecret, env.FEEDBACK_PRIORITY_QUEUE), renderHtmlImage: browserImageRenderer(env.BROWSER), importPublicImage: publicImageImporter() });
  } finally {
    if (client) {
      if (ctx) ctx.waitUntil(client.end().catch(() => {}));
      else await client.end();
    }
    // Dispatch and immediate webhook nudges open no database connection.
    if (ctx && nudges.length) afterwards(env, ctx, async runtime => { for (const nudge of nudges) await nudge(runtime); });
  }
}
/** At most two background tasks run in parallel per Worker invocation, sharing one bounded pool. */
const AFTERWARDS_CONCURRENCY = 2;
/** Outer pool for scheduled(): steps run sequentially and afterwards() uses up to AFTERWARDS_CONCURRENCY beside it. */
const SCHEDULED_POOL = 2;
type BackgroundRunner = {
  env: Env;
  queue: ((runtime: Runtime) => Promise<unknown>)[];
  running: boolean;
  wake?: () => void;
};
const backgroundRunners = new WeakMap<ExecutionContext, BackgroundRunner>();
// Optional background work shares one invocation-scoped bounded pool and never delays its caller or
// crosses Cloudflare Worker requests. Health samples may be lost; durable Logs tickets have their own recovery cadence.
function afterwards(env: Env, ctx: ExecutionContext | undefined, work: (runtime: Runtime) => Promise<unknown>) {
  try {
    if (typeof ctx?.waitUntil !== 'function') return;
    let runner = backgroundRunners.get(ctx);
    if (!runner) { runner = { env, queue: [], running: false }; backgroundRunners.set(ctx, runner); }
    runner.env = env;
    runner.queue.push(work);
    if (runner.running) { runner.wake?.(); return; }
    runner.running = true;
    const drain = (async () => {
      try {
        while (runner.queue.length) {
          await withRuntime(runner.env, async runtime => {
            await new Promise<void>(resolve => {
              let active = 0, settled = false;
              const finish = () => { if (!settled && active === 0 && runner.queue.length === 0) { settled = true; runner.wake = undefined; resolve(); } };
              const pump = () => {
                while (active < AFTERWARDS_CONCURRENCY && runner.queue.length) {
                  const task = runner.queue.shift()!;
                  active++;
                  void Promise.resolve()
                    .then(() => task({ ...runtime, config: { ...runtime.config } }))
                    .catch(() => { /* Background failures do not fail the served request or queue event. */ })
                    .finally(() => { active--; pump(); finish(); });
                }
                finish();
              };
              runner.wake = pump;
              pump();
            });
          }, AFTERWARDS_CONCURRENCY);
        }
      } catch {
        runner.queue.length = 0;
        /* Background failures do not fail the served request or queue event. */
      } finally {
        runner.wake = undefined;
        runner.running = false;
      }
    })();
    try { ctx.waitUntil(drain); }
    catch { runner.queue.length = 0; runner.wake = undefined; runner.running = false; }
  } catch { /* Background failures do not fail the served request or queue event. */ }
}
// What this isolate counted (its jobs' database errors, its error lines), at most every 20 seconds.
async function flushDueCounters(env: Env, ctx: ExecutionContext | undefined) {
  try { const { countersDue, flushCounters } = await import('./operator/health/counters.js'); if (countersDue()) afterwards(env, ctx, runtime => flushCounters(runtime.db)); } catch { /* Counted again with the next batch. */ }
}
const overrideRefreshGate = new WeakMap<object, number>();
async function refreshDueOverrides(env: Env, ctx: ExecutionContext | undefined) {
  const scope = env.HYPERDRIVE;
  if (!scope) return;
  const now = Date.now();
  if ((overrideRefreshGate.get(scope) ?? 0) > now) return;
  overrideRefreshGate.set(scope, now + 5_000);
  let claimed = 0;
  let release: ((s: object | undefined, token: number) => void) | undefined;
  try {
    const { claimRuntimeOverridesRefresh, releaseRuntimeOverridesRefresh, loadRuntimeOverrides } = await import('./operator/overrides.js');
    release = releaseRuntimeOverridesRefresh;
    const lease = claimed = claimRuntimeOverridesRefresh(scope);
    if (!lease) return;
    overrideRefreshGate.set(scope, Date.now() + 10_000);
    afterwards(env, ctx, async runtime => {
      try { await loadRuntimeOverrides(runtime); }
      finally { releaseRuntimeOverridesRefresh(scope, lease); }
    });
    claimed = 0;
  } catch { /* Fail-closed; next request retries after backoff. */ }
  finally { if (claimed) release?.(scope, claimed); }
}
/**
 * The support platform's service-binding entrypoint (api/README.md "Support integration"): the bane-support Worker in
 * the same account binds `{ service: "bane-production" | "bane-dev", entrypoint: "SupportPlatform" }` and calls these
 * methods over RPC. There is no token: only a Worker whose deployed config declares this binding can reach it. Every call
 * runs through the normal routes (validation, audit, budgets) as `service:bane-support`, on its own admission lane.
 */
/** Connections per support platform call: support reads (the context summary, a request's trace) run their queries in
 *  parallel. Within the six simultaneous outbound connections a Worker invocation may open (a trace also asks Workers Logs). */
const SUPPORT_POOL = 4;
export class SupportPlatform extends WorkerEntrypoint<Env> implements SupportPlatformRpc {
  private async platform(): Promise<SupportPlatformApi> {
    const [{ app, core }, { supportPlatform, platformRuntime }, { CONFIG_KEYS, loadConfig }] = await Promise.all([loadHttpDeps(), import('./support/platform.js'), import('./config.js')]);
    stampLogs(this.env, core);
    const config = () => configFor(this.env, CONFIG_KEYS, loadConfig);
    // The conversation of a request() call rides on the runtime, like the caller: no HTTP request can set either.
    return supportPlatform(async (request, conversation) => {
      if (!(await allowLimit(this.env.ADMISSION, { key: 'bane:support-platform' }, 'ADMISSION_RATE_LIMIT_UNAVAILABLE'))) return core.admissionDenied({ limiter: 'worker' });
      return withRuntime(this.env, async runtime => app.fetch(request, { ...runtime, ...platformRuntime(conversation) }), SUPPORT_POOL, this.ctx);
    }, config);
  }
  async verifyWake(token: string, conversationId: string) { return (await this.platform()).verifyWake(token, conversationId); }
  async verifyFile(token: string, conversationId: string, attachmentId: string) { return (await this.platform()).verifyFile(token, conversationId, attachmentId); }
  async verifyHandoff(token: string) { return (await this.platform()).verifyHandoff(token); }
  async registerConversation(body: Parameters<SupportPlatformApi['registerConversation']>[0]) { return (await this.platform()).registerConversation(body); }
  async closeConversation(conversationId: string) { return (await this.platform()).closeConversation(conversationId); }
  async request<T = unknown>(conversationId: string, method: string, path: string, body?: unknown): Promise<PlatformReply<T>> { return (await this.platform()).request<T>(conversationId, method, path, body); }
  async mirrorMessages(conversationId: string, messages: Parameters<SupportPlatformApi['mirrorMessages']>[1]) { return (await this.platform()).mirrorMessages(conversationId, messages); }
  async mirrorState(conversationId: string, state: Parameters<SupportPlatformApi['mirrorState']>[1]) { return (await this.platform()).mirrorState(conversationId, state); }
  async inboxState(conversationId: string) { return (await this.platform()).inboxState(conversationId); }
  async pullOutbox(conversationId?: string) { return (await this.platform()).pullOutbox(conversationId); }
  async generalAnswers(conversationId?: string) { return (await this.platform()).generalAnswers(conversationId); }
  async filedConversation(conversationId: string) { return (await this.platform()).filedConversation(conversationId); }
  async markDelivery(conversationId: string, messageId: string, status: 'sent' | 'failed') { return (await this.platform()).markDelivery(conversationId, messageId, status); }
  async staffMail() { return (await this.platform()).staffMail(); }
  async staffMailSent(key: string, sent: { threadId: string; messageId: string }) { return (await this.platform()).staffMailSent(key, sent); }
  async staffMailFailed(key: string, failed: { code: string }) { return (await this.platform()).staffMailFailed(key, failed); }
  async staffMailReply(messageId: string, team: string | null) { return (await this.platform()).staffMailReply(messageId, team); }
  async feedbackDue(limit: number) { return (await this.platform()).feedbackDue(limit); }
  async feedbackRequest(conversationId: string, requestId: string) { return (await this.platform()).feedbackRequest(conversationId, requestId); }
  async feedbackRelated(conversationId: string) { return (await this.platform()).feedbackRelated(conversationId); }
  async feedbackTriage(conversationId: string, note: Parameters<SupportPlatformApi['feedbackTriage']>[1]) { return (await this.platform()).feedbackTriage(conversationId, note); }
  async feedbackUsage(conversationId: string, usage: Parameters<SupportPlatformApi['feedbackUsage']>[1]) { return (await this.platform()).feedbackUsage(conversationId, usage); }
  async agentAnswersDue(limit: number) { return (await this.platform()).agentAnswersDue(limit); }
  // A plain fetch to the entrypoint answers nothing: the methods above are the whole surface.
  override async fetch() { return new Response(null, { status: 404 }); }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
      if (request.method === 'GET' || request.method === 'HEAD') { url.protocol = 'https:'; return fastSecure(Response.redirect(url.toString(), 301)); }
      return fastSecure(Response.json({ error: { code: 'HTTPS_REQUIRED', message: 'Use HTTPS.', retryable: false } }, { status: 403, headers: { 'cache-control': 'no-store' } }));
    }
    const pathname = getPath(request);
    // The events host (BYO_EVENTS_ORIGIN) takes AWS's signed notifications and nothing else.
    let eventsHost: string | undefined; try { eventsHost = new URL(String((env as { BYO_EVENTS_ORIGIN?: unknown }).BYO_EVENTS_ORIGIN)).host; } catch { eventsHost = undefined; }
    if (eventsHost && url.host === eventsHost && pathname !== '/health' && !(request.method === 'POST' && (pathname === '/v1/events/ses' || pathname === '/v1/events/cloudformation' || pathname === '/v1/events/mx'))) return fastSecure(new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } }));
    // The link domain and customers' own link hosts (src/domains/link-hosts.ts) answer the links in customer mail and nothing else.
    // With either on, every host that is none of this installation's own came through the link zone's route.
    const own = [String((env as { PUBLIC_URL?: unknown }).PUBLIC_URL), ...String((env as { PREVIOUS_PUBLIC_URLS?: unknown }).PREVIOUS_PUBLIC_URLS ?? '').split(',')]
      .flatMap(origin => { try { return [new URL(origin.trim()).hostname]; } catch { return []; } }).concat(eventsHost ? [eventsHost.replace(/:\d+$/, '')] : []);
    const info = own.includes(url.hostname) ? null : sharedLinkPage(request, setting(env, 'LINK_HOST'));
    if (info) return fastSecure(info);
    const linkAnswer = linkHostRequest(!!setting(env, 'LINK_HOST') || !!setting(env, 'LINK_SAAS_ZONE_ID') && !!setting(env, 'LINK_SAAS_TOKEN'), url.hostname, pathname, own);
    if (linkAnswer === 'missing') return fastSecure(new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } }));
    // A name of the zone that isn't this Worker's (dev, support, media): the zone-wide route runs before its custom domain
    // or bucket, so it goes on to them unchanged (a subrequest to the same zone skips the route).
    if (linkAnswer === 'pass') return fetch(request);
    const linkHost = linkAnswer === 'link';
    if (pathname === '/health' && (request.method === 'GET' || request.method === 'HEAD') && !requestHeaderNames('environment').some(name => request.headers.has(name))) {
      const requestId = `req_${crypto.randomUUID().replaceAll('-', '')}`;
      const multiTenant = ('MULTI_TENANT' in env ? env.MULTI_TENANT : undefined) === 'true', analytics = (env as unknown as { DASHBOARD_ANALYTICS?: unknown }).DASHBOARD_ANALYTICS === 'on';
      // The installation's canonical origin (PUBLIC_URL), never the request's Host; omitted if PUBLIC_URL isn't a URL.
      let origin: string | undefined; try { origin = new URL(String((env as { PUBLIC_URL?: unknown }).PUBLIC_URL)).origin; if (origin === 'null') origin = undefined; } catch { origin = undefined; }
      return fastSecure(new Response(request.method==='HEAD'?null:JSON.stringify({status:'ok',service:healthService,multiTenant,...(origin ? { origin } : {}),analytics}), { headers: { 'content-type': 'application/json; charset=UTF-8', 'cache-control': 'no-store', 'x-request-id': requestId } }));
    }
    if (!linkHost && pathname.startsWith('/docs/') && (request.method === 'GET' || request.method === 'HEAD')) {
      const old = oldDashboardReference(pathname, request.method);
      if (old) return fastSecure(old);
    }
    const staticDoc = (request.method === 'GET' || request.method === 'HEAD') && (['/openapi.json', '/docs.md', '/llms.txt'].includes(pathname) || pathname.startsWith('/docs/operations/') || pathname.startsWith('/docs/tags/'));
    const assets = (env as unknown as { ASSETS?: Fetcher }).ASSETS;
    if (assets && (request.method === 'GET' || request.method === 'HEAD') && !staticDoc && !linkHost && !/^\/(?:health|v1|api|mcp|\.well-known|unsubscribe|internal|i)(?:\/|$)/.test(pathname)) {
      // Existing files are served asset-first. Only dashboard routes get the shell on a miss. "/" on a hosted
      // installation is the homepage: home.html, the dashboard's shell with the homepage's first screen painted in it
      // (app/home-tv.ts); Workers Assets answers /home with it.
      // A hashed build file, a link-preview card (og/<name>-<hash>.png: app/link-card.ts) or a font that isn't there is not
      // found, never the shell: app/public/_headers gives /assets/* and /fonts/* a lifetime only on the files that exist.
      if (/^\/(?:assets|og|fonts)\//.test(pathname)) return fastSecure(new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } }));
      const home = pathname === '/' && ('MULTI_TENANT' in env ? env.MULTI_TENANT : undefined) === 'true';
      if (home) { const page = await assets.fetch(new Request(new URL('/home', url), request)); if (page.ok || page.status === 304) return untransformed(page, request); }
      // The price, comparison, docs and legal pages are files, served before this Worker (wrangler configs: not in
      // run_worker_first); one reaches it only when there is no such file: not found below, or moved.
      const shell = await assets.fetch(new Request(new URL('/', url), request));
      // An operation's reference page under its old name moves to the new one (site-index.ts, RENAMED_OPERATIONS), and
      // /alternatives to /compare (movedPage).
      const renamed = movedPage(pathname);
      if (renamed) return fastSecure(new Response(null, { status: 301, headers: { location: renamed + url.search, 'cache-control': 'public, max-age=3600' } }));
      // A comparison the build has no page for (app/price-pages.ts writes one per entry, served before the Worker): not
      // found, so search engines drop it rather than index the dashboard's shell under its address (a soft 404). The
      // shell still says so to a person: its price pages show "Page not found" for an unknown comparison. So is an operation
      // or a legal document with no page (app/site-pages.ts).
      if (isMissingComparePage(pathname) || isMissingDocsPage(pathname) || isMissingLegalPage(pathname)) return untransformed(shell, request, 404);
      // A signed-in screen (site-index.ts): a crawler sees the sign-in under its address, so it stays out of search.
      const page = untransformed(shell, request);
      if (!isPublicPage(pathname)) page.headers.set('x-robots-tag', 'noindex');
      return page;
    }
    // A linked campaign image or score card (src/sending/linked-images.ts) is the same bytes for every reader: once answered, the
    // route has written it to this colo's cache, and it is answered again from there before admission, the database or storage.
    if (request.method === 'GET' && pathname.startsWith('/i/') && typeof caches !== 'undefined') {
      const kept = await (caches as unknown as { default: Cache }).default.match(new Request(url.origin + pathname)).catch(() => undefined);
      if (kept) return kept;
    }
    try {
      stampLogs(env, logging);
      const admissionStarted = performance.now();
      const address = admission.admissionPeer(request.headers.get('CF-Connecting-IP') ?? '127.0.0.1');
      const admissionKey = admission.admissionKey(address, request.headers.get('CF-Worker'));
      const peer = await admission.digest(admissionKey);
      // SNS shares egress IPs across subscriptions. This byte-bounded route
      // verifies the signature before looking up a topic or queuing feedback.
      const feedbackIngress = admission.snsIngress(pathname) && request.method === 'POST';
      const lane = gatewayLane(request.method,pathname,request.headers,'MAILGW_API_TOKEN' in env ? env.MAILGW_API_TOKEN : undefined)
        ?? await mxRequestLane(request,pathname === '/internal/v1/mx' ? mxInboundKey(env) : undefined);
      if (!feedbackIngress && !(await allowLimit(env.ADMISSION, { key: lane ?? `${legacySlugs[0]}:default:${peer}` }, 'ADMISSION_RATE_LIMIT_UNAVAILABLE'))) return admission.admissionDenied({ limiter: 'worker' });
      const admissionMs = performance.now() - admissionStarted;
      const headers = clientHeaders(request, address);
      // A browser's WebSocket can't send headers: the campaign room's upgrade names its account and workspace in the query,
      // which stand in for the headers the dashboard sends with every other request (campaigns/routes.ts, the room route).
      if (/^\/v1\/campaigns\/[^/]+\/room$/.test(pathname) && request.headers.get('upgrade')?.toLowerCase() === 'websocket') {
        for (const name of ['account', 'workspace']) { const value = url.searchParams.get(name); if (value && !requestHeaderNames(name).some(header => headers.has(header))) headers.set(requestHeaderNames(name)[0]!, value); }
      }
      const cf = (request as Request & { cf?: { asn?: unknown; country?: string; botManagement?: { verifiedBot?: boolean; score?: number } } }).cf;
      const runtimeStarted = performance.now();
      // Cross-zone Workers share an egress IP. Keep their per-zone buckets at the edge.
      const origin = admissionKey === address ? originRequest(env, request, url, headers) : undefined;
      // Don't initialize the OpenAPI routes, database drivers or SDKs just to forward a request.
      const local = async (body?: ArrayBuffer) => {
        const { app } = await loadHttpDeps();
        const req = body !== undefined
          ? new Request(request.url, { method: request.method, headers, body, redirect: request.redirect })
          : new Request(request, { headers });
        if (staticDoc) return app.fetch(req, {} as Runtime);
        return withRuntime(env, async runtime =>
          app.fetch(req, pathname === '/internal/v1/analytics' ? { ...runtime, analyticsPeer: {
            ip: request.headers.get('CF-Connecting-IP') ?? '', country: cf?.country,
            bot: cf?.botManagement?.verifiedBot === true || (cf?.botManagement?.score ?? 100) === 1,
          } } : runtime), 1, ctx);
      };
      const waitUntil = typeof ctx?.waitUntil === 'function' ? (promise: Promise<unknown>) => ctx.waitUntil(promise) : undefined;
      let response = staticDoc ? await local() : await admission.guardPublicRequest(pathname, headers, peer,
        () => origin ? originOrLocal(origin, env, runtimeStarted, local, {
          waitUntil,
          onWake: wake => afterwards(env, ctx, async runtime => {
            // Origin 202 wakes only come from Rust-native sends, so skip shards owned by Rust with a live cached lease.
            // Warm the 15s override and 10s lease isolate caches here (0 DB queries while warm).
            const checkOwner = runtime.config.multiTenant && runtime.config.liveEnabled && Boolean(runtime.config.aws);
            let defaultRust: readonly string[] = [];
            if (checkOwner && wake.dispatch.length) {
              const ov = await import('./operator/overrides.js').catch(() => undefined);
              if (ov) {
                const rows = await ov.loadRuntimeOverrides(runtime).catch(() => undefined);
                if (rows) {
                  const now = Date.now();
                  const configured = runtime.config.dispatch.rustPartitions ?? [];
                  if (configured.length && ov.hasLoadedRuntimeOverrides(runtime)) defaultRust = configured;
                  const hasRustRow = rows.some(r => r.key === 'dispatch.owner' && r.value === 'rust');
                  if (hasRustRow || defaultRust.length) {
                    const leaseKeys = new Set<string>();
                    for (const target of wake.dispatch) {
                      if (!target.accountId) continue;
                      const base = ov.dispatchPartitionKey(target.region, target.accountId);
                      if (!base) continue;
                      if (hasRustRow || (defaultRust.includes(base) && ov.resolveDispatchOwner(rows, base, now, defaultRust) === 'rust')) {
                        leaseKeys.add(base);
                      }
                      for (const key of defaultRust) {
                        if (key.startsWith(`${base}:`) && ov.resolveDispatchOwner(rows, key, now, defaultRust) === 'rust') {
                          leaseKeys.add(key);
                        }
                      }
                    }
                    if (leaseKeys.size) await Promise.allSettled([...leaseKeys].map(key => ov.hasLiveDispatchLease(runtime, key)));
                  }
                }
              }
            }
            const lookupRate = async (r: string, a?: string) => lookupDispatchRate(runtime.db, (await loadRuntimeDeps()).sql, r, a);
            for (const target of wake.dispatch) {
              try { await wakeDispatchers(env, target.region, target.accountId, target.count, 'shared', target.priority, undefined, lookupRate, checkOwner, defaultRust); }
              catch { logging.log('warn', { requestId: wake.requestId, code: 'DISPATCH_WAKE_FAILED', message: 'Queued mail is durable; the dispatcher polls and the scheduler pings it.' }); }
            }
            if (wake.jobs > 0) {
              try { await runtime.wake?.(wake.jobs); }
              catch { logging.log('warn', { requestId: wake.requestId, code: 'QUEUE_WAKE_FAILED', message: 'The job is durable in Postgres; scheduler will recover it.' }); }
            }
          }),
        }) : local());
      if (pathname === '/llms.txt' && request.method === 'GET' && response.ok && assets) response = await withSitePages(response, assets, url);
      const runtimeMs = performance.now() - runtimeStarted;
      // What this isolate counted (app.ts logRequest), written after the response, at most every 20 seconds. Without a
      // context (a handler called directly) nothing is written, and nothing here can throw into the request.
      if (runtimeDepsPromise && typeof ctx?.waitUntil === 'function') {
        ctx.waitUntil(flushDueCounters(env, ctx));
        if ('MULTI_TENANT' in env && env.MULTI_TENANT === 'true' && env.HYPERDRIVE) ctx.waitUntil(refreshDueOverrides(env, ctx));
      }
      // The campaign room's accepted upgrade goes back as it is: a copy would drop its socket.
      if (response.webSocket) return response;
      return workerResponse(response, admissionMs, runtimeMs, !!origin, feedbackIngress);
    }
    catch (error) {
      const requestId = `req_${crypto.randomUUID().replaceAll('-', '')}`;
      const errors = await import('./core/errors.js').catch(() => null);
      const known = errors && error instanceof errors.ApiError ? error : null;
      const code = known ? known.code : 'RUNTIME_UNAVAILABLE';
      if (errors) errors.logError(known ?? error, { event: 'request', requestId, route: 'worker-runtime', method: request.method, status: 503, code });
      else console.error(JSON.stringify({ level: 'error', timestamp: new Date().toISOString(), service: 'worker', event: 'request', requestId, route: 'worker-runtime', method: request.method, status: 503, code, message: 'Unable to load the Worker runtime modules.' }));
      return fastSecure(Response.json({ error: { code, message: 'Server runtime is unavailable; use the request ID to inspect logs.', requestId, retryable: true } }, { status: 503, headers: { 'x-request-id': requestId, 'cache-control': 'no-store' } }));
    }
  },
  // Queue/scheduled continuations preserve worker chains and retry due times.
  async queue(batch, env, ctx) {
    const { jobConcurrency, followDueJobs, core, settleFeedbackBatch, legacyFeedbackCutover, batchFirstDeliveryLag } = await loadRuntimeDeps();
    stampLogs(env, core);
    const concurrency = jobConcurrency('JOB_CONCURRENCY' in env ? env.JOB_CONCURRENCY : undefined, 6);
    // Queue names differ per installation (wrangler config); an unrecognized queue is retried, never acknowledged as a wake.
    const feedbackLane = batch.queue === queueName(env, 'FEEDBACK_QUEUE_NAME', 'bane-feedback') ? 'tagged'
      : (queueName(env, 'FEEDBACK_PRIORITY_QUEUE_NAME', '') && batch.queue === queueName(env, 'FEEDBACK_PRIORITY_QUEUE_NAME', '')) ? 'priority'
      : batch.queue === queueName(env, 'LEGACY_FEEDBACK_QUEUE_NAME', '') ? 'legacy'
      : batch.queue === queueName(env, 'FEEDBACK_DLQ_NAME', '') ? 'tagged-dlq'
      : batch.queue === queueName(env, 'LEGACY_FEEDBACK_DLQ_NAME', '') ? 'legacy-dlq' : undefined;
    if (feedbackLane) {
      const { ingestFeedbackBatch, archiveQueueFeedback, retainLegacyFeedback, completeLegacyFeedback } = await core.wrapModuleLoad(() => import('./ses/feedback.js'));
      // Each message is one verified callback; acknowledge and retry individually so one bad
      // payload never blocks a batch of routine deliveries. Only items this installation tagged at
      // /v1/events/ses are ingested. Only platform-dated, pre-cutover legacy items may drain unsigned;
      // newer ones are quarantined for review. Every replay is evaluated again.
      await withRuntime(env, async runtime => {
        const messages = batch.messages as readonly Message<FeedbackItem>[];
        const settled = await settleFeedbackBatch({ secrets: runtime.config, lane: feedbackLane, sourceQueue: batch.queue, messages,
          legacyCutover: legacyFeedbackCutover('LEGACY_FEEDBACK_CUTOVER' in env ? env.LEGACY_FEEDBACK_CUTOVER : undefined),
          ingest: items => ingestFeedbackBatch(runtime, items),
          promoteLegacy: async item => {
            if (await retainLegacyFeedback(runtime, item) === 'storage') return;
            try { await env.FEEDBACK_QUEUE.send(item); }
            catch { core.log('warn', { code: 'FEEDBACK_LEGACY_RECOVERY_PENDING', sourceQueue: item.source.queue, sourceId: item.source.id }); }
          }, completeLegacy: item => completeLegacyFeedback(runtime, item),
          archive: (source,body,error) => archiveQueueFeedback(runtime,source,body,error) });
        const { outcomes: _, ...counts } = settled, nowMs = Date.now();
        const oldestMs = Math.max(0, ...messages.map(m => nowMs - m.timestamp.getTime()));
        // Measure priority lane lag from first deliveries only (attempts === 1): Cloudflare preserves the original
        // enqueue timestamp on retried messages, so one poison/unmatchable retry must never hold every campaign.
        const fresh = batchFirstDeliveryLag(messages, nowMs);
        core.log(counts.failed || counts.untagged || counts.unauthenticated || counts.held || oldestMs>60000?'warn':'info', { code: 'FEEDBACK_BATCH', lane: feedbackLane, size: messages.length, ...counts, oldestMs, ...(fresh !== null && fresh.oldestMs !== oldestMs ? { freshOldestMs: fresh.oldestMs } : {}) });
        // Keep priority safety-lane lag fresh within ~15 s during spikes or recovery so releaseStep reacts quickly.
        if (feedbackLane === 'priority' && fresh !== null && (fresh.oldestMs >= 60_000 || lastPriorityLagHigh)) {
          if (nowMs - lastPriorityLagWrite >= 15_000) {
            lastPriorityLagWrite = nowMs;
            lastPriorityLagHigh = fresh.oldestMs >= 60_000;
            try {
              const { recordFeedbackLag } = await import('./sending/events.js');
              await recordFeedbackLag(runtime.db, 'priority', fresh.count, fresh.oldestMs);
            } catch { /* Minute cron refreshes lag independently. */ }
          }
        }
      });
      await flushDueCounters(env, ctx);
      return;
    }
    // The old second classifier's queue (JEVF_QUEUE_NAME): nothing produces its messages since the screen became JevF
    // alone. The Worker configs still declare it with this consumer, so anything left on it is acknowledged unread: no
    // request, no row, no database connection.
    if (env.JEVF_QUEUE_NAME && batch.queue === env.JEVF_QUEUE_NAME) { batch.ackAll(); return; }
    const hooks = batch.queue === env.WEBHOOK_QUEUE_NAME;
    const sample = !hooks && batch.messages.some(m => (m.body as { kind?: string } | null)?.kind === 'abuse-sample');
    const pool = hooks ? 'webhooks' : sample ? 'abuseSample' : 'work';
    if (!hooks && batch.queue !== queueName(env, 'WORK_QUEUE_NAME', 'bane-work')) {
      core.log('error', { code: 'UNKNOWN_QUEUE', queue: batch.queue });
      batch.retryAll();
      return;
    }
    const { drainJobs } = await core.wrapModuleLoad(() => import('./dispatch.js'));
    await withRuntime(env, async runtime => {
      // Orchestration only (mail is dispatched by Durable Objects): a longer budget lets a campaign's
      // prepare → expand → finish chain run inside one invocation instead of one queue hop per step.
      // Wait in place up to 45 s for a job due soon (paced campaign releases), and schedule at most one follow-up.
      const outcome = await followDueJobs(runtime, () => sample ? drainJobs(runtime,1,1,1000,pool) : drainJobs(runtime,100,concurrency,10000,pool), delaySeconds => (hooks?env.WEBHOOK_QUEUE:env.WAKE_QUEUE).send({ kind: sample ? 'abuse-sample' : 'wake' }, { delaySeconds }), sample ? 0 : 45000,pool);
      core.log('info', { code: 'QUEUE_FOLLOW', outcome });
    }, sample ? 2 : poolSize(concurrency, hooks ? 3 : 2));
    batch.ackAll();
    await flushDueCounters(env, ctx);
  },
  async scheduled(controller, env, ctx) {
    const { jobConcurrency, followDueJobs, core, metricsEffectiveLagMs } = await loadRuntimeDeps();
    stampLogs(env, core);
    const [{ dispatchPartitions, drainJobs }, { reconcileSharedConnections }, { syncOutboundMessages }, { publicStatsTick }, { DLQ, QUEUES }, { FEEDBACK_LAG_MIN_DEPTH, recordFeedbackLag }] = await core.wrapModuleLoad(() => Promise.all([
      import('./dispatch.js'), import('./ses/byo/connections.js'), import('./mailbox/send.js'), import('./analytics/public-stats.js'),
      import('./operator/health/thresholds.js'), import('./sending/events.js'),
    ]));
    const concurrency = jobConcurrency('JOB_CONCURRENCY' in env ? env.JOB_CONCURRENCY : undefined, 6);
    await withRuntime(env, async runtime => {
      if (controller.cron === '7 * * * *') {
        const [{ hourlyUpkeep }, { resolveRegionRuntime }] = await core.wrapModuleLoad(() => Promise.all([import('./core/maintenance.js'), import('./ses/region-state.js')]));
        // Each step is best-effort: a failing cleanup no longer skips upload reconciliation and receipt recovery.
        await hourlyUpkeep(runtime, () => resolveRegionRuntime(runtime));
      }
      // Minute ping: recovers dispatchers that missed a nudge and expired-lease or interrupted rows.
      // Mailbox outbound status and Message-IDs follow the sending pipeline; best-effort.
      if (controller.cron !== '* * * * *') return;
      // Backup for a missed or interrupted facet nudge: check only the four reserved job PKs.
      afterwards(env,ctx,async background => {
        const {dueLogFacetSlots,foldLogFacetSlot}=await import('./logs/fold.js');
        for (const slot of await dueLogFacetSlots(background.db)) afterwards(env,ctx,separate => foldLogFacetSlot(separate,slot));
      });
      afterwards(env, ctx, async background => {
        try {
          const {maintainFacetAggregates}=await import('./logs/worker.js');
          if(await maintainFacetAggregates(background.db,12_000,true)||!background.config.multiTenant)return;
          const [{ bootstrapLogFacet }, { foldLogFacetSlot }] = await Promise.all([
            import('./logs/bootstrap.js'), import('./logs/fold.js'),
          ]);
          const ticket = await bootstrapLogFacet(background);
          if (ticket) await foldLogFacetSlot(background, ticket.slot);
        } catch { core.log('warn', { code: 'LOG_FACET_BOOTSTRAP_FAILED' }); }
      });
      // Independent of PostgreSQL: even a total DB outage must not hide DLQ growth.
      // A queue added here is on the Health page at once; its "falling behind" line is in src/operator/health/thresholds.ts (QUEUES).
      const queues: import('./operator/health/routes.js').QueueSample[] = [];
      const lagSamples: { lane: 'routine' | 'priority'; depth: number; oldestMessageTimestamp?: Date }[] = [];
      await Promise.all([['feedback',env.FEEDBACK_QUEUE],...(env.FEEDBACK_PRIORITY_QUEUE?[['feedback-priority',env.FEEDBACK_PRIORITY_QUEUE]]:[]),['feedback-dlq',env.FEEDBACK_DLQ],['legacy-feedback-dlq',env.LEGACY_FEEDBACK_DLQ],['work',env.WAKE_QUEUE],['webhooks',env.WEBHOOK_QUEUE]].map(async pair=>{
        const [name,q]=pair as [string,Queue]; if(!q?.metrics)return;
        try{const m=await q.metrics(),oldestMs=m.oldestMessageTimestamp?Math.max(0,Date.now()-m.oldestMessageTimestamp.getTime()):0;
          const dlq = name.endsWith('-dlq'), rule = QUEUES[name], limitSec = rule?.critical ?? rule?.warning;
          const effectiveOldestMs = metricsEffectiveLagMs(m.backlogCount, m.oldestMessageTimestamp, FEEDBACK_LAG_MIN_DEPTH);
          const alarm = (dlq && m.backlogCount >= DLQ.depth) || (limitSec !== undefined && effectiveOldestMs >= limitSec * 1000);
          core.log(alarm?'error':'info',{code:alarm?'QUEUE_BACKLOG_ALERT':'QUEUE_BACKLOG',queue:name,depth:m.backlogCount,oldestMs});
          queues.push({name,depth:m.backlogCount,oldestMs});
          if (name === 'feedback') lagSamples.push({ lane: 'routine', depth: m.backlogCount, oldestMessageTimestamp: m.oldestMessageTimestamp });
          if (name === 'feedback-priority') lagSamples.push({ lane: 'priority', depth: m.backlogCount, oldestMessageTimestamp: m.oldestMessageTimestamp });
        }catch{core.log('warn',{code:'QUEUE_METRICS_UNAVAILABLE',queue:name});}
      }));
      try {
      if (lagSamples.length) {
        try {
          // Apply a depth floor on queue-level metrics(): a few poison/unmatchable messages sitting in Cloudflare retry
          // backoff carry their original enqueue timestamp but do not represent a stalled consumer backlog.
          for (const sample of lagSamples) {
            const effectiveOldestMs = metricsEffectiveLagMs(sample.depth, sample.oldestMessageTimestamp, FEEDBACK_LAG_MIN_DEPTH);
            await recordFeedbackLag(runtime.db, sample.lane, sample.depth, effectiveOldestMs);
          }
        } catch { core.log('warn', { code: 'FEEDBACK_LAG_RECORD_FAILED' }); }
      }
      try { const { drainFeedbackRecovery } = await import('./ses/feedback.js'); await drainFeedbackRecovery(runtime); }
      catch { core.log('error',{code:'FEEDBACK_RECOVERY_DRAIN_FAILED'}); }
      try { await reconcileSharedConnections(runtime); } // Installation work must not depend on a workspace or a successful queue drain.
      catch (error) { core.logError(error, { code: 'SHARED_SETUP_FAILED' }, 'warn'); }
      // A pool region nothing has sent through yet still gets its SES quota sampled (Glass, the customer share).
      try { await (await core.wrapModuleLoad(() => import('./sending/quota.js'))).refreshPoolQuotas(runtime); }
      catch (error) { core.logError(error, { code: 'POOL_QUOTA_REFRESH_FAILED' }, 'warn'); }
      // Glass's deliverability sources (SES health, VDM, Spamhaus DBL), each due at its own time.
      try { await (await core.wrapModuleLoad(() => import('./operator/glass-deliverability.js'))).refreshDeliverabilitySources(runtime); }
      catch (error) { core.logError(error, { code: 'DELIVERABILITY_SOURCES_REFRESH_FAILED' }, 'warn'); }
      try { await syncOutboundMessages(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'MAILBOX_OUTBOUND_SYNC_FAILED' }); }
      // Screen any pre-deploy or rollout-window rows held with screened=false outside the mail room before waking shards.
      try { await (await core.wrapModuleLoad(() => import('./sending/held-screen.js'))).screenHeldMail(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'HELD_SCREEN_SWEEP_FAILED' }); }
      // Received mail queued for the refilling budget comes due within minutes; the drain below runs its release.
      try { await (await core.wrapModuleLoad(() => import('./mailbox/ingest/staging.js'))).scheduleHoldRelease(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'MAILBOX_HOLD_RELEASE_FAILED' }); }
      // Still wake shared shards while Rust owns dispatch so residual rows (mcp_, attachments, etc.)
      // and expired Rust leases are picked up on the minute sweep.
      try { await Promise.allSettled((await dispatchPartitions(runtime, true)).map(({ region, accountId, kind, maxSendRate }) => wakeDispatchers(env, region, accountId, undefined, kind, false, maxSendRate))); }
      catch (error) { core.logError(error, { code: 'DISPATCH_PARTITIONS_FAILED' }); }
      } finally {
        // Health (src/operator/health/routes.ts), once dispatch recovery has run or failed: what is falling behind, on the Health page and as
        // Slack cards, including a database that refuses the tick's own write. Started here and awaited by nothing: it runs
        // beside the steps below on a connection of its own, so neither can delay or skip the other.
        if (runtime.config.multiTenant && runtime.config.liveEnabled)
          afterwards(env, ctx, async rt => { await (await import('./ses/quota-health.js')).sampleSesCounts(rt); });
        afterwards(env, ctx, async health => {
          const [{ healthTick }, { flushCounters }] = await Promise.all([import('./operator/health/routes.js'), import('./operator/health/counters.js')]);
          await flushCounters(health.db); await healthTick(health, { queues: queues.sort((a,b)=>a.name<b.name?-1:1) });
        });
      }
      if (runtime.config.abuseMonitoring) try { await (await import('./operator/abuse/monitor.js')).seedAbuseStages(runtime); }
      catch { core.log('warn',{code:'ABUSE_STAGE_SEED_FAILED'}); }
      // Flows: a tick for each workspace with a due step and no live earlier one, before the drain below runs it. Off, never called.
      if (runtime.config.flows) try { await (await core.wrapModuleLoad(() => import('./flows/runner.js'))).seedFlowTicks(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'FLOW_TICK_SEED_FAILED' }); }
      // Minute cron: recover orchestration jobs whose wake was lost. A failing lane skips neither the others nor the steps below.
      const follow = async (lane: string, run: () => Promise<unknown>) => { try { await run(); } catch (error) { core.logError(error, { code: 'FOLLOW_DUE_JOBS_FAILED', lane }); } };
      await follow('work', () => followDueJobs(runtime, () => drainJobs(runtime, 100, Math.min(concurrency, SCHEDULED_POOL), 10000,'work'), delaySeconds => env.WAKE_QUEUE.send({ kind: 'wake' }, { delaySeconds }),0,'work'));
      if (runtime.config.abuseMonitoring) await follow('abuseSample', () => followDueJobs(runtime, async()=>{}, delaySeconds=>env.WAKE_QUEUE.send({kind:'abuse-sample'},{delaySeconds}),0,'abuseSample'));
      if (env.WEBHOOK_QUEUE) await follow('webhooks', () => followDueJobs(runtime, async()=>{}, delaySeconds=>env.WEBHOOK_QUEUE!.send({kind:'wake'},{delaySeconds}),0,'webhooks'));
      // Fold sending_campaign_tallies and sending_metrics_hourly delta rows in bounded chunks every minute.
      try { await (await core.wrapModuleLoad(() => import('./sending/tallies.js'))).foldSendingTallies(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'SENDING_TALLIES_FOLD_FAILED' }); }
      // The raw-event audit is independent of dispatch, folding, and the hourly whole-workspace tally repairs.
      afterwards(env, ctx, async rt => { await (await import('./sending/tallies.js')).auditSendingOutcomePage(rt); });
      // Last, after recovery: GET /v1/public/stats serves only what this writes. Best-effort and time-bounded.
      try { await publicStatsTick(runtime); }
      catch (error) { core.logError(error, { code: 'PUBLIC_STATS_TICK_FAILED' }, 'warn'); }
      // Sender standing: every ten minutes (elected), the score, limit and ladder of each Hosted workspace.
      if (runtime.config.multiTenant) try { await (await core.wrapModuleLoad(() => import('./standing/engine.js'))).standingTick(runtime); } catch (error) { core.logError(error, { code: 'STANDING_TICK_FAILED' }, 'warn'); }
      // All installation modes need the scanner. Schedule independently of dispatch and ordinary queue recovery.
      afterwards(env, ctx, async score => {
        try { await (await import('./standing/sender-display-score.js')).ensureSenderDisplayDiscovery(score.db); }
        catch { core.log('warn', { code: 'DISPLAY_SCORE_DISCOVERY_FAILED' }); }
      });
      // The sign-ups list: a sync run while any waitlist row or sign-up is due (src/auth/signups.ts).
      if (runtime.config.multiTenant) try { await (await core.wrapModuleLoad(() => import('./auth/signups.js'))).signupsTick(runtime); } catch (error) { core.logError(error, { code: 'SIGNUPS_TICK_FAILED' }, 'warn'); }
      // Billing: the auto-recharge sweep and Stripe reconciliation (elected every 5 minutes).
      if (runtime.config.multiTenant) try { await (await core.wrapModuleLoad(() => import('./billing/stripe/jobs.js'))).billingMinute(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'BILLING_MINUTE_FAILED' }); }
      // New domains whose records are still missing an hour on: a DNS check each (elected every 5 minutes, src/domains/setup.ts).
      if (runtime.config.multiTenant) try { await (await core.wrapModuleLoad(() => import('./domains/setup.js'))).domainSetupTick(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'DOMAIN_SETUP_TICK_FAILED' }); }
      // Last, as it can take minutes: retention of the sent-side tables (elected every 15 minutes).
      try { await (await core.wrapModuleLoad(() => import('./core/maintenance.js'))).retentionTick(runtime); } catch (error) { core.log('warn', { code: error instanceof core.ApiError ? error.code : 'RETENTION_TICK_FAILED' }); }
    }, SCHEDULED_POOL);
  },
} satisfies ExportedHandler<Env>;
