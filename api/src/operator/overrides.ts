/**
 * Break-glass runtime overrides (migration 638_runtime_overrides.sql): TTL-bounded (1 min – 24 h),
 * orthogonal switches audited in `hosted_operator_audit` (workspace 'platform').
 *
 * Cached for CACHE_TTL_MS per isolate (keyed by Hyperdrive binding on Workers, DB adapter on Node).
 * Pending queries are deduplicated per `runtime.db` (per-request on Workers, never shared across
 * request I/O contexts). On DB failure, last-known-good rows remain valid only until their own
 * `expires_at`; a cache miss fails closed (empty list, never synthesizes a bypass).
 */
import { z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { setOriginSampleRateOverride } from '../adapters/origin-edge.js';
import { ApiError, databaseCodeOf, notFound } from '../core/errors.js';
import { id } from '../core/http.js';
import type { DbExecutor, Runtime } from '../core/types.js';
import { log } from '../log.js';
import type { ClassifierMode, ContentRulesMode, ScreenPolicyOverrides } from '../sending/mime.js';
import type { ReadyConnection } from '../ses/byo/credentials.js';
import { regionPattern } from '../ses/region-state.js';

export type ClassifierTarget = 'auto' | 'primary' | 'secondary';
export type StandingAutoPauseMode = 'on' | 'monitor_only';
export type DispatchOwner = 'worker' | 'rust';

// Matches gateway/api/src/dispatch/leases.rs MAX_EXPIRES_AT_MS (2^53 ms, exact in float8).
const MAX_DISPATCH_EXPIRES_AT_MS = 9_007_199_254_740_992;

/**
 * Parses a canonical dispatch partition key matching gateway/api/src/dispatch/mod.rs PartitionKey::parse:
 * `<12-digit-account>:<region>` or `<12-digit-account>:<region>:<index>/<count>` (1 <= count <= 256, index < count).
 */
export function parseDispatchPartitionKey(raw: string): { raw: string; baseKey: string } | null {
  if (raw.length === 0 || raw.length > 128) return null;
  const parts = raw.split(':');
  if (parts.length !== 2 && parts.length !== 3) return null;
  const [account, region, shard] = parts;
  if (!/^\d{12}$/.test(account!) || region!.length > 32 || !regionPattern.test(region!)) return null;
  if (shard !== undefined) {
    const slash = shard.indexOf('/');
    if (slash <= 0 || shard.indexOf('/', slash + 1) !== -1) return null;
    const idxStr = shard.slice(0, slash), countStr = shard.slice(slash + 1);
    if (!/^(?:0|[1-9]\d*)$/.test(idxStr) || !/^(?:0|[1-9]\d*)$/.test(countStr)) return null;
    const index = Number(idxStr), count = Number(countStr);
    if (!Number.isSafeInteger(index) || !Number.isSafeInteger(count) || count < 1 || count > 256 || index >= count) return null;
  }
  return { raw, baseKey: `${account}:${region}` };
}

/** Formats a canonical dispatch partition key, or undefined if accountId/region/shard is not canonical. */
export function dispatchPartitionKey(region: string, accountId?: string, shard?: { index: number; count: number }): string | undefined {
  if (!accountId) return undefined;
  return parseDispatchPartitionKey(shard ? `${accountId}:${region}:${shard.index}/${shard.count}` : `${accountId}:${region}`)?.raw;
}

export const OVERRIDE_KEYS = [
  'screen.classifier',
  'screen.content_rules',
  'screen.classifier_target',
  'standing.auto_pause',
  'origin.read_sample_rate',
  'dispatch.owner',
] as const;
export type OverrideKey = (typeof OVERRIDE_KEYS)[number];

export const OverrideScopeSchema = z.object({
  workspaceId: z.string().trim().min(1).max(100).optional(),
  source: z.string().trim().min(1).max(64).optional(),
}).strict();
export type OverrideScope = z.infer<typeof OverrideScopeSchema>;

// Strictly `{"partition": "<canonical key>"}` (no trim, no empty object) to match leases.rs parse_owner_scope.
export const DispatchOwnerScopeSchema = z.object({
  partition: z.string().min(1).max(128).refine(value => parseDispatchPartitionKey(value) !== null, {
    message: 'Expected a canonical partition key (<12-digit-account>:<region> or <12-digit-account>:<region>:<index>/<count>).',
  }),
}).strict();
export type DispatchOwnerScope = z.infer<typeof DispatchOwnerScopeSchema>;
export type AnyOverrideScope = OverrideScope | DispatchOwnerScope;

const OverrideReason = z.string().trim().min(10).max(1000).describe('Why, for hosted_operator_audit (at least 10 characters). Never logged.');
const OverrideTicketRef = z.string().trim().min(1).max(200).optional().describe('Incident or ticket reference.');
const OverrideMinutes = z.number().int().min(1).max(1440).describe('TTL in minutes (1 to 1440; auto-reverts at expiry).');
const common = { minutes: OverrideMinutes, reason: OverrideReason, ticketRef: OverrideTicketRef };

export const OverrideValueSchemas = {
  'screen.classifier': z.enum(['enforce', 'flag', 'bypass_hosted', 'bypass_all']),
  'screen.content_rules': z.enum(['enforce', 'standard_only', 'off']),
  'screen.classifier_target': z.enum(['auto', 'primary', 'secondary']),
  'standing.auto_pause': z.enum(['on', 'monitor_only']),
  'origin.read_sample_rate': z.number().finite().min(0).max(1),
  'dispatch.owner': z.enum(['worker', 'rust']),
} as const;

export const RuntimeOverrideInput = z.discriminatedUnion('key', [
  z.object({ key: z.literal('screen.classifier'), value: OverrideValueSchemas['screen.classifier'], scope: OverrideScopeSchema.optional(), ...common }).strict(),
  z.object({ key: z.literal('screen.content_rules'), value: OverrideValueSchemas['screen.content_rules'], scope: OverrideScopeSchema.optional(), ...common }).strict(),
  z.object({ key: z.literal('screen.classifier_target'), value: OverrideValueSchemas['screen.classifier_target'], scope: OverrideScopeSchema.optional(), ...common }).strict(),
  z.object({ key: z.literal('standing.auto_pause'), value: OverrideValueSchemas['standing.auto_pause'], scope: OverrideScopeSchema.optional(), ...common }).strict(),
  z.object({ key: z.literal('origin.read_sample_rate'), value: OverrideValueSchemas['origin.read_sample_rate'], ...common }).strict(),
  z.object({ key: z.literal('dispatch.owner'), value: OverrideValueSchemas['dispatch.owner'], scope: DispatchOwnerScopeSchema.nullable().optional(), ...common }).strict(),
]);
export type RuntimeOverrideInput = z.infer<typeof RuntimeOverrideInput>;

export const RuntimeOverrideEndInput = z.object({
  reason: OverrideReason,
  ticketRef: OverrideTicketRef,
}).strict();

export const ReleaseHeldInput = z.object({
  limit: z.number().int().min(1).max(500).default(100).describe('Maximum held rows to release in this call (1–500).'),
  workspaceId: z.string().trim().min(1).max(100).optional(),
  kind: z.enum(['transactional', 'marketing']).optional(),
  before: z.iso.datetime({ offset: true }).optional().describe('Only release rows created at or before this UTC timestamp.'),
  overrideId: z.string().regex(/^ovr_[a-zA-Z0-9_-]{1,80}$/).optional().describe('Existing runtime override ID to record in screenVerdict.reason.'),
  reason: OverrideReason,
  ticketRef: OverrideTicketRef,
}).strict();
export type ReleaseHeldInput = z.infer<typeof ReleaseHeldInput>;

export const RuntimeOverrideSchema = z.object({
  id: z.string(),
  key: z.enum(OVERRIDE_KEYS),
  value: z.unknown(),
  scope: z.union([OverrideScopeSchema, DispatchOwnerScopeSchema]).nullable(),
  reason: z.string(),
  ticketRef: z.string().nullable(),
  createdBy: z.string(),
  createdAt: z.string(),
  expiresAt: z.string(),
  endedAt: z.string().nullable(),
  endedBy: z.string().nullable(),
  version: z.number().int(),
  active: z.boolean(),
}).openapi('OperatorRuntimeOverride');
export type RuntimeOverride = z.infer<typeof RuntimeOverrideSchema>;

export const ReleaseHeldResultSchema = z.object({
  releaseId: z.string(),
  verdictReason: z.string(),
  released: z.number().int(),
  ids: z.array(z.string()),
}).openapi('OperatorReleaseHeldResult');

export type CachedOverride = {
  id: string;
  key: OverrideKey;
  value: string | number;
  scope: AnyOverrideScope | null;
  expiresAtMs: number;
  version: number;
};

const CACHE_TTL_MS = 15_000;
const LEASE_CACHE_TTL_MS = 10_000;
const LEASE_CACHE_MAX = 1024;
const FAIL_BACKOFF_MS = 15_000;
const REFRESH_LEASE_MS = 20_000;
const LOAD_WARN_COOLDOWN_MS = 30_000;
type CachedLease = { live: boolean; expiresAt: number };
const cache = new WeakMap<object, { rows: CachedOverride[]; fetchedAt: number }>();
const leaseCache = new WeakMap<object, Map<string, CachedLease>>();
const retryAfter = new WeakMap<object, number>();
const failedExecutors = new WeakSet<object>();
const refreshReserved = new WeakMap<object, { token: number; until: number }>();
let nextRefreshToken = 0;
const inflight = new WeakMap<object, Promise<CachedOverride[]>>();
let lastLoadWarnAt = 0;

type OverrideRuntime = Pick<Runtime, 'db' | 'config'> & Pick<Runtime, 'jwksCacheScope' | 'deprecatedCallScope'>;
const scopeOf = (runtime: OverrideRuntime): object => runtime.jwksCacheScope ?? runtime.deprecatedCallScope ?? runtime.db;
const activeOnly = (rows: CachedOverride[], now = Date.now()) => rows.filter(r => r.expiresAtMs > now);

function syncOriginOverride(publicUrl: string | undefined, rows: CachedOverride[]) {
  if (!publicUrl) return;
  const globalRate = rows.find(r => r.key === 'origin.read_sample_rate' && !r.scope);
  setOriginSampleRateOverride(publicUrl, globalRate ? Number(globalRate.value) : undefined, globalRate?.expiresAtMs ?? 0);
}

// Matches gateway/api/src/dispatch/leases.rs parse_owner_scope: null/undefined = global,
// otherwise strictly `{"partition": "<canonical key>"}` (empty `{}` and unknown keys are dropped).
function parseDispatchOwnerScope(raw: unknown): { ok: true; scope: DispatchOwnerScope | null } | { ok: false } {
  if (raw === null || raw === undefined) return { ok: true, scope: null };
  if (typeof raw !== 'object' || Array.isArray(raw)) return { ok: false };
  const keys = Object.keys(raw);
  if (keys.length !== 1 || keys[0] !== 'partition') return { ok: false };
  const partition = (raw as { partition?: unknown }).partition;
  if (typeof partition !== 'string' || !parseDispatchPartitionKey(partition)) return { ok: false };
  return { ok: true, scope: { partition } };
}

function parseCachedRow(row: { id: string; key: string; value: unknown; scope: unknown; expiresAtMs: number; version: number }): CachedOverride | null {
  if (!Object.hasOwn(OverrideValueSchemas, row.key)) return null;
  const key = row.key as OverrideKey;
  const value = OverrideValueSchemas[key].safeParse(row.value);
  if (!value.success) return null;
  let scope: AnyOverrideScope | null = null;
  if (row.scope !== null && row.scope !== undefined) {
    if (key === 'origin.read_sample_rate') return null;
    if (key === 'dispatch.owner') {
      const parsedScope = parseDispatchOwnerScope(row.scope);
      if (!parsedScope.ok) return null;
      scope = parsedScope.scope;
    } else {
      const parsedScope = OverrideScopeSchema.safeParse(row.scope);
      if (!parsedScope.success) return null;
      if (parsedScope.data.workspaceId || parsedScope.data.source) scope = parsedScope.data;
    }
  }
  if (key === 'dispatch.owner') {
    if (typeof row.expiresAtMs !== 'number' || !Number.isFinite(row.expiresAtMs) || row.expiresAtMs < 0 || row.expiresAtMs > MAX_DISPATCH_EXPIRES_AT_MS) return null;
    return { id: row.id, key, value: value.data, scope, expiresAtMs: Math.ceil(row.expiresAtMs), version: Number(row.version) };
  }
  const expiresAtMs = Number(row.expiresAtMs);
  if (!Number.isFinite(expiresAtMs)) return null;
  return { id: row.id, key, value: value.data, scope, expiresAtMs, version: Number(row.version) };
}

/** Reserves a single background refresh slot per isolate scope when stale and outside failure backoff: a lease token
 *  (> 0) for the caller that must release it, or 0 when another refresh holds the slot or none is due. */
export function claimRuntimeOverridesRefresh(scope: object | undefined): number {
  if (!scope) return 0;
  const now = Date.now();
  const hit = cache.get(scope);
  if (hit && now - hit.fetchedAt < CACHE_TTL_MS) return 0;
  if ((retryAfter.get(scope) ?? 0) > now) return 0;
  if ((refreshReserved.get(scope)?.until ?? 0) > now) return 0;
  const token = ++nextRefreshToken;
  refreshReserved.set(scope, { token, until: now + REFRESH_LEASE_MS });
  return token;
}

/** Releases the refresh slot for `scope` only when `token` is still its lease: a refresh whose lease expired and was
 *  claimed again never releases its successor's. */
export function releaseRuntimeOverridesRefresh(scope: object | undefined, token: number): void {
  if (scope && token && refreshReserved.get(scope)?.token === token) refreshReserved.delete(scope);
}

/** Reads active overrides from Postgres at most once per CACHE_TTL_MS per isolate (0 DB round trips when warm).
 *  Callers already inside a transaction must pass `options.db` (the active `tx`) so they never self-deadlock on a
 *  single-connection Worker pool. Failures back off for FAIL_BACKOFF_MS and keep unexpired cached rows. */
export function loadRuntimeOverrides(runtime: OverrideRuntime, options?: { force?: boolean; db?: DbExecutor }): Promise<CachedOverride[]> {
  const executor = options?.db ?? runtime.db;
  const inTx = Boolean(options?.db && options.db !== runtime.db);
  const key = runtime.db ? scopeOf(runtime) : undefined;
  if (!runtime.config.multiTenant || !executor || typeof executor.execute !== 'function') return Promise.resolve([]);
  const cacheKey = key ?? executor, now = Date.now(), hit = cache.get(cacheKey);
  if (!options?.force && hit && now - hit.fetchedAt < CACHE_TTL_MS) {
    const rows = activeOnly(hit.rows, now);
    syncOriginOverride(runtime.config.publicUrl, rows);
    return Promise.resolve(rows);
  }
  if (!options?.force && ((retryAfter.get(cacheKey) ?? 0) > now || (inTx && failedExecutors.has(executor)))) {
    const fallback = hit ? activeOnly(hit.rows, now) : [];
    syncOriginOverride(runtime.config.publicUrl, fallback);
    return Promise.resolve(fallback);
  }
  if (!options?.force) {
    const pending = inflight.get(executor);
    if (pending) return pending;
  }
  let load: Promise<CachedOverride[]> | undefined;
  const run = async (): Promise<CachedOverride[]> => {
    let savepoint = false;
    try {
      // Inside a caller transaction, isolate the read behind a savepoint (as audience/counts.ts does) so a
      // timeout or SQL error here never leaves the caller's transaction in 25P02 aborted state.
      if (inTx) {
        await executor.execute(sql`SAVEPOINT runtime_overrides_read`);
        savepoint = true;
      }
      const { rows: raw } = await executor.execute<{ id: string; key: string; value: unknown; scope: unknown; expiresAtMs: number; version: number }>(sql`
        SELECT id, key, value, scope, (extract(epoch FROM expires_at) * 1000)::float8 AS "expiresAtMs", version::int AS version
        FROM runtime_overrides
        WHERE ended_at IS NULL AND expires_at > now()
        ORDER BY version DESC, created_at DESC, id DESC
        LIMIT 200`);
      if (savepoint) {
        await executor.execute(sql`RELEASE SAVEPOINT runtime_overrides_read`);
        savepoint = false;
      }
      const fetchedAt = Date.now();
      retryAfter.delete(cacheKey);
      const parsed = raw.map(parseCachedRow).filter((r): r is CachedOverride => r !== null && r.expiresAtMs > fetchedAt);
      cache.set(cacheKey, { rows: parsed, fetchedAt });
      syncOriginOverride(runtime.config.publicUrl, parsed);
      return parsed;
    } catch (error) {
      if (savepoint) {
        try {
          await executor.execute(sql`ROLLBACK TO SAVEPOINT runtime_overrides_read`);
          await executor.execute(sql`RELEASE SAVEPOINT runtime_overrides_read`);
        } catch { /* Connection is already broken; the caller's next statement surfaces it. */ }
      }
      const at = Date.now();
      // Only a failure on the isolate's own runtime.db backs off the whole isolate; a caller-supplied
      // transaction failure (e.g. already aborted by earlier work) stays scoped to that executor.
      if (inTx) failedExecutors.add(executor);
      else retryAfter.set(cacheKey, at + FAIL_BACKOFF_MS);
      if (at - lastLoadWarnAt >= LOAD_WARN_COOLDOWN_MS) {
        lastLoadWarnAt = at;
        const databaseCode = databaseCodeOf(error);
        const errorName = error instanceof Error ? error.name : undefined;
        log('warn', { code: 'RUNTIME_OVERRIDES_LOAD_FAILED', staleKept: !!hit, ...(databaseCode ? { databaseCode } : {}), ...(errorName ? { errorName } : {}) });
      }
      const fallback = hit ? activeOnly(hit.rows, at) : [];
      syncOriginOverride(runtime.config.publicUrl, fallback);
      return fallback;
    } finally {
      if (load && inflight.get(executor) === load) inflight.delete(executor);
    }
  };
  load = run();
  inflight.set(executor, load);
  return load;
}

/** Synchronous view of unexpired overrides already cached in this isolate (empty on cold cache: fail-closed). */
export function peekRuntimeOverrides(runtime: Pick<OverrideRuntime, 'db' | 'config' | 'jwksCacheScope' | 'deprecatedCallScope'>): CachedOverride[] {
  if (!runtime.config.multiTenant || !runtime.db) return [];
  const hit = cache.get(scopeOf(runtime));
  return hit ? activeOnly(hit.rows) : [];
}

/** Returns true when `runtime`'s isolate override cache holds a successful load (neither cold nor after a
 *  failed refresh), so configured default `rust` partitions may apply without masking an unreadable
 *  break-glass `dispatch.owner=worker` row. */
export function hasLoadedRuntimeOverrides(runtime: Pick<OverrideRuntime, 'db' | 'config' | 'jwksCacheScope' | 'deprecatedCallScope'>): boolean {
  if (!runtime.config.multiTenant || !runtime.db) return false;
  const scope = scopeOf(runtime);
  return cache.has(scope) && !retryAfter.has(scope);
}

/** Synchronous check that `scope` holds an override snapshot from a successful load within `CACHE_TTL_MS`
 *  (neither cold, stale, nor after a failed refresh). Never touches `runtime.db`. */
export function hasFreshRuntimeOverrides(scope: object | undefined, now = Date.now()): boolean {
  if (!scope || retryAfter.has(scope)) return false;
  const hit = cache.get(scope);
  return Boolean(hit && now - hit.fetchedAt < CACHE_TTL_MS);
}

/** Synchronous view of unexpired `dispatch.owner` overrides cached for `scope` within `CACHE_TTL_MS` (empty on cold or stale cache). Never touches `runtime.db`. */
export function peekDispatchOwnerOverrides(scope: object | undefined, now = Date.now()): CachedOverride[] {
  if (!scope) return [];
  const hit = cache.get(scope);
  if (!hit || now - hit.fetchedAt >= CACHE_TTL_MS) return [];
  return activeOnly(hit.rows, now).filter(r => r.key === 'dispatch.owner');
}

/** Synchronous view of whether `partitionKey` (or its base `<account>:<region>`) has a freshly cached live row in
 *  `dispatch_partition_leases` within `LEASE_CACHE_TTL_MS`. Cold or stale entries fail closed to `false`. */
export function peekLiveDispatchLease(scope: object | undefined, partitionKey: string, now = Date.now()): boolean {
  if (!scope) return false;
  const parsed = parseDispatchPartitionKey(partitionKey);
  const map = parsed ? leaseCache.get(scope) : undefined;
  if (!parsed || !map) return false;
  const fresh = (entry: CachedLease | undefined) => (entry && entry.expiresAt > now ? entry : undefined);
  const rawHit = fresh(map.get(parsed.raw));
  if (rawHit?.live) return true;
  const baseHit = parsed.baseKey === parsed.raw ? undefined : fresh(map.get(parsed.baseKey));
  return Boolean(baseHit?.live && (!rawHit || baseHit.expiresAt > rawHit.expiresAt));
}

/** Checks whether `dispatch_partition_leases` holds a live lease (`lease_until > clock_timestamp()`) for
 *  `partitionKey` or its base `<account>:<region>` key, caching the result for `LEASE_CACHE_TTL_MS` per isolate scope.
 *  Call only after confirming `kind === 'shared'` and `resolveDispatchOwner(...) === 'rust'`. Fails closed to `false`. */
export async function hasLiveDispatchLease(runtime: OverrideRuntime, partitionKey: string): Promise<boolean> {
  if (!runtime.config.multiTenant || !runtime.db || typeof runtime.db.execute !== 'function') return false;
  const parsed = parseDispatchPartitionKey(partitionKey);
  if (!parsed) return false;
  const scope = scopeOf(runtime);
  const now = Date.now();
  const map = leaseCache.get(scope);
  const cached = map?.get(parsed.raw);
  if (cached && cached.expiresAt > now) return cached.live;
  try {
    const { rows } = await runtime.db.execute(sql`
      SELECT 1 FROM dispatch_partition_leases
      WHERE partition_key IN (${parsed.raw}, ${parsed.baseKey})
        AND lease_until > clock_timestamp()
      LIMIT 1`);
    const live = rows.length > 0;
    let target = map;
    if (!target) { target = new Map(); leaseCache.set(scope, target); }
    else if (target.size >= LEASE_CACHE_MAX) target.clear();
    target.set(parsed.raw, { live, expiresAt: Date.now() + LEASE_CACHE_TTL_MS });
    return live;
  } catch {
    return false;
  }
}

/** Seeds the isolate cache (used by offline fixture generators and tests). */
export function seedRuntimeOverrides(runtime: OverrideRuntime, rows: CachedOverride[] = []) {
  if (!runtime.db) return;
  const scope = scopeOf(runtime);
  retryAfter.delete(scope);
  cache.set(scope, { rows, fetchedAt: Date.now() });
  syncOriginOverride(runtime.config.publicUrl, activeOnly(rows));
}

/** Clears this isolate's cached overrides and dispatch leases (for tests). */
export function clearRuntimeOverridesCache(runtime?: OverrideRuntime) {
  if (runtime?.db) {
    const key = scopeOf(runtime);
    cache.delete(key);
    retryAfter.delete(key);
    refreshReserved.delete(key);
    leaseCache.delete(key);
  }
  setOriginSampleRateOverride(runtime?.config.publicUrl ?? '', undefined);
}

function matchOverride(rows: CachedOverride[], key: OverrideKey, ctx?: { workspaceId?: string; source?: string }): CachedOverride | undefined {
  let best: CachedOverride | undefined, bestScore = -1;
  for (const row of rows) {
    if (row.key !== key) continue;
    let score = 0;
    if (row.scope) {
      if ('partition' in row.scope) continue;
      if (row.scope.workspaceId) {
        if (row.scope.workspaceId !== ctx?.workspaceId) continue;
        score += 2;
      }
      if (row.scope.source) {
        if (row.scope.source !== ctx?.source) continue;
        score += 1;
      }
    }
    if (score > bestScore) { best = row; bestScore = score; }
  }
  return best;
}

export function screenPolicyOverrides(runtime: OverrideRuntime, workspaceId?: string, source?: string): ScreenPolicyOverrides {
  const rows = peekRuntimeOverrides(runtime);
  if (!rows.length) return {};
  const ctx = { workspaceId, source };
  const classifier = matchOverride(rows, 'screen.classifier', ctx);
  const contentRules = matchOverride(rows, 'screen.content_rules', ctx);
  return {
    ...(classifier ? { classifierMode: classifier.value as ClassifierMode, classifierOverrideId: classifier.id } : {}),
    ...(contentRules ? { contentRules: contentRules.value as ContentRulesMode } : {}),
  };
}

export function hasAnyActiveScreenOverride(runtime: OverrideRuntime): boolean {
  return peekRuntimeOverrides(runtime).some(r => r.key === 'screen.classifier' || r.key === 'screen.content_rules');
}

export function getClassifierTargetOverride(runtime: OverrideRuntime, workspaceId?: string, source?: string): ClassifierTarget {
  const match = matchOverride(peekRuntimeOverrides(runtime), 'screen.classifier_target', { workspaceId, source });
  return match ? (match.value as ClassifierTarget) : 'auto';
}

export function getStandingAutoPauseMode(runtime: OverrideRuntime, workspaceId?: string): StandingAutoPauseMode {
  const match = matchOverride(peekRuntimeOverrides(runtime), 'standing.auto_pause', { workspaceId });
  return match ? (match.value as StandingAutoPauseMode) : 'on';
}

/**
 * Resolves the active `dispatch.owner` for `partitionKey`, matching gateway/api/src/dispatch/leases.rs:
 * whole partition key > base `<account>:<region>` key > global (`null`/`undefined`) scope, newest row first on ties.
 * Empty object `{}`, unknown scope keys, non-canonical partition keys, invalid values/expiries, and expired rows are
 * dropped. When no active row matches, an exact or base-key match in `defaultRustPartitions` resolves to `'rust'`;
 * otherwise (and for non-canonical `partitionKey` or malformed entries) it fails closed to `'worker'`.
 */
export function resolveDispatchOwner(
  overrides: readonly CachedOverride[],
  partitionKey: string,
  now = Date.now(),
  defaultRustPartitions: readonly string[] = [],
): DispatchOwner {
  const parsedKey = parseDispatchPartitionKey(partitionKey);
  if (!parsedKey) return 'worker';
  let best: DispatchOwner = 'worker', bestScore = -1;
  for (const row of overrides) {
    if (row.key !== 'dispatch.owner') continue;
    if (row.value !== 'worker' && row.value !== 'rust') continue;
    if (typeof row.expiresAtMs !== 'number' || !Number.isFinite(row.expiresAtMs) || row.expiresAtMs < 0 || row.expiresAtMs > MAX_DISPATCH_EXPIRES_AT_MS) continue;
    if (Math.ceil(row.expiresAtMs) <= now) continue;
    const parsedScope = parseDispatchOwnerScope(row.scope);
    if (!parsedScope.ok) continue;
    let score: number;
    if (parsedScope.scope === null) score = 0;
    else if (parsedScope.scope.partition === parsedKey.raw) score = 2;
    else if (parsedScope.scope.partition === parsedKey.baseKey) score = 1;
    else continue;
    if (score > bestScore) { bestScore = score; best = row.value; }
  }
  if (bestScore >= 0) return best;
  return defaultRustPartitions.some(entry => entry === parsedKey.raw || entry === parsedKey.baseKey) ? 'rust' : 'worker';
}

export const overrideSeverity = (key: string, value: unknown): 'warning' | 'critical' =>
  key === 'screen.classifier' && value === 'bypass_all' ? 'critical' : 'warning';

// ----- Persistence helpers shared by operator routes and scripts/override.ts ------------------------------------------

const iso = (column: string) => sql.raw(`to_char(${column} AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`);
const overrideColumns = sql`id, key, value, scope, reason, ticket_ref AS "ticketRef", created_by AS "createdBy",
  ${iso('created_at')} AS "createdAt", ${iso('expires_at')} AS "expiresAt",
  ${iso('ended_at')} AS "endedAt", ended_by AS "endedBy", version::int AS version,
  (ended_at IS NULL AND expires_at > statement_timestamp()) AS active`;
const lockOverrides = (tx: DbExecutor) => tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended('runtime_overrides', 0))`);

export async function listRuntimeOverrides(db: DbExecutor, includeEnded = false): Promise<RuntimeOverride[]> {
  const where = includeEnded
    ? sql`ended_at IS NULL AND expires_at > now() OR coalesce(ended_at, expires_at) > now() - interval '7 days'`
    : sql`ended_at IS NULL AND expires_at > now()`;
  return (await db.execute<RuntimeOverride>(sql`SELECT ${overrideColumns} FROM runtime_overrides
    WHERE ${where}
    ORDER BY (ended_at IS NULL AND expires_at > now()) DESC, version DESC, created_at DESC, id DESC
    LIMIT 200`)).rows;
}

export async function setRuntimeOverride(tx: DbExecutor, input: RuntimeOverrideInput, actor: string) {
  const rawScope = 'scope' in input ? input.scope : undefined;
  const scope = rawScope
    ? 'partition' in rawScope
      ? { partition: rawScope.partition }
      : rawScope.workspaceId || rawScope.source
        ? rawScope
        : null
    : null;
  const scopeJson = scope ? JSON.stringify(scope) : null;
  await lockOverrides(tx);
  const { rows: prior } = await tx.execute<{ id: string; value: unknown; version: number }>(sql`
    UPDATE runtime_overrides
    SET ended_at = statement_timestamp(), ended_by = ${actor}
    WHERE key = ${input.key}
      AND scope IS NOT DISTINCT FROM ${scopeJson}::jsonb
      AND ended_at IS NULL AND expires_at > statement_timestamp()
    RETURNING id, value, version::int AS version`);
  const { rows: [next] } = await tx.execute<{ v: number }>(sql`SELECT (coalesce(max(version), 0) + 1)::int AS v FROM runtime_overrides`);
  const { rows: [row] } = await tx.execute<RuntimeOverride>(sql`
    WITH stamp AS (SELECT statement_timestamp() AS now)
    INSERT INTO runtime_overrides (id, key, value, scope, reason, ticket_ref, created_by, created_at, expires_at, version)
    SELECT ${id('ovr')}, ${input.key}, ${JSON.stringify(input.value)}::jsonb, ${scopeJson}::jsonb, ${input.reason}, ${input.ticketRef ?? null},
      ${actor}, stamp.now, stamp.now + make_interval(mins => ${input.minutes}), ${next!.v}
    FROM stamp
    RETURNING ${overrideColumns}`);
  return {
    row: row!,
    audit: {
      action: 'runtime-override-set',
      before: prior.length ? prior : null,
      after: { id: row!.id, key: row!.key, value: row!.value, scope: row!.scope, expiresAt: row!.expiresAt, version: row!.version },
      reason: input.reason,
      ticketRef: input.ticketRef,
    },
  };
}

export async function endRuntimeOverride(tx: DbExecutor, overrideId: string, actor: string, reason: string, ticketRef?: string) {
  await lockOverrides(tx);
  const { rows: [current] } = await tx.execute<RuntimeOverride>(sql`SELECT ${overrideColumns} FROM runtime_overrides WHERE id = ${overrideId}`);
  if (!current) notFound('Override');
  if (!current!.active) throw new ApiError(409, 'OVERRIDE_NOT_IN_FORCE', 'This runtime override has already ended or expired.');
  const { rows: [row] } = await tx.execute<RuntimeOverride>(sql`
    UPDATE runtime_overrides SET ended_at = statement_timestamp(), ended_by = ${actor}
    WHERE id = ${overrideId} AND ended_at IS NULL AND expires_at > statement_timestamp()
    RETURNING ${overrideColumns}`);
  if (!row) throw new ApiError(409, 'OVERRIDE_NOT_IN_FORCE', 'This runtime override has already ended or expired.');
  return {
    row,
    audit: {
      action: 'runtime-override-end',
      before: { id: current!.id, key: current!.key, value: current!.value, scope: current!.scope, expiresAt: current!.expiresAt, version: current!.version },
      after: { id: row.id, endedAt: row.endedAt },
      reason,
      ticketRef,
    },
  };
}

export type ReleasedPartition = { region: string; accountId?: string; kind?: ReadyConnection['kind']; count: number; priority: boolean };

/**
 * Atomically releases a bounded batch (<= 500) of held (`NOT screened`) queued/scheduled rows that have
 * never started a provider attempt (`attempt_started_at IS NULL`). Never touches `attempting` or
 * `acceptance_unknown`, never writes `hosted_screen_hourly`, and preserves all snapshot routing/attribution
 * fields (`binding`, `region`, `kind`, headers, `linkOrigin`) so dispatch retains ConfigurationSetName,
 * EmailTags, TenantName and feedback_topic_arn. Stamps `rules: null` so dispatch `prepareMail` still
 * applies local `hostedCopy`/`hostedAttachment` rules unless `screen.content_rules` is `'off'`.
 */
export async function releaseHeldMailTx(tx: DbExecutor, input: ReleaseHeldInput, runtime?: Pick<Runtime, 'config'>) {
  if (input.overrideId) {
    const { rows: [found] } = await tx.execute<{ id: string }>(sql`SELECT id FROM runtime_overrides WHERE id = ${input.overrideId}`);
    if (!found) throw new ApiError(404, 'NOT_FOUND', 'The referenced runtime override was not found.');
  }
  const releaseId = id('rel');
  const verdictReason = `override:${input.overrideId ?? releaseId}` as const;
  const verdict = { status: 'skipped' as const, reason: verdictReason, rules: null };
  const multiTenant = runtime ? runtime.config.multiTenant : true;
  const connJoin = runtime && multiTenant
    ? (await import('../domains/claims.js')).sendingConnections(runtime as Runtime)
    : undefined;

  type Row = { id: string; workspace_id: string; region: string; status: string; kind: string; account_id: string | null; connection_kind: ReadyConnection['kind'] | null };
  const { rows } = await tx.execute<Row>(sql`
    WITH picked AS (
      SELECT e.workspace_id, e.id
      FROM sending_emails e
      WHERE e.status IN ('queued', 'scheduled')
        AND NOT e.screened
        AND e.attempt_started_at IS NULL
        ${input.workspaceId ? sql`AND e.workspace_id = ${input.workspaceId}` : sql``}
        ${input.kind ? sql`AND e.snapshot->>'kind' = ${input.kind}` : sql``}
        ${input.before ? sql`AND e.created_at <= ${input.before}::timestamptz` : sql``}
      ORDER BY e.created_at, e.id
      LIMIT ${input.limit}
      FOR UPDATE OF e SKIP LOCKED
    ), released AS (
      UPDATE sending_emails e
      SET screened = true,
          lease_until = NULL,
          snapshot = jsonb_set(e.snapshot, '{screenVerdict}', ${JSON.stringify(verdict)}::jsonb, true),
          updated_at = clock_timestamp()
      FROM picked p
      WHERE e.workspace_id = p.workspace_id AND e.id = p.id
        AND e.status IN ('queued', 'scheduled')
        AND NOT e.screened
        AND e.attempt_started_at IS NULL
      RETURNING e.workspace_id, e.id, e.region, e.status, e.snapshot->>'kind' AS kind, e.snapshot->'binding'->>'account' AS binding_account
    )
    SELECT r.id, r.workspace_id, r.region, r.status, r.kind,
      ${connJoin ? sql`coalesce(pc.aws_account_id, r.binding_account)` : multiTenant ? sql`coalesce(r.binding_account, (SELECT pc.aws_account_id FROM provider_connections pc WHERE pc.workspace_id = r.workspace_id AND pc.state = 'ready' AND pc.region = r.region LIMIT 1))` : sql`NULL::text`} AS account_id,
      ${connJoin ? sql`pc.kind` : sql`NULL::text`} AS connection_kind
    FROM released r
    ${connJoin ? sql`LEFT JOIN ${connJoin} pc ON pc.workspace_id = r.workspace_id AND pc.region = r.region` : sql``}`);

  const seen = new Set<string>();
  const ids: string[] = [];
  const partitions = new Map<string, ReleasedPartition>();
  for (const r of rows) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    ids.push(r.id);
    if (r.status === 'queued') {
      const accountId = r.account_id ?? undefined;
      const pKey = `${accountId ?? ''}:${r.region}`;
      const entry = partitions.get(pKey) ?? { region: r.region, accountId, kind: r.connection_kind ?? undefined, count: 0, priority: false };
      entry.count++;
      entry.priority ||= r.kind === 'transactional';
      partitions.set(pKey, entry);
    }
  }
  const result = { releaseId, verdictReason, released: ids.length, ids };
  return {
    result,
    partitions: [...partitions.values()],
    audit: {
      action: 'screen-release-held',
      before: null,
      after: {
        releaseId,
        verdictReason,
        released: ids.length,
        limit: input.limit,
        ...(input.workspaceId ? { workspaceId: input.workspaceId } : {}),
        ...(input.kind ? { kind: input.kind } : {}),
        ...(input.before ? { before: input.before } : {}),
        ...(input.overrideId ? { overrideId: input.overrideId } : {}),
        sampleIds: ids.slice(0, 20),
      },
      reason: input.reason,
      ticketRef: input.ticketRef,
    },
  };
}

export async function wakeReleasedPartitions(runtime: Pick<Runtime, 'dispatch'>, partitions: ReleasedPartition[]) {
  for (const target of partitions) {
    try { await runtime.dispatch?.(target.region, target.accountId, target.count, target.kind, target.priority); }
    catch { log('warn', { code: 'DISPATCH_WAKE_FAILED', region: target.region, message: 'Released mail is durable; the dispatcher polls and the scheduler pings it.' }); }
  }
}

export function writeScriptOperatorAudit(tx: DbExecutor, actor: string, audit: { action: string; before?: unknown; after?: unknown; reason: string; ticketRef?: string }) {
  return tx.execute(sql`INSERT INTO hosted_operator_audit(workspace_id, action, details, operator_id, via, reason, ticket_ref, before, after)
    VALUES('platform', ${audit.action}, ${JSON.stringify({ via: 'script', actor })}::jsonb, ${actor}, 'script', ${audit.reason}, ${audit.ticketRef ?? null},
      ${JSON.stringify(audit.before ?? null)}::jsonb, ${JSON.stringify(audit.after ?? null)}::jsonb)`);
}