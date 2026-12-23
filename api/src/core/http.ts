import { z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
export * from './admission.js';
import type { Runtime, DbExecutor, Ctx, ServerTimings } from './types.js';
import { ApiError } from './errors.js';

/**
 * How long each statement of a read may run (budgetedRead), and the refusal past it. A dashboard read that needs longer
 * holds one of the database's few connections for up to the proxy's 60 seconds, beside sending: past its limit it is
 * refused instead, and the caller narrows it.
 */
export type ReadBudget = { seconds: number; refusal: () => ApiError; locksRows?: boolean };
/** A list or aggregate the caller can narrow (Logs, listEmails, metrics, campaign counts, inbound lists). */
export const readLimit = (seconds: number): ReadBudget => ({ seconds,
  refusal: () => new ApiError(422, 'READ_TOO_LARGE', `This request is too broad to answer within ${seconds} seconds. Narrow the dates or filters.`) });
/** The OpenAPI description of that refusal, for the routes that take a budget. */
export const readLimitNote = (seconds: number) => `Each statement stops after ${seconds} seconds: a request that needs longer is refused with 422 READ_TOO_LARGE. Narrow the dates or filters.`;
/**
 * One transaction whose every statement stops after the budget's seconds (SET LOCAL statement_timeout), so a
 * slow read is refused (SQLSTATE 57014 becomes the budget's refusal) instead of holding its connection. Costs BEGIN,
 * SET and COMMIT: three round trips on the read's own connection. Default to READ ONLY; even SELECT FOR SHARE
 * needs READ WRITE, including when a function called by the query takes the lock.
 */
export async function budgetedRead<T>(db: Runtime['db'], work: (tx: DbExecutor) => Promise<T>, budget: ReadBudget, isolationLevel?: 'repeatable read'): Promise<T> {
  if (!Number.isInteger(budget.seconds) || budget.seconds < 1) throw new Error('A read budget is a whole number of seconds.');
  try {
    return await db.transaction(async tx => {
      await tx.execute(sql.raw(`SET LOCAL statement_timeout = '${budget.seconds}s'`));
      return work(tx);
    }, { accessMode: budget.locksRows ? 'read write' : 'read only', ...(isolationLevel && { isolationLevel }) });
  } catch (error) {
    if (statementTimedOut(error)) throw budget.refusal();
    throw error;
  }
}
/** A statement ended by statement_timeout (SQLSTATE 57014), as the driver reports it or wraps it. */
export const statementTimedOut = (error: unknown) => [error, (error as { cause?: unknown })?.cause].some(e => (e as { code?: string } | null)?.code === '57014');
export const security: Record<string, string[]>[] = [{ bearerAuth: [] }, { dashboardSession: [] }, { secureDashboardSession: [] }];
export const IdParams = z.object({ id: z.string().min(1).max(120) });
export function literalSearch(value: string) { return `%${value.replace(/[\\%_]/g, character => `\\${character}`)}%`; }
export const PageQuery = z.object({ cursor: z.string().max(200).optional(), limit: z.coerce.number().int().min(1).max(100).default(25) });
export const AudienceSpec = z.object({ listId: z.string().min(1).max(120), segmentId: z.string().min(1).max(120).optional(), excludeListIds: z.array(z.string().min(1).max(120)).max(20).optional(), excludeSegmentIds: z.array(z.string().min(1).max(120)).max(20).optional(),
  priority: z.object({ property: z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,79}$/), values: z.array(z.string().max(200)).min(1).max(20) }).strict().optional().describe('Send order: contacts whose property equals an earlier value are reviewed and released first; everyone else follows. Useful with paced sending, e.g. { property: "plan", values: ["active", "former"] }.') }).strict();
export const json = <T extends z.ZodType>(schema: T) => ({ content: { 'application/json': { schema } }, required: true });
export const response = <T extends z.ZodType>(schema: T, description = 'Success') => ({ description, content: { 'application/json': { schema } } });
export const page = <T extends z.ZodType>(schema: T) => z.object({ data: z.array(schema), nextCursor: z.string().nullable() });
/**
 * A time-ordered ID for high-volume rows (emails, events, webhook and inbound webhook deliveries, jobs, threads), in
 * id()'s format: a UUIDv7 (RFC 9562), 48 bits of Unix milliseconds then 74 random bits, so a new row lands at the end
 * of its indexes instead of on a random page. row_id() builds the same in SQL (migration 392). It shows when the row was
 * made, so it is never a secret or a capability; and IDs from the same millisecond, or from machines whose clocks
 * differ, come in no particular order.
 */
export function rowId(prefix: string) { return `${prefix}_${Date.now().toString(16).padStart(12, '0')}7${crypto.randomUUID().replaceAll('-', '').slice(13)}`; }
/** A timestamp as the API returns it (ISO 8601, UTC), from a Date, Unix milliseconds, Postgres text ("2026-11-13 10:00:00.123+00") or ISO. */
export function isoTime(value: Date | number): string;
export function isoTime(value: string | Date | number | null | undefined): string | null;
export function isoTime(value: string | Date | number | null | undefined): string | null {
  if (value == null || value === '') return null;
  return typeof value === 'string'
    ? new Date(value.includes('T') ? value : value.replace(' ', 'T').replace(/([+-]\d{2})$/, '$1:00')).toISOString()
    : new Date(value).toISOString();
}
/** A (created_at, id) page cursor, bound to its resource and filters; microseconds survive the round trip. */
export function readCursor(value: string | undefined, binding: string): { at: string; id: string } | null {
  if (!value) return null;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error();
    // ISO 8601 allows offsets up to ±23:59; Postgres refuses past ±15:59 (22009), so an edited cursor would be a 500.
    const tuple = z.tuple([z.string().datetime({ offset: true }).regex(/(?:Z|[+-](?:0\d|1[0-5]):[0-5]\d)$/), z.string().min(1).max(120), z.literal(binding)]).parse(JSON.parse(Buffer.from(value, 'base64url').toString('utf8')));
    return { at: tuple[0], id: tuple[1] };
  } catch { throw new ApiError(422, 'INVALID_CURSOR', 'Use the returned cursor with the same filters.', 'cursor'); }
}
export function encodeCursor(last: { id: string; createdAt: string }, binding: string) {
  return Buffer.from(JSON.stringify([last.createdAt.replace(' ', 'T').replace(/([+-]\d{2})$/, '$1:00'), last.id, binding])).toString('base64url');
}
export function nextCursor(rows: { id: string; createdAt: string }[], limit: number, binding: string) {
  const last = rows[limit - 1];
  return rows.length > limit && last ? encodeCursor(last, binding) : null;
}
/**
 * One atomic per-minute counter in api_request_budgets, named by `key` within a workspace: true while this minute's
 * charges, this one included, stay within `limit`. A window stored in the future (an operator's or a test's hold) stays.
 */
/** Read-only check for whether a workspace's per-minute budget is already spent (does not increment usage). */
export async function budgetExhausted(runtime: Pick<Runtime, 'db'>, workspaceId: string, key: string, limit: number) {
  const { rows: [row] } = await runtime.db.execute<{ exhausted: boolean }>(sql`SELECT (window_start >= date_trunc('minute', now()) AND used >= ${limit}) AS exhausted FROM api_request_budgets WHERE workspace_id = ${workspaceId} AND key_id = ${key}`);
  return row?.exhausted === true;
}
// `runtime.db` may be an open transaction: a Worker's pool holds one connection, so a charge made beside a transaction
// would wait for the very connection that transaction is holding.
export async function chargeBudget(runtime: { db: DbExecutor }, workspaceId: string, key: string, limit: number) {
  const { rows: [row] } = await runtime.db.execute<{ used: number }>(sql`INSERT INTO api_request_budgets(workspace_id, key_id, window_start, used)
    VALUES (${workspaceId}, ${key}, date_trunc('minute', now()), 1)
    ON CONFLICT (workspace_id, key_id) DO UPDATE SET
      used = CASE WHEN excluded.window_start > api_request_budgets.window_start THEN 1 ELSE least(api_request_budgets.used + 1, ${limit + 1}) END,
      window_start = greatest(api_request_budgets.window_start, excluded.window_start) RETURNING used`);
  return row!.used <= limit;
}
// All credentials and image-producing routes share one atomic workspace counter.
export async function chargeRenderBudget(c: Ctx, workspaceId: string) {
  const limit = 30;
  if (!await chargeBudget(c.env, workspaceId, 'render:images', limit)) {
    c.header('Retry-After', '60');
    throw new ApiError(429, 'RENDER_RATE_LIMITED', `This workspace allows ${limit} image previews and imports per minute. Retry after the window resets.`, undefined, true);
  }
}
export async function timed<T>(c: Ctx, name: string, work: () => Promise<T>): Promise<T> {
  const start = performance.now();
  try { return await work(); }
  finally { c.get('serverTimings').push({ name, durationMs: performance.now() - start }); }
}
/**
 * timed() for code without the Hono context: times the step only when its caller passed the request's timings. A step
 * that runs again adds to its one entry, as the log line keeps one value per name.
 */
export function timedStep<T>(timings: ServerTimings | undefined, name: string, work: () => Promise<T>): Promise<T> {
  if (!timings) return work();
  const start = performance.now();
  const record = () => {
    const durationMs = performance.now() - start, entry = timings.find(item => item.name === name);
    if (entry) entry.durationMs += durationMs; else timings.push({ name, durationMs });
  };
  return (async () => { try { return await work(); } finally { record(); } })();
}
export function randomSecret(prefix: string) {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return prefix + Array.from(bytes, n => n.toString(16).padStart(2, '0')).join('');
}
