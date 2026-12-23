import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { ApiError, ModuleLoadError, errors, notFound } from '../core/errors.js';
import { json, response, security } from '../core/http.js';
import { withMemory } from '../core/isolate-memory.js';
import type { App, DbExecutor, Runtime } from '../core/types.js';
import { log } from '../log.js';
import { INBOUND_ADDRESS_STORE_LIMIT } from '../mailbox/inbound/bounds.js';
import { extractParsedBody, parseInboundMime, type ParsedMailBody } from '../mailbox/ingest/pipeline.js';
import { PARSE_LIMIT } from '../mailbox/mime.js';
import type { MimePart } from '../mailbox/mime-index.js';
import { boundMailBucket, isS3Bucket, readMailBytes, withMailObjects } from '../mailbox/objects.js';
import { mailJson, mailText } from '../mailbox/text.js';
import { operatorActor, operatorRequestHash, writeOperatorAudit } from './routes.js';

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 200;
const TIME_BUDGET_MS = 15_000;
const FETCH_CONCURRENCY = 4;

const WorkspaceParam = z.object({ id: z.string().min(1).max(100) });
const HeadersSchema = z.object({ 'Idempotency-Key': z.string().min(1).max(200).optional() });
const ReparseBody = z
  .object({
    limit: z.number().int().min(1).max(MAX_LIMIT).default(DEFAULT_LIMIT).describe('Maximum messages to process in this call (default 100, max 200).'),
    cursor: z.string().min(1).max(300).optional().describe('Opaque nextCursor returned by the previous call.'),
    reason: z.string().trim().min(10).max(1000).optional().describe('Optional audit reason (at least 10 characters).'),
    ticketRef: z.string().trim().min(1).max(200).optional().describe('Optional support ticket ID or URL.'),
  })
  .strict();

const ReparseResponse = z
  .object({
    processed: z.number().int(),
    parsed: z.number().int(),
    oversized: z.number().int(),
    unreadable: z.array(z.object({ id: z.string(), reason: z.string() })),
    nextCursor: z.string().nullable(),
    remaining: z.number().int(),
  })
  .openapi('OperatorReparseAppendedMailResponse');

type ReparseResult = z.infer<typeof ReparseResponse>;

/** Candidate appended rows for a workspace whose body is still empty and has not been parsed or marked truncated. */
const unparsedAppend = sql`verdicts->>'origin' = 'client-append'
  AND NOT (verdicts ? 'body')
  AND coalesce(text, '') = ''
  AND html IS NULL
  AND NOT body_truncated
  AND raw_bucket IS NOT NULL
  AND raw_key IS NOT NULL`;

const cursorSchema = z.object({ id: z.string().min(1).max(120) }).strict();
const encodeCursor = (id: string) => Buffer.from(JSON.stringify({ id }), 'utf8').toString('base64url');
function decodeCursor(cursor?: string): string | null {
  if (!cursor) return null;
  try {
    return cursorSchema.parse(JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'))).id;
  } catch {
    throw new ApiError(422, 'INVALID_CURSOR', 'Use nextCursor from the previous response.', 'cursor');
  }
}

type Candidate = {
  id: string;
  region: string | null;
  raw_bucket: string;
  raw_key: string;
  size_bytes: number | null;
  mime: MimePart | null;
};

function canReadBucket(runtime: Runtime, bucket: string): boolean {
  if (bucket.startsWith('r2:')) return bucket === boundMailBucket(runtime);
  if (bucket === 'local:') return !runtime.config.multiTenant;
  return true;
}

function classifyFailure(error: unknown): string {
  if (error instanceof ModuleLoadError) throw error;
  if (error instanceof ApiError) {
    if (error.status === 404) return 'object_missing';
    if (error.status === 403) return 'access_denied';
    if (error.status === 413) return 'invalid_size';
    if (error.status === 429 || error.code === 'ISOLATE_MEMORY_BUSY' || error.code === 'MEMORY_CONCURRENCY_LIMIT') return 'memory_busy';
    return error.status >= 500 ? 'storage_error' : 'unreadable';
  }
  if (error instanceof Error) {
    if (error.message === 'Mail object length changed' || error.message === 'Incomplete mail object') return 'size_mismatch';
    if (error.name === 'NoSuchKey' || error.name === 'NotFound' || error.name === 'NoSuchBucket') return 'object_missing';
    if (error.name === 'AccessDenied') return 'access_denied';
    if (error.name === 'TimeoutError' || error.name === 'AbortError') return 'timeout';
  }
  return 'storage_error';
}

type RowOutcome =
  | { kind: 'parsed'; body: ParsedMailBody }
  | { kind: 'oversized' }
  | { kind: 'unreadable'; reason: string };

type MessageUpdate = {
  id: string; isOversized: boolean; text: string | null; html: string | null; snippet: string;
  bodyTruncated: boolean; mime: string | null; headers: string; inReplyTo: string | null;
  references: string; replyTo: string; sentAt: string | null; status: string; verdictPatch: string;
};

type InitRow = {
  ws_exists: boolean; claimed: boolean; prior_hash: string | null;
  prior_response: ReparseResult | { _pending: true } | null; candidates: Candidate[];
};

const isPendingResponse = (value: unknown): boolean =>
  typeof value === 'object' && value !== null && (value as { _pending?: unknown })._pending === true;

function resolvePrior(prior: { request_hash: string; response: ReparseResult | { _pending: true } } | undefined, requestHash: string): ReparseResult {
  if (prior && prior.request_hash !== requestHash) {
    throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', 'This Idempotency-Key was used for a different request.');
  }
  if (!prior || isPendingResponse(prior.response)) {
    throw new ApiError(409, 'IDEMPOTENCY_IN_PROGRESS', 'A request with this Idempotency-Key is still running. Retry with the same key.', undefined, true);
  }
  return prior.response as ReparseResult;
}

async function fetchAndParseCandidate(rt: Runtime, wid: string, row: Candidate, signal: AbortSignal): Promise<RowOutcome> {
  if (!canReadBucket(rt, row.raw_bucket)) return { kind: 'unreadable', reason: 'storage_unavailable' };
  if (row.size_bytes !== null && (!Number.isSafeInteger(row.size_bytes) || row.size_bytes < 0)) return { kind: 'unreadable', reason: 'invalid_size' };
  if (row.size_bytes !== null && row.size_bytes > PARSE_LIMIT) return { kind: 'oversized' };
  if (isS3Bucket(row.raw_bucket) && !row.region) return { kind: 'unreadable', reason: 'missing_region' };
  try {
    return await withMailObjects(rt, wid, row.region ?? '', row.raw_bucket, async (o) => {
      const size = row.size_bytes ?? await o.head(row.raw_key);
      if (size === null) return { kind: 'unreadable' as const, reason: 'object_missing' };
      if (!Number.isSafeInteger(size) || size < 0) return { kind: 'unreadable' as const, reason: 'invalid_size' };
      if (size > PARSE_LIMIT) return { kind: 'oversized' as const };
      return withMemory(
        size * 3 + 1024 * 1024,
        async () => {
          const stream = await o.get(row.raw_key);
          if (!stream) return { kind: 'unreadable' as const, reason: 'object_missing' };
          const raw = await readMailBytes(stream, size, PARSE_LIMIT);
          const email = await parseInboundMime(raw);
          if (!email) return { kind: 'unreadable' as const, reason: 'parse_failed' };
          return { kind: 'parsed' as const, body: extractParsedBody(email, raw) };
        },
        { route: 'operator.reparseAppendedMail', workspaceId: wid, signal },
      );
    });
  } catch (error) {
    return { kind: 'unreadable', reason: classifyFailure(error) };
  }
}

async function claimAndFetchCandidates(rt: Runtime, operatorId: string, wid: string, idemKey: string | undefined, requestHash: string | null, after: string | null, limit: number): Promise<InitRow> {
  const { rows: [init] } = await rt.db.execute<InitRow>(idemKey && requestHash
    ? sql`WITH ws AS (
          SELECT id FROM workspaces WHERE id = ${wid}
        ), claimed AS (
          INSERT INTO operator_idempotency (operator_id, key, request_hash, response)
          SELECT ${operatorId}, ${idemKey}, ${requestHash}, '{"_pending":true}'::jsonb FROM ws
          ON CONFLICT (operator_id, key) DO NOTHING
          RETURNING true AS ok
        ), prior AS (
          SELECT request_hash, response FROM operator_idempotency
          WHERE EXISTS (SELECT 1 FROM ws) AND operator_id = ${operatorId} AND key = ${idemKey}
        ), cand AS (
          SELECT id, region, raw_bucket, raw_key, size_bytes, mime FROM mail_messages
          WHERE EXISTS (SELECT 1 FROM claimed) AND workspace_id = ${wid} AND ${unparsedAppend}
            ${after ? sql`AND id > ${after}` : sql``}
          ORDER BY id LIMIT ${limit + 1}
        )
        SELECT EXISTS (SELECT 1 FROM ws) AS ws_exists, EXISTS (SELECT 1 FROM claimed) AS claimed,
          (SELECT request_hash FROM prior) AS prior_hash, (SELECT response FROM prior) AS prior_response,
          coalesce((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM cand c), '[]'::jsonb) AS candidates`
    : sql`WITH ws AS (
          SELECT id FROM workspaces WHERE id = ${wid}
        ), cand AS (
          SELECT id, region, raw_bucket, raw_key, size_bytes, mime FROM mail_messages
          WHERE EXISTS (SELECT 1 FROM ws) AND workspace_id = ${wid} AND ${unparsedAppend}
            ${after ? sql`AND id > ${after}` : sql``}
          ORDER BY id LIMIT ${limit + 1}
        )
        SELECT EXISTS (SELECT 1 FROM ws) AS ws_exists, false AS claimed,
          NULL::text AS prior_hash, NULL::jsonb AS prior_response,
          coalesce((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM cand c), '[]'::jsonb) AS candidates`);
  return init!;
}

async function processBatch(rt: Runtime, wid: string, batch: Candidate[], signal: AbortSignal) {
  const deadline = Date.now() + TIME_BUDGET_MS;
  const outcomes: RowOutcome[] = [];
  let next = 0, stoppedEarly = false;
  const worker = async () => {
    while (next < batch.length) {
      if (next > 0 && Date.now() >= deadline) { stoppedEarly = true; return; }
      const idx = next++;
      outcomes[idx] = await fetchAndParseCandidate(rt, wid, batch[idx]!, signal);
    }
  };
  await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, batch.length) }, worker));
  const unreadable: { id: string; reason: string }[] = [];
  const updates: MessageUpdate[] = [];
  for (let i = 0; i < next; i++) {
    const row = batch[i]!, outcome = outcomes[i]!;
    if (outcome.kind === 'unreadable') {
      unreadable.push({ id: row.id, reason: outcome.reason });
    } else if (outcome.kind === 'oversized') {
      updates.push({
        id: row.id, isOversized: true, text: null, html: null, snippet: '', bodyTruncated: true,
        mime: null, headers: '[]', inReplyTo: null, references: '[]', replyTo: '[]', sentAt: null,
        status: 'unparsed', verdictPatch: '{"body":{"parsed":false}}',
      });
    } else {
      const parsedBody = outcome.body, nextMime = parsedBody.mime ?? row.mime;
      const verdictPatch = {
        body: { parsed: true },
        ...(parsedBody.replyToCount > INBOUND_ADDRESS_STORE_LIMIT ? { replyToCount: parsedBody.replyToCount } : {}),
        ...(parsedBody.referencesCount > INBOUND_ADDRESS_STORE_LIMIT ? { referencesCount: parsedBody.referencesCount } : {}),
      };
      updates.push({
        id: row.id, isOversized: false,
        text: parsedBody.text === null ? null : mailText(parsedBody.text),
        html: parsedBody.html === null ? null : mailText(parsedBody.html),
        snippet: mailText(parsedBody.snippet), bodyTruncated: parsedBody.bodyTruncated,
        mime: nextMime ? mailJson(nextMime) : null, headers: mailJson(parsedBody.headers),
        inReplyTo: parsedBody.inReplyTo ? mailText(parsedBody.inReplyTo) : null,
        references: mailJson(parsedBody.references), replyTo: mailJson(parsedBody.replyTo),
        sentAt: parsedBody.sentAt, status: parsedBody.status, verdictPatch: mailJson(verdictPatch),
      });
    }
  }
  return { processed: next, lastId: next > 0 ? batch[next - 1]!.id : null, stoppedEarly, unreadable, updates };
}

async function flushUpdates(tx: DbExecutor, wid: string, updates: MessageUpdate[]) {
  if (!updates.length) {
    const { rows: [rem] } = await tx.execute<{ n: number }>(sql`
      SELECT count(*)::int AS n FROM mail_messages WHERE workspace_id = ${wid} AND ${unparsedAppend}`);
    return { parsed: 0, oversized: 0, remaining: rem?.n ?? 0 };
  }
  const { rows: [counts] } = await tx.execute<{ parsed: number; oversized: number; remaining: number }>(sql`
    WITH updated AS (
      UPDATE mail_messages AS m SET
        text = u.u_text, html = u.u_html, snippet = u.u_snippet, body_truncated = u.u_body_truncated,
        mime = CASE WHEN u.is_oversized THEN m.mime ELSE u.u_mime END,
        headers = CASE WHEN NOT u.is_oversized AND m.headers = '[]'::jsonb THEN u.u_headers ELSE m.headers END,
        in_reply_to = CASE WHEN u.is_oversized THEN m.in_reply_to ELSE coalesce(m.in_reply_to, u.u_in_reply_to) END,
        "references" = CASE WHEN NOT u.is_oversized AND m."references" = '[]'::jsonb THEN u.u_references ELSE m."references" END,
        reply_to = CASE WHEN NOT u.is_oversized AND m.reply_to = '[]'::jsonb THEN u.u_reply_to ELSE m.reply_to END,
        sent_at = CASE WHEN u.is_oversized THEN m.sent_at ELSE coalesce(m.sent_at, u.u_sent_at) END,
        status = u.u_status, verdicts = m.verdicts || u.verdict_patch, updated_at = now()
      FROM unnest(
        ${sql.param(updates.map(u => u.id))}::text[],
        ${sql.param(updates.map(u => u.isOversized))}::boolean[],
        ${sql.param(updates.map(u => u.text))}::text[],
        ${sql.param(updates.map(u => u.html))}::text[],
        ${sql.param(updates.map(u => u.snippet))}::text[],
        ${sql.param(updates.map(u => u.bodyTruncated))}::boolean[],
        ${sql.param(updates.map(u => u.mime))}::jsonb[],
        ${sql.param(updates.map(u => u.headers))}::jsonb[],
        ${sql.param(updates.map(u => u.inReplyTo))}::text[],
        ${sql.param(updates.map(u => u.references))}::jsonb[],
        ${sql.param(updates.map(u => u.replyTo))}::jsonb[],
        ${sql.param(updates.map(u => u.sentAt))}::timestamptz[],
        ${sql.param(updates.map(u => u.status))}::text[],
        ${sql.param(updates.map(u => u.verdictPatch))}::jsonb[]
      ) AS u(u_id, is_oversized, u_text, u_html, u_snippet, u_body_truncated, u_mime, u_headers, u_in_reply_to, u_references, u_reply_to, u_sent_at, u_status, verdict_patch)
      WHERE m.workspace_id = ${wid} AND m.id = u.u_id AND ${unparsedAppend}
      RETURNING m.id, u.is_oversized
    )
    SELECT
      (SELECT count(*)::int FROM updated WHERE NOT is_oversized) AS parsed,
      (SELECT count(*)::int FROM updated WHERE is_oversized) AS oversized,
      (SELECT count(*)::int FROM mail_messages WHERE workspace_id = ${wid} AND ${unparsedAppend} AND NOT (id = ANY(SELECT id FROM updated))) AS remaining`);
  return counts ?? { parsed: 0, oversized: 0, remaining: 0 };
}

export function registerOperatorReparseAppended(app: App) {
  app.openapi(
    createRoute({
      hide: true,
      tags: ['Operator'],
      security,
      method: 'post',
      path: '/v1/operator/workspaces/{id}/reparse-appended-mail',
      operationId: 'operatorReparseAppendedMail',
      description: 'Re-parse IMAP APPENDed messages whose body is still empty for one workspace, synchronously in cursor-paged batches.',
      request: { params: WorkspaceParam, headers: HeadersSchema, body: json(ReparseBody) },
      responses: { 200: response(ReparseResponse), ...errors },
    }),
    async (c) => {
      const operator = await operatorActor(c, 'operator'), wid = c.req.valid('param').id, body = c.req.valid('json');
      const after = decodeCursor(body.cursor), rt = c.env;
      const idemKey = c.req.header('Idempotency-Key'), requestHash = idemKey ? operatorRequestHash(c, body) : null;
      const init = await claimAndFetchCandidates(rt, operator.userId, wid, idemKey, requestHash, after, body.limit);
      if (!init.ws_exists) notFound('Workspace');
      if (idemKey && requestHash && !init.claimed) {
        const prior = init.prior_hash !== null && init.prior_response !== null
          ? { request_hash: init.prior_hash, response: init.prior_response }
          : (await rt.db.execute<{ request_hash: string; response: ReparseResult | { _pending: true } }>(sql`
              SELECT request_hash, response FROM operator_idempotency WHERE operator_id = ${operator.userId} AND key = ${idemKey}`)).rows[0];
        return c.json(resolvePrior(prior, requestHash), 200);
      }
      let completed = false;
      try {
        const hasMoreFetched = init.candidates.length > body.limit, batch = init.candidates.slice(0, body.limit);
        const { processed, lastId, stoppedEarly, unreadable, updates } = await processBatch(rt, wid, batch, c.req.raw.signal);
        const nextCursor = (hasMoreFetched || stoppedEarly) && lastId !== null ? encodeCursor(lastId) : null;
        const result = await rt.db.transaction(async (tx) => {
          const { parsed, oversized, remaining } = await flushUpdates(tx, wid, updates);
          const out: ReparseResult = { processed, parsed, oversized, unreadable, nextCursor, remaining };
          await writeOperatorAudit(tx, c, operator, wid, {
            action: 'operator-reparse-appended-mail',
            after: { processed, parsed, oversized, unreadableCount: unreadable.length, remaining },
            reason: body.reason,
            ticketRef: body.ticketRef,
          });
          if (idemKey && requestHash) {
            await tx.execute(sql`UPDATE operator_idempotency SET response = ${JSON.stringify(out)}::jsonb
              WHERE operator_id = ${operator.userId} AND key = ${idemKey}`);
          }
          return out;
        });
        completed = true;
        log('info', { code: 'OPERATOR_REPARSE_APPENDED_MAIL', workspaceId: wid, processed, parsed: result.parsed, oversized: result.oversized, unreadableCount: unreadable.length, remaining: result.remaining });
        return c.json(result, 200);
      } catch (error) {
        if (idemKey && !completed) {
          await rt.db.execute(sql`DELETE FROM operator_idempotency WHERE operator_id = ${operator.userId} AND key = ${idemKey} AND response = '{"_pending":true}'::jsonb`).catch(() => {});
        }
        throw error;
      }
    },
  );
}