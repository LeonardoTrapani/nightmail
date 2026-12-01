/** Private RPC for our own inbound mail server. No OpenAPI/MCP registration. The server has already written the message to
 * staging/<id> in the pool's receiving bucket; this records it as an SES receipt is recorded. The caller names no
 * workspace, bucket or topic: they come from the pool's own row and from the recipients' claims. Before that it asks
 * whether a recipient's host is claimed and, for a host that wants it, whether the message would be dropped. Every few
 * seconds it also probes recording (probed()), which leaves nothing behind. */
import { createHash } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { drizzle, NodePgTransaction } from 'drizzle-orm/node-postgres';
import type { Pool, PoolClient } from 'pg';
import { z } from 'zod';
import { ApiError, databaseCodeOf, lazyModule } from '../core/errors.js';
import { boundRequestBody } from '../core/request-body.js';
import { poolReceives } from '../core/states.js';
import type { App, Config, Runtime } from '../core/types.js';
import { builtinApex } from '../domains/builtin-limits.js';
import { log } from '../log.js';
import { acceptInboundNotification, MX_STORE_MS, mxIdPattern, mxIdTime, takenIn, wakeReceivedMail } from '../mailbox/ingest/receipts.js';
import { storageBinding } from '../mailbox/ingest/input.js';
import { mailboxS3, STAGING_PREFIX } from '../mailbox/setup.js';
import type { ReadyConnection } from '../ses/byo/credentials.js';
import { mxLane, PROBE_HEADER } from './admission.js';

const loadS3 = lazyModule(() => import('@aws-sdk/client-s3'));
const bad = () => new ApiError(403, 'PROTOCOL_DENIED', 'Protocol access denied.');
const unavailable = () => new ApiError(503, 'MX_OBJECT_UNAVAILABLE', 'The staged object could not be checked.', undefined, true);
const mismatch = () => new ApiError(409, 'MX_OBJECT_MISMATCH', 'The staged object is missing or is not the one this request describes.');
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

const MAX_OBJECT = 40 * 1024 * 1024; // Ingest reads no larger staged object (mailbox/mime.ts).
const CLOCK_SKEW_MS = 5 * 60_000;
// The server gives one attempt 5 seconds and a commit 17 in all, then tells the sender to retry: rows written later would
// be a second copy. So the object is checked within CHECK_MS or nothing is written, and the writing statement is
// cancelled at WRITE_MS, its waits for locks included.
const CHECK_MS = 3000, WRITE_MS = 4000;
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const verdict = z.enum(['PASS', 'FAIL', 'GRAY', 'PROCESSING_FAILED']);
// No control characters: the server removes them, and cuts to these lengths.
const text = (max: number) => z.string().max(max).regex(/^[^\x00-\x1f\x7f]*$/);
const recipients = z.array(z.string().max(320).regex(/^[!-?A-~]+@[!-?A-~]+$/)).min(1).max(100);
const host = z.object({ op: z.literal('host'), host: z.string().max(255).regex(/^[!-~]+$/) });
const drops = z.object({ op: z.literal('drops'), recipients, spam: verdict, virus: verdict });
const commit = z.object({
  op: z.literal('commit'),
  id: z.string().regex(mxIdPattern),
  size: z.number().int().positive().max(MAX_OBJECT),
  sha256: digest,
  bodySha256: digest,
  mailFrom: text(320),
  recipients,
  receivedAt: z.iso.datetime().refine(at => Math.abs(Date.now() - Date.parse(at)) <= CLOCK_SKEW_MS),
  verdicts: z.object({ spf: verdict, dkim: verdict, dmarc: verdict, spam: verdict, virus: verdict }),
  headers: z.object({ from: z.array(text(998)).max(8), subject: text(998).optional(), messageId: text(998).optional() }),
  peer: z.string().regex(/^[0-9a-fA-F:.]{1,64}$/),
  helo: text(255),
  tls: z.boolean(),
});
// A probe's object key is never a message's ID (mxIdPattern is upper case after "mx-"), so a probe can't check, record or
// reopen anything of a message's. Every probe has a key of its own; all are signed for one scope, PROBE_SCOPE, so they share
// one admission lane. The scope has an '@', which no host has (a recipient's host follows its last '@'), so no lookup a
// sender can cause shares that lane.
const probeKey = /^mx-probe-[0-9a-z-]{1,64}$/;
export const PROBE_SCOPE = '@mx-probe';
const probe = z.object({ op: z.literal('probe'), key: z.string().regex(probeKey), size: z.number().int().positive().max(1024), sha256: digest });
const rpc = z.discriminatedUnion('op', [host, drops, commit, probe]);
/** The probe failed in the database: its cause kept, so that the failure's SQLSTATE is counted and logged. */
const writeFailed = (cause?: unknown) => Object.assign(new ApiError(503, 'MX_PROBE_WRITE_FAILED', 'The probe could not write.', undefined, true), { cause });
/** Ends the probe's transaction once its write is in: rolled back. */
class Probed<T> extends Error {
  constructor(readonly value: T) { super(); }
}

/** Both SQL phases are rollback-only. Production owns the pg checkout from BEGIN through the rollback
 * acknowledgement. A caller already in a transaction (the acceptance fixture) owns its connection:
 * use a savepoint and await cleanup rather than releasing or detaching work on that connection. */
async function probeTransaction<T>(db: Runtime['db'], signal: AbortSignal, until: number, work: (tx: Runtime['db']) => Promise<T>): Promise<T> {
  const remaining = () => {
    const ms = Math.floor(until - performance.now()) - 100; // leave time for rollback and the answer
    if (ms <= 0 || signal.aborted) throw writeFailed();
    return String(ms);
  };
  const transaction = async (connection: Runtime['db']) => {
    try {
      await connection.transaction(async tx => {
        const ms = remaining();
        await tx.execute(sql`SELECT set_config('statement_timeout',${ms},true),set_config('lock_timeout',${ms},true),
          set_config('client_connection_check_interval','50ms',true)`);
        remaining();
        const result = await work(tx);
        throw new Probed(result); // Drizzle awaits ROLLBACK (or ROLLBACK TO SAVEPOINT) before rethrowing.
      });
      throw writeFailed();
    } catch (error) {
      if (!(error instanceof Probed)) throw error;
      remaining();
      return error.value as T;
    }
  };
  remaining();
  const pool = (db as { $client?: Pool }).$client;
  if (db instanceof NodePgTransaction) return transaction(db);
  if (!pool || !('totalCount' in pool)) throw writeFailed();
  // pg cannot retract a pending connect. Don't stack periodic probes behind a previous waiter.
  if (pool.waitingCount > 0) throw writeFailed();
  return new Promise<T>((resolve, reject) => {
    let active: PoolClient | undefined;
    const lost = (error: Error) => { discard(); reject(error); };
    const discard = () => {
      const client = active;
      if (!client) return;
      active = undefined;
      client.release(true); // evict and close even mid-BEGIN/query/ROLLBACK; never reuse an uncertain session
      client.removeListener('error', lost);
    };
    const abort = () => { discard(); reject(writeFailed()); };
    signal.addEventListener('abort', abort, { once: true });
    void (async () => {
      try {
        const client = await pool.connect();
        if (signal.aborted) { client.release(); return; } // late unused checkout
        active = client;
        client.on('error', lost);
        remaining();
        const value = await transaction(drizzle(client));
        if (active !== client) return; // an error or abort already evicted it and settled the request
        client.removeListener('error', lost);
        active = undefined;
        client.release();
        resolve(value);
      } catch (error) { discard(); reject(error); }
      finally { signal.removeEventListener('abort', abort); }
    })();
  });
}
const hostOf = (address: string) => address.split('@')[1]!;

/** Whether any workspace has any claim on the name: the owners route() holds mail for (mailbox/ingest/receipts.ts), in any
 * region or state, and the built-in names while they are on. False is the only answer that lets the server refuse a
 * recipient for good, so it is given only for a name whose mail route() keeps for nobody. ask: some mail for the name is
 * dropped (takenIn), so the server asks before it stores a message (dropped). */
async function claimed(runtime: Runtime, name: string) {
  const { rows: [row] } = await runtime.db.execute<{ claimed: boolean; ask: boolean }>(sql`SELECT b.ask,CASE WHEN b.ask THEN b.open ELSE EXISTS(SELECT FROM mailbox_domains m WHERE m.name=${name} OR m.receiving_host=${name})
    OR EXISTS(SELECT FROM domain_claims dc WHERE (dc.name=${name} OR dc.receiving_host=${name}) AND dc.claim_scope<>'account') END AS claimed
    FROM (SELECT EXISTS(SELECT FROM builtin_domains b WHERE b.name=${name}) OR coalesce(${builtinApex(runtime.config).parent}::text=${name},false) AS ask,${!!runtime.config.builtinDomain}::boolean AS open) b`);
  return row!.claimed && row!.ask ? { claimed: true, ask: true } : { claimed: row!.claimed };
}

/** Whether route() drops a message for every one of its recipients. The server asks before it stores one, because it can't
 * remove what it has stored. A quoted address at the built-in parent may spell one of its role addresses, which route()
 * doesn't read it as, so it is no clear drop. */
async function dropped(runtime: Runtime, p: z.infer<typeof drops>) {
  const { rows: [row] } = await runtime.db.execute<{ dropped: boolean }>(sql`SELECT NOT EXISTS(SELECT FROM jsonb_array_elements_text(${JSON.stringify(p.recipients.map(r => r.toLowerCase()))}::jsonb) e(addr)
    WHERE (${takenIn(runtime.config, sql`addr`, sql`${p.spam}::text`, sql`${p.virus}::text`)}) OR starts_with(addr,'"') AND split_part(addr,'@',2)=${builtinApex(runtime.config).parent}::text) AS dropped`);
  return { dropped: row!.dropped };
}

async function record(runtime: Runtime, { region }: NonNullable<Config['mxInbound']>, p: z.infer<typeof commit>, content: string, caller: AbortSignal) {
  const signal = AbortSignal.any([caller, AbortSignal.timeout(CHECK_MS)]), wid = runtime.config.workspaceId;
  // The ID was made at the start of the transaction: an old one is no commit of ours, nor an object written long after it.
  const made = mxIdTime(p.id)!, now = Date.now();
  if (made < now - MX_STORE_MS || made > now + CLOCK_SKEW_MS) throw mismatch();
  const { rows: [pool] } = await runtime.db.execute<{ bucket: string; topic: string; account: string; binding: ReadyConnection | null }>(sql`SELECT inbound_bucket AS bucket,inbound_topic_arn AS topic,aws_account_id AS account,
    ${storageBinding(wid, sql`p.region`, sql`p.inbound_bucket`)} AS binding
    FROM provider_pool_regions p WHERE region=${region} AND ${poolReceives()} AND inbound_bucket IS NOT NULL AND inbound_topic_arn IS NOT NULL`);
  if (!pool) throw new ApiError(503, 'MX_REGION_UNAVAILABLE', 'The configured region does not receive mail.', undefined, true);
  const objectKey = STAGING_PREFIX + p.id;
  const [{ HeadObjectCommand }, s3] = await Promise.all([loadS3(), mailboxS3(runtime, wid, region, pool.bucket, runtime.db, pool.binding)]);
  const head = await s3.send(new HeadObjectCommand({ Bucket: pool.bucket, ExpectedBucketOwner: pool.account, Key: objectKey, ChecksumMode: 'ENABLED' }), { abortSignal: signal })
    .catch((e: { name?: string; $metadata?: { httpStatusCode?: number } }) => {
      const status = e.$metadata?.httpStatusCode;
      if (e.name === 'NotFound' || e.name === 'NoSuchKey' || status === 404) return null;
      log('warn', { code: 'MX_OBJECT_UNAVAILABLE', id: p.id, error: e.name, status });
      throw unavailable();
    }).finally(() => s3.destroy());
  if (head?.ContentLength !== p.size || head.ChecksumSHA256 !== Buffer.from(p.sha256, 'hex').toString('base64')
    || !head.LastModified || head.LastModified.getTime() > made + MX_STORE_MS) throw mismatch();
  // The object names the one request body that may record it, so no other envelope can be given to a stored message.
  if (head.Metadata?.['commit-sha256'] !== content) throw mismatch();
  if (signal.aborted) throw unavailable(); // The caller has gone, or is about to: write nothing.
  const scan = (status: z.infer<typeof verdict>) => ({ status });
  const message = {
    notificationType: 'Received',
    mail: { messageId: p.id, timestamp: p.receivedAt, source: p.mailFrom, commonHeaders: p.headers },
    receipt: { timestamp: p.receivedAt, recipients: [...new Set(p.recipients.map(r => r.toLowerCase()))], spamVerdict: scan(p.verdicts.spam), virusVerdict: scan(p.verdicts.virus),
      spfVerdict: scan(p.verdicts.spf), dkimVerdict: scan(p.verdicts.dkim), dmarcVerdict: scan(p.verdicts.dmarc),
      action: { type: 'S3', bucketName: pool.bucket, topicArn: pool.topic, objectKey } },
  };
  const queued = await runtime.db.transaction(async tx => {
    await tx.execute(sql`SELECT set_config('lock_timeout',${String(WRITE_MS)},true),set_config('statement_timeout',${String(WRITE_MS)},true)`);
    return acceptInboundNotification({ ...runtime, db: tx }, { topicArn: pool.topic, region, message });
  });
  try { await wakeReceivedMail(runtime, queued); } catch { log('warn', { code: 'QUEUE_WAKE_FAILED', message: 'Mailbox ingestion remains durable.' }); }
  // What exists for the ID now, not what this call inserted: a repeated commit answers the same.
  const { rows: [kept] } = await runtime.db.execute<{ recorded: number }>(sql`SELECT ((SELECT count(*) FROM mail_receipts WHERE bucket=${pool.bucket} AND ses_message_id=${p.id})
    +(SELECT count(*) FROM mail_receipt_holds WHERE bucket=${pool.bucket} AND ses_message_id=${p.id} AND status='held'))::int AS recorded`);
  const { recorded } = kept!;
  // Half of the hash: the log redacts a longer run of letters and digits as a credential.
  log('info', { code: 'MX_COMMIT', id: p.id, size: p.size, bodySha256: p.bodySha256.slice(0, 32), recorded, queued, peer: p.peer });
  return { recorded, queued };
}

/** The mail server's probe of recording, every few seconds while it runs: the checks and the write a commit makes, for a
 * small object the server stored as it stores a message (staging/<key>, naming this request), with the write rolled back.
 * The write is the commit's own statement (acceptInboundNotification) for a message with no recipients, which records it
 * as ignored: so it reads the pool's receiving rows and writes a mail_ignored_staging row, in a transaction with
 * the probe's remaining lock and statement budget, and the row is seen before the rollback. It answers only when all of that
 * worked, and leaves nothing: no receipt, hold, row, job, meter or log line of its own. */
async function probed(runtime: Runtime, { region }: NonNullable<Config['mxInbound']>, p: z.infer<typeof probe>, content: string, caller: AbortSignal) {
  const until = performance.now() + CHECK_MS;
  const signal = AbortSignal.any([caller, AbortSignal.timeout(CHECK_MS)]), wid = runtime.config.workspaceId;
  const { rows: [pool] } = await probeTransaction(runtime.db, signal, until, tx => tx.execute<{ bucket: string; topic: string; account: string; binding: ReadyConnection | null }>(sql`SELECT inbound_bucket AS bucket,inbound_topic_arn AS topic,aws_account_id AS account,
    ${storageBinding(wid, sql`p.region`, sql`p.inbound_bucket`)} AS binding
    FROM provider_pool_regions p WHERE region=${region} AND ${poolReceives()} AND inbound_bucket IS NOT NULL AND inbound_topic_arn IS NOT NULL`));
  if (!pool) throw new ApiError(503, 'MX_REGION_UNAVAILABLE', 'The configured region does not receive mail.', undefined, true);
  const objectKey = STAGING_PREFIX + p.key;
  const [{ HeadObjectCommand }, s3] = await Promise.all([loadS3(), mailboxS3(runtime, wid, region, pool.bucket, runtime.db, pool.binding)]);
  const head = await s3.send(new HeadObjectCommand({ Bucket: pool.bucket, ExpectedBucketOwner: pool.account, Key: objectKey, ChecksumMode: 'ENABLED' }), { abortSignal: signal })
    .catch((e: { name?: string; $metadata?: { httpStatusCode?: number } }) => {
      if (e.name === 'NotFound' || e.name === 'NoSuchKey' || e.$metadata?.httpStatusCode === 404) return null;
      throw unavailable();
    }).finally(() => s3.destroy());
  if (head?.ContentLength !== p.size || head.ChecksumSHA256 !== Buffer.from(p.sha256, 'hex').toString('base64')
    || head.Metadata?.['commit-sha256'] !== content) throw mismatch();
  if (signal.aborted) throw unavailable();
  const at = new Date().toISOString(), status = { status: 'PASS' };
  const message = {
    notificationType: 'Received',
    mail: { messageId: p.key, timestamp: at, source: '', commonHeaders: { from: [] } },
    receipt: { timestamp: at, recipients: [], spamVerdict: status, virusVerdict: status, spfVerdict: status, dkimVerdict: status, dmarcVerdict: status,
      action: { type: 'S3', bucketName: pool.bucket, topicArn: pool.topic, objectKey } },
  };
  try {
    await probeTransaction(runtime.db, signal, until, async tx => {
      await acceptInboundNotification({ ...runtime, db: tx }, { topicArn: pool.topic, region, message });
      signal.throwIfAborted();
      const { rowCount } = await tx.execute(sql`SELECT FROM mail_ignored_staging WHERE bucket=${pool.bucket} AND ses_message_id=${p.key} AND created_at=now()`);
      if (rowCount !== 1) throw Object.assign(writeFailed(), { logReason: 'not_written' });
    });
    return { probed: true };
  } catch (ended) {
    // Its request line says why: the database's error code, or that the row wasn't there.
    const failed = writeFailed(ended);
    if (ended instanceof ApiError && ended.code === failed.code) throw ended;
    failed.logReason = ended instanceof ApiError ? ended.code : databaseCodeOf(ended) ?? 'unknown';
    throw failed;
  }
}

export function registerMxInbound(app: App) {
  app.post('/internal/v1/mx', async c => {
    const runtime = c.env, on = runtime.config.multiTenant ? runtime.config.mxInbound : undefined;
    if (!on || !mxLane(c.req.method, c.req.path, c.req.raw.headers, on.token)) throw bad();
    const caller = c.req.raw.signal; // The bounded body's request is another one.
    await boundRequestBody(c, 128 * 1024);
    const raw = await c.req.text(), content = sha256(raw);
    if (content !== c.req.header('x-bane-content')) throw bad();
    const q = rpc.safeParse(JSON.parse(raw));
    if (!q.success) throw new ApiError(422, 'INVALID_REQUEST', 'Invalid inbound mail RPC.');
    const p = q.data, name = (p.op === 'host' ? p.host : p.op === 'probe' ? PROBE_SCOPE : hostOf(p.recipients[0]!)).toLowerCase();
    if (sha256(name) !== c.req.header('x-bane-scope')) throw bad();
    if (p.op === 'probe') {
      // Every few seconds from each server: counted apart from requests (app.ts logRequest), and logged only when it fails.
      // Marked before it runs, so that its answer, whatever it is, is marked too: the Worker writes no runtime line for it.
      c.set('probe', true);
      c.header(PROBE_HEADER, '1');
      const answer = await probed(runtime, on, p, content, caller).catch((e: unknown) => {
        if (e instanceof ApiError) throw e;
        const failed = writeFailed(e);
        failed.logReason = databaseCodeOf(e) ?? 'unknown';
        throw failed;
      });
      return c.json(answer);
    }
    return c.json(p.op === 'host' ? await claimed(runtime, name) : p.op === 'drops' ? await dropped(runtime, p) : await record(runtime, on, p, content, caller));
  });
}
