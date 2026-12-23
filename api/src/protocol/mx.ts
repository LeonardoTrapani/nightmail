/** Private RPC for our own inbound mail server. No OpenAPI/MCP registration. The server has already written the message to
 * staging/<id> in the pool's receiving bucket; this records it as an SES receipt is recorded. The caller names no
 * workspace, bucket or topic: they come from the pool's own row and from the recipients' claims. Before that it asks
 * whether a recipient's host is claimed and, for a host that wants it, whether the message would be dropped. Every few
 * seconds it also pulls the levers’ rules and probes recording (probed()), which leaves no database row behind. */
import { createHash } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { drizzle, NodePgTransaction } from 'drizzle-orm/node-postgres';
import type { Pool as PgPool, PoolClient } from 'pg';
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
import { mxIdentity, PROBE_HEADER } from './admission.js';
import { CONFIG_SCOPE, CONFIG_SIGNATURE, configPull, configSignature, leverConfig } from './mx-config.js';

const loadS3 = lazyModule(() => import('@aws-sdk/client-s3'));
const bad = () => new ApiError(403, 'PROTOCOL_DENIED', 'Protocol access denied.');
const unavailable = () => new ApiError(503, 'MX_OBJECT_UNAVAILABLE', 'The staged object could not be checked.', undefined, true);
const late = () => new ApiError(503, 'MX_DEADLINE', 'The mail server has given up on this attempt.', undefined, true);
// The COMMIT may have been applied: the server treats this try as one whose answer it lost.
const unknown = () => new ApiError(503, 'MX_COMMIT_UNKNOWN', 'Whether this attempt was recorded is not known.', undefined, true);
const unsupported = () => new ApiError(503, 'MX_DB_UNSUPPORTED', 'Own MX needs PostgreSQL 17 or later.', undefined, true);
const mismatch = () => new ApiError(409, 'MX_OBJECT_MISMATCH', 'The staged object is missing or is not the one this request describes.');
const sha256 = (value: string|Uint8Array) => createHash('sha256').update(value).digest('hex');

const MAX_OBJECT = 40 * 1024 * 1024; // Ingest reads no larger staged object (mailbox/mime.ts).
const CLOCK_SKEW_MS = 5 * 60_000;
// Each try of a commit names the moment the server gives up on it (x-bane-deadline, signed): then it tells the sender to
// try again, and rows written later would be a second copy. So nothing is committed after that moment, less DEADLINE_SKEW_MS
// (the most the two hosts' clocks may differ: both keep network time) and ANSWER_MS (for the transaction's COMMIT and the
// answer's way back). A deadline further ahead than the server's longest try (TRY_MS) is a clock that runs ahead by more
// than DEADLINE_SKEW_MS: nothing is written for it, and the server, failing every commit, goes out of service.
const DEADLINE_SKEW_MS = 1000, ANSWER_MS = 500, TRY_MS = 7000;
// Postgres ends the writing transaction itself at that moment, on its own clock (transaction_timeout, PostgreSQL 17 and
// later), so a COMMIT that reaches it late is refused. On an older database the own MX records nothing (startup says so),
// while everything else on it works as before.
// Within that, the object is checked within CHECK_MS, and a writing statement is cancelled at WRITE_MS, waits for locks
// included.
const CHECK_MS = 3000, WRITE_MS = 4000;
// First HEAD attempt gets a short per-attempt abort timeout so a stalled connection leaves room for one retry within
// CHECK_MS. Only cap attempt 1 when at least HEAD_RETRY_MIN_MS remains for a retry, and only retry while that much
// budget remains.
const HEAD_ATTEMPT_MS = 800, HEAD_RETRY_MIN_MS = 250;
// Disable SDK internal retries (handled explicitly with per-attempt abort signals) and FetchHttpHandler's un-cancelled
// 15 s timeout race; every attempt is bounded by an AbortSignal that cancels fetch() directly.
const MX_S3_OPTIONS = { maxAttempts: 1, requestTimeout: 0 } as const;
type SignedTry = { deadline: number; length: number; arrived: number; answerBy: AbortSignal };
function recordingTime({ deadline, length, arrived, answerBy }: SignedTry) {
  const until = deadline - DEADLINE_SKEW_MS - ANSWER_MS, remaining = until - Date.now();
  const reason = deadline - arrived > length + DEADLINE_SKEW_MS ? 'auth_clock_skew' : remaining <= 0 || answerBy.aborted ? 'commit_deadline' : null;
  return { until, remaining, reason };
}
const supportsRecording = sql`current_setting('transaction_timeout',true) IS NOT NULL`;
const applyRecordingTimeout = (own: boolean) => sql`CASE WHEN ${own} AND ms BETWEEN 1 AND 2147483647 AND ${supportsRecording}
  THEN set_config('transaction_timeout',ms::text || 'ms',true) END`;
const databaseTimeLeft = (until: number) => sql`floor(extract(epoch FROM (to_timestamp(${until}::float8 / 1000) - clock_timestamp())) * 1000)::bigint`;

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
const rpc = z.discriminatedUnion('op', [host, drops, commit, probe, configPull]);
/** The probe failed in the database: its cause kept, so that the failure's SQLSTATE is counted and logged. */
const writeFailed = (cause?: unknown) => Object.assign(new ApiError(503, 'MX_PROBE_WRITE_FAILED', 'The probe could not write.', undefined, true), { cause });
type MxStep = 'pool' | 'client' | 'head' | 'write';
type MxSteps = Record<string, number | string | number[]>;
const STEP_LOG_CODES = new Set(['MX_OBJECT_UNAVAILABLE', 'MX_DEADLINE', 'MX_PROBE_WRITE_FAILED']);
/** Per-step wall times (integer ms) for MX probe and commit object-check failures, with `at` marking the active step. */
function stepTimer() {
  const times: Record<string, number> = {};
  const headAttempts: number[] = [];
  let active: { name: MxStep; started: number } | undefined;
  let activeHead: { started: number } | undefined;
  let failedAt: MxStep | undefined;
  const ms = (started: number) => Math.max(0, Math.round(performance.now() - started));
  const step = async <T>(name: MxStep, work: () => Promise<T>): Promise<T> => {
    const started = performance.now();
    const entry = { name, started };
    active = entry;
    failedAt = undefined;
    try {
      const result = await work();
      times[`${name}Ms`] = ms(started);
      if (active === entry) active = undefined;
      return result;
    } catch (error) {
      times[`${name}Ms`] = ms(started);
      if (active === entry) { active = undefined; failedAt = name; }
      throw error;
    }
  };
  const headAttempt = async <T>(work: () => Promise<T>): Promise<T> => {
    const started = performance.now();
    const entry = { started };
    activeHead = entry;
    try {
      return await work();
    } finally {
      if (activeHead === entry) {
        headAttempts.push(ms(started));
        activeHead = undefined;
      }
    }
  };
  const headTries = () => headAttempts.length + (activeHead ? 1 : 0);
  const snapshot = (): MxSteps => {
    const out: MxSteps = { ...times };
    if (active) {
      out[`${active.name}Ms`] = ms(active.started);
      out.at = active.name;
    } else if (failedAt) {
      out.at = failedAt;
    }
    const attempts = activeHead ? [...headAttempts, ms(activeHead.started)] : headAttempts;
    if (attempts.length) {
      out.headTries = attempts.length;
      out.headAttemptsMs = attempts;
    }
    return out;
  };
  return { step, headAttempt, headTries, snapshot };
}
function attachSteps<E extends ApiError>(error: E, timer: ReturnType<typeof stepTimer>): E {
  if (!error.logSteps) {
    const steps = timer.snapshot();
    if (Object.keys(steps).length) error.logSteps = steps;
  }
  return error;
}
function isRetryableHeadError(error: unknown, timedOut: boolean): boolean {
  if (timedOut) return true;
  const e = error as { name?: string; code?: string; retryable?: boolean; $retryable?: unknown; $metadata?: { httpStatusCode?: number }; cause?: unknown };
  const status = e?.$metadata?.httpStatusCode;
  if (typeof status === 'number') return status >= 500 || status === 408 || status === 429;
  if (e?.retryable === true || e?.$retryable !== undefined) return true;
  if (error instanceof TypeError) return true; // fetch() network failures in Workers and Node (undici)
  if (e?.name && /^(TimeoutError|RequestTimeout|RequestTimeoutException|SlowDown|ServiceUnavailable|InternalError|NetworkingError)$/.test(e.name)) return true;
  const code = e?.code ?? (e?.cause as { code?: string } | undefined)?.code;
  return typeof code === 'string' && /^(ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EAI_AGAIN|UND_ERR_)/.test(code);
}
type MxS3Client = Awaited<ReturnType<typeof mailboxS3>>;
type HeadObjectCtor = Awaited<ReturnType<typeof loadS3>>['HeadObjectCommand'];
/** Check the staged S3 object with a short first-attempt abort timeout and at most one fresh retry within the budget. */
async function headObject(
  s3: MxS3Client,
  HeadObjectCommand: HeadObjectCtor,
  target: { bucket: string; account: string; key: string },
  signal: AbortSignal,
  until: number,
  timer: ReturnType<typeof stepTimer>,
  commitId?: string,
) {
  return timer.step('head', async () => {
    for (let attempt = 1; ; attempt++) {
      if (signal.aborted) throw unavailable();
      const capFirst = attempt === 1 && until - performance.now() >= HEAD_ATTEMPT_MS + HEAD_RETRY_MIN_MS;
      const attemptAbort = capFirst ? new AbortController() : undefined;
      const attemptTimer = attemptAbort
        ? setTimeout(() => attemptAbort.abort(new DOMException('Head attempt timed out', 'TimeoutError')), HEAD_ATTEMPT_MS)
        : undefined;
      const attemptSignal = attemptAbort ? AbortSignal.any([signal, attemptAbort.signal]) : signal;
      try {
        return await timer.headAttempt(() => beforeAbort(attemptSignal, () =>
          s3.send(new HeadObjectCommand({ Bucket: target.bucket, ExpectedBucketOwner: target.account, Key: target.key, ChecksumMode: 'ENABLED' }), { abortSignal: attemptSignal }),
        ));
      } catch (error) {
        const e = error as { name?: string; $metadata?: { httpStatusCode?: number } };
        const status = e?.$metadata?.httpStatusCode;
        // A definite "not found" is never retried and keeps its 409 MX_OBJECT_MISMATCH meaning.
        if (e?.name === 'NotFound' || e?.name === 'NoSuchKey' || status === 404) return null;
        if (signal.aborted) throw unavailable();
        const timedOut = attemptAbort?.signal.aborted === true;
        if (attempt === 1 && isRetryableHeadError(error, timedOut) && until - performance.now() >= HEAD_RETRY_MIN_MS) continue;
        if (commitId) log('warn', { code: 'MX_OBJECT_UNAVAILABLE', id: commitId, error: timedOut ? 'TimeoutError' : e?.name, status });
        throw unavailable();
      } finally {
        clearTimeout(attemptTimer);
      }
    }
  });
}
/** Ends the probe's transaction once its write is in: rolled back. */
class Probed<T> extends Error {
  constructor(readonly value: T) { super(); }
}

/** Both SQL phases are rollback-only. Production owns the pg checkout from BEGIN through the rollback
 * acknowledgement. A caller already in a transaction (the acceptance fixture) owns its connection:
 * use a savepoint and await cleanup rather than releasing or detaching work on that connection. */
async function probeTransaction<T>(db: Runtime['db'], signal: AbortSignal, until: number, writeUntil: number, work: (tx: Runtime['db']) => Promise<T>): Promise<T> {
  const remaining = () => {
    const ms = Math.floor(until - performance.now()) - 100; // leave time for rollback and the answer
    if (ms <= 0 || signal.aborted) throw writeFailed();
    return String(ms);
  };
  const transaction = async (connection: Runtime['db']) => {
    try {
      await connection.transaction(async tx => {
        const ms = remaining();
        const own = !(db instanceof NodePgTransaction);
        const { rows: [set] } = await tx.execute<{ supported: boolean; live: boolean; applied: string | null }>(sql`WITH budget AS MATERIALIZED (SELECT ${databaseTimeLeft(writeUntil)} AS ms)
          SELECT ${supportsRecording} AS supported, ms BETWEEN 1 AND 2147483647 AS live, ${applyRecordingTimeout(own)} AS applied,
            set_config('statement_timeout',${ms},true),set_config('lock_timeout',${ms},true),
            set_config('client_connection_check_interval','50ms',true) FROM budget`);
        if (!set?.supported) throw unsupportedDatabase();
        if (!set.live || (own && set.applied === null)) throw late();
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
  const pool = (db as { $client?: PgPool }).$client;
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
    OR EXISTS(SELECT FROM domain_claims dc JOIN provider_connections pc ON pc.id=dc.connection_id AND pc.workspace_id=dc.workspace_id WHERE (dc.name=${name} OR dc.receiving_host=${name}) AND dc.claim_scope<>'account' AND pc.kind='shared') END AS claimed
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

async function record(runtime: Runtime, { region }: NonNullable<Config['mxInbound']>, p: z.infer<typeof commit>, content: string, attempt: SignedTry, caller: AbortSignal) {
  // On this host's clock, the last moment anything may be written for this try. A refusal for time says why (the reason
  // registry's code), in which stage and how long each took, on the commit's own line: never an ID, address or content.
  const { arrived, answerBy } = attempt;
  const { until, remaining: forHead, reason } = recordingTime(attempt), left = () => until - Date.now();
  let headMs: number | null = null, dbStarted: number | null = null;
  const timer = stepTimer();
  const timed = (reason: string, stage: 'arrival' | 'head' | 'db' | 'commit', error = late()) => {
    const now = Date.now(), tries = timer.headTries();
    log('warn', { code: 'MX_COMMIT', result: 'refused', reason, stage, head_ms: headMs, ...(tries > 1 ? { head_tries: tries } : {}), db_ms: dbStarted === null ? null : now - dbStarted, total_ms: now - arrived, left_ms: until - now });
    return Object.assign(error, { logReason: reason });
  };
  // The deadline lies no further ahead than the try's own length allows: else the server's clock runs ahead of ours.
  if (reason) throw timed(reason, 'arrival');
  const writeBy = AbortSignal.any([answerBy, AbortSignal.timeout(forHead)]);
  // The object's check ends with the try when that is sooner than its own limit.
  const headUntil = performance.now() + Math.min(CHECK_MS, forHead);
  const signal = AbortSignal.any([caller, writeBy, AbortSignal.timeout(CHECK_MS)]), wid = runtime.config.workspaceId;
  // The ID was made at the start of the transaction: an old one is no commit of ours, nor an object written long after it.
  const made = mxIdTime(p.id)!, now = Date.now();
  if (made < now - MX_STORE_MS || made > now + CLOCK_SKEW_MS) throw mismatch();
  const clients = commitPool(runtime);
  const regionRow = async (db: Runtime['db']) => (await db.execute<{ bucket: string; topic: string; account: string; binding: ReadyConnection | null }>(sql`SELECT inbound_bucket AS bucket,inbound_topic_arn AS topic,aws_account_id AS account,
    ${storageBinding(wid, sql`p.region`, sql`p.inbound_bucket`)} AS binding
    FROM provider_pool_regions p WHERE region=${region} AND ${poolReceives()} AND inbound_bucket IS NOT NULL AND inbound_topic_arn IS NOT NULL`)).rows[0];
  const objectKey = STAGING_PREFIX + p.id;
  const { pool, head } = await beforeAbort(signal, async () => {
    const pool = await timer.step('pool', () => clients ? withClient(clients, signal, client => regionRow(drizzle(client))) : regionRow(runtime.db));
    signal.throwIfAborted();
    if (!pool) throw new ApiError(503, 'MX_REGION_UNAVAILABLE', 'The configured region does not receive mail.', undefined, true);
    const { HeadObjectCommand, s3 } = await timer.step('client', async () => {
      const { HeadObjectCommand } = await loadS3();
      signal.throwIfAborted();
      const s3 = await mailboxS3(runtime, wid, region, pool.bucket, runtime.db, pool.binding, MX_S3_OPTIONS);
      return { HeadObjectCommand, s3 };
    });
    try {
      // A client constructed after cancellation is destroyed without issuing the HEAD.
      signal.throwIfAborted();
      const head = await headObject(s3, HeadObjectCommand, { bucket: pool.bucket, account: pool.account, key: objectKey }, signal, headUntil, timer, p.id);
      return { pool, head };
    } finally { s3.destroy(); }
  }).catch(error => {
    if (!signal.aborted) {
      if (error instanceof ApiError && STEP_LOG_CODES.has(error.code)) attachSteps(error, timer);
      throw error;
    }
    headMs = Date.now() - arrived;
    if (writeBy.aborted || left() <= 0) throw attachSteps(timed('commit_deadline', 'head'), timer);
    throw attachSteps(unavailable(), timer);
  });
  if (head?.ContentLength !== p.size || head.ChecksumSHA256 !== Buffer.from(p.sha256, 'hex').toString('base64')
    || !head.LastModified || head.LastModified.getTime() > made + MX_STORE_MS) throw mismatch();
  // The object names the one request body that may record it, so no other envelope can be given to a stored message.
  if (head.Metadata?.['commit-sha256'] !== content) throw mismatch();
  headMs = Date.now() - arrived;
  if (left() <= 0) throw attachSteps(timed('commit_deadline', 'head'), timer);
  if (signal.aborted) throw attachSteps(unavailable(), timer); // The caller has gone, or is about to: write nothing.
  const scan = (status: z.infer<typeof verdict>) => ({ status });
  const message = {
    notificationType: 'Received',
    mail: { messageId: p.id, timestamp: p.receivedAt, source: p.mailFrom, commonHeaders: p.headers },
    receipt: { timestamp: p.receivedAt, recipients: [...new Set(p.recipients.map(r => r.toLowerCase()))], spamVerdict: scan(p.verdicts.spam), virusVerdict: scan(p.verdicts.virus),
      spfVerdict: scan(p.verdicts.spf), dkimVerdict: scan(p.verdicts.dkim), dmarcVerdict: scan(p.verdicts.dmarc),
      action: { type: 'S3', bucketName: pool.bucket, topicArn: pool.topic, objectKey } },
  };
  // Every wait of the transaction ends in the time left, and it is committed only while some is: a statement that waits
  // for a lock until then is cancelled, and the transaction rolled back. Postgres ends the transaction at the same moment
  // on its own clock, so a COMMIT that reaches it late fails. A connection lost at COMMIT is settled by Postgres's record
  // of the transaction, asked on another connection while the try has time.
  dbStarted = Date.now();
  // Acquisition and writes stop at the write cutoff. Once COMMIT is sent only its answer is
  // outstanding: allow it the reserved reply time, without treating silence as a rollback.
  const preCommit = new AbortController();
  const stopWriting = () => preCommit.abort(writeBy.reason);
  if (writeBy.aborted) stopWriting();
  else writeBy.addEventListener('abort', stopWriting, { once: true });
  const writerBy = AbortSignal.any([preCommit.signal, answerBy, caller]);
  let written: { recorded: number; queued: number } | undefined, xid: string | null = null, bound = false, committing = false;
  try {
    written = await writing(runtime, async (tx, own) => {
      const most = left();
      if (most <= 0) throw timed('commit_deadline', 'db');
      bound = most < WRITE_MS;
      const ms = String(Math.min(WRITE_MS, most));
      const { rows: [set] } = await tx.execute<{ ms: string | null; supported: boolean; xid: string | null; applied: string | null }>(sql`WITH budget AS MATERIALIZED (
          SELECT ${databaseTimeLeft(until)} AS ms)
        SELECT ms::text, ${supportsRecording} AS supported, ${own ? sql`pg_current_xact_id()::text` : sql`NULL::text`} AS xid,
          set_config('lock_timeout',${ms},true), set_config('statement_timeout',${ms},true),
          ${applyRecordingTimeout(own)} AS applied
        FROM budget`);
      if (own && !set!.supported) throw unsupportedDatabase();
      // A budget that has run out on Postgres's clock is refused: a timeout of 0 would be none.
      if (own && set!.applied === null) throw timed('commit_deadline', 'db');
      xid = set!.xid;
      writerBy.throwIfAborted();
      const queued = await acceptInboundNotification({ ...runtime, db: tx }, { topicArn: pool.topic, region, message, ownMx: true });
      writerBy.throwIfAborted();
      // Count durable addresses, not just rows: one workspace receipt can cover only part of this envelope.
      // Checking after the write, in the same transaction, also sees a concurrent idempotent commit.
      const { rows: [kept] } = await tx.execute<{ recorded: number; missing: boolean; incompatible: boolean }>(sql`
        WITH receipts AS (SELECT recipients FROM mail_receipts WHERE bucket=${pool.bucket} AND region=${region} AND ses_message_id=${p.id}),
        holds AS (SELECT * FROM mail_receipt_holds WHERE bucket=${pool.bucket} AND ses_message_id=${p.id}),
        held AS (SELECT * FROM holds WHERE status='held' AND expires_at>now() AND region=${region} AND topic_arn=${pool.topic}
          AND binding_workspace IS NULL AND notification @> '{"ownMx":true}'),
        kept AS (SELECT addr FROM receipts CROSS JOIN jsonb_array_elements_text(recipients) a(addr)
          UNION ALL SELECT addr FROM held h CROSS JOIN jsonb_array_elements_text(h.recipients) a(addr)
            WHERE jsonb_array_length(h.owners->addr)>0 AND NOT EXISTS (
              -- A claim's primary name can retain an owner even without a host in this ingress. Such a pin
              -- cannot recover this object here: DNS upkeep may create a host but may never relocate one.
              SELECT FROM domain_claims dc WHERE dc.mx_host IS NOT NULL AND (h.owners->addr) ? dc.workspace_id
                AND split_part(addr,'@',2) IN (dc.name,dc.receiving_host) AND NOT EXISTS (
                  SELECT FROM mailbox_domains m JOIN operation_domains d ON d.workspace_id=m.workspace_id AND d.id=m.domain_id
                  WHERE d.workspace_id=dc.workspace_id AND d.name=dc.name AND m.region=h.region AND m.receiving_host=split_part(addr,'@',2))))
        SELECT ((SELECT count(*) FROM receipts)+(SELECT count(*) FROM held))::int AS recorded,
          EXISTS(SELECT FROM jsonb_array_elements_text(${JSON.stringify(message.receipt.recipients)}::jsonb) a(addr)
            WHERE (${takenIn(runtime.config,sql`addr`,sql`${p.verdicts.spam}::text`,sql`${p.verdicts.virus}::text`)}) AND NOT EXISTS(SELECT FROM kept WHERE kept.addr=a.addr)) AS missing,
          EXISTS(SELECT FROM holds WHERE region<>${region} OR topic_arn<>${pool.topic} OR binding_workspace IS NOT NULL OR NOT notification @> '{"ownMx":true}') AS incompatible`);
      if (kept!.incompatible || (kept!.recorded>0 && kept!.missing))
        throw new ApiError(503,'MX_ENVELOPE_UNSETTLED','The complete envelope could not be recorded in this ingress.',undefined,true);
      if (left() <= 0) throw timed('commit_deadline', 'db');
      written = { recorded: kept!.recorded, queued };
      return written;
    }, () => {
      writeBy.removeEventListener('abort', stopWriting);
      committing = true;
    }, writerBy);
  } catch (e) {
    const code = databaseCodeOf(e);
    if (committing) {
      // Once COMMIT was submitted, a driver's error describes its answer, not the transaction's outcome.
      // A transaction_timeout from Postgres itself is affirmative abort evidence even with no reply time left.
      if (code === '25P04') throw timed('commit_deadline', 'commit');
      const status = xid && clients && left() > 0 ? await transactionStatus(clients, xid, until, writeBy) : null;
      if (status === 'aborted') throw timed('commit_deadline', 'commit');
      if (status !== 'committed') throw timed('commit_unknown', 'commit', unknown());
    } else {
      if (writerBy.aborted && e === writerBy.reason) throw timed('commit_deadline', 'db');
      if (e instanceof ApiError) throw e;
      const reason = code === '55P03' ? 'db_lock_timeout' : code === '57014' ? 'db_statement_timeout' : code === '25P04' ? 'commit_deadline' : undefined;
      // Cancelled by a timeout the try's time set, or once that time is gone: refused as such.
      if (reason && (bound || code === '25P04') || left() <= 0) throw timed(reason ?? 'commit_deadline', 'db');
      // A wait that hit its own 4 seconds with time left says so on the commit's line, and fails as the database does.
      if (reason) timed(reason, 'db');
      throw e;
    }
  } finally { writeBy.removeEventListener('abort', stopWriting); }
  const { recorded, queued } = written!;
  const dbMs = Date.now() - dbStarted;
  // The answer doesn't wait for the wake past the time left; ingestion is durable without it.
  if (queued && left() > 0 && !writeBy.aborted) {
    try {
      const detach = runtime.detach;
      if (clients && detach) {
        // The Worker's wake elects a runner in SQL. It owns its checkout just like the recording stages.
        await withClient(clients, writeBy, client => wakeReceivedMail({ ...runtime, db: drizzle(client), detach: work => writeBy.aborted ? Promise.resolve() : detach(work) }, queued));
      } else {
        await beforeAbort(writeBy, () => wakeReceivedMail(runtime, queued));
      }
    } catch {
      if (!writeBy.aborted) log('warn', { code: 'QUEUE_WAKE_FAILED', message: 'Mailbox ingestion remains durable.' });
    }
  }
  // No ID, hash, address or host: the line is a measurement, not a record of the message.
  const tries = timer.headTries();
  log('info', { code: 'MX_COMMIT', result: 'recorded', size: p.size, recorded, queued, head_ms: headMs, ...(tries > 1 ? { head_tries: tries } : {}), db_ms: dbMs, total_ms: Date.now() - arrived, left_ms: left() });
  return { recorded, queued };
}

/** Bound one wait, including an operation that doesn't accept an AbortSignal. Its owner closes any resource
 * still in use before returning the timeout to the caller. */
async function beforeAbort<T>(signal: AbortSignal, work: () => Promise<T>): Promise<T> {
  signal.throwIfAborted();
  let abort!: () => void;
  const stopped = new Promise<never>((_, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
  });
  try { return await Promise.race([stopped, work()]); }
  finally { signal.removeEventListener('abort', abort); }
}

function commitPool(runtime: Runtime): PgPool | undefined {
  const pool = (runtime.db as { $client?: PgPool }).$client;
  return pool && 'totalCount' in pool ? pool : undefined;
}

/** One owner for acquisition, work and release. pg cannot withdraw a queued connect(): if it wins the
 * checkout after cancellation, return that unused client immediately without starting any operation.
 * An active client on timeout is destroyed, never made available to someone else's query. */
async function withClient<T>(pool: PgPool, signal: AbortSignal, work: (client: PoolClient) => Promise<T>): Promise<T> {
  let client: PoolClient | undefined, done = false, lost: unknown;
  const onError = (error: unknown) => { lost ??= error; };
  try {
    const result = await beforeAbort(signal, async () => {
      const acquired = await pool.connect();
      if (signal.aborted) { acquired.release(); throw signal.reason; }
      client = acquired;
      client.on('error', onError);
      return work(client);
    });
    done = true;
    return result;
  } catch (error) {
    if (signal.aborted) throw signal.reason;
    throw lost !== undefined && databaseCodeOf(error) === undefined ? lost : error;
  } finally {
    if (client) {
      client.removeListener('error', onError);
      client.release(!done || lost !== undefined);
    }
  }
}

/** Writes use a dedicated connection in production; a rollback-only fixture already inside a transaction
 * uses its own savepoint. Never detach a write on a caller-owned connection. */
export async function writing<T>(runtime: Runtime, work: (tx: Runtime['db'], own: boolean) => Promise<T>, committing: () => void, signal: AbortSignal): Promise<T> {
  const pool = commitPool(runtime);
  if (!pool) return runtime.db.transaction(tx => work(tx as unknown as Runtime['db'], false));
  return withClient(pool, signal, async client => {
    const tx = drizzle(client) as unknown as Runtime['db'];
    tx.transaction = () => { throw new Error('A commit\'s writes take no transaction of their own.'); };
    await tx.execute(sql`BEGIN`);
    signal.throwIfAborted();
    const result = await work(tx, true);
    signal.throwIfAborted();
    committing();
    await tx.execute(sql`COMMIT`);
    return result;
  });
}
/** How often a transaction still in progress is asked about again (50 ms apart, so for half a second at most). */
const STATUS_TRIES = 10;
/** What Postgres recorded for a transaction, asked on a connection of its own within the time left: committed or aborted,
 * or nothing known. One still in progress (its backend hasn't yet seen its connection go) is asked about again, up to
 * STATUS_TRIES times. When the time is up the connection is ended, also mid-query or still being opened, so no question
 * outlives its caller. */
async function transactionStatus(pool: PgPool, xid: string, until: number, signal: AbortSignal): Promise<string | null> {
  try {
    return await withClient(pool, signal, async client => {
      for (let tries = 1; ; tries++) {
        signal.throwIfAborted();
        const { rows: [row] } = await client.query<{ status: string | null }>('SELECT pg_xact_status($1::xid8) AS status', [xid]);
        if (row?.status !== 'in progress') return row?.status ?? null;
        if (tries >= STATUS_TRIES || Date.now() + 50 >= until) return null;
        await new Promise(resolve => setTimeout(resolve, 50));
      }
    });
  } catch { return null; }
}
let unsupportedSaid = false;
/** Refuses a commit on a database without transaction_timeout, saying so once. */
function unsupportedDatabase() {
  if (!unsupportedSaid) log('error', { code: 'MX_DB_UNSUPPORTED', message: 'Own MX needs PostgreSQL 17 or later (transaction_timeout); its commits are refused.' });
  unsupportedSaid = true;
  return unsupported();
}
/** At startup, where the own MX is on: says at once when the database can't take its commits. Never stops the API from
 * starting: everything else on such a database works, and only the own MX's commits are refused. */
export async function checkMxDatabase(db: Pick<Runtime['db'], 'execute'>) {
  const { rows: [row] } = await db.execute<{ supported: boolean }>(sql`SELECT ${supportsRecording} AS supported`);
  if (row?.supported) return true;
  unsupportedDatabase();
  return false;
}

/** The mail server's probe of recording, every few seconds while it runs: the checks and the write a commit makes, for a
 * small object the server stored as it stores a message (staging/<key>, naming this request), with the write rolled back.
 * The write is the commit's own statement (acceptInboundNotification) for a message with no recipients, which records it
 * as ignored: so it reads the pool's receiving rows and writes a mail_ignored_staging row, in a transaction with
 * the probe's remaining lock and statement budget, and the row is seen before the rollback. It answers only when all of that
 * worked, and leaves nothing: no receipt, hold, row, job, meter or log line of its own. */
async function probed(runtime: Runtime, { region }: NonNullable<Config['mxInbound']>, p: z.infer<typeof probe>, content: string, attempt: SignedTry, caller: AbortSignal) {
  const { until: writeUntil, remaining, reason } = recordingTime(attempt);
  if (reason) throw Object.assign(late(), { logReason: reason });
  const ms = Math.min(CHECK_MS, remaining), until = performance.now() + ms;
  const signal = AbortSignal.any([caller, attempt.answerBy, AbortSignal.timeout(ms)]), wid = runtime.config.workspaceId;
  const timer = stepTimer();
  try {
    const { rows: [pool] } = await timer.step('pool', () => probeTransaction(runtime.db, signal, until, writeUntil, tx => tx.execute<{ bucket: string; topic: string; account: string; binding: ReadyConnection | null }>(sql`SELECT inbound_bucket AS bucket,inbound_topic_arn AS topic,aws_account_id AS account,
      ${storageBinding(wid, sql`p.region`, sql`p.inbound_bucket`)} AS binding
      FROM provider_pool_regions p WHERE region=${region} AND ${poolReceives()} AND inbound_bucket IS NOT NULL AND inbound_topic_arn IS NOT NULL`)));
    if (!pool) throw new ApiError(503, 'MX_REGION_UNAVAILABLE', 'The configured region does not receive mail.', undefined, true);
    const objectKey = STAGING_PREFIX + p.key;
    const [{ HeadObjectCommand }, s3] = await timer.step('client', () => Promise.all([loadS3(), mailboxS3(runtime, wid, region, pool.bucket, runtime.db, pool.binding, MX_S3_OPTIONS)]));
    let head: Awaited<ReturnType<typeof headObject>>;
    try {
      if (signal.aborted) throw unavailable();
      head = await headObject(s3, HeadObjectCommand, { bucket: pool.bucket, account: pool.account, key: objectKey }, signal, until, timer);
    } finally { s3.destroy(); }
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
      await timer.step('write', () => probeTransaction(runtime.db, signal, until, writeUntil, async tx => {
        await acceptInboundNotification({ ...runtime, db: tx }, { topicArn: pool.topic, region, message });
        signal.throwIfAborted();
        const { rowCount } = await tx.execute(sql`SELECT FROM mail_ignored_staging WHERE bucket=${pool.bucket} AND ses_message_id=${p.key} AND created_at=now()`);
        if (rowCount !== 1) throw Object.assign(writeFailed(), { logReason: 'not_written' });
      }));
      return { probed: true };
    } catch (ended) {
      // Its request line says why: the database's error code, or that the row wasn't there.
      const failed = writeFailed(ended);
      if (ended instanceof ApiError && [failed.code, 'MX_DB_UNSUPPORTED', 'MX_DEADLINE'].includes(ended.code)) throw ended;
      failed.logReason = ended instanceof ApiError ? ended.code : databaseCodeOf(ended) ?? 'unknown';
      throw failed;
    }
  } catch (e) {
    if (e instanceof ApiError) {
      if (STEP_LOG_CODES.has(e.code)) attachSteps(e, timer);
      throw e;
    }
    const failed = writeFailed(e);
    failed.logReason = databaseCodeOf(e) ?? 'unknown';
    throw attachSteps(failed, timer);
  }
}

export function registerMxInbound(app: App) {
  app.post('/internal/v1/mx', async c => {
    const runtime = c.env, on = runtime.config.multiTenant ? runtime.config.mxInbound : undefined;
    const identity = await mxIdentity(c.req.raw,on);
    if (!on || !identity) throw bad();
    const caller = c.req.raw.signal; // The bounded body's request is another one.
    const deadline = Number(c.req.header('x-bane-deadline') ?? NaN), length = Number(c.req.header('x-bane-try-ms') ?? NaN);
    // The operation is inside the body. Even before parsing it, the signed try limits how long to read it.
    const arrived = Date.now();
    const answerMs = Number.isFinite(deadline) ? Math.min(TRY_MS, Math.max(0, deadline - arrived - DEADLINE_SKEW_MS)) : TRY_MS;
    // One timer for the entire RPC, including the final database acknowledgement. PostgreSQL's write line is earlier.
    const answerBy = AbortSignal.timeout(answerMs);
    try { await boundRequestBody(c, 128 * 1024, answerBy); }
    catch (e) {
      if (e !== answerBy.reason || !answerBy.aborted) throw e;
      // The body hasn't identified the operation yet. Its request line carries the reason.
      throw Object.assign(late(), { logReason: 'commit_deadline' });
    }
    const bytes = new Uint8Array(await c.req.arrayBuffer()), content = sha256(bytes);
    if (content !== c.req.header('x-bane-content')) throw bad();
    let parsed: unknown;
    try { parsed = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)); }
    catch { throw new ApiError(400, 'INVALID_JSON', 'Request body is not valid JSON.'); }
    const q = rpc.safeParse(parsed);
    if (!q.success) throw new ApiError(422, 'INVALID_REQUEST', 'Invalid inbound mail RPC.');
    const p = q.data, name = (p.op === 'host' ? p.host : p.op === 'config' ? CONFIG_SCOPE : p.op === 'probe' ? PROBE_SCOPE : hostOf(p.recipients[0]!)).toLowerCase();
    if (sha256(name) !== c.req.header('x-bane-scope')) throw bad();
    // Only authenticated, scope-checked periodic operations are quiet, including their failures.
    if (p.op === 'probe' || p.op === 'config') {
      c.set('probe', p.op);
      c.header(PROBE_HEADER, '1');
    }
    // The levers' rules (protocol/mx-config.ts), signed over this very request.
    if (p.op === 'config') {
      if (identity.slot ? p.slot !== identity.slot : on.ring && (!p.slot || !on.ring.legacySlots.includes(p.slot))) throw bad();
      const answer = JSON.stringify(await runtime.db.transaction(async tx => {
        // The gateway abandons a pull after two seconds. Do not leave its state update waiting on a slot row.
        await tx.execute(sql`SELECT set_config('lock_timeout','300ms',true),set_config('statement_timeout','1200ms',true)`);
        return leverConfig(tx, p);
      }));
      return c.body(answer, 200, { 'content-type': 'application/json', 'cache-control':'no-store', ...(!identity.slot && on.token ? {[CONFIG_SIGNATURE]:configSignature(on.token,c.req.header('x-bane-timestamp')!,content,answer)} : {}) });
    }
    const attempt = { deadline, length, arrived, answerBy };
    if ((p.op === 'commit' || p.op === 'probe') && !(Number.isSafeInteger(deadline) && Number.isSafeInteger(length) && length > 0 && length <= TRY_MS)) throw new ApiError(422, 'INVALID_REQUEST', 'Invalid inbound mail RPC.');
    if (p.op === 'probe') {
      const answer = await probed(runtime, on, p, content, attempt, caller).catch((e: unknown) => {
        if (e instanceof ApiError) throw e;
        const failed = writeFailed(e);
        failed.logReason = databaseCodeOf(e) ?? 'unknown';
        throw failed;
      });
      return c.json(answer);
    }
    return c.json(p.op === 'host' ? await claimed(runtime, name) : p.op === 'drops' ? await dropped(runtime, p) : await record(runtime, on, p, content, attempt, caller));
  });
}
