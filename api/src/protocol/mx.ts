/** Private RPC for our own inbound mail server. No OpenAPI/MCP registration. The server has already written the message to
 * staging/<id> in the pool's receiving bucket; this records it as an SES receipt is recorded. The caller names no
 * workspace, bucket or topic: they come from the pool's own row and from the recipients' claims. Before that it asks
 * whether a recipient's host is claimed and, for a host that wants it, whether the message would be dropped. */
import { createHash } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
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
import { mxLane } from './admission.js';

const loadS3 = lazyModule(() => import('@aws-sdk/client-s3'));
const bad = () => new ApiError(403, 'PROTOCOL_DENIED', 'Protocol access denied.');
const unavailable = () => new ApiError(503, 'MX_OBJECT_UNAVAILABLE', 'The staged object could not be checked.', undefined, true);
const late = () => new ApiError(503, 'MX_DEADLINE', 'The mail server has given up on this attempt.', undefined, true);
// The COMMIT may have been applied: the server treats this try as one whose answer it lost.
const unknown = () => new ApiError(503, 'MX_COMMIT_UNKNOWN', 'Whether this attempt was recorded is not known.', undefined, true);
const unsupported = () => new ApiError(503, 'MX_DB_UNSUPPORTED', 'Own MX needs PostgreSQL 17 or later.', undefined, true);
const mismatch = () => new ApiError(409, 'MX_OBJECT_MISMATCH', 'The staged object is missing or is not the one this request describes.');
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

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
const rpc = z.discriminatedUnion('op', [host, drops, commit]);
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

async function record(runtime: Runtime, { region }: NonNullable<Config['mxInbound']>, p: z.infer<typeof commit>, content: string, { deadline, length }: { deadline: number; length: number }, caller: AbortSignal) {
  // On this host's clock, the last moment anything may be written for this try. A refusal for time says why (the reason
  // registry's code), in which stage and how long each took, on the commit's own line: never an ID, address or content.
  const arrived = Date.now(), until = deadline - DEADLINE_SKEW_MS - ANSWER_MS, left = () => until - Date.now();
  let headMs: number | null = null, dbStarted: number | null = null;
  const timed = (reason: string, stage: 'arrival' | 'head' | 'db' | 'commit', error = late()) => {
    const now = Date.now();
    log('warn', { code: 'MX_COMMIT', result: 'refused', reason, stage, head_ms: headMs, db_ms: dbStarted === null ? null : now - dbStarted, total_ms: now - arrived, left_ms: until - now });
    return Object.assign(error, { logReason: reason });
  };
  // The deadline lies no further ahead than the try's own length allows: else the server's clock runs ahead of ours.
  if (deadline - arrived > length + DEADLINE_SKEW_MS) throw timed('auth_clock_skew', 'arrival');
  const forHead = left();
  if (forHead <= 0) throw timed('commit_deadline', 'arrival');
  // The object's check ends with the try when that is sooner than its own limit.
  const cut = AbortSignal.timeout(Math.min(CHECK_MS, forHead)), byTry = forHead < CHECK_MS;
  const signal = AbortSignal.any([caller, cut]), wid = runtime.config.workspaceId;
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
      headMs = Date.now() - arrived;
      if (left() <= 0 || (byTry && cut.aborted && !caller.aborted)) throw timed('commit_deadline', 'head');
      log('warn', { code: 'MX_OBJECT_UNAVAILABLE', id: p.id, error: e.name, status });
      throw unavailable();
    }).finally(() => s3.destroy());
  if (head?.ContentLength !== p.size || head.ChecksumSHA256 !== Buffer.from(p.sha256, 'hex').toString('base64')
    || !head.LastModified || head.LastModified.getTime() > made + MX_STORE_MS) throw mismatch();
  // The object names the one request body that may record it, so no other envelope can be given to a stored message.
  if (head.Metadata?.['commit-sha256'] !== content) throw mismatch();
  headMs = Date.now() - arrived;
  if (left() <= 0) throw timed('commit_deadline', 'head');
  if (signal.aborted) throw unavailable(); // The caller has gone, or is about to: write nothing.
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
  let written: { recorded: number; queued: number } | undefined, xid: string | null = null, bound = false, committing = false;
  try {
    written = await writing(runtime, async (tx, own) => {
      const most = left();
      if (most <= 0) throw timed('commit_deadline', 'db');
      bound = most < WRITE_MS;
      const ms = String(Math.min(WRITE_MS, most));
      const { rows: [set] } = await tx.execute<{ ms: string | null; supported: boolean; xid: string | null; applied: string | null }>(sql`WITH budget AS MATERIALIZED (
          SELECT floor(extract(epoch FROM (to_timestamp(${until}::float8 / 1000) - clock_timestamp())) * 1000)::bigint AS ms)
        SELECT ms::text, current_setting('transaction_timeout',true) IS NOT NULL AS supported, ${own ? sql`pg_current_xact_id()::text` : sql`NULL::text`} AS xid,
          set_config('lock_timeout',${ms},true), set_config('statement_timeout',${ms},true),
          CASE WHEN ${own} AND ms BETWEEN 1 AND 2147483647 AND current_setting('transaction_timeout',true) IS NOT NULL
            THEN set_config('transaction_timeout',ms::text || 'ms',true) END AS applied
        FROM budget`);
      if (own && !set!.supported) throw unsupportedDatabase();
      // A budget that has run out on Postgres's clock is refused: a timeout of 0 would be none.
      if (own && set!.applied === null) throw timed('commit_deadline', 'db');
      xid = set!.xid;
      const queued = await acceptInboundNotification({ ...runtime, db: tx }, { topicArn: pool.topic, region, message });
      // What exists for the ID now, not what this call inserted: a repeated commit answers the same.
      const { rows: [kept] } = await tx.execute<{ recorded: number }>(sql`SELECT ((SELECT count(*) FROM mail_receipts WHERE bucket=${pool.bucket} AND ses_message_id=${p.id})
        +(SELECT count(*) FROM mail_receipt_holds WHERE bucket=${pool.bucket} AND ses_message_id=${p.id} AND status='held'))::int AS recorded`);
      if (left() <= 0) throw timed('commit_deadline', 'db');
      written = { recorded: kept!.recorded, queued };
      return written;
    }, () => { committing = true; });
  } catch (e) {
    if (e instanceof ApiError) throw e;
    const code = databaseCodeOf(e);
    if (committing && xid !== null && lostConnection(e, code)) {
      // Postgres ended the transaction for its time before the COMMIT came (a direct connection says so).
      if (code === '25P04') throw timed('commit_deadline', 'commit');
      // Otherwise the COMMIT may or may not have been applied: Postgres knows.
      const status = left() > 0 ? await transactionStatus(runtime, xid, left()) : null;
      if (status === 'aborted') throw timed('commit_deadline', 'commit');
      if (status !== 'committed') throw timed('commit_unknown', 'commit', unknown());
    } else {
      const reason = code === '55P03' ? 'db_lock_timeout' : code === '57014' ? 'db_statement_timeout' : code === '25P04' ? 'commit_deadline' : undefined;
      // Cancelled by a timeout the try's time set, or once that time is gone: refused as such.
      if (reason && (bound || code === '25P04') || left() <= 0) throw timed(reason ?? 'commit_deadline', 'db');
      // A wait that hit its own 4 seconds with time left says so on the commit's line, and fails as the database does.
      if (reason) timed(reason, 'db');
      throw e;
    }
  }
  const { recorded, queued } = written!;
  const dbMs = Date.now() - dbStarted;
  // The answer doesn't wait for the wake past the time left; ingestion is durable without it.
  if (left() > 0) {
    const wake = wakeReceivedMail(runtime, queued).catch(() => log('warn', { code: 'QUEUE_WAKE_FAILED', message: 'Mailbox ingestion remains durable.' }));
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([wake, new Promise(resolve => { timer = setTimeout(resolve, Math.max(0, left())); })]).finally(() => clearTimeout(timer));
  }
  // No ID, hash, address or host: the line is a measurement, not a record of the message.
  log('info', { code: 'MX_COMMIT', result: 'recorded', size: p.size, recorded, queued, head_ms: headMs, db_ms: dbMs, total_ms: Date.now() - arrived, left_ms: left() });
  return { recorded, queued };
}

/** The connection a commit writes on: one of its own from the pool, ended on any failure rather than given back (a
 * cancelled statement or a timed-out transaction never meets the next request); or, when the caller already holds a
 * transaction (a test's fixture), a savepoint in it. `own` says which. `committing` is called just before COMMIT. */
export async function writing<T>(runtime: Runtime, work: (tx: Runtime['db'], own: boolean) => Promise<T>, committing: () => void): Promise<T> {
  const pool = (runtime.db as { $client?: unknown }).$client as PgPool | undefined;
  if (!pool || typeof pool !== 'object' || !('totalCount' in pool)) return runtime.db.transaction(tx => work(tx as unknown as Runtime['db'], false));
  const client = await pool.connect();
  let done = false, lost: unknown;
  const onError = (error: unknown) => { lost ??= error; };
  client.on('error', onError);
  try {
    const tx = drizzle(client) as unknown as Runtime['db'];
    // This handle is already in the transaction: a transaction of its own would be BEGIN and COMMIT on the same connection,
    // committing the commit's writes before its time is checked. It fails instead.
    tx.transaction = () => { throw new Error('A commit\'s writes take no transaction of their own.'); };
    await tx.execute(sql`BEGIN`);
    const result = await work(tx, true);
    committing();
    await tx.execute(sql`COMMIT`);
    done = true;
    return result;
  } catch (error) {
    // The connection's own error (Postgres's reason for ending it) says more than the driver's "not queryable".
    throw lost !== undefined && databaseCodeOf(error) === undefined ? lost : error;
  } finally {
    client.removeListener('error', onError);
    client.release(!done);
  }
}
/** A connection that ended under a statement or the COMMIT: through Hyperdrive a timeout reads as 08006, directly as 25P04. */
const lostConnection = (error: unknown, code: string | undefined) => code === '25P04' || code === '57P01' || code?.startsWith('08') === true
  || error instanceof Error && /Connection terminated|not queryable|Connection to the origin database was lost/.test(error.message);
/** How often a transaction still in progress is asked about again (50 ms apart, so for half a second at most). */
const STATUS_TRIES = 10;
/** What Postgres recorded for a transaction, asked on a connection of its own within the time left: committed or aborted,
 * or nothing known. One still in progress (its backend hasn't yet seen its connection go) is asked about again, up to
 * STATUS_TRIES times. When the time is up the connection is ended, also mid-query or still being opened, so no question
 * outlives its caller. */
async function transactionStatus(runtime: Runtime, xid: string, within: number): Promise<string | null> {
  const pool = (runtime.db as { $client?: unknown }).$client as PgPool;
  const until = Date.now() + within;
  let timer: ReturnType<typeof setTimeout> | undefined, client: PoolClient | undefined, over = false, answered = false;
  const ask = async () => {
    const taken = await pool.connect();
    if (over) { taken.release(true); return null; }
    client = taken;
    client.on('error', () => { /* Ended below, or by the database: the answer is unknown. */ });
    for (let tries = 1; ; tries++) {
      const { rows: [row] } = await client.query<{ status: string | null }>('SELECT pg_xact_status($1::xid8) AS status', [xid]);
      if (row?.status !== 'in progress') { answered = true; return row?.status ?? null; }
      if (tries >= STATUS_TRIES || Date.now() + 50 >= until) { answered = true; return null; }
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  };
  try { return await Promise.race([ask().catch(() => null), new Promise<null>(resolve => { timer = setTimeout(() => resolve(null), within); })]); }
  finally {
    over = true;
    clearTimeout(timer);
    // A question still running when the time ran out ends with its connection.
    client?.release(!answered);
  }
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
  const { rows: [row] } = await db.execute<{ supported: boolean }>(sql`SELECT current_setting('transaction_timeout',true) IS NOT NULL AS supported`);
  if (row?.supported) return true;
  unsupportedDatabase();
  return false;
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
    const p = q.data, name = (p.op === 'host' ? p.host : hostOf(p.recipients[0]!)).toLowerCase();
    if (sha256(name) !== c.req.header('x-bane-scope')) throw bad();
    // A commit names when the server gives up on it and how long that try waits (signed: mxLane).
    const deadline = Number(c.req.header('x-bane-deadline') ?? NaN), length = Number(c.req.header('x-bane-try-ms') ?? NaN);
    if (p.op === 'commit' && !(Number.isSafeInteger(deadline) && Number.isSafeInteger(length) && length > 0 && length <= TRY_MS)) throw new ApiError(422, 'INVALID_REQUEST', 'Invalid inbound mail RPC.');
    return c.json(p.op === 'host' ? await claimed(runtime, name) : p.op === 'drops' ? await dropped(runtime, p) : await record(runtime, on, p, content, { deadline, length }, caller));
  });
}
