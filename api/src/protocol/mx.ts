/** Private RPC for our own inbound mail server. No OpenAPI/MCP registration. The server has already written the message to
 * staging/<id> in the pool's receiving bucket; this records it as an SES receipt is recorded. The caller names no
 * workspace, bucket or topic: they come from the pool's own row and from the recipients' claims. Before that it asks
 * whether a recipient's host is claimed and, for a host that wants it, whether the message would be dropped. */
import { createHash } from 'node:crypto';
import { sql, type SQL } from 'drizzle-orm';
import { z } from 'zod';
import { ApiError, lazyModule } from '../core/errors.js';
import { boundRequestBody } from '../core/request-body.js';
import { hostRemovedSql, poolReceives } from '../core/states.js';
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
const rpc = z.discriminatedUnion('op', [host, drops, commit]);
const hostOf = (address: string) => address.split('@')[1]!;

/** A built-in name or the built-in parent: some of its mail is dropped (takenIn), so the server asks first (dropped). */
const asks = (runtime: Runtime, name: SQL) => sql`(EXISTS(SELECT FROM builtin_domains b WHERE b.name=${name}) OR coalesce(${builtinApex(runtime.config).parent}::text=${name},false))`;
/** A row with live, removed and removed_at for a name that isn't built-in. A receiving row stands for its own host
 * (receiving_host, or its name while it has none), so each host of a domain is removed on its own. live: a workspace
 * receives or may receive on the name, as route() holds its mail (mailbox/ingest/receipts.ts) in any region or state; a
 * workspace's claim on the domain doesn't count once that workspace removed its receiving row for the name. removed: not
 * live, but some workspace had a receiving row for it that its owner removed (removeHost, or the domain deleted or
 * released: releasedClaimCleanup); removed_at is the latest such removal, null for one removed before removals were timed
 * (migration 606). */
const standing = (name: SQL) => sql`SELECT live,NOT live AND removed AS removed,removed_at FROM (SELECT
    EXISTS(SELECT FROM mailbox_domains m WHERE coalesce(m.receiving_host,m.name)=${name} AND NOT ${hostRemovedSql()})
    OR EXISTS(SELECT FROM domain_claims dc WHERE (dc.name=${name} OR dc.receiving_host=${name}) AND dc.claim_scope<>'account'
      AND NOT EXISTS(SELECT FROM mailbox_domains m WHERE m.workspace_id=dc.workspace_id AND coalesce(m.receiving_host,m.name)=${name} AND ${hostRemovedSql()})) AS live,
    EXISTS(SELECT FROM mailbox_domains m WHERE coalesce(m.receiving_host,m.name)=${name} AND ${hostRemovedSql()}) AS removed,
    (SELECT max(m.removed_at) FROM mailbox_domains m WHERE coalesce(m.receiving_host,m.name)=${name} AND ${hostRemovedSql()}) AS removed_at) s`;
/** As long as route() holds mail it can't deliver (mail_receipt_holds, 48 hours), a removed host's mail is answered "try
 * again later": its owner may add the host back. After that it is refused. */
const REMOVED_GRACE = sql`interval '48 hours'`;

/** Whether any workspace has a claim on the name: the owners route() holds mail for, and the built-in names while they are
 * on. False is the only answer that lets the server refuse a recipient for good, so it is given only for a name whose mail
 * route() keeps for nobody: one nobody has, or one removed more than 48 hours ago. later: removed within the last 48
 * hours; the server answers its sender "try again later" (claimed stays true, so a server that doesn't read later takes the
 * mail, and its commit is answered for now). ask: some mail for the name is dropped, so the server asks before it stores a
 * message (dropped). reason: the registry's code (plans/own-mta/observability.md) for a removed host's answers. */
async function claimed(runtime: Runtime, name: string) {
  const { rows: [row] } = await runtime.db.execute<{ claimed: boolean; ask: boolean; removed: boolean; later: boolean }>(sql`SELECT b.ask,CASE WHEN b.ask THEN b.open ELSE s.live END AS claimed,
    NOT b.ask AND s.removed AS removed,coalesce(s.removed_at>now()-${REMOVED_GRACE},false) AS later
    FROM (SELECT ${asks(runtime, sql`${name}::text`)} AS ask,${!!runtime.config.builtinDomain}::boolean AS open) b CROSS JOIN LATERAL (${standing(sql`${name}::text`)}) s`);
  if (row!.removed) return row!.later ? { claimed: true, later: true, reason: 'removed_grace' } : { claimed: false, reason: 'removed_expired' };
  return row!.claimed && row!.ask ? { claimed: true, ask: true } : { claimed: row!.claimed };
}

/** Whether route() drops a message for every one of its recipients. The server asks before it stores one, because it can't
 * remove what it has stored. Its recipients' local parts are quoted only where they need it (gateway/core mx.rs), so a
 * role address of the built-in parent always arrives as one. */
async function dropped(runtime: Runtime, p: z.infer<typeof drops>) {
  const { rows: [row] } = await runtime.db.execute<{ dropped: boolean }>(sql`SELECT NOT EXISTS(SELECT FROM jsonb_array_elements_text(${JSON.stringify(p.recipients.map(r => r.toLowerCase()))}::jsonb) e(addr)
    WHERE ${takenIn(runtime.config, sql`addr`, sql`${p.spam}::text`, sql`${p.virus}::text`)}) AS dropped`);
  return { dropped: row!.dropped };
}

/** A commit with a recipient whose host was removed after it was accepted at RCPT writes nothing: route() would hold that
 * recipient's copy for 48 hours and drop it, after the sender was told it was delivered. The sender keeps the whole message
 * and sends it again, and each recipient is answered at RCPT (the removed host's "later", then refused). The answer is what
 * exists for the ID, as a repeated commit's is (record), so a message recorded before the removal is still acknowledged.
 * Null when no recipient's host is removed. */
async function removedSince(runtime: Runtime, { region }: NonNullable<Config['mxInbound']>, p: z.infer<typeof commit>) {
  const hosts = [...new Set(p.recipients.map(r => hostOf(r).toLowerCase()))], start = performance.now();
  const { rows: [row] } = await runtime.db.execute<{ removed: boolean; recorded: number | null }>(sql`SELECT EXISTS(SELECT FROM jsonb_array_elements_text(${JSON.stringify(hosts)}::jsonb) h(name)
      CROSS JOIN LATERAL (${standing(sql`h.name`)}) s WHERE s.removed AND NOT ${asks(runtime, sql`h.name`)}) AS removed,
    (SELECT ((SELECT count(*) FROM mail_receipts r WHERE r.bucket=p.inbound_bucket AND r.ses_message_id=${p.id})
      +(SELECT count(*) FROM mail_receipt_holds h WHERE h.bucket=p.inbound_bucket AND h.ses_message_id=${p.id} AND h.status='held'))::int
      FROM provider_pool_regions p WHERE p.region=${region} AND p.inbound_bucket IS NOT NULL) AS recorded`);
  if (!row!.removed) return null;
  const recorded = row!.recorded ?? 0;
  log('info', { code: 'MX_COMMIT', id: p.id, size: p.size, recorded, queued: 0, reason: 'removed_at_commit', db_ms: Math.round(performance.now() - start) });
  return { recorded, queued: 0 };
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
    return c.json(p.op === 'host' ? await claimed(runtime, name) : p.op === 'drops' ? await dropped(runtime, p)
      : await removedSince(runtime, on, p) ?? await record(runtime, on, p, content, caller));
  });
}
