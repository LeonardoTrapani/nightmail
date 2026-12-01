/** Private RPC for our own inbound mail server. No OpenAPI/MCP registration. The server has already written the message to
 * staging/<id> in the pool's receiving bucket; this records it as an SES receipt is recorded. The caller names no
 * workspace, bucket or topic: they come from the pool's own row and from the recipients' claims. Before that it asks
 * whether a recipient's host is claimed and, for a host that wants it, whether the message would be dropped. Every few
 * seconds it also pulls the levers' rules (protocol/mx-config.ts). */
import { createHash } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { z } from 'zod';
import { ApiError, lazyModule } from '../core/errors.js';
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
import { CONFIG_SCOPE, CONFIG_SIGNATURE, configPull, configSignature, leverConfig } from './mx-config.js';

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
const rpc = z.discriminatedUnion('op', [host, drops, commit, configPull]);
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
    const p = q.data, name = (p.op === 'host' ? p.host : p.op === 'config' ? CONFIG_SCOPE : hostOf(p.recipients[0]!)).toLowerCase();
    if (sha256(name) !== c.req.header('x-bane-scope')) throw bad();
    // The levers' rules (protocol/mx-config.ts), signed over this very request.
    if (p.op === 'config') {
      const answer = JSON.stringify(await runtime.db.transaction(async tx => {
        // The gateway abandons a pull after two seconds. Do not leave its state update waiting on a slot row.
        await tx.execute(sql`SELECT set_config('lock_timeout','300ms',true),set_config('statement_timeout','1200ms',true)`);
        return leverConfig(tx, p);
      }));
      return c.body(answer, 200, { 'content-type': 'application/json', [CONFIG_SIGNATURE]: configSignature(on.token, c.req.header('x-bane-timestamp')!, content, answer) });
    }
    return c.json(p.op === 'host' ? await claimed(runtime, name) : p.op === 'drops' ? await dropped(runtime, p) : await record(runtime, on, p, content, caller));
  });
}
