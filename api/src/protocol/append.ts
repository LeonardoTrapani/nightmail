import { createHash } from 'node:crypto';
import type { Email } from 'postal-mime';
import { sql } from 'drizzle-orm';
import { z } from 'zod';
import { ApiError, logError } from '../core/errors.js';
import { id, rowId } from '../core/http.js';
import { MEMORY_LIMITS, tryReserveMemory, type MemoryLease } from '../core/isolate-memory.js';
import type { Ctx } from '../core/types.js';
import { principal } from './gateway.js';
import { boundMailBucket, mailKey, withMailObjects, readMailBytes } from '../mailbox/objects.js';
import { PARSE_LIMIT } from '../mailbox/mime.js';
import { INBOUND_ADDRESS_ADDR_LIMIT, INBOUND_ADDRESS_NAME_LIMIT, INBOUND_ADDRESS_STORE_LIMIT } from '../mailbox/inbound/bounds.js';
import { capAddresses, extractParsedBody, flatten, HEADER_LIMIT, parseInboundMime, type ParsedMailBody } from '../mailbox/ingest/pipeline.js';
import { mailJson, mailText } from '../mailbox/text.js';
import { log } from '../log.js';
import { savePreview } from './preview.js';

/** A client's APPEND (drafts, Sent copies, imports): up to 40 MiB, as much as received mail can be. It streams to the
 *  mail store; migration 356's mailgw_append checks the same bound. */
const MAX = 40 * 1024 * 1024;
/** Total isolate memory concurrent APPEND body buffers + parses (64 KiB < size <= PARSE_LIMIT) may hold at once. */
const APPEND_MEMORY_CAP = 24 * 1024 * 1024;
const metadata = z
  .object({
    kid: z.string().max(120),
    folder: z.string().max(255),
    date: z.iso.datetime({ offset: true }),
    flags: z.array(z.string().max(64)).max(64),
    size: z.number().int().min(0).max(MAX),
  })
  .strict();

function headerBlockLength(bytes: Uint8Array): number | null {
  const limit = Math.min(bytes.byteLength, HEADER_LIMIT);
  if (limit >= 1 && bytes[0] === 10) return 1;
  if (limit >= 2 && bytes[0] === 13 && bytes[1] === 10) return 2;
  for (let i = 0; i < limit; i++) {
    if (bytes[i] !== 10) continue;
    if (i + 1 < limit && bytes[i + 1] === 10) return i + 2;
    if (i + 2 < limit && bytes[i + 1] === 13 && bytes[i + 2] === 10) return i + 3;
  }
  return null;
}

/** Authenticated before reading. Streams raw octets directly to object storage while capturing up to PARSE_LIMIT
 *  (bounded by the isolate memory budget; otherwise only a 64 KiB header prefix) so body parsing reuses the inbound
 *  ingest parser without holding the inbox_state lock or a pooled connection during upload or parse. */
export async function streamedAppend(c: Ctx, encoded: string, digest: string) {
  const p = metadata.parse(JSON.parse(Buffer.from(encoded, 'base64').toString())),
    rt = c.env;
  if (Number(c.req.header('content-length')) !== p.size)
    throw new ApiError(422, 'INVALID_LENGTH', 'Invalid append length.');
  const auth = principal(rt, 'imap', sql`p.id=${p.kid}`),
    who = (await rt.db.execute<{ w: string; b: string }>(auth)).rows[0];
  if (!who) throw new ApiError(403, 'CREDENTIAL_REVOKED', 'Protocol access denied.');
  const mid = id('msg'),
    key = mailKey(who.w, 'kept', who.b, mid),
    bucket = boundMailBucket(rt) ?? (!rt.config.multiTenant ? 'local:' : null);
  if (!bucket) throw new ApiError(503, 'MAIL_STORE_UNAVAILABLE', 'Mail store unavailable.');
  // A quota is only what the inbox sets (null: none), as for received mail. Over it, the gateway answers [OVERQUOTA].
  const quota = sql`SELECT FROM inbox_state s JOIN mailboxes b ON b.id=s.inbox_id WHERE s.inbox_id=${who.b} AND (b.quota_messages IS NULL OR s.messages<b.quota_messages) AND (b.quota_bytes IS NULL OR s.bytes+${p.size}<=b.quota_bytes)`;
  if (!(await rt.db.execute(quota)).rowCount) throw new ApiError(409, 'OVERQUOTA', 'Append quota exceeded.');

  const discard = () =>
    withMailObjects(rt, who.w, '', bucket, (o) => o.delete([key])).catch((e: unknown) =>
      logError(e, { code: 'APPEND_CLEANUP_FAILED' }, 'warn'),
    );

  let lease: MemoryLease | null = null;
  let deferredBody = false;
  let uploaded = false;
  let previewPrefix: Uint8Array;
  let header: number | null;
  let headerMail: Email | null;
  let body: ParsedMailBody | null;
  let bodyParsed = false;
  // Upload and parse before the transaction: a slow or stalled client must not hold the inbox_state lock (which ingest,
  // flags and expunge also take) or a pooled connection. The UID is published only by the short transaction below.
  try {
    const canBufferFull = p.size <= PARSE_LIMIT;
    lease =
      canBufferFull && p.size > HEADER_LIMIT
        ? tryReserveMemory(p.size * 3 + 1024 * 1024, {
            route: 'protocol.append',
            workspaceId: who.w,
            idleMs: MEMORY_LIMITS.streamIdleMs,
            maxMs: MEMORY_LIMITS.streamMaxMs,
            routeCap: APPEND_MEMORY_CAP,
          })
        : null;
    const fullBuffer = canBufferFull && (p.size <= HEADER_LIMIT || lease !== null) ? new Uint8Array(p.size) : null;
    deferredBody = canBufferFull && fullBuffer === null;
    const capture = fullBuffer ?? new Uint8Array(Math.min(p.size, HEADER_LIMIT));
    const hash = createHash('sha256');
    let bytes = 0;
    const input = c.req.raw.body ?? new Blob([]).stream();
    const stream = input.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, ctl) {
          if (bytes + chunk.length > p.size) throw new ApiError(413, 'TOO_LARGE', 'Size exceeded.');
          if (bytes < capture.length) capture.set(chunk.subarray(0, capture.length - bytes), bytes);
          bytes += chunk.length;
          lease?.touch();
          hash.update(chunk);
          ctl.enqueue(chunk);
        },
        flush() {
          if (bytes !== p.size || hash.digest('hex') !== digest)
            throw new ApiError(422, 'INVALID_CONTENT', 'Invalid append content.');
        },
      }),
    );
    await withMailObjects(rt, who.w, '', bucket, async (o) => {
      if (bucket === 'local:') {
        await o.put(key, await readMailBytes(stream, p.size, MAX), 'message/rfc822');
      } else {
        await o.put(key, { stream, length: p.size }, 'message/rfc822');
      }
    });
    uploaded = true;
    previewPrefix = capture.slice(0, Math.min(p.size, 16384));
    header = headerBlockLength(capture);
    if (fullBuffer !== null) {
      const fullMail = await parseInboundMime(fullBuffer);
      bodyParsed = fullMail !== null;
      headerMail = fullMail !== null ? (header !== null ? fullMail : null) : (header !== null ? await parseInboundMime(fullBuffer.subarray(0, header)) : null);
      body = extractParsedBody(fullMail, fullBuffer);
    } else {
      headerMail = header !== null ? await parseInboundMime(capture.subarray(0, header)) : null;
      body = deferredBody ? null : extractParsedBody(null, null);
    }
  } catch (e) {
    if (uploaded) await discard();
    throw e;
  } finally {
    lease?.release();
  }

  const from =
    flatten(headerMail?.from)[0] ??
    (headerMail?.from?.address
      ? {
          name: headerMail.from.name?.trim().slice(0, INBOUND_ADDRESS_NAME_LIMIT) || null,
          address: headerMail.from.address.trim().toLowerCase().slice(0, INBOUND_ADDRESS_ADDR_LIMIT),
        }
      : null);
  const toList = capAddresses(flatten(headerMail?.to));
  const ccList = capAddresses(flatten(headerMail?.cc));
  const mime = body?.mime ?? (header !== null ? { headerLength: header } : null);
  const textValue = body ? (body.text === null ? null : mailText(body.text)) : '';
  const verdictPatch: Record<string, unknown> = {
    ...(headerMail !== null ? { fields: true } : {}),
    ...(body !== null ? { body: { parsed: bodyParsed } } : {}),
    ...(toList.count > INBOUND_ADDRESS_STORE_LIMIT ? { toCount: toList.count } : {}),
    ...(ccList.count > INBOUND_ADDRESS_STORE_LIMIT ? { ccCount: ccList.count } : {}),
    ...(body && body.replyToCount > INBOUND_ADDRESS_STORE_LIMIT ? { replyToCount: body.replyToCount } : {}),
    ...(body && body.referencesCount > INBOUND_ADDRESS_STORE_LIMIT ? { referencesCount: body.referencesCount } : {}),
  };

  // Set once the callback finishes: a failure after that is the COMMIT, whose outcome is uncertain, so the object stays.
  let settled = false;
  let row: { pairs: number[][]; validity: number; error?: string };
  try {
    row = await rt.db.transaction(async (tx) => {
      settled = false;
      await tx.execute(sql`SELECT FROM inbox_state WHERE workspace_id=${who.w} AND inbox_id=${who.b} FOR UPDATE`);
      if (!(await tx.execute(auth)).rowCount) throw new ApiError(403, 'CREDENTIAL_REVOKED', 'Protocol access denied.');
      if (!(await tx.execute(quota)).rowCount) throw new ApiError(409, 'OVERQUOTA', 'Append quota exceeded.');
      const r = (
        await tx.execute<{ r: { pairs: number[][]; validity: number; error?: string } }>(
          sql`SELECT mailgw_append(${who.w},${who.b},${p.folder},${mid},${rowId('thr')},${headerMail?.messageId ? mailText(headerMail.messageId) : null},${mailText((headerMail?.subject ?? '').slice(0, 998))},${mailText(from?.address ?? '')},${textValue},${p.date}::timestamptz,${p.size},${bucket},${key},${mime ? mailJson(mime) : null}::jsonb,${sql.param(p.flags)}::text[]) r`,
        )
      ).rows[0]!.r;
      if (r.error) throw new ApiError(409, r.error === 'OVERQUOTA' ? 'OVERQUOTA' : 'APPEND_REFUSED', 'Append refused.');
      if (r.pairs[0]?.[0] === 0) {
        await savePreview(tx, mid, key, previewPrefix, p.size);
        // Keep the decoded addresses (verdicts.fields for IMAP SEARCH) and parsed body fields matching normal ingest.
        if (body !== null) {
          await tx.execute(sql`UPDATE mail_messages SET
            from_name = ${headerMail !== null ? (from?.name ? mailText(from.name) : null) : null},
            "to" = ${headerMail !== null ? mailJson(toList.items) : '[]'}::jsonb,
            cc = ${headerMail !== null ? mailJson(ccList.items) : '[]'}::jsonb,
            html = ${body.html === null ? null : mailText(body.html)},
            snippet = ${mailText(body.snippet)},
            body_truncated = ${body.bodyTruncated},
            headers = ${mailJson(body.headers)}::jsonb,
            in_reply_to = ${body.inReplyTo ? mailText(body.inReplyTo) : null},
            "references" = ${mailJson(body.references)}::jsonb,
            reply_to = ${mailJson(body.replyTo)}::jsonb,
            sent_at = ${body.sentAt}::timestamptz,
            status = ${body.status},
            verdicts = verdicts || ${mailJson(verdictPatch)}::jsonb
            WHERE workspace_id=${who.w} AND id=${mid}`);
        } else if (headerMail !== null) {
          await tx.execute(sql`UPDATE mail_messages SET
            from_name = ${from?.name ? mailText(from.name) : null},
            "to" = ${mailJson(toList.items)}::jsonb,
            cc = ${mailJson(ccList.items)}::jsonb,
            verdicts = verdicts || ${mailJson(verdictPatch)}::jsonb
            WHERE workspace_id=${who.w} AND id=${mid}`);
        }
      }
      settled = true;
      return r;
    });
  } catch (e) {
    if (!settled) await discard();
    throw e;
  }
  // A duplicate kept the existing message: this upload is unreferenced.
  if (row.pairs[0]?.[0] === 1) await discard();
  else if (deferredBody) {
    // Isolate memory pressure prevented buffering this <= PARSE_LIMIT message inline: leave verdicts.body unset
    // so the row stays eligible for repair, and log ids only so frequency is observable.
    log('warn', { code: 'APPEND_BODY_DEFERRED', workspaceId: who.w, inboxId: who.b, messageId: mid, size: p.size });
  }
  return row;
}
