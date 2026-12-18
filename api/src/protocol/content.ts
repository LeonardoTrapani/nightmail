import { sql, eq, and } from 'drizzle-orm';
import { ApiError, logError } from '../core/errors.js';
import { id } from '../core/http.js';
import type { Actor, Ctx } from '../core/types.js';
import { mailboxes } from '../db/mailbox.js';
import { principal } from './gateway.js';
import { boundMailBucket, mailKey, withMailObjects } from '../mailbox/objects.js';
import { mimeIndex } from '../mailbox/mime-index.js';
import { stripBlindRecipients, submissionParties } from '../mailbox/mime.js';
import { prescreenMailboxSend, sendFromMailbox, resolveAttachments, type OutgoingMessage } from '../mailbox/send.js';
import { protocolScoreCap } from '../standing/sender-score.js';
import {savePreview} from './preview.js';
import { sealedPassthrough, submittedFile, type Submitted } from './submit.js';
import { parseSubmission, sealedMime } from './submission-mime.js';

const SEND_LOCK_TIMEOUT = '3s';

/** An app password's SMTP submission: sent from its inbox and kept, as the app wrote it without blind recipients, in
 *  its Sent folder. When the copy doesn't fit the inbox's quota the message is still sent, without the copy, and the
 *  answer says so (sentCopy false). */
export async function contentWrite(c: Ctx, p: Submitted) {
  const rt = c.env;
  const auth = principal(rt, 'smtp', sql`p.id=${p.kid}`);
  const ownership = sql`ARRAY(SELECT lower(address) FROM mailbox_addresses WHERE workspace_id=a.w AND mailbox_id=a.b)`;
  const who = (await rt.db.execute<{ w: string; b: string; domain: string; owned: string[] }>(
    sql`WITH a AS (${auth}) SELECT a.*,b.domain_id AS domain,${ownership} AS owned FROM a JOIN mailboxes b ON b.id=a.b`,
  )).rows[0];
  if (!who) throw new ApiError(403, 'CREDENTIAL_REVOKED', 'Protocol access denied.');
  // The submission's buffer is its own: Bcc goes in place, so a large message isn't held twice.
  const raw = stripBlindRecipients(p.raw, true);
  const parsed = await parseSubmission(raw);
  if (!parsed) throw new ApiError(422, 'MIME_LIMIT', 'Message could not be safely parsed.');
  const m = parsed.mail;
  const mid = id('msg'),
    bucket = boundMailBucket(rt) ?? (!rt.config.multiTenant ? 'local:' : null);
  if (!bucket) throw new ApiError(503, 'MAIL_STORE_UNAVAILABLE', 'Kept mail storage unavailable.');
  const key = mailKey(who.w, 'kept', who.b, mid),
    index = mimeIndex(raw);
  const { from: sender, senders, to, cc, bcc } = submissionParties(m, p);
  const ownsSenders = (addresses: string[]) => !!senders?.every(a => addresses.includes(a));
  const denied = () => new ApiError(403, 'SENDER_NOT_OWNED', 'Use an address owned by this inbox.');
  if (!sender || !ownsSenders(who.owned)) throw denied();
  const mime = sealedMime(raw) ? await sealedPassthrough(rt, who.w, raw, sender, m.sender?.address) : undefined;
  // Uploads reserve quota and commit immutable objects using their own transactions.
  // Never ask for a second connection while the Worker holds its only one.
  const attachments = mime ? [] : await resolveAttachments(rt, {id:who.b, workspaceId:who.w, domainId:who.domain}, parsed.files.map(submittedFile), sender);
  const cap = await protocolScoreCap(rt, who.w);
  // A quota is only what the inbox sets (null: none), as for received mail and APPEND.
  const space = sql`(b.quota_messages IS NULL OR s.messages<b.quota_messages) AND (b.quota_bytes IS NULL OR s.bytes+${raw.length}<=b.quota_bytes)`;
  const actor: Actor = { workspaceId: who.w, keyId: p.kid, domains: [], permissions: ['send'] };
  const stamp = m?.messageId?.trim() ?? null;
  const outgoing = (box: typeof mailboxes.$inferSelect, stored: boolean): OutgoingMessage => ({
    scope: { workspaceId: who.w },
    actor,
    mailbox: box,
    from: sender,
    fromName: m.from?.name,
    to,
    cc,
    bcc,
    replyTo: (m.replyTo ?? []).flatMap((a) => (a.address ? [a.address] : [])),
    subject: m.subject || '(no subject)',
    text: m.text ?? ' ',
    html: m.html,
    attachments,
    mime,
    inReplyTo: m.inReplyTo && /^<[^<>\s\x00-\x1f]{1,990}>$/.test(m.inReplyTo) ? m.inReplyTo.slice(1, -1) : null,
    references: (m.references ?? '')
      .split(/\s+/)
      .filter((v) => /^<[^<>\s\x00-\x1f]{1,990}>$/.test(v))
      .slice(-64)
      .map((v) => v.slice(1, -1)),
    headers: [],
    screen: true,
    tracking: false,
    protocolArchive: { mid, key, bucket, bytes: raw.length, mime: index, clientId: stamp, stored },
  });
  // The classifier is asked now, before the Sent copy is uploaded, never under the inbox_state lock below (which ingest,
  // flags and expunge also take): the transaction takes a verdict only for exactly the content it queues (mailbox/send.ts
  // prescreenMailboxSend). Whether the copy is kept is no part of what it judges.
  const [unlocked] = await rt.db.select().from(mailboxes).where(and(eq(mailboxes.id, who.b), eq(mailboxes.workspaceId, who.w)));
  const prescreen = unlocked ? await prescreenMailboxSend(rt, outgoing(unlocked, true)) : undefined;
  // Upload the Sent copy before the transaction, as APPEND does: the upload must not hold the inbox_state lock (which
  // ingest, flags and expunge also take) or a pooled connection. The transaction keeps it only if the inbox still has room.
  const uploaded = !!(await rt.db.execute(sql`SELECT FROM inbox_state s JOIN mailboxes b ON b.id=s.inbox_id WHERE s.inbox_id=${who.b} AND ${space}`)).rowCount;
  if (uploaded) await withMailObjects(rt, who.w, '', bucket, (objects) => objects.put(key, raw, 'message/rfc822'));
  const discard = () => withMailObjects(rt, who.w, '', bucket, (o) => o.delete([key])).catch((e: unknown) => logError(e, { code: 'SENT_COPY_CLEANUP_FAILED' }, 'warn'));
  // Set once the callback finishes: a failure after that is the COMMIT, whose outcome is uncertain, so the object stays.
  let settled = false;
  const sent = await rt.db.transaction(async (tx) => {
    settled = false;
    // One stalled mailbox must not hold a pooled connection: wait at most SEND_LOCK_TIMEOUT for inbox_state or the send
    // scope's locks, far above a normal send's 25-150 ms, then give a retryable 503 (55P03, TRANSIENT_SQLSTATES) that
    // the gateway answers 451 so the client retries, instead of queueing up to 100 s behind the lock.
    await tx.execute(sql`SELECT set_config('lock_timeout',${SEND_LOCK_TIMEOUT},true)`);
    const box = (
      await tx
        .select()
        .from(mailboxes)
        .where(and(eq(mailboxes.id, who.b), eq(mailboxes.workspaceId, who.w)))
        .for('no key update')
    )[0];
    // Acquire the issuer/revoker's fence BEFORE taking the statement snapshot used to authorize.
    await tx.execute(sql`SELECT FROM inbox_state WHERE workspace_id=${who.w} AND inbox_id=${who.b} FOR UPDATE`);
    const active = (
      await tx.execute<{ owned: string[]; suppressed: boolean; space: boolean }>(
        sql`WITH a AS (${auth}) SELECT ${ownership} AS owned,(${space}) AS space,
          EXISTS(SELECT FROM audience_contacts WHERE workspace_id=a.w AND email=ANY(${sql.param(p.to.map(v=>v.toLowerCase()))}::text[]) AND suppressed) AS suppressed
          FROM a JOIN inbox_state s ON s.inbox_id=a.b JOIN mailboxes b ON b.id=a.b FOR UPDATE OF s`,
      )
    ).rows[0];
    if (!box || !active) throw new ApiError(403, 'CREDENTIAL_REVOKED', 'Protocol access denied.');
    if (!ownsSenders(active.owned)) throw denied();
    // A full inbox doesn't stop mail going out: only its Sent copy is left out. Otherwise hold inbox_state until the
    // membership insert charges these bytes and one message; do not charge the counters twice.
    const stored = uploaded && active.space;
    // SMTP submissions have no reply-author suppression exemption. Don't acknowledge
    // known undeliverable mail; dispatch still rechecks for changes after this commit.
    if (active.suppressed) throw new ApiError(422, 'RECIPIENT_INELIGIBLE', 'Recipient is not eligible for delivery.');
    // An inbox has no daily or monthly cap of its own (inbox_state.protocol_daily and protocol_monthly are no longer
    // read): only the workspace's daily limit, which the send admission applies again.
    const used = (
      await tx.execute<{ day: number }>(
        sql`SELECT coalesce(sum(accepted),0)::int AS day FROM inbox_protocol_sends WHERE inbox_id=${who.b} AND day=(now() AT TIME ZONE 'UTC')::date`,
      )
    ).rows[0]!;
    if (used.day + p.to.length > cap)
      throw new ApiError(429, 'INBOX_SEND_LIMIT', 'The workspace’s daily sending limit is reached.');
    c.set('actor', actor);
    const { message } = await sendFromMailbox(rt, tx, { ...outgoing(box, stored), prescreen });
    await tx.execute(
      sql`INSERT INTO inbox_protocol_sends VALUES(${who.b},(now() AT TIME ZONE 'UTC')::date,${p.to.length}) ON CONFLICT(inbox_id,day) DO UPDATE SET accepted=inbox_protocol_sends.accepted+excluded.accepted`,
    );
    if (stored) await savePreview(tx,mid,key,raw,raw.length);
    settled = true;
    return { id: message.sendingEmailId!, sentCopy: stored };
  }).catch(async (e: unknown) => {
    if (uploaded && !settled) await discard();
    throw e;
  });
  // The inbox filled up meanwhile: the copy is unreferenced.
  if (uploaded && !sent.sentCopy) await discard();
  return sent;
}
