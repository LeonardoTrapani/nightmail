// Reply through forwards: a forwarded copy comes From the business address the mail was sent to, so its recipient's
// Reply or Reply all returns here and leaves again from that address, to the people on the email they answered.
//
// This module is the reply path. relayIntake decides at ingest, before the message is stored, whether a received
// message is such a reply; the mailbox.relayReply job then relays it, completes a setup test, or answers with one
// notice saying why it was not sent. A reply is matched only against copies Nightmail itself sent
// (mail_forward_copies), by the IDs in its In-Reply-To and References, never against mail that reached its sender
// directly. Nothing here runs for a workspace without relay_replies_enabled (set by an operator).
import { sql } from 'drizzle-orm';
import type { Email } from 'postal-mime';
import { ApiError } from '../../core/errors.js';
import { FORWARD_STOP_TOKEN } from '../../core/capabilities.js';
import { digest } from '../../core/http.js';
import { JobDeferred } from '../../core/jobs.js';
import type { DbExecutor, JobHandler, Runtime } from '../../core/types.js';
import { loopHeader, productName } from '../../brand.js';
import { mailMessages } from '../../db/mailbox.js';
import { log } from '../../log.js';
import { ADDRESS, messageIdListCounted, normalizeMessageId } from '../store.js';
import { relayAutomatic, senderCheck } from './auth.js';
import { COPY_FORWARDED_BY, COPY_REPLY_LINE, COPY_STOP_LABEL, relayHtml, relayRecipients, relayText } from './content.js';
import type { CopySnapshot, RelayAuthMode, RelayVerdicts, SenderCheckFailure } from './contract.js';
import type { Prescreen } from '../../sending/front-door.js';

/** Relayed replies one forward may send in an hour: a loop guard, as FORWARDS_PER_HOUR is for forwards. */
const RELAYS_PER_HOUR = 200;
/** Setup tests one forward may send in an hour. */
const TESTS_PER_HOUR = 5;
/** Notices one forward's recipient gets: forged mail must not turn into a flood of them. */
const NOTICES = { hour: 1, day: 3 } as const;
/** A reply's signed Date must be this close to now: an old signed reply sent again, once its first relay is forgotten (90 days), is not relayed again. */
const REPLY_AGE_MS = 7 * 24 * 3600_000;
/** How long a relayed reply's delivery is watched for a refusal its sender must hear about. */
const OUTCOME_WATCH_MS = 24 * 3600_000;

type Copy = { copy_id: string; endpoint_id: string; recipient: string; business_address: string; snapshot: CopySnapshot; thread_id: string | null; is_setup_test: boolean; expired: boolean };
type Reply = { message_id: string; ses_message_id: string; reply_key: string; reply_message_id: string | null; copy_id: string | null; recipient: string; decision: 'relay' | 'notice' | 'test' | 'drop';
  reason: string | null; auth_mode: RelayAuthMode | null; auth_signer: string | null; outcome: string | null; email_id: string | null; age_ms: number };
type Forward = { id: string; key: string | null; encrypted_target: string; request_from: string | null; /** Its recipient allows it (not stopped). */ allowed: boolean; /** Allowed and not paused. */ confirmed: boolean; relay_on: boolean; status: string; auth_mode: RelayAuthMode | null; signer: string | null; test_copy: string | null; workspace_on: boolean };
/** Why a reply was not sent. A sender-check code, or one of these. */
export type RelayRefusal = SenderCheckFailure | 'UNMATCHED' | 'EXPIRED' | 'STALE' | 'OTHER_ADDRESS' | 'FORWARD_OFF' | 'TOO_MANY' | 'SEALED' | 'ATTACHMENTS' | 'LIMIT' | 'REFUSED' | 'NOT_DELIVERED' | 'CONFLICT';

const hmac = async (runtime: Runtime, value: string) => {
  const key = await crypto.subtle.importKey('raw', Buffer.from(runtime.config.encryptionKey, 'hex'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return Buffer.from(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value))).toString('base64url');
};
/** A forward's recipient as ingest looks it up: the address itself is stored encrypted (mailbox_webhooks.encrypted_target). */
export const recipientHash = (runtime: Runtime, w: string, address: string) => hmac(runtime, `relay-recipient\n${w}\n${address.toLowerCase()}`);
/** The loop mark every forward and notice carries (forwardEligibility refuses any message with one). */
export const loopMark = async (runtime: Runtime, w: string, about: string) => ({ name: loopHeader, value: 'v1.1.' + await hmac(runtime, w + ':' + about) });
/** A copy's own ID, first in its References: SES replaces Message-ID but leaves References alone. Only its recipient ever sees it. */
export const newCopyId = (address: string) => `copy-${Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('')}@${address.split('@')[1]}`;
const domainOf = (address: string) => address.split('@')[1] ?? '';
const AMAZON_ID = /^([^@]+)@(?:[a-z0-9-]+\.)?amazonses\.com$/i;

/** Whether this workspace may use reply forwarding at all. */
export async function relayWorkspace(db: DbExecutor, w: string) {
  return !!(await db.execute<{ on: boolean }>(sql`SELECT relay_replies_enabled AS on FROM workspaces WHERE id=${w}`)).rows[0]?.on;
}
/** Whether this forward's copies go out in the reply-through form now: the workspace's switch and the forward's own. */
export async function relayForward(db: DbExecutor, w: string, endpointId: string) {
  return !!(await db.execute<{ on: boolean }>(sql`SELECT ws.relay_replies_enabled AND h.relay_replies_enabled AND h.relay_replies_status='on' AS on FROM mailbox_webhooks h JOIN workspaces ws ON ws.id=h.workspace_id
    WHERE h.workspace_id=${w} AND h.id=${endpointId}`)).rows[0]?.on;
}
/** The hosts this workspace receives mail at now (a released domain's row stays, disabled): its own addresses are never relay recipients. */
async function ownHosts(db: DbExecutor, w: string) {
  return new Set((await db.execute<{ host: string }>(sql`SELECT lower(coalesce(receiving_host,name)) AS host FROM mailbox_domains WHERE workspace_id=${w} AND status='active'`)).rows.map(r => r.host));
}

/**
 * The copy a message answers: In-Reply-To first, then each References entry in order (a copy's own ID is first in its
 * References, so it is found before any earlier copy of the conversation). Matches a copy's Nightmail ID or the part of
 * its Amazon Message-ID before the @. Only copies this workspace sent count.
 */
export async function matchCopy(db: DbExecutor, w: string, ids: string[]): Promise<Copy | null> {
  const wanted = [...new Set(ids)].slice(0, 100);
  if (!wanted.length) return null;
  const amazon = wanted.flatMap(id => AMAZON_ID.exec(id)?.[1] ?? []);
  const { rows } = await db.execute<Copy & { ses_message_id: string | null }>(sql`SELECT copy_id,endpoint_id,recipient,business_address,snapshot,thread_id,is_setup_test,ses_message_id,expires_at<=now() AS expired
    FROM mail_forward_copies WHERE workspace_id=${w} AND (copy_id=ANY(${sql.param(wanted)}::text[]) OR ses_message_id=ANY(${sql.param(amazon)}::text[]))`);
  for (const id of wanted) {
    const local = AMAZON_ID.exec(id)?.[1], found = rows.find(r => r.copy_id === id || (local !== undefined && r.ses_message_id === local));
    if (found) return found;
  }
  return null;
}

export type IntakeInput = { workspaceId: string; messageRowId: string; sesMessageId: string; email: Email; from: string; envelopeFrom: string | null; sesFrom?: string[]; verdicts: RelayVerdicts; automated: boolean; /** Received through Amazon SES, not our own mail server. */ amazon: boolean };
const threadIds = (email: Email) => [normalizeMessageId(email.inReplyTo), ...messageIdListCounted(email.references).items].filter((id): id is string => !!id);
const addressesOf = (list: Email['to']) => (list ?? []).flatMap(a => a.group ?? [a]).map(a => (a.address ?? '').trim().toLowerCase()).filter(a => a.includes('@'));
/**
 * Decides, before a received message is stored, whether it is a reply to one of Nightmail's copies, and records the
 * decision for the mailbox.relayReply job (mail_relay_replies, written with the job in one statement; a second ingest
 * of the same receipt changes nothing).
 *
 * - It answers a copy and passes the sender check for that copy's recipient: relayed (or it completes a setup test).
 * - It answers a copy and fails the check, or comes from another address: one notice to the copy's recipient. The copy
 *   ID is known only to that inbox, so such a notice cannot be drawn by forging a From alone.
 * - It answers no copy, is from a recipient whose replies are on, passes the check and names nobody outside the
 *   workspace: a notice (a new email typed to the business address cannot be routed).
 * - Anything else is ordinary mail, including unauthenticated mail that answers no copy.
 * Automatic mail is never relayed and never answered.
 */
export async function relayIntake(runtime: Runtime, i: IntakeInput) {
  const w = i.workspaceId, db = runtime.db, headers = i.email.headers.map(h => ({ key: h.key, value: h.value }));
  const copy = await matchCopy(db, w, threadIds(i.email));
  let recipient = copy?.recipient;
  if (!copy) {
    if (!ADDRESS.test(i.from)) return null;
    const hash = await recipientHash(runtime, w, i.from);
    if (!(await db.execute(sql`SELECT FROM mailbox_webhooks WHERE workspace_id=${w} AND type='forward' AND relay_replies_recipient_hash=${hash} AND relay_replies_enabled AND relay_replies_status='on' AND verified AND declined_at IS NULL LIMIT 1`)).rowCount) return null;
    recipient = i.from;
  }
  const auth = senderCheck({ headers, expected: recipient!, envelopeFrom: i.envelopeFrom, sesFrom: i.sesFrom, verdicts: i.verdicts, amazon: i.amazon });
  const calendar = i.email.attachments.flatMap(a => a.mimeType === 'text/calendar' && typeof (a as { method?: unknown }).method === 'string' ? [(a as unknown as { method: string }).method] : []);
  const hosts = await ownHosts(db, w);
  let decision: Reply['decision'], reason: RelayRefusal | 'AUTOMATIC' | null = null;
  if (i.automated || relayAutomatic(headers, calendar)) { decision = 'drop'; reason = 'AUTOMATIC'; }
  else if (copy) {
    const other = i.from !== copy.recipient;
    if (copy.is_setup_test) { decision = 'test'; reason = other ? 'OTHER_ADDRESS' : auth.ok ? null : auth.reason; }
    else if (other) { decision = 'notice'; reason = 'OTHER_ADDRESS'; }
    else if (!auth.ok) { decision = 'notice'; reason = auth.reason; }
    else if (copy.expired) { decision = 'notice'; reason = 'EXPIRED'; }
    // Written to this workspace, and written now: read from To and Date, which the signature covers. A Cc field can be
    // added to a signed message without breaking it, so it does not count.
    else if (!addressesOf(i.email.to).some(a => hosts.has(domainOf(a)))) { decision = 'notice'; reason = 'UNMATCHED'; }
    else if (!(Math.abs(Date.now() - Date.parse(i.email.date ?? '')) <= REPLY_AGE_MS)) { decision = 'notice'; reason = 'STALE'; }
    else decision = 'relay';
  } else {
    // No copy: only mail proven to be from the recipient is answered, and only when it was written to the business
    // address alone. With anyone else on it (a record kept by Cc), it is ordinary mail.
    if (!auth.ok) return null;
    const outside = [...addressesOf(i.email.to), ...addressesOf(i.email.cc)].some(a => a !== i.from && !hosts.has(domainOf(a)));
    if (outside) return null;
    decision = 'notice'; reason = 'UNMATCHED';
  }
  const replyId = normalizeMessageId(i.email.messageId);
  // A reply acts once, by its signed Message-ID: one that gives no usable ID is not relayed.
  if (!replyId && decision === 'relay') { decision = 'notice'; reason = 'MALFORMED_HEADERS'; }
  const key = await digest(`${recipient}\n${replyId ?? i.sesMessageId}`);
  await db.execute(sql`WITH decided AS (INSERT INTO mail_relay_replies(workspace_id,message_id,ses_message_id,reply_key,reply_message_id,copy_id,recipient,decision,reason,auth_mode,auth_signer,outcome,done_at)
      VALUES(${w},${i.messageRowId},${i.sesMessageId},${key},${replyId},${copy?.copy_id ?? null},${recipient!},${decision},${reason},${auth.ok ? auth.mode : null},${auth.ok ? auth.signer ?? null : null},${decision === 'drop' ? 'dropped' : null},${decision === 'drop' ? sql`now()` : sql`NULL`})
      ON CONFLICT DO NOTHING RETURNING decision)
    INSERT INTO jobs(id,type,workspace_id,payload,available_at) SELECT ${'relay:' + i.messageRowId},'mailbox.relayReply',${w},jsonb_build_object('messageId',${i.messageRowId}::text),now()+interval '2 seconds' FROM decided WHERE decision<>'drop' ON CONFLICT DO NOTHING`);
  log('info', { code: 'RELAY_REPLY_DECIDED', workspaceId: w, decision, ...reason ? { reason } : {} });
  return { decision, reason };
}
/**
 * Whether a message that would be quarantined as spam is instead let through to the reply path: it answers a copy and
 * passes the sender check for that copy's recipient. A From and a copy ID alone don't: a leaked ID would put
 * unauthenticated spam in the mailbox. Read from the header block alone, before the message is copied anywhere. A virus
 * quarantine is never lifted.
 */
export async function relayExempt(runtime: Runtime, w: string, head: Email | null, auth: Pick<IntakeInput, 'envelopeFrom' | 'sesFrom' | 'verdicts' | 'amazon'>) {
  if (!head) return false;
  const from = head.headers.filter(h => h.key === 'from'), address = (head.from?.address ?? '').trim().toLowerCase();
  if (from.length !== 1 || !ADDRESS.test(address)) return false;
  const copy = await matchCopy(runtime.db, w, threadIds(head));
  return !!copy && copy.recipient === address && senderCheck({ headers: head.headers.map(h => ({ key: h.key, value: h.value })), expected: address, ...auth }).ok;
}

const finish = (db: DbExecutor, w: string, messageId: string, outcome: string, emailId: string | null = null) => db.execute(sql`UPDATE mail_relay_replies SET outcome=${outcome},email_id=coalesce(${emailId},email_id),done_at=now() WHERE workspace_id=${w} AND message_id=${messageId}`);
/**
 * The forward to this recipient that answers for a reply: the one the copy went through when it still exists, else one
 * its recipient allows, the one with replies on first. A forward deleted and made again for the same recipient answers
 * for the old one's copies. Read without a lock: a send takes the row's share lock last, as sendForward does.
 */
async function forwardFor(runtime: Runtime, db: DbExecutor, w: string, recipient: string, through: string | null): Promise<Forward | null> {
  const { decrypt } = await import('../../webhooks/crypto.js'), { targetBinding } = await import('../../webhooks/endpoints.js');
  const { rows } = await db.execute<Forward>(sql`SELECT h.id,h.key,h.encrypted_target,h.request_from,h.verified AND h.declined_at IS NULL AS allowed,h.verified AND h.declined_at IS NULL AND NOT h.paused AS confirmed,h.relay_replies_enabled AS relay_on,h.relay_replies_status AS status,
      h.relay_replies_auth_mode AS auth_mode,h.relay_replies_signer AS signer,h.relay_replies_test_copy AS test_copy,ws.relay_replies_enabled AS workspace_on
    FROM mailbox_webhooks h JOIN workspaces ws ON ws.id=h.workspace_id WHERE h.workspace_id=${w} AND h.type='forward' AND h.relay_replies_recipient_hash=${await recipientHash(runtime, w, recipient)}
    ORDER BY h.id=${through} DESC,h.verified AND h.declined_at IS NULL AND NOT h.paused DESC,h.relay_replies_status='on' DESC,h.relay_replies_status='testing' DESC,h.created_at`);
  for (const row of rows) if ((await decrypt(runtime, row.encrypted_target, targetBinding(w, row.id))).toLowerCase() === recipient) return row;
  return null;
}
/** Another forward on a route this one is on already has replies on (or is being tested): one forward per address. */
export async function relayConflict(db: DbExecutor, w: string, endpointId: string) {
  return (await db.execute<{ key: string | null }>(sql`SELECT o.key FROM mail_routes r JOIN mailbox_webhooks o ON o.workspace_id=r.workspace_id AND o.type='forward' AND o.id<>${endpointId}
      AND o.relay_replies_status IN ('on','testing') AND o.verified AND o.declined_at IS NULL AND jsonb_typeof(r.destinations)='array' AND r.destinations ? o.id
    WHERE r.workspace_id=${w} AND jsonb_typeof(r.destinations)='array' AND r.destinations ? ${endpointId} LIMIT 1`)).rows[0];
}
/** Two forwards on one route for this address both have replies on (a route edited after their tests): the older keeps it, and this one's copies go out as forwards always did. */
export async function relayYields(db: DbExecutor, w: string, endpointId: string, address: string) {
  return !!(await db.execute(sql`SELECT FROM mail_routes r JOIN mailbox_webhooks o ON o.workspace_id=r.workspace_id AND o.type='forward' AND o.id<${endpointId}
      AND o.relay_replies_enabled AND o.relay_replies_status='on' AND o.verified AND o.declined_at IS NULL AND jsonb_typeof(r.destinations)='array' AND r.destinations ? o.id
    WHERE r.workspace_id=${w} AND r.enabled AND (r.match=${address} OR position('*' IN r.match)>0) AND jsonb_typeof(r.destinations)='array' AND r.destinations ? ${endpointId} LIMIT 1`)).rowCount;
}
const charge = async (tx: DbExecutor, w: string, key: string, limit: number, window: 'day' | 'hour') => !!(await tx.execute(sql`INSERT INTO api_request_budgets AS b(workspace_id,key_id,window_start,used) VALUES(${w},${key},date_trunc(${window},now()),1)
  ON CONFLICT(workspace_id,key_id) DO UPDATE SET used=CASE WHEN b.window_start=excluded.window_start THEN b.used+1 ELSE 1 END,window_start=excluded.window_start
  WHERE b.window_start<>excluded.window_start OR b.used<${limit} RETURNING 1`)).rowCount;

/** What a notice says, by reason. One short paragraph: what happened and what to do. */
export function noticeText(reason: string, recipient: string, business: string) {
  const check = `${productName} couldn't confirm the reply came from ${recipient}.`;
  const what: Record<string, string> = {
    UNMATCHED: `${productName} couldn't tell which email you were answering. Reply to the forwarded email itself. A new email to ${business} can't be sent on from your inbox.`,
    EXPIRED: 'The email you answered is more than two years old, too old to answer from your inbox.',
    STALE: 'The reply is dated more than a week from when it arrived.',
    OTHER_ADDRESS: `A reply to an email forwarded to ${recipient} came from another address. Reply from ${recipient}.`,
    FORWARD_OFF: 'Replies from your inbox are turned off for this forward, or the forward was stopped.',
    TOO_MANY: 'The email you answered has more than 50 people on it.',
    SEALED: 'Signed or encrypted replies can\'t be sent on from your inbox.',
    ATTACHMENTS: 'An attachment was too large or of a type that can\'t be sent.',
    LIMIT: 'This forward has sent too many replies in the last hour. Try again later.',
    REFUSED: 'The reply was refused by a sending limit or the content check.',
    NOT_DELIVERED: 'The reply was sent on but not delivered: an address bounced or the content check stopped it.',
    DKIM_MISSING: `${check} Mail from ${domainOf(recipient)} isn't signed with DKIM for that domain.`,
    DKIM_COVERAGE: `${check} Its DKIM signature doesn't cover the headers that name the email you answered.`,
  };
  return `Your reply was not sent. ${what[reason] ?? check}`;
}

/**
 * What reply forwarding's notice and confirmation are sent with, as routes.ts sends its test: the mailbox forwardSender
 * picks, the name they go out under (automatedFromName) and the account emails' layout (renderNotice).
 */
async function noteSender(runtime: Runtime, tx: DbExecutor, w: string, business: string, requestFrom: string | null) {
  const { resolveForwardSender } = await import('../../webhooks/endpoints.js'), { automatedFromName, sendFromDomain, sendFromMailbox } = await import('../send.js'), { renderNotice } = await import('../../auth/customer-notices.js');
  const { box, from } = await resolveForwardSender(runtime, tx, w, business, requestFrom);
  const send = (msg: Omit<Parameters<typeof sendFromMailbox>[2], 'mailbox'>) =>
    box ? sendFromMailbox(runtime, tx, { ...msg, mailbox: box }) : sendFromDomain(runtime, tx, msg);
  return { box, from, fromName: await automatedFromName(tx, w, box ?? { address: from, displayName: null }, from), renderNotice, send };
}
async function prescreenDraft(runtime: Runtime, build: () => Promise<{ box: Awaited<ReturnType<typeof noteSender>>['box']; msg: Omit<Parameters<typeof import('../send.js')['sendFromMailbox']>[2], 'mailbox'> } | null>): Promise<Prescreen | undefined> {
  const { prescreenDomainSend, prescreenMailboxSend, screensMailboxSend } = await import('../send.js');
  if (!await screensMailboxSend(runtime, true)) return undefined;
  try {
    const draft = await build();
    if (!draft) return undefined;
    return draft.box
      ? await prescreenMailboxSend(runtime, { ...draft.msg, mailbox: draft.box })
      : await prescreenDomainSend(runtime, draft.msg);
  } catch {
    return undefined;
  }
}
async function buildNoticeDraft(runtime: Runtime, db: DbExecutor, w: string, forward: Forward, reply: Reply, business: string, subject: string, reason: string) {
  const { box, from, fromName, renderNotice, send } = await noteSender(runtime, db, w, business, forward.request_from);
  // Its recipient may have no account anywhere: the way on is their own address, never a sign-in.
  const note = renderNotice({ subject: `Not sent: ${subject || '(no subject)'}`.slice(0, 200), lines: [noticeText(reason, reply.recipient, business), 'Nobody on that email received your reply. You can still write to them from your own address.'],
    why: `Sent because you replied to an email forwarded to you from ${business || from}.` }, runtime.config.publicUrl);
  return {
    box, send,
    msg: {
      asWorkspace: true, actor: { workspaceId: w, keyId: 'relay-note:' + forward.id, permissions: ['send' as const], domains: [] }, scope: { workspaceId: w }, from, fromName,
      to: [reply.recipient], cc: [], bcc: [], replyTo: [], subject: note.subject, text: note.text, html: note.html, screen: true,
      inReplyTo: reply.reply_message_id, references: reply.reply_message_id ? [reply.reply_message_id] : [], autoSubmitted: 'auto-replied' as const,
      headers: [await loopMark(runtime, w, 'notice:' + reply.message_id), { name: 'X-Auto-Response-Suppress', value: 'All' }], attachments: [],
    },
  };
}

/**
 * One notice to a forward's confirmed recipient, saying a reply was not sent and why. At most one an hour and three a
 * day per forward; past that nothing is sent. It carries the loop mark and Auto-Submitted, so it is never forwarded or
 * answered by another responder, and it answers the reply's own Message-ID so it sits under it.
 */
async function sendNotice(runtime: Runtime, tx: DbExecutor, w: string, forward: Forward, reply: Reply, business: string, subject: string, reason: string, prescreen?: Prescreen) {
  if (!forward.allowed) return 'unsent';
  if (!await charge(tx, w, 'relay-notice-hourly:' + forward.id, NOTICES.hour, 'hour') || !await charge(tx, w, 'relay-notice-daily:' + forward.id, NOTICES.day, 'day')) return 'notice_limited';
  const { send, msg } = await buildNoticeDraft(runtime, tx, w, forward, reply, business, subject, reason);
  await send({ ...msg, prescreen });
  return 'noticed';
}
/** The stop link is its recipient's alone: no form of it leaves in a relayed reply, whatever the quote looked like. */
const STOP_LINK = new RegExp(`https?://[^\\s"'<>()]*${FORWARD_STOP_TOKEN.source}|${FORWARD_STOP_TOKEN.source}`, 'g');
export const withoutStopLinks = (value: string) => value.replace(STOP_LINK, '');
const SEALED_TYPE = /^\s*(?:multipart\/(?:signed|encrypted)|application\/(?:x-)?pkcs7-mime)\b/i;
class Refused extends Error { constructor(readonly reason: RelayRefusal) { super(reason); } }
/** The test was replaced, switched off or its forward stopped while its reply was being acted on: nothing of that action is kept. */
class StaleTest extends Error {}

async function buildRelayDraft(runtime: Runtime, db: DbExecutor, w: string, forward: Forward, reply: Reply, copy: Copy, m: typeof mailMessages.$inferSelect, files: Awaited<ReturnType<typeof import('../../webhooks/endpoints.js')['forwardAttachments']>>) {
  const { resolveForwardSender } = await import('../../webhooks/endpoints.js'), { safeForwardHtml } = await import('../send.js');
  if (!forward.workspace_on || !forward.confirmed || !forward.relay_on || forward.status !== 'on') throw new Refused('FORWARD_OFF');
  // A recipient once seen with aligned DKIM is never accepted on the SPF fallback again, and the fallback counts only for a
  // forward whose own test recorded it, with the same provider signature (the tenant's own name) that test carried.
  if (reply.auth_mode === 'spf_fallback' && (forward.auth_mode !== 'spf_fallback' || !reply.auth_signer || forward.signer !== reply.auth_signer || (await db.execute(sql`SELECT FROM mail_relay_dkim_domains WHERE workspace_id=${w} AND domain=${domainOf(reply.recipient)}`)).rowCount)) throw new Refused('SPF_FALLBACK_REFUSED');
  if (m.headers.some(h => h.name.toLowerCase() === 'content-type' && SEALED_TYPE.test(h.value))) throw new Refused('SEALED');
  if (files.left.length || m.bodyTruncated) throw new Refused('ATTACHMENTS');
  const hosts = await ownHosts(db, w), owner = reply.recipient, business = copy.business_address;
  const list = (values: { address: string }[]) => values.map(v => v.address.toLowerCase());
  const to = relayRecipients(copy.snapshot, { to: list(m.to), cc: list(m.cc) }, a => a === owner || a === business || !ADDRESS.test(a) || hosts.has(domainOf(a)));
  if (to.over) throw new Refused('TOO_MANY');
  if (!to.to.length) return null;
  const { box } = await resolveForwardSender(runtime, db, w, business, forward.request_from);
  const text = withoutStopLinks(relayText(m.text ?? '', owner, business)), quoted = m.html ? relayHtml(m.html, owner, business) : null;
  // HTML the allow-list cannot rebuild goes as its plain text alone.
  let rich: string | null = null;
  try { rich = quoted ? safeForwardHtml(withoutStopLinks(quoted)) : null; } catch { rich = null; }
  const thread = copy.thread_id && (await db.execute(sql`SELECT FROM mail_threads WHERE workspace_id=${w} AND id=${copy.thread_id}`)).rowCount ? copy.thread_id : undefined;
  // Only IDs the other side has seen: the email being answered and its own chain. Copy IDs stay in the recipient's inbox.
  const parent = copy.snapshot.messageId, references = [...copy.snapshot.references, ...parent ? [parent] : []];
  return {
    box,
    msg: {
      asWorkspace: true, actor: { workspaceId: w, keyId: 'relay:' + forward.id, permissions: ['send' as const], domains: [] }, scope: { workspaceId: w }, from: business,
      fromName: box && box.address === business && box.displayName ? box.displayName : business.split('@')[0]!,
      to: to.to, cc: to.cc, bcc: [], replyTo: [], subject: (m.subject || '(no subject)').slice(0, 998), text: text || '(No plain text)', ...rich && rich.length <= 500_000 ? { html: rich } : {},
      screen: true, threadId: thread, inReplyTo: parent, references, headers: [], attachments: files.files,
    },
  };
}
/** Sends one matched, checked reply on from the business address to the people on the email it answers. Throws Refused with the reason when it must not go. */
async function relay(runtime: Runtime, tx: DbExecutor, w: string, forward: Forward, reply: Reply, copy: Copy, m: typeof mailMessages.$inferSelect, files: Awaited<ReturnType<typeof import('../../webhooks/endpoints.js')['forwardAttachments']>>, prescreen?: Prescreen) {
  const { sendFromDomain, sendFromMailbox } = await import('../send.js');
  const draft = await buildRelayDraft(runtime, tx, w, forward, reply, copy, m, files);
  if (!draft) return null;
  if (!await charge(tx, w, 'relay-hourly:' + forward.id, RELAYS_PER_HOUR, 'hour')) throw new Refused('LIMIT');
  const sent = draft.box ? await sendFromMailbox(runtime, tx, { ...draft.msg, mailbox: draft.box, prescreen }) : await sendFromDomain(runtime, tx, { ...draft.msg, prescreen });
  return sent.message.sendingEmailId!;
}

async function buildCompleteTestDraft(runtime: Runtime, db: DbExecutor, w: string, forward: Forward, reply: Reply, copy: Copy) {
  const business = copy.business_address, { box, from, fromName, renderNotice, send } = await noteSender(runtime, db, w, business, forward.request_from);
  const note = renderNotice({ subject: `Replies are on for ${business}`, lines: [`Your reply arrived. From now on, email forwarded to ${reply.recipient} comes from the address it was sent to, such as ${business}, and your Reply or Reply all goes out from that address to everyone on the email you answer.`],
    why: `Sent because you replied to the test email from ${business}.` }, runtime.config.publicUrl);
  return {
    box, send,
    msg: {
      asWorkspace: true, actor: { workspaceId: w, keyId: 'relay-note:' + forward.id, permissions: ['send' as const], domains: [] }, scope: { workspaceId: w }, from, fromName,
      to: [reply.recipient], cc: [], bcc: [], replyTo: [], subject: note.subject, text: note.text, html: note.html, screen: true,
      inReplyTo: reply.reply_message_id, references: reply.reply_message_id ? [reply.reply_message_id] : [], autoSubmitted: 'auto-replied' as const,
      headers: [await loopMark(runtime, w, 'test:' + reply.message_id), { name: 'X-Auto-Response-Suppress', value: 'All' }], attachments: [],
    },
  };
}
/** Turns a forward's switch on when the reply to its test copy passed the sender check; otherwise records what to fix. */
async function completeTest(runtime: Runtime, tx: DbExecutor, w: string, forward: Forward | null, reply: Reply, copy: Copy, prescreen?: Prescreen) {
  if (!forward || forward.test_copy !== copy.copy_id || forward.status !== 'testing') return 'test_stale';
  let failure: string | null = reply.reason;
  if (!failure && !forward.workspace_on) failure = 'FORWARD_OFF';
  if (!failure && !forward.confirmed) failure = 'FORWARD_OFF';
  if (!failure && reply.auth_mode === 'spf_fallback' && (await tx.execute(sql`SELECT FROM mail_relay_dkim_domains WHERE workspace_id=${w} AND domain=${domainOf(reply.recipient)}`)).rowCount) failure = 'SPF_FALLBACK_REFUSED';
  if (!failure && await relayConflict(tx, w, forward.id)) failure = 'CONFLICT';
  if (failure) {
    await tx.execute(sql`UPDATE mailbox_webhooks SET relay_replies_failure=jsonb_build_object('code',${failure}::text,'at',now()),updated_at=now() WHERE workspace_id=${w} AND id=${forward.id} AND relay_replies_status='testing' AND relay_replies_test_copy=${copy.copy_id}`);
    return 'test_failed';
  }
  if (reply.auth_mode === 'dkim') await tx.execute(sql`INSERT INTO mail_relay_dkim_domains(workspace_id,domain) VALUES(${w},${domainOf(reply.recipient)}) ON CONFLICT DO NOTHING`);
  const { send, msg } = await buildCompleteTestDraft(runtime, tx, w, forward, reply, copy);
  await send({ ...msg, prescreen });
  // The forward's row last, after the send's own locks, in the order a forward takes them (sendForward).
  // Only while it is still this test that waits: one switched off, replaced or stopped meanwhile stays as it was left.
  if (!(await tx.execute(sql`UPDATE mailbox_webhooks SET relay_replies_enabled=true,relay_replies_status='on',relay_replies_auth_mode=${reply.auth_mode},relay_replies_signer=${reply.auth_mode === 'spf_fallback' ? reply.auth_signer : null},relay_replies_failure=NULL,relay_replies_test_copy=NULL,updated_at=now()
    WHERE workspace_id=${w} AND id=${forward.id} AND relay_replies_status='testing' AND relay_replies_test_copy=${copy.copy_id} AND verified AND declined_at IS NULL AND NOT paused
      AND EXISTS(SELECT FROM workspaces ws WHERE ws.id=${w} AND ws.relay_replies_enabled) RETURNING 1`)).rowCount) throw new StaleTest();
  return 'test_passed';
}

/**
 * Finishes one decision of relayIntake once the message is stored: relays the reply, completes the setup test, or sends
 * the notice. A reply received twice (the same Message-ID from the same sender, for two of the workspace's addresses in
 * separate receipts) is acted on once. With check set it looks, some minutes after a relay, at whether the relayed
 * email was refused or bounced, so that is not silent either.
 */
export const relayReplyJob: JobHandler = async (runtime, payload, job) => {
  const w = job.workspaceId, messageId = String(payload.messageId ?? ''), db = runtime.db;
  const { rows: [reply] } = await db.execute<Reply>(sql`SELECT message_id,ses_message_id,reply_key,reply_message_id,copy_id,recipient,decision,reason,auth_mode,auth_signer,outcome,email_id,(extract(epoch FROM now()-created_at)*1000)::float8 AS age_ms
    FROM mail_relay_replies WHERE workspace_id=${w} AND message_id=${messageId}`);
  if (!reply) return;
  if (payload.check) return watchOutcome(runtime, w, reply);
  if (reply.outcome) return;
  const [m] = await db.select().from(mailMessages).where(sql`${mailMessages.workspaceId}=${w} AND ${mailMessages.id}=${messageId} AND ${mailMessages.direction}='inbound'`);
  if (!m) {
    // Decided before the store commits: wait for it while the receipt is open. A receipt settled without a message stored nothing to act on.
    const pending = (await db.execute(sql`SELECT FROM mail_receipts WHERE workspace_id=${w} AND ses_message_id=${reply.ses_message_id} AND status IN ('pending','held')`)).rowCount;
    if (pending && reply.age_ms < 48 * 3600_000) throw new JobDeferred(new Date(Date.now() + 5000).toISOString());
    // The same reply in another receipt may have been merged into the message stored first: that one acts. Otherwise
    // nothing was kept of it (a rule dropped it): a reply still gets its notice, built without the message.
    const twin = (await db.execute(sql`SELECT FROM mail_relay_replies WHERE workspace_id=${w} AND reply_key=${reply.reply_key} AND message_id<>${messageId}`)).rowCount;
    if (twin || reply.decision === 'test') { await finish(db, w, messageId, twin ? 'duplicate' : 'not_stored'); return; }
  }
  const copy = reply.copy_id ? (await db.execute<Copy>(sql`SELECT copy_id,endpoint_id,recipient,business_address,snapshot,thread_id,is_setup_test,expires_at<=now() AS expired FROM mail_forward_copies WHERE workspace_id=${w} AND copy_id=${reply.copy_id}`)).rows[0] ?? null : null;
  const business = copy?.business_address ?? m?.envelopeTo.find(a => ADDRESS.test(a)) ?? '';
  const files = reply.decision === 'relay' && m ? await (await import('../../webhooks/endpoints.js')).forwardAttachments(runtime, w, m) : { files: [], left: [] };
  const act = (work: (tx: DbExecutor, forward: Forward | null) => Promise<{ outcome: string; emailId?: string | null }>) => db.transaction(async tx => {
    // One reply, one action: the same reply in another receipt waits here and then sees this one's outcome.
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${w + ':' + reply.reply_key}, 62917))`);
    if ((await tx.execute(sql`SELECT FROM mail_relay_replies WHERE workspace_id=${w} AND message_id=${messageId} AND outcome IS NOT NULL`)).rowCount) return 'done';
    if ((await tx.execute(sql`SELECT FROM mail_relay_replies WHERE workspace_id=${w} AND reply_key=${reply.reply_key} AND message_id<>${messageId} AND outcome IS NOT NULL AND outcome<>'duplicate'`)).rowCount) { await finish(tx, w, messageId, 'duplicate'); return 'duplicate'; }
    const { outcome, emailId } = await work(tx, await forwardFor(runtime, tx, w, reply.recipient, copy?.endpoint_id ?? null));
    await finish(tx, w, messageId, outcome, emailId ?? null);
    return outcome;
  });
  const notice = async (reason: string) => {
    const prescreen = await prescreenDraft(runtime, async () => {
      const fwd = await forwardFor(runtime, db, w, reply.recipient, copy?.endpoint_id ?? null);
      return fwd?.allowed ? buildNoticeDraft(runtime, db, w, fwd, reply, business, m?.subject ?? '', reason) : null;
    });
    return act(async (tx, forward) => ({ outcome: forward ? `${await sendNotice(runtime, tx, w, forward, reply, business, m?.subject ?? '', reason, prescreen)}:${reason}` : `unsent:${reason}` }));
  };
  let outcome: string;
  if (reply.decision === 'notice') outcome = await notice(reply.reason ?? 'REFUSED');
  else if (reply.decision === 'test') {
    const prescreen = copy && !reply.reason ? await prescreenDraft(runtime, async () => {
      const fwd = await forwardFor(runtime, db, w, reply.recipient, copy.endpoint_id);
      return fwd && fwd.test_copy === copy.copy_id && fwd.status === 'testing' ? buildCompleteTestDraft(runtime, db, w, fwd, reply, copy) : null;
    }) : undefined;
    outcome = await act(async (tx, forward) => ({ outcome: copy ? await completeTest(runtime, tx, w, forward, reply, copy, prescreen) : 'test_stale' }))
      .catch(async error => { if (!(error instanceof StaleTest)) throw error; await finish(db, w, messageId, 'test_stale'); return 'test_stale'; });
  } else try {
    const prescreen = copy && m ? await prescreenDraft(runtime, async () => {
      const fwd = await forwardFor(runtime, db, w, reply.recipient, copy.endpoint_id);
      return fwd ? buildRelayDraft(runtime, db, w, fwd, reply, copy, m, files) : null;
    }) : undefined;
    outcome = await act(async (tx, forward) => {
      if (!forward || !copy) throw new Refused('FORWARD_OFF');
      if (!m) throw new Refused('REFUSED');
      const emailId = await relay(runtime, tx, w, forward, reply, copy, m, files, prescreen);
      // Last, once the reply is queued: still on, under the lock a Stop, a pause or switching it off waits for (as sendForward ends).
      // Taken for writing when this reply moves the forward to DKIM below: a share lock could not be raised beside another reply's.
      await tx.execute(reply.auth_mode === 'dkim' && forward.auth_mode !== 'dkim' ? sql`SELECT FROM mailbox_webhooks WHERE workspace_id=${w} AND id=${forward.id} FOR NO KEY UPDATE` : sql`SELECT FROM mailbox_webhooks WHERE workspace_id=${w} AND id=${forward.id} FOR SHARE`);
      if (!(await tx.execute(sql`SELECT FROM mailbox_webhooks h JOIN workspaces ws ON ws.id=h.workspace_id WHERE h.workspace_id=${w} AND h.id=${forward.id} AND h.verified AND h.declined_at IS NULL AND NOT h.paused AND h.relay_replies_enabled AND ws.relay_replies_enabled`)).rowCount) throw new Refused('FORWARD_OFF');
      if (reply.auth_mode === 'dkim') {
        await tx.execute(sql`INSERT INTO mail_relay_dkim_domains(workspace_id,domain) VALUES(${w},${domainOf(reply.recipient)}) ON CONFLICT DO NOTHING`);
        await tx.execute(sql`UPDATE mailbox_webhooks SET relay_replies_auth_mode='dkim',relay_replies_signer=NULL WHERE workspace_id=${w} AND id=${forward.id} AND relay_replies_auth_mode IS DISTINCT FROM 'dkim'`);
      }
      if (emailId) await tx.execute(sql`INSERT INTO jobs(id,type,workspace_id,payload,available_at) VALUES(${'relay-check:' + messageId},'mailbox.relayReply',${w},jsonb_build_object('messageId',${messageId}::text,'check',true),now()+interval '10 minutes') ON CONFLICT DO NOTHING`);
      return { outcome: emailId ? 'relayed' : 'nothing_to_send', emailId };
    });
  } catch (error) {
    // Refused for what it is (too many people, a limit, the content check, a suppressed address): its sender is told. Anything else is retried.
    const refused = error instanceof Refused ? error.reason : error instanceof ApiError && (error.status === 429 || (!error.retryable && error.status < 500)) ? (error.status === 429 ? 'LIMIT' : 'REFUSED') : null;
    if (!refused) throw error;
    log('warn', { code: 'RELAY_REPLY_REFUSED', workspaceId: w, reason: refused, ...error instanceof ApiError ? { cause: error.code } : {} });
    outcome = await notice(refused);
  }
  log('info', { code: 'RELAY_REPLY_DONE', workspaceId: w, outcome });
};
/** A relayed reply that Amazon or the content check refused, or that bounced, is answered with a notice like any other reply that was not sent. */
async function watchOutcome(runtime: Runtime, w: string, reply: Reply) {
  if (reply.outcome !== 'relayed' || !reply.email_id) return;
  const { rows: [email] } = await runtime.db.execute<{ status: string }>(sql`SELECT status FROM sending_emails WHERE workspace_id=${w} AND id=${reply.email_id}`);
  const failed = !email || ['rejected', 'rendering_failed', 'suppressed', 'canceled', 'bounced'].includes(email.status), settled = email && ['accepted', 'sent', 'delivered', 'complained'].includes(email.status);
  if (!failed && !settled && reply.age_ms < OUTCOME_WATCH_MS) throw new JobDeferred(new Date(Date.now() + 600_000).toISOString());
  if (!failed) return;
  const prescreen = await prescreenDraft(runtime, async () => {
    const forward = await forwardFor(runtime, runtime.db, w, reply.recipient, null);
    if (!forward?.allowed) return null;
    const { rows: [m] } = await runtime.db.execute<{ subject: string; business: string | null }>(sql`SELECT m.subject,(SELECT business_address FROM mail_forward_copies c WHERE c.workspace_id=${w} AND c.copy_id=${reply.copy_id}) AS business FROM mail_messages m WHERE m.workspace_id=${w} AND m.id=${reply.message_id}`);
    return m?.business ? buildNoticeDraft(runtime, runtime.db, w, forward, reply, m.business, m.subject, 'NOT_DELIVERED') : null;
  });
  await runtime.db.transaction(async tx => {
    if (!(await tx.execute(sql`UPDATE mail_relay_replies SET outcome='relayed_undelivered' WHERE workspace_id=${w} AND message_id=${reply.message_id} AND outcome='relayed' RETURNING 1`)).rowCount) return;
    const forward = await forwardFor(runtime, tx, w, reply.recipient, null);
    const { rows: [m] } = await tx.execute<{ subject: string; business: string | null }>(sql`SELECT m.subject,(SELECT business_address FROM mail_forward_copies c WHERE c.workspace_id=${w} AND c.copy_id=${reply.copy_id}) AS business FROM mail_messages m WHERE m.workspace_id=${w} AND m.id=${reply.message_id}`);
    if (forward && m?.business) await sendNotice(runtime, tx, w, forward, reply, m.business, m.subject, 'NOT_DELIVERED', prescreen);
  });
}

/** The footer lines a reply-through copy adds: who a reply reaches and the stop link. */
export function copyLines(others: string[], notes: string, stopUrl: string, forwardedBy: string) {
  const reach = others.length ? `${COPY_REPLY_LINE}${others.slice(0, 20).join(', ')}${others.length > 20 ? ` and ${others.length - 20} more` : ''}.` : '';
  return { reach, footer: `${COPY_FORWARDED_BY}${forwardedBy}.${reach ? ' ' + reach : ''}${notes ? ' ' + notes : ''}`, stop: `${COPY_STOP_LABEL}: ${stopUrl}` };
}
/**
 * The IDs, in this recipient's own inbox, of the earlier messages of the conversation a copy belongs to: the copies of
 * the emails it refers to, and the recipient's own replies that were relayed as the emails it refers to. A mail app
 * threads on IDs it holds, and it holds these, not the IDs the other side saw.
 */
export async function inboxAncestors(db: DbExecutor, w: string, recipient: string, originals: string[]) {
  const ids = [...new Set(originals)].slice(0, 100);
  if (!ids.length) return [];
  const amazon = ids.flatMap(id => AMAZON_ID.exec(id)?.[1] ?? []);
  const { rows } = await db.execute<{ original: string; ids: string[] }>(sql`SELECT c.snapshot->>'messageId' AS original,array_remove(ARRAY[c.copy_id,c.ses_message_id||'@'||CASE e.region WHEN 'us-east-1' THEN 'email' ELSE e.region END||'.amazonses.com'],NULL) AS ids
      FROM mail_forward_copies c LEFT JOIN sending_emails e ON e.workspace_id=c.workspace_id AND e.id=c.email_id
      WHERE c.workspace_id=${w} AND c.recipient=${recipient} AND NOT c.is_setup_test AND c.snapshot->>'messageId'=ANY(${sql.param(ids)}::text[])
    UNION ALL SELECT e.provider_id||'@'||CASE e.region WHEN 'us-east-1' THEN 'email' ELSE e.region END||'.amazonses.com',ARRAY[r.reply_message_id]
      FROM mail_relay_replies r JOIN sending_emails e ON e.workspace_id=r.workspace_id AND e.id=r.email_id
      WHERE r.workspace_id=${w} AND r.recipient=${recipient} AND r.reply_message_id IS NOT NULL AND e.provider_id=ANY(${sql.param(amazon)}::text[])`);
  return ids.flatMap(id => rows.filter(r => r.original === id).flatMap(r => r.ids));
}
export { TESTS_PER_HOUR, charge as relayCharge };
export type { Copy as ForwardCopy };
