import { sql, type SQL } from 'drizzle-orm';
import { ApiError } from '../core/errors.js';
import type { Actor, Ctx } from '../core/types.js';

export { sendersRoute } from './paths.js';

/** What a key bound to a child sender (api_keys.sender_id) reaches: sending now, as that child. app.ts refuses it the rest. */
export const senderKeyRoute = (method: string, path: string) => method.toUpperCase() === 'POST' && (path === '/v1/emails/send' || path === '/v1/emails/batch');
export const senderKeyRefusal = (senderId: string) => new ApiError(403, 'SENDER_KEY_RESTRICTED',
  `This key belongs to sender ${senderId}: it only sends (POST /v1/emails/send and /v1/emails/batch), as that sender and from its domains. Use a workspace key for anything else.`);

/** What a strict request schema answered for senderId before it was a field (app.ts invalidFields), while senders are off. */
export const unknownSenderField = () => Object.assign(new ApiError(422, 'VALIDATION_FAILED', 'Request fields are invalid: senderId is not a supported field.', 'senderId'), { logField: '' });

/**
 * The sender a send goes through, set on the request's actor, which admission reads (sending/admission.ts actorJson,
 * send_admission): a key bound to a child sends as that child, and a workspace key names one with senderId (the root's
 * ID, or none, is the root). A send through a child goes now: it can't be scheduled or tracked as a conversation yet.
 * A child's key sends no attachments: it can't upload one, and any it named would be the workspace's (sending/front-door.ts
 * visibleAssets reads a key without sender domains as one that sees them all).
 */
export async function sendThrough(c: Ctx, a: Actor, senderId: string | undefined, later: { scheduled: boolean; tracked: boolean }, attachments: boolean) {
  if (!c.env.config.senders) {
    if (senderId !== undefined) throw unknownSenderField();
    return;
  }
  if (a.senderId) {
    if (senderId !== undefined && senderId !== a.senderId) throw new ApiError(403, 'SENDER_KEY_RESTRICTED', `This key sends only as sender ${a.senderId}.`, 'senderId');
    if (attachments) throw new ApiError(403, 'SENDER_KEY_RESTRICTED', `This key belongs to sender ${a.senderId}: it sends without attachments. Send attachments as the sender with a workspace key (senderId).`, 'attachments');
  } else if (senderId !== undefined) {
    const { rows: [row] } = await c.env.db.execute<{ child: boolean }>(sql`SELECT parent_id IS NOT NULL AS child FROM senders WHERE workspace_id = ${a.workspaceId} AND id = ${senderId}`);
    if (!row) throw new ApiError(404, 'NOT_FOUND', 'Sender was not found.', 'senderId');
    if (row.child) a.senderId = senderId;
  }
  if (a.senderId && (later.scheduled || later.tracked)) throw new ApiError(422, 'SENDER_SEND_UNSUPPORTED',
    'Mail through a child sender goes now: scheduledAt and tracked conversations (replyAddressId) are not supported for it yet.', later.scheduled ? 'scheduledAt' : 'replyAddressId');
}

/**
 * Mail a paused child sender already queued stays queued until it is resumed (updateSender status active). Over a
 * sending_emails row `e`: the root's mail, or a child's whose sender is this workspace's and active now. The dispatcher
 * asks it whatever NIGHTMAIL_SENDERS says, so a paused sender's mail never goes out because the switch was turned off:
 * at the lease (sending/claim.ts leaseDue), which only reads, and at the claim (claimCtes), before it spends the
 * workspace's burst allowance and, with `lock`, at its election, for mail leased just before a pause.
 * The root's mail (sender_id NULL: every row of a workspace without children) is decided by the first arm alone, written
 * first and as an OR on purpose: nothing else is run for it, no index holds sender_id for these rows
 * (sending_emails_sender_day is partial on sender_id IS NOT NULL) so the condition is only ever a filter on rows the
 * statement already reads, and the column's null fraction keeps the planner's row estimates where they were.
 * Unlocked, the other arm is sender_active (migration 626): one lookup by the senders' key for a row that has a sender,
 * priced so the planner leases mail without a sender by the plan it had.
 * Locked, at the election, which reaches each row by its key, the sender's own row is read and shared, so a pause that
 * commits first is seen and one that comes after waits for the claim; SKIP LOCKED because updateSender holds that row
 * before a domain claim the election may already hold, so the claim never waits for it: a sender being changed right
 * now leaves its mail queued for the next lease. A sender that no longer exists, or is another workspace's, sends nothing.
 */
export const senderSends = (e: SQL, lock = false) => lock
  ? sql`(${e}.sender_id IS NULL OR EXISTS (SELECT 1 FROM senders sp WHERE sp.workspace_id=${e}.workspace_id AND sp.id=${e}.sender_id AND sp.status='active' FOR SHARE SKIP LOCKED))`
  : sql`(${e}.sender_id IS NULL OR sender_active(${e}.workspace_id, ${e}.sender_id))`;