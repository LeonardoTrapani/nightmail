import { sql } from 'drizzle-orm';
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
