import { sql, type SQL } from 'drizzle-orm';
import { ApiError } from '../core/errors.js';
import type { Actor, Ctx, DbExecutor, Runtime } from '../core/types.js';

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
 * ID, or none, is the root). A send through a child can be scheduled, and is released as that child at its time
 * (sending/scheduled.ts); it still can't be tracked as a conversation. A child's key sends no attachments: it can't upload
 * one, and any it named would be the workspace's (sending/front-door.ts visibleAssets reads a key without sender domains
 * as one that sees them all).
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
  if (a.senderId && later.tracked) throw new ApiError(422, 'SENDER_SEND_UNSUPPORTED',
    'A tracked conversation (replyAddressId) is not supported through a child sender yet.', 'replyAddressId');
}

/**
 * The sender a campaign goes through, at its launch and for a test of it, set on the request's actor as sendThrough sets a
 * send's. Unlike a send, a campaign need not name it: it goes through the sender its From domain is assigned to, the most
 * specific of the workspace's domains the address is at (domain_claims.sender_id), or the workspace itself when that is
 * none. A senderId the caller does give is set as given (the root's ID is the workspace itself; one that is no sender of
 * this workspace is 404 NOT_FOUND) and admission, which decides again under its locks, refuses it when it is not the
 * domain's sender (403 SENDER_DOMAIN_NOT_ASSIGNED), as it refuses a paused one (403 SENDER_PAUSED). While senders are
 * off nothing is derived, so a campaign from a domain assigned to a sender is refused as before, and senderId is the
 * unknown field it then is (unknownSenderField). `db` is the caller's executor: a launch reads inside its transaction.
 */
export async function campaignThrough(c: Ctx, db: DbExecutor, a: Actor, from: string, senderId: string | undefined): Promise<void> {
  if (!c.env.config.senders) {
    if (senderId !== undefined) throw unknownSenderField();
    return;
  }
  if (senderId !== undefined) {
    const { rows: [row] } = await db.execute<{ child: boolean }>(sql`SELECT parent_id IS NOT NULL AS child FROM senders WHERE workspace_id = ${a.workspaceId} AND id = ${senderId}`);
    if (!row) throw new ApiError(404, 'NOT_FOUND', 'Sender was not found.', 'senderId');
    if (row.child) a.senderId = senderId;
    return;
  }
  const resolved = await resolveDomainSender(c.env, db, a, from);
  if (resolved) a.senderId = resolved;
}

/**
 * The child sender owning `from`'s most specific domain claim in `a.workspaceId`, when senders are on and `a` is a
 * workspace-level actor without an explicit `senderId`. Never overrides an existing `a.senderId`, so a credential bound
 * to one child sender cannot escape to another.
 */
export async function resolveDomainSender(runtime: Pick<Runtime, 'config'>, db: DbExecutor, a: Actor, from: string): Promise<string | undefined> {
  if (!runtime.config.senders || a.senderId) return a.senderId;
  const host = from.slice(from.lastIndexOf('@') + 1).trim().toLowerCase();
  if (!host) return undefined;
  const parts = host.split('.');
  const names = parts.map((_, i) => parts.slice(i).join('.')).filter(Boolean);
  const { rows: [row] } = await db.execute<{ sender_id: string | null }>(sql`SELECT dc.sender_id FROM domain_claims dc WHERE dc.workspace_id = ${a.workspaceId}
    AND dc.name = ANY(${sql.param(names)}::text[]) ORDER BY length(dc.name) DESC LIMIT 1`);
  return row?.sender_id ?? undefined;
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