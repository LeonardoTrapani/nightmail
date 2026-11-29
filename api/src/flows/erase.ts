import { sql } from 'drizzle-orm';
import type { DbExecutor } from '../core/types.js';

/**
 * Deleting a contact erases what flows hold about them: their external ID, their tags, the stored answers to requests
 * about them and their app events. Called in deleteContact's transaction, with the contact locked, whether flows are on or not (the tables may
 * hold rows from a time they were on). The contact's consent and suppression stay on its row.
 */
export async function eraseContactFlowData(tx: DbExecutor, workspaceId: string, contactId: string) {
  await tx.execute(sql`DELETE FROM audience_contact_identities WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId}`);
  await tx.execute(sql`DELETE FROM audience_contact_tags WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId}`);
  // A receipt an identify holds is one it is replacing because it expired (inputs.ts withReceipt). Not waited for: that
  // request waits for this contact next, so waiting would deadlock. Not skipped either: if that request then fails, its
  // rollback brings the receipt back with its stored answer after this deletion said it was done. NOWAIT fails the whole
  // deletion instead (55P03), and deleteContact answers it as a retryable conflict.
  await tx.execute(sql`DELETE FROM flow_input_receipts WHERE ctid IN (SELECT ctid FROM flow_input_receipts WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId} FOR UPDATE NOWAIT)`);
  // An event being recorded holds this contact FOR SHARE (events.ts), so it is stored before this runs, and goes too.
  await tx.execute(sql`DELETE FROM flow_events WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId}`);
}
