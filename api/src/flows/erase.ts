import { sql } from 'drizzle-orm';
import type { DbExecutor } from '../core/types.js';

/** The transaction-local setting that lets a transaction delete its workspace's flow versions (migration 602). */
const ERASING = 'nightmail.erasing_workspace';
/**
 * For the workspace eraser only: every flows row a workspace has, deleted inside the caller's transaction. A version is
 * what a person approved and what enrolled people are sent, so the database refuses to change or delete one; this names
 * the workspace in a transaction-local setting (it ends with the transaction, so it never outlives it on a pooled
 * connection), which lets exactly that workspace's versions go. No route, job or MCP tool calls it. Tables are deleted
 * in dependency order; a later table that holds flows data is added here.
 */
export async function eraseWorkspaceFlows(tx: DbExecutor, workspaceId: string) {
  await tx.execute(sql`SELECT set_config(${ERASING}, ${workspaceId}, true)`);
  for (const table of ['flow_step_runs', 'flow_enrollments', 'flow_people', 'flow_workspace_usage', 'flow_reviews', 'flow_versions', 'flows', 'flow_events', 'flow_input_usage', 'flow_input_receipts', 'audience_contact_tags', 'audience_contact_identities'])
    await tx.execute(sql`DELETE FROM ${sql.identifier(table)} WHERE workspace_id = ${workspaceId}`);
}

/**
 * Deleting a contact erases what flows hold about them: their external ID, their tags, the stored answers to requests
 * about them, their app events, and their enrollments with every step. Called in deleteContact's transaction, with the
 * contact locked. Housekeeping: it runs whatever NIGHTMAIL_FLOWS says, since the tables may hold rows from a time flows
 * were on. What stays, and why:
 * - the record that they entered each flow (flow_people: the workspace, the flow, the contact's id and when; nothing
 *   else), so a contact deleted and later restored (an import revives the retained row) never goes through the same
 *   flow again. It goes with the workspace, or once the contact's row itself is gone (retention, maintenance.ts);
 * - the pilot enrollments they used, never given back;
 * - the contact's consent and suppression, on its row.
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
  // Every transaction that locks these rows holds this contact first (FOR SHARE: an entry, and each of the runner's), so
  // with the contact locked for the deletion none is under way: these wait for nothing and leave nothing behind. One
  // that comes after sees the contact deleted and its rows gone.
  await tx.execute(sql`DELETE FROM flow_step_runs WHERE workspace_id = ${workspaceId} AND enrollment_id IN (SELECT id FROM flow_enrollments WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId})`);
  await tx.execute(sql`DELETE FROM flow_enrollments WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId}`);
}
