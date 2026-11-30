import { sql } from 'drizzle-orm';
import type { DbExecutor } from '../core/types.js';
import { requestHash } from '../core/idempotency.js';
import { log } from '../log.js';
import { closeKey, stepScope } from './keys.js';
import { FLOW_STEP_PATH } from './limits.js';

/** The transaction-local setting that lets a transaction delete its workspace's flow versions (migration 602). */
const ERASING = 'nightmail.erasing_workspace';
/**
 * For the workspace eraser only: every flows row a workspace has, deleted inside the caller's transaction. A version is
 * what a person approved and what enrolled people are sent, so the database refuses to change or delete one; this names
 * the workspace in a transaction-local setting (it ends with the transaction, so it never outlives it on a pooled
 * connection), which lets exactly that workspace's versions go. No route, job or MCP tool calls it.
 * Tables are taken in the order an app event, a decision and an identify take them (events.ts, runner.ts decideStep,
 * inputs.ts), so it waits for one of those under way and the two never wait for each other across tables. A contact's
 * deletion takes its receipts after its identities and tags, and never waits for them (NOWAIT): one under way may fail, to
 * be retried. The caller stops the workspace's requests and jobs before calling it: one still running can write rows again
 * while it runs or after it commits. A later table that holds flows data is added at its place in that order.
 */
export async function eraseWorkspaceFlows(tx: DbExecutor, workspaceId: string) {
  await tx.execute(sql`SELECT set_config(${ERASING}, ${workspaceId}, true)`);
  for (const table of ['flow_input_receipts', 'audience_contact_identities', 'audience_contact_tags', 'flow_input_usage', 'flow_events'])
    await tx.execute(sql`DELETE FROM ${sql.identifier(table)} WHERE workspace_id = ${workspaceId}`);
  await tx.execute(sql`SELECT 1 FROM flows WHERE workspace_id = ${workspaceId} ORDER BY id FOR UPDATE`);
  for (const table of ['flow_step_runs', 'flow_enrollments', 'flow_people', 'flow_send_tally', 'flow_workspace_usage'])
    await tx.execute(sql`DELETE FROM ${sql.identifier(table)} WHERE workspace_id = ${workspaceId}`);
  await tx.execute(sql`DELETE FROM sending_idempotency WHERE workspace_id = ${workspaceId} AND path = ${FLOW_STEP_PATH}`);
  for (const table of ['flow_reviews', 'flow_versions', 'flows'])
    await tx.execute(sql`DELETE FROM ${sql.identifier(table)} WHERE workspace_id = ${workspaceId}`);
}

/**
 * Deleting a contact erases what flows hold about them: their external ID, their tags, the stored answers to requests
 * about them, their app events, and their enrollments with every step (a send step's stored request with it). Called in
 * deleteContact's transaction, with the contact locked. Housekeeping: it runs whatever NIGHTMAIL_FLOWS says, since the
 * tables may hold rows from a time flows were on. What stays, and why:
 * - the record that they entered each flow (flow_people: the workspace, the flow, the contact's id and when; nothing
 *   else), so a contact deleted and later restored (an import revives the retained row) never goes through the same
 *   flow again. It goes with the workspace, or once the contact's row itself is gone (retention, maintenance.ts);
 * - their emails in each flow's tally (flow_send_tally, no contact in it), so deleting a contact gives no flow its daily
 *   room back; and the pilot enrollments they used, never given back;
 * - the closed key of each email that was being sent (keys.ts: no content in it), so no attempt at it sends it later;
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
  // Every transaction that locks an enrollment or a step of this contact's holds the contact first (FOR SHARE: an entry, and
  // each of the runner's), so with the contact locked for the deletion none is under way and nothing is left behind. One
  // that comes after sees the contact deleted and its rows gone. The contact's flows are locked first, as the runner does:
  // the tally's foreign key locks their rows. An email already admitted is not recalled.
  const { rows: flows } = await tx.execute(sql`SELECT id FROM flows WHERE workspace_id = ${workspaceId}
    AND id IN (SELECT flow_id FROM flow_enrollments WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId}) ORDER BY id FOR SHARE`);
  if (!flows.length) return;
  const { rows: steps } = await tx.execute<{ enrollment_id: string; node: string; flow_id: string; sending: { request: unknown; actorKeyId: string } | null }>(sql`DELETE FROM flow_step_runs
    WHERE workspace_id = ${workspaceId} AND enrollment_id IN (SELECT id FROM flow_enrollments WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId})
    RETURNING enrollment_id, node, flow_id, CASE WHEN state = 'sending' THEN decision END AS sending`);
  await tx.execute(sql`DELETE FROM flow_enrollments WHERE workspace_id = ${workspaceId} AND contact_id = ${contactId}`);
  // A step still sending leaves 'sending' as the runner would make it (leaveSending): its key is closed, whether an attempt
  // holds it or not, as the last row this locks, in the keys' order. An attempt still at work then commits nothing, however
  // late it ends and whatever happened to the contact since (keys.ts). That holds with the fence turned off since, too: an
  // attempt is only ever started with it on (runner.ts admitStep). An email one already admitted under the key stays in its flow's
  // tally, as any does. A key another transaction has open fails the whole deletion as the held receipt above does.
  const sending = steps.flatMap(step => step.sending ? [{ scope: stepScope({ workspaceId, enrollmentId: step.enrollment_id, node: step.node }, step.sending.actorKeyId), flowId: step.flow_id, request: step.sending.request }] : [])
    .sort((a, b) => a.scope.key < b.scope.key ? -1 : 1);
  for (const { scope, flowId, request } of sending) {
    const key = await closeKey(tx, scope, await requestHash(request), 'erased');
    if (key === 'closed') continue;
    if (key === 'busy') throw Object.assign(new Error('A flow email of this contact is being admitted.'), { code: '55P03' });
    // An email, or a record the step's request cannot have made: counted as one that may have been sent.
    if (key === 'unexpected') log('error', { code: 'FLOW_STEP_KEY_UNEXPECTED', workspaceId, flowId });
    await tx.execute(sql`INSERT INTO flow_send_tally(workspace_id, flow_id, at) VALUES (${workspaceId}, ${flowId}, clock_timestamp())`);
  }
}
