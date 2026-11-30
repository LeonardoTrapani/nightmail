import { sql } from 'drizzle-orm';
import type { DbExecutor } from '../core/types.js';
import { rowId } from '../core/http.js';
import { utf8Bytes } from '../core/read-bounds.js';
import { propertiesByteLength } from '../audience/schemas.js';
import type { FlowDefinition } from './definition.js';
import { enter, entryRefusal } from './engine.js';
import { FLOW_LIMITS } from './limits.js';
import { armFlowTick, contactFacts } from './runner.js';
import type { Contact } from './inputs.js';
import type { AppEvent } from './events.js';

/** The event properties a version's bindings read: all an enrollment keeps of its event. */
function referenced(def: FlowDefinition, properties: AppEvent['properties']) {
  const keys = new Set<string>();
  for (const step of Object.values(def.steps)) if (step.type === 'send') for (const binding of Object.values(step.variables)) if ('ref' in binding && binding.ref.startsWith('event.properties.')) keys.add(binding.ref.slice(17));
  return Object.fromEntries([...keys].filter(key => Object.hasOwn(properties, key)).map(key => [key, properties[key]]));
}
export type Entry = { enrollments: { flowId: string; enrollmentId: string }[]; skipped: { flowId: string; reason: string }[] };

/**
 * An app event enrolls its contact in each active flow it starts (trackAppEvent, in the event's transaction, the contact
 * held FOR SHARE and the event stored). The matching flows are locked FOR SHARE in id order, in a statement of their own,
 * so a pause or an activation waits for the entries already under way and the entries after it see it; their live
 * versions are read in a second statement, after the locks, so a version activated while this waited is the one used
 * (one statement would join the flow's new row to the version its snapshot saw, and drop the flow without a word). A flow
 * is skipped, with the first reason that applies: the event happened before the live version was activated; the contact
 * may not enter (entryRefusal); the event keeps more than the enrollment may hold of it; the contact entered this flow
 * before, under any version, even if since deleted and restored (flow_people, once ever); the workspace has used its
 * pilot enrollments (flow_workspace_usage, never given back). Otherwise the contact is enrolled on the live version, its
 * first step due as enter() says, and the workspace's tick is armed for it.
 * Lock order: contact (the caller's), flow, the new rows, the usage row, the tick's job row.
 */
export async function enrollContact(tx: DbExecutor, workspaceId: string, contact: Contact, event: AppEvent): Promise<Entry> {
  const { rows: locked } = await tx.execute<{ id: string; live_version: number }>(sql`SELECT f.id, f.live_version FROM flows f
    WHERE f.workspace_id = ${workspaceId} AND f.state = 'active' AND f.trigger_kind = 'event' AND f.trigger_key = ${event.name}
    ORDER BY f.id LIMIT ${FLOW_LIMITS.flowsPerTrigger} FOR SHARE`);
  const entry: Entry = { enrollments: [], skipped: [] };
  if (!locked.length) return entry;
  const { rows: matched } = await tx.execute<{ id: string; version: number; definition: FlowDefinition; before: boolean }>(sql`SELECT l.id, v.version, v.definition, e.occurred_at < v.published_at AS before
    FROM jsonb_to_recordset(${JSON.stringify(locked)}::jsonb) l(id text, live_version int)
      JOIN flow_versions v ON v.workspace_id = ${workspaceId} AND v.flow_id = l.id AND v.version = l.live_version
      JOIN flow_events e ON e.workspace_id = ${workspaceId} AND e.id = ${event.id}
    ORDER BY l.id`);
  const { rows: tagged } = await tx.execute<{ tag: string }>(sql`SELECT tag FROM audience_contact_tags WHERE workspace_id = ${workspaceId} AND contact_id = ${contact.id}`);
  const refusal = entryRefusal(contactFacts(contact, tagged.map(row => row.tag))), received = new Date(event.receivedAt);
  let earliest: Date | undefined;
  for (const flow of matched) {
    const skip = (reason: string) => { entry.skipped.push({ flowId: flow.id, reason }); };
    if (flow.before) { skip('event_before_activation'); continue; }
    if (refusal) { skip(refusal); continue; }
    const context = { eventId: event.id, name: event.name, occurredAt: event.occurredAt, properties: referenced(flow.definition, event.properties) };
    // Counted as the table stores it (propertiesByteLength: jsonb writes a number such as 1e308 out in full). That is
    // enough for the table's CHECK (4 KiB of trigger_context::text), which a statement here cannot catch without a
    // savepoint per flow: what the count leaves out is the space jsonb::text adds after each colon and comma (under 80
    // bytes for 32 properties) and the plain decimals it writes for numbers from 1e-7 down to 1e-19 (at most 16 bytes
    // more each, 512 for 32), well within the 1 KiB between the 3 KiB counted and the 4 KiB the CHECK allows.
    const wide = propertiesByteLength(context.properties) - utf8Bytes(JSON.stringify(context.properties));
    if (utf8Bytes(JSON.stringify(context)) + wide > FLOW_LIMITS.triggerContextBytes) { skip('event_too_large'); continue; }
    const enrollmentId = rowId('enr'), start = flow.definition.start, { dueAt } = enter(flow.definition, start, received);
    // Once ever, then a pilot enrollment, then the run and its first step: one statement. A refused pilot count leaves the
    // person row it saw inserted, which the next statement removes (a statement cannot delete what it inserted).
    const { rows: [made] } = await tx.execute<{ entered: boolean; counted: boolean }>(sql`WITH person AS (
        INSERT INTO flow_people(workspace_id, flow_id, contact_id) VALUES (${workspaceId}, ${flow.id}, ${contact.id}) ON CONFLICT DO NOTHING RETURNING 1),
      counted AS (INSERT INTO flow_workspace_usage AS u (workspace_id, pilot_enrollments) SELECT ${workspaceId}, 1 FROM person
        ON CONFLICT (workspace_id) DO UPDATE SET pilot_enrollments = u.pilot_enrollments + 1 WHERE u.pilot_enrollments < ${FLOW_LIMITS.pilotEnrollments} RETURNING 1),
      enrolled AS (INSERT INTO flow_enrollments(workspace_id, id, flow_id, version, contact_id, entry_key, trigger_context, started_at)
        SELECT ${workspaceId}, ${enrollmentId}, ${flow.id}, ${flow.version}, ${contact.id}, ${`event:${event.id}`}, ${JSON.stringify(context)}::jsonb, clock_timestamp() FROM counted RETURNING id),
      first AS (INSERT INTO flow_step_runs(workspace_id, enrollment_id, node, flow_id, contact_id, due_at)
        SELECT ${workspaceId}, id, ${start}, ${flow.id}, ${contact.id}, ${dueAt.toISOString()}::timestamptz FROM enrolled RETURNING 1)
      SELECT EXISTS (SELECT FROM person) AS entered, EXISTS (SELECT FROM first) AS counted`);
    if (!made!.entered) { skip('already_entered'); continue; }
    if (!made!.counted) {
      await tx.execute(sql`DELETE FROM flow_people WHERE workspace_id = ${workspaceId} AND flow_id = ${flow.id} AND contact_id = ${contact.id}`);
      skip('pilot_limit'); continue;
    }
    entry.enrollments.push({ flowId: flow.id, enrollmentId });
    if (!earliest || dueAt < earliest) earliest = dueAt;
  }
  if (earliest) await armFlowTick(tx, workspaceId, earliest);
  return entry;
}
