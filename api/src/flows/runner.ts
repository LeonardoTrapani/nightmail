/**
 * The flow runner: one job per workspace ('flow.tick', id flow:<workspaceId>) takes the workspace's due steps and decides
 * each one with the engine (decide) and the person's facts, one at a time, in one transaction holding the contact
 * (share), the flow (share), the enrollment and the step (update), in that order (decideStep):
 * - a wait that is due completes, and its next step is entered at its own due time;
 * - an exit (unsubscribed, suppressed, no consent, deleted) ends the enrollment; an exit step completes it;
 * - a send step the person's tag skips is skipped, and its next step entered;
 * - a send step that would send PARKS: sending does not exist yet. The step stays pending, its decision says so
 *   ({ parked: 'send' }: no request, value or address is kept) and it is decided again every FLOW_LIMITS.parkMs, so that
 *   a tag, an unsubscribe or a deletion since still skips the email or ends the run. Nothing is rendered, admitted or
 *   queued, and no idempotency key is claimed or read: this file imports nothing that sends.
 * The run's 90 days end it at a send step (failed: expired). A paused flow's pending steps are held where they are.
 *
 * One run per workspace at a time: the tick is one job row, armFlowTick never makes a running one claimable, and the
 * jobs system hands a run whose 3-minute lease ran out to another worker only after it (its late settlement is fenced).
 * Two runs that do overlap still move a step once: its transaction takes the enrollment and then the step for update,
 * and decides only a step that is still pending and due.
 * Known limits: a send step does not send; the daily caps are stored with each version but not enforced, as nothing is
 * sent; an unsubscribe ends the enrollment at its next decision, not at that instant.
 */
import { sql } from 'drizzle-orm';
import type { DbExecutor, JobHandler, Runtime } from '../core/types.js';
import { ApiError } from '../core/errors.js';
import { id } from '../core/http.js';
import { JobDeferred, retryDatabaseFailures } from '../core/jobs.js';
import { log } from '../log.js';
import type { Contact } from './inputs.js';
import type { FlowDefinition } from './definition.js';
import { decide, enter, type ContactFacts } from './engine.js';
import { FLOW_LIMITS } from './limits.js';

export const FLOW_TICK = 'flow.tick';
const BATCH = 25, BUDGET_MS = 10_000;
/** A step whose decision failed with an error is tried again after a minute, counted on the database's clock. */
const ERROR_MS = 60_000;
// A timestamp as epoch milliseconds; and a due time: the database's clock (clock_timestamp(), never a transaction's start
// or Date.now()) plus `ms`.
const ms = (column: string) => sql.raw(`(extract(epoch FROM ${column}) * 1000)::float8`);
const after = (msLater: number) => sql`clock_timestamp() + make_interval(secs => ${msLater / 1000})`;

/** A step of one enrollment, as the tick finds it. */
export type RunRef = { workspaceId: string; enrollmentId: string; node: string; contactId: string; flowId: string };
/** What decideStep did with a step: the state it moved it to, parked when it waits at a send step, or null for nothing. */
export type Moved = 'done' | 'skipped' | 'cancelled' | 'parked' | null;
type Ending = { state: 'completed' | 'exited' | 'failed'; reason: string };

/** A contact's facts as the engine reads them, from its locked row and its tags. */
export const contactFacts = (contact: Pick<Contact, 'marketingConsent' | 'suppressed' | 'suppressionReason' | 'deletedAt' | 'risk' | 'riskAllowed'>, tags: readonly string[]): ContactFacts => ({
  consent: contact.marketingConsent, suppressed: contact.suppressed, suppressionReason: contact.suppressionReason, deleted: contact.deletedAt !== null, risky: contact.risk !== null && !contact.riskAllowed, tags });

/**
 * Wakes a workspace's tick at `at`. It only ever brings a wake-up earlier: a waiting tick is moved earlier, and a
 * finished or failed one starts again with a fresh run token. A running one is left as it is, so no second worker can
 * take it while it runs (one run per workspace): before it ends, that run reads the earliest due step and defers itself
 * to it, and a step committed after that read is armed by the minute reconciler (seedFlowTicks), within a minute. Raw
 * job rows do not wake the request's scheduler: trackAppEvent and a confirmed resume or activation set wakeJobs for that.
 */
export async function armFlowTick(db: DbExecutor, workspaceId: string, at: Date) {
  await db.execute(sql`INSERT INTO jobs(id, workspace_id, type, payload, available_at)
    VALUES (${`flow:${workspaceId}`}, ${workspaceId}, ${FLOW_TICK}, jsonb_build_object('run', ${id('run')}::text), ${at.toISOString()}::timestamptz)
    ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, lease_until = NULL, last_error = NULL, available_at = excluded.available_at
    WHERE jobs.type = excluded.type AND jobs.workspace_id = excluded.workspace_id
      AND (jobs.status IN ('completed', 'failed') OR (jobs.status = 'pending' AND jobs.available_at > excluded.available_at))`);
}
// A step the tick can move: a pending step of an active flow (a paused flow's steps are held where they are).
const movable = sql`(r.state = 'pending' AND EXISTS (SELECT FROM flows f WHERE f.workspace_id = r.workspace_id AND f.id = r.flow_id AND f.state = 'active'))`;
/**
 * The minute reconciler, called only while flows are on: one statement that arms the tick of every workspace with a due
 * step and no live earlier tick (a lost wake-up, a failed job). On an empty table it is one probe of an empty partial
 * index (flow_step_runs_due) and writes nothing.
 */
export async function seedFlowTicks(runtime: Runtime) {
  if (!runtime.config.flows) return;
  await runtime.db.execute(sql`INSERT INTO jobs(id, workspace_id, type, payload, available_at)
    SELECT 'flow:' || d.workspace_id, d.workspace_id, ${FLOW_TICK}, jsonb_build_object('run', 'run_' || replace(gen_random_uuid()::text, '-', '')), clock_timestamp()
    FROM (SELECT DISTINCT r.workspace_id FROM flow_step_runs r WHERE r.state = 'pending' AND r.due_at <= clock_timestamp() AND ${movable}) d
    ORDER BY 1
    ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, available_at = excluded.available_at, lease_until = NULL, last_error = NULL
    WHERE jobs.type = excluded.type AND jobs.workspace_id = excluded.workspace_id AND (jobs.status IN ('completed', 'failed') OR (jobs.status = 'pending' AND jobs.available_at > excluded.available_at))`);
}

/** One statement: the step's new state (its decision, and a later due time for one still pending), the enrollment's end and the next step, each when given. */
async function move(tx: DbExecutor, ref: RunRef, run: { state: string; decision?: Record<string, unknown>; laterMs?: number }, ending?: Ending, next?: { node: string; dueAt: Date }) {
  const w = ref.workspaceId, sets = [sql`state = ${run.state}`];
  if (run.decision) sets.push(sql`decision = ${JSON.stringify(run.decision)}::jsonb`);
  if (run.state !== 'pending') sets.push(sql`settled_at = clock_timestamp()`);
  if (run.laterMs !== undefined) sets.push(sql`due_at = ${after(run.laterMs)}`);
  await tx.execute(sql`WITH step AS (UPDATE flow_step_runs SET ${sql.join(sets, sql`, `)} WHERE workspace_id = ${w} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} RETURNING 1)
    ${ending ? sql`, ended AS (UPDATE flow_enrollments SET state = ${ending.state}, reason = ${ending.reason}, ended_at = clock_timestamp() WHERE workspace_id = ${w} AND id = ${ref.enrollmentId} AND state = 'active' RETURNING 1)` : sql``}
    ${next ? sql`, following AS (INSERT INTO flow_step_runs(workspace_id, enrollment_id, node, flow_id, contact_id, due_at)
      VALUES (${w}, ${ref.enrollmentId}, ${next.node}, ${ref.flowId}, ${ref.contactId}, ${next.dueAt.toISOString()}::timestamptz) ON CONFLICT DO NOTHING RETURNING 1)` : sql``}
    SELECT 1`);
}
const ids = (ref: RunRef) => ({ workspaceId: ref.workspaceId, flowId: ref.flowId, enrollmentId: ref.enrollmentId, node: ref.node });

/**
 * Decides one due pending step in one transaction (contact share, flow share, enrollment update, step update in that
 * order) and says what it did. Nothing when the step is not pending or not due (another run moved it), when another
 * transaction holds it, or when its flow is paused.
 */
export async function decideStep(runtime: Runtime, ref: RunRef): Promise<Moved> {
  let failed = false;
  const moved = await runtime.db.transaction(async (tx): Promise<Moved> => {
    const w = ref.workspaceId;
    const { rows: [contact] } = await tx.execute<Contact & { tags: string[] }>(sql`SELECT c.id, c.marketing_consent AS "marketingConsent", c.suppressed, c.suppression_reason AS "suppressionReason",
        c.deleted_at AS "deletedAt", c.risk, c.risk_allowed AS "riskAllowed", ARRAY(SELECT t.tag FROM audience_contact_tags t WHERE t.workspace_id = c.workspace_id AND t.contact_id = c.id) AS tags
      FROM audience_contacts c WHERE c.workspace_id = ${w} AND c.id = ${ref.contactId} FOR SHARE OF c`);
    const { rows: [flow] } = await tx.execute<{ state: string }>(sql`SELECT state FROM flows WHERE workspace_id = ${w} AND id = ${ref.flowId} FOR SHARE`);
    const { rows: [enrollment] } = await tx.execute<{ state: string; expired: boolean; definition: FlowDefinition }>(sql`SELECT e.state,
        e.started_at < clock_timestamp() - make_interval(secs => ${FLOW_LIMITS.runMaxMs / 1000}) AS expired, v.definition
      FROM flow_enrollments e JOIN flow_versions v ON v.workspace_id = e.workspace_id AND v.flow_id = e.flow_id AND v.version = e.version
      WHERE e.workspace_id = ${w} AND e.id = ${ref.enrollmentId} FOR UPDATE OF e`);
    const { rows: [run] } = await tx.execute<{ state: string; due: boolean; due_ms: number; now_ms: number }>(sql`SELECT state, due_at <= clock_timestamp() AS due,
        ${ms('due_at')} AS due_ms, ${ms('clock_timestamp()')} AS now_ms
      FROM flow_step_runs WHERE workspace_id = ${w} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} FOR UPDATE SKIP LOCKED`);
    if (!run || !enrollment || run.state !== 'pending' || !run.due) return null;
    if (enrollment.state !== 'active') { await move(tx, ref, { state: 'cancelled', decision: { reason: 'enrollment_ended' } }); return 'cancelled'; }
    // A pending step of a paused flow is held where it is.
    if (flow?.state !== 'active') return null;
    const def = enrollment.definition, now = new Date(run.now_ms);
    const facts = contact ? contactFacts(contact, contact.tags) : { consent: 'unknown' as const, suppressed: false, deleted: true, risky: false, tags: [] };
    const decision = decide(def, ref.node, facts);
    switch (decision.kind) {
      case 'exit': await move(tx, ref, { state: 'cancelled', decision: { reason: decision.reason } }, { state: 'exited', reason: decision.reason }); return 'cancelled';
      case 'complete': await move(tx, ref, { state: 'done' }, { state: 'completed', reason: 'completed' }); return 'done';
      // A wait counts from when it was due, so a late tick does not push the rest of the run later.
      case 'advance': await move(tx, ref, { state: 'done' }, undefined, { node: decision.next, dueAt: enter(def, decision.next, new Date(run.due_ms)).dueAt }); return 'done';
      case 'skip': await move(tx, ref, { state: 'skipped', decision: { reason: decision.reason } }, undefined, { node: decision.next, dueAt: enter(def, decision.next, now).dueAt }); return 'skipped';
      case 'send': break;
    }
    if (enrollment.expired) { failed = true; await move(tx, ref, { state: 'cancelled', decision: { reason: 'expired' } }, { state: 'failed', reason: 'expired' }); return 'cancelled'; }
    // The step would send, and sending does not exist yet: it waits here, decided again every parkMs, with nothing of the
    // email kept. The daily caps (perContact24h, perFlow24h) are stored with the version and limit sent email, so they are
    // not enforced while nothing is sent.
    await move(tx, ref, { state: 'pending', decision: { parked: 'send' }, laterMs: FLOW_LIMITS.parkMs });
    return 'parked';
  });
  // Operators see an enrollment that failed before the stats show it: ids and a code, never an address.
  if (failed) log('warn', { code: 'FLOW_STEP_FAILED', ...ids(ref), reason: 'expired' });
  return moved;
}

/** One step. A failure is logged with ids and the step tried again a minute later; it never stops the others. */
async function processStep(runtime: Runtime, ref: RunRef) {
  try { await decideStep(runtime, ref); }
  catch (error) {
    log('warn', { code: error instanceof ApiError ? error.code : 'FLOW_STEP_ERROR', ...ids(ref) });
    // One row, one statement: it holds no other lock, so it cannot deadlock. A step that moved meanwhile is not touched.
    await runtime.db.execute(sql`UPDATE flow_step_runs SET due_at = greatest(due_at, ${after(ERROR_MS)})
      WHERE workspace_id = ${ref.workspaceId} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} AND state = 'pending'`).catch(() => {});
  }
}

/**
 * The tick: switched off, it touches nothing. Otherwise it takes up to 25 due steps at a time, oldest first, for up to
 * 10 seconds, then waits for the next due step, or ends when nothing is waiting (a paused flow's steps wait for its
 * resume, which arms the tick again).
 */
const flowTick: JobHandler = retryDatabaseFailures(async (runtime, payload, job) => {
  if (!runtime.config.flows) return;
  const w = job.workspaceId, deadline = Date.now() + BUDGET_MS, seen: string[] = [];
  while (Date.now() < deadline) {
    const { rows } = await runtime.db.execute<{ enrollment_id: string; node: string; contact_id: string; flow_id: string }>(sql`SELECT r.enrollment_id, r.node, r.contact_id, r.flow_id
      FROM flow_step_runs r WHERE r.workspace_id = ${w} AND r.due_at <= clock_timestamp() AND ${movable}
        AND NOT (r.enrollment_id || ' ' || r.node = ANY (ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(seen)}::jsonb)))) ORDER BY r.due_at LIMIT ${BATCH}`);
    if (!rows.length) break;
    for (const row of rows) {
      if (Date.now() >= deadline) break;
      seen.push(`${row.enrollment_id} ${row.node}`);
      await processStep(runtime, { workspaceId: w, enrollmentId: row.enrollment_id, node: row.node, contactId: row.contact_id, flowId: row.flow_id });
    }
  }
  const { rows: [next] } = await runtime.db.execute<{ at: number | null }>(sql`SELECT ${ms('min(r.due_at)')} AS at FROM flow_step_runs r WHERE r.workspace_id = ${w} AND ${movable}`);
  if (next?.at !== null && next?.at !== undefined) throw new JobDeferred(new Date(Math.max(next.at, Date.now() + 1000)).toISOString(), payload);
});
export const flowJobs: Record<string, JobHandler> = { [FLOW_TICK]: flowTick };
