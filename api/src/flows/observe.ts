/**
 * What a flow did, read-only: counts per step (getFlowStats), its enrollments (listFlowEnrollments) and one person's
 * trace (getFlowEnrollment). The states are the runner's own (runner.ts): an enrollment is active, completed, exited,
 * failed or unknown; a step is pending, done, skipped or cancelled, and an email's sending, awaiting (admitted, not yet
 * accepted), sent, rejected or unknown too. While flows do not send (flowsSend) a person who reaches a send step waits
 * there, decided again every hour (parked). Nothing here counts or names an email yet, and no email is read. Nothing here
 * returns an address, a property or event value or content: a step's decision shows only its reason, or that it is
 * parked. A deleted contact's enrollments are erased with it (erase.ts), so they leave every answer here; the pilot
 * count keeps them.
 */
import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import type { App } from '../core/types.js';
import { actor } from '../core/access.js';
import { errors, notFound } from '../core/errors.js';
import { IdParams, PageQuery, isoTime, page, response, security } from '../core/http.js';
import { paginate } from '../audience/schemas.js';
import type { FlowDefinition } from './definition.js';
import { FLOW_LIMITS, flowsSend } from './limits.js';
import { findFlow } from './store.js';

const tags = ['Flows'];
const EnrollmentState = z.enum(['active', 'completed', 'exited', 'failed', 'unknown']);
const StepState = z.enum(['pending', 'sending', 'awaiting', 'sent', 'done', 'skipped', 'cancelled', 'rejected', 'unknown']);
const StepType = z.enum(['send', 'wait', 'exit']);
const StatsQuery = z.object({ version: z.coerce.number().int().min(1).max(2_147_483_647).optional().describe('The version whose steps to count (default: the live one).') });
const StepCounts = z.object({
  node: z.string(), type: StepType,
  entered: z.number().int().describe('Enrollments that reached this step.'),
  waiting: z.number().int().describe('Of those, still at it: not decided yet, its email not accepted yet, or parked.'),
  parked: z.number().int().optional().describe('On a send step, while flows do not send: of those waiting, the people it would email. They wait here and are decided again every hour.'),
  skipped: z.record(z.string(), z.number().int()).describe('Skips by reason, such as tag:upgraded.'),
});
const FlowStats = z.object({
  flowId: z.string(), asOf: z.string(), version: z.number().int().nullable().describe('The version whose steps are counted: the live one, or the one asked for; null before the first activation.'),
  pilot: z.object({ used: z.number().int(), cap: z.number().int() }).describe('People this workspace has enrolled in all its flows, for life, and the most it may.'),
  enrollments: z.object({ active: z.number().int(), completed: z.number().int(), exited: z.number().int(), failed: z.number().int(), unknown: z.number().int() }).describe('The whole flow’s enrollments, on every version.'),
  steps: z.array(StepCounts).describe('That version’s steps in the order a person meets them, counting only the enrollments on it: a step of the same name in another version may be another email.'),
}).openapi('FlowStats');
const enrollmentFields = {
  id: z.string(), contactId: z.string(), version: z.number().int(), state: EnrollmentState,
  reason: z.string().nullable().describe('Why it ended: completed, why the person left (unsubscribed, a suppression reason such as hard_bounce), expired after 90 days, or for a run that ended unknown why its email may have been sent.'),
  startedAt: z.string(), endedAt: z.string().nullable(), nextAt: z.string().nullable().describe('When its waiting step is decided next (a paused flow holds it), or null: a wait’s end, when an email not yet accepted is looked at again, or for a parked step its next hourly decision, not a send.'),
};
const Enrollment = z.object(enrollmentFields).openapi('FlowEnrollmentSummary');
const TraceStep = z.object({
  node: z.string(), type: StepType, state: StepState, dueAt: z.string().describe('When it was, or is, due: for a step that waits its next decision.'), at: z.string().nullable().describe('When it settled; null while it waits.'),
  decision: z.object({ reason: z.string().optional(), parked: z.literal('send').optional() })
    .describe('Why it went as it did: a reason (tag:<tag>, unsubscribed, expired), or parked: send while flows do not send and it waits at a send step. Never a value.'),
});
const FlowEnrollment = z.object({ ...enrollmentFields, flowId: z.string(), trace: z.array(TraceStep).describe('The steps it reached, in the order it reached them.') }).openapi('FlowEnrollment');
const EnrollmentQuery = PageQuery.extend({ contactId: z.string().min(1).max(120).optional().describe('Only this contact’s enrollment.') });
const EnrollmentParams = z.object({ id: z.string().min(1).max(120), enrollmentId: z.string().min(1).max(120) });
/** A version's steps in the order a person meets them: a definition is one path from its start to an exit. */
function pathOf(def: FlowDefinition) {
  const out: { node: string; type: 'send' | 'wait' | 'exit' }[] = [], seen = new Set<string>();
  for (let node = def.start; Object.hasOwn(def.steps, node) && !seen.has(node);) {
    seen.add(node); const step = def.steps[node]!;
    out.push({ node, type: step.type });
    if (step.type === 'exit') break;
    node = step.next;
  }
  return out;
}
type EnrollmentRow = { id: string; contact_id: string; version: number; state: z.infer<typeof EnrollmentState>; reason: string | null; started_at: string; ended_at: string | null; next_at: string | null };
const enrollmentColumns = sql`e.id, e.contact_id, e.version, e.state, e.reason, e.started_at::text, e.ended_at::text,
  (SELECT min(r.due_at) FROM flow_step_runs r WHERE r.workspace_id = e.workspace_id AND r.enrollment_id = e.id AND r.state IN ('pending', 'sending', 'awaiting'))::text AS next_at`;
const enrollmentView = (row: EnrollmentRow) => ({ id: row.id, contactId: row.contact_id, version: row.version, state: row.state, reason: row.reason,
  startedAt: isoTime(row.started_at)!, endedAt: isoTime(row.ended_at), nextAt: isoTime(row.next_at) });

export function registerFlowObserve(app: App) {
  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/stats', operationId: 'getFlowStats', tags, security, summary: 'Get flow stats',
    description: `Per step of one version (the live one, or version): how many of the enrollments on that version reached it, are still at it, skipped it, by reason, and while flows do not send are parked at it (the people a send step would email wait there). The enrollment totals cover the whole flow, and the pilot count (at most ${FLOW_LIMITS.pilotEnrollments}) the workspace. An event that enrolled nobody (such as already_entered) says why in its own response and is not counted.`,
    request: { params: IdParams, query: StatsQuery }, responses: { 200: response(FlowStats), ...errors } }), async c => {
    const a = actor(c), w = a.workspaceId, flowId = c.req.valid('param').id, { version } = c.req.valid('query'), parks = !flowsSend(c.env.config);
    // One statement, so one snapshot: the flow, the version's definition, the totals and every step are read as of one
    // instant, and an entry, a decision, an activation or a deletion beside it is wholly in the answer or wholly out. So
    // parked <= waiting <= entered on each step, and the people waiting at a version's steps are its active enrollments.
    const { rows: [row] } = await c.env.db.execute<{ as_of: string; shown: number | null; definition: FlowDefinition | null; used: number; active: number; completed: number; exited: number; failed: number; unknown: number; steps: Record<string, { entered: number; waiting: number; parked: number; skipped: Record<string, number> }> }>(sql`WITH f AS (
        SELECT coalesce(${version ?? null}::int, live_version) AS shown FROM flows WHERE workspace_id = ${w} AND id = ${flowId}),
      people AS MATERIALIZED (SELECT e.id, e.version, e.state FROM flow_enrollments e WHERE e.workspace_id = ${w} AND e.flow_id = ${flowId}),
      runs AS MATERIALIZED (
        SELECT r.node, r.state, r.decision->>'reason' AS reason, r.decision->>'parked' AS parked FROM f
        JOIN people p ON p.version = f.shown JOIN flow_step_runs r ON r.workspace_id = ${w} AND r.enrollment_id = p.id),
      skips AS (SELECT node, jsonb_object_agg(reason, n) AS skipped FROM (SELECT node, reason, count(*)::int AS n FROM runs WHERE state = 'skipped' AND reason IS NOT NULL GROUP BY node, reason) s GROUP BY node),
      steps AS (SELECT r.node, jsonb_build_object('entered', count(*)::int, 'waiting', count(*) FILTER (WHERE r.state IN ('pending', 'sending', 'awaiting'))::int,
          'parked', count(*) FILTER (WHERE r.state = 'pending' AND r.parked = 'send')::int, 'skipped', coalesce(k.skipped, '{}'::jsonb)) AS counts
        FROM runs r LEFT JOIN skips k ON k.node = r.node GROUP BY r.node, k.skipped),
      totals AS (SELECT count(*) FILTER (WHERE state = 'active')::int AS active, count(*) FILTER (WHERE state = 'completed')::int AS completed,
        count(*) FILTER (WHERE state = 'exited')::int AS exited, count(*) FILTER (WHERE state = 'failed')::int AS failed, count(*) FILTER (WHERE state = 'unknown')::int AS unknown FROM people)
      SELECT statement_timestamp()::text AS as_of, f.shown, v.definition, coalesce((SELECT pilot_enrollments FROM flow_workspace_usage WHERE workspace_id = ${w}), 0)::int AS used,
        t.active, t.completed, t.exited, t.failed, t.unknown, coalesce((SELECT jsonb_object_agg(node, counts) FROM steps), '{}'::jsonb) AS steps
      FROM f CROSS JOIN totals t LEFT JOIN flow_versions v ON v.workspace_id = ${w} AND v.flow_id = ${flowId} AND v.version = f.shown`);
    if (!row) return notFound('Flow');
    if (row.shown !== null && !row.definition) return notFound('Flow version');
    return c.json({ flowId, asOf: isoTime(row.as_of)!, version: row.shown, pilot: { used: row.used, cap: FLOW_LIMITS.pilotEnrollments },
      enrollments: { active: row.active, completed: row.completed, exited: row.exited, failed: row.failed, unknown: row.unknown },
      steps: (row.definition ? pathOf(row.definition) : []).map(({ node, type }) => {
        const counts = Object.hasOwn(row.steps, node) ? row.steps[node] : undefined;
        return { node, type, entered: counts?.entered ?? 0, waiting: counts?.waiting ?? 0, ...type === 'send' && parks ? { parked: counts?.parked ?? 0 } : {}, skipped: counts?.skipped ?? {} };
      }) }, 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/enrollments', operationId: 'listFlowEnrollments', tags, security, summary: 'List flow enrollments',
    description: 'The people a flow enrolled, oldest first: each one’s version, state, why it ended and when its waiting step is due. A deleted contact’s enrollment is erased with it.',
    request: { params: IdParams, query: EnrollmentQuery }, responses: { 200: response(page(Enrollment)), ...errors } }), async c => {
    const a = actor(c), w = a.workspaceId, flowId = c.req.valid('param').id, query = c.req.valid('query');
    await findFlow(c.env.db, w, flowId);
    const { rows } = await c.env.db.execute<EnrollmentRow>(sql`SELECT ${enrollmentColumns} FROM flow_enrollments e WHERE e.workspace_id = ${w} AND e.flow_id = ${flowId}
      ${query.contactId === undefined ? sql`` : sql`AND e.contact_id = ${query.contactId}`} ${query.cursor === undefined ? sql`` : sql`AND e.id > ${query.cursor}`}
      ORDER BY e.id LIMIT ${query.limit + 1}`);
    return c.json(paginate(rows.map(enrollmentView), query.limit), 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/enrollments/{enrollmentId}', operationId: 'getFlowEnrollment', tags, security, summary: 'Get a flow enrollment',
    description: 'One person’s run through a flow: its state and each step it reached, in order, with when it was due and settled and why it went as it did. While flows do not send, a person who reaches a send step is parked there. It shows no address and no contact or event value.',
    request: { params: EnrollmentParams }, responses: { 200: response(FlowEnrollment), ...errors } }), async c => {
    const a = actor(c), w = a.workspaceId, { id: flowId, enrollmentId } = c.req.valid('param'), parks = !flowsSend(c.env.config);
    // One statement, so one snapshot: a deletion or a decision beside it is wholly in the answer (a 404, the run as it then
    // is) or wholly out, so an active run always has the one waiting step its nextAt is the due time of. Of a step's
    // decision it reads only whether it is parked and, for a step that ended without going on as planned, the reason (an
    // email linked despite a later change keeps that change's, runner.ts linkedBefore), whatever else a decision holds.
    type Run = { node: string; state: z.infer<typeof StepState>; due_at: string; at: string | null; reason: string | null; parked: string | null };
    const { rows: [row] } = await c.env.db.execute<EnrollmentRow & { definition: FlowDefinition; runs: Run[] }>(sql`SELECT ${enrollmentColumns}, v.definition, coalesce((
        SELECT jsonb_agg(jsonb_build_object('node', r.node, 'state', r.state, 'due_at', r.due_at::text, 'at', r.settled_at::text, 'reason', CASE WHEN r.state IN ('skipped', 'cancelled', 'unknown') THEN r.decision->>'reason' END, 'parked', r.decision->>'parked') ORDER BY r.due_at, r.node)
        FROM flow_step_runs r WHERE r.workspace_id = e.workspace_id AND r.enrollment_id = e.id), '[]'::jsonb) AS runs
      FROM flows f LEFT JOIN flow_enrollments e ON e.workspace_id = f.workspace_id AND e.flow_id = f.id AND e.id = ${enrollmentId}
        LEFT JOIN flow_versions v ON v.workspace_id = e.workspace_id AND v.flow_id = e.flow_id AND v.version = e.version
      WHERE f.workspace_id = ${w} AND f.id = ${flowId}`);
    if (!row) return notFound('Flow');
    if (row.id === null) return notFound('Enrollment');
    // A run visits each step once, along its version's one path, so the path's order is the order it reached them.
    const path = pathOf(row.definition), position = new Map(path.map((step, i) => [step.node, i])), typeOf = new Map(path.map(step => [step.node, step.type]));
    const trace = row.runs.map((run, i) => ({ run, i })).sort((x, y) => (position.get(x.run.node) ?? path.length + x.i) - (position.get(y.run.node) ?? path.length + y.i)).map(({ run }) => ({
      node: run.node, type: typeOf.get(run.node) ?? row.definition.steps[run.node]?.type ?? 'send', state: run.state, dueAt: isoTime(run.due_at)!, at: isoTime(run.at),
      decision: { ...run.reason !== null ? { reason: run.reason } : {}, ...parks && run.parked === 'send' ? { parked: 'send' as const } : {} } }));
    return c.json({ ...enrollmentView(row), flowId, trace }, 200);
  });
}
