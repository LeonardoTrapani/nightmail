/**
 * The flow runner: one job per workspace ('flow.tick', id flow:<workspaceId>) takes the workspace's due steps and moves
 * each one on, one at a time, in three stages a test can stop between:
 * 1. decideStep, one transaction holding the contact (share), the flow (share), the enrollment and the step (update), in
 *    that order: decides a due step with the engine (decide) and, for an email, records the intent (state sending) with
 *    the exact request it will admit; settles a step whose email was admitted; and, before every further attempt at a
 *    step still sending (refused for now, or left by a crash), decides it again with the person's facts as they are.
 * 2. admitStep, no transaction: admits that request through admitEmails as one marketing email, under the step's fixed
 *    key (keys.ts) and the version's authority. Every attempt sends the same frozen body under the same key, so a retry
 *    replays the first admission's receipt instead of sending again.
 * 3. linkStep, one transaction in the same lock order: links the admitted email (awaiting) or applies the refusal.
 *
 * Lock order, everywhere: contact, flow, enrollment, step, the approver's rows, the flow's cap lock, the step's key. The
 * key is the last row any of these transactions locks (a contact's deletion too, erase.ts), and the last one an attempt does.
 *
 * Email is sent only while flowsSend (limits.ts: flows and the claim fence are both on). Otherwise a send step PARKS: it
 * stays pending, its decision says so ({ parked: 'send' }: no request, value or address is kept) and it is decided again
 * every FLOW_LIMITS.parkMs, so that a tag, an unsubscribe or a deletion since still skips the email or ends the run; and
 * a step already sending is not attempted and no key is closed: its email is linked if its key holds one, else it waits.
 *
 * The rule: a step leaves 'sending' only with its email linked or its key closed (leaveSending is the one place that
 * ends a sending step without its email). Closing takes the key from an attempt that holds it, which then commits nothing
 * (keys.ts), so an email the flow does not know about cannot be admitted, however attempts interleave and however late
 * one wakes. 'unknown' is an email whose acceptance is unknown, or a key that holds what its step cannot have made.
 *
 * One run per workspace at a time: the tick is one job row, armFlowTick never makes a running one claimable, and the
 * jobs system hands a run whose 3-minute lease ran out to another worker only after it (its late settlement is fenced).
 * Nothing above depends on that: two runs that do overlap (one alive past its lease) admit one email per step, link the
 * same one, and decide the daily caps one at a time under the flow's cap lock.
 *
 * Every email takes the send path as a marketing send does: consent, topic, hygiene, screening, standing, ramp, balance,
 * the unsubscribe link and headers and the postal address at admission, and the dispatcher's own check before it goes.
 * The approver must be an owner or admin when each attempt is decided. The run's 90 days end it at a send step (failed: expired).
 * Pausing holds the steps not yet decided and stops entries; a step already sending (decided before the pause) is
 * admitted and linked, and admitted mail settles, as mail already queued goes out.
 * Known limits: a tag added after an email is admitted does not recall it; pausing does not recall queued mail; an
 * unsubscribe ends the enrollment at its next step, not at that instant (and the send path refuses any email after it);
 * an email refused for now keeps the values it was rendered with while it waits (at most seven days,
 * FLOW_LIMITS.intentMaxMs: then it is not sent).
 */
import { sql } from 'drizzle-orm';
import type { Actor, DbExecutor, JobHandler, Runtime } from '../core/types.js';
import { ApiError, ModuleLoadError } from '../core/errors.js';
import { id } from '../core/http.js';
import { freeCrashedKey, readKey, requestHash } from '../core/idempotency.js';
import { JobDeferred, retryDatabaseFailures } from '../core/jobs.js';
import { utf8Bytes } from '../core/read-bounds.js';
import { log } from '../log.js';
import { resolveDomainSender } from '../senders/gate.js';
import { admitEmails, type SendReceipt } from '../sending/front-door.js';
import { approvedOriginUser } from '../sending/events.js';
import { SendInput, type SendRequest } from '../sending/schemas.js';
import type { Contact } from './inputs.js';
import type { FlowDefinition, FlowScalar, FlowSendStep } from './definition.js';
import { bindValues, decide, enter, type ContactFacts } from './engine.js';
import { admittedUnder, closeKey, stepScope } from './keys.js';
import { FLOW_LIMITS, flowsSend } from './limits.js';
import type { FlowTemplateCopy } from './validate.js';
import { FLOW_RENDERERS, stepEmail } from './store.js';

export const FLOW_TICK = 'flow.tick';
const BATCH = 25, BUDGET_MS = 10_000, DAY_MS = 86_400_000;
// The runner's due times are counted on the database's clock (clock_timestamp(), never a transaction's start or
// Date.now()): an admitted email is looked at again after 15 s, doubling to 15 minutes; a send refused for now is tried
// again at its reset time or after 15 minutes; a key another transaction or attempt holds, or whose claim the send path
// answers as of unknown outcome (a crashed attempt's, which decideStep then frees), is asked for again in a few seconds, and
// one whose attempt is still at work (or crashed under ten minutes ago, keys.ts) after a minute; a step whose attempt failed
// with an error after a minute.
const SETTLE_FIRST_MS = 15_000, SETTLE_MAX_MS = 15 * 60_000, HOLD_MS = 15 * 60_000, SOON_MS = 5_000, PENDING_MS = 60_000, ERROR_MS = 60_000;
/**
 * What a refused admission does to its step, for every code admitEmails answers (before its key is claimed, or by the
 * claim): wait, exit or fail, each on purpose.
 * - wait: the step stays sending with its frozen request and key, is decided again when it is due and tried then. The
 *   send path took no key for it or freed the one it took (send_admission deletes its claim on a refusal; claimedSend
 *   releases a claim without a result), so it sends at most once later. Any retryable error waits too, except a module
 *   that failed to load, which decides nothing: admitStep throws it on and the step is tried again as it is.
 * - exit: the person cannot be mailed (exitReason): the enrollment exits with the reason.
 * - fail: anything else, such as the sender's domain (OWN_DOMAIN_VERIFIED, BUILTIN_DOMAIN_*) or the content
 *   (CONTENT_REJECTED_*): the email cannot go as approved, and the enrollment fails with the code. IDEMPOTENCY_CONFLICT is
 *   one of these, and logged (FLOW_STEP_KEY_UNEXPECTED): a step still sending has a key only its own request uses.
 * Exit and fail leave 'sending' through leaveSending, which links an email already admitted under the key instead.
 */
const WAIT = new Set([
  // The workspace's standing, quotas and balance (admission), which lift by themselves or by the owner.
  'SEND_LIMIT_REACHED', 'RAMP_LIMIT_REACHED', 'RAMP_PAUSED', 'HOSTED_SENDING_PAUSED', 'MARKETING_HELD', 'BALANCE_EXHAUSTED',
  // The unsubscribe link's host (linkChoices, before the claim, and admission): its daily budget, a held link domain,
  // a paused workspace's link domain, or an own link host whose record or certificate is not in place yet.
  'LINK_BUDGET_REACHED', 'LINK_DOMAIN_HELD', 'LINK_RECORD_REQUIRED',
  // The built-in domain still being set up (awaitBuiltinSetup), and the content screen out of reach (claimedSend).
  'BUILTIN_DOMAIN_SETTING_UP', 'CONTENT_SCREEN_UNAVAILABLE',
  // The key: another attempt holds it, or took it from this one (it was closed, or completed: decided again, the step shows
  // which); or a crashed attempt's claim is still there (decideStep frees it).
  'IDEMPOTENCY_IN_PROGRESS', 'IDEMPOTENCY_CLAIM_LOST', 'IDEMPOTENCY_OUTCOME_UNKNOWN',
]);
// Exits: a recipient the send path refuses, with its reason (unsubscribed, suppressed, topic_unsubscribed,
// contact_deleted, ...), and the step's topic archived since its approval (assertTopics, before the claim).
const exitReason = (error: ApiError) => error.code === 'RECIPIENT_INELIGIBLE' ? String((error.details?.[0] as { reason?: unknown } | undefined)?.reason ?? 'ineligible')
  : error.code === 'TOPIC_NOT_FOUND' ? 'topic_archived' : null;
const SETTLED = new Set(['accepted', 'sent', 'delayed', 'delivered', 'bounced', 'complained', 'simulated']), WAITING = new Set(['queued', 'scheduled', 'attempting']);
type Artifacts = { templates: Record<string, FlowTemplateCopy>; postalAddress: string | null };
// A timestamp as ISO 8601 with its microseconds, so it casts back to exactly the stored value; and as epoch milliseconds.
const iso = (column: string) => sql.raw(`to_char(${column} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`);
const ms = (column: string) => sql.raw(`(extract(epoch FROM ${column}) * 1000)::float8`);
/** A due time: the later of `at` (a time read from the database) and the database's clock plus `ms`. */
const dueAt = (due: Due) => sql`greatest(${due.at === undefined ? null : new Date(due.at).toISOString()}::timestamptz, clock_timestamp() + make_interval(secs => ${due.ms / 1000}))`;

/** A step of one enrollment, as the tick finds it. */
export type RunRef = { workspaceId: string; enrollmentId: string; node: string; contactId: string; flowId: string };
/** A send step's recorded intent: the request, the authority and the footer's postal address it is admitted with, frozen when it was decided. */
export type Intent = RunRef & { startedAt: string; request: SendRequest; actorKeyId: string; postalAddress: string };
type Stored = { request: SendRequest; actorKeyId: string; postalAddress: string };
export type Admission = { intent: Intent; actor: Actor; outcome: { emailId: string } | { error: ApiError } };
/** What a stage did with a step: the state it moved it to, parked at a send step, held as it is, or null for nothing. */
export type Moved = 'done' | 'skipped' | 'cancelled' | 'rejected' | 'unknown' | 'awaiting' | 'sent' | 'parked' | 'held' | null;
type Ending = { state: 'completed' | 'exited' | 'failed' | 'unknown'; reason: string };
/** When a step is due again: at a time read from the database (a cap window's edge, a reset time), and at least `ms` from now. */
type Due = { at?: Date | string; ms: number };
type Run = { state: string; decision?: Record<string, unknown> | null; settledAt?: string; due?: Due; checks?: number };
type Exit = { run: Run; ending?: Ending; next?: { node: string; dueAt: Date } };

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
// A due step the tick can move: an email being admitted or settling, whatever the flow's state (it was decided before
// any pause), or a step to decide, of an active flow only.
const movable = sql`(r.state IN ('sending', 'awaiting') OR (r.state = 'pending' AND EXISTS (SELECT FROM flows f WHERE f.workspace_id = r.workspace_id AND f.id = r.flow_id AND f.state = 'active')))`;
/**
 * The minute reconciler, called only while flows are on: one statement that arms the tick of every workspace with a due
 * step and no live earlier tick (a lost wake-up, a failed job). On an empty table it is one probe of an empty partial
 * index (flow_step_runs_due) and writes nothing.
 */
export async function seedFlowTicks(runtime: Runtime) {
  if (!runtime.config.flows) return;
  await runtime.db.execute(sql`INSERT INTO jobs(id, workspace_id, type, payload, available_at)
    SELECT 'flow:' || d.workspace_id, d.workspace_id, ${FLOW_TICK}, jsonb_build_object('run', 'run_' || replace(gen_random_uuid()::text, '-', '')), clock_timestamp()
    FROM (SELECT DISTINCT r.workspace_id FROM flow_step_runs r WHERE r.state IN ('pending', 'sending', 'awaiting') AND r.due_at <= clock_timestamp() AND ${movable}) d
    ORDER BY 1
    ON CONFLICT (id) DO UPDATE SET status = 'pending', attempts = 0, payload = excluded.payload, available_at = excluded.available_at, lease_until = NULL, last_error = NULL
    WHERE jobs.type = excluded.type AND jobs.workspace_id = excluded.workspace_id AND (jobs.status IN ('completed', 'failed') OR (jobs.status = 'pending' AND jobs.available_at > excluded.available_at))`);
}

/**
 * The email a send step admits, rendered by the function, copy and renderer number that render the version's emails in
 * its review (store.ts stepEmail), so it is what the preview showed by construction. A real send differs only in what
 * a preview cannot have: the person's values instead of the literals and fallbacks, kind marketing, the footer's real
 * one-click unsubscribe link and List-Unsubscribe headers (admitEmails, with the version's postal address: admitStep)
 * and the workspace's tracking. Validation refuses a template with its own unsubscribe page, so every flow email links
 * the standard one. Activation checked the copy with its literals and fallbacks, not every person's values: a value with
 * a line break, or one that makes the subject too long, is refused here (STEP_CONTENT_INVALID, with its field).
 */
async function stepRequest(runtime: Runtime, def: FlowDefinition, step: FlowSendStep, copy: FlowTemplateCopy, renderer: number, values: Record<string, FlowScalar>, to: string): Promise<SendRequest> {
  if (!FLOW_RENDERERS.has(renderer)) throw new ApiError(422, 'FLOW_VERSION_RENDERER_UNSUPPORTED', `This version was approved with email renderer v${renderer}, which this release cannot render; its mail is never rendered with another.`);
  const p = copy.published, refused = (fields: string) => new ApiError(422, 'STEP_CONTENT_INVALID', `This person's values make an email the send path refuses (${fields}).`, fields);
  // The same function, copy and renderer as the review's and the version's emails (store.ts stepEmail).
  let message: Awaited<ReturnType<typeof stepEmail>>;
  try { message = await stepEmail(runtime, def, p, to, values, { region: runtime.config.regions[0]! }, renderer); }
  catch (error) { if (error instanceof ApiError && error.code === 'CAMPAIGN_RECIPIENT_INVALID') throw refused(/\(([^)]*)\)\.$/.exec(error.message)?.[1] ?? 'content'); throw error; }
  const parsed = SendInput.safeParse({ from: def.from, ...p.fromName ? { fromName: p.fromName } : {}, to, replyTo: p.replyTo, kind: 'marketing', subject: message.subject,
    ...message.html !== undefined ? { html: message.html } : {}, ...message.text !== undefined ? { text: message.text } : {}, ...step.topicId ? { topicId: step.topicId } : {} });
  if (!parsed.success) throw refused([...new Set(parsed.error.issues.map(issue => issue.path.join('.') || 'content'))].join(', '));
  return parsed.data;
}

/** One statement: the step's new state, the enrollment's end and the next step, each when given. */
async function move(tx: DbExecutor, ref: RunRef, run: Run, ending?: Ending, next?: { node: string; dueAt: Date }) {
  // The decision is replaced only when one is given: a step keeps its trace as it settles (linkedBefore, a cap).
  const w = ref.workspaceId, sets = [sql`state = ${run.state}`];
  if (run.decision !== undefined) sets.push(sql`decision = ${run.decision === null ? null : JSON.stringify(run.decision)}::jsonb`);
  if (['sent', 'skipped', 'done', 'rejected', 'unknown', 'cancelled'].includes(run.state)) sets.push(sql`settled_at = coalesce(${run.settledAt ?? null}::timestamptz, clock_timestamp())`);
  if (run.due) sets.push(sql`due_at = ${dueAt(run.due)}`);
  if (run.checks !== undefined) sets.push(sql`checks = ${run.checks}`);
  await tx.execute(sql`WITH step AS (UPDATE flow_step_runs SET ${sql.join(sets, sql`, `)} WHERE workspace_id = ${w} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} RETURNING 1)
    ${ending ? sql`, ended AS (UPDATE flow_enrollments SET state = ${ending.state}, reason = ${ending.reason}, ended_at = clock_timestamp() WHERE workspace_id = ${w} AND id = ${ref.enrollmentId} AND state = 'active' RETURNING 1)` : sql``}
    ${next ? sql`, following AS (INSERT INTO flow_step_runs(workspace_id, enrollment_id, node, flow_id, contact_id, due_at)
      VALUES (${w}, ${ref.enrollmentId}, ${next.node}, ${ref.flowId}, ${ref.contactId}, ${next.dueAt.toISOString()}::timestamptz) ON CONFLICT DO NOTHING RETURNING 1)` : sql``}
    SELECT 1`);
  if (ending && (ending.state === 'unknown' || ending.state === 'failed')) return ending;
  return undefined;
}
// Operators see an enrollment that ended unknown or failed before the stats show it: ids and a code, never an address.
function noteEnding(ref: RunRef, ending: Ending | undefined) {
  if (ending) log('warn', { code: ending.state === 'unknown' ? 'FLOW_STEP_UNKNOWN' : 'FLOW_STEP_FAILED', workspaceId: ref.workspaceId, flowId: ref.flowId, enrollmentId: ref.enrollmentId, node: ref.node, reason: ending.reason });
}
const ids = (ref: RunRef) => ({ workspaceId: ref.workspaceId, flowId: ref.flowId, enrollmentId: ref.enrollmentId, node: ref.node });
/** The first locks of every runner transaction, in order: contact (share), flow (share), enrollment (update). */
async function lockRun(tx: DbExecutor, ref: RunRef) {
  const w = ref.workspaceId;
  const { rows: [contact] } = await tx.execute<Contact & { tags: string[] }>(sql`SELECT c.id, c.email, c.name, c.properties, c.marketing_consent AS "marketingConsent", c.suppressed,
      c.suppression_reason AS "suppressionReason", c.deleted_at AS "deletedAt", c.risk, c.risk_allowed AS "riskAllowed",
      ARRAY(SELECT t.tag FROM audience_contact_tags t WHERE t.workspace_id = c.workspace_id AND t.contact_id = c.id) AS tags
    FROM audience_contacts c WHERE c.workspace_id = ${w} AND c.id = ${ref.contactId} FOR SHARE OF c`);
  const { rows: [flow] } = await tx.execute<{ state: string }>(sql`SELECT state FROM flows WHERE workspace_id = ${w} AND id = ${ref.flowId} FOR SHARE`);
  const { rows: [enrollment] } = await tx.execute<{ state: string; expired: boolean; trigger_context: { properties?: Record<string, unknown> }; definition: FlowDefinition; artifacts: Artifacts; authority: { actorKeyId?: string }; renderer_version: number }>(sql`SELECT e.state,
      e.started_at < clock_timestamp() - make_interval(secs => ${FLOW_LIMITS.runMaxMs / 1000}) AS expired, e.trigger_context, v.definition, v.artifacts, v.authority, v.renderer_version
    FROM flow_enrollments e JOIN flow_versions v ON v.workspace_id = e.workspace_id AND v.flow_id = e.flow_id AND v.version = e.version
    WHERE e.workspace_id = ${w} AND e.id = ${ref.enrollmentId} FOR UPDATE OF e`);
  return { contact, flow, enrollment };
}
/**
 * The approver must be an owner or admin of the workspace when a step's email is admitted: checked as each email is
 * decided and again before every later attempt at it (direct = false: a member's own direct mail is not this), in the
 * runner's transaction. Mail already admitted still goes out and is linked: a demotion does not recall it.
 */
const approved = async (runtime: Runtime, tx: DbExecutor, workspaceId: string, actorKeyId: string) =>
  actorKeyId.startsWith('user_') && (await tx.execute(approvedOriginUser(runtime, sql`${workspaceId}::text`, sql`${actorKeyId.slice(5)}::text`))).rows.length > 0;
/** Links a step's email (awaiting) and counts it in its flow's tally, in one statement. */
async function linkEmail(tx: DbExecutor, ref: RunRef, emailId: string, decision: Record<string, unknown> | null = null) {
  await tx.execute(sql`WITH linked AS (UPDATE flow_step_runs SET state = 'awaiting', email_id = ${emailId}, admitted_at = clock_timestamp(), due_at = ${dueAt({ ms: SETTLE_FIRST_MS })}, checks = 0,
      decision = ${decision === null ? null : JSON.stringify(decision)}::jsonb
    WHERE workspace_id = ${ref.workspaceId} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} AND state = 'sending' RETURNING flow_id)
    INSERT INTO flow_send_tally(workspace_id, flow_id, at) SELECT ${ref.workspaceId}, flow_id, clock_timestamp() FROM linked`);
}
/** Refused for now: the step stays sending with its frozen request, due again at `due`, the code kept beside the request. */
async function hold(tx: DbExecutor, ref: RunRef, code: string, due: Due) {
  await tx.execute(sql`UPDATE flow_step_runs SET due_at = ${dueAt(due)}, checks = checks + 1, decision = decision || jsonb_build_object('held', ${code}::text)
    WHERE workspace_id = ${ref.workspaceId} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} AND state = 'sending'`);
}
/**
 * THE RULE: a step leaves 'sending' only with its email linked or its key closed. Every exit from 'sending' without an
 * email of its own (an exit or skip decided again, a refusal, the run's 90 days, an intent seven days old, the approver
 * gone, the enrollment ended) goes through here, in the transaction that makes it, which first closes the step's key
 * (keys.ts closeKey), only while flowsSend:
 * - closed: the exit applies. No attempt can send the request any more, one that holds the key now included;
 * - the key holds the email this request admitted: that email is linked instead (it went before the change; the
 *   decision says what it went before);
 * - busy (an attempt's statement is open on the key): the step stays sending and is decided again in a few seconds;
 * - the key holds what this step's request cannot have made: the step ends unknown, counted in its flow's tally, as an
 *   email that may have been sent.
 */
async function leaveSending(tx: DbExecutor, intent: Intent, exit: Exit): Promise<{ moved: Moved; ending?: Ending }> {
  const key = await closeKey(tx, stepScope(intent, intent.actorKeyId), await requestHash(intent.request), exit.run.state);
  if (key === 'closed') return { moved: exit.run.state as Moved, ending: await move(tx, intent, exit.run, exit.ending, exit.next) };
  if (key === 'busy') { await hold(tx, intent, 'IDEMPOTENCY_IN_PROGRESS', { ms: SOON_MS }); return { moved: 'held' }; }
  if (key !== 'unexpected') { await linkEmail(tx, intent, key.emailId, { linkedBefore: exit.run.state, ...exit.run.decision }); return { moved: 'awaiting' }; }
  log('error', { code: 'FLOW_STEP_KEY_UNEXPECTED', ...ids(intent) });
  await tx.execute(sql`INSERT INTO flow_send_tally(workspace_id, flow_id, at) VALUES (${intent.workspaceId}, ${intent.flowId}, clock_timestamp())`);
  return { moved: 'unknown', ending: await move(tx, intent, { state: 'unknown', decision: { reason: 'outcome_unknown' } }, { state: 'unknown', reason: 'outcome_unknown' }) };
}

/**
 * Stage 1. Moves one due step in one transaction: settles an admitted email, decides a pending step (recording the
 * intent, state sending, when it sends), or decides a sending step again before its next attempt. Answers the intent to
 * admit now, or what it did instead; null when it did nothing: the step is not due, is of a paused flow, or another
 * transaction holds it or moved it.
 */
export async function decideStep(runtime: Runtime, ref: RunRef): Promise<Intent | Moved> {
  let noted: Ending | undefined;
  const sends = flowsSend(runtime.config);
  const decided = await runtime.db.transaction(async (tx): Promise<Intent | Moved> => {
    const w = ref.workspaceId, { contact, flow, enrollment } = await lockRun(tx, ref);
    const { rows: [run] } = await tx.execute<{ state: string; due: boolean; due_ms: number; now_ms: number; email_id: string | null; checks: number; started_at: string | null; stale: boolean | null; decision: Stored | null }>(sql`SELECT state,
        due_at <= clock_timestamp() AS due, ${ms('due_at')} AS due_ms, ${ms('clock_timestamp()')} AS now_ms, email_id, checks, ${iso('started_at')} AS started_at,
        started_at < clock_timestamp() - make_interval(secs => ${FLOW_LIMITS.intentMaxMs / 1000}) AS stale, CASE WHEN state = 'sending' THEN decision END AS decision
      FROM flow_step_runs WHERE workspace_id = ${w} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} FOR UPDATE SKIP LOCKED`);
    // A step not due is not moved: another run may have moved it since it was found.
    if (!run || !enrollment || !run.due || !['pending', 'sending', 'awaiting'].includes(run.state)) return null;
    const def = enrollment.definition, step = def.steps[ref.node]!, now = new Date(run.now_ms);
    const facts = contact ? contactFacts(contact, contact.tags) : { consent: 'unknown' as const, suppressed: false, deleted: true, risky: false, tags: [] };
    if (run.state === 'sending') {
      // An attempt at a step still sending: decided again with the person's facts as they are now (a flow's pause is no
      // reason to hold it), then its frozen request is admitted again.
      const held: Intent = { ...ref, startedAt: run.started_at!, request: run.decision!.request, actorKeyId: run.decision!.actorKeyId, postalAddress: run.decision!.postalAddress };
      const scope = stepScope(held, held.actorKeyId), hash = await requestHash(held.request);
      const link = async (emailId: string) => { await linkEmail(tx, held, emailId); return 'awaiting' as const; };
      // While flows do not send, nothing is attempted and no key is closed: an email its key holds is linked.
      if (!sends) {
        const admitted = admittedUnder(await readKey(tx, scope), hash);
        if (admitted) return link(admitted);
        await hold(tx, held, 'FLOWS_NOT_SENDING', { ms: FLOW_LIMITS.parkMs });
        return 'held';
      }
      const leave = async (exit: Exit) => { const left = await leaveSending(tx, held, exit); noted = left.ending; return left.moved; };
      if (enrollment.state !== 'active') return leave({ run: { state: 'cancelled', decision: { reason: 'enrollment_ended' } } });
      const decision = decide(def, ref.node, facts);
      if (decision.kind === 'exit') return leave({ run: { state: 'cancelled', decision: { reason: decision.reason } }, ending: { state: 'exited', reason: decision.reason } });
      if (decision.kind === 'skip') return leave({ run: { state: 'skipped', decision: { reason: decision.reason } }, next: { node: decision.next, dueAt: enter(def, decision.next, now).dueAt } });
      if (decision.kind !== 'send') return leave({ run: { state: 'cancelled', decision: { reason: decision.kind } } });
      if (enrollment.expired) return leave({ run: { state: 'cancelled', decision: { reason: 'expired' } }, ending: { state: 'failed', reason: 'expired' } });
      // An intent older than FLOW_LIMITS.intentMaxMs (counted from when the email was decided) is not sent: its key is closed
      // and the run fails intent_expired.
      if (run.stale) return leave({ run: { state: 'cancelled', decision: { reason: 'intent_expired' } }, ending: { state: 'failed', reason: 'intent_expired' } });
      if (!await approved(runtime, tx, w, held.actorKeyId)) return leave({ run: { state: 'cancelled', decision: { reason: 'approver_removed' } }, ending: { state: 'failed', reason: 'approver_removed' } });
      // An email already admitted under the key (a crash or a lost answer after its admission) is linked now, without
      // asking the send path again: whatever it would answer today (a pause, an archived topic), that email went.
      const key = await readKey(tx, scope), admitted = admittedUnder(key, hash);
      if (admitted) return link(admitted);
      // An attempt that holds the key is left to finish, until it must have crashed (core/idempotency.ts freeCrashedKey): then its claim
      // is freed and the step tried again, so a crash holds the flow's daily room for minutes.
      if (key && key.hash === hash && !key.previous && !await freeCrashedKey(tx, scope, hash)) { await hold(tx, held, 'IDEMPOTENCY_IN_PROGRESS', { ms: PENDING_MS }); return 'held'; }
      return held;
    }
    if (enrollment.state !== 'active') { await move(tx, ref, { state: 'cancelled', decision: { reason: 'enrollment_ended' } }); return 'cancelled'; }
    if (run.state === 'awaiting') {
      // The admitted email's state, read without a lock: the send path owns it.
      const { rows: [email] } = await tx.execute<{ status: string; error_code: string | null; suppression_reason: string | null; accepted_ms: number }>(sql`SELECT m.status, m.error_code, m.suppression_reason,
          (extract(epoch FROM coalesce((SELECT min(ev.created_at) FROM sending_email_events ev WHERE ev.workspace_id = m.workspace_id AND ev.email_id = m.id AND ev.type = 'accepted'), clock_timestamp())) * 1000)::float8 AS accepted_ms
        FROM sending_emails m WHERE m.workspace_id = ${w} AND m.id = ${run.email_id}`);
      if (email && WAITING.has(email.status)) {
        await move(tx, ref, { state: 'awaiting', due: { ms: Math.min(SETTLE_FIRST_MS * 2 ** Math.min(run.checks, 10), SETTLE_MAX_MS) }, checks: run.checks + 1 });
        return 'held';
      }
      if (email && SETTLED.has(email.status)) {
        // The next step counts from the email's acceptance.
        const settled = new Date(email.accepted_ms), next = (step as FlowSendStep).next;
        await move(tx, ref, { state: 'sent', settledAt: settled.toISOString() }, undefined, { node: next, dueAt: enter(def, next, settled).dueAt });
        return 'sent';
      }
      if (email?.status === 'suppressed') { await move(tx, ref, { state: 'cancelled', decision: { reason: email.suppression_reason ?? 'suppressed' } }, { state: 'exited', reason: email.suppression_reason ?? 'suppressed' }); return 'cancelled'; }
      if (email && email.status !== 'acceptance_unknown') { noted = await move(tx, ref, { state: 'rejected', decision: { code: email.error_code ?? email.status } }, { state: 'failed', reason: email.error_code ?? email.status }); return 'rejected'; }
      // Acceptance unknown (or the email gone): it may have been sent, so nothing more is.
      noted = await move(tx, ref, { state: 'unknown', decision: { reason: email ? 'acceptance_unknown' : 'email_missing' } }, { state: 'unknown', reason: email ? 'acceptance_unknown' : 'email_missing' });
      return 'unknown';
    }
    // A pending step of a paused flow is held where it is.
    if (flow?.state !== 'active') return null;
    const decision = decide(def, ref.node, facts);
    switch (decision.kind) {
      case 'exit': await move(tx, ref, { state: 'cancelled', decision: { reason: decision.reason } }, { state: 'exited', reason: decision.reason }); return 'cancelled';
      case 'complete': await move(tx, ref, { state: 'done' }, { state: 'completed', reason: 'completed' }); return 'done';
      // A wait counts from when it was due, so a late tick does not push the rest of the run later.
      case 'advance': await move(tx, ref, { state: 'done' }, undefined, { node: decision.next, dueAt: enter(def, decision.next, new Date(run.due_ms)).dueAt }); return 'done';
      case 'skip': await move(tx, ref, { state: 'skipped', decision: { reason: decision.reason } }, undefined, { node: decision.next, dueAt: enter(def, decision.next, now).dueAt }); return 'skipped';
      case 'send': break;
    }
    // What the engine leaves to the runner: the run's age, the approver's authority now and the daily caps.
    if (enrollment.expired) { noted = await move(tx, ref, { state: 'cancelled', decision: { reason: 'expired' } }, { state: 'failed', reason: 'expired' }); return 'cancelled'; }
    // Flows do not send: the step waits here, decided again every parkMs, with nothing of the email kept.
    if (!sends) { await move(tx, ref, { state: 'pending', decision: { parked: 'send' }, due: { ms: FLOW_LIMITS.parkMs } }); return 'parked'; }
    const actorKeyId = enrollment.authority.actorKeyId ?? '';
    if (!await approved(runtime, tx, w, actorKeyId)) { noted = await move(tx, ref, { state: 'cancelled', decision: { reason: 'approver_removed' } }, { state: 'failed', reason: 'approver_removed' }); return 'cancelled'; }
    const send = step as FlowSendStep, copy = enrollment.artifacts.templates[ref.node]!;
    // The values are bound now, from the locked contact and the event the enrollment kept, and frozen into the request.
    const values = bindValues(send.variables, { contact: { email: contact!.email, name: contact!.name, properties: contact!.properties ?? {} }, event: { properties: enrollment.trigger_context.properties ?? {} } });
    // A message this person's values cannot make ends the run here, before any intent or admission: retrying would not
    // help. A module that failed to load is no such answer: it is thrown on, and the step decided again later.
    let request: SendRequest;
    try { request = await stepRequest(runtime, def, send, copy, enrollment.renderer_version, values, contact!.email); }
    catch (error) {
      if (!(error instanceof ApiError) || error instanceof ModuleLoadError) throw error;
      noted = await move(tx, ref, { state: 'rejected', decision: { code: error.code, ...error.field ? { field: error.field } : {} } }, { state: 'failed', reason: error.code });
      return 'rejected';
    }
    // The footer carries the postal address the version was approved with (its digest covers it; activation refuses a
    // version without one), never the workspace's current one, which a key with manage may change.
    const stored: Stored = { request, actorKeyId, postalAddress: enrollment.artifacts.postalAddress! };
    if (utf8Bytes(JSON.stringify(stored)) > FLOW_LIMITS.stepRequestBytes) {
      noted = await move(tx, ref, { state: 'rejected', decision: { code: 'FLOW_STEP_TOO_LARGE' } }, { state: 'failed', reason: 'FLOW_STEP_TOO_LARGE' });
      return 'rejected';
    }
    // The daily caps, read and taken under the flow's cap lock, held to this commit: two decisions for one flow (two
    // runs that overlap) count one after the other. It is taken after every row lock this transaction takes, and
    // nothing is locked after it, so no lock cycle can include it. perContact24h counts this person's own steps;
    // perFlow24h the flow's tally (every version's emails, kept past a contact's deletion) and its steps still sending.
    // A step still sending may send at any moment, so it counts until it leaves, and its room is waited for in turns.
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${`flow-cap:${w}:${ref.flowId}`}, 0))`);
    const { rows: [held] } = await tx.execute<{ person: (number | null)[]; flow: (number | null)[] }>(sql`SELECT
        (SELECT coalesce(array_agg(t ORDER BY t NULLS LAST), '{}') FROM (SELECT ${ms('admitted_at')} AS t FROM flow_step_runs WHERE workspace_id = ${w} AND flow_id = ${ref.flowId} AND contact_id = ${ref.contactId} AND admitted_at > clock_timestamp() - interval '24 hours'
          UNION ALL SELECT NULL FROM flow_step_runs WHERE workspace_id = ${w} AND flow_id = ${ref.flowId} AND contact_id = ${ref.contactId} AND state = 'sending') p) AS person,
        (SELECT coalesce(array_agg(t ORDER BY t NULLS LAST), '{}') FROM (SELECT ${ms('at')} AS t FROM flow_send_tally WHERE workspace_id = ${w} AND flow_id = ${ref.flowId} AND at > clock_timestamp() - interval '24 hours'
          UNION ALL SELECT NULL FROM flow_step_runs WHERE workspace_id = ${w} AND flow_id = ${ref.flowId} AND state = 'sending') f) AS flow`);
    // At a cap the step waits until enough of the window's emails leave it (their time plus 24 hours), or a while when
    // the one to leave is still sending.
    for (const [cap, times, most] of [['perContact24h', held!.person, def.caps.perContact24h], ['perFlow24h', held!.flow, def.caps.perFlow24h]] as const) if (times.length >= most) {
      const edge = times[times.length - most];
      await move(tx, ref, { state: 'pending', decision: { cap }, due: edge === null || edge === undefined ? { ms: HOLD_MS } : { at: new Date(Number(edge) + DAY_MS), ms: SETTLE_FIRST_MS } });
      return 'held';
    }
    // The stored copy, as read back, is what every attempt sends: the request hash covers exactly it.
    const { rows: [intent] } = await tx.execute<{ started_at: string; decision: Stored }>(sql`UPDATE flow_step_runs
      SET state = 'sending', started_at = clock_timestamp(), decision = ${JSON.stringify(stored)}::jsonb WHERE workspace_id = ${w} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node}
      RETURNING ${iso('started_at')} AS started_at, decision`);
    return { ...ref, startedAt: intent!.started_at, request: intent!.decision.request, actorKeyId: intent!.decision.actorKeyId, postalAddress: intent!.decision.postalAddress };
  });
  noteEnding(ref, noted);
  return decided;
}

/**
 * Stage 2. Admits an intent, holding no transaction: the stored request, under the step's fixed key and the version's
 * authority. Answers what happened. Only while flowsSend, as the decision that issued the intent was, so no attempt ever
 * runs without the fence. Its actor is its own: what an attempt that failed noted there is dropped with it. A database
 * or network failure, or a module that failed to load, is thrown: it decides nothing, and the step is tried again as it is.
 */
export async function admitStep(runtime: Runtime, intent: Intent): Promise<Admission> {
  if (!flowsSend(runtime.config)) throw new Error('A flow email is admitted only while flows send.');
  const scope = stepScope(intent, intent.actorKeyId), actor: Actor = { workspaceId: intent.workspaceId, keyId: intent.actorKeyId, permissions: ['send'], domains: [] };
  try {
    const senderId = await resolveDomainSender(runtime, runtime.db, actor, intent.request.from);
    if (senderId) actor.senderId = senderId;
    const receipt = await admitEmails({ runtime, path: scope.path, key: scope.key }, actor, intent.request, undefined, false, undefined, { postalAddress: intent.postalAddress }) as SendReceipt;
    return { intent, actor, outcome: { emailId: receipt.id } };
  } catch (error) {
    if (error instanceof ApiError && !(error instanceof ModuleLoadError)) return { intent, actor, outcome: { error } };
    throw error;
  }
}

/**
 * Stage 3. Records an admission in its step (contact, flow, enrollment and step locked in that order: the flow too, since
 * the tally's foreign key locks its row), then wakes the dispatcher.
 * An admitted email is linked whatever happened since the attempt began: by the rule, its step is still sending (one
 * that left without it closed the key, and the send path refused this admission), or has it linked already (another
 * attempt's replay), or was erased with its contact (whose deletion counted it). Anything else is logged as an error.
 * A refusal applies only to a step still sending: wait, exit or fail (WAIT); while flows do not send, it waits.
 */
export async function linkStep(runtime: Runtime, { intent, actor, outcome }: Admission) {
  let noted: Ending | undefined;
  const linked = await runtime.db.transaction(async tx => {
    const w = intent.workspaceId;
    await tx.execute(sql`SELECT 1 FROM audience_contacts WHERE workspace_id = ${w} AND id = ${intent.contactId} FOR SHARE`);
    await tx.execute(sql`SELECT 1 FROM flows WHERE workspace_id = ${w} AND id = ${intent.flowId} FOR SHARE`);
    const { rows: [enrolled] } = await tx.execute(sql`SELECT 1 FROM flow_enrollments WHERE workspace_id = ${w} AND id = ${intent.enrollmentId} FOR UPDATE`);
    const { rows: [run] } = await tx.execute<{ state: string; email_id: string | null }>(sql`SELECT state, email_id FROM flow_step_runs
      WHERE workspace_id = ${w} AND enrollment_id = ${intent.enrollmentId} AND node = ${intent.node} FOR UPDATE`);
    if ('emailId' in outcome) {
      if (run?.state === 'sending') { await linkEmail(tx, intent, outcome.emailId); return true; }
      if (run?.email_id === outcome.emailId || (!run && !enrolled)) return false;
      log('error', { code: 'FLOW_STEP_EMAIL_UNLINKED', ...ids(intent), emailId: outcome.emailId, state: run?.state ?? null });
      return false;
    }
    if (run?.state !== 'sending') return false;
    const { error } = outcome, code = error.code;
    if (!flowsSend(runtime.config)) { await hold(tx, intent, code, { ms: FLOW_LIMITS.parkMs }); return false; }
    if (WAIT.has(code) || error.retryable) {
      // A reset time the send path gave is kept when it is a time; otherwise its Retry-After, or the default wait.
      const reset = error.resetAt !== undefined && Number.isFinite(Date.parse(error.resetAt)) ? error.resetAt : undefined;
      const wait = error.retryAfterSeconds !== undefined && Number.isFinite(error.retryAfterSeconds) && error.retryAfterSeconds > 0 ? error.retryAfterSeconds * 1000 : ['IDEMPOTENCY_IN_PROGRESS', 'IDEMPOTENCY_CLAIM_LOST', 'IDEMPOTENCY_OUTCOME_UNKNOWN'].includes(code) ? SOON_MS : HOLD_MS;
      await hold(tx, intent, code, reset ? { at: reset, ms: SETTLE_FIRST_MS } : { ms: wait });
      return false;
    }
    if (code === 'IDEMPOTENCY_CONFLICT') log('error', { code: 'FLOW_STEP_KEY_UNEXPECTED', ...ids(intent) });
    const reason = exitReason(error);
    const left = await leaveSending(tx, intent, reason ? { run: { state: 'cancelled', decision: { code, reason } }, ending: { state: 'exited', reason } }
      : { run: { state: 'rejected', decision: { code } }, ending: { state: 'failed', reason: code } });
    noted = left.ending;
    return false;
  });
  noteEnding(intent, noted);
  if (!linked) return;
  for (const [region, { count, priority }] of actor.dispatchTargets ?? []) {
    try { await runtime.dispatch?.(region, actor.dispatchAccount?.aws_account_id, count, actor.dispatchAccount?.kind, priority, actor.dispatchAccount?.maxSendRate); }
    catch { log('warn', { code: 'DISPATCH_WAKE_FAILED', workspaceId: intent.workspaceId, message: 'Flow mail is durable; the dispatcher polls and the scheduler pings it.' }); }
  }
}

/** One step, all three stages. A failure is logged with ids and the step tried again a minute later; it never stops the others. */
async function processStep(runtime: Runtime, ref: RunRef) {
  try {
    const decided = await decideStep(runtime, ref);
    if (decided && typeof decided === 'object') await linkStep(runtime, await admitStep(runtime, decided));
  } catch (error) {
    log('warn', { code: error instanceof ApiError ? error.code : 'FLOW_STEP_ERROR', ...ids(ref) });
    // One row, one statement: it holds no other lock, so it cannot deadlock. Whatever stage failed, the step is not due
    // again for a minute; one that ended meanwhile is not touched.
    await runtime.db.execute(sql`UPDATE flow_step_runs SET due_at = greatest(due_at, ${dueAt({ ms: ERROR_MS })})
      WHERE workspace_id = ${ref.workspaceId} AND enrollment_id = ${ref.enrollmentId} AND node = ${ref.node} AND state IN ('pending', 'sending', 'awaiting')`).catch(() => {});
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
      FROM flow_step_runs r WHERE r.workspace_id = ${w} AND r.state IN ('pending', 'sending', 'awaiting') AND r.due_at <= clock_timestamp() AND ${movable}
        AND NOT (r.enrollment_id || ' ' || r.node = ANY (ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(seen)}::jsonb)))) ORDER BY r.due_at LIMIT ${BATCH}`);
    if (!rows.length) break;
    for (const row of rows) {
      if (Date.now() >= deadline) break;
      seen.push(`${row.enrollment_id} ${row.node}`);
      await processStep(runtime, { workspaceId: w, enrollmentId: row.enrollment_id, node: row.node, contactId: row.contact_id, flowId: row.flow_id });
    }
  }
  const { rows: [next] } = await runtime.db.execute<{ at: number | null }>(sql`SELECT ${ms('min(r.due_at)')} AS at FROM flow_step_runs r WHERE r.workspace_id = ${w} AND r.state IN ('pending', 'sending', 'awaiting') AND ${movable}`);
  if (next?.at !== null && next?.at !== undefined) throw new JobDeferred(new Date(Math.max(next.at, Date.now() + 1000)).toISOString(), payload);
});
export const flowJobs: Record<string, JobHandler> = { [FLOW_TICK]: flowTick };
