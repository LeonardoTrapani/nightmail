import {ActionRetry,retryDelay} from '../rituals/retry.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { and, eq, sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import { ApiError, databaseCodeOf, databaseConflict, databaseUnavailable, logError, ModuleLoadError, transientDatabaseError } from './errors.js';
import { rowId } from './http.js';
import { log } from '../log.js';
import { countDatabaseError } from '../operator/health/counters.js';
import type { ClaimedWebhook, DbExecutor, JobBatchOutcome, JobHandler, Runtime } from './types.js';
import { jobs } from '../db/core.js';
import { resolveRegionRuntime } from '../ses/region-state.js';
import { failCampaign, failScheduledRelease } from './states.js';
import { flushScreenCalls } from '../screening/calls.js';
import { storageBinding, ingestInput,type IngestInput } from '../mailbox/ingest/input.js';
export const MAX_ATTEMPTS = 6;
export const WEBHOOK_ATTEMPTS = 10;
/** An inbound webhook delivery gets its first attempt plus the webhook's retries (9 by default, today's 10 attempts). */
export const mailboxWebhookAttempts = (hook?: Pick<ClaimedWebhook, 'retry_attempts'> | null) => 1 + (hook?.retry_attempts ?? WEBHOOK_ATTEMPTS - 1);
const LOAD_ERROR_THRESHOLD = 6;
export async function wakeWebhooks(runtime:Runtime,count:number) {
  if (count) try { await runtime.wake?.(count,'webhook'); } catch { log('warn',{code:'QUEUE_WAKE_FAILED',message:'Webhook jobs remain durable.'}); }
}
/** Manual webhook posts a caller asks for by hand (endpoint tests, redeliveries, retries) share one hourly budget per
 * workspace across sending and inbound webhooks, counted in queued copies. A refused charge throws inside the caller's
 * transaction, so the requeue and its jobs roll back with it. */
export const MANUAL_DELIVERY_BUDGET = 1000;
export async function chargeManualDelivery(tx: DbExecutor, workspaceId: string, units: number) {
  if (!units) return;
  const q = await tx.execute(sql`INSERT INTO mailbox_manual_delivery_budget AS b VALUES(${workspaceId},date_trunc('hour',now()),${units})
    ON CONFLICT(workspace_id) DO UPDATE SET hour=excluded.hour,used=CASE WHEN b.hour=excluded.hour THEN b.used ELSE 0 END+excluded.used
    WHERE (CASE WHEN b.hour=excluded.hour THEN b.used ELSE 0 END)+excluded.used<=${MANUAL_DELIVERY_BUDGET} RETURNING used`);
  if (!q.rowCount || units > MANUAL_DELIVERY_BUDGET) throw new ApiError(429, 'WEBHOOK_REDELIVERY_LIMIT', `At most ${MANUAL_DELIVERY_BUDGET.toLocaleString('en-US')} manual webhook posts per workspace per hour.`, undefined, true);
}
// Wake messages drain the installation, not a tenant. Reuse the existing singleton reservation on upgrade.
export const WAKE_SCHEDULE_KEY = 'default';

// Keep regional settings and clients invocation-local. Concurrent lanes for one owner share the lookup,
// but never mutate the Node runner's installation config or reuse a different owner's settings.
export function workspaceRuntimes(runtime: Runtime) {
  const runtimes = new Map<string, Promise<Runtime>>();
  return (workspaceId: string) => {
    let resolved = runtimes.get(workspaceId);
    if (!resolved) {
      resolved = resolveRegionRuntime({ ...runtime, config: { ...runtime.config, workspaceId } }, { workspaceId }).catch(error => { runtimes.delete(workspaceId); throw error; });
      runtimes.set(workspaceId, resolved);
    }
    return resolved;
  };
}

// Counts enqueue() calls made while serving one request, so the response path wakes the queue only for new work.
const enqueued = new AsyncLocalStorage<{ count: number }>();
export async function countEnqueued(work: () => Promise<void>) {
  const scope = { count: 0 };
  await enqueued.run(scope, work);
  return scope.count;
}
export function noteEnqueued(count: number) {
  if (count <= 0) return;
  const scope = enqueued.getStore();
  if (scope) scope.count += count;
}
export async function enqueue(db: DbExecutor, input: { type: string; workspaceId: string; payload: Record<string, unknown>; availableAt?: string }) {
  const jobId = rowId('job');
  await db.insert(jobs).values({ id: jobId, ...input });
  noteEnqueued(1);
  return jobId;
}
// Thrown by a handler that is polling (not failing): the runner returns the same row to pending at
// availableAt without consuming an attempt, instead of inserting a new job row per poll. A polling
// turn starts a fresh attempt count; `keepAttempts` (a delivery waiting for its rate window or a
// tripped transport) returns only this claim's attempt, so earlier failed attempts still count.
export class JobDeferred extends Error {
  constructor(readonly availableAt: string, readonly payload?: Record<string, unknown>, readonly keepAttempts = false) { super('Job deferred.'); }
}

// A transient database failure or conflict passes through: processJobs settles it as DATABASE_UNAVAILABLE with its
// SQLSTATE, as for any job. Anything else is retried too, its cause kept so that the job's log line says what failed.
export const retryDatabaseFailures = (handler: JobHandler): JobHandler => async (runtime, payload, job) => {
  try { await handler(runtime, payload, job); } catch (error) {
    if (error instanceof ApiError || error instanceof JobDeferred || transientDatabaseError(error) || databaseConflict(error)) throw error;
    throw Object.assign(new ApiError(503, 'OPERATION_TEMPORARILY_UNAVAILABLE', 'The background operation could not complete; it will be retried.', undefined, true), { cause: error });
  }
};

// Postgres is the durable queue. CF Queue messages only wake it; cron/polling recovers missed wakeups.
export function jobConcurrency(value: unknown, maximum = 8) {
  const number = Number(value);
  return Number.isInteger(number) && number >= 1 ? Math.min(number, maximum) : 2;
}
// Input comes only from the actual claimed rows, never a caller-supplied endpoint. Hold the
// endpoint lock until paused deliveries are parked, so a concurrent resume sees and requeues them.
// An endpoint test goes to a paused endpoint, except one held with its approval (reconfirm): that one parks everything.
// `owned`: the endpoint is tied to an approval, so its delivery first checks that the approval is active.
export const webhookClaimCtes = sql`hook_inputs AS MATERIALIZED (
  SELECT j.id AS job_id,d.workspace_id,d.id AS delivery_id,d.generation,d.webhook_id,d.event_id,d.payload,d.synthetic,w.url,w.encrypted_secret,w.encrypted_headers,w.paused,w.reconfirm,
    EXISTS(SELECT FROM mail_grant_objects g WHERE g.workspace_id=d.workspace_id AND g.kind='webhook' AND g.resource=d.webhook_id) AS owned
  FROM claimed j JOIN operation_deliveries d ON d.workspace_id=j.workspace_id AND d.id=j.payload->>'deliveryId'
    AND to_jsonb(d.generation)=j.payload->'generation' AND d.status<>'delivered'
  LEFT JOIN LATERAL (SELECT url,encrypted_secret,encrypted_headers,paused,reconfirm FROM operation_webhooks WHERE workspace_id=d.workspace_id AND id=d.webhook_id FOR SHARE) w ON true
  WHERE j.type='operation.webhook'
), parked AS (UPDATE operation_deliveries d SET status=CASE WHEN h.url IS NULL THEN 'failed' ELSE 'paused' END,
  last_error=CASE WHEN h.url IS NULL THEN 'ENDPOINT_DELETED' ELSE 'ENDPOINT_PAUSED' END,updated_at=now()
  FROM hook_inputs h WHERE d.id=h.delivery_id AND d.workspace_id=h.workspace_id AND d.generation=h.generation AND (h.url IS NULL OR h.reconfirm OR (h.paused AND NOT h.synthetic)))`;
const hookJoin = sql`LEFT JOIN hook_inputs h ON h.job_id=j.id AND h.url IS NOT NULL AND NOT h.reconfirm AND (NOT h.paused OR h.synthetic)`;
export const inboundHookClaim=sql`inbound_hooks AS MATERIALIZED (SELECT j.id AS job_id,d.id AS delivery_id,d.generation,d.routed,d.webhook_id,d.payload,d.payload->>'id' AS event_id,d.format,w.type,w.name,w.include,w.retry_attempts,w.timeout_seconds,w.url,w.encrypted_secret,w.encrypted_headers,
  CASE WHEN w.paused THEN 'ENDPOINT_PAUSED' WHEN d.payload->>'type'='message.junk' AND w.junk<>'include' THEN 'SUBSCRIPTION_CHANGED' WHEN NOT d.routed AND NOT((w.event_types ? (d.payload->>'type') OR (d.payload->>'type'='message.junk' AND w.event_types ? 'message.received')) AND (w.mailbox_ids IS NULL OR (d.payload->>'type'<>'message.stored' AND w.mailbox_ids ? (d.payload->>'addressId')))) THEN 'SUBSCRIPTION_CHANGED' END AS blocked
  FROM claimed j JOIN mailbox_webhook_deliveries d ON j.type='mailbox.webhook' AND d.workspace_id=j.workspace_id AND d.id=j.payload->>'deliveryId' AND d.status='pending' AND d.generation=coalesce((j.payload->>'generation')::int,0)
  JOIN LATERAL (SELECT h.type,h.url,h.encrypted_secret,h.encrypted_headers,h.paused,h.event_types,h.mailbox_ids,h.name,h.include,h.retry_attempts,h.timeout_seconds,h.junk FROM mailbox_webhooks h WHERE h.workspace_id=d.workspace_id AND h.id=d.webhook_id FOR SHARE) w ON true),
  inbound_parked AS (UPDATE mailbox_webhook_deliveries d SET status=CASE WHEN h.blocked='ENDPOINT_PAUSED' THEN 'paused' ELSE 'failed' END,last_error=h.blocked,updated_at=now() FROM inbound_hooks h WHERE h.blocked IS NOT NULL AND d.id=h.delivery_id AND d.generation=h.generation AND d.status='pending')`;
export const claimedWithWebhooks = sql`SELECT j.*,to_jsonb(h) AS webhook FROM claimed j ${hookJoin}`;
// Reserve before awaiting the claim, so overlapping drains in one isolate stay within PARSE_LIMIT (6 MiB / 128 KiB floor).
const ingestSlots=36;
let ingestReserved=0;
let hookCursor='';
export type JobHandlerResolver = Record<string, JobHandler> | ((type: string) => Promise<JobHandler | undefined> | JobHandler | undefined);
export type JobPool = 'all' | 'work' | 'webhooks' | 'ingest' | 'abuseSample' | 'customerWork';
const classes = (pool: JobPool) => pool === 'abuseSample' ? ['abuse_sample'] : pool === 'ingest' ? [] : pool === 'webhooks' ? ['hook'] : ['feedback','campaign','other','publish', ...(pool==='customerWork' ? [] : ['abuse']), ...(pool === 'all' ? ['hook'] : [])];
const jobDue = sql`CASE WHEN j.status='running' THEN j.lease_until ELSE j.available_at END`;
// A fenced delivery (routed or a rule action) counts the attempts that passed its fence. If
// its last claim never got there (the runner was lost before anything left), one more claim is
// allowed instead of dead-lettering mail that was never sent.
const exhaustedLeaseSql = sql`j.attempts >= CASE WHEN j.type='mailbox.webhook' THEN coalesce((j.payload->>'maxAttempts')::int,${WEBHOOK_ATTEMPTS}::int) WHEN j.type='operation.webhook' THEN ${WEBHOOK_ATTEMPTS}::int ELSE ${MAX_ATTEMPTS}::int END AND j.last_error IS DISTINCT FROM 'JOB_FINALIZATION_FAILED'
  AND NOT (j.type='mailbox.webhook' AND coalesce((j.payload->>'fenced')::boolean,false) AND j.attempts<=coalesce((j.payload->>'maxAttempts')::int,${WEBHOOK_ATTEMPTS}::int)
    AND NOT EXISTS(SELECT FROM mail_action_attempts a WHERE a.workspace_id=j.workspace_id AND a.delivery_id=j.payload->>'deliveryId' AND a.attempts>=j.attempts))`;
// Retire expired leases that spent their attempts, settling any parent campaign, scheduled email, or webhook delivery
// in one statement. Kept out of the hot claim statement so 0-expired claims never run UPDATE sending_emails (7 statement triggers).
async function reapExhaustedJobs(runtime: Runtime, pool: JobPool) {
  await runtime.db.execute(sql`WITH exhausted AS (
      SELECT j.id,j.workspace_id,CASE WHEN starts_with(j.type,'campaign.') THEN j.payload->>'campaignId' END AS campaign_id,CASE WHEN j.type='sending.release' THEN j.payload->>'emailId' END AS email_id
      FROM jobs j WHERE j.status='running' AND j.lease_until < now() AND ${exhaustedLeaseSql} ${pool==='ingest'?sql`AND j.type='mailbox.ingest'`:sql``} ORDER BY j.lease_until,j.id LIMIT 100 FOR UPDATE SKIP LOCKED
    ), parents AS MATERIALIZED (
      SELECT c.workspace_id,c.id FROM sending_campaigns c WHERE (c.workspace_id,c.id) IN (SELECT workspace_id,campaign_id FROM exhausted)
      ORDER BY c.id FOR NO KEY UPDATE SKIP LOCKED
    ), releases AS MATERIALIZED (
      -- A scheduled email's release that ran out of leases ends with its email (failScheduledRelease), locked like a
      -- campaign: one busy in a cancel, reschedule or release under way is left for the next claim.
      SELECT e.workspace_id,e.id FROM sending_emails e WHERE (e.workspace_id,e.id) IN (SELECT workspace_id,email_id FROM exhausted)
      ORDER BY e.id FOR NO KEY UPDATE SKIP LOCKED
    ), failed AS (UPDATE jobs j SET status='failed',last_error='JOB_LEASE_EXHAUSTED',lease_until=NULL,available_at=now() /* when it failed, as above */ FROM exhausted x WHERE j.id=x.id AND
      (x.campaign_id IS NULL OR EXISTS(SELECT FROM parents p WHERE (p.workspace_id,p.id)=(x.workspace_id,x.campaign_id)) OR NOT EXISTS(SELECT FROM sending_campaigns c WHERE (c.workspace_id,c.id)=(x.workspace_id,x.campaign_id)))
      AND (x.email_id IS NULL OR EXISTS(SELECT FROM releases r WHERE (r.workspace_id,r.id)=(x.workspace_id,x.email_id)) OR NOT EXISTS(SELECT FROM sending_emails e WHERE (e.workspace_id,e.id)=(x.workspace_id,x.email_id)))
      RETURNING j.workspace_id,j.type,j.payload,x.campaign_id,x.email_id), ${failScheduledRelease(sql`SELECT workspace_id,email_id AS id FROM failed WHERE email_id IS NOT NULL`)}, campaigns_failed AS (${failCampaign(sql`(workspace_id,id) IN (SELECT workspace_id,campaign_id FROM failed WHERE campaign_id IS NOT NULL)`,{code:'JOB_LEASE_EXHAUSTED',message:'The campaign worker exhausted its leases.'})}),
    deliveries_failed AS (UPDATE operation_deliveries d SET status='failed',last_error='JOB_LEASE_EXHAUSTED',updated_at=now() FROM failed f
      WHERE f.type='operation.webhook' AND d.workspace_id=f.workspace_id AND d.id=f.payload->>'deliveryId' AND to_jsonb(d.generation)=f.payload->'generation' AND d.status='pending'), mailbox_failed AS (
      UPDATE mailbox_webhook_deliveries d SET status='failed',last_error='JOB_LEASE_EXHAUSTED',updated_at=now() FROM failed f WHERE f.type='mailbox.webhook' AND d.id=f.payload->>'deliveryId' AND d.workspace_id=f.workspace_id AND d.status='pending' AND d.generation=coalesce((f.payload->>'generation')::int,0))
    SELECT 1`);
}
export async function processJobs(runtime: Runtime, handlers: JobHandlerResolver, limit = 1, concurrency = 1, maxDurationMs = 20000, pool: JobPool = 'all') {
  const started = Date.now(); let processed = 0, claims = 0, claimRequests = 0, activeJobs = 0, peakActiveJobs = 0;
  const effectiveConcurrency = jobConcurrency(concurrency);
  const hooks = pool === 'all' || pool === 'webhooks';
  const laneJobs = Array<number>(effectiveConcurrency).fill(0);
  const freeLanes = new Set(laneJobs.map((_, index) => index));
  const active = new Set<Promise<void>>();
  const failures: unknown[] = [];
  let activeFeedback = 0;
  let drainIngest = 0; // mailbox.ingest jobs this drain is running
  // Hold each class preference for four claims so it cannot line up with alternating feedback reservations.
  const rotation = Math.floor(Math.random() * 8);
  const budgetMs = Math.min(20000, Math.max(1, maxDurationMs));
  const maximumClaims = Math.min(Math.max(1, limit), 100);
  const regionalRuntime = workspaceRuntimes(runtime);
  type Claimed = { id: string; workspace_id: string; type: string; payload: Record<string, unknown>; attempts: number; lease_fence: string; webhook: ClaimedWebhook | null;ingest:IngestInput|null;delete_binding:import('../ses/byo/credentials.js').ReadyConnection|null };
  const jobFence = (job: Claimed) => and(eq(jobs.id, job.id), eq(jobs.attempts, job.attempts), eq(jobs.status, 'running'), sql`${jobs.leaseUntil}=${job.lease_fence}::timestamptz`, typeof job.payload.run === 'string' ? sql`${jobs.payload}->>'run' = ${job.payload.run}` : undefined);
  const stripLoadFailures = (payload: Record<string, unknown>) => '_loadFailures' in payload ? (() => { const { _loadFailures: _, ...rest } = payload; return rest; })() : payload;
  const complete = (job: Claimed, payload: Record<string, unknown>) => runtime.db.update(jobs).set({ status: 'completed', leaseUntil: null, lastError: null, ...(payload !== job.payload ? { payload } : {}) }).where(jobFence(job));
  // A handler's records (recordWithSettlement) commit only with its job's lease-fenced settlement, as CTEs that see it (settled).
  const withRecords = (update: SQLWrapper, records: SQL | undefined) => records ? sql`WITH settled AS (${update.getSQL()} RETURNING id), ${records} SELECT 1` : update.getSQL();
  const writeJob = async (job: Claimed, started: number, statement: SQL) => {
    if (job.type.startsWith('abuse.stage.')) return (await import('../operator/abuse/monitor.js')).settleStage(runtime,job.type,started,statement);
    return runtime.db.execute(statement);
  };
  const settleError = async (job: Claimed, handlerPayload: Record<string, unknown>, error: unknown, settle: (update: SQLWrapper) => Promise<unknown>, claimMs: number, claimBatchSize: number, jobStarted: number) => {
    const fence = jobFence(job);
    const context = { event: 'job', jobId: job.id, operation: job.type, attempt: job.attempts, workspaceId: job.workspace_id, requestId: typeof job.payload.requestId === 'string' ? job.payload.requestId : undefined };
    if (error instanceof ModuleLoadError) {
      const priorLoadFailures = typeof job.payload._loadFailures === 'number' && Number.isInteger(job.payload._loadFailures) && job.payload._loadFailures >= 0 ? job.payload._loadFailures : 0;
      const loadFailures = priorLoadFailures + 1;
      const refundedAttempts = Math.max(0, job.attempts - 1);
      const delay = retryDelay(loadFailures, { capMs: 15 * 60_000 });
      const nextPayload = { ...handlerPayload, _loadFailures: loadFailures };
      await writeJob(job,jobStarted,runtime.db.update(jobs).set({ status: 'pending', attempts: refundedAttempts, leaseUntil: null, lastError: error.code, availableAt: new Date(Date.now() + delay).toISOString(), payload: nextPayload }).where(fence).getSQL());
      log(loadFailures >= LOAD_ERROR_THRESHOLD ? 'error' : 'warn', { ...context, jobType: job.type, attempt: refundedAttempts, loadFailures, code: error.code, retryable: true, claimMs, claimBatchSize, jobMs: Date.now() - jobStarted });
      return;
    }
    if (error instanceof JobDeferred) {
      // A successful polling turn breaks a streak of failures/evictions.
      const nextPayload = error.payload ?? (handlerPayload !== job.payload ? handlerPayload : undefined);
      await writeJob(job,jobStarted,runtime.db.update(jobs).set({ status: 'pending', attempts: error.keepAttempts ? Math.max(0, job.attempts - 1) : 0, leaseUntil: null, lastError: null, availableAt: error.availableAt, ...(nextPayload ? { payload: job.type==='abuse.stage.clusters' ? sql`${JSON.stringify(nextPayload)}::jsonb || jsonb_build_object('revision',coalesce((payload->>'revision')::bigint,0))` : nextPayload } : {}) }).where(fence).getSQL());
      log('info', { ...context, code: 'JOB_DEFERRED', availableAt: error.availableAt, claimMs, claimBatchSize, jobMs: Date.now() - jobStarted });
      return;
    }
    // A transient database failure (a refused or dropped connection, a read-only or full database, a statement cancelled
    // at its time or lock limit) retries like any retryable failure instead of failing the job for good: one transient
    // refusal used to strand a campaign in preparing.
    // So does a deadlock or serialization victim, which used to fail any handler not wrapped in retryDatabaseFailures.
    const failure = transientDatabaseError(error) || databaseConflict(error) ? databaseUnavailable(true) : error;
    countDatabaseError(databaseCodeOf(error)); // For the health tick: a job's timeout or deadlock counts like a request's.
    const code = failure instanceof ApiError ? failure.code : 'JOB_INTERNAL_ERROR';
    // Domain failure-state persistence must eventually commit; stopping at the
    // ordinary attempt ceiling would strand a campaign in pending forever.
    const hook=job.type==='operation.webhook' || job.type==='mailbox.webhook';
    const retry = failure instanceof ApiError && failure.retryable && (job.attempts < (job.type==='mailbox.webhook'?mailboxWebhookAttempts(job.webhook):hook?WEBHOOK_ATTEMPTS:MAX_ATTEMPTS) || failure.code === 'JOB_FINALIZATION_FAILED');
    const delay=retryDelay(job.attempts,{capMs:error instanceof ActionRetry || hook ? 12*3600000 : 3600000,afterMs:error instanceof ActionRetry?error.afterMs:0});
    // A job that fails for good is never due again: its available_at is when it failed, which the health tick counts
    // within the hour (src/operator/health/routes.ts jobs-failed), where a retry's is when it is next due.
    await settle(runtime.db.update(jobs).set({ status: retry ? 'pending' : 'failed', leaseUntil: null, lastError: code, availableAt: new Date(Date.now() + (retry ? delay : 0)).toISOString(), ...(job.type==='mailbox.webhook' && job.webhook?{payload:{...handlerPayload,maxAttempts:mailboxWebhookAttempts(job.webhook)}}:handlerPayload!==job.payload?{payload:handlerPayload}:{}) }).where(fence));
    // A retried failure's own cause (retryDatabaseFailures) is what the line describes: its type, SQLSTATE and frames.
    const cause = error instanceof ApiError && error.cause instanceof Error && !(error.cause instanceof ApiError) ? error.cause : error;
    logError(cause, { ...context, code, retryable: retry, claimMs, claimBatchSize, jobMs: Date.now() - jobStarted });
  };
  const handle = async (job: Claimed, index: number, claimMs: number, claimBatchSize: number) => {
    const jobStarted = Date.now();
    processed++; laneJobs[index]!++;
    peakActiveJobs = Math.max(peakActiveJobs, ++activeJobs);
    // A job row that is requeued under the same id (campaign runs) carries a fresh payload.run token; fencing on it keeps
    // a worker that still holds the retired run from completing or requeueing the row the new run now owns.
    const fence = jobFence(job);
    const context = { event: 'job', jobId: job.id, operation: job.type, attempt: job.attempts, workspaceId: job.workspace_id, requestId: typeof job.payload.requestId === 'string' ? job.payload.requestId : undefined };
    let records: SQL | undefined, settling = false;
    const settle = (update: SQLWrapper) => {
      settling = true;
      return writeJob(job,jobStarted,withRecords(update,records));
    };
    const handlerPayload = stripLoadFailures(job.payload);
    try {
      let handler: JobHandler | undefined;
      try { handler = typeof handlers === 'function' ? await handlers(job.type) : handlers[job.type]; }
      catch (error) { throw error instanceof ModuleLoadError ? error : new ModuleLoadError(error); }
      if (!handler) throw new ApiError(500, 'JOB_HANDLER_MISSING', 'No handler is registered for this job type.');
      const ownerRuntime = job.type.startsWith('campaign.') || job.type.startsWith('ses.') || job.type === 'mailbox.reconcile' || job.type === 'operation.ses'
        ? await regionalRuntime(job.workspace_id) : { ...runtime, config: { ...runtime.config, workspaceId: job.workspace_id } };
      await handler(ownerRuntime, handlerPayload, { id: job.id, attempts: job.attempts, workspaceId: job.workspace_id, startedAt: jobStarted, leaseFence: job.lease_fence,
        webhook: job.webhook,ingest:job.ingest,deleteBinding:job.delete_binding, recordWithSettlement: ctes => { records = ctes; } });
      await settle(complete(job, handlerPayload));
      log('info', { ...context, code: 'JOB_COMPLETED', claimMs, claimBatchSize, jobMs: Date.now() - jobStarted });
    } catch (error) {
      if (settling) throw error; // Outcome and job settle atomically. Let the durable lease recover a failed commit.
      await settleError(job, handlerPayload, error, settle, claimMs, claimBatchSize, jobStarted);
    } finally {
      activeJobs--;
    }
  };
  const handleBatch = async (group: Claimed[], indices: number[], handler: NonNullable<JobHandler['batch']>, claimMs: number, claimBatchSize: number) => {
    const batchStarted = Date.now();
    for (const idx of indices) { processed++; laneJobs[idx]!++; activeJobs++; }
    peakActiveJobs = Math.max(peakActiveJobs, activeJobs);
    const ownerRuntime = { ...runtime, config: { ...runtime.config, workspaceId: group[0]!.workspace_id } };
    const payloads = group.map(j => stripLoadFailures(j.payload));
    const records = new Map<string, SQL>();
    const settle = (job: Claimed) => (update: SQLWrapper) => runtime.db.execute(withRecords(update, records.get(job.id)));
    // Each settlement is its own statement: one that fails leaves only its own jobs to the durable lease, never
    // settles its siblings as failed, and is rethrown once the rest have settled (as handle rethrows its own).
    let settleFailed = false, settleFailure: unknown;
    const settling = async (work: () => Promise<unknown>) => {
      try { await work(); } catch (error) { if (!settleFailed) { settleFailed = true; settleFailure = error; } }
    };
    try {
      let outcomes: JobBatchOutcome[];
      try {
        outcomes = await handler(ownerRuntime, group.map((j, i) => ({
          payload: payloads[i]!,
          job: { id: j.id, attempts: j.attempts, workspaceId: j.workspace_id, leaseFence: j.lease_fence, webhook: j.webhook, ingest: j.ingest, deleteBinding: j.delete_binding, recordWithSettlement: ctes => { records.set(j.id, ctes); } },
        })));
      } catch (error) {
        // The handler failed: no records commit with these.
        for (let i = 0; i < group.length; i++) {
          await settling(() => settleError(group[i]!, payloads[i]!, error, u => runtime.db.execute(u.getSQL()), claimMs, claimBatchSize, batchStarted));
        }
        return;
      }
      const byId = new Map(outcomes.map(o => [o.id, o]));
      const done: Claimed[] = [];
      const failedItems: { job: Claimed; payload: Record<string, unknown>; error: unknown }[] = [];
      for (let i = 0; i < group.length; i++) {
        const job = group[i]!, outcome = byId.get(job.id);
        if (outcome?.error !== undefined) failedItems.push({ job, payload: payloads[i]!, error: outcome.error });
        else done.push(job);
      }
      // Jobs whose handler recorded nothing complete in one statement; the rest each with their records.
      const plain = done.filter(j => !records.has(j.id)), completed = new Set<Claimed>();
      if (plain.length) await settling(async () => {
        const ids = plain.map(j => j.id), attempts = plain.map(j => j.attempts), fences = plain.map(j => j.lease_fence);
        const stripped = plain.map(j => stripLoadFailures(j.payload) !== j.payload ? JSON.stringify(stripLoadFailures(j.payload)) : null);
        await runtime.db.execute(sql`UPDATE jobs j SET status='completed',lease_until=NULL,last_error=NULL,payload=coalesce(v.payload::jsonb,j.payload)
          FROM unnest(${sql.param(ids)}::text[],${sql.param(attempts)}::int[],${sql.param(fences)}::timestamptz[],${sql.param(stripped)}::text[]) AS v(id,attempts,lease_fence,payload)
          WHERE j.id=v.id AND j.attempts=v.attempts AND j.status='running' AND j.lease_until=v.lease_fence`);
        for (const job of plain) completed.add(job);
      });
      for (const job of done) if (records.has(job.id)) await settling(async () => { await settle(job)(complete(job, stripLoadFailures(job.payload))); completed.add(job); });
      const jobMs = Date.now() - batchStarted;
      for (const job of completed) {
        log('info', { event: 'job', jobId: job.id, operation: job.type, attempt: job.attempts, workspaceId: job.workspace_id, code: 'JOB_COMPLETED', claimMs, claimBatchSize, jobMs, batchSize: done.length });
      }
      for (const item of failedItems) {
        await settling(() => settleError(item.job, item.payload, item.error, settle(item.job), claimMs, claimBatchSize, batchStarted));
      }
    } finally {
      activeJobs -= group.length;
    }
    if (settleFailed) throw settleFailure;
  };
  try {
    while (!failures.length && claims < maximumClaims && Date.now() - started < budgetMs) {
      if (!freeLanes.size) {
        await Promise.race(active);
        continue;
      }
      const claimBatchSize = Math.min(freeLanes.size, maximumClaims - claims);
      const activeAtClaim = active.size;
      const claimStarted = Date.now();
      // The claim already charged the attempt before the isolate died. Detect exhausted leases via
      // the partial jobs_expired_page index and reap them in a separate statement only when present,
      // keeping the 8 write/lock CTEs (and 7 sending_emails statement triggers) off the hot claim path.
      const exhausted = exhaustedLeaseSql;
      const due = sql`((j.status='pending' AND j.available_at <= now()) OR (j.status='running' AND j.lease_until < now() AND NOT (${exhausted})))`;
      // Inbound never takes a drain's last lane (when concurrency >= 3), so campaign/other/publish/hook work always has a lane.
      const slots=pool==='webhooks'||pool==='abuseSample'?0:Math.max(0,Math.min(claimBatchSize,ingestSlots-ingestReserved,(effectiveConcurrency>2?effectiveConcurrency-1:effectiveConcurrency)-drainIngest));
      const feedbackSlots=pool!=='webhooks' && pool!=='ingest' && pool!=='abuseSample' && effectiveConcurrency > 1 && activeFeedback === 0 ? 1 : 0;
      // Only the head of each class enters the preference sort. The expression matches
      // jobs_ready_page, even for an expired running lease (no OR/BitmapOr + wide sort).
      // Seek over distinct queued hook owners (not over their backlog). Each gets
      // one slot before anyone gets two; a single tenant can borrow idle slots.
      const hookOwners=sql`public.job_class(type)='hook' AND status IN ('pending','running')`;
      // Bound owner probes even if every job belongs to a different owner in
      // backoff. Include the due-index head so a cold cursor never reports
      // idle while work exists beyond this fair page.
      const hookPage=!hooks?sql``:sql`owners(wid,step) AS (
        (SELECT workspace_id,1 FROM jobs WHERE ${hookOwners} AND workspace_id>${hookCursor} ORDER BY workspace_id LIMIT 1) UNION ALL
        SELECT h.workspace_id,step+1 FROM owners CROSS JOIN LATERAL (SELECT workspace_id FROM jobs WHERE ${hookOwners} AND workspace_id>wid ORDER BY workspace_id LIMIT 1) h WHERE step<${4*claimBatchSize}
      ),`;
      const head = (kind:string, n:number) => kind==='hook' ? sql`WITH probe AS (SELECT wid FROM owners UNION
        (SELECT j.workspace_id FROM jobs j WHERE ${hookOwners} AND ${jobDue}<=now() AND (j.status='pending' OR NOT (${exhausted})) ORDER BY ${jobDue},j.id LIMIT 1)),
        picks AS (SELECT h.*,t.served_at,row_number() OVER(PARTITION BY wid ORDER BY h.due,h.id) AS slot FROM probe
        LEFT JOIN webhook_turns t ON t.workspace_id=wid CROSS JOIN LATERAL (SELECT j.id,${jobDue} AS due FROM jobs j WHERE ${hookOwners}
          AND j.workspace_id=wid AND ${jobDue}<=now() AND (j.status='pending' OR NOT (${exhausted})) ORDER BY ${jobDue},j.id LIMIT ${n}) h)
      SELECT j.id,j.type,j.available_at FROM picks p JOIN jobs j USING(id) WHERE ${due}
        ORDER BY p.slot,p.served_at NULLS FIRST,p.due,p.id LIMIT ${n} FOR UPDATE OF j SKIP LOCKED` : sql`SELECT j.id,j.type,j.available_at FROM jobs j
        WHERE public.job_class(j.type)=${kind} AND j.status IN ('pending','running') AND ${jobDue}<=now()
        AND (j.status='pending' OR NOT (${exhausted})) ORDER BY ${jobDue},j.id LIMIT ${n} FOR UPDATE SKIP LOCKED`;
      ingestReserved+=slots;
      type ClaimedRow = Claimed & { hook_cursor?: string | null; has_expired?: boolean };
      type SentinelRow = { id: null; workspace_id: null; type: null; payload: null; attempts: null; lease_fence: null; hook_cursor: null; webhook: null; ingest: null; delete_binding: null; has_expired: true };
      let rawClaimed:{rows:(ClaimedRow | SentinelRow)[]}|undefined;
      try { rawClaimed = await runtime.db.execute<ClaimedRow | SentinelRow>(sql`WITH RECURSIVE ${hookPage} exhausted AS (
        SELECT EXISTS (
          SELECT 1 FROM jobs j WHERE j.status='running' AND j.lease_until < now() AND ${exhausted} ${pool==='ingest'?sql`AND j.type='mailbox.ingest'`:sql``}
        ) AS has_any
      ), feedback AS (
        ${feedbackSlots ? sql`SELECT id FROM (${head('feedback', 1)}) f` : sql`SELECT NULL::text AS id WHERE false`}
      ), ${slots > 0 ? sql`ingest_head AS MATERIALIZED (
        SELECT t.workspace_id FROM mail_ingest_turns t WHERE t.active>0 AND EXISTS(
          SELECT FROM jobs j WHERE j.workspace_id=t.workspace_id AND j.type='mailbox.ingest' AND j.status IN ('pending','running') AND ${jobDue}<=now() AND (j.status='pending' OR NOT (${exhausted})))
        ORDER BY t.served_at,t.workspace_id LIMIT (SELECT least(${slots}::int,${claimBatchSize}-count(*)) FROM feedback) FOR UPDATE OF t SKIP LOCKED
      ), ingest_first AS MATERIALIZED (
        SELECT h.id FROM ingest_head t CROSS JOIN LATERAL (SELECT j.id FROM jobs j WHERE j.workspace_id=t.workspace_id AND j.type='mailbox.ingest' AND j.status IN ('pending','running') AND ${jobDue}<=now() AND (j.status='pending' OR NOT (${exhausted})) ORDER BY ${jobDue},j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED) h
      ),` : sql``} regular AS MATERIALIZED (
        SELECT j.id FROM (${pool==='ingest'?sql`SELECT NULL::text AS id,NULL::text AS type,NULL::timestamptz AS available_at WHERE false`:sql.join(classes(pool).map(kind=>sql`SELECT * FROM (${head(kind,claimBatchSize)}) page`),sql` UNION ALL `)}) j
        WHERE NOT EXISTS (SELECT 1 FROM feedback f WHERE f.id = j.id)
        ORDER BY starts_with(j.type,'abuse.stage.'), CASE WHEN j.type IN ('operation.ses','operation.simulatedFeedback','operation.simulatedFeedbackRecovery','operation.publish','operation.publishBatch') THEN 1 ELSE 0 END,
          CASE WHEN ${Math.floor((rotation + claimRequests) / 4) % 2}::int = CASE WHEN starts_with(j.type, 'campaign.') THEN 1 ELSE 0 END THEN 0 ELSE 1 END,
          CASE WHEN starts_with(j.type, 'campaign.') THEN 1 WHEN j.type IN ('operation.ses','operation.simulatedFeedback','operation.simulatedFeedbackRecovery') THEN 2 WHEN j.type IN ('operation.publish','operation.publishBatch') THEN 3 ELSE 4 END,
          j.available_at, j.id LIMIT (${claimBatchSize} - (SELECT count(*) FROM feedback)${slots > 0 ? sql` - (SELECT count(*) FROM ingest_first)` : sql``})
      ), ${slots > 0 ? sql`ingest_overflow_ws AS MATERIALIZED (
        -- When no regular work is due and slots remain, let busy workspaces borrow idle ingest slots
        -- round-robin without locking mail_ingest_turns (so sibling consumers never exit empty).
        SELECT t.workspace_id, t.served_at FROM mail_ingest_turns t
        WHERE t.active>0 AND ${slots} > (SELECT count(*) FROM ingest_first)
          AND (${claimBatchSize} - (SELECT count(*) FROM feedback) - (SELECT count(*) FROM ingest_first) - (SELECT count(*) FROM regular)) > 0
          AND NOT EXISTS (SELECT 1 FROM regular)
          AND EXISTS(SELECT FROM jobs j WHERE j.workspace_id=t.workspace_id AND j.type='mailbox.ingest' AND j.status IN ('pending','running') AND ${jobDue}<=now() AND (j.status='pending' OR NOT (${exhausted})))
        ORDER BY t.served_at, t.workspace_id LIMIT ${slots}
      ), ingest_overflow_picks AS (
        SELECT h.id, t.served_at, h.due, row_number() OVER (PARTITION BY t.workspace_id ORDER BY h.due, h.id) AS slot
        FROM ingest_overflow_ws t CROSS JOIN LATERAL (
          SELECT j.id, ${jobDue} AS due FROM jobs j
          WHERE j.workspace_id=t.workspace_id AND j.type='mailbox.ingest' AND j.status IN ('pending','running')
            AND ${jobDue}<=now() AND (j.status='pending' OR NOT (${exhausted}))
            AND NOT EXISTS (SELECT 1 FROM ingest_first f WHERE f.id = j.id)
          ORDER BY ${jobDue}, j.id LIMIT ${slots}
        ) h
      ), ingest_overflow AS (
        SELECT j.id FROM ingest_overflow_picks p JOIN jobs j USING(id) WHERE ${due}
        ORDER BY p.slot, p.served_at, p.due, p.id
        LIMIT greatest(0, least(${slots}::int - (SELECT count(*)::int FROM ingest_first), ${claimBatchSize}::int - (SELECT count(*)::int FROM feedback) - (SELECT count(*)::int FROM ingest_first) - (SELECT count(*)::int FROM regular)))
        FOR UPDATE OF j SKIP LOCKED
      ), ingest AS (
        SELECT id FROM ingest_first UNION ALL SELECT id FROM ingest_overflow
      ),` : sql``} due AS (
        SELECT id FROM feedback ${slots > 0 ? sql`UNION ALL SELECT id FROM ingest` : sql``} UNION ALL SELECT id FROM regular
      ), claimed AS (UPDATE jobs SET status = 'running', attempts = jobs.attempts + 1, lease_until = clock_timestamp() + interval '3 minutes',
          -- An attempt whose runner is lost settles nothing. Record the endpoint's attempt budget (and
          -- whether the delivery is fenced) at its first claim, so the lease expiry after its last
          -- attempt dead-letters it.
          payload = ${hooks ? sql`CASE WHEN jobs.type='mailbox.webhook' AND NOT jobs.payload ? 'maxAttempts' THEN jobs.payload||coalesce((SELECT jsonb_build_object('maxAttempts',1+h.retry_attempts,'fenced',d.routed OR d.payload ? 'ritualAction') FROM mailbox_webhook_deliveries d JOIN mailbox_webhooks h ON h.id=d.webhook_id WHERE d.workspace_id=jobs.workspace_id AND d.id=jobs.payload->>'deliveryId'),jsonb_build_object('maxAttempts',${WEBHOOK_ATTEMPTS}::int)) ELSE jobs.payload END` : sql`jobs.payload`}
        FROM due WHERE jobs.id = due.id RETURNING jobs.*,jobs.lease_until::text AS lease_fence)${slots > 0 ? sql`, served AS (INSERT INTO mail_ingest_turns(workspace_id,served_at) SELECT DISTINCT ON (workspace_id) workspace_id,clock_timestamp() FROM claimed WHERE type='mailbox.ingest' AND workspace_id IN (SELECT workspace_id FROM ingest_head) ORDER BY workspace_id
          ON CONFLICT(workspace_id) DO UPDATE SET served_at=excluded.served_at)` : sql``}${hooks ? sql`, hook_served AS (INSERT INTO webhook_turns SELECT DISTINCT workspace_id,statement_timestamp() FROM claimed WHERE public.job_class(type)='hook' ORDER BY 1
          ON CONFLICT(workspace_id) DO UPDATE SET served_at=excluded.served_at), ${webhookClaimCtes}, ${inboundHookClaim}` : sql`` }
        SELECT j.id,j.workspace_id,j.type,j.payload,j.attempts,j.lease_fence,${!hooks?sql`NULL::text`:sql`(SELECT wid FROM owners WHERE step=${claimBatchSize*4})`} AS hook_cursor,${hooks?sql`coalesce(to_jsonb(h),to_jsonb(mh))`:sql`NULL::jsonb`} AS webhook,${slots>0?sql`CASE WHEN j.type='mailbox.ingest' THEN ${ingestInput(runtime.config,sql`j.workspace_id`,sql`j.payload->>'sesMessageId'`)} END`:sql`NULL::jsonb`} AS ingest,${runtime.config.multiTenant && pool!=='webhooks' && pool!=='ingest' && pool!=='abuseSample' ? sql`CASE WHEN j.type='mail.deleteObjects' AND strpos(j.payload->>'bucket',':')=0 THEN ${storageBinding(sql`j.workspace_id`,sql`j.payload->>'region'`,sql`j.payload->>'bucket'`)} END` : sql`NULL::jsonb`} AS delete_binding,(SELECT has_any FROM exhausted) AS has_expired FROM claimed j ${hooks ? sql`${hookJoin} LEFT JOIN inbound_hooks mh ON mh.job_id=j.id AND mh.blocked IS NULL` : sql``}
        UNION ALL
        SELECT NULL::text,NULL::text,NULL::text,NULL::jsonb,NULL::int,NULL::text,NULL::text,NULL::jsonb,NULL::jsonb,NULL::jsonb,true WHERE NOT EXISTS (SELECT 1 FROM claimed) AND (SELECT has_any FROM exhausted)`); }
      finally { ingestReserved-=slots-(rawClaimed?.rows.filter(j=>j.type==='mailbox.ingest').length??0); }
      const hasExpired = rawClaimed.rows.some(r => r.has_expired);
      const claimedRows = rawClaimed.rows.filter((r): r is ClaimedRow => r.id !== null);
      if (hasExpired) {
        try { await reapExhaustedJobs(runtime, pool); }
        catch (error) {
          if (!claimedRows.length) throw error;
          logError(error, { code: 'JOB_REAP_FAILED' }, 'warn');
        }
      }
      claimRequests++;
      if(hooks)hookCursor=claimedRows[0]?.hook_cursor??'';
      const claimMs = Date.now() - claimStarted;
      if (!claimedRows.length) {
        // A finishing handler can enqueue more work after the claim's snapshot.
        if (active.size < activeAtClaim) continue;
        if (!active.size) break;
        await Promise.race(active);
        continue;
      }
      claims += claimedRows.length;
      drainIngest += claimedRows.filter(j=>j.type==='mailbox.ingest').length;
      // Group >= 2 same-workspace mailbox.ingest jobs claimed together when the handler supports batching.
      const ingestByWs = new Map<string, Claimed[]>();
      const singles: Claimed[] = [];
      for (const job of claimedRows) {
        if (job.type === 'mailbox.ingest') {
          let list = ingestByWs.get(job.workspace_id);
          if (!list) { list = []; ingestByWs.set(job.workspace_id, list); }
          list.push(job);
        } else {
          singles.push(job);
        }
      }
      let ingestBatchFn: JobHandler['batch'] | undefined;
      if ([...ingestByWs.values()].some(g => g.length >= 2)) {
        try {
          const resolved = typeof handlers === 'function' ? await handlers('mailbox.ingest') : handlers['mailbox.ingest'];
          ingestBatchFn = resolved?.batch;
        } catch { /* single-job path records ModuleLoadError cleanly */ }
      }
      for (const group of ingestByWs.values()) {
        if (group.length >= 2 && ingestBatchFn) {
          const indices: number[] = [];
          for (let i = 0; i < group.length; i++) {
            const idx = freeLanes.values().next().value!;
            freeLanes.delete(idx);
            indices.push(idx);
          }
          const task = handleBatch(group, indices, ingestBatchFn, claimMs, claimedRows.length).catch(error => {
            if (!failures.length) failures.push(error);
          }).finally(() => {
            active.delete(task);
            for (const idx of indices) freeLanes.add(idx);
            ingestReserved -= group.length; drainIngest -= group.length;
          });
          active.add(task);
        } else {
          singles.push(...group);
        }
      }
      for (const job of singles) {
        const index = freeLanes.values().next().value!;
        freeLanes.delete(index);
        const feedback = job.type === 'operation.ses' || job.type === 'operation.simulatedFeedback' || job.type === 'operation.simulatedFeedbackRecovery';
        if (feedback) activeFeedback++;
        const task = handle(job, index, claimMs, claimedRows.length).catch(error => {
          // Observe failures immediately, but keep the database alive for siblings.
          if (!failures.length) failures.push(error);
        }).finally(() => {
          active.delete(task);
          freeLanes.add(index);
          if (feedback) activeFeedback--;
          if (job.type==='mailbox.ingest') { ingestReserved--; drainIngest--; }
        });
        active.add(task);
      }
    }
  } finally {
    // The time budget stops new claims, not already leased work or persistence.
    await Promise.all(active);
    log('info', { code: 'JOB_DRAIN', processed, claims, claimRequests, concurrency: effectiveConcurrency, peakActiveJobs, laneJobs, budgetMs, durationMs: Date.now() - started });
    // Classifier requests the drain's jobs made (a campaign's copies, screened before release) as content_screen_calls rows.
    await flushScreenCalls(runtime.db);
  }
  if (failures.length) throw failures[0];
  return processed;
}
// Keep short quota deferrals moving without spinning wakeups or waiting for the next minute's cron.
export async function nextWakeDelay(runtime: Runtime, pool: JobPool='all') {
  const result = await runtime.db.execute<{ delay: number | null }>(sql`SELECT CASE WHEN due IS NULL THEN NULL ELSE greatest(0, ceil(extract(epoch FROM due - now())))::int END AS delay
    FROM (SELECT min(first.due) AS due FROM unnest(${sql.param([...classes(pool),...(pool==='webhooks'||pool==='abuseSample'?[]:['ingest'])])}::text[]) kind
      CROSS JOIN LATERAL (SELECT ${jobDue} AS due FROM jobs j WHERE public.job_class(j.type)=kind AND j.status IN ('pending','running') ORDER BY ${jobDue},j.id LIMIT 1) first) upcoming`);
  const delay = result.rows[0]?.delay;
  return delay !== null && delay !== undefined && delay <= 60 ? delay : null;
}
// Reserve the next delayed wake: only the caller that moves next_wake_at earlier (or past an expired reservation)
// may schedule it. Without this every queue invocation scheduled its own follow-up, so each wake burst and each
// completed job added a chain that never merged, and the duplicates crowded out the wakes that mattered.
export async function reserveNextWake(runtime: Runtime, delaySeconds: number, pool: JobPool='all'): Promise<boolean> {
  const reserved = await runtime.db.execute(sql`INSERT INTO job_schedule (workspace_id, next_wake_at)
    VALUES (${pool==='abuseSample'?'scheduler:abuse-sample':pool==='webhooks'?'scheduler:webhooks':WAKE_SCHEDULE_KEY}, clock_timestamp() + (${delaySeconds} * interval '1 second'))
    ON CONFLICT (workspace_id) DO UPDATE SET next_wake_at = excluded.next_wake_at
    WHERE job_schedule.next_wake_at IS NULL OR job_schedule.next_wake_at <= clock_timestamp()
      OR job_schedule.next_wake_at > excluded.next_wake_at + interval '1 second'
    RETURNING 1`);
  return reserved.rows.length > 0;
}
// Drain, then make sure exactly one continuation covers the next due job. A queue invocation may wait in place for a
// job due within keepAliveMs (paced campaigns release every 10-20 s) instead of relying on a delayed message; if it
// is interrupted, its reservation expires and the next drain or the minute cron schedules again.
export async function followDueJobs(runtime: Runtime, drain: () => Promise<unknown>, sendWake: (delaySeconds: number) => Promise<unknown>, keepAliveMs = 0, pool: JobPool='all'): Promise<'idle' | 'covered' | 'scheduled'> {
  const deadline = Date.now() + keepAliveMs;
  for (;;) {
    const ran = await drain();
    const delaySeconds = await nextWakeDelay(runtime,pool);
    if (delaySeconds === null) return 'idle';
    // Work is due now and this drain actively made progress: keep draining without a 1.15 s sleep
    // or forcing sibling consumers out via reserveNextWake.
    if (delaySeconds === 0 && typeof ran === 'number' && ran > 0 && Date.now() + 2000 <= deadline) continue;
    if (!await reserveNextWake(runtime, delaySeconds,pool)) return 'covered';
    const waitMs = Math.max(1000, delaySeconds * 1000) + 150;
    if (Date.now() + waitMs + 2000 <= deadline) { await new Promise(resolve => setTimeout(resolve, waitMs)); continue; }
    await sendWake(delaySeconds);
    return 'scheduled';
  }
}
