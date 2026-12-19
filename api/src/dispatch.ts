import { sql } from 'drizzle-orm';
import { ApiError, lazyModule, ModuleLoadError, wrapModuleLoad } from './core/errors.js';
import { log } from './log.js';
import type { Runtime, JobHandler } from './core/types.js';
import { sendingConnections } from './domains/claims.js';
import { processJobs, wakeWebhooks } from './core/jobs.js';
import type { GateState } from './sending/quota.js';
import { finishCampaigns, terminalColumns, terminalEvents } from './core/states.js';
import { isDeletableUploadKey } from './core/storage-keys.js';
const loadDispatcher = lazyModule(() => Promise.all([import('./sending/quota.js'), import('./sending/dispatcher.js')]));
export const deleteAttachment: JobHandler = async (runtime, payload, job) => {
  if (typeof payload.key !== 'string') throw new ApiError(500, 'JOB_PAYLOAD_INVALID', 'Attachment deletion job is missing its object key.');
  const key = payload.key;
  if (!isDeletableUploadKey(job.workspaceId, key)) throw new ApiError(500, 'JOB_PAYLOAD_INVALID', 'Attachment deletion key is outside the job scope.');
  // Recheck when deleting, not when queuing, and never from the key alone: no row may reference this exact
  // key (storage_key_in_use, 158). Upload keys are never reused (uploads/<workspace>/<id>), so once nothing references
  // one nothing can again. The check is one autocommit read: the delete, a network call to R2 or S3 that can take
  // seconds, holds no database connection or transaction.
  if ((await runtime.db.execute<{ used: boolean }>(sql`SELECT storage_key_in_use(${key}) AS used`)).rows[0]!.used) {
    log('warn', { code: 'ATTACHMENT_DELETE_KEPT', workspaceId: job.workspaceId, message: 'A row references the object; it was not deleted.' });
    return;
  }
  try { await runtime.storage.delete(key); }
  catch (error) {
    if (error instanceof ModuleLoadError) throw error;
    throw new ApiError(503, 'STORAGE_DELETE_FAILED', 'Attachment deletion failed; retrying the retained object key.', undefined, true);
  }
};
export function resolveJobHandler(type: string): Promise<JobHandler | undefined> {
  return wrapModuleLoad(async () => {
    if (type === 'maintenance.deleteAttachment') return deleteAttachment;
    if (type === 'maintenance.senderDisplayScore' || type === 'maintenance.discoverSenderDisplayScore') {
      const display = await import('./standing/sender-display-score.js');
      return type === display.DISPLAY_DISCOVERY_JOB ? display.senderDisplayDiscoveryJob : display.senderDisplayScoreJob;
    }
    if (type === 'email.dispatch' || type.startsWith('sending.') || type.startsWith('campaign.')) return (await import('./sending/jobs.js')).jobHandlers[type];
    if (type.startsWith('operation.') || type.startsWith('domain.')) return (await import('./webhooks/operations.js')).operationJobs[type];
    if (type === 'ses.provision' || type === 'ses.discover') return (await import('./ses/regions.js')).sesRegionJobs[type];
    if (type === 'reputation.alert') return (await import('./standing/reputation-alerts.js')).reputationAlertJobs[type];
    if (type === 'operator.alert') return (await import('./operator/alerts.js')).operatorAlertJobs[type];
    if (type.startsWith('abuse.stage.')) return (await import('./operator/abuse/monitor.js')).abuseStageJob;
    if (type === 'abuse.alert') return (await import('./operator/abuse/alerts.js')).abuseAlertJobs[type];
    if (type === 'mailbox.webhook' || type==='mailbox.fanout' || type==='mailbox.resumeDeliveries') return (await import('./mailbox/events.js')).mailboxEventJobs[type];
    if (type === 'mailbox.syncOutbound') return async runtime=>{await (await import('./mailbox/send.js')).syncOutboundMessages(runtime);};
    if (type === 'mailbox.reconcile' || type === 'maintenance.domainDns') return (await import('./mailbox/setup.js')).mailboxSetupJobs[type];
    if (type.startsWith('mailbox.') || type==='mail.deleteObjects' || type==='mail.archiveSent') return (await import('./mailbox/ingest/pipeline.js')).mailboxIngestJobs[type];
    if (type === 'hosted.trusted') return (await import('./ses/trusted-pool.js')).trustedProvision;
    if (type === 'byo.verify') return (await import('./ses/byo/connections.js')).byoVerifyJob;
    if (type === 'tenant.provision') return (await import('./ses/byo/connections.js')).tenantJob;
    if (type === 'hosted.tenantStatus') return (await import('./ses/byo/connections.js')).tenantStatusJob;
    if (type.startsWith('standing.')) return (await import('./standing/engine.js')).standingJobs[type];
    if (type === 'audience.newsletterReaders') return (await import('./campaigns/newsletters.js')).newsletterJobs[type];
    if (type === 'hygiene.resolveDomains') return (await import('./audience/hygiene/lists.js')).resolveDomainsJob;
    if (type === 'audience.listRisk') return (await import('./audience/hygiene/risk.js')).listRiskJob;
    if (type.startsWith('billing.')) return (await import('./billing/jobs.js')).billingJobs[type];
    if (type === 'account.notify') return (await import('./auth/notices.js')).accountNoticeJobs[type];
    if (type === 'logs.facetFold') return (await import('./logs/fold.js')).logFacetJob;
    if (type.startsWith('signups.')) return (await import('./auth/signups.js')).signupJobs[type];
    if (type.startsWith('byo.')) return (await import('./ses/byo/regional.js')).regionalByoJobs[type];
    if (type.startsWith('flow.')) return (await import('./flows/runner.js')).flowJobs[type];
    return undefined;
  });
}
/** Background jobs only (campaign orchestration, feedback recovery, webhooks, maintenance). Cloudflare's queue consumer uses this; mail is dispatched by Durable Objects. */
export async function drainJobs(runtime: Runtime, limit = 20, concurrency = 2, maxDurationMs = 20000, pool: import('./core/jobs.js').JobPool='all') { return processJobs(runtime, resolveJobHandler, limit, concurrency, maxDurationMs,pool); }
type Partition = { region: string; accountId?: string; kind?: 'shared' | 'byo'; maxSendRate?: number };
export async function dispatchPartitions(runtime: Runtime, recoverInterrupted = false): Promise<Partition[]> {
  // Recover once per sweep, even if a disconnected account has no queued mail. A stale attempt may
  // already have reached SES: record uncertainty atomically; never put it back on the send queue. The same
  // sweep completes any sending campaign whose last row left the queue without finishing it inline.
  // A disabled region has no dispatcher by design. Settle pinned, not-yet-attempted mail
  // in bounded batches in the minute recovery sweep, even on flag rollback. Never acquire
  // credentials, consume quota, or reinterpret an attempting/unknown send as unsent.
  // Match cancel/claim: lock the parent before locking any of its envelopes, skipping a
  // busy campaign as well as busy mail. Direct mail has no parent. Commit cancellation
  // before the global finisher below so it never waits on another campaign with these locks.
  if (recoverInterrupted && runtime.config.multiTenant) {
    const canceled=await runtime.db.execute<{n:number}>(sql`WITH disabled AS MATERIALIZED (
    SELECT q.id FROM provider_connection_regions r JOIN provider_connections c ON c.id=r.connection_id
    CROSS JOIN LATERAL (SELECT e.id FROM sending_emails e WHERE e.workspace_id=c.workspace_id AND e.region=r.region AND e.status='queued'
      AND coalesce(e.snapshot#>>'{binding,connection}',(SELECT v.draft#>>'{binding,connection}' FROM sending_campaign_reviews v WHERE v.id=e.review_id AND v.workspace_id=e.workspace_id))=r.connection_id AND (e.campaign_id IS NULL OR EXISTS (
        SELECT 1 FROM sending_campaigns p WHERE p.workspace_id=e.workspace_id AND p.id=e.campaign_id FOR NO KEY UPDATE OF p SKIP LOCKED))
      LIMIT 1000 FOR UPDATE OF e SKIP LOCKED) q
    WHERE NOT r.legacy AND r.sending_state='disabled' LIMIT 1000
  ), canceled AS (UPDATE sending_emails e SET status='canceled',error_code='SENDER_BINDING_CHANGED',lease_until=NULL,updated_at=clock_timestamp()
    WHERE EXISTS (SELECT FROM disabled) AND e.id IN (SELECT id FROM disabled) AND e.status='queued' RETURNING ${terminalColumns}
  ), ${terminalEvents(sql`SELECT * FROM canceled`)} SELECT count(*)::int AS n FROM webhook_jobs`);
    await wakeWebhooks(runtime,canceled.rows[0]!.n);
  }
  const recovery = recoverInterrupted ? sql`WITH stale AS (
    UPDATE sending_emails SET status='acceptance_unknown', error_code='INTERRUPTED_PROVIDER_ATTEMPT', lease_until=NULL, updated_at=now()
    WHERE status='attempting' AND id IN (SELECT id FROM sending_emails WHERE status='attempting' AND attempt_started_at < now() - interval '3 minutes'
      ORDER BY attempt_started_at,id LIMIT 1000 FOR UPDATE SKIP LOCKED) RETURNING ${terminalColumns}
  ), ${terminalEvents(sql`SELECT * FROM stale`)}, finished AS (${finishCampaigns(sql`SELECT workspace_id, id AS campaign_id FROM sending_campaigns WHERE state='sending' AND expanded=total`, sql`SELECT id FROM stale`)})` : sql``;
  const due = sql`e.status='queued' AND (e.scheduled_at IS NULL OR e.scheduled_at <= now()) AND (e.lease_until IS NULL OR e.lease_until < now())`;
  const partitions = runtime.config.multiTenant ? sql`
    SELECT DISTINCT c.aws_account_id AS "accountId", c.region, c.kind, l.max_send_rate AS "maxSendRate"
    FROM ${sendingConnections(runtime)} c
    LEFT JOIN provider_account_limits l ON l.aws_account_id = c.aws_account_id AND l.region = c.region AND l.max_send_rate > 0
    WHERE c.paused_at IS NULL AND EXISTS (SELECT 1 FROM sending_emails e WHERE e.workspace_id=c.workspace_id AND e.region=c.region AND e.status='queued' AND e.screened
      AND e.scheduled_at IS NULL AND (e.lease_until IS NULL OR e.lease_until < now()) UNION ALL
      SELECT 1 FROM sending_emails e WHERE e.workspace_id=c.workspace_id AND e.region=c.region AND e.status='queued' AND e.screened
      AND e.scheduled_at <= now() AND (e.lease_until IS NULL OR e.lease_until < now()))` : sql`
    SELECT DISTINCT e.region, (SELECT max(l.max_send_rate) FROM sending_region_limits l WHERE l.region = e.region AND l.max_send_rate > 0) AS "maxSendRate"
    FROM sending_emails e JOIN ses_installation_settings s ON s.workspace_id=e.workspace_id
    WHERE ${due} AND e.screened AND s.enabled_regions ? e.region`;
  if (!recoverInterrupted) return (await runtime.db.execute<Partition>(partitions)).rows;
  const {rows:[result]}=await runtime.db.execute<{n:number;interrupted:number;partitions:Partition[]}>(sql`${recovery} SELECT (SELECT count(*)::int FROM webhook_jobs) AS n,
    (SELECT count(*)::int FROM stale) AS interrupted, coalesce((SELECT jsonb_agg(to_jsonb(p)) FROM (${partitions}) p),'[]') AS partitions`);
  // A provider call that never recorded its answer (its run was cut off mid-send): SES may or may not have the
  // message. An error line, so the health tick counts it (docs/operations.md errors).
  if (result!.interrupted) log('error', { code: 'INTERRUPTED_PROVIDER_ATTEMPT', count: result!.interrupted });
  await wakeWebhooks(runtime,result!.n); return result!.partitions;
}
const partitionKey = (key: string) => { const at = key.indexOf(':'); return { accountId: key.slice(0, at) || undefined, region: key.slice(at + 1) }; };
/**
 * Node's transactional lane (src/runner.ts). A wake (a bane_priority notification: dispatchWakeKey of the admission's
 * partition) reaches that partition's dispatcher run when one is going. When none is (the runner is draining jobs, idle,
 * or running other partitions, each for up to its budget), the lane starts a priority-only run at once on the partition's
 * gate instead of leaving the email for the next drain cycle. Pass it to drain() as its priorityWake: the drain's run and a
 * priority run never share a gate at once, so the in-process pacing holds, and a wake that lands between the two is
 * served when the drain's run ends rather than lost.
 */
export class PriorityLane extends EventTarget {
  private readonly runs = new Map<string, Promise<unknown>>();
  private readonly pending = new Set<string>();
  /** Ordinary runs (exclusive) waiting for a partition's priority run, which ends early so they are not starved. */
  private readonly waiting = new Map<string, number>();
  private stopped = false;
  constructor(private readonly runtime: Runtime, private readonly gates: Map<string, GateState>) { super(); }
  wake(key: string) {
    this.pending.add(key);
    if (this.runs.has(key)) this.dispatchEvent(new Event(key));
    else this.serve(key);
  }
  async gate(key: string) {
    const { initialGate } = (await loadDispatcher())[0];
    let gate = this.gates.get(key);
    if (!gate) this.gates.set(key, gate = initialGate());
    return gate;
  }
  private serve(key: string) {
    const run = (async () => {
      const [, { runDispatcher }] = await loadDispatcher();
      const gate = await this.gate(key);
      // Each run has a budget and ends early for close() or a waiting ordinary run; mail it left due is served next.
      const yielding = () => this.stopped || this.waiting.has(key);
      while (!yielding() && this.pending.delete(key)) {
        const report = await runDispatcher(this.runtime, { ...partitionKey(key), gate, lanes: 1, priorityOnly: true, until: Date.now() + 5000, stop: yielding });
        if (!report.idle || yielding()) this.pending.add(key);
      }
    })().catch(error => log('warn', { code: error instanceof ApiError ? error.code : 'DISPATCHER_RUN_FAILED', ...partitionKey(key), priorityOnly: true })) // The next wake or ordinary run retries.
      .finally(() => this.runs.delete(key));
    this.runs.set(key, run);
  }
  /** One ordinary run for a partition: after any priority run on its gate, and a wake that arrived too late for it is served next. */
  async exclusive<T>(key: string, work: () => Promise<T>): Promise<T> {
    this.waiting.set(key, (this.waiting.get(key) ?? 0) + 1);
    try { for (let busy = this.runs.get(key); busy; busy = this.runs.get(key)) await busy; }
    finally { const left = this.waiting.get(key)! - 1; if (left) this.waiting.set(key, left); else this.waiting.delete(key); }
    const run = work();
    this.runs.set(key, run.catch(() => undefined));
    try { return await run; }
    finally { this.runs.delete(key); if (this.pending.has(key)) this.serve(key); }
  }
  /** Once every run has ended; a wake meanwhile starts another, which this waits for too. */
  async settled() { while (this.runs.size) await Promise.allSettled(this.runs.values()); }
  /** Shutdown: runs lease nothing more and end after the batches they hold; mail left queued goes with the next runner. */
  async close() { this.stopped = true; await this.settled(); }
}
/** Jobs plus due mail for every account/region, in this process. Node runners and tests use this. */
export async function drain(runtime: Runtime, limit = 20, concurrency = 2, maxDurationMs = 20000, gates = new Map<string, GateState>(), recoverInterrupted = true, priorityWake?: EventTarget, pool: import('./core/jobs.js').JobPool='all') {
  let processed = await drainJobs(runtime, limit, concurrency, maxDurationMs,pool);
  const partitions = await dispatchPartitions(runtime, recoverInterrupted);
  if (!partitions.length) return processed;
  const [{ initialGate }, { runDispatcher, dispatchWakeKey }] = await loadDispatcher();
  const lane = priorityWake instanceof PriorityLane ? priorityWake : undefined;
  const dispatch = async ({ accountId, region, kind }: Partition) => {
    const key = dispatchWakeKey(region, accountId);
    const gate = lane ? await lane.gate(key) : gates.get(key) ?? initialGate(); gates.set(key, gate);
    const run = () => runDispatcher(runtime, { accountId, region, kind, gate, priorityWake, lanes: 1, until: Date.now() + Math.max(1, maxDurationMs) });
    try { return (await (lane ? lane.exclusive(key, run) : run())).claimed; }
    catch (error) {
      log('warn', { code: error instanceof ApiError ? error.code : 'DISPATCHER_RUN_FAILED', accountId, region }); // Retried on the next cycle.
      return 0;
    }
  };
  const width = runtime.config.multiTenant ? Math.max(2, concurrency) : 1;
  for (let i = 0; i < partitions.length; i += width) {
    const counts = await Promise.all(partitions.slice(i, i + width).map(dispatch));
    processed += counts.reduce((sum, count) => sum + count, 0);
  }
  return processed;
}
