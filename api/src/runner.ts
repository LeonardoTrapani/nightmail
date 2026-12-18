import { setTimeout } from 'node:timers/promises';
import { Client } from 'pg';
import { nodeLogFacetLane, nodeRuntime, postgresConnection, wokenLanes } from './adapters/node.js';
import { drain,drainJobs,PriorityLane } from './dispatch.js';
import { refreshPoolQuotas, type GateState } from './sending/quota.js';
import { refreshDeliverabilitySources } from './operator/glass-deliverability.js';
import { jobConcurrency } from './core/jobs.js';
import { hourlyUpkeep, retentionTick } from './core/maintenance.js';
import { reconcileSharedConnections } from './ses/byo/connections.js';
import { publicStatsTick } from './analytics/public-stats.js';
import { auditSendingOutcomePage, foldSendingTallies } from './sending/tallies.js';
import { healthTick } from './operator/health/routes.js';
import { flushCounters } from './operator/health/counters.js';
import { standingTick } from './standing/engine.js';
import { ensureSenderDisplayDiscovery } from './standing/sender-display-score.js';
import { signupsTick } from './auth/signups.js';
import { dueLogFacetSlots, LOG_FACET_TICK_MS } from './logs/fold.js';
import { bootstrapLogFacet, LOG_FACET_BOOTSTRAP_TICK_MS } from './logs/bootstrap.js';
import { syncOutboundMessages } from './mailbox/send.js';
import { scheduleHoldRelease } from './mailbox/ingest/staging.js';
import { queueStartupDiscovery } from './ses/regions.js';
import { ApiError, logError } from './core/errors.js';
import { log, setLogContext } from './log.js';
setLogContext({ service: 'runner', deploy: process.env.DEPLOY_SHA });
try {
  const { runtime, jobWake, close } = nodeRuntime(process.env);
  const concurrency = jobConcurrency(process.env.JOB_CONCURRENCY);
  let stopped = false; let lastCleanup = 0; let lastOutboundSync = 0; let lastRecovery = 0;
  let sharedSetup: Promise<void> | undefined, lastSharedSetup = 0;
  let publicStats: Promise<void> | undefined, lastPublicStats = 0;
  let display: Promise<void> | undefined, lastDisplay = 0;
  let sesCounts: Promise<void> | undefined;
  let health: Promise<unknown> | undefined, lastHealth = 0;
  let hourly: Promise<unknown> | undefined, sentRetention: Promise<unknown> | undefined, lastSentRetention = 0;
  // In-process pacing state per account/region. Run one runner per installation (or split
  // the quota explicitly): separate processes do not share this gate.
  const gates = new Map<string, GateState>();
  // LISTEN requires a session connection, not a checked-out query/transaction connection. Losing
  // this best-effort nudge only costs latency: ordinary leases still discover every due row. A wake for a partition with
  // no run in progress starts a priority-only run at once, so a sign-in code never waits out a job drain, the idle sleep
  // or another partition's run.
  const priorityWake = new PriorityLane(runtime, gates);
  let listener: Client | undefined, lastListen = 0;
  for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => { stopped = true; });
  log('info', { code: 'RUNNER_READY', liveSesEnabled: runtime.config.liveEnabled });
  // A dedicated cadence and pool: up to four source folds plus one control connection, never a
  // checkout from the mail runner's pool. Bootstrap yields to the ordinary viewer tickets.
  const facetLane=nodeLogFacetLane(runtime,process.env.DATABASE_URL), facetRuntime=facetLane.get();
  const startFacet=facetLane.nudge;
  runtime.startLogFacetFold=startFacet;
  runtime.startLogFacetAggregate=facetLane.aggregate;
  const facets = (async () => {
    let bootstrap: Promise<void> | undefined, lastBootstrap = 0;
    while (!stopped) {
      try { for (const slot of await dueLogFacetSlots(facetRuntime.db)) startFacet(slot); }
      catch { log('warn', { code: 'LOG_FACET_TICK_FAILED' }); }
      if(!bootstrap){
        const upkeep=Date.now()-lastBootstrap>=LOG_FACET_BOOTSTRAP_TICK_MS;
        if(upkeep)lastBootstrap=Date.now();
        bootstrap=(async()=>{
          const {maintainFacetAggregates}=await import('./logs/worker.js');
          const active=await maintainFacetAggregates(facetRuntime.db,350,upkeep);
          if(!active&&upkeep&&runtime.config.multiTenant){
            const ticket=await bootstrapLogFacet(facetRuntime);if(ticket)startFacet(ticket.slot);
          }
        })().catch(()=>log('warn',{code:'LOG_FACET_BOOTSTRAP_FAILED'})).finally(()=>{bootstrap=undefined;});
      }
      await setTimeout(LOG_FACET_TICK_MS);
    }
    await bootstrap;
    await facetLane.close();
  })();
  // Only this independent lane claims the hourly sampler, even with JOB_CONCURRENCY=1.
  let sampler: Promise<void> | undefined;
  const drainSamples = async () => { while (!stopped && await drainJobs(runtime,1,1,1000,'abuseSample')) { /* next durable slice */ } };
  // One general work lane can take the low-priority stages. Keep the remaining
  // lanes polling customer work independently, even while that first lane is held.
  const splitWork = concurrency > 1 && !!runtime.config.abuseMonitoring;
  const general = (async () => {
    while (splitWork && !stopped) {
      try { if (await drainJobs(runtime,10,1,5000,'work')) continue; }
      catch { log('warn',{code:'WORK_DRAIN_FAILED'}); }
      await setTimeout(1000);
    }
  })();
  // Webhook deliveries, and received mail as soon as a receipt commits: woken at once (adapters/node.ts nodeJobWake).
  const hooks=wokenLanes(jobWake,()=>stopped,(pool,limit,lanes)=>drainJobs(runtime,limit,lanes,5000,pool));
  try {
    await queueStartupDiscovery(runtime);
    while (!stopped) {
      try {
        if (!listener && Date.now() - lastListen >= 15000) {
          lastListen = Date.now();
          const client = new Client(postgresConnection(process.env.DATABASE_URL));
          client.on('notification', msg => { if (msg.payload && !stopped) priorityWake.wake(msg.payload); });
          client.on('error', () => log('warn', { code: 'DISPATCH_LISTENER_FAILED', message: 'Priority wakes disconnected; ordinary leases continue.' }));
          client.on('end', () => { if (listener === client) listener = undefined; });
          try { await client.connect(); await client.query('LISTEN bane_priority'); listener = client; }
          catch { await client.end(); }
        }
        // Don't stall mail dispatch while waiting for a platform pool to come online.
        if (runtime.config.multiTenant && !sharedSetup && Date.now() - lastSharedSetup >= 60_000) {
          lastSharedSetup = Date.now();
          sharedSetup = reconcileSharedConnections(runtime).catch(error => logError(error, { code: 'SHARED_SETUP_FAILED' }, 'warn'))
            .then(() => refreshPoolQuotas(runtime)).catch(error => logError(error, { code: 'POOL_QUOTA_REFRESH_FAILED' }, 'warn'))
            .then(() => refreshDeliverabilitySources(runtime)).catch(error => logError(error, { code: 'DELIVERABILITY_SOURCES_REFRESH_FAILED' }, 'warn'))
            .then(() => undefined)
            .finally(() => { sharedSetup = undefined; });
        }
        // Health (src/operator/health/routes.ts): what is falling behind, once a minute, in the background. There are no Cloudflare
        // queues here: the jobs table is the queue. This process's own counts (its jobs' database errors) go first.
        if (!health && Date.now() - lastHealth >= 60_000) {
          lastHealth = Date.now();
          if (!sesCounts && runtime.config.multiTenant && runtime.config.liveEnabled)
            sesCounts = import('./ses/quota-health.js').then(m => m.sampleSesCounts(runtime)).catch(error => logError(error, { code: 'SES_SAMPLER_FAILED' }, 'warn')).finally(() => { sesCounts = undefined; });
          health = flushCounters(runtime.db).then(() => healthTick(runtime)).finally(() => { health = undefined; });
        }
        // GET /v1/public/stats serves only what this writes. In the background, so dispatch never waits on it.
        if (!publicStats && Date.now() - lastPublicStats >= 60_000) {
          lastPublicStats = Date.now();
          publicStats = foldSendingTallies(runtime).catch(error => logError(error, { code: 'SENDING_TALLIES_FOLD_FAILED' }, 'warn'))
            .then(() => publicStatsTick(runtime)).catch(error => logError(error, { code: 'PUBLIC_STATS_TICK_FAILED' }, 'warn'))
            .then(() => standingTick(runtime)).catch(error => logError(error, { code: 'STANDING_TICK_FAILED' }, 'warn'))
            .then(() => signupsTick(runtime)).catch(error => logError(error, { code: 'SIGNUPS_TICK_FAILED' }, 'warn'))
            .then(() => auditSendingOutcomePage(runtime)).catch(error => logError(error, { code: 'SENDING_OUTCOME_AUDIT_FAILED' }, 'warn'))
            .then(() => undefined)
            .finally(() => { publicStats = undefined; });
        }
        // Keep the display scanner scheduled without reserving a dispatch lane or using a request to seed it.
        if (!display && Date.now() - lastDisplay >= 60_000) {
          lastDisplay = Date.now();
          display = ensureSenderDisplayDiscovery(runtime.db).catch(() => log('warn', { code: 'DISPLAY_SCORE_DISCOVERY_FAILED' })).finally(() => { display = undefined; });
        }
        // In the background, like shared setup: retention can take minutes, and a step that keeps failing used to throw
        // here before drain() on every pass, so no job ran and no mail was dispatched until it succeeded.
        if (!hourly && Date.now() - lastCleanup > 3600000) {
          lastCleanup = Date.now();
          hourly = hourlyUpkeep(runtime).finally(() => { hourly = undefined; });
        }
        // The sent-side tables every 15 minutes (elected in the database), in the background too.
        if (!sentRetention && Date.now() - lastSentRetention >= 60_000) {
          lastSentRetention = Date.now();
          sentRetention = retentionTick(runtime).catch(error => log('warn', { code: error instanceof ApiError ? error.code : 'RETENTION_TICK_FAILED' })).finally(() => { sentRetention = undefined; });
        }
        if (Date.now() - lastOutboundSync > 15000) {
          lastOutboundSync = Date.now();
          try { await syncOutboundMessages(runtime); } catch (error) { log('warn', { code: error instanceof ApiError ? error.code : 'MAILBOX_OUTBOUND_SYNC_FAILED' }); }
        }
        const recover = Date.now() - lastRecovery >= 60_000;
        if (recover && runtime.config.abuseMonitoring && !sampler) sampler = import('./operator/abuse/monitor.js').then(async ({seedAbuseStages}) => {
          await seedAbuseStages(runtime);
          await drainSamples();
        }).catch(() => log('warn',{code:'ABUSE_SAMPLE_DRAIN_FAILED'})).finally(() => { sampler=undefined; });
        if (recover) try { await (await import('./sending/held-screen.js')).screenHeldMail(runtime); } catch (error) { log('warn', { code: error instanceof ApiError ? error.code : 'HELD_SCREEN_SWEEP_FAILED' }); }
        if (recover) try { await scheduleHoldRelease(runtime); } catch (error) { log('warn', { code: error instanceof ApiError ? error.code : 'MAILBOX_HOLD_RELEASE_FAILED' }); }
        if (recover && runtime.config.multiTenant) try { await (await import('./billing/stripe/jobs.js')).billingMinute(runtime); } catch (error) { log('warn', { code: error instanceof ApiError ? error.code : 'BILLING_MINUTE_FAILED' }); }
        if (recover && runtime.config.multiTenant) try { await (await import('./domains/setup.js')).domainSetupTick(runtime); } catch (error) { log('warn', { code: error instanceof ApiError ? error.code : 'DOMAIN_SETUP_TICK_FAILED' }); }
        // Flows: a tick for each workspace with a due step and no live earlier one, before the drain below runs it. Off, never called.
        if (recover && runtime.config.flows) try { await (await import('./flows/runner.js')).seedFlowTicks(runtime); } catch (error) { log('warn', { code: error instanceof ApiError ? error.code : 'FLOW_TICK_SEED_FAILED' }); }
        const count = await drain(runtime, concurrency * 10, splitWork ? concurrency-1 : concurrency, 5000, gates, recover, priorityWake,splitWork ? 'customerWork' : 'work');
        if (recover) lastRecovery = Date.now();
        if (!count) await setTimeout(1000);
      } catch (error) {
        logError(error, { code: error instanceof ApiError ? error.code : 'RUNNER_FAILED' }); // Job polling failed: check database connectivity and migrations.
        await setTimeout(5000);
      }
    }
  } finally { stopped=true;await facets;await hooks;await general;await sampler;await sharedSetup;await publicStats;await display;await health;await sesCounts;await hourly;await sentRetention; await listener?.end(); await priorityWake.close(); await close(); }
} catch (error) {
  logError(error, { code: error instanceof ApiError ? error.code : 'STARTUP_FAILED' });
  process.exitCode = 1;
}
