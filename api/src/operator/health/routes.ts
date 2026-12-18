import { createRoute, z } from '@hono/zod-openapi';
import { sql, type SQL } from 'drizzle-orm';
import { ApiError, databaseCodeOf, errors, logError, transientDatabaseError } from '../../core/errors.js';
import { log } from '../../log.js';
import { response, security } from '../../core/http.js';
import type { App, Ctx, DbExecutor, Runtime } from '../../core/types.js';
import { ABUSE, CAMPAIGNS, DATABASE, DIRECT_MAIL, DLQ, JOBS, JOBS_LATE, OVERRIDES, QUEUE, QUEUES, REQUESTS, SCREEN, SQLSTATES, SUPPORT_AI, TICK, WAKE_QUEUES } from './thresholds.js';
import { countDatabaseError, LATENCY_BUCKETS, WRITE_LIMITS } from './counters.js';
import { slackCard, supportCostAlert } from '../alerts.js';
import { aiCostToday } from '../../support/ai-cost.js';
import { disabledSettings } from '../../config.js';
import { sesHealth, type SesMemory } from '../../ses/quota-health.js';
import { postSlack } from '../../standing/reputation-alerts.js';
import { mentionFor, sendMentioned } from '../mention.js';
import { evaluateMx, foldMxMinutes, measureMx, mxBlind, MxHealth, type MxMemory, type MxSample } from './mx.js';
import { alertWords, span } from './explain.js';
import { heldStream } from '../../sending/hosted-sending.js';

// Health: the system says when something falls behind (docs/operations.md is the runbook).
//
// Once a minute (the Worker's minute cron, the Node runner's loop) healthTick measures the installation from cheap
// sources only: the queue metrics the cron already reads, the due and failed heads of the jobs table through its
// indexes, the campaigns that are running, the counters each process flushes (src/operator/health/counters.ts) and
// pg_stat_activity. Hosted SES throughput reads one completed minute of dispatch events. What it finds is written to one row
// (health_state.rollup), which is all GET /v1/operator/health and the Operator area's Health tab read, and compared
// with the thresholds in src/operator/health/thresholds.ts.
//
// Both severities are on Health. Only critical conditions go to Slack, directly from the tick so a stuck jobs
// queue cannot strand its own alert. Cards are plain human lines; stable keys and evidence live in the health API.

export type QueueSample = { name: string; depth: number; oldestMs: number };
export type SlackMessage = Record<string, unknown> & { text: string };
/** How a card leaves: the reputation alerts' Slack sender in production; tests and the lab replay capture instead. */
export type HealthPost = (url: string, card: SlackMessage) => Promise<void>;
const slack: HealthPost = (url, card) => postSlack(url, card, 'HEALTH_ALERT_FAILED', TICK.postMs);

type Severity = 'critical' | 'warning';
/** Which probe an alert's condition is read from: an alert neither opens nor clears on a tick whose probe failed. */
type Section = 'queues' | 'jobs' | 'mail' | 'campaigns' | 'requests' | 'database' | 'ses' | 'mx';
// critical: customers' mail or requests are affected now. warning: it will be, or it needs a look today.
// The kind is the first part of every key and its section in docs/operations.md; unit says what the alert's value counts;
// about is what it means in one line of at most 15 words, shortened from that section's first sentence (Health and Glass show it).
const KINDS = {
  'ses-tenants': { emoji: ':warning:', label: 'SES tenants', about: 'An SES region is running out of tenants for new senders.', severity: 'warning', unit: 'share', section: 'ses' },
  'ses-identities': { emoji: ':warning:', label: 'SES identities', about: 'An SES region is running out of identities for verified domains.', severity: 'warning', unit: 'share', section: 'ses' },
  'ses-configuration-sets': { emoji: ':warning:', label: 'SES configuration sets', about: 'An SES region is running out of configuration sets.', severity: 'warning', unit: 'share', section: 'ses' },
  'ses-daily': { emoji: ':warning:', label: 'SES daily allowance', about: 'Mail sent in 24 hours is nearing an SES region’s daily limit.', severity: 'warning', unit: 'share', section: 'ses' },
  'ses-rate': { emoji: ':warning:', label: 'SES sending rate', about: 'Sending is close to an SES region’s maximum rate.', severity: 'warning', unit: 'share', section: 'ses' },
  'ses-setup': { emoji: ':warning:', label: 'SES setup wait', about: 'Setting up new senders in SES is waiting too long.', severity: 'warning', unit: 'seconds', section: 'ses' },
  'ses-signup-places': { emoji: ':warning:', label: 'Sign-up places exceed tenant capacity', about: 'Ohio has fewer SES tenants left than open sign-up places.', severity: 'warning', unit: 'places', section: 'ses' },
  'ses-pricing-plan': { emoji: ':money_with_wings:', label: 'SES pricing plan', about: 'An SES account is on a pricing plan instead of à la carte.', severity: 'warning', unit: 'regions', section: 'ses' },
  'ses-unread': { emoji: ':warning:', label: 'SES reading unavailable', about: 'An SES region’s quotas could not be read.', severity: 'warning', unit: 'readings', section: 'ses' },
  'queue-behind': { emoji: ':hourglass_flowing_sand:', label: 'Queue behind', about: 'A queue’s oldest message has waited too long.', severity: 'critical', unit: 'seconds', section: 'queues' },
  'dead-letters': { emoji: ':warning:', label: 'Dead letters', about: 'A queue message ran out of retries and was set aside.', severity: 'critical', unit: 'messages', section: 'queues' },
  'jobs-behind': { emoji: ':hourglass_flowing_sand:', label: 'Jobs behind', about: 'Background jobs of one type are due and not running in time.', severity: 'critical', unit: 'seconds', section: 'jobs' },
  'jobs-failed': { emoji: ':x:', label: 'Jobs failed', about: 'Many background jobs of one type failed in the last hour.', severity: 'warning', unit: 'jobs', section: 'jobs' },
  'mail-behind': { emoji: ':hourglass_flowing_sand:', label: 'Mail behind', about: 'Mail sent through the API is queued and waiting too long.', severity: 'critical', unit: 'seconds', section: 'mail' },
  'campaign-slow': { emoji: ':snail:', label: 'Campaign slow', about: 'A campaign is sending slower than its share allows.', severity: 'warning', unit: 'per_second', section: 'campaigns' },
  'campaign-long': { emoji: ':clock3:', label: 'Campaign long', about: 'At its current rate a campaign will take over six hours.', severity: 'warning', unit: 'seconds', section: 'campaigns' },
  'campaign-preparing': { emoji: ':hourglass:', label: 'Campaign preparing', about: 'A launched campaign has been preparing for over five minutes.', severity: 'warning', unit: 'seconds', section: 'campaigns' },
  'campaign-waiting': { emoji: ':double_vertical_bar:', label: 'Campaign waiting', about: 'A campaign has been held by a limit for fifteen minutes.', severity: 'warning', unit: 'seconds', section: 'campaigns' },
  'campaign-paused': { emoji: ':no_entry:', label: 'Campaign paused', about: 'Nightmail paused a campaign: a quarantine, an auto-pause or a failure.', severity: 'warning', unit: 'recipients_left', section: 'campaigns' },
  'campaign-bounces': { emoji: ':warning:', label: 'Campaign bounces', about: 'A campaign’s bounces or complaints reached the lines Amazon reviews at.', severity: 'critical', unit: 'bounce_rate', section: 'campaigns' },
  'request-storm': { emoji: ':ocean:', label: 'Request storm', about: 'One route or workspace is reading over 20 times a second.', severity: 'warning', unit: 'per_minute', section: 'requests' },
  'slow-requests': { emoji: ':turtle:', label: 'Slow requests', about: 'A route took over 30 seconds, or its p95 is over 5 seconds.', severity: 'warning', unit: 'milliseconds', section: 'requests' },
  'server-errors': { emoji: ':x:', label: 'Server errors', about: 'Many requests failed with server errors in five minutes.', severity: 'critical', unit: 'responses', section: 'requests' },
  'errors': { emoji: ':x:', label: 'Errors', about: 'One error code was logged repeatedly in five minutes.', severity: 'warning', unit: 'lines', section: 'requests' },
  'dispatcher-failing': { emoji: ':rotating_light:', label: 'Dispatcher failing', about: 'A mail dispatcher’s runs failed three times in fifteen minutes.', severity: 'warning', unit: 'failures', section: 'requests' },
  'link-domain-held': { emoji: ':no_entry:', label: 'Marketing link domain held', about: 'Marketing mail using a link domain is held after a blocklist hit.', severity: 'critical', unit: 'domains', section: 'database' },
  'screen-unavailable': { emoji: ':rotating_light:', label: 'Content classifier unavailable', about: 'The content classifier is failing across workspaces or has an invalid setting.', severity: 'critical', unit: 'failures', section: 'database' },
  'runtime-override': { emoji: ':warning:', label: 'Runtime override active', about: 'A temporary break-glass runtime override is currently in force.', severity: 'warning', unit: 'overrides', section: 'database' },
  'database-errors': { emoji: ':card_file_box:', label: 'Database errors', about: 'The database returned errors to requests and jobs.', severity: 'critical', unit: 'errors', section: 'requests' },
  'database-connections': { emoji: ':card_file_box:', label: 'Database connections', about: 'The database is using most of its allowed connections.', severity: 'warning', unit: 'connections', section: 'database' },
  'database-transaction': { emoji: ':card_file_box:', label: 'Long transaction', about: 'A database transaction has been open for ten minutes.', severity: 'warning', unit: 'seconds', section: 'database' },
  'database-slow-queries': { emoji: ':card_file_box:', label: 'Slow queries', about: 'Several database queries have been running over 30 seconds.', severity: 'warning', unit: 'queries', section: 'database' },
  'database-lock-waits': { emoji: ':card_file_box:', label: 'Lock waits', about: 'Many database sessions are waiting on a lock.', severity: 'warning', unit: 'sessions', section: 'database' },
  'database-disk': { emoji: ':minidisc:', label: 'Database disk', about: 'The database disk is filling up.', severity: 'critical', unit: 'share', section: 'database' },
  'database-refusing': { emoji: ':rotating_light:', label: 'Database refusing', about: 'The database refused writes or could not be reached.', severity: 'critical', unit: 'seconds', section: 'database' },
  // Read in the database probe. A warning, so the tick posts no card of its own: operator-alerts.ts posts one a UTC day.
  'support-ai-cost': { emoji: ':money_with_wings:', label: 'Support AI cost', about: 'The support AI has cost more than its daily line today.', severity: 'warning', unit: 'usd', section: 'database' },
  // Read in the database probe: abuse alerts that should have gone out and have not, and the oldest outstanding work in each abuse stage.
  // abuse-alerts-undelivered is critical while a high alert is unposted (evaluate).
  'abuse-alerts-undelivered': { emoji: ':mag:', label: 'Abuse alerts not delivered', about: 'An abuse alert that should have reached Slack has not.', severity: 'warning', unit: 'alerts', section: 'database' },
  'abuse-item-failing': { emoji: ':mag:', label: 'Abuse monitoring item failing', about: 'Abuse monitoring could not score an item because of its data.', severity: 'warning', unit: 'items', section: 'database' },
  'abuse-monitor-behind': { emoji: ':mag:', label: 'Abuse monitoring behind', about: 'Abuse monitoring has had work waiting over two hours.', severity: 'warning', unit: 'seconds', section: 'database' },
  'abuse-sample-held': { emoji: ':mag:', label: 'Abuse sample marks held', about: 'Abuse sampling set no new marks three runs in a row.', severity: 'warning', unit: 'runs', section: 'database' },
  // Our own inbound mail server (src/operator/health/mx.ts): one alert per host (slot) and condition, read from its records' minute counts.
  'mx-host-unknown': { emoji: ':satellite:', label: 'Own MX host unknown', about: 'An inbound mail server has sent no status for 90 seconds.', severity: 'warning', unit: 'seconds', section: 'mx' },
  'mx-not-ready': { emoji: ':satellite:', label: 'Own MX host not ready', about: 'An inbound mail server says it is not ready.', severity: 'warning', unit: 'hosts', section: 'mx' },
  'mx-illegal-5xx': { emoji: ':rotating_light:', label: 'Own MX refused with a reply it must not give', about: 'An inbound mail server refused mail with a reply it must never give.', severity: 'critical', unit: 'replies', section: 'mx' },
  'mx-service-refusals': { emoji: ':satellite:', label: 'Own MX deferring mail', about: 'An inbound mail server is deferring mail for its own reasons.', severity: 'warning', unit: 'share', section: 'mx' },
  'mx-reason-surge': { emoji: ':satellite:', label: 'Own MX reason surge', about: 'One refusal reason is far above its usual share.', severity: 'warning', unit: 'replies', section: 'mx' },
  'mx-not-scanned': { emoji: ':satellite:', label: 'Own MX checks undecided', about: 'Inbound mail checks are failing to reach a verdict.', severity: 'warning', unit: 'share', section: 'mx' },
  'mx-staged-unconfirmed': { emoji: ':satellite:', label: 'Own MX stored without a record', about: 'Inbound mail was stored but its record was never confirmed.', severity: 'warning', unit: 'messages', section: 'mx' },
  'mx-clock': { emoji: ':satellite:', label: 'Own MX clock off', about: 'An inbound mail server’s clock is off by over 200 ms.', severity: 'warning', unit: 'milliseconds', section: 'mx' },
  'mx-certificate': { emoji: ':lock:', label: 'Own MX certificate', about: 'An inbound mail server’s TLS certificate expires soon.', severity: 'warning', unit: 'days', section: 'mx' },
} as const satisfies Record<string, { emoji: string; label: string; about: string; severity: Severity; unit: string; section: Section }>;
type Kind = keyof typeof KINDS;
const isKind = (kind: string): kind is Kind => Object.hasOwn(KINDS, kind);
/** An open alert's label, as Health shows it; null for a kind this version does not know (Health leaves those out too). */
export const alertLabel = (kind: string) => isKind(kind) ? KINDS[kind].label : null;
/** What an alert's kind means, in one line (from its runbook section's first sentence). */
export const alertAbout = (kind: string) => isKind(kind) ? KINDS[kind].about : '';
const sectionOf = (key: string): Section => { const kind = key.split(':')[0]!; return isKind(kind) ? KINDS[kind].section : 'requests'; };
/** One condition that holds this tick. value is the one number that matters, in its kind's unit. */
export type Finding = { key: string; kind: Kind; severity: Severity; value: number; words: string; remindMinutes: number };

const count = (n: number) => Math.round(n).toLocaleString('en-US');
const took = (ms: number) => ms < 1_000 ? `${Math.round(ms)} ms` : span(ms / 1000);
const percent = (share: number) => `${Math.round(share * 1000) / 10}%`;
const dollars = (usd: number) => `$${usd.toFixed(2)}`;
const perSecond = (rate: number) => `${rate >= 10 ? Math.round(rate) : Math.round(rate * 10) / 10}/s`;
// Identifiers pass only as letters, digits and the punctuation of job types, error codes, IDs and route templates;
// anything else is "other". In a card they are shown as code, so Slack reads no emphasis or emoji into them.
const safe = (value: unknown) => typeof value === 'string' && /^[A-Za-z0-9_.:{}*/-]{1,120}$/.test(value) ? value : 'other';
const code = (text: string) => '`' + text + '`';
const id = (value: unknown) => code(safe(value));

type Late = { class: string; type: string; pending: number; oldestSeconds: number };
/** Eligible direct mail queued and due: how many (of the oldest DIRECT_MAIL.read), how long the oldest has waited, distinct workspaces, and whether the scan hit the read cap. */
type DirectMail = { due: number; oldestSeconds: number; workspaces?: number; capped?: boolean };
/** Failed jobs of one type with one error: how many are kept (of the newest JOBS.read), and how many failed in the last hour and half hour. */
type Failed = { type: string; error: string; failed: number; hour: number; half: number };
type CampaignRow = { id: string; workspaceId: string; state: string; total: number; prepared: number; expanded: number; canceled: number; paced: boolean; rateShare: number | null; waitingReason: string | null; waitingSeconds: number | null;
  pauseCode: string | null; pausedSeconds: number | null; quarantines: number; launchedSeconds: number | null; /** What its share of the account's rate is: CAMPAIGNS.share. */ share: keyof typeof CAMPAIGNS.share;
  /** The provider account's send rate. */ account: number | null; /** The rate the release planner reads, shown beside the others and never compared with. */ planned: number | null;
  accepted: number | null; delivered: number | null; bounced: number | null; complained: number | null };
type CounterRow = { kind: string; key: string; n: number; errors: number; ms: number; slowest: number; n5: number; errors5: number; slowest5: number; verySlow5: number; stormMinutes: number; stormRate: number; hist: number[] | null };
type Database = { heldDomains?: string[]; /** What the support AI cost since UTC midnight, in US dollars. */ supportAiToday?: number;
  /** Abuse alerts that should have gone out and have not (late: unposted past ABUSE.lateMinutes; failed; expired unposted), of them the high ones, and those posted but unconfirmed. */
  abuseUndelivered?: { late: number; failed: number; expired: number; high: number; unconfirmed?: number; limited?: number };
  abuseFailures?: Record<string,{count:number;seconds:number}> | null;
  /** Set when the isolated abuse_failures probe timed out/failed so abuse-item-failing stays blind without blinding database. */ abuseFailuresUnknown?: boolean;
  /** Sample runs in a row that set no marks: a session it can't see the start of held the write lock on sent-mail events, or the check failed. */ abuseSampleHeld?: number | null;
  /** Seconds since the oldest outstanding observation or due time, by stage. */ abuseBehind?: Record<string, number | null> | null;
  screenCalls?: { failures: number; ok: number; workspaces: number } | null;
  activeOverrides?: { id: string; key: string; value: unknown; scope: unknown; expiresAt: string }[];
  connections: number; maxConnections: number; longTransactions: number; oldestTransactionSeconds: number; slowQueries: number; lockWaits: number; sizeBytes: number };
/** What one tick measured. A probe that failed is null: unknown, which is not the same as fine. */
export type Sample = { queues: QueueSample[]; late: Late[] | null; failed: Failed[] | null; directMail?: DirectMail | null; campaigns: CampaignRow[] | null; counters: CounterRow[] | null; database: Database | null;
  /** Our own inbound mail server's hosts: absent while it is off (no NIGHTMAIL_MX_HEALTH_TOPIC), null when its read failed. */ mx?: MxSample | null };
/**
 * What the next tick compares with: how many ticks each condition has held, and each sending campaign's minute samples
 * (when, released, accepted).
 */
export type Memory = { ses?: SesMemory; mx?: MxMemory; streaks: Record<string, number>; campaigns: Record<string, [at: number, released: number, accepted: number | null][]>; criticalKeys?: string[]; criticalClears?: Record<string, number> };
export const emptyMemory = (): Memory => ({ streaks: {}, campaigns: {} });

const Queue = z.object({ name: z.string(), depth: z.number().int(), oldestSeconds: z.number().int(), behind: z.boolean(),
  wake: z.boolean().describe('A queue of wake hints for the jobs table: its depth and age are not work waiting and it never alerts. Whether work waits is in jobs[].') });
const Jobs = z.object({ type: z.string(), pending: z.number().int().describe('Due now: jobs scheduled for later are not counted. At most 5,000 are read per class.'), oldestSeconds: z.number().int(), failed: z.number().int().describe('Failed jobs still kept (30 days), of the newest 5,000: information, never an alert.'),
  failedLastHour: z.number().int().describe('Of those, the ones that failed in the last hour: what the jobs-failed alert counts.'), error: z.string().nullable().describe('The most common error among those of the last hour, else among the kept.'), behind: z.boolean() });
const Campaign = z.object({ id: z.string(), workspaceId: z.string(), state: z.string(), total: z.number().int(), released: z.number().int(),
  rate: z.number().nullable().describe('Recipients released per second, measured from the campaign’s own cursor over the last ten minutes; null until two samples exist.'),
  acceptedRate: z.number().nullable().describe('Recipients the provider accepted per second over the same minutes, from the campaign’s stored counts; null while those have not moved.'),
  entitled: z.number().nullable().describe('What it may release per second: the account’s rate, times the share a workspace of its kind gets, times the campaign’s rate share.'),
  account: z.number().nullable().describe('The provider account’s send rate.'), planned: z.number().nullable().describe('The rate the release planner reads. Shown to compare by eye; no rule uses it.'),
  etaSeconds: z.number().int().nullable(), waiting: z.string().nullable().describe('Why releasing waits (waiting_reason), or the pause code of a paused campaign.'),
  settled: z.number().int().nullable(), bounceRate: z.number().nullable().describe('Bounced ÷ (delivered + bounced), from the campaign’s stored counts.'), behind: z.boolean() });
const Route = z.object({ route: z.string().describe('Method and route template.'), count: z.number().int(), errors: z.number().int(), p50Ms: z.number().int(), p95Ms: z.number().int(), slowestMs: z.number().int(), behind: z.boolean() });
/** What Health and Glass add to an open alert, read when asked (src/operator/health/explain.ts). */
export const AlertWords = {
  about: z.string().describe('What its kind means, in one line.'),
  summary: z.string().nullable().describe('This alert in words where its key names something Nightmail can name: a campaign, a job type, a queue, a log code. Null: only its words.'),
  workspace: z.object({ id: z.string(), name: z.string() }).nullable().describe('The workspace it is about, where its key names one (a campaign\u2019s, or a workspace\u2019s requests).'),
};
const Alert = z.object({ key: z.string().describe('Stable identifier: the kind, then what the condition is about.'), kind: z.string(), label: z.string(), severity: z.enum(['critical', 'warning']),
  value: z.number().describe('The one number that matters, in unit.'), unit: z.string(), words: z.string(), since: z.string(), sentAt: z.string().nullable().describe('When its last Slack card went out. Null: none did.'),
  runbook: z.string().describe('Its section of the runbook, in the repository.'), ...AlertWords });
const Health = z.object({
  generatedAt: z.string().nullable().describe('When the last tick finished. Null: none has run yet.'), stale: z.boolean().describe('True when no tick finished in the last three minutes: the figures are old and the tick itself needs looking at.'),
  delivery: z.enum(['slack', 'off']).describe('off: no Slack webhook is configured, so alerts are only listed here.'),
  alerts: z.array(Alert).describe('The alerts that are open, oldest first.'),
  queues: z.array(Queue), jobs: z.array(Jobs).nullable(),
  directMail: z.object({ due: z.number().int().describe('Eligible due now, excluding paused or workspace-paced mail; at most 5,000 rows are read.'), oldestSeconds: z.number().int(),
    workspaces: z.number().int().optional().describe('Distinct workspaces with eligible due direct mail in the read window.'), behind: z.boolean() }).nullable().optional()
    .describe('Mail sent through the API (not campaign copies) that is queued, due and not held by its own workspace or sender limit: how many and how long the oldest has waited. Null: the probe failed.'),
  campaigns: z.array(Campaign).nullable(),
  feedbackLagSeconds: z.number().int().nullable().describe('How far behind bounces, complaints and deliveries are applied: the older of the feedback queues’ oldest message and the oldest due feedback job.'),
  routes: z.array(Route).nullable().describe('The last 15 minutes: every route that is behind, then the slowest by p95.'),
  errors: z.array(z.object({ kind: z.enum(['code', 'sqlstate', 'error']), code: z.string(), count: z.number().int() })).nullable().describe('The last 15 minutes: error codes of 5xx responses (code), database errors by SQLSTATE (sqlstate) and error-level log lines by code (error).'),
  requests: z.object({ count: z.number().int(), errors: z.number().int() }).nullable().describe('The last 15 minutes.'),
  database: z.object({ connections: z.number().int(), maxConnections: z.number().int(), longTransactions: z.number().int(), oldestTransactionSeconds: z.number().int(), slowQueries: z.number().int(), lockWaits: z.number().int(),
    sizeBytes: z.number(), diskBytes: z.number().nullable().describe('DATABASE_DISK_GB, when set.') }).nullable(),
  mx: MxHealth.nullable().optional().describe('Our own inbound mail server: both hosts as they report themselves and as the load balancer sees them. Absent or null while it is off or its read failed.'),
  settings: z.array(z.object({ feature: z.string(), settings: z.array(z.string()), reason: z.enum(['invalid', 'unsupported']).describe('invalid: set but not valid, or only in part. unsupported: valid, but this build ignores it for now (RECEIVING_MX_IGNORED).') })).optional().describe('Optional features this Worker turned off because their setting was set but not valid, or only in part (OPTIONAL_FEATURE_DISABLED in its log): their names, never a value.'),
  devClaimSuffix: z.string().optional().describe('Dev only: any workspace may claim names under this suffix (NIGHTMAIL_DEV_CLAIM_SUFFIX, DEV_CLAIMS_ON in its log). Absent when off.'),
  mxControls: z.object({ version: z.number().int(), levers: z.array(z.object({ id: z.string(), kind: z.string(), slot: z.string().nullable().describe('The slot a drain names; what a network or domain lever names is in GET /v1/operator/mx/levers.'), code: z.string(), expiresAt: z.string() })),
    slots: z.array(z.object({ slot: z.string(), version: z.number().int().nullable(), ready: z.boolean(), drained: z.boolean(), stopping: z.boolean(), ageSeconds: z.number().int().nullable(), reason: z.string().nullable(), stale: z.boolean() })) }).nullable().optional()
    .describe('Hosted: the own MX levers in force (src/operator/mx-levers.ts) and the version of the rules each slot applied at its last pull; stale: no confirmed apply for 30 seconds. Null: they could not be read.'),
  overrides: z.array(z.object({ id: z.string(), key: z.string(), value: z.unknown(), scope: z.unknown().nullable(), createdBy: z.string(), expiresAt: z.string(), version: z.number().int(), severity: z.enum(['warning', 'critical']) })).optional()
    .describe('Hosted: active break-glass runtime overrides currently in force (critical for screen.classifier=bypass_all, warning otherwise).'),
}).openapi('OperatorHealth');
type Health = z.infer<typeof Health>;
type Measured = Omit<Health, 'generatedAt' | 'stale' | 'delivery' | 'alerts' | 'settings' | 'devClaimSuffix' | 'mxControls' | 'overrides'>;
type Rollup = Measured & { memory: Memory };

/** A quantile's upper bound from a latency histogram: the bucket it falls in, or the slowest request for the last one. */
export function quantile(hist: number[], q: number, slowest: number) {
  const total = hist.reduce((sum, n) => sum + n, 0);
  let seen = 0;
  for (let i = 0; i < hist.length; i++) { seen += hist[i]!; if (seen > 0 && seen >= total * q) return Math.min(LATENCY_BUCKETS[i] ?? slowest, Math.max(slowest, 1)); }
  return 0;
}

/**
 * The rules. Pure: one tick's sample and the memory of the ticks before it give what is on the page, the conditions
 * that hold (findings) and the memory for the next tick. `now` is in seconds.
 */
export function evaluate(sample: Sample, memory: Memory, now: number, diskBytes: number | null = null, screenSettingIssues: readonly string[] = []): { rollup: Rollup; findings: Finding[]; blind: Set<Section>; blindKey: (key: string) => boolean } {
  const streaks: Record<string, number> = {}, findings: Finding[] = [], blind = new Set<Section>(), behind = new Set<string>();
  // The condition has held this many ticks in a row, this one included.
  const held = (key: string, condition: boolean, sustain: number) => { if (condition) streaks[key] = (memory.streaks[key] ?? 0) + 1; return condition && streaks[key]! >= sustain; };
  const find = (kind: Kind, subject: string | null, value: number, words: string, remindMinutes: number, severity: Severity = KINDS[kind].severity) => {
    const key = subject === null ? kind : `${kind}:${subject}`;
    findings.push({ key, kind, severity, value: Math.round(value * 1000) / 1000, words, remindMinutes }); behind.add(key);
  };

  // Each tier must hold on its own consecutive ticks; a warning streak alone cannot promote an alert.
  const ageSeverity = (key: string, age: number, rule: { warning?: number; critical?: number }, sustain: number): Severity | undefined => {
    const warning = held(key, rule.warning !== undefined && age >= rule.warning, sustain);
    return held(key + ':critical', rule.critical !== undefined && age >= rule.critical, sustain) ? 'critical' : warning ? 'warning' : undefined;
  };

  const queues = sample.queues.map(q => {
    const name = safe(q.name), dlq = name.endsWith('-dlq'), rule = QUEUES[name], oldestSeconds = Math.round(q.oldestMs / 1000), key = `${dlq ? 'dead-letters' : 'queue-behind'}:${name}`;
    if (dlq) { if (held(key, q.depth >= DLQ.depth, DLQ.sustain)) find('dead-letters', name, q.depth, `${id(name)}: ${count(q.depth)}.`, DLQ.remindMinutes); }
    else if (rule) {
      const severity = ageSeverity(key, q.depth > 0 ? oldestSeconds : 0, rule, QUEUE.sustain);
      if (severity) find('queue-behind', name, oldestSeconds, `${id(name)}: oldest ${span(oldestSeconds)}, ${count(q.depth)} waiting.`, QUEUE.remindMinutes, severity);
    }
    // A queue without a rule is shown and never alerts: the wake hints (WAKE_QUEUES), which the jobs below answer for.
    return { name, depth: q.depth, oldestSeconds, behind: behind.has(key), wake: WAKE_QUEUES.includes(name) };
  });

  let jobs: Rollup['jobs'] = null;
  if (sample.late && sample.failed) {
    const types = new Map<string, { type: string; pending: number; oldestSeconds: number; failed: number; failedLastHour: number; half: number; first: boolean; error: string | null; top: number; behind: boolean }>();
    const of = (type: string) => { const name = safe(type); let row = types.get(name); if (!row) types.set(name, row = { type: name, pending: 0, oldestSeconds: 0, failed: 0, failedLastHour: 0, half: 0, first: false, error: null, top: 0, behind: false }); return row; };
    for (const late of sample.late) {
      const row = of(late.type), rule = JOBS_LATE[late.class] ?? JOBS_LATE.other!;
      row.pending += late.pending; row.oldestSeconds = Math.max(row.oldestSeconds, late.oldestSeconds);
      const severity = ageSeverity(`jobs-behind:${row.type}`, late.oldestSeconds, rule, JOBS.sustain);
      if (severity) {
        find('jobs-behind', row.type, late.oldestSeconds, `${id(row.type)}: ${count(late.pending)}${late.pending >= JOBS.read ? '+' : ''} due, oldest ${span(late.oldestSeconds)}.`, JOBS.remindMinutes, severity);
        row.behind = true;
      }
    }
    for (const failed of sample.failed) {
      const row = of(failed.type);
      row.failed += failed.failed; row.failedLastHour += failed.hour; row.half += failed.half;
      // The error named is the commonest among the last hour's failures; without any, among what is kept.
      const weight = failed.hour ? JOBS.read + failed.hour : failed.failed;
      if (weight > row.top) { row.top = weight; row.error = failed.error ? safe(failed.error) : null; }
      if (failed.hour && (REQUESTS.errorLinesFirst as readonly string[]).includes(failed.error)) row.first = true;
    }
    // What failed in the last hour, never what is still kept from before: an alert is about now.
    for (const row of types.values()) {
      if (!row.failedLastHour || (JOBS.failedIgnored as readonly string[]).includes(row.type)) continue;
      const urgent = row.first || row.type.startsWith('campaign.');
      if (row.failedLastHour >= (urgent ? JOBS.failedCampaign : JOBS.failed) || row.half >= JOBS.failedNew) {
        find('jobs-failed', row.type, row.failedLastHour, `${id(row.type)}: ${count(row.failedLastHour)}${row.failedLastHour >= JOBS.read ? '+' : ''} failed in the last hour, mostly ${id(row.error ?? 'unknown')}.`, JOBS.failedRemindMinutes, urgent ? 'critical' : 'warning');
        row.behind = true;
      }
    }
    jobs = [...types.values()].map(({ top: _, half: __, first: ___, ...row }) => row).sort((a, b) => Number(b.behind) - Number(a.behind) || b.oldestSeconds - a.oldestSeconds || b.failedLastHour - a.failedLastHour || b.failed - a.failed);
  } else blind.add('jobs');

  let directMail: Rollup['directMail'] = null;
  if (sample.directMail) {
    const { due, oldestSeconds, workspaces } = sample.directMail;
    const capped = sample.directMail.capped === true || due >= DIRECT_MAIL.read;
    const severity = ageSeverity('mail-behind', due > 0 ? oldestSeconds : 0, DIRECT_MAIL, DIRECT_MAIL.sustain);
    if (severity) find('mail-behind', null, oldestSeconds, directMailLine(due, oldestSeconds, workspaces, capped), DIRECT_MAIL.remindMinutes, severity);
    directMail = { due, oldestSeconds, ...(workspaces === undefined ? {} : { workspaces }), behind: behind.has('mail-behind') };
  } else if (sample.directMail === null) blind.add('mail');

  const feedbackQueue = sample.queues.filter(q => q.name === 'feedback' || q.name === 'feedback-priority').map(q => Math.round(q.oldestMs / 1000));
  const feedbackJobs = sample.late?.filter(late => late.class === 'feedback').map(late => late.oldestSeconds) ?? [];
  const feedbackLagSeconds = feedbackQueue.length || sample.late ? Math.max(0, ...feedbackQueue, ...feedbackJobs) : null;

  let campaigns: Rollup['campaigns'] = null;
  const samples: Memory['campaigns'] = {};
  if (sample.campaigns) {
    const waiting = (c: CampaignRow) => c.state === 'sending' && c.waitingReason !== null && (c.waitingSeconds ?? 0) > 0;
    // A workspace's campaigns share what the workspace is entitled to: how many of them are releasing right now.
    const releasing = new Map<string, number>();
    for (const c of sample.campaigns) if (c.state === 'sending' && !waiting(c) && c.expanded < c.total) releasing.set(c.workspaceId, (releasing.get(c.workspaceId) ?? 0) + 1);
    campaigns = sample.campaigns.map(c => {
      // `expanded` is the cursor over the frozen recipients: everyone released or skipped so far (a delivered-only
      // resume skips recipients, and each skip also counts in `canceled`, so that is never subtracted again).
      const cid = safe(c.id), remaining = Math.max(0, c.total - c.expanded), flagged = findings.length;
      // What it may release: the account's rate, the share a workspace of its kind gets, then the smaller of its own
      // rate share and an even split with the workspace's other releasing campaigns. What it does release: its cursor,
      // a minute apart. The planner's own number is only shown.
      const workspace = c.account === null ? null : c.account * CAMPAIGNS.share[c.share];
      const entitled = workspace === null ? null : Math.min(workspace * (c.rateShare ?? 1), workspace / Math.max(1, releasing.get(c.workspaceId) ?? 1));
      const waits = waiting(c);
      // Measured only over minutes it was free to send: a wait, a pause or preparing starts the samples over.
      const ring = c.state === 'sending' && !waits ? [...(memory.campaigns[c.id] ?? []), [now, c.expanded, c.accepted] as Memory['campaigns'][string][number]].slice(-(CAMPAIGNS.windowMinutes + 1)) : [];
      if (ring.length) samples[c.id] = ring;
      const first = ring[0], seconds = first ? now - first[0] : 0, released = first ? Math.max(0, c.expanded - first[1]) : 0, rate = first && seconds >= 30 ? released / seconds : null;
      const acceptedRate = first && seconds >= 30 && first[2] !== null && c.accepted !== null && c.accepted > first[2] ? (c.accepted - first[2]) / seconds : null;
      const etaSeconds = rate ? Math.round(remaining / rate) : null;
      const planned = c.planned === null ? null : c.planned * (c.rateShare ?? 1);
      const against = c.account === null || entitled === null ? 'the account’s rate is unknown' : `${rate === null ? '' : `${percent(rate / c.account)} of `}the account’s ${perSecond(c.account)} (entitled to ${perSecond(entitled)}${planned !== null && planned < entitled * 0.9 ? `; the planner reads ${perSecond(planned)}` : ''})`;
      const measurable = c.state === 'sending' && !c.paced && rate !== null && remaining > 0;
      if (measurable && ((seconds >= CAMPAIGNS.stalledMinutes * 60 - 30 && released === 0)
        || (entitled !== null && entitled > 0 && seconds >= CAMPAIGNS.windowMinutes * 60 - 30 && remaining > entitled * CAMPAIGNS.tailSeconds && rate < entitled * CAMPAIGNS.slowShare)))
        find('campaign-slow', cid, rate, `${id(cid)}: ${released === 0 ? 'nothing released' : perSecond(rate)} for ${span(seconds)}, ${against}. ${count(remaining)} left.`, CAMPAIGNS.remindMinutes, released === 0 && seconds >= CAMPAIGNS.criticalStalledMinutes * 60 - 30 ? 'critical' : 'warning');
      // Long only counts when it is also slower than it is entitled to: a long send at its entitled rate is by choice.
      if (measurable && entitled !== null && entitled > 0 && rate < entitled * CAMPAIGNS.longShare && ring.length > CAMPAIGNS.etaSamples && etaSeconds !== null && etaSeconds > CAMPAIGNS.etaHours * 3600)
        find('campaign-long', cid, etaSeconds, `${id(cid)}: ${span(etaSeconds)} left at ${perSecond(rate)}, ${against}. ${count(remaining)} of ${count(c.total)} left.`, CAMPAIGNS.etaHours * 60);
      if (c.state === 'preparing' && (c.launchedSeconds ?? 0) >= CAMPAIGNS.preparingSeconds)
        find('campaign-preparing', cid, c.launchedSeconds!, `${id(cid)}: ${span(c.launchedSeconds!)}, ${count(c.prepared)} of ${count(c.total)} ready.`, CAMPAIGNS.remindMinutes);
      // How long it has waited is not stored; the streak counts the ticks, one a minute.
      const wait = `campaign-waiting:${cid}`;
      if (held(wait, waits && !(CAMPAIGNS.waitingIgnored as readonly string[]).includes(c.waitingReason!), Math.ceil((c.waitingReason === 'list_probe' ? CAMPAIGNS.probeSeconds : CAMPAIGNS.waitingSeconds) / 60)))
        find('campaign-waiting', cid, streaks[wait]! * 60, `${id(cid)}: ${id(c.waitingReason)} for ${span(streaks[wait]! * 60)}, ${span(c.waitingSeconds!)} to go. ${count(remaining)} left.`, CAMPAIGNS.remindMinutes);
      // Paused by Nightmail (a quarantine, an auto-pause, a failure), not by its owner. Open until it is resumed or
      // canceled, or a day has passed: after that it is the owner's to decide and no longer news.
      if (c.state === 'paused' && c.pauseCode !== null && c.pauseCode !== 'PAUSED_BY_USER' && (c.pausedSeconds ?? 0) < 86_400)
        find('campaign-paused', cid, remaining, `${id(cid)} of ${id(c.workspaceId)}: ${id(c.pauseCode)}${c.quarantines ? ', quarantined' : ''}. ${count(remaining)} left.`, 1_440);
      const settled = c.delivered === null || c.bounced === null ? null : c.delivered + c.bounced, bounceRate = settled ? c.bounced! / settled : null;
      if (c.state !== 'paused' && settled !== null && bounceRate !== null && settled >= CAMPAIGNS.settled && (bounceRate >= CAMPAIGNS.bounceRate || (c.complained ?? 0) / settled >= CAMPAIGNS.complaintRate))
        find('campaign-bounces', cid, bounceRate, `${id(cid)}: ${percent(bounceRate)} bounced and ${count(c.complained ?? 0)} complaints on ${count(settled)} settled.`, CAMPAIGNS.remindMinutes);
      return { id: cid, workspaceId: safe(c.workspaceId), state: c.state, total: c.total, released: c.expanded, rate, acceptedRate, entitled, account: c.account, planned,
        etaSeconds: c.state === 'sending' ? etaSeconds : null, waiting: c.state === 'paused' ? c.pauseCode : waits ? c.waitingReason : null, settled, bounceRate, behind: findings.length > flagged };
    }).sort((a, b) => Number(b.behind) - Number(a.behind));
  } else { blind.add('campaigns'); Object.assign(samples, memory.campaigns); }

  let routes: Rollup['routes'] = null, errorCodes: Rollup['errors'] = null, requests: Rollup['requests'] = null;
  if (sample.counters) {
    const of = (kind: string) => sample.counters!.filter(row => row.kind === kind);
    const all = of('route').map(row => {
      const hist = row.hist ?? [], [method = '', template = ''] = row.key.split(' '), subject = `${safe(method)}:${safe(template)}`, shown = `${safe(method)} ${safe(template)}`, p95Ms = quantile(hist, 0.95, row.slowest), flagged = findings.length;
      if (row.verySlow5 > 0 || (row.n >= REQUESTS.p95Requests && p95Ms >= REQUESTS.p95Ms))
        find('slow-requests', subject, row.slowest, `${code(shown)}: slowest ${took(row.slowest)}, p95 ${took(p95Ms)} over ${count(row.n)} in 15 min.`, REQUESTS.slowRemindMinutes);
      if ((method === 'GET' || method === 'HEAD') && row.stormMinutes >= REQUESTS.stormMinutes)
        find('request-storm', subject, row.stormRate, `${code(shown)}: ${count(row.stormRate)} a minute for ${REQUESTS.stormMinutes} minutes.`, REQUESTS.stormRemindMinutes);
      return { route: shown, count: row.n, errors: row.errors, p50Ms: quantile(hist, 0.5, row.slowest), p95Ms, slowestMs: row.slowest, behind: findings.length > flagged };
    });
    for (const row of of('read')) if (row.stormMinutes >= REQUESTS.stormMinutes)
      find('request-storm', `workspace:${safe(row.key)}`, row.stormRate, `workspace ${id(row.key)}: ${count(row.stormRate)} reads a minute for ${REQUESTS.stormMinutes} minutes.`, REQUESTS.stormRemindMinutes);
    const total5 = of('route').reduce((sum, row) => sum + row.n5, 0), errors5 = of('route').reduce((sum, row) => sum + row.errors5, 0), codes = of('code').sort((a, b) => b.n5 - a.n5);
    if (errors5 >= REQUESTS.errorsAlways || (errors5 >= REQUESTS.errors && errors5 >= total5 * REQUESTS.errorShare))
      find('server-errors', null, errors5, `${count(errors5)} of ${count(total5)} requests in 5 min (${percent(errors5 / Math.max(1, total5))})${codes[0]?.n5 ? `, mostly ${id(codes[0].key)}` : ''}.`, REQUESTS.errorRemindMinutes);
    for (const row of of('sqlstate')) {
      const rule = SQLSTATES[row.key];
      if (rule && row.n5 >= rule.count) find('database-errors', row.key, row.n5, `${rule.label} (${id(row.key)}): ${count(row.n5)} in 5 min.`, DATABASE.remindMinutes, ['25006', '53100', '53300', '58000'].includes(row.key) ? 'critical' : 'warning');
    }
    // Error-level log lines by code. A dispatcher's failed runs are counted over the whole fifteen minutes: each one
    // heals itself, so only a run of them is news.
    const lines = of('error').filter(row => !REQUESTS.errorLinesIgnored.test(row.key)), dispatcher = lines.filter(row => row.key.startsWith('DISPATCHER_')).sort((a, b) => b.n - a.n);
    const failures = dispatcher.reduce((sum, row) => sum + row.n, 0);
    if (failures >= REQUESTS.dispatcherFailures) find('dispatcher-failing', null, failures, `${count(failures)} failed runs in 15 min, mostly ${id(dispatcher[0]!.key)}.`, REQUESTS.errorRemindMinutes);
    for (const row of lines) {
      const first = (REQUESTS.errorLinesFirst as readonly string[]).includes(row.key);
      if (!row.key.startsWith('DISPATCHER_') && row.n5 >= (first ? 1 : REQUESTS.errorLines)) find('errors', safe(row.key), row.n5, `${id(row.key)}: ${count(row.n5)} in 5 min.`, REQUESTS.errorRemindMinutes, first ? 'critical' : 'warning');
    }
    routes = [...all.filter(route => route.behind), ...all.filter(route => !route.behind && route.count >= 5).sort((a, b) => b.p95Ms - a.p95Ms).slice(0, 8)];
    errorCodes = (['code', 'sqlstate', 'error'] as const).flatMap(kind => of(kind).map(row => ({ kind, code: safe(row.key), count: row.n }))).sort((a, b) => b.count - a.count).slice(0, 12);
    requests = { count: of('route').reduce((sum, row) => sum + row.n, 0), errors: of('route').reduce((sum, row) => sum + row.errors, 0) };
  } else blind.add('requests');

  let database: Rollup['database'] = null;
  if (sample.database) {
    const { heldDomains, supportAiToday, abuseUndelivered, abuseBehind, abuseFailures, abuseFailuresUnknown, abuseSampleHeld, screenCalls, activeOverrides, ...d } = sample.database;
    const screenOutage = !!screenCalls && screenCalls.failures >= SCREEN.failures && screenCalls.ok === 0 && screenCalls.workspaces >= SCREEN.workspaces;
    const screenParts: string[] = [];
    if (screenOutage) screenParts.push(`${count(screenCalls!.failures)} classifier failures and 0 ok across ${count(screenCalls!.workspaces)} workspaces in ${SCREEN.windowMinutes} min`);
    if (screenSettingIssues.length) screenParts.push(`invalid classifier setting${screenSettingIssues.length === 1 ? '' : 's'}: ${screenSettingIssues.map(id).join(', ')}`);
    if (screenParts.length) find('screen-unavailable', null, screenOutage ? screenCalls!.failures : screenSettingIssues.length, `${screenParts.join('; ')}.`, SCREEN.remindMinutes, 'critical');
    if (activeOverrides?.length) {
      const hasBypassAll = activeOverrides.some(o => o.key === 'screen.classifier' && o.value === 'bypass_all');
      find('runtime-override', null, activeOverrides.length, `${count(activeOverrides.length)} active override${activeOverrides.length === 1 ? '' : 's'}: ${activeOverrides.map(o => `${id(o.key)} ${id(String(o.value))}`).join(', ')}.`, OVERRIDES.remindMinutes, hasBypassAll ? 'critical' : 'warning');
    }
    for (const domain of heldDomains ?? []) find('link-domain-held', domain, 1, `Marketing releases using ${id(domain)} are paused after a confirmed DBL listing.`, DATABASE.remindMinutes);
    if (supportAiToday !== undefined && supportAiToday >= SUPPORT_AI.dailyLineUsd)
      find('support-ai-cost', null, supportAiToday, `${dollars(supportAiToday)} since midnight UTC, past the ${dollars(SUPPORT_AI.dailyLineUsd)} daily line.`, SUPPORT_AI.remindMinutes);
    if (abuseUndelivered) {
      // Critical while a high alert is unposted over an hour (late, failed or expired): someone must hear of that one.
      const { late, failed, expired, high, unconfirmed = 0, limited = 0 } = abuseUndelivered, n = late + failed + expired + unconfirmed + limited;
      if (n > 0) find('abuse-alerts-undelivered', null, n, `${count(n)} not delivered${high ? ` (${count(high)} high, unposted)` : ''}: ${[late && `${count(late)} unposted over ${ABUSE.lateMinutes} minutes`, failed && `${count(failed)} failed`,
        expired && `${count(expired)} expired unposted`, limited && `${count(limited)} rate limited (Slack answers 429; still waiting)`, unconfirmed && `${count(unconfirmed)} posted but unconfirmed (Slack didn't answer; check the channel)`].filter(Boolean).join(', ')}.`, ABUSE.remindMinutes, high > 0 ? 'critical' : 'warning');
    }
    if ((abuseSampleHeld ?? 0) >= ABUSE.sampleHeldRuns) find('abuse-sample-held', null, abuseSampleHeld!, `the sample set no new marks ${count(abuseSampleHeld!)} runs in a row: a database session it can't see the start of is writing sent-mail events, or its check failed (ABUSE_SAMPLE_MARKS_HELD in Workers logs). Until a run sets them, workspaces with nothing to sample are read again every run. No mail is skipped.`, ABUSE.remindMinutes);
    if (!abuseFailuresUnknown) for (const [stage, failed] of Object.entries(abuseFailures ?? {})) {
      const affected = stage==='scores' ? 'clusters cannot be scored; no alert can be raised for them'
        : stage==='links' ? 'groups cannot be formed or scored; no alert can be raised for them'
        : stage==='signIns' ? 'sign-ins cannot be folded' : 'payments cannot be folded';
      find('abuse-item-failing',stage,failed.count,`${count(failed.count)} affected: ${affected}. Oldest failure: ${span(failed.seconds)}. Retrying automatically.`,ABUSE.remindMinutes);
    }
    for (const [stage, seconds] of Object.entries(abuseBehind ?? {})) {
      const key = 'abuse-monitor-behind:'+stage;
      if (seconds !== null && (seconds > ABUSE.lagSeconds || (memory.streaks[key] && seconds > ABUSE.clearSeconds))) {
        streaks[key] = 1;
        find('abuse-monitor-behind', stage, seconds, `${stage}: oldest outstanding work has waited ${span(seconds)}.`, ABUSE.remindMinutes);
      }
    }
    if (held('database-connections', d.maxConnections > 0 && d.connections >= d.maxConnections * DATABASE.connectionShare, DATABASE.sustain))
      find('database-connections', null, d.connections, `${count(d.connections)} of ${count(d.maxConnections)}.`, DATABASE.remindMinutes);
    if (d.oldestTransactionSeconds >= DATABASE.transactionSeconds)
      find('database-transaction', null, d.oldestTransactionSeconds, `open ${span(d.oldestTransactionSeconds)}${d.longTransactions > 1 ? `, ${count(d.longTransactions)} over a minute` : ''}.`, DATABASE.remindMinutes * 2);
    if (held('database-slow-queries', d.slowQueries >= DATABASE.slowQueries, DATABASE.sustain)) find('database-slow-queries', null, d.slowQueries, `${count(d.slowQueries)} running over 30 s.`, DATABASE.remindMinutes);
    if (held('database-lock-waits', d.lockWaits >= DATABASE.lockWaits, DATABASE.sustain)) find('database-lock-waits', null, d.lockWaits, `${count(d.lockWaits)} sessions waiting on a lock.`, DATABASE.remindMinutes);
    if (diskBytes && d.sizeBytes >= diskBytes * DATABASE.diskShare) find('database-disk', null, d.sizeBytes / diskBytes, `${percent(d.sizeBytes / diskBytes)} of ${Math.round(diskBytes / 1024 ** 3)} GB.`, DATABASE.diskRemindMinutes, d.sizeBytes >= diskBytes * DATABASE.criticalDiskShare ? 'critical' : 'warning');
    database = { ...d, diskBytes };
  } else blind.add('database');

  let mx: Rollup['mx'] = null, mxMemory = memory.mx, unknownMx = new Set<string>();
  if (sample.mx) ({ mx, memory: mxMemory, unknown: unknownMx } = evaluateMx(sample.mx, memory.mx, find, held));
  else if (sample.mx === null) blind.add('mx');
  else mxMemory = undefined;
  // An alert of a host whose counts are unknown this tick neither opens nor clears.
  const blindKey = (key: string) => mxBlind(key, unknownMx) || (Boolean(sample.database?.abuseFailuresUnknown) && key.startsWith('abuse-item-failing:'));

  // A streak whose probe failed this tick is kept as it was, so one failed probe does not start every count over.
  for (const [key, n] of Object.entries(memory.streaks)) if (!(key in streaks) && (blind.has(sectionOf(key)) || blindKey(key))) streaks[key] = n;
  // Critical before warning, each in the order it was measured: what a tick posts first, and what a reader sees first.
  findings.sort((a, b) => Number(b.severity === 'critical') - Number(a.severity === 'critical'));
  return { rollup: { queues, jobs, directMail, campaigns, feedbackLagSeconds, routes, errors: errorCodes, requests, database, mx, memory: { streaks, campaigns: samples, ...(mxMemory ? { mx: mxMemory } : {}) } }, findings, blind, blindKey };
}

/** Everything the tick asks the database runs in a short transaction of its own under WRITE_LIMITS: a second for a lock, three to run. */
const bounded = <T>(db: Runtime['db'], work: (tx: DbExecutor) => Promise<T>): Promise<T> => db.transaction(async tx => { await tx.execute(WRITE_LIMITS); return work(tx); });
/** One probe: bounded, and one that fails leaves the others alone. */
async function probe<T>(db: Runtime['db'], name: string, read: (tx: DbExecutor) => Promise<T>): Promise<T | null> {
  try { return await bounded(db, read); }
  catch (error) {
    countDatabaseError(databaseCodeOf(error));
    logError(error, { code: 'HEALTH_PROBE_FAILED', probe: name }, 'warn');
    return null;
  }
}
const due = sql`CASE WHEN j.status='running' THEN j.lease_until ELSE j.available_at END`;
/** The reads of a tick, PROBES of them. Each is bounded by an index and a LIMIT (jobs, campaigns) or by a small table. */
const PROBES = 6;
function directMailQuery(config: Pick<Runtime['config'], 'multiTenant' | 'liveEnabled' | 'aws'>): SQL {
  const tick = sql`date_trunc('minute',statement_timestamp())`, burstFloor = sql`${tick}-interval '1 minute'`;
  const live = !!(config.liveEnabled && config.aws);
  if (!config.multiTenant) {
    return sql`WITH head AS MATERIALIZED (
        SELECT e.workspace_id,e.sender_id,coalesce(e.scheduled_at,e.created_at) AS due
        FROM sending_emails e
        WHERE e.status='queued' AND e.campaign_id IS NULL AND coalesce(e.scheduled_at,e.created_at)<=now()
        ORDER BY coalesce(e.scheduled_at,e.created_at),e.id LIMIT ${DIRECT_MAIL.read}
      ), active_senders AS MATERIALIZED (
        SELECT s.workspace_id,s.sender_id
        FROM (SELECT DISTINCT workspace_id,sender_id FROM head WHERE sender_id IS NOT NULL) s
        JOIN senders sp ON sp.id=s.sender_id AND sp.workspace_id=s.workspace_id AND sp.status='active'
      ), eligible AS (
        SELECT h.workspace_id,h.due FROM head h
        WHERE h.sender_id IS NULL OR EXISTS (SELECT 1 FROM active_senders a WHERE a.workspace_id=h.workspace_id AND a.sender_id=h.sender_id)
      )
      SELECT count(*)::int AS due,coalesce(greatest(0,extract(epoch FROM now()-min(due))),0)::int AS "oldestSeconds",
        count(DISTINCT workspace_id)::int AS workspaces,((SELECT count(*) FROM head)>=${DIRECT_MAIL.read}) AS capped
      FROM eligible`;
  }
  return sql`WITH head AS MATERIALIZED (
      SELECT e.workspace_id,e.region,e.sender_id,e.error_code,
        coalesce(e.scheduled_at,e.created_at) AS due,
        coalesce(e.scheduled_at,e.updated_at) AS deferred_at,
        coalesce(${heldStream(sql`e`)},true) AS held_stream,
        lower(split_part(e.from_address,'@',2)) AS domain,
        jsonb_array_length(e.to_addresses)+jsonb_array_length(e.cc_addresses)+jsonb_array_length(e.bcc_addresses) AS cost
      FROM sending_emails e
      WHERE e.status='queued' AND e.campaign_id IS NULL AND coalesce(e.scheduled_at,e.created_at)<=now()
      ORDER BY coalesce(e.scheduled_at,e.created_at),e.id LIMIT ${DIRECT_MAIL.read}
    ), active_senders AS MATERIALIZED (
      SELECT s.workspace_id,s.sender_id
      FROM (SELECT DISTINCT workspace_id,sender_id FROM head WHERE sender_id IS NOT NULL) s
      JOIN senders sp ON sp.id=s.sender_id AND sp.workspace_id=s.workspace_id AND sp.status='active'
    ), paused_regions AS MATERIALIZED (
      SELECT r.workspace_id,r.region
      FROM (SELECT DISTINCT workspace_id,region FROM head) r
      JOIN provider_connections pc ON pc.workspace_id=r.workspace_id
      JOIN provider_connection_regions pcr ON pcr.connection_id=pc.id AND pcr.region=r.region
      WHERE pcr.sending_state<>'ready' OR (pc.kind='shared' AND ${live} AND pcr.tenant_state<>'ready')
    ), domains AS MATERIALIZED (
      SELECT d.workspace_id,d.domain,coalesce(dm.used,0) AS mkt_used,coalesce(dt.used,0) AS tx_used
      FROM (SELECT DISTINCT workspace_id,domain FROM head) d
      LEFT JOIN hosted_burst_windows dm ON dm.workspace_id=d.workspace_id AND dm.scope=d.domain AND dm.minute>=${burstFloor}
      LEFT JOIN hosted_burst_windows dt ON dt.workspace_id=d.workspace_id AND dt.scope='#tx:'||d.domain AND dt.minute>=${burstFloor}
      WHERE dm.used IS NOT NULL OR dt.used IS NOT NULL
    ), owners AS MATERIALIZED (
      SELECT q.workspace_id,sp.sponsor,
        coalesce(pc.kind='byo',false) AS is_byo,
        CASE WHEN pc.kind='byo' AND jsonb_typeof(pc.health->'issues')='array' THEN pc.health->'issues' ELSE '[]'::jsonb END AS byo_issues,
        coalesce(pc.paused_at IS NOT NULL OR (pc.id IS NOT NULL AND pc.state<>'ready') OR sh.hold='pause',false) AS paused,
        CASE WHEN q.has_held_stream AND pc.paused_at IS NULL AND (pc.id IS NULL OR pc.state='ready')
          THEN coalesce(sh.hold IS NOT NULL OR (pc.kind='shared' AND (pc.marketing_held_at IS NOT NULL OR coalesce(ss.marketing_hold,false) OR ss.step IN ('restrict','pause')) AND hosted_marketing_held(q.workspace_id)),false)
          ELSE false END AS marketing_held,
        p.cap,p.tx_cap,coalesce(p.pool_paced AND g.key IS NULL,false) AS split_tx,
        coalesce(bm.used,0) AS mkt_used,coalesce(bt.used,0) AS tx_used,
        coalesce(bsm.used,0) AS sp_mkt_used,coalesce(bst.used,0) AS sp_tx_used,
        CASE WHEN g.key IS NOT NULL THEN g.cap-g.used END AS growth_left
      FROM (SELECT workspace_id,bool_or(held_stream) AS has_held_stream FROM head GROUP BY workspace_id) q
      LEFT JOIN workspaces w ON w.id=q.workspace_id
      LEFT JOIN provider_connections pc ON pc.workspace_id=q.workspace_id
      LEFT JOIN sender_standing ss ON ss.workspace_id=q.workspace_id AND pc.kind='shared'
      CROSS JOIN LATERAL (SELECT CASE WHEN pc.kind='shared' AND w.quota_sponsor IS NOT NULL AND NOT coalesce(w.exempt_hosted_quotas,false)
        AND pc.paused_at IS NULL AND pc.state='ready' THEN hosted_sponsor_hold(q.workspace_id) END AS hold) sh
      CROSS JOIN LATERAL (SELECT CASE WHEN pc.kind='shared' AND pc.paused_at IS NULL AND pc.state='ready' AND NOT coalesce(w.exempt_hosted_quotas,false)
        AND (w.send_cap_override IS NULL OR w.send_cap_override_expires_at<=now()) THEN w.quota_sponsor END AS sponsor) sp
      LEFT JOIN hosted_burst_windows bm ON bm.workspace_id=q.workspace_id AND bm.scope='' AND bm.minute>=${burstFloor} AND pc.kind='shared'
      LEFT JOIN hosted_burst_windows bt ON bt.workspace_id=q.workspace_id AND bt.scope='#tx' AND bt.minute>=${burstFloor} AND pc.kind='shared'
      LEFT JOIN hosted_burst_windows bsm ON bsm.workspace_id=sp.sponsor AND bsm.scope='#sponsor' AND bsm.minute>=${burstFloor}
      LEFT JOIN hosted_burst_windows bst ON bst.workspace_id=sp.sponsor AND bst.scope='#sponsor:tx' AND bst.minute>=${burstFloor}
      LEFT JOIN LATERAL hosted_growth(q.workspace_id) g ON pc.kind='shared' AND pc.paused_at IS NULL AND pc.state='ready'
        AND ss.growth_until>now() AND ss.growth_cap IS NOT NULL AND NOT coalesce(w.exempt_hosted_quotas,false)
      CROSS JOIN LATERAL (SELECT pc.kind='shared' AND pc.paused_at IS NULL AND pc.state='ready' AND NOT coalesce(w.exempt_hosted_quotas,false)
        AND (bm.used IS NOT NULL OR bt.used IS NOT NULL OR bsm.used IS NOT NULL OR bst.used IS NOT NULL
          OR EXISTS (SELECT 1 FROM domains d WHERE d.workspace_id=q.workspace_id)) AS active_burst) ab
      CROSS JOIN LATERAL (SELECT
        CASE WHEN ab.active_burst THEN hosted_minute_cap(q.workspace_id) END AS cap,
        CASE WHEN ab.active_burst THEN hosted_tx_minute_cap(q.workspace_id) END AS tx_cap,
        CASE WHEN ab.active_burst THEN coalesce(hosted_pool_paced(q.workspace_id),false) ELSE false END AS pool_paced) p
    ), eligible AS (
      SELECT h.workspace_id,h.due
      FROM head h
      JOIN owners o ON o.workspace_id=h.workspace_id
      LEFT JOIN domains dm ON dm.workspace_id=h.workspace_id AND dm.domain=h.domain
      CROSS JOIN LATERAL (SELECT (o.split_tx AND NOT h.held_stream) AS split) st
      CROSS JOIN LATERAL (SELECT
        CASE WHEN st.split THEN o.tx_cap ELSE o.cap END AS cap,
        CASE WHEN st.split THEN o.tx_used ELSE o.mkt_used END AS used,
        CASE WHEN st.split THEN coalesce(dm.tx_used,0) ELSE coalesce(dm.mkt_used,0) END AS dom_used,
        CASE WHEN st.split THEN o.sp_tx_used ELSE o.sp_mkt_used END AS sp_used) b
      WHERE (h.sender_id IS NULL OR EXISTS (SELECT 1 FROM active_senders a WHERE a.workspace_id=h.workspace_id AND a.sender_id=h.sender_id))
        AND NOT o.paused
        AND NOT EXISTS (SELECT 1 FROM paused_regions pr WHERE pr.workspace_id=h.workspace_id AND pr.region=h.region)
        AND NOT (o.marketing_held AND h.held_stream)
        AND NOT (o.is_byo AND (
          coalesce(h.error_code IN ('SES_ACCOUNT_SENDING_PAUSED','SES_DAILY_QUOTA_EXHAUSTED','SES_THROTTLED','SES_CREDENTIALS_INVALID','SES_UNAVAILABLE','SES_QUOTA_UNKNOWN','AWS_ACCESS_DENIED'),false)
          OR EXISTS (
            SELECT 1 FROM jsonb_array_elements(o.byo_issues) i
            WHERE i->>'code' IN ('ROLE_UNREACHABLE','STACK_DELETED')
               OR (i->>'code' IN ('ROLE_CHANGED','SENDING_PAUSED','SES_SHUTDOWN') AND i->>'region'=h.region)
          )
        ))
        AND (o.growth_left IS NULL OR (o.growth_left>0 AND h.cost<=o.growth_left))
        AND NOT coalesce(h.error_code='HOSTED_BURST_LIMIT' AND h.deferred_at>=${burstFloor},false)
        AND (b.cap IS NULL OR h.cost=0 OR (
          b.used+h.cost<=b.cap
          AND b.dom_used+h.cost<=greatest(50,b.cap/2)
          AND (o.sponsor IS NULL OR b.sp_used+h.cost<=b.cap)
        ))
    )
    SELECT count(*)::int AS due,coalesce(greatest(0,extract(epoch FROM now()-min(due))),0)::int AS "oldestSeconds",
      count(DISTINCT workspace_id)::int AS workspaces,((SELECT count(*) FROM head)>=${DIRECT_MAIL.read}) AS capped
    FROM eligible`;
}

export async function measure(runtime: Pick<Runtime, 'db' | 'config'>, queues: QueueSample[], memory: Memory): Promise<Sample> {
  const { db, config } = runtime;
  // The due head of each job class through jobs_ready_page, at most JOBS.read rows a class.
  const late = await probe(db, 'jobs_late', async tx => (await tx.execute<Late>(sql`SELECT k.class,d.type,count(*)::int AS pending,greatest(0,extract(epoch FROM now()-min(d.due)))::int AS "oldestSeconds"
    FROM unnest(${sql.param(Object.keys(JOBS_LATE))}::text[]) k(class) CROSS JOIN LATERAL (SELECT j.type,${due} AS due FROM jobs j
      WHERE public.job_class(j.type)=k.class AND j.status IN ('pending','running') AND ${due}<=now() ORDER BY ${due},j.id LIMIT ${JOBS.read}) d GROUP BY k.class,d.type`)).rows);
  // The newest failed jobs through jobs_due_idx (status, available_at), and how many of them failed in the last hour
  // and half hour: a failed job's available_at is when it failed (src/core/jobs.ts sets it, in both places a job fails).
  const failed = await probe(db, 'jobs_failed', async tx => (await tx.execute<Failed>(sql`SELECT type,coalesce(last_error,'') AS error,count(*)::int AS failed,
      count(*) FILTER (WHERE available_at>now()-make_interval(mins=>${JOBS.failedHourMinutes}))::int AS hour,count(*) FILTER (WHERE available_at>now()-make_interval(mins=>${JOBS.failedWindowMinutes}))::int AS half
    FROM (SELECT type,last_error,available_at FROM jobs WHERE status='failed' ORDER BY available_at DESC LIMIT ${JOBS.read}) f GROUP BY 1,2`)).rows);
  // Eligible direct mail that is due, oldest first, through sending_emails_direct_due (migration 594),
  // excluding mail intentionally held or paced by its own workspace/sender (matching sending/claim.ts leaseDue).
  const directMail = await probe(db, 'direct_mail', async tx => (await tx.execute<DirectMail>(directMailQuery(config))).rows[0] ?? null);
  // Campaigns that are preparing or sending, and those paused in the last day, through sending_campaigns_running. The
  // account's rate comes from the account (provider_account_limits; a self-hosted installation's own limits), and the
  // workspace's kind from its connection: never from the view the release planner reads, which is selected only to be
  // shown beside them. Outcomes are the campaign's stored counts (sending_campaigns.stats), never a count of its emails.
  const rates = config.multiTenant ? sql`LEFT JOIN regional_simulated_connections n ON n.workspace_id=c.workspace_id AND n.region=r.draft->>'region'
      LEFT JOIN provider_account_limits a ON a.aws_account_id=n.aws_account_id AND a.region=n.region LEFT JOIN regional_workspace_limits l ON l.workspace_id=c.workspace_id AND l.region=r.draft->>'region'`
    : sql`LEFT JOIN sending_region_limits a ON a.workspace_id=c.workspace_id AND a.region=r.draft->>'region' LEFT JOIN sending_region_limits l ON l.workspace_id=a.workspace_id AND l.region=a.region`;
  const share = config.multiTenant ? sql`CASE WHEN n.kind IS DISTINCT FROM 'shared' THEN 'own' WHEN (SELECT w.exempt_hosted_quotas FROM workspaces w WHERE w.id=c.workspace_id) THEN 'exempt' ELSE 'shared' END` : sql`'own'`;
  const outcome = (name: string) => sql`(SELECT sum((g->>${name})::bigint)::float8 FROM jsonb_array_elements(c.stats->'groups') g)`;
  const campaigns = await probe(db, 'campaigns', async tx => (await tx.execute<CampaignRow>(sql`SELECT c.id,c.workspace_id AS "workspaceId",c.state,c.total,c.prepared,c.expanded,c.canceled,c.pace_per_day IS NOT NULL AS paced,c.rate_share::float8 AS "rateShare",
      c.waiting_reason AS "waitingReason",extract(epoch FROM c.waiting_until-now())::int AS "waitingSeconds",c.pause_reason->>'code' AS "pauseCode",extract(epoch FROM now()-c.paused_at)::int AS "pausedSeconds",c.quarantines,
      extract(epoch FROM now()-r.created_at)::int AS "launchedSeconds",${share} AS share,a.max_send_rate::float8 AS account,l.max_send_rate::float8 AS planned,
      ${outcome('accepted')} AS accepted,${outcome('delivered')} AS delivered,${outcome('bounced')} AS bounced,${outcome('complained')} AS complained
    FROM sending_campaigns c LEFT JOIN sending_campaign_reviews r ON r.id=c.review_id ${rates}
    WHERE c.state IN ('preparing','sending') OR (c.state='paused' AND c.updated_at>now()-interval '25 hours') ORDER BY c.state DESC,c.updated_at DESC LIMIT 200`)).rows);
  // health_minutes: fifteen minutes of a table that holds two hours.
  const minute = sql`date_trunc('minute',now())`;
  const counters = await probe(db, 'requests', async tx => (await tx.execute<CounterRow>(sql`WITH m AS (SELECT *,minute>=${minute}-interval '5 minutes' AS recent,minute>=${minute}-interval '4 minutes' AND minute<${minute} AS whole
        FROM health_minutes WHERE minute>=${minute}-interval '15 minutes'),
      h AS (SELECT kind,key,array_agg(s ORDER BY i) AS hist FROM (SELECT kind,key,i,sum(v)::int AS s FROM m,unnest(m.hist) WITH ORDINALITY u(v,i) GROUP BY kind,key,i) x GROUP BY kind,key)
    SELECT m.kind,m.key,sum(m.n)::int AS n,sum(m.errors)::int AS errors,sum(m.ms)::float8 AS ms,max(m.slowest) AS slowest,coalesce(sum(m.n) FILTER (WHERE recent),0)::int AS n5,
      coalesce(sum(m.errors) FILTER (WHERE recent),0)::int AS errors5,coalesce(max(m.slowest) FILTER (WHERE recent),0) AS slowest5,coalesce(sum(m.hist[${LATENCY_BUCKETS.length + 1}]) FILTER (WHERE recent),0)::int AS "verySlow5",
      count(*) FILTER (WHERE whole AND m.n>=${REQUESTS.stormPerMinute})::int AS "stormMinutes",coalesce(round(avg(m.n) FILTER (WHERE whole AND m.n>=${REQUESTS.stormPerMinute})),0)::int AS "stormRate",
      (SELECT hist FROM h WHERE h.kind=m.kind AND h.key=m.key) AS hist
    FROM m GROUP BY m.kind,m.key`)).rows);
  const abuse = config.multiTenant && config.abuseMonitoring ? await import('../abuse/monitor.js') : null;
  const activity = sql`pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()`;
  const database = await probe(db, 'database', async tx => (await tx.execute<Database>(sql`SELECT ARRAY(SELECT subject FROM deliverability_checks WHERE held_at IS NOT NULL) AS "heldDomains",${aiCostToday} AS "supportAiToday",
      (SELECT json_build_object('late',count(*) FILTER (WHERE status='stored' AND created_at<now()-make_interval(mins=>${ABUSE.lateMinutes})),
        'failed',count(*) FILTER (WHERE status='failed' AND created_at>now()-interval '1 day'),'expired',count(*) FILTER (WHERE status='stale' AND stale_reason='expired'),
        'high',count(*) FILTER (WHERE band='high' AND ((status='stored' AND (created_at<now()-make_interval(mins=>${ABUSE.lateMinutes}) OR limited>=${ABUSE.rateLimitedMost})) OR (status='failed' AND created_at>now()-interval '1 day') OR (status='stale' AND stale_reason='expired'))),
        'limited',count(*) FILTER (WHERE status='stored' AND limited>=${ABUSE.rateLimitedMost} AND created_at>=now()-make_interval(mins=>${ABUSE.lateMinutes})),
        'unconfirmed',count(*) FILTER (WHERE status='unconfirmed' AND sent_at>now()-interval '1 day'))
        FROM abuse_alerts WHERE created_at>now()-interval '2 days') AS "abuseUndelivered",
      ${abuse?.abuseLag ?? sql`NULL`} AS "abuseBehind",${abuse ? sql`(SELECT sample_held FROM abuse_state WHERE id='monitor')` : sql`NULL`} AS "abuseSampleHeld",
      (SELECT json_build_object(
        'failures', count(*) FILTER (WHERE outcome = ANY(${sql.param([...SCREEN.outageOutcomes])}::text[]))::int,
        'ok', count(*) FILTER (WHERE outcome = 'ok')::int,
        'workspaces', count(DISTINCT workspace_id) FILTER (WHERE outcome = ANY(${sql.param([...SCREEN.outageOutcomes])}::text[]) AND workspace_id IS NOT NULL)::int
      ) FROM content_screen_calls WHERE created_at >= now() - make_interval(mins => ${SCREEN.windowMinutes})) AS "screenCalls",
      coalesce((SELECT json_agg(json_build_object('id', id, 'key', key, 'value', value, 'scope', scope, 'expiresAt', to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) ORDER BY version DESC, created_at DESC)
        FROM runtime_overrides WHERE ended_at IS NULL AND expires_at > now()), '[]'::json) AS "activeOverrides",
      (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database())::int AS connections,
      current_setting('max_connections')::int AS "maxConnections",(SELECT count(*) FROM ${activity} AND xact_start<now()-interval '1 minute')::int AS "longTransactions",
      coalesce((SELECT extract(epoch FROM now()-min(xact_start)) FROM ${activity}),0)::int AS "oldestTransactionSeconds",
      (SELECT count(*) FROM ${activity} AND state='active' AND query_start<now()-interval '30 seconds')::int AS "slowQueries",
      (SELECT count(*) FROM ${activity} AND wait_event_type='Lock')::int AS "lockWaits",pg_database_size(current_database())::float8 AS "sizeBytes"`)).rows[0] ?? null);
  if (abuse) {
    // Isolate abuse_work_versions failure lookup under its own WRITE_LIMITS (3 s) probe so it can never blind database.
    const abuseFail = await probe(db, 'abuse_failures', async tx => ({
      value: (await tx.execute<{ v: Database['abuseFailures'] }>(sql`SELECT ${abuse.abuseFailures} AS v`)).rows[0]?.v ?? null,
    }));
    if (database) {
      if (abuseFail) database.abuseFailures = abuseFail.value;
      else database.abuseFailuresUnknown = true;
    }
  }
  // Our own inbound mail server's hosts, while it reports (src/operator/health/mx.ts).
  let mx: Sample['mx'];
  if (config.mxHealthTopic) {
    // A history write rolls back independently of live MX measurement and the shared rollup/alerts.
    const folded = await probe(db, 'mx_history', tx => foldMxMinutes(tx));
    mx = await probe(db, 'mx', tx => measureMx(tx, folded?.rowCount ? undefined : memory.mx, folded !== null));
  }
  return { queues, late, failed, directMail, campaigns, counters, database, ...(mx === undefined ? {} : { mx }) };
}

function directMailLine(due: number, oldestSeconds: number, workspaces: number | undefined, capped: boolean): string {
  const plus = capped ? '+' : '', noun = due === 1 && !capped ? 'email' : 'emails', age = span(oldestSeconds);
  if (workspaces === 1) return capped
    ? `${count(due)}+ direct emails queued in at least 1 workspace (oldest ${age})`
    : `${count(due)} direct ${noun} queued in 1 workspace (oldest ${age}; other workspaces clear)`;
  if (workspaces !== undefined && workspaces > 1)
    return `${count(due)}${plus} direct emails queued across ${count(workspaces)}${plus} workspaces (oldest ${age})`;
  return `${count(due)}${plus} direct ${noun} queued (oldest ${age})`;
}
const runbookOf = (kind: Kind) => `docs/operations.md#${KINDS[kind].section === 'ses' ? 'ses-capacity' : kind}`;
const queueLabel = (key: string) => key === 'queue-behind:feedback-priority' ? 'Bounce and complaint reports' : 'Delivery reports';
export function openLine(f: Finding) {
  if (KINDS[f.kind].section === 'ses') return f.words;
  // An own-MX alert's words are its whole sentence.
  if (KINDS[f.kind].section === 'mx') return f.words.replaceAll('`', '');
  const subject = f.key.slice(f.kind.length + 1);
  switch (f.kind) {
    case 'queue-behind': return `${queueLabel(f.key)} are ${span(f.value)} behind`;
    case 'dead-letters': return `${subject} has ${count(f.value)} ${f.value === 1 ? 'message' : 'messages'} to recover`;
    case 'jobs-behind': return `${subject} jobs are ${span(f.value)} behind`;
    case 'mail-behind': return f.words;
    case 'jobs-failed': return `${count(f.value)} ${subject} ${f.value === 1 ? 'job failed' : 'jobs failed'} in the last hour`;
    case 'campaign-slow': return `Campaign ${subject} has stopped releasing mail`;
    case 'campaign-bounces': return `Campaign ${f.words.replaceAll('`', '')}`;
    case 'server-errors': return `${count(f.value)} requests failed in five minutes`;
    case 'errors': return subject === 'MAILBOX_STAGING_UNDELIVERED' ? 'An inbound mail arrival notice could not be delivered'
      : subject === 'SES_ACCOUNT_SENDING_PAUSED' ? 'SES paused sending on a platform account'
      : subject === 'SES_CREDENTIALS_INVALID' ? 'SES rejected platform AWS credentials'
      : subject === 'LINK_HOST_AUTH_FAILED' ? 'Cloudflare rejected NIGHTMAIL_LINK_SAAS_TOKEN (401/403)'
      : subject === 'SUPPORT_LOGS_AUTH_FAILED' ? 'Cloudflare rejected CF_OBSERVABILITY_TOKEN (401/403)'
      : subject === 'NOTICE_SEND_FAILED' ? 'An email about a customer’s account could not be sent'
      : `Critical error ${subject}: ${count(f.value)} in 5 min`;
    case 'database-errors': return `Database: ${SQLSTATES[subject]?.label ?? subject} (${subject})`;
    case 'database-disk': return `Database disk is ${percent(f.value)} full`;
    default: return `${KINDS[f.kind].label}: ${f.words.replaceAll('`', '')}`;
  }
}
export function clearLine(key: string, kind: Kind) {
  if (kind === 'queue-behind') return `${queueLabel(key)} have caught up`;
  if (kind === 'mail-behind') return 'Direct mail queue is clear';
  if (kind === 'database-refusing') return 'Database writes are working again';
  const subject = key.slice(kind.length + 1);
  return `Resolved: ${KINDS[kind].label.toLowerCase()}${subject ? ` (${subject})` : ''}`;
}
// The database cannot remember its own outage. Keep its most recent recovery in this process as well.
const refusing = { since: 0, sent: 0, ended: 0, lastClear: 0, clearTries: 0 };
const longMs = TICK.longMinutes * 60_000, flapMs = TICK.flapMinutes * 60_000;
const mayPage = (since: number, lastClear: number, now: number) => !lastClear || since - lastClear >= flapMs || now - since >= longMs;

export type HealthCard = { key: string; state: 'open' | 'reminder' | 'cleared'; card: SlackMessage; /** A summary card stands for these alerts too. */ covers?: string[];
  /** Posted mentioning the operator (src/operator/mention.ts) as this card, its kind and subject there. */ mention?: { kind: string; subject: string; card: SlackMessage } };
export type TickResult = { ran: boolean; ms: number; statements: number; open: number; cards: HealthCard[] };
/**
 * One tick: elect, measure, write the rollup, reconcile the alerts, post their cards. Never throws, and nothing awaits
 * it (worker.ts runs it in waitUntil after dispatch recovery; the runner in the background). Elected in the database
 * (one tick per TICK.everySeconds, whoever asks), and that first UPDATE is also the probe that tells a database
 * refusing writes: then one card says so, straight from here, and everything else waits for it to come back. Every
 * statement runs under WRITE_LIMITS; one that cannot get its lock or runs out drops this tick's sample.
 */
export async function healthTick(runtime: Pick<Runtime, 'db' | 'config'>, input: { queues?: QueueSample[] } = {}, options: { post?: HealthPost; force?: boolean } = {}): Promise<TickResult> {
  const started = Date.now(), { db, config } = runtime, url = config.operatorSlackWebhookUrl, post = options.post ?? slack, cards: HealthCard[] = [];
  const health = `${config.publicUrl.replace(/\/$/, '')}/operator?view=health`;
  const cardOf = (line: string) => slackCard(null, line, health);
  let statements = 0;
  // BEGIN, the limits and COMMIT around what each transaction runs.
  const run = <T>(inside: number, work: (tx: DbExecutor) => Promise<T>) => { statements += 3 + inside; return bounded(db, work); };
  const result = (ran: boolean, open = 0): TickResult => ({ ran, ms: Date.now() - started, statements, open, cards });
  const send = async (card: HealthCard) => {
    if (!url) return false;
    try {
      // A card that may mention the operator (a held link domain's opening card), decided once for its episode (since), so
      // a card Slack refused is posted the same way next tick (src/operator/mention.ts).
      const episode = sql`'health:'||${card.key}::text||':'||(SELECT extract(epoch FROM since)::bigint FROM health_alerts WHERE key=${card.key})::text`;
      if (card.mention) statements += 4;
      const mention = card.mention ? await mentionFor(runtime, { id: episode, kind: card.mention.kind, subject: card.mention.subject }) : null;
      let sent = card.card;
      await sendMentioned(runtime, async message => { await post(url, message); sent = message; }, card.card, mention, episode, card.mention?.card);
      cards.push({ ...card, card: sent }); return true;
    }
    catch { log('warn', { code: 'HEALTH_ALERT_FAILED', alert: card.key.split(':')[0] }); return false; }
  };
  let memory: Memory;
  try {
    const claimed = await run(1, tx => tx.execute<{ rollup: Rollup | null }>(sql`UPDATE health_state SET tick_at=now() WHERE singleton AND (${options.force === true} OR tick_at<now()-make_interval(secs=>${TICK.everySeconds})) RETURNING rollup`));
    if (!claimed.rows.length) return result(false);
    memory = { ...emptyMemory(), ...claimed.rows[0]!.rollup?.memory };
  } catch (error) {
    const sqlstate = databaseCodeOf(error);
    // The health row being locked or slow is this tick's loss, not the database refusing: skip it.
    if (!transientDatabaseError(error) || sqlstate === '55P03' || sqlstate === '57014') { logError(error, { code: 'HEALTH_TICK_SKIPPED' }, 'warn'); return result(false); }
    const now = Date.now(), since = refusing.since ||= now, seconds = Math.round((now - since) / 1000);
    refusing.ended = 0; refusing.clearTries = 0;
    log('error', { code: 'HEALTH_DATABASE_REFUSING', databaseCode: sqlstate, forSeconds: seconds });
    if (mayPage(since, refusing.lastClear, now) && now - refusing.sent >= DATABASE.remindMinutes * 60_000 &&
      await send({ key: 'database-refusing', state: refusing.sent ? 'reminder' : 'open',
        card: cardOf(`Database writes are failing: ${(sqlstate && SQLSTATES[sqlstate]?.label) || 'unreachable'}${sqlstate ? ` (${sqlstate})` : ''}`) })) refusing.sent = now;
    return result(true, 1);
  }
  try {
    if (refusing.since) {
      const ended = refusing.ended ||= Date.now();
      const gone = !refusing.sent || !url || ended - refusing.since < longMs || await send({ key: 'database-refusing', state: 'cleared', card: cardOf(clearLine('database-refusing', 'database-refusing')) });
      if (!gone && ++refusing.clearTries >= TICK.clearRetryMinutes) log('warn', { code: 'HEALTH_ALERT_DROPPED', alert: 'database-refusing' });
      if (gone || refusing.clearTries >= TICK.clearRetryMinutes) Object.assign(refusing, { since: 0, sent: 0, ended: 0, lastClear: ended, clearTries: 0 });
    }
    statements += PROBES * 4; // Each probe: BEGIN, the limits, the read, COMMIT.
    if (config.multiTenant && config.abuseMonitoring) statements += 4; // Isolated abuse_failures probe.
    // MX: the history transaction (4), then the live probe with its baseline integrity read (7).
    if (config.mxHealthTopic) statements += 11;
    const sample = await measure(runtime, input.queues ?? [], memory);
    const ses = await sesHealth(runtime, memory.ses);
    statements += ses.statements;
    const { rollup, findings, blind, blindKey } = evaluate(sample, memory, Math.floor(Date.now() / 1000), config.databaseDiskBytes ?? null, config.screenSettingIssues ?? []);
    findings.push(...ses.findings);
    if (ses.registryUnknown) blind.add('ses');
    rollup.memory.ses = ses.memory;
    // One line a minute per running campaign: what was released and accepted, how fast against what it may, and what came back.
    for (const c of rollup.campaigns ?? []) {
      const row = sample.campaigns!.find(row => safe(row.id) === c.id)!, rounded = (n: number | null) => n === null ? undefined : Math.round(n * 10) / 10;
      if (c.state !== 'paused') log('info', { code: 'CAMPAIGN_MINUTE', campaignId: c.id, workspaceId: c.workspaceId, state: c.state, total: c.total, prepared: row.prepared, released: c.released, skipped: row.canceled || undefined, rate: rounded(c.rate),
        acceptedRate: rounded(c.acceptedRate), entitledRate: rounded(c.entitled), accountRate: c.account ?? undefined, plannedRate: c.planned ?? undefined, etaSeconds: c.etaSeconds ?? undefined, waiting: c.waiting ?? undefined, accepted: row.accepted ?? undefined,
        delivered: row.delivered ?? undefined, bounced: row.bounced ?? undefined, complained: row.complained ?? undefined, feedbackLagSeconds: rollup.feedbackLagSeconds ?? undefined });
    }
    type Held = { key: string; kind: string; severity: Severity; age: number; unseen: number; sent: number | null };
    const found = new Set(findings.map(f => f.key)), now = Date.now();
    const previousCritical = new Set(memory.criticalKeys);
    const wasCritical = (alert: Held) => alert.severity === 'critical' || previousCritical.has(alert.key);
    const wasPaged = (alert: Held | undefined) => alert?.sent != null && wasCritical(alert);
    const { rows: held, recovered } = await run(findings.length ? 3 : 2, async tx => {
      const rows = (await tx.execute<Held>(sql`SELECT key,kind,severity,extract(epoch FROM now()-since)::float8 AS age,
        extract(epoch FROM now()-seen_at)::float8 AS unseen,extract(epoch FROM now()-sent_at)::float8 AS sent FROM health_alerts`)).rows;
      const disabledMx = (kind: string) => !config.mxHealthTopic && isKind(kind) && KINDS[kind].section === 'mx';
      const recovered = rows.filter(a => !disabledMx(a.kind) && !found.has(a.key) && !ses.blind.has(a.key) && !blindKey(a.key) && isKind(a.kind) && !blind.has(KINDS[a.kind].section) && a.unseen >= TICK.clearMinutes * 60);
      // Remember the highest severity across a downgrade. Only critical recoveries can mute a future critical open:
      // an escalation above a past warning is actionable immediately. This bounded memory survives Worker turnover.
      const peaks = new Set(rows.filter(a => !disabledMx(a.kind) && wasCritical(a)).map(a => a.key));
      for (const f of findings) if (f.severity === 'critical') peaks.add(f.key);
      rollup.memory.criticalKeys = [...peaks];
      const recent = rollup.memory.criticalClears = Object.fromEntries(Object.entries(memory.criticalClears ?? {}).filter(([, at]) => now - at < flapMs + longMs));
      for (const a of recovered) if (peaks.has(a.key)) recent[a.key] = now - a.unseen * 1000 + TICK.clearMinutes * 60_000;
      // The rollup; and in the same statement, minutes older than two hours folded into their hours (kept 30 days), so a
      // route's count and p95 outlive the logs. Whole hours only, so each hour folds once; most ticks fold nothing.
      await tx.execute(sql`WITH old AS (DELETE FROM health_minutes WHERE minute<date_trunc('hour',now()-make_interval(mins=>${TICK.keepMinutes})) RETURNING *),
          sums AS (SELECT date_trunc('hour',minute) AS hour,kind,key,sum(n) AS n,sum(errors) AS errors,sum(ms) AS ms,max(slowest) AS slowest FROM old WHERE kind<>'read' GROUP BY 1,2,3),
          hists AS (SELECT hour,kind,key,array_agg(s ORDER BY i) AS hist FROM (SELECT date_trunc('hour',minute) AS hour,kind,key,i,sum(v)::bigint AS s FROM old,unnest(old.hist) WITH ORDINALITY u(v,i) WHERE kind<>'read' GROUP BY 1,2,3,4) x GROUP BY 1,2,3),
          folded AS (INSERT INTO health_hours AS h (hour,kind,key,n,errors,ms,slowest,hist) SELECT s.hour,s.kind,s.key,s.n,s.errors,s.ms,s.slowest,x.hist FROM sums s LEFT JOIN hists x USING (hour,kind,key) ORDER BY 1,2,3
            ON CONFLICT (hour,kind,key) DO UPDATE SET n=h.n+excluded.n,errors=h.errors+excluded.errors,ms=h.ms+excluded.ms,slowest=greatest(h.slowest,excluded.slowest),
              hist=CASE WHEN h.hist IS NULL THEN excluded.hist WHEN excluded.hist IS NULL THEN h.hist ELSE ARRAY(SELECT a+b FROM unnest(h.hist,excluded.hist) WITH ORDINALITY u(a,b,i) ORDER BY i) END),
          aged AS (DELETE FROM health_hours WHERE hour<now()-interval '30 days')
        UPDATE health_state SET rollup=${JSON.stringify(rollup)}::jsonb,generated_at=now() WHERE singleton`);
      if (findings.length) await tx.execute(sql`INSERT INTO health_alerts AS a (key,kind,severity,value,unit,words)
        SELECT f.key,f.kind,f.severity,f.value,f.unit,f.words FROM jsonb_to_recordset(${JSON.stringify(findings.map(f => ({ key: f.key, kind: f.kind, severity: f.severity, value: f.value, unit: KINDS[f.kind].unit, words: f.words })))}::jsonb)
          f(key text,kind text,severity text,value float8,unit text,words text) ORDER BY f.key
        ON CONFLICT (key) DO UPDATE SET seen_at=now(),severity=excluded.severity,value=excluded.value,words=excluded.words,
          sent_at=CASE WHEN a.severity='warning' AND NOT (a.key=ANY(${sql.param([...previousCritical])}::text[])) THEN NULL ELSE a.sent_at END`);
      return { rows, recovered };
    });
    // The support AI past its daily line: one card to the operators' Slack that UTC day (operator-alerts.ts), however
    // many ticks find it. Health lists the warning itself.
    const spend = findings.find(f => f.kind === 'support-ai-cost');
    if (spend && url) await run(1, tx => supportCostAlert(tx, spend.value, SUPPORT_AI.dailyLineUsd));
    const known = new Map(held.map(a => [a.key, a]));
    if (ses.failure && !known.has('ses-unread:section')) log('warn', { code: 'SES_HEALTH_UNREADABLE', cause: ses.failure, ms: ses.ms, statements: ses.statements });
    const critical = findings.filter(f => f.severity === 'critical');
    const canClear = (a: Held) => wasPaged(a) && a.age - a.unseen >= TICK.longMinutes * 60;
    // As before, an overflow card stands for all its keys and only counts as sent if Slack accepted it.
    const fit = <T extends { key: string }>(state: 'open' | 'cleared', alerts: T[], room: number, line: (alert: T) => string): HealthCard[] => {
      if (!room) return [];
      const individual = alerts.length <= room ? alerts : alerts.slice(0, room - 1);
      const cards: HealthCard[] = individual.map(a => ({ key: a.key, state, card: cardOf(line(a)) }));
      const rest = alerts.slice(individual.length);
      if (rest.length) cards.push({ key: 'summary', state, covers: rest.map(a => a.key),
        card: cardOf(`${count(rest.length)} more critical alerts ${state === 'open' ? 'need attention' : 'have cleared'}`) });
      return cards;
    };
    const fresh = fit('open', critical.filter(f => {
      const a = known.get(f.key);
      return !wasPaged(a) && mayPage(now - (a?.age ?? 0) * 1000, rollup.memory.criticalClears![f.key] ?? 0, now);
    }), TICK.cards, openLine);
    const clears = fit('cleared', recovered.filter(canClear), TICK.cards - fresh.length, a => clearLine(a.key, a.kind as Kind));
    // A held link domain's opening card mentions the operator; its reminders and its cleared card never do. Mentioned, its
    // line is mrkdwn with the domain in a code span, exactly as Health has it (safe(): no backtick, no ~), only &, < and >
    // escaped, so it can be copied as it is.
    for (const card of fresh) {
      const f = critical.find(finding => finding.key === card.key);
      if (f?.kind === 'link-domain-held') card.mention = { kind: 'link_domain_held', subject: f.key.slice(f.kind.length + 1), card: { ...card.card,
        blocks: [{ ...(card.card.blocks as Record<string, unknown>[])[0], text: { type: 'mrkdwn', text: `${KINDS[f.kind].label}: ${f.words}`.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'), verbatim: true } }] } };
    }
    const reminders = critical.filter(f => { const a = known.get(f.key); return wasPaged(a) && a!.sent! >= f.remindMinutes * 60; })
      .slice(0, TICK.cards - fresh.length - clears.length).map((f): HealthCard => ({ key: f.key, state: 'reminder', card: cardOf(openLine(f)) }));
    // One after the other, inside the budget. A card that did not go out leaves its row as it was: the next tick tries again.
    const posted = new Set<string>(), deadline = Date.now() + TICK.postBudgetMs;
    for (const card of [...fresh, ...clears, ...reminders]) if (Date.now() < deadline && await send(card)) for (const key of card.covers ?? [card.key]) posted.add(`${card.state === 'cleared' ? 'cleared' : 'open'}:${key}`);
    const sent = findings.filter(finding => posted.has(`open:${finding.key}`)).map(finding => finding.key);
    // A recovery is forgotten once its card went out, or it never had one, or Slack has refused it for TICK.clearRetryMinutes;
    // a row of a kind this version does not know, at once.
    const expired = recovered.filter(alert => canClear(alert) && !!url && !posted.has(`cleared:${alert.key}`) && alert.unseen >= (TICK.clearMinutes + TICK.clearRetryMinutes) * 60);
    for (const alert of expired) log('warn', { code: 'HEALTH_ALERT_DROPPED', alert: alert.key.split(':')[0] });
    const forget = [...recovered.filter(alert => !canClear(alert) || !url || posted.has(`cleared:${alert.key}`)), ...expired, ...held.filter(alert => !isKind(alert.kind) || (!config.mxHealthTopic && KINDS[alert.kind].section === 'mx'))].map(alert => alert.key);
    if (sent.length || forget.length) await run(Number(sent.length > 0) + Number(forget.length > 0), async tx => {
      if (sent.length) await tx.execute(sql`UPDATE health_alerts SET sent_at=now() WHERE key=ANY(${sql.param(sent)}::text[])`);
      if (forget.length) await tx.execute(sql`DELETE FROM health_alerts WHERE key=ANY(${sql.param(forget)}::text[])`);
    });
    const done = result(true, findings.length);
    log('info', { code: 'HEALTH_TICK', ms: done.ms, statements, open: findings.length, cards: cards.length, blind: blind.size ? [...blind] : undefined });
    return done;
  } catch (error) {
    // Its own row locked or slow, or anything else: this tick's sample is dropped, and the next minute starts over.
    countDatabaseError(databaseCodeOf(error));
    logError(error, { code: 'HEALTH_TICK_FAILED' }, 'warn');
    return result(true);
  }
}

/** What the Health tab and an agent read: the rollup the tick wrote and the alerts that are open (two single-table reads), and Hosted, the own MX levers in force and each slot's last pull. No measuring. */
export async function readHealth(runtime: Pick<Runtime, 'db' | 'config'>): Promise<Health> {
  const utc = (column: SQL) => sql`to_char(${column} AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')`;
  const [state] = (await runtime.db.execute<{ rollup: Rollup | null; generatedAt: string | null; stale: boolean }>(sql`SELECT rollup,${utc(sql`generated_at`)} AS "generatedAt",
    coalesce(generated_at<now()-make_interval(secs=>${TICK.staleSeconds}),true) AS stale FROM health_state WHERE singleton`)).rows;
  const alerts = (await runtime.db.execute<{ key: string; kind: string; severity: Severity; value: number; unit: string; words: string; since: string; sentAt: string | null }>(sql`SELECT key,kind,severity,value,unit,words,${utc(sql`since`)} AS since,${utc(sql`sent_at`)} AS "sentAt"
    FROM health_alerts WHERE ${!!runtime.config.mxHealthTopic} OR kind NOT LIKE 'mx-%' ORDER BY since,key LIMIT 200`)).rows;
  const known = alerts.filter(alert => isKind(alert.kind)), words = await alertWords(runtime.db, known);
  const empty: Measured = { queues: [], jobs: null, campaigns: null, feedbackLagSeconds: null, routes: null, errors: null, requests: null, database: null, mx: null };
  const { memory: _, ...measured } = state?.rollup ?? { ...empty, memory: null };
  // Hosted only: a read that fails leaves the rest of the page as it is.
  const mxControls = runtime.config.mxInbound && runtime.config.multiTenant ? await (await import('../mx-levers.js')).leverHealth(runtime.db).then(health => ({ version: health.version,
    levers: health.levers.map(({ id, kind, target, code, expiresAt }) => ({ id, kind, slot: kind === 'drain' ? target : null, code, expiresAt })),
    slots: (runtime.config.mxInbound ? ['A','B'] : health.slots.map(s => s.slot)).map(slot => {
      const report = health.slots.find(s => s.slot === slot);
      const { version, ready, drained, stopping, ageSeconds, reason, stale } = report ?? {
        version: null, ready: false, drained: false, stopping: false, ageSeconds: null, reason: null, stale: true,
      };
      return { slot, version, ready, drained, stopping, ageSeconds, reason, stale };
    }) }), () => null) : undefined;
  const overrides = runtime.config.multiTenant ? await import('../overrides.js').then(async ov => {
    const rows = await ov.listRuntimeOverrides(runtime.db);
    return rows.map(({ id, key, value, scope, createdBy, expiresAt, version }) => ({ id, key, value, scope, createdBy, expiresAt, version, severity: ov.overrideSeverity(key, value) }));
  }).catch(() => undefined) : undefined;
  return { generatedAt: state?.generatedAt ?? null, stale: state?.stale ?? true, delivery: runtime.config.operatorSlackWebhookUrl ? 'slack' : 'off',
    alerts: known.map(alert => ({ ...alert, label: KINDS[alert.kind as Kind].label, about: KINDS[alert.kind as Kind].about, words: alert.words.replaceAll('`', ''), runbook: runbookOf(alert.kind as Kind),
      summary: words.get(alert.key)?.summary ?? null, workspace: words.get(alert.key)?.workspace ?? null })), ...measured, mx: runtime.config.mxHealthTopic ? measured.mx : null,
    settings: [...disabledSettings(), ...(runtime.config.screenSettingIssues ? [{ feature: 'contentScreen', settings: runtime.config.screenSettingIssues, reason: 'invalid' as const }] : [])], ...(runtime.config.devClaimSuffix ? { devClaimSuffix: runtime.config.devClaimSuffix } : {}), ...(mxControls === undefined ? {} : { mxControls }), ...(overrides === undefined ? {} : { overrides }) };
}

export function registerHealth(app: App) {
  // Who reads it (src/support/routes.ts operatorGate has already authenticated one of them). Hosted: an operator's staff session
  // (operator:read is enough), or an agent key an operator made (Operator, UI notes, Agent keys: src/operator/ui-notes.ts), so a
  // program can pull what the Slack cards push. Self-hosted: anyone signed in to the dashboard, who administers the
  // installation. Never a workspace API key or an MCP sign-in.
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'get', path: '/v1/operator/health', operationId: 'operatorGetHealth',
    description: 'The alerts that are open and what the minute health tick last measured: queues, jobs, running campaigns, request latency by route, error codes and the database. IDs and counts only. One read of two small tables, and Hosted, of the own MX levers in force and each slot\'s last pull.',
    responses: { 200: response(Health), ...errors } }), async (c: Ctx) => {
    const actor = c.get('actor');
    if (!c.env.config.multiTenant) { if (actor?.credential !== 'dashboard') throw new ApiError(403, 'OPERATOR_REQUIRED', 'Use a signed-in dashboard session.'); }
    else if (actor?.credential !== 'uiNotesKey') await (await import('../routes.js')).operatorActor(c, 'operator:read');
    return c.json(await readHealth(c.env), 200);
  });
}
