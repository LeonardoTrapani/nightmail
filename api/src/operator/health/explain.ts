import { sql } from 'drizzle-orm';
import type { Runtime } from '../../core/types.js';

// An open alert in words, for Health and Glass (operators only): read when they are asked for, never written by the tick,
// so the stored words (and the Slack cards made from them) stay what they were. Where an alert's key names something
// Nightmail can say in words, it does: a campaign by its name, why it waits and until when; a job type or a queue named;
// a log code's meaning; the workspace it is about. SES and own-MX alerts are written as whole sentences already, so their
// words are their summary. Anything else gets no summary and shows its words. Each line is at
// most about 15 words. One read of the campaigns and workspaces the keys name, by their primary keys.

/** "45 s", "13 min", "15.5 h". */
export const span = (seconds: number) => seconds < 90 ? `${Math.round(seconds)} s` : seconds < 5_400 ? `${Math.round(seconds / 60)} min` : `${Math.round(seconds / 360) / 10} h`;
const count = (n: number) => Math.round(n).toLocaleString('en-US');

// Why a campaign is held (sending_campaigns.waiting_reason), as it reads after "is".
const WAITING: Record<string, string> = {
  pacing_window: 'held by its own daily pace', ses_daily_quota: 'held by the SES daily quota', hosted_daily_quota: 'held by the sender’s daily limit',
  list_probe: 'waiting for feedback on its test batch', balance: 'waiting for account credit', feedback_lag: 'waiting for delivery reports to catch up',
  ramp: 'waiting for its next ramp step', link_record: 'waiting for a host for its unsubscribe link', link_budget: 'held by the link domain’s daily allowance',
  link_listing: 'held for a link domain review',
};
// Job types (src/dispatch.ts), as a noun before "jobs"; a type that isn't here, by its family.
const JOBS: Record<string, string> = {
  'mailbox.ingest': 'Inbound mail', 'mailbox.recoverStaging': 'Inbound mail recovery', 'mailbox.sweepStaging': 'Inbound mail sweep', 'mailbox.replayHolds': 'Held inbound mail',
  'mailbox.claimUnrouted': 'Unrouted inbound mail', 'mailbox.cleanUploads': 'Inbound upload cleanup', 'mailbox.webhook': 'Inbound webhook', 'mailbox.fanout': 'Inbound event fan-out',
  'mailbox.resumeDeliveries': 'Inbound webhook resume', 'mailbox.reconcile': 'Inbox setup', 'mailbox.syncOutbound': 'Sent mail sync', 'mail.archiveSent': 'Sent mail archive', 'mail.deleteObjects': 'Mail storage cleanup',
  'campaign.prepare': 'Campaign preparing', 'campaign.expand': 'Campaign expanding', 'campaign.run': 'Campaign sending', 'campaign.finish': 'Campaign finishing',
  'sending.release': 'Scheduled send', 'sending.campaignStats': 'Campaign stats', 'sending.cancelPage': 'Campaign cancel',
  'operation.webhook': 'Webhook delivery', 'operation.resumeDeliveries': 'Webhook resume', 'operation.ses': 'SES event', 'operation.publish': 'Event publishing', 'operation.publishBatch': 'Event publishing',
  'operation.simulatedFeedback': 'Test feedback', 'operation.simulatedFeedbackRecovery': 'Test feedback recovery',
  'domain.verify': 'Domain verification', 'domain.setupCheck': 'Domain setup check', 'domain.linkCheck': 'Link domain check', 'domain.linkCleanup': 'Link domain cleanup', 'domain.mx': 'Domain MX check',
  'domain.builtin': 'Built-in domain', 'domain.placement': 'Placement check', 'ses.provision': 'SES region setup', 'ses.discover': 'SES region discovery', 'tenant.provision': 'SES tenant setup',
  'hosted.tenantStatus': 'SES tenant status', 'hosted.trusted': 'Trusted pool setup', 'byo.verify': 'Own SES account check', 'billing.recharge': 'Auto-recharge', 'billing.notify': 'Billing email',
  'billing.restored': 'Billing restore', 'account.notify': 'Account email', 'standing.notify': 'Standing email', 'audience.newsletterReaders': 'Newsletter readers', 'audience.listRisk': 'List risk',
  'hygiene.resolveDomains': 'List domain check', 'reputation.alert': 'Reputation alert', 'operator.alert': 'Operator alert', 'abuse.alert': 'Abuse alert', 'logs.facetFold': 'Log index',
  'maintenance.deleteAttachment': 'Attachment cleanup',
};
const FAMILIES: Record<string, string> = { mailbox: 'Inbound mail', campaign: 'Campaign', sending: 'Sending', operation: 'Webhook', domain: 'Domain', ses: 'SES', byo: 'Own SES account', billing: 'Billing',
  standing: 'Standing', signups: 'Sign-up', flow: 'Flow', abuse: 'Abuse monitoring', maintenance: 'Maintenance', audience: 'Audience' };
const jobName = (type: string) => JOBS[type] ?? FAMILIES[type.split('.')[0] ?? ''] ?? null;
const QUEUES: Record<string, string> = { feedback: 'Delivery reports', webhooks: 'Webhook deliveries', work: 'Background work' };
// Error-level log codes whose meaning the code that logs them (or docs/operations.md) states.
const CODES: Record<string, string> = {
  DESTINATION_UNAVAILABLE: 'A customer’s webhook endpoint keeps failing; we retry.',
  DESTINATION_THROTTLED: 'A customer’s webhook endpoint is rate-limiting us; we retry.',
  DESTINATION_UNREACHABLE: 'A customer’s webhook endpoint can’t be reached; we retry.',
  DESTINATION_REFUSED: 'A customer’s webhook endpoint refused deliveries; they are not retried.',
  INTERRUPTED_PROVIDER_ATTEMPT: 'Sends whose SES answer was never recorded; their outcome is unknown.',
  MAILBOX_STAGING_UNDELIVERED: 'Mail arrived for a workspace, but its arrival notice was lost.',
  MAILBOX_STAGING_ENVELOPE_UNKNOWN: 'Inbound mail with no matching SES envelope; an operator must review it.',
  NOTICE_SEND_FAILED: 'An account, billing or standing email was given up on.',
  DATABASE_UNAVAILABLE: 'The database refused requests or timed out.',
  INTERNAL_ERROR: 'An unexpected server error: a bug.',
};

export type AlertWords = { summary: string | null; workspace: { id: string; name: string } | null };
type Campaign = { id: string; name: string | null; workspaceId: string; workspace: string; waiting: string | null; until: string | null; pause: string | null };
/** "17:00 UTC" today, "3 Dec, 17:00 UTC" another day. */
function at(iso: string, now: Date) {
  const d = new Date(iso), clock = d.toISOString().slice(11, 16);
  return d.toISOString().slice(0, 10) === now.toISOString().slice(0, 10) ? `${clock} UTC` : `${d.getUTCDate()} ${d.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' })}, ${clock} UTC`;
}
const firstSentence = (text: string) => (/^[^.!?]*[.!?]/.exec(text)?.[0] ?? text).trim();

/** Each alert's summary and workspace, by key. `value` is the alert's one number, in its kind's unit. */
export async function alertWords(db: Runtime['db'], alerts: readonly { key: string; kind: string; value: number; words: string }[], now = new Date()): Promise<Map<string, AlertWords>> {
  const subject = (key: string) => key.slice(key.indexOf(':') + 1);
  const campaignIds = [...new Set(alerts.filter(a => a.kind.startsWith('campaign-')).map(a => subject(a.key)))];
  const workspaceIds = [...new Set(alerts.filter(a => a.kind === 'request-storm' && subject(a.key).startsWith('workspace:')).map(a => subject(a.key).slice('workspace:'.length)))];
  const campaigns = new Map<string, Campaign>(), workspaces = new Map<string, string>();
  if (campaignIds.length) for (const c of (await db.execute<Campaign>(sql`SELECT c.id,c.draft->>'name' AS name,c.workspace_id AS "workspaceId",w.name AS workspace,c.waiting_reason AS waiting,
      to_char(c.waiting_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS until,c.pause_reason->>'message' AS pause
    FROM sending_campaigns c JOIN workspaces w ON w.id=c.workspace_id WHERE c.id IN (${sql.join(campaignIds.map(id => sql`${id}`), sql`,`)})`)).rows) campaigns.set(c.id, c);
  if (workspaceIds.length) for (const w of (await db.execute<{ id: string; name: string }>(sql`SELECT id,name FROM workspaces WHERE id IN (${sql.join(workspaceIds.map(id => sql`${id}`), sql`,`)})`)).rows) workspaces.set(w.id, w.name);
  const words = new Map<string, AlertWords>();
  for (const a of alerts) {
    const s = subject(a.key);
    let summary: string | null = null, workspace: AlertWords['workspace'] = null;
    if (a.kind.startsWith('campaign-')) {
      const c = campaigns.get(s), name = c?.name ? `“${c.name}”` : 'A campaign';
      if (c) workspace = { id: c.workspaceId, name: c.workspace };
      if (a.kind === 'campaign-waiting') { const why = c?.waiting ? WAITING[c.waiting] : undefined, until = c?.until && new Date(c.until) > now ? c.until : null
        summary = why ? `${name} is ${why}${until ? `; resumes at ${at(until, now)}` : ''}.` : null }
      else if (a.kind === 'campaign-slow') summary = `${name} is sending slower than its share allows.`;
      else if (a.kind === 'campaign-long') summary = `${name} needs ${span(a.value)} more at its current rate.`;
      else if (a.kind === 'campaign-preparing') summary = `${name} has been preparing for ${span(a.value)}.`;
      else if (a.kind === 'campaign-paused') summary = c?.pause ? `${name} was paused: ${firstSentence(c.pause)}` : `${name} was paused by Nightmail.`;
      else if (a.kind === 'campaign-bounces') summary = `${name}: ${Math.round(a.value * 1000) / 10}% of its settled mail bounced.`;
    } else if (a.kind === 'jobs-failed' || a.kind === 'jobs-behind') {
      const job = jobName(s);
      summary = !job ? null : a.kind === 'jobs-failed' ? `${job}: ${count(a.value)} jobs failed in the last hour.` : `${job}: jobs are due; the oldest waited ${span(a.value)}.`;
    } else if (a.kind === 'queue-behind' || a.kind === 'dead-letters') {
      const queue = QUEUES[s.replace(/-dlq$/, '')];
      summary = !queue ? null : a.kind === 'queue-behind' ? `${queue}: the oldest waited ${span(a.value)}.` : `${queue}: ${count(a.value)} ran out of retries.`;
    } else if (a.kind === 'errors') summary = CODES[s] ?? null;
    else if (a.kind.startsWith('ses-') || a.kind.startsWith('mx-')) summary = a.words.replaceAll('`', '');
    else if (a.kind === 'request-storm' && s.startsWith('workspace:')) { const id = s.slice('workspace:'.length), name = workspaces.get(id); if (name) workspace = { id, name }; }
    words.set(a.key, { summary, workspace });
  }
  return words;
}
