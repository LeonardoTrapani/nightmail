import { z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { ApiError, transientDatabaseError } from '../../core/errors.js';
import type { DbExecutor, Runtime } from '../../core/types.js';
import { log } from '../../log.js';
import { WRITE_LIMITS } from './counters.js';
import { MX, TICK } from './thresholds.js';

// Our own inbound mail server's hosts on Health. Each host (slot A or B) writes an MX_HOST record every 30 seconds with
// exact counts by minute. AWS forwards those counts, and its own view of the load balancer's targets, through one signed
// SNS topic (mx-infra/): receiveMxHealth keeps the newest record per slot, boot and minute (mx_host_minutes, mx_hosts),
// the minute health tick reads them (measureMx, evaluateMx), and GET /v1/operator/health shows both hosts. Alarms read
// only those counts, never sampled lines. Nothing here holds a message's ID, an address, a host name, an IP address or a
// hash: counts, stable reason codes, states and times only.

export const SLOTS = ['A', 'B'] as const;
type Slot = typeof SLOTS[number];
const CHECKS = ['spf', 'dkim', 'dmarc', 'spam', 'virus'] as const;
const BUDGETS = ['connections', 'spool_bytes', 'check_slots', 'auth_bytes', 'handshakes', 'rss_bytes', 'filesystem_bytes', 'filesystem_inodes', 'arriving_bytes'] as const;

const count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
/** A reason code of the registry (gateway/core/src/reason.rs): lowercase snake case. */
const code = z.string().regex(/^[a-z][a-z0-9_]{0,47}$/);
/** One reply in a minute's counts: stage/reply code:reason:whether it was written. */
const replyKey = z.string().regex(/^[a-z]{3,8}\/[2-5]\d\d:[a-z][a-z0-9_]{0,47}:(?:written|failed|none)$/);
const counts = (key: z.ZodString) => z.record(key, count).refine(map => Object.keys(map).length <= 512, 'At most 512 keys.');
const Check = z.object({ reached: count, not_evaluated: count });
const Minute = z.object({
  at: z.iso.datetime().refine(at => Date.parse(at) % 60_000 === 0, 'A whole minute.'), closed: z.boolean(), gap_minutes: count,
  sessions_started: count, sessions_ended: count, messages_started: count, messages_ended: count, accept_errors: count, lookup_hits: count, lookup_misses: count,
  replies: counts(replyKey), sessions_without_body: counts(code), sampled_out: counts(code),
  checks: z.object({ spf: Check, dkim: Check, dmarc: Check, spam: Check, virus: Check }).optional(), staged_unconfirmed: count.optional(),
});
type Minute = z.infer<typeof Minute>;
const Budget = z.object({ used: count.nullable(), limit: count.nullable() }).optional();
const Host = z.object({
  ready: z.boolean(), reasons: z.array(z.enum(['lookup','commit','store','scanner','draining'])).max(5), final: z.boolean(),
  probe_state: z.enum(['ok','store_failed','commit_failed','commit_unreadable','object_mismatch','object_check_failed','db_write_failed','commit_refused']).nullable(), probe_age_s: count.nullable(), probe_ms: count.nullable(),
  budgets: z.object({ connections: Budget, spool_bytes: Budget, check_slots: Budget, auth_bytes: Budget, handshakes: Budget, rss_bytes: Budget, filesystem_bytes: Budget, filesystem_inodes: Budget, arriving_bytes: Budget }),
  in_flight: z.object({ sessions: count, data: count, checks: count, commits: count }),
  minutes_lost: count, clock_steps_back: count, uptime_s: count,
  clock_error_ms: z.number().int().min(-1e9).max(1e9).nullable(), config_version: count.nullable(), config_age_s: count.nullable(), cert_days: z.number().int().min(-1e6).max(1e6).nullable(),
});
type Host = z.infer<typeof Host>;
/** One MX_HOST record of one slot, as mx-infra's forwarder sends it: the slot is its log group's, never the record's own word. */
const HostMinutes = z.object({ v: z.literal(1), code: z.literal('MX_HOST_MINUTES'), slot: z.enum(SLOTS), boot_id: z.string().regex(/^[0-9a-f]{32}$/), seq: count.min(1),
  at: z.iso.datetime(), host: Host, minutes: z.array(Minute).min(1).max(16) });
/** The load balancer's view of both targets, from mx-infra/monitor/targets.py once a minute. */
const TargetHealth = z.object({ v: z.literal(1), code: z.literal('MX_TARGET_HEALTH'), stage: z.string().regex(/^[a-z]{1,32}$/), sampledAt: z.iso.datetime({ offset: true }),
  slots: z.array(z.object({ slot: z.enum(SLOTS), state: z.enum(['initial', 'healthy', 'unhealthy', 'unhealthy.draining', 'unused', 'draining', 'unavailable', 'unknown']),
    reason: z.enum(['Elb.RegistrationInProgress','Elb.InitialHealthChecking','Elb.InternalError','Target.ResponseCodeMismatch','Target.Timeout','Target.FailedHealthChecks','Target.NotRegistered','Target.NotInUse','Target.InvalidState','Target.IpUnusable','Target.DeregistrationInProgress','Target.HealthCheckDisabled']).nullable() })).min(1).max(2) });
const Report = z.discriminatedUnion('code', [HostMinutes, TargetHealth]);

/** How far ahead of this server's clock a report may say it was made, and how old it may be to still count. */
const AHEAD_MS = 5 * 60_000, OLDEST_MS = 60 * 60_000;
const invalid = () => new ApiError(400, 'MX_HEALTH_INVALID', 'Not a host report of our own inbound mail server.');

/**
 * One message of the host topic, already proven to be AWS's on the pinned topic (src/ses/sns-ingress.ts). A minute is
 * replaced only by a later record of the same boot (its seq), so a record delivered twice or late never adds counts; a
 * slot's newest record is replaced only by that boot's later one or a later boot's. Minutes as old as those the tick
 * has folded into hours (TICK.keepMinutes) are not taken back. False: a report too old or too far ahead to say anything now.
 */
export async function receiveMxHealth(runtime: Pick<Runtime, 'db'>, message: string) {
  let raw: unknown;
  try { raw = JSON.parse(message); } catch { throw invalid(); }
  const parsed = Report.safeParse(raw);
  if (!parsed.success) { log('warn', { code: 'MX_HEALTH_INVALID' }); throw invalid(); }
  const report = parsed.data, made = Date.parse(report.code === 'MX_HOST_MINUTES' ? report.at : report.sampledAt), now = Date.now();
  if (made > now + (report.code === 'MX_TARGET_HEALTH' ? 0 : AHEAD_MS) || made < now - OLDEST_MS) { log('warn', { code: 'MX_HEALTH_OUT_OF_TIME', kind: report.code, aheadSeconds: Math.round((made - now) / 1000) }); return false; }
  try {
    await runtime.db.transaction(async tx => {
      await tx.execute(WRITE_LIMITS);
      if (report.code === 'MX_TARGET_HEALTH') {
        await tx.execute(sql`INSERT INTO mx_hosts AS h (slot,target_state,target_reason,target_at)
          SELECT s.slot,s.state,s.reason,${new Date(made).toISOString()}::timestamptz FROM jsonb_to_recordset(${JSON.stringify(report.slots)}::jsonb) s(slot text,state text,reason text) ORDER BY s.slot
          ON CONFLICT (slot) DO UPDATE SET target_state=excluded.target_state,target_reason=excluded.target_reason,target_at=excluded.target_at
            WHERE h.target_at IS NULL OR h.target_at<excluded.target_at`);
        return;
      }
      const minutes = report.minutes.map(m => ({ minute: m.at, closed: m.closed, counts: m }));
      await tx.execute(sql`INSERT INTO mx_host_minutes AS t (slot,boot_id,minute,seq,closed,counts)
        SELECT ${report.slot},${report.boot_id},m.minute,${report.seq},m.closed,m.counts FROM jsonb_to_recordset(${JSON.stringify(minutes)}::jsonb) m(minute timestamptz,closed boolean,counts jsonb)
        WHERE m.minute>=date_trunc('hour',now()-make_interval(mins=>${TICK.keepMinutes})) AND m.minute<=now()+make_interval(secs=>${AHEAD_MS / 1000}) ORDER BY m.minute
        ON CONFLICT (slot,boot_id,minute) DO UPDATE SET seq=excluded.seq,closed=excluded.closed,counts=excluded.counts,received_at=now() WHERE t.seq<excluded.seq`);
      await tx.execute(sql`INSERT INTO mx_hosts AS h (slot,boot_id,seq,made_at,host,received_at) VALUES (${report.slot},${report.boot_id},${report.seq},${report.at}::timestamptz,${JSON.stringify(report.host)}::jsonb,now())
        ON CONFLICT (slot) DO UPDATE SET boot_id=excluded.boot_id,seq=excluded.seq,made_at=excluded.made_at,host=excluded.host,received_at=excluded.received_at
          WHERE h.made_at IS NULL OR (h.boot_id=excluded.boot_id AND h.seq<excluded.seq) OR (h.boot_id<>excluded.boot_id AND h.made_at<excluded.made_at)`);
    });
  } catch (error) {
    // SNS tries a 5xx again for about an hour: a closed minute is told once, so it is worth the wait.
    if (transientDatabaseError(error)) throw new ApiError(503, 'MX_HEALTH_UNAVAILABLE', 'The host report could not be stored now.', undefined, true);
    throw error;
  }
  return true;
}

type HostRow = { slot: Slot; madeAt: number | null; host: Host | null; targetState: string | null; targetReason: string | null; targetAt: number | null };
type MinuteRow = { slot: Slot; minute: number; counts: Minute };
/** Replies by reason over the last MX.baselineDays, both hosts together: what a surge is measured against. */
export type MxBaseline = { at: number; total: number; reasons: Record<string, number> };
/** What one tick read. now is the database's clock, in seconds. */
export type MxSample = { now: number; hosts: HostRow[]; minutes: MinuteRow[]; baseline?: MxBaseline };
export type MxMemory = { baseline?: MxBaseline };

/** The tick's read: both hosts' newest records, their last scanMinutes of minutes, and once an hour the 7-day baseline. */
export async function measureMx(tx: DbExecutor, memory: MxMemory | undefined): Promise<MxSample> {
  const epoch = (column: string) => sql.raw(`extract(epoch FROM ${column})::float8`);
  const hosts = (await tx.execute<HostRow>(sql`SELECT slot,${epoch('least(made_at,received_at)')} AS "madeAt",host,target_state AS "targetState",target_reason AS "targetReason",${epoch('target_at')} AS "targetAt" FROM mx_hosts ORDER BY slot`)).rows;
  // A report visible to this read may have arrived after the tick's transaction began.
  const now = (await tx.execute<{ now: number }>(sql`SELECT extract(epoch FROM statement_timestamp())::float8 AS now`)).rows[0]!.now;
  const minutes = (await tx.execute<MinuteRow>(sql`SELECT slot,${epoch('minute')} AS minute,counts FROM mx_host_minutes
    WHERE minute>date_trunc('minute',to_timestamp(${now}))-make_interval(mins=>${MX.scanMinutes}) AND minute<=to_timestamp(${now}) ORDER BY minute,slot,boot_id LIMIT 513`)).rows;
  // Never derive an all-clear from a truncated minute window.
  if (minutes.length > 512) throw new Error('MX_MINUTE_WINDOW_INCOMPLETE');
  let baseline = memory?.baseline;
  if (!baseline || now - baseline.at >= 3600) {
    const rows = (await tx.execute<{ reason: string; n: number }>(sql`SELECT split_part(key,':',2) AS reason,sum(n)::float8 AS n FROM health_hours
      WHERE kind='mx_reply' AND hour>=now()-make_interval(days=>${MX.baselineDays}) GROUP BY 1`)).rows;
    baseline = { at: now, total: rows.reduce((sum, row) => sum + row.n, 0), reasons: Object.fromEntries(rows.map(row => [row.reason, row.n])) };
  }
  return { now, hosts, minutes, baseline };
}

/** Minutes old enough to be final (TICK.keepMinutes), folded into health_hours as replies by hour (kind mx_reply), then deleted. */
export const foldMxMinutes = (tx: DbExecutor) => tx.execute(sql`WITH old AS (DELETE FROM mx_host_minutes WHERE minute<date_trunc('hour',now()-make_interval(mins=>${TICK.keepMinutes})) RETURNING minute,counts),
    sums AS (SELECT date_trunc('hour',old.minute) AS hour,r.key,sum(r.value::bigint) AS n FROM old,jsonb_each_text(old.counts->'replies') r GROUP BY 1,2)
  INSERT INTO health_hours AS h (hour,kind,key,n) SELECT hour,'mx_reply',key,n FROM sums ORDER BY hour,key
  ON CONFLICT (hour,kind,key) DO UPDATE SET n=h.n+excluded.n`);

export const MX_KINDS = ['mx-host-unknown', 'mx-not-ready', 'mx-illegal-5xx', 'mx-service-refusals', 'mx-reason-surge', 'mx-not-scanned', 'mx-staged-unconfirmed', 'mx-clock', 'mx-certificate'] as const;
export type MxKind = typeof MX_KINDS[number];
type Severity = 'critical' | 'warning';
type Find = (kind: MxKind, subject: string, value: number, words: string, remindMinutes: number, severity?: Severity) => void;
type Held = (key: string, condition: boolean, sustain: number) => boolean;

const Window = z.object({ minutes: z.number().int(), sessions: z.number().int(), messages: z.number().int(), replies: z.number().int(), permanent: z.number().int().describe('5xx replies of the allowlist.'),
  illegal: z.number().int().describe('5xx replies outside the allowlist: a defect.'), deferred: z.number().int().describe('Deferrals for the server’s own sake: 451, and 421, 452 and 454 for its own state or capacity.'),
  notScanned: z.number().int().nullable().describe('Checks that came to PROCESSING_FAILED.'), stagedUnconfirmed: z.number().int().nullable(), lookupHits: z.number().int(), lookupMisses: z.number().int(), acceptErrors: z.number().int(),
  top: z.array(z.object({ reply: z.string(), count: z.number().int() })).describe('The most common replies that are not a normal outcome.') });
const MxHost = z.object({
  slot: z.enum(SLOTS), state: z.enum(['ready', 'not_ready', 'unknown']).describe(`unknown: no record from the host for over ${MX.unknownSeconds} seconds; its counts then neither open nor clear an alert.`),
  ageSeconds: z.number().int().nullable().describe('Since its newest record was made.'), reasons: z.array(z.string()).describe('Why it is not ready: the dependencies that are down, and draining.'),
  probe: z.object({ state: z.string().nullable(), ageSeconds: z.number().int().nullable(), ms: z.number().int().nullable() }),
  uptimeSeconds: z.number().int().nullable(), clockErrorMs: z.number().int().nullable(), configVersion: z.number().int().nullable(), configAgeSeconds: z.number().int().nullable(), certDays: z.number().int().nullable(),
  budgets: z.array(z.object({ name: z.string(), used: z.number().nullable(), limit: z.number().nullable() })).describe('Each budget’s use and limit; null where the host can’t tell.'),
  inFlight: z.object({ sessions: z.number().int(), data: z.number().int(), checks: z.number().int(), commits: z.number().int() }).nullable(),
  target: z.object({ state: z.string(), reason: z.string().nullable(), ageSeconds: z.number().int().nullable() }).describe(`The load balancer’s view of it, as AWS last sampled it; unknown after ${MX.unknownSeconds} seconds.`),
  window: Window.nullable().describe(`Its last ${MX.windowMinutes} minutes (${MX.scanMinutes} for checks and storage); null while it is unknown.`), behind: z.boolean() });
export const MxHealth = z.object({ hosts: z.array(MxHost) }).openapi('OperatorMxHealth');
export type MxHealth = z.infer<typeof MxHealth>;

const backticks = (text: string) => '`' + text + '`';
const percent = (share: number) => `${Math.round(share * 1000) / 10}%`;
const n = (value: number) => Math.round(value).toLocaleString('en-US');
const ago = (seconds: number) => seconds < 5_400 ? `${Math.max(1, Math.round(seconds / 60))} min` : `${Math.round(seconds / 360) / 10} h`;
const permanent = new Set(MX.PERMANENT.split(';').flatMap(group => { const [place, reasons] = group.split(':') as [string, string]; return reasons.split(',').map(reason => `${place}:${reason}`); }));
const service = new Set<string>(MX.SERVICE), sender = new Set<string>(MX.SENDER), normal = new Set<string>(MX.NORMAL);
/** Stage, reply code and reason of a reply key; whether it was written is not part of what was decided. */
const parse = (key: string) => { const [place, reason] = key.split(':') as [string, string]; const [stage, reply] = place.split('/') as [string, string]; return { place, stage, reply: Number(reply), reason }; };

/**
 * The MX rules for one tick, pure (src/operator/health/routes.ts evaluate calls it). Gives what Health shows and the
 * slots whose counts are unknown this tick: an alert of such a slot neither opens nor clears, and keeps its streak.
 * Every alert is one per slot and condition (and check or reason), so a condition that lasts keeps its key.
 */
export function evaluateMx(sample: MxSample, memory: MxMemory | undefined, find: Find, held: Held): { mx: MxHealth; unknown: Set<string>; memory: MxMemory } {
  const unknown = new Set<string>(), now = sample.now, baseline = sample.baseline ?? memory?.baseline;
  const hosts = SLOTS.map(slot => {
    const row = sample.hosts.find(h => h.slot === slot), host = row?.host ?? null, ageSeconds = row?.madeAt == null ? null : Math.max(0, Math.ceil(now - row.madeAt));
    const targetAge = row?.targetAt == null ? null : Math.max(0, Math.ceil(now - row.targetAt)), targetFresh = row?.targetAt != null && row.targetAt <= now && targetAge !== null && targetAge <= MX.unknownSeconds;
    const target = { state: targetFresh ? row!.targetState ?? 'unknown' : 'unknown', reason: targetFresh ? row!.targetReason : null, ageSeconds: targetAge };
    let flagged = 0;
    const raise: Find = (kind, subject, value, words, remind, severity) => { flagged++; find(kind, subject, value, words, remind, severity); };
    if (host === null || ageSeconds === null || ageSeconds > MX.unknownSeconds) {
      unknown.add(slot);
      raise('mx-host-unknown', slot, ageSeconds ?? 0, ageSeconds === null ? `Slot ${slot} has sent no record yet, so its state is unknown.`
        : `Slot ${slot} has sent no record for ${ago(ageSeconds)}, so its state is unknown.`, MX.remindMinutes);
      return { slot, state: 'unknown' as const, ageSeconds, reasons: [], probe: { state: null, ageSeconds: null, ms: null }, uptimeSeconds: null, clockErrorMs: null, configVersion: null, configAgeSeconds: null, certDays: null,
        budgets: [], inFlight: null, target, window: null, behind: true };
    }
    if (held(`mx-not-ready:${slot}`, !host.ready, MX.readySustain))
      raise('mx-not-ready', slot, 1, `Slot ${slot} reports it is not ready${host.reasons.length ? ` (${host.reasons.map(backticks).join(', ')})` : ''}, so it tells senders to try later.`, MX.remindMinutes);
    if (host.clock_error_ms === null) unknown.add(`mx-clock:${slot}`);
    if (host.cert_days === null) unknown.add(`mx-certificate:${slot}`);
    if (host.clock_error_ms !== null && held(`mx-clock:${slot}`, Math.abs(host.clock_error_ms) > MX.clockMs, MX.clockTicks))
      raise('mx-clock', slot, Math.abs(host.clock_error_ms), `Slot ${slot}'s clock uncertainty is ${n(Math.abs(host.clock_error_ms))} ms, more than ${MX.clockMs} ms, so its times can't be compared with ours.`, MX.remindMinutes);
    if (host.cert_days !== null && host.cert_days < MX.certWarnDays)
      raise('mx-certificate', slot, host.cert_days, `Slot ${slot}'s TLS certificate ${host.cert_days < 0 ? 'has expired' : `expires in ${host.cert_days} ${host.cert_days === 1 ? 'day' : 'days'}`}.`, MX.remindMinutes, host.cert_days < MX.certPageDays ? 'critical' : 'warning');

    // Its counts: the rows of every boot of the slot, each once.
    const recent = (minutes: number) => sample.minutes.filter(m => m.slot === slot && m.minute > Math.floor(now / 60) * 60 - minutes * 60);
    const window = recent(MX.windowMinutes), scan = recent(MX.scanMinutes), replies = new Map<string, number>();
    for (const m of window) for (const [key, value] of Object.entries(m.counts.replies)) replies.set(key, (replies.get(key) ?? 0) + value);
    let total = 0, permanentN = 0, illegal = 0, deferred = 0, topIllegal = '', topIllegalN = 0;
    const byStage = new Map<string, { total: number; deferred: number; top: string; topN: number }>(), byReason = new Map<string, number>();
    for (const [key, value] of replies) {
      const { place, stage, reply, reason } = parse(key);
      total += value;
      if (!normal.has(reason)) byReason.set(reason, (byReason.get(reason) ?? 0) + value);
      let s = byStage.get(stage);
      if (!s) byStage.set(stage, s = { total: 0, deferred: 0, top: '', topN: 0 });
      s.total += value;
      if (reply >= 500 && permanent.has(`${place}:${reason}`)) permanentN += value;
      else if (reply >= 500) { illegal += value; if (value > topIllegalN) { topIllegal = `${place}:${reason}`; topIllegalN = value; } }
      if (reply === 451 || ((reply === 421 || reply === 452 || reply === 454) && service.has(reason))) {
        deferred += value; s.deferred += value;
        if (value > s.topN) { s.top = `${place}:${reason}`; s.topN = value; }
      }
    }
    // A permanent refusal outside the allowlist pages at its first: the server must never say that.
    if (illegal > 0) raise('mx-illegal-5xx', slot, illegal, `Slot ${slot} refused mail for good ${n(illegal)} ${illegal === 1 ? 'time' : 'times'} in ${MX.windowMinutes} min with a reply it must never give, mostly ${backticks(topIllegal)}.`, MX.remindMinutes, 'critical');
    // Deferrals for its own sake, by the stage they answered: the worst stage.
    const worst = [...byStage].map(([stage, s]) => ({ stage, ...s, share: s.total ? s.deferred / s.total : 0 }))
      .filter(s => (s.share > MX.serviceShare && s.deferred >= MX.serviceMin) || (s.share > MX.sparseShare && s.deferred >= MX.sparseMin)).sort((a, b) => b.share - a.share)[0];
    if (worst) raise('mx-service-refusals', slot, worst.share, `Slot ${slot} told senders to try later in ${percent(worst.share)} of its ${worst.stage} replies in ${MX.windowMinutes} min (${n(worst.deferred)} of ${n(worst.total)}), mostly ${backticks(worst.top)}.`, MX.remindMinutes);
    // A reason far above its usual share, once there is a usual to compare with.
    if (baseline && baseline.total >= MX.baselineMin && total > 0) for (const [reason, value] of byReason) {
      const usual = (baseline.reasons[reason] ?? 0) / baseline.total, excess = value - MX.surgeTimes * usual * total;
      if (value / total > MX.surgeTimes * usual && excess >= (sender.has(reason) ? MX.surgeExcessSender : MX.surgeExcess))
        raise('mx-reason-surge', `${slot}:${reason}`, value, `Slot ${slot} answered ${backticks(reason)} ${n(value)} times in ${MX.windowMinutes} min, ${percent(value / total)} of its replies against ${percent(usual)} over the last ${MX.baselineDays} days.`, MX.remindMinutes);
    }
    // Checks that could not decide, of the messages that reached them.
    let notScanned = 0;
    const checksKnown = scan.length > 0 && scan.every(m => m.counts.checks !== undefined);
    for (const check of CHECKS) {
      if (!checksKnown) { unknown.add(`mx-not-scanned:${slot}:${check}`); continue; }
      const reached = scan.reduce((sum, m) => sum + m.counts.checks![check].reached, 0), failed = scan.reduce((sum, m) => sum + m.counts.checks![check].not_evaluated, 0);
      notScanned += failed;
      if (failed >= MX.notScannedMin && failed > reached * MX.notScannedShare)
        raise('mx-not-scanned', `${slot}:${check}`, failed / Math.max(1, reached), `Slot ${slot}'s ${check} check could not decide on ${n(failed)} of ${n(reached)} messages in ${MX.scanMinutes} min (${percent(failed / Math.max(1, reached))}).`, MX.remindMinutes);
    }
    const staged = scan.length > 0 && scan.every(m => m.counts.staged_unconfirmed !== undefined)
      ? scan.reduce((sum, m) => sum + m.counts.staged_unconfirmed!, 0) : null;
    if (staged === null) unknown.add(`mx-staged-unconfirmed:${slot}`);
    if (staged !== null && staged >= MX.stagedMin) raise('mx-staged-unconfirmed', slot, staged, `Slot ${slot} stored ${n(staged)} messages in ${MX.scanMinutes} min whose recording was never confirmed, so their stored copies may have no receipt.`, MX.remindMinutes);

    const sum = (pick: (m: Minute) => number) => window.reduce((all, m) => all + pick(m.counts), 0);
    const top = [...replies].filter(([key]) => !normal.has(parse(key).reason)).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([reply, count]) => ({ reply, count }));
    return { slot, state: host.ready ? 'ready' as const : 'not_ready' as const, ageSeconds, reasons: host.reasons, probe: { state: host.probe_state, ageSeconds: host.probe_age_s, ms: host.probe_ms },
      uptimeSeconds: host.uptime_s, clockErrorMs: host.clock_error_ms, configVersion: host.config_version, configAgeSeconds: host.config_age_s, certDays: host.cert_days,
      budgets: BUDGETS.map(name => ({ name, used: host.budgets[name]?.used ?? null, limit: host.budgets[name]?.limit ?? null })), inFlight: host.in_flight, target,
      window: { minutes: new Set(window.map(m => m.minute)).size, sessions: sum(m => m.sessions_started), messages: sum(m => m.messages_started), replies: total, permanent: permanentN, illegal, deferred, notScanned: checksKnown ? notScanned : null,
        stagedUnconfirmed: staged, lookupHits: sum(m => m.lookup_hits), lookupMisses: sum(m => m.lookup_misses), acceptErrors: sum(m => m.accept_errors), top },
      behind: flagged > 0 };
  });
  return { mx: { hosts }, unknown, memory: { baseline } };
}

/** Whether an MX alert belongs to a slot whose counts are unknown this tick (its own unknown alert excepted). */
export const mxBlind = (key: string, unknown: ReadonlySet<string>) => {
  const [kind, slot] = key.split(':');
  return unknown.has(key) || kind !== 'mx-host-unknown' && !!slot && (MX_KINDS as readonly string[]).includes(kind!) && unknown.has(slot);
};
