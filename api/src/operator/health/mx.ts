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
// Match the versioned shipper contract in mx-infra/host/record_model.py, including pre-lever reports.
const hostReasons = ['lookup','commit','store','scanner','draining','no_evidence','drained','config_pending','drain_probes'] as const;
const Host = z.object({
  ready: z.boolean(), reasons: z.array(z.enum(hostReasons)).max(hostReasons.length), final: z.boolean(),
  probe_state: z.enum(['ok','store_failed','commit_failed','commit_unreadable','object_mismatch','object_check_failed','db_write_failed','commit_refused',
    'object_unavailable','region_unavailable','store_exists','store_denied','store_throttled','store_refused','store_server_error','store_transport','store_timeout','store_unknown',
    'probe_timeout','probe_transport','probe_denied','probe_throttled','probe_bad_request','probe_bad_response','probe_server_error','probe_key','probe_late','probe_cut_off']).nullable(), probe_age_s: count.nullable(), probe_ms: count.nullable(),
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
// Keep a mildly ahead observation for the next tick. Longer offsets within the ingestion
// horizon wait for redelivery instead of blocking newer observations behind a future row.
const TARGET_STORE_AHEAD_MS = 5000;
const AHEAD_MS = 5 * 60_000, OLDEST_MS = 60 * 60_000;
// A report made at the greatest permitted lead can still be replayed an hour later.
const REPLAY_MS = OLDEST_MS + AHEAD_MS;
const invalid = () => new ApiError(400, 'MX_HEALTH_INVALID', 'Not a host report of our own inbound mail server.');

// boot_id is random; made_at is not an ordering fence across restarts. The database receipt time
// minus monotonic uptime bounds how late a boot could start. A measured clock bound can also
// establish how early it could start (uptime is truncated to whole seconds). Non-overlapping
// start intervals order boots even when the previous wall clock ran fast.
type BootHint = { seq: number; latest: number; earliest: number | null; seen?: number; retiredUntil?: number };
type HostEvidence = Host & { boots?: Record<string, BootHint>; ambiguous?: boolean; fence?: number; fenceUntil?: number };
type StoredHost = { boot: string | null; seq: number | null; made: number; received: number; host: HostEvidence | null; observed: number };
function bootHint(host: Host, seq: number, made: number, received: number): BootHint {
  const uptime = host.uptime_s * 1000, error = host.clock_error_ms === null ? null : Math.abs(host.clock_error_ms);
  if (error === null || made - error > received) return { seq, seen: received, latest: received - uptime, earliest: null };
  return { seq, seen: received, latest: Math.min(received, made + error) - uptime, earliest: made - error - uptime - 1000 };
}

/** Store the private ordering evidence alongside the host fields so existing 609 rows need no migration. */
async function storeHost(tx: DbExecutor, report: z.infer<typeof HostMinutes>, made: number, admitted: number) {
  await tx.execute(sql`INSERT INTO mx_hosts(slot) VALUES (${report.slot}) ON CONFLICT DO NOTHING`);
  const { rows:[row] } = await tx.execute<StoredHost>(sql`SELECT boot_id AS boot,seq::float8 AS seq,host,extract(epoch FROM statement_timestamp())::float8*1000 AS observed,
    extract(epoch FROM made_at)::float8*1000 AS made,extract(epoch FROM received_at)::float8*1000 AS received
    FROM mx_hosts WHERE slot=${report.slot} FOR UPDATE`);
  if (!row) throw new Error('MX_SLOT_MISSING');
  const received = row.observed, id = report.boot_id;
  const boots = row.host?.boots ?? {};
  if (!row.host?.boots && row.host && row.boot && row.seq !== null)
    boots[row.boot] = bootHint(row.host, row.seq, row.made, row.received);
  for (const [key, hint] of Object.entries(boots)) {
    // Older ambiguous rows have no receipt per contender. Give each a whole horizon from
    // this read; received_at belongs only to the displayed snapshot, not to its contenders.
    hint.seen ??= received;
    // Use the admission clock for expiry: a valid replay may wait for the slot lock.
    if ((hint.retiredUntil ?? hint.seen + REPLAY_MS) < admitted) delete boots[key];
  }
  const previous = boots[id];
  if (previous?.retiredUntil !== undefined || (previous && previous.seq >= report.seq)) return;
  let fence = row.host?.fence;
  let fenceUntil = fence === undefined ? undefined : row.host?.fenceUntil ?? received + REPLAY_MS;
  if (fenceUntil !== undefined && fenceUntil < admitted) { fence = undefined; fenceUntil = undefined; }
  // Bound even a restart storm. A subsequent boot must prove that it started after every
  // discarded candidate; merely losing a contender from memory must never establish readiness.
  if (!previous && Object.keys(boots).length >= 64) {
    fence = Math.max(fence ?? 0, ...Object.values(boots).map(b => b.latest));
    fenceUntil = received + REPLAY_MS;
    for (const key of Object.keys(boots)) delete boots[key];
  }
  const hint = bootHint(report.host, report.seq, made, received);
  if (previous) {
    hint.latest = Math.min(previous.latest, hint.latest);
    hint.seen = Math.max(previous.seen!, received);
  }
  if (hint.earliest !== null && hint.earliest > hint.latest) hint.earliest = null;
  boots[id] = hint;
  const candidates = Object.entries(boots).filter(([, b]) => b.retiredUntil === undefined);
  // A sole candidate after expiry is the only boot still reporting within the admissible
  // horizon. This does not certify it started later: fresh contradictory evidence can return.
  const winner = candidates.find(([key, b]) => (fence === undefined || (b.earliest !== null && b.earliest > fence)) &&
    candidates.every(([other, h]) => other === key || (b.earliest !== null && b.earliest > h.latest)))?.[0];
  if (winner) for (const [key, b] of candidates) if (key !== winner) b.retiredUntil = received + REPLAY_MS;
  // Keep the prior sample's time when only its ordering evidence changes: a late report must
  // never refresh a different boot. A contender without a provable order hides self-readiness.
  const replace = winner === id || !row.host;
  const snapshot = { ...(replace ? report.host : row.host), boots, fence, fenceUntil, ambiguous: !winner || (!replace && row.boot !== winner) };
  await tx.execute(sql`UPDATE mx_hosts SET host=${JSON.stringify(snapshot)}::jsonb,
    boot_id=CASE WHEN ${replace} THEN ${id} ELSE boot_id END, seq=CASE WHEN ${replace} THEN ${report.seq}::bigint ELSE seq END,
    made_at=CASE WHEN ${replace} THEN ${report.at}::timestamptz ELSE made_at END,
    received_at=CASE WHEN ${replace} THEN statement_timestamp() ELSE received_at END WHERE slot=${report.slot}`);
}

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
  const report = parsed.data, made = Date.parse(report.code === 'MX_HOST_MINUTES' ? report.at : report.sampledAt);
  try {
    return await runtime.db.transaction(async tx => {
      await tx.execute(WRITE_LIMITS);
      const { rows:[clock] } = await tx.execute<{ms:number}>(sql`SELECT extract(epoch FROM statement_timestamp())::float8*1000 AS ms`);
      const ahead = made - clock!.ms;
      if (ahead > AHEAD_MS || ahead < -OLDEST_MS) {
        log('warn', { code:'MX_HEALTH_OUT_OF_TIME', kind:report.code, aheadSeconds:Math.round(ahead/1000) });
        return false;
      }
      if (report.code === 'MX_TARGET_HEALTH') {
        if (ahead > TARGET_STORE_AHEAD_MS)
          throw new ApiError(503, 'MX_HEALTH_CLOCK_AHEAD', 'The target sample is ahead of database time. Retry later.', undefined, true);
        await tx.execute(sql`INSERT INTO mx_hosts AS h (slot,target_state,target_reason,target_at)
          SELECT s.slot,s.state,s.reason,${new Date(made).toISOString()}::timestamptz FROM jsonb_to_recordset(${JSON.stringify(report.slots)}::jsonb) s(slot text,state text,reason text) ORDER BY s.slot
          ON CONFLICT (slot) DO UPDATE SET target_state=excluded.target_state,target_reason=excluded.target_reason,target_at=excluded.target_at
            WHERE h.target_at IS NULL OR h.target_at<excluded.target_at`);
        return true;
      }
      // A fast report cannot place its buckets in DB time. Retain them for diagnosis, never
      // sum them as current (including later, when the DB clock catches up).
      const minutes = report.minutes.map(m => ({ minute: m.at, closed: m.closed,
        counts: ahead > 1000 || Date.parse(m.at) > clock!.ms ? { ...m, clock_ahead:true } : m }));
      await tx.execute(sql`INSERT INTO mx_host_minutes AS t (slot,boot_id,minute,seq,closed,counts,received_at)
        SELECT ${report.slot},${report.boot_id},m.minute,${report.seq},m.closed,m.counts,statement_timestamp() FROM jsonb_to_recordset(${JSON.stringify(minutes)}::jsonb) m(minute timestamptz,closed boolean,counts jsonb)
        WHERE m.minute>=date_trunc('hour',now()-make_interval(mins=>${TICK.keepMinutes})) AND m.minute<=statement_timestamp()+make_interval(secs=>${AHEAD_MS / 1000}) ORDER BY m.minute
        ON CONFLICT (slot,boot_id,minute) DO UPDATE SET seq=excluded.seq,closed=excluded.closed,counts=CASE
          WHEN t.counts ? 'clock_ahead' OR t.minute>date_trunc('minute',t.received_at) THEN excluded.counts || '{"clock_ahead":true}'::jsonb
          ELSE excluded.counts END,received_at=excluded.received_at WHERE t.seq<excluded.seq`);
      await storeHost(tx, report, made, clock!.ms);
      return true;
    });
  } catch (error) {
    // SNS tries a 5xx again for about an hour: a closed minute is told once, so it is worth the wait.
    if (transientDatabaseError(error)) throw new ApiError(503, 'MX_HEALTH_UNAVAILABLE', 'The host report could not be stored now.', undefined, true);
    throw error;
  }
}

type HostRow = { slot: Slot; uncertainThrough?: number | null; clockAhead?: boolean; madeAt: number | null; host: Host | null; targetState: string | null; targetReason: string | null; targetAt: number | null };
type MinuteRow = { slot: Slot; minute: number; counts: Minute };
/** Replies by reason over the last MX.baselineDays, both hosts together: what a surge is measured against. */
export type MxBaseline = { at: number; total: number; reasons: Record<string, number> };
/** What one tick read. now is the database's clock, in seconds. */
export type MxSample = { now: number; hosts: HostRow[]; minutes: MinuteRow[]; baseline?: MxBaseline | null };
export type MxMemory = { baseline?: MxBaseline };

const foldBefore = sql`date_trunc('hour',now()-make_interval(mins=>${TICK.keepMinutes}))`;
const baselineSince = sql`now()-make_interval(days=>${MX.baselineDays})`;

/** Even a cached baseline needs a current integrity check. Read gaps, pending minutes and (when due)
 * the totals in one snapshot: a concurrent batch is visible either as source rows or as folded hours. */
async function readBaseline(tx: DbExecutor, now: number, cached?: MxBaseline): Promise<MxBaseline | null> {
  const refresh = !cached || now - cached.at >= 3600 || !Number.isSafeInteger(cached.total);
  const { rows } = await tx.execute<{reason:string; n:number|null}>(sql`SELECT split_part(key,':',2) AS reason,
      CASE WHEN min(n)>=0 THEN sum(n)::float8 END AS n FROM health_hours
      WHERE kind='mx_reply' AND hour>=${baselineSince} AND (${refresh} OR n<0) GROUP BY 1
    UNION ALL SELECT '',NULL WHERE EXISTS (SELECT FROM mx_host_minutes WHERE minute>=date_trunc('hour',${baselineSince}) AND minute<${foldBefore})`);
  if (rows.some(r => r.n === null)) return null;
  if (!refresh) return cached;
  const total = rows.reduce((sum,r) => sum + r.n!, 0);
  return Number.isSafeInteger(total) ? { at:now, total, reasons:Object.fromEntries(rows.map(r => [r.reason,r.n!])) } : null;
}

/** The tick's read: both hosts' newest records, their last scanMinutes of minutes, and once an hour the 7-day baseline. */
export async function measureMx(tx: DbExecutor, memory: MxMemory | undefined, historyAvailable = true): Promise<MxSample> {
  const epoch = (column: string) => sql.raw(`extract(epoch FROM ${column})::float8`);
  const hosts = (await tx.execute<HostRow>(sql`SELECT slot,${epoch('least(made_at,received_at)')} AS "madeAt",made_at>received_at+interval '1 second' AS "clockAhead",CASE WHEN host->>'ambiguous'='true' THEN NULL ELSE host END AS host,
    (SELECT max(extract(epoch FROM greatest(m.minute,m.received_at)))::float8 FROM mx_host_minutes m WHERE m.slot=mx_hosts.slot
      AND (m.counts ? 'clock_ahead' OR m.minute>date_trunc('minute',m.received_at))) AS "uncertainThrough",target_state AS "targetState",target_reason AS "targetReason",${epoch('target_at')} AS "targetAt" FROM mx_hosts ORDER BY slot`)).rows;
  // A report visible to this read may have arrived after the tick's transaction began.
  const now = (await tx.execute<{ now: number }>(sql`SELECT extract(epoch FROM statement_timestamp())::float8 AS now`)).rows[0]!.now;
  // At :05 a report up to 90 seconds old can end two calendar minutes before this one.
  const oldestFreshReport = now - MX.unknownSeconds;
  const minutes = (await tx.execute<MinuteRow>(sql`SELECT slot,${epoch('minute')} AS minute,counts FROM mx_host_minutes
    WHERE minute>date_trunc('minute',to_timestamp(${oldestFreshReport}))-make_interval(mins=>${MX.scanMinutes}) AND minute<=to_timestamp(${now})
      AND NOT counts ? 'clock_ahead' AND minute<=date_trunc('minute',received_at) ORDER BY minute,slot,boot_id LIMIT 513`)).rows;
  // Never derive an all-clear from a truncated minute window.
  if (minutes.length > 512) throw new Error('MX_MINUTE_WINDOW_INCOMPLETE');
  const baseline = historyAvailable ? await readBaseline(tx, now, memory?.baseline) : null;
  return { now, hosts, minutes, baseline };
}

/** Claim a bounded batch and consume its rows and update its hours atomically. -1 in an mx_reply
 * hour means unknown, never a count. Apply the same bound to a batch and to the existing locked
 * destination: neither a later small addition nor a concurrent writer can turn a gap into a total. */
export function foldMxMinutes(tx: DbExecutor, { rows = 128, maxCount = 9223372036854775807n } = {}) {
  const limit = sql`${maxCount.toString()}::numeric`;
  return tx.execute(sql`WITH batch AS (
      SELECT slot,boot_id,minute FROM mx_host_minutes WHERE minute<${foldBefore}
      ORDER BY minute,slot,boot_id LIMIT ${rows} FOR UPDATE SKIP LOCKED),
    old AS (DELETE FROM mx_host_minutes m USING batch b
      WHERE (m.slot,m.boot_id,m.minute)=(b.slot,b.boot_id,b.minute) RETURNING m.minute,m.counts,m.received_at),
    replies AS (SELECT date_trunc('hour',minute) AS hour,r.key,
        CASE WHEN jsonb_typeof(r.value)='number' THEN r.value::numeric END AS value
      FROM old CROSS JOIN LATERAL jsonb_each(CASE WHEN NOT counts ? 'clock_ahead' AND minute<=date_trunc('minute',received_at)
        AND jsonb_typeof(counts->'replies')='object' THEN counts->'replies' ELSE '{"":null}'::jsonb END) r
      WHERE date_trunc('hour',minute)>=now()-interval '30 days'),
    counts AS (SELECT hour,key,CASE WHEN value BETWEEN 0 AND ${limit} AND value=trunc(value) THEN value::bigint ELSE -1 END AS n FROM replies)
    INSERT INTO health_hours AS h (hour,kind,key,n)
      SELECT hour,'mx_reply',key,CASE WHEN min(n)<0 OR sum(n)>${limit} THEN -1 ELSE sum(n)::bigint END
      FROM counts GROUP BY hour,key ORDER BY hour,key
    ON CONFLICT (hour,kind,key) DO UPDATE SET n=CASE WHEN h.n>=0 AND excluded.n>=0 AND h.n::numeric+excluded.n<=${limit}
      THEN h.n+excluded.n ELSE -1 END`);
}

export const MX_KINDS = ['mx-host-unknown', 'mx-not-ready', 'mx-illegal-5xx', 'mx-service-refusals', 'mx-reason-surge', 'mx-not-scanned', 'mx-staged-unconfirmed', 'mx-clock', 'mx-certificate'] as const;
export type MxKind = typeof MX_KINDS[number];
type Severity = 'critical' | 'warning';
type Find = (kind: MxKind, subject: string, value: number, words: string, remindMinutes: number, severity?: Severity) => void;
type Held = (key: string, condition: boolean, sustain: number) => boolean;

const Window = z.object({ complete: z.boolean().optional(), minutes: z.number().int(), sessions: z.number().int(), messages: z.number().int(), replies: z.number().int(), permanent: z.number().int().describe('5xx replies of the allowlist.'),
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
  const unknown = new Set<string>(), now = sample.now, baseline = sample.baseline === undefined ? memory?.baseline : sample.baseline;
  const hosts = SLOTS.map(slot => {
    const row = sample.hosts.find(h => h.slot === slot), host = row?.host ?? null, ageSeconds = row?.madeAt == null || row.clockAhead ? null : Math.max(0, Math.ceil(now - row.madeAt));
    const targetAge = row?.targetAt == null || row.targetAt > now ? null : Math.ceil(now - row.targetAt);
    const targetFresh = targetAge !== null && targetAge <= MX.unknownSeconds;
    const target = { state: targetFresh ? row!.targetState ?? 'unknown' : 'unknown',
      reason: targetFresh ? row!.targetReason : null, ageSeconds: targetAge };
    let flagged = 0;
    const raise: Find = (kind, subject, value, words, remind, severity) => { flagged++; find(kind, subject, value, words, remind, severity); };
    if (host === null || ageSeconds === null || ageSeconds > MX.unknownSeconds) {
      unknown.add(slot);
      raise('mx-host-unknown', slot, ageSeconds ?? 0, row?.clockAhead ? `Slot ${slot}'s clock was ahead when its record arrived, so its age is unknown.` : row?.host === null && ageSeconds !== null ? `Slot ${slot}'s reports do not establish which boot is current.` : ageSeconds === null ? `Slot ${slot} has sent no record yet, so its state is unknown.`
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

    // End at this slot's last fresh report. The tick can cross a minute before the gateway does.
    const current = Math.floor(row!.madeAt! / 60) * 60;
    const recent = (minutes: number) => sample.minutes.filter(m => m.slot === slot && m.minute <= current && m.minute > current - minutes * 60);
    const window = recent(MX.windowMinutes), scan = recent(MX.scanMinutes), replies = new Map<string, number>();
    // One open bucket is expected for this minute. A past bucket from *any* contributing boot
    // that never closed, or a hole in the sequence of minutes, cannot establish an all-clear.
    const complete = (rows: MinuteRow[], length: number) => (row?.uncertainThrough == null || row.uncertainThrough < current - (length-1)*60)
      && new Set(rows.map(r => r.minute)).size === length
      && rows.every(r => r.counts.gap_minutes === 0 && (r.minute === current || r.counts.closed));
    const repliesComplete = complete(window, MX.windowMinutes), scanComplete = complete(scan, MX.scanMinutes);
    if (!repliesComplete) {
      for (const kind of ['mx-illegal-5xx','mx-service-refusals','mx-reason-surge']) unknown.add(`${kind}:${slot}`);
    }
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
    if (repliesComplete && worst) raise('mx-service-refusals', slot, worst.share, `Slot ${slot} told senders to try later in ${percent(worst.share)} of its ${worst.stage} replies in ${MX.windowMinutes} min (${n(worst.deferred)} of ${n(worst.total)}), mostly ${backticks(worst.top)}.`, MX.remindMinutes);
    // A reason far above its usual share, once there is a usual to compare with.
    if (baseline === null) unknown.add(`mx-reason-surge:${slot}`);
    if (repliesComplete && baseline && baseline.total >= MX.baselineMin && total > 0) for (const [reason, value] of byReason) {
      const usual = (baseline.reasons[reason] ?? 0) / baseline.total, excess = value - MX.surgeTimes * usual * total;
      if (value / total > MX.surgeTimes * usual && excess >= (sender.has(reason) ? MX.surgeExcessSender : MX.surgeExcess))
        raise('mx-reason-surge', `${slot}:${reason}`, value, `Slot ${slot} answered ${backticks(reason)} ${n(value)} times in ${MX.windowMinutes} min, ${percent(value / total)} of its replies against ${percent(usual)} over the last ${MX.baselineDays} days.`, MX.remindMinutes);
    }
    // Checks that could not decide, of the messages that reached them.
    let notScanned = 0;
    const checksKnown = scanComplete && scan.every(m => m.counts.checks !== undefined);
    for (const check of CHECKS) {
      if (!checksKnown) { unknown.add(`mx-not-scanned:${slot}:${check}`); continue; }
      const reached = scan.reduce((sum, m) => sum + m.counts.checks![check].reached, 0), failed = scan.reduce((sum, m) => sum + m.counts.checks![check].not_evaluated, 0);
      notScanned += failed;
      if (failed >= MX.notScannedMin && failed > reached * MX.notScannedShare)
        raise('mx-not-scanned', `${slot}:${check}`, failed / Math.max(1, reached), `Slot ${slot}'s ${check} check could not decide on ${n(failed)} of ${n(reached)} messages in ${MX.scanMinutes} min (${percent(failed / Math.max(1, reached))}).`, MX.remindMinutes);
    }
    const observedStaged = scan.reduce((sum, m) => sum + (m.counts.staged_unconfirmed ?? 0), 0);
    const staged = scanComplete && scan.every(m => m.counts.staged_unconfirmed !== undefined) ? observedStaged : null;
    if (staged === null) unknown.add(`mx-staged-unconfirmed:${slot}`);
    if (observedStaged >= MX.stagedMin) raise('mx-staged-unconfirmed', slot, observedStaged, `Slot ${slot} stored ${staged === null ? 'at least ' : ''}${n(observedStaged)} messages in ${MX.scanMinutes} min whose recording was never confirmed, so their stored copies may have no receipt.`, MX.remindMinutes);

    const sum = (pick: (m: Minute) => number) => window.reduce((all, m) => all + pick(m.counts), 0);
    const top = [...replies].filter(([key]) => !normal.has(parse(key).reason)).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([reply, count]) => ({ reply, count }));
    return { slot, state: host.ready ? 'ready' as const : 'not_ready' as const, ageSeconds, reasons: host.reasons, probe: { state: host.probe_state, ageSeconds: host.probe_age_s, ms: host.probe_ms },
      uptimeSeconds: host.uptime_s, clockErrorMs: host.clock_error_ms, configVersion: host.config_version, configAgeSeconds: host.config_age_s, certDays: host.cert_days,
      budgets: BUDGETS.map(name => ({ name, used: host.budgets[name]?.used ?? null, limit: host.budgets[name]?.limit ?? null })), inFlight: host.in_flight, target,
      window: { complete: repliesComplete, minutes: new Set(window.map(m => m.minute)).size, sessions: sum(m => m.sessions_started), messages: sum(m => m.messages_started), replies: total, permanent: permanentN, illegal, deferred, notScanned: checksKnown ? notScanned : null,
        stagedUnconfirmed: staged, lookupHits: sum(m => m.lookup_hits), lookupMisses: sum(m => m.lookup_misses), acceptErrors: sum(m => m.accept_errors), top },
      behind: flagged > 0 };
  });
  return { mx: { hosts }, unknown, memory: { baseline: baseline ?? undefined } };
}

/** Whether an MX alert belongs to a slot whose counts are unknown this tick (its own unknown alert excepted). */
export const mxBlind = (key: string, unknown: ReadonlySet<string>) => {
  const [kind, slot] = key.split(':');
  return unknown.has(key) || unknown.has(`${kind}:${slot}`) || kind !== 'mx-host-unknown' && !!slot && (MX_KINDS as readonly string[]).includes(kind!) && unknown.has(slot);
};
