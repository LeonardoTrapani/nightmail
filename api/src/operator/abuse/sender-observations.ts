import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { bounded, excluded, floorOf, lockGuards, registrableDomain, utc, workspaceExcluded, type AbuseTx, type Cut, type Guard, type Hosted } from './monitor.js';
import { linesDigest, meetsRule, SENDER_RULES, type SenderCounts, type SenderObservationLines, type SenderRule } from './sender-observation-lines.js';
import { accessed } from './clusters.js';
import { ownWorkspace } from './alerts.js';
import { databaseCodeOf, errors } from '../../core/errors.js';
import { response, security } from '../../core/http.js';
import { log } from '../../log.js';
import type { App } from '../../core/types.js';
import { operatorActor } from '../routes.js';

// Abuse monitoring, part 4: sender observations. A cluster (clusters.ts) needs two accounts; this looks at one new Hosted
// sender on its own. The hourly job counts a workspace's first mail (how many people, how much of it is labelled
// marketing, is plain text alone, has a way to unsubscribe) and records the first email at which the counts meet a rule's
// lines, with those counts. It then follows what the workspace sends on later days, beside what a daily limit would have
// kept back, so a limit can be judged on what happened before there is one.
//
// Observation only. Nothing here refuses, holds, slows or limits mail, nothing on the send path reads it, and it raises no
// alert and asks no one for a decision.
// - Off without the private setting NIGHTMAIL_SENDER_OBSERVATIONS (sender-observation-lines.ts).
// - Counts only: a row holds numbers, never an address, a domain, a subject or any wording. Addresses are compared
//   inside the database and never leave it.
// - Each email's content is read once. A workspace is visited only while it is new and has mail that counts past where it
//   was last read (sender_observation_reads); its running counts are kept, and only recipients are compared from the start.
//   Kept counts hold for the lines and the start they were made under: when either changes, it is read again from there.
// - The rules are judged after every email, in order, and only mail whose place in that order is final counts (COUNTS), so
//   what is counted doesn't depend on when the job ran.
// - Bounded: every statement has the module's statement and lock timeouts, takes its rows from an index and has a LIMIT.
// - The same exclusions, floors and start as the rest of monitoring, and never one of staff's own workspaces.

const WORKSPACE_PAGE = 200, WORKSPACE_PAGES = 10, READS_A_RUN = 100, EMAILS_A_READ = 500, EMAILS_LEAST = 20, SCORES_MOST = 2000, HOSTS_MOST = 200, FOLLOW_DAYS = 30, COMPARED_A_RUN = 100, RECENT = 100;
/** Mail this recent waits for the next run: a row can become visible a moment after the time it is stamped with. */
const SETTLED = sql`(now()-interval '2 minutes')`;
/**
 * Whether an email `e` counts. A send scheduled for later has the time it was scheduled at until its release gives it the
 * time it went (src/sending/scheduled.ts). So one still scheduled doesn't count yet, and one canceled or refused before its
 * release never does: it would turn up behind where the job has read. scheduled_at can't tell which those are, because the
 * dispatcher sets it on any mail it defers. The event written with a scheduled email can: only a release makes the email newer.
 */
const COUNTS = sql`(NOT e.simulated AND e.status<>'scheduled' AND NOT (e.scheduled_at IS NOT NULL
  AND EXISTS (SELECT FROM sending_email_events v WHERE v.workspace_id=e.workspace_id AND v.email_id=e.id AND v.type='scheduled' AND v.created_at>=e.created_at)))`;
/** Mailbox providers that never report a complaint to the sender: nobody hears from their people. */
const SILENT = ['gmail.com', 'googlemail.com'];

/** Where the walk through the new accounts is: the last one seen, or null at its start. */
export type SenderCursor = { at: string; id: string } | null;
type Totals = { emails: number; marketing: number; plain: number; unsubscribe: number; scored: number; scoreSum: number };
type Visit = Totals & { id: string; at: string; startAt: string; due: boolean; newestAt: string | null; newestId: string | null; throughAt: string | null; throughId: string | null };
type Met = { rule: SenderRule; counts: SenderCounts; at: string; days: number; scored: number; scoreSum: number };
const round = (value: number, digits = 3) => Math.round(value * 10 ** digits) / 10 ** digits;

const saveCursor = (tx: AbuseTx, cursor: SenderCursor) => tx.execute(cursor ? sql`UPDATE abuse_state SET cursors=jsonb_set(cursors,'{senders}',${JSON.stringify(cursor)}::jsonb) WHERE id='monitor'`
  : sql`UPDATE abuse_state SET cursors=cursors-'senders' WHERE id='monitor'`);

/**
 * One page of the accounts that are still new, oldest first, each with where its mail is counted from (monitoring's start,
 * or its last erasure if that is later) and whether it has settled mail that counts past where it was last read, under these
 * lines and from that start. The newest email comes from a one-row index read a workspace, never a scan, and at most RECENT
 * are looked at for one that counts. When none of those does and there are more behind them, it is read, which moves past
 * them all: a scheduled email they hide could only come back with a later time.
 */
async function page(runtime: Hosted, lines: SenderObservationLines, digest: string, since: string, after: SenderCursor) {
  const unread = sql`FROM sending_emails e WHERE e.workspace_id=n.id AND e.created_at<=${SETTLED} AND (e.created_at,e.id)>(coalesce(s.through_at,n.start_at),coalesce(s.through_id,'')) ORDER BY e.created_at DESC,e.id DESC`;
  const { rows } = await bounded(runtime, tx => tx.execute<Visit>(sql`SELECT n.id,${utc(sql`n.created_at`)} AS at,${utc(sql`n.start_at`)} AS "startAt",
      coalesce(s.emails,0) AS emails,coalesce(s.marketing,0) AS marketing,coalesce(s.plain,0) AS plain,coalesce(s.unsubscribe,0) AS unsubscribe,coalesce(s.scored,0) AS scored,coalesce(s.score_sum,0)::float8 AS "scoreSum",
      CASE WHEN s.workspace_id IS NOT NULL THEN ${utc(sql`s.through_at`)} END AS "throughAt",s.through_id AS "throughId",
      CASE WHEN newest.id IS NOT NULL THEN ${utc(sql`newest.created_at`)} END AS "newestAt",newest.id AS "newestId",
      newest.id IS NOT NULL AND NOT coalesce(s.done,false) AND (s.workspace_id IS NULL OR (newest.created_at,newest.id)>(s.through_at,s.through_id))
        AND EXISTS (SELECT FROM provider_connections pc WHERE pc.workspace_id=n.id AND pc.kind='shared')
        AND NOT ${workspaceExcluded(sql`n.id`)} AND NOT ${ownWorkspace(sql`n.id`, runtime.config.platformDomainWorkspace)}
        AND (EXISTS (SELECT FROM (SELECT ${COUNTS} AS counts ${unread} LIMIT ${RECENT}) recent WHERE counts) OR EXISTS (SELECT ${unread} OFFSET ${RECENT} LIMIT 1)) AS due
    FROM (SELECT w.id,w.created_at,greatest(${since}::timestamptz,(SELECT f.ignore_through FROM abuse_floors f WHERE f.entity_type='workspace' AND f.entity_id=w.id)) AS start_at
        FROM workspaces w WHERE w.created_at>now()-make_interval(days=>${lines.accountDays})
        ${after ? sql`AND (w.created_at,w.id)>(${after.at}::timestamptz,${after.id})` : sql``} ORDER BY w.created_at,w.id LIMIT ${WORKSPACE_PAGE}) n
    LEFT JOIN sender_observation_reads s ON s.workspace_id=n.id AND s.lines=${digest} AND s.start_at=n.start_at
    LEFT JOIN LATERAL (SELECT e.created_at,e.id FROM sending_emails e WHERE e.workspace_id=n.id AND e.created_at>n.start_at AND e.created_at<=${SETTLED} ORDER BY e.created_at DESC,e.id DESC LIMIT 1) newest ON true
    ORDER BY n.created_at,n.id`));
  return rows;
}

/**
 * Reads up to `size` more of a workspace's first emails, in order, and records an observation for each rule they
 * first meet. One transaction under the workspace's lock, so an erasure can't miss what it writes; and one that came between
 * the page and the lock, or anything else that moved the start or the position the page saw, leaves it for the next pass.
 * Returns whether more is waiting, and how many it recorded.
 */
async function read(runtime: Hosted, tx: AbuseTx, since: string, lines: SenderObservationLines, digest: string, w: Visit, size: number): Promise<{ more: boolean; recorded: number }> {
  const guards: Guard[] = [{ type: 'workspace', id: w.id }];
  await lockGuards(tx, guards);
  const { rows: [held] } = await tx.execute<Pick<Visit, 'startAt' | 'throughAt' | 'throughId'> & { excluded: boolean }>(sql`SELECT ${utc(sql`n.start_at`)} AS "startAt",
      CASE WHEN s.workspace_id IS NOT NULL THEN ${utc(sql`s.through_at`)} END AS "throughAt",s.through_id AS "throughId",${excluded(guards)} AS excluded
    FROM (SELECT greatest(${since}::timestamptz,${floorOf(guards)}) AS start_at) n LEFT JOIN sender_observation_reads s ON s.workspace_id=${w.id} AND s.lines=${digest} AND s.start_at=n.start_at`);
  if (held!.excluded || held!.startAt !== w.startAt || held!.throughAt !== w.throughAt || held!.throughId !== w.throughId) return { more: false, recorded: 0 };
  const most = Math.min(lines.emails, w.emails + size);
  const { rows: mail } = await tx.execute<{ id: string; at: string; days: number; emails: number; people: number; marketing: boolean; plain: boolean; unsubscribe: boolean; score: number | null }>(sql`WITH mail AS MATERIALIZED (
      SELECT e.id,e.created_at,e.campaign_id,e.snapshot,lower(e.to_addresses->>0) AS person FROM sending_emails e
      WHERE e.workspace_id=${w.id} AND e.created_at>${w.startAt}::timestamptz AND (e.created_at,e.id)<=(${w.newestAt}::timestamptz,${w.newestId}) AND ${COUNTS} ORDER BY e.created_at,e.id LIMIT ${most}),
    counted AS (SELECT m.*,(row_number() OVER sofar)::int AS emails,(count(*) FILTER (WHERE m.first) OVER sofar)::int AS people
      FROM (SELECT mail.*,row_number() OVER (PARTITION BY person ORDER BY created_at,id)=1 AS first FROM mail) m
      WINDOW sofar AS (ORDER BY m.created_at,m.id ROWS UNBOUNDED PRECEDING))
    SELECT c.id,${utc(sql`c.created_at`)} AS at,(extract(epoch FROM c.created_at-${w.at}::timestamptz)/86400)::float8 AS days,c.emails,c.people,coalesce(s.kind='marketing',false) AS marketing,
      c.campaign_id IS NULL AND s.html IS NULL AS plain,
      c.campaign_id IS NOT NULL OR s."unsubscribeUrl" IS NOT NULL OR coalesce(s.headers ~* '"list-unsubscribe"',false) AS unsubscribe,
      CASE WHEN jsonb_typeof(s."screenVerdict"->'spam')='number' THEN (s."screenVerdict"->>'spam')::float8 END AS score
    FROM counted c CROSS JOIN LATERAL jsonb_to_record(c.snapshot) AS s(kind text,html text,"unsubscribeUrl" text,headers text,"screenVerdict" jsonb)
    WHERE ${w.throughAt ? sql`(c.created_at,c.id)>(${w.throughAt}::timestamptz,${w.throughId})` : sql`true`} ORDER BY c.emails`);
  const { rows: before } = await tx.execute<{ rule: SenderRule }>(sql`SELECT rule FROM sender_observations WHERE workspace_id=${w.id}`);
  const known = new Set(before.map(row => row.rule)), open = SENDER_RULES.filter(rule => lines[rule] && !known.has(rule)), met: Met[] = [];
  const t: Totals = { emails: w.emails, marketing: w.marketing, plain: w.plain, unsubscribe: w.unsubscribe, scored: w.scored, scoreSum: w.scoreSum };
  for (const email of mail) {
    t.emails = email.emails; t.marketing += Number(email.marketing); t.plain += Number(email.plain); t.unsubscribe += Number(email.unsubscribe);
    if (email.score !== null) { t.scored++; t.scoreSum += email.score; }
    const counts: SenderCounts = { emails: t.emails, people: email.people, marketing: t.marketing, plain: t.plain, unsubscribe: t.unsubscribe };
    for (const rule of open) if (!met.some(m => m.rule === rule) && meetsRule(lines, rule, counts, email.days)) met.push({ rule, counts, at: email.at, days: email.days, scored: t.scored, scoreSum: t.scoreSum });
  }
  // Short of what was asked for, everything through the newest email was read, whatever of it counts.
  const last = mail.at(-1), whole = t.emails < most, through = whole || !last ? { at: w.newestAt!, id: w.newestId! } : { at: last.at, id: last.id };
  const done = t.emails >= lines.emails || met.length === open.length;
  let recorded = 0;
  if (met.length) {
    const beside = await context(tx, w, met);
    const found = met.map(({ rule, at, days, counts: c }, i) => {
      const evidence: SenderEvidence = { people: c.people, marketing: round(c.marketing / c.emails), plainText: round(c.plain / c.emails), unsubscribe: round(c.unsubscribe / c.emails), accountDays: round(days, 1), ...beside[i]! };
      return { rule, emails: c.emails, at, evidence };
    });
    const { rows } = await tx.execute<{ rule: SenderRule }>(sql`INSERT INTO sender_observations(workspace_id,rule,email_count,met_at,evidence)
      SELECT ${w.id},f.rule,f.emails,f.at,f.evidence FROM jsonb_to_recordset(${JSON.stringify(found)}::jsonb) AS f(rule text,emails int,at timestamptz,evidence jsonb)
      ON CONFLICT (workspace_id,rule) DO NOTHING RETURNING rule`);
    recorded = rows.length;
    for (const { rule } of rows) log('info', { code: 'SENDER_OBSERVED', workspaceId: w.id, rule });
  }
  await tx.execute(sql`INSERT INTO sender_observation_reads(workspace_id,lines,start_at,through_at,through_id,emails,marketing,plain,unsubscribe,scored,score_sum,done)
    VALUES(${w.id},${digest},${w.startAt}::timestamptz,${through.at}::timestamptz,${through.id},${t.emails},${t.marketing},${t.plain},${t.unsubscribe},${t.scored},${t.scoreSum},${done})
    ON CONFLICT (workspace_id) DO UPDATE SET lines=excluded.lines,start_at=excluded.start_at,through_at=excluded.through_at,through_id=excluded.through_id,emails=excluded.emails,marketing=excluded.marketing,plain=excluded.plain,
      unsubscribe=excluded.unsubscribe,scored=excluded.scored,score_sum=excluded.score_sum,done=excluded.done,read_at=now()`);
  Object.assign(w, t, { throughAt: through.at, throughId: through.id });
  return { more: !whole && !done, recorded };
}

/** What else describes the sender at each match, in their order: its mail up to the match, and its account when the observation is made. No rule reads it. */
async function context(tx: AbuseTx, w: Visit, met: Met[]) {
  const last = met.reduce((a, b) => b.counts.emails > a.counts.emails ? b : a);
  const { rows } = await tx.execute<{ hosts: string[] | null; silent: number | null; others: number; card: boolean; probes: number; copies: number; copySum: number }>(sql`WITH mail AS MATERIALIZED (
      SELECT e.from_address,lower(e.to_addresses->>0) AS person,e.campaign_id,row_number() OVER (ORDER BY e.created_at,e.id) AS n FROM sending_emails e
      WHERE e.workspace_id=${w.id} AND e.created_at>${w.startAt}::timestamptz AND e.created_at<=${last.at}::timestamptz AND ${COUNTS} ORDER BY e.created_at,e.id LIMIT ${last.counts.emails})
    SELECT (SELECT array_agg(host) FROM (SELECT DISTINCT lower(split_part(from_address,'@',2)) AS host FROM mail WHERE n<=f.emails ORDER BY host LIMIT ${HOSTS_MOST}) h) AS hosts,
      (SELECT count(*) FILTER (WHERE split_part(person,'@',2)=ANY(${sql.param(SILENT)}::text[]))::float8/nullif(count(*),0) FROM (SELECT DISTINCT person FROM mail WHERE n<=f.emails) p) AS silent,
      (SELECT count(*)::int FROM workspaces o WHERE o.quota_sponsor=(SELECT quota_sponsor FROM workspaces WHERE id=${w.id}) AND o.id<>${w.id}) AS others,
      coalesce((SELECT card_brand IS NOT NULL FROM billing_accounts WHERE workspace_id=${w.id}),false) AS card,
      (SELECT count(*)::int FROM standing_events WHERE workspace_id=${w.id} AND kind='quarantine') AS probes,copies.n AS copies,copies.total AS "copySum"
    FROM jsonb_to_recordset(${JSON.stringify(met.map(({ counts }, i) => ({ i, emails: counts.emails })))}::jsonb) AS f(i int,emails int)
    CROSS JOIN LATERAL (SELECT count(*)::int AS n,coalesce(sum(spam),0)::float8 AS total FROM (SELECT c.spam FROM (SELECT DISTINCT campaign_id FROM mail WHERE n<=f.emails AND campaign_id IS NOT NULL ORDER BY campaign_id LIMIT 20) m
      CROSS JOIN LATERAL (SELECT spam FROM sending_campaign_screens WHERE campaign_id=m.campaign_id AND judged_at IS NOT NULL LIMIT ${SCORES_MOST}) c LIMIT ${SCORES_MOST}) scores) copies ORDER BY f.i`);
  const roots = await Promise.all(rows.map(row => Promise.all((row.hosts ?? []).map(registrableDomain)))), known = [...new Set(roots.flat().filter(root => root !== null))];
  const { rows: registered } = known.length ? await tx.execute<{ root: string; days: number }>(sql`SELECT root,(extract(epoch FROM now()-registered_at)/86400)::float8 AS days FROM domain_registrations WHERE root=ANY(${sql.param(known)}::text[]) AND registered_at IS NOT NULL`) : { rows: [] };
  return rows.map((row, i) => {
    const { scored, scoreSum } = met[i]!, judged = scored + row.copies, own = roots[i]!.filter(root => root !== null), ages = registered.filter(({ root }) => own.includes(root)).map(({ days }) => days);
    return { score: judged ? round((scoreSum + row.copySum) / judged) : null, senderHosts: row.hosts?.length ?? 0, hostsPerDomain: Math.max(0, ...own.map(root => own.filter(other => other === root).length)),
      domainDays: ages.length ? Math.floor(Math.min(...ages)) : null, silent: round(row.silent ?? 0), otherWorkspaces: row.others, card: row.card, listProbes: row.probes };
  });
}

/**
 * What a daily limit of `perDay` recipients would have kept back, had a match started one the next UTC day: for each whole
 * day after it, the recipients past `perDay`. Counted from the billing meter's hourly rows (recipients, not messages),
 * at most FOLLOW_DAYS × 24 of them by primary key for each match, and only once a day has ended. Nothing applies it.
 */
async function compareLaterDays(runtime: Hosted, perDay: number) {
  await bounded(runtime, tx => tx.execute(sql`WITH due AS MATERIALIZED (SELECT * FROM (SELECT workspace_id,rule,(met_at AT TIME ZONE 'UTC')::date AS day,per_day,counted_through,
        least((met_at AT TIME ZONE 'UTC')::date+${FOLLOW_DAYS}::int,(${SETTLED} AT TIME ZONE 'UTC')::date-1) AS through FROM sender_observations) o
      WHERE counted_through IS DISTINCT FROM through OR per_day IS DISTINCT FROM ${perDay}::int ORDER BY counted_through NULLS FIRST,workspace_id,rule LIMIT ${COMPARED_A_RUN})
    UPDATE sender_observations o SET per_day=${perDay}::int,later_recipients=t.later,over_recipients=t.over,over_days=t.days,counted_through=due.through
    FROM due CROSS JOIN LATERAL (SELECT coalesce(sum(n),0)::bigint AS later,coalesce(sum(greatest(n-${perDay}::int,0)),0)::bigint AS over,(count(*) FILTER (WHERE n>${perDay}::int))::int AS days
      FROM (SELECT sum(u.quantity) AS n FROM billing_usage_hourly u WHERE u.workspace_id=due.workspace_id AND u.meter='send'
        AND u.hour>=(due.day+1)::timestamp AT TIME ZONE 'UTC' AND u.hour<(due.through+1)::timestamp AT TIME ZONE 'UTC' GROUP BY date_trunc('day',u.hour,'UTC')) d) t
    WHERE (o.workspace_id,o.rule)=(due.workspace_id,due.rule)`));
}

/**
 * The hourly job's stage (monitor.ts runAbuseStage): one pass over the new accounts, a page at a time from a stored cursor,
 * reading those with mail since they were last read. Stops at the deadline, or at its limits with work left (`cut`), and
 * the next slice goes on from there. A workspace whose read fails or times out is passed over until the next pass.
 */
export async function observeSenders(runtime: Hosted, since: string, start: SenderCursor, deadline: number, advanced: () => void = () => {}) {
  const lines = runtime.config.senderObservations, result = { read: 0, recorded: 0, cut: null as Cut | null };
  if (!lines || !SENDER_RULES.some(rule => lines[rule])) return result;
  const digest = linesDigest(lines);
  if (lines.recipientsPerDay) await compareLaterDays(runtime, lines.recipientsPerDay);
  let cursor = start;
  const late = () => Date.now() >= deadline;
  const move = async (to: SenderCursor) => { await bounded(runtime, tx => saveCursor(tx, to)); cursor = to; advanced(); };
  for (let n = 0; n < WORKSPACE_PAGES; n++) {
    if (late()) { result.cut = 'time'; return result; }
    const visits = await page(runtime, lines, digest, since, cursor);
    for (const visit of visits.filter(row => row.due)) {
      if (late() || result.read >= READS_A_RUN) { result.cut = late() ? 'time' : 'limit'; return result; }
      for (let more = true, size = EMAILS_A_READ; more;) {
        if (late()) { result.cut = 'time'; return result; }
        try {
          const slice = await bounded(runtime, tx => read(runtime, tx, since, lines, digest, visit, size));
          more = slice.more; result.recorded += slice.recorded; advanced();
        } catch (error) {
          // A read that took too long is tried with fewer emails: a few very large ones must not hide a sender. Past that,
          // or with data it can't read, the others go on and it is tried again at the next pass. The deadline, and a lock
          // someone else holds, end the slice as they do every stage's.
          const code = databaseCodeOf(error);
          if (!code || !/^(22|23)|^57014$/.test(code) || late()) throw error;
          if (code === '57014' && size > EMAILS_LEAST) { size = Math.max(EMAILS_LEAST, Math.floor(size / 5)); continue; }
          log('warn', { code: 'ABUSE_STEP_FAILED', step: 'sender', reason: code });
          break;
        }
      }
      result.read++;
      await move({ at: visit.at, id: visit.id });
    }
    const last = visits.at(-1);
    if (visits.length < WORKSPACE_PAGE || !last) { if (cursor) await move(null); return result; }
    await move({ at: last.at, id: last.id });
  }
  result.cut = 'limit';
  return result;
}

// ----- The operator API --------------------------------------------------------------------------------------------------
const Share = z.number().min(0).max(1);
const Evidence = z.object({
  people: z.number().int().describe('Different first recipients among those emails.'),
  marketing: Share.describe('Share labelled marketing.'), plainText: Share.describe('Share with no HTML part.'), unsubscribe: Share.describe('Share with an unsubscribe link or header.'),
  accountDays: z.number().describe('Days from the workspace being created to that email.'),
  score: z.number().nullable().describe('Mean content-screen score of what was read; null when none was scored.'), senderHosts: z.number().int().describe('Different From hosts.'), hostsPerDomain: z.number().int().describe('The most From hosts under one registrable domain.'),
  domainDays: z.number().int().nullable().describe('Days since the newest of its sending domains was registered; null when not known.'), silent: Share.describe('Share of people at mailbox providers that never report complaints.'),
  otherWorkspaces: z.number().int().describe("The sponsor's other workspaces."), card: z.boolean().describe('A payment card is on file.'), listProbes: z.number().int().describe('Campaigns its list probe or bounce line paused.'),
});
export type SenderEvidence = z.infer<typeof Evidence>;
const Observation = z.object({ workspaceId: z.string(), workspaceName: z.string().nullable(), rule: z.enum(SENDER_RULES), emails: z.number().int().describe('Which of its emails met the rule, counted from its first.'), metAt: z.string(), observedAt: z.string(), evidence: Evidence,
  perDay: z.number().int().nullable().describe('The daily limit compared with; null when none is. It was not applied.'), laterRecipients: z.number().int().describe('Recipients on the whole UTC days since, at most 30.'),
  overRecipients: z.number().int().describe('Of those, the ones past perDay on their day.'), overDays: z.number().int() }).openapi('OperatorSenderObservation');

export function registerSenderObservations(app: App) {
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'get', path: '/v1/operator/abuse/senders', operationId: 'operatorListSenderObservations',
    request: { query: z.object({ limit: z.coerce.number().int().min(1).max(200).default(100) }) },
    responses: { 200: response(z.object({ data: z.array(Observation).describe('Newest first.'), observing: z.boolean().describe('Whether new senders are being read: false without the private lines.') })), ...errors } }), async c => {
    const operator = await operatorActor(c, 'operator:read'), q = c.req.valid('query');
    await accessed(c, operator, 'abuse.senders');
    const { rows } = await c.env.db.execute<z.infer<typeof Observation>>(sql`SELECT o.workspace_id AS "workspaceId",w.name AS "workspaceName",o.rule,o.email_count AS emails,${utc(sql`o.met_at`)} AS "metAt",${utc(sql`o.observed_at`)} AS "observedAt",o.evidence,
        o.per_day AS "perDay",o.later_recipients::float8 AS "laterRecipients",o.over_recipients::float8 AS "overRecipients",o.over_days AS "overDays"
      FROM sender_observations o LEFT JOIN workspaces w ON w.id=o.workspace_id ORDER BY o.observed_at DESC,o.workspace_id DESC,o.rule DESC LIMIT ${q.limit}`);
    return c.json({ data: rows, observing: !!c.env.config.senderObservations && !!c.env.config.abuseMonitoring }, 200);
  });
}
