/** Own MX levers: staff change how our own inbound mail servers take mail without a deploy, each only for a while (a
 * minute to a day). The servers pull the rules every 5 seconds (protocol/mx-config.ts), apply them before admission and
 * RCPT, keep the last rules they had while the API can't be reached, and drop each at its own expiry. Starting or ending
 * one needs the operator role from a staff sign-in and is audited in hosted_operator_audit (workspace 'platform'): who,
 * the action, the target, the reason, the ticket and the expiry. The kinds:
 * - drain: one slot (A or B) takes no new connection or transaction and fails its health check; mail whose body has
 *   started is finished. The other slot must have recently applied the current version and the NLB must have sampled
 *   it healthy since it resumed. Ending early needs the drained slot's green probes; release also probes locally.
 * - network: caps the new connections of each IPv4 /24 or IPv6 /48 of a network (a /8 to a /24, or a /16 to a /48);
 *   connections already open go on.
 * - domain: mail for a recipient domain and the hosts under it is deferred (451), before the host is looked up.
 * - claims: unavailable until the enrollment gate enforces the request.
 * A log line names the action, the kind, the code and the version, never a target. */
import { isIPv6 } from 'node:net';
import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { ApiError, errors, notFound } from '../core/errors.js';
import { id, json, response, security } from '../core/http.js';
import type { App, DbExecutor } from '../core/types.js';
import { domainName } from '../domains/claims.js';
import { log } from '../log.js';
import { configReason, lastDrainEnd, leverVersion, MAX_RULES, PULL_FRESH_SECONDS } from '../protocol/mx-config.js';
import { mutate, operatorActor } from './routes.js';

const CODES = ['incident', 'dependency', 'abuse', 'capacity', 'maintenance', 'drill'] as const;
/** The widest and narrowest networks a lever may name, as the servers count networks. */
const V4 = [8, 24], V6 = [16, 48];

/** A network as a lever names it, written as the network itself (no address bits past its prefix), or null. The servers
 * read it the same way (levers.rs network_of). */
export function leverNetwork(text: string): string | null {
  const [base = '', prefix = '', ...rest] = text.trim().toLowerCase().split('/');
  if (rest.length || !/^\d{1,3}$/.test(prefix)) return null;
  const n = Number(prefix), v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(base);
  let bits: bigint, width: number, range: number[];
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((p, i) => p > 255 || String(p) !== v4[i + 1])) return null;
    bits = parts.reduce((all, p) => (all << 8n) | BigInt(p), 0n); width = 32; range = V4;
  } else {
    // Hexadecimal groups only: no zone, and no IPv4 written inside, so no IPv4 address in IPv6 clothing.
    if (!isIPv6(base) || /[.%]/.test(base)) return null;
    const [head = '', tail] = base.split('::'), h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
    const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
    bits = groups.reduce((all, g) => (all << 16n) | BigInt(parseInt(g, 16)), 0n); width = 128; range = V6;
  }
  const hostBits = (1n << BigInt(width - n)) - 1n;
  return n >= range[0]! && n <= range[1]! && (bits & hostBits) === 0n ? `${base}/${n}` : null;
}

const common = {
  code: z.enum(CODES).describe('Why, as a code: what log lines and the Health page show.'),
  minutes: z.number().int().min(1).max(1440).describe('How long it lasts, from now: a minute to a day.'),
  reason: z.string().trim().min(10).max(1000).describe('Why, for the staff audit (at least 10 characters). Never logged.'),
  ticketRef: z.string().trim().min(1).max(200).optional().describe('The incident or ticket.'),
};
const LeverInput = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('drain'), slot: z.enum(['A', 'B']), ...common }).strict(),
  z.object({ kind: z.literal('network'), network: z.string().max(64).describe('203.0.113.0/24 or 2001:db8::/48: a /8 to a /24, or a /16 to a /48.'),
    connections: z.number().int().min(0).max(100_000).describe('The most connections each IPv4 /24 or IPv6 /48 in it may have open; 0 takes none.'), ...common }).strict(),
  z.object({ kind: z.literal('domain'), domain: domainName.describe('Mail for it and every host under it is deferred.'), ...common }).strict(),
  z.object({ kind: z.literal('claims'), ...common }).strict(),
]);
const Lever = z.object({ id: z.string(), kind: z.enum(['drain', 'network', 'domain', 'claims']), target: z.string().nullable().describe('The slot, network or domain; null for claims.'),
  connections: z.number().int().nullable(), code: z.enum(CODES), createdBy: z.string(), createdAt: z.string(), expiresAt: z.string(),
  endedAt: z.string().nullable(), endedBy: z.string().nullable(), inForce: z.boolean(), version: z.number().int().describe('The version its start took; its early end took a later one.') }).openapi('OperatorMxLever');
const Slot = z.object({ slot: z.enum(['A', 'B']), version: z.number().int().nullable().describe('The version of the rules it applied.'), ready: z.boolean().describe('Its own readiness, as it last said.'),
  drained: z.boolean(), stopping: z.boolean(), pulledAt: z.string(), ageSeconds: z.number().int().nullable(), reason: configReason.nullable(),
  stale: z.boolean().describe('No confirmed apply in the last 30 seconds.') }).openapi('OperatorMxSlot');
const Levers = z.object({ version: z.number().int().describe('The newest version of the rules.'), levers: z.array(Lever).describe('In force, then those that ended in the last 7 days, newest first.'), slots: z.array(Slot) }).openapi('OperatorMxLevers');
type LeverRow = z.infer<typeof Lever>;

const iso = (column: string) => sql.raw(`to_char(${column} AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`);
const leverColumns = sql`id, kind, target, connections, code, created_by AS "createdBy", ${iso('created_at')} AS "createdAt", ${iso('expires_at')} AS "expiresAt",
  ${iso('ended_at')} AS "endedAt", ended_by AS "endedBy", ended_at IS NULL AND expires_at > now() AS "inForce", created_version::int AS version`;
const inForce = sql`ended_at IS NULL AND expires_at > now()`;
const age = sql`extract(epoch FROM statement_timestamp() - pulled_at) + applied_age_ms / 1000.0`;
const fresh = sql`version IS NOT NULL AND ${age} < ${PULL_FRESH_SECONDS}`;

/** Each slot's last report. Age the acknowledged apply between reports, including reports of unsuccessful pulls. */
async function slots(db: DbExecutor) {
  return (await db.execute<z.infer<typeof Slot>>(sql`SELECT slot, version::int AS version, ready, drained, stopping, ${iso('pulled_at')} AS "pulledAt",
    floor(${age})::float8 AS "ageSeconds", config_reason AS reason, NOT coalesce(${fresh}, false) AS stale FROM mx_config_pulls ORDER BY slot`)).rows;
}
/** The levers in force, the newest version and each slot's last pull: what the Health page shows. */
export async function leverHealth(db: DbExecutor) {
  const [{ rows: [v] }, { rows: levers }, pulls] = await Promise.all([db.execute<{ version: number }>(sql`SELECT ${leverVersion}::int AS version`),
    db.execute<LeverRow>(sql`SELECT ${leverColumns} FROM mx_levers WHERE ${inForce} ORDER BY created_version DESC LIMIT ${MAX_RULES}`), slots(db)]);
  return { version: v!.version, levers, slots: pulls };
}
/** All starts and ends allocate their version under one lock, in commit order. The same lock protects the active cap. */
const lockChanges = (tx: DbExecutor) => tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended('mx_levers:drain', 0))`);
async function takingMail(tx: DbExecutor, slot: 'A' | 'B') {
  // The independent target sampler owns mx_hosts. A missing source cannot establish that a slot is taking public mail.
  const { rows: [source] } = await tx.execute<{ installed: boolean }>(sql`SELECT to_regclass('mx_hosts') IS NOT NULL AS installed`);
  if (!source?.installed) return false;
  const { rows: [row] } = await tx.execute<{ ok: boolean }>(sql`SELECT EXISTS(SELECT FROM mx_config_pulls p JOIN mx_hosts h USING (slot)
    WHERE slot=${slot} AND ${fresh} AND p.version=${leverVersion} AND h.target_state='healthy'
      AND h.target_at BETWEEN statement_timestamp()-interval '90 seconds' AND statement_timestamp()
      AND h.target_at > p.serving_since
      AND p.serving_since > ${lastDrainEnd(sql`p.slot`)}) AS ok`);
  return row!.ok;
}
async function slotReady(tx: DbExecutor, slot: string, drainVersion: number) {
  const { rows: [row] } = await tx.execute<{ ok: boolean }>(sql`SELECT EXISTS(SELECT FROM mx_config_pulls WHERE slot=${slot}
    AND ${fresh} AND config_reason IS NULL AND ready AND NOT stopping AND drained AND version>=${drainVersion}) AS ok`);
  return row!.ok;
}
function changed(action: 'start' | 'end', lever: LeverRow, version: number) {
  log('info', { code: 'MX_LEVER', action, kind: lever.kind, reason: lever.code, version });
}

export function registerMxLevers(app: App) {
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'get', path: '/v1/operator/mx/levers', operationId: 'operatorListMxLevers',
    description: 'The own MX levers: those in force and those that ended in the last 7 days, the newest version of the rules, and the version each slot applied at its last pull.',
    responses: { 200: response(Levers), ...errors } }), async c => {
    await operatorActor(c, 'operator:read');
    const db = c.env.db;
    const [{ rows: [v] }, { rows: levers }, pulls] = await Promise.all([db.execute<{ version: number }>(sql`SELECT ${leverVersion}::int AS version`),
      db.execute<LeverRow>(sql`SELECT ${leverColumns} FROM mx_levers WHERE ${inForce} OR coalesce(ended_at, expires_at) > now() - interval '7 days'
        ORDER BY (${inForce}) DESC, created_version DESC LIMIT 200`), slots(db)]);
    return c.json({ version: v!.version, levers, slots: pulls }, 200);
  });
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/mx/levers', operationId: 'operatorStartMxLever',
    description: 'Starts a lever for a while. Draining a slot needs the other one to be taking mail.',
    request: { headers: z.object({ 'Idempotency-Key': z.string().min(1).max(200).optional() }), body: json(LeverInput) }, responses: { 201: response(Lever), ...errors } }), async c => {
    const operator = await operatorActor(c, 'operator'), body = c.req.valid('json');
    const target = body.kind === 'drain' ? body.slot : body.kind === 'network' ? leverNetwork(body.network) : body.kind === 'domain' ? body.domain : null;
    if (body.kind === 'network' && !target) throw new ApiError(422, 'VALIDATION_FAILED', 'Name a network as 203.0.113.0/24 or 2001:db8::/48, from a /8 to a /24 or a /16 to a /48, with no address bits past its prefix.', 'network');
    if (body.kind === 'claims') throw new ApiError(409, 'MX_CLAIMS_UNAVAILABLE', 'Pausing new receiving claims is not available.');
    const lever = await mutate(c, operator, 'platform', body, async tx => {
      await lockChanges(tx);
      if (body.kind === 'drain') {
        const other = body.slot === 'A' ? 'B' : 'A';
        if (!(await takingMail(tx, other))) throw new ApiError(409, 'MX_OTHER_SLOT_UNHEALTHY', `Slot ${other} must be taking mail before slot ${body.slot} is drained: it needs a fresh acknowledgment of the current rules and a healthy load-balancer sample since it resumed.`);
      }
      const { rows: [count] } = await tx.execute<{ n: number }>(sql`SELECT count(*)::int AS n FROM mx_levers WHERE ${inForce}`);
      if (count!.n >= MAX_RULES) throw new ApiError(409, 'MX_LEVER_LIMIT', `${MAX_RULES} levers are in force: end one first.`);
      const connections = body.kind === 'network' ? body.connections : null;
      const { rows: [row] } = await tx.execute<LeverRow>(sql`INSERT INTO mx_levers(id, kind, target, connections, code, created_by, expires_at)
        VALUES (${id('mxl')}, ${body.kind}, ${target}, ${connections}, ${body.code}, ${operator.userId}, now() + make_interval(mins => ${body.minutes})) RETURNING ${leverColumns}`);
      return { result: row!, audit: { action: 'mx-lever-start', after: { id: row!.id, kind: row!.kind, target, connections, code: body.code, expiresAt: row!.expiresAt }, reason: body.reason, ticketRef: body.ticketRef } };
    });
    changed('start', lever, lever.version);
    return c.json(lever, 201);
  });
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/mx/levers/{id}/end', operationId: 'operatorEndMxLever',
    description: 'Ends a lever before its expiry. A drain ends early only while its slot is ready.',
    request: { params: z.object({ id: z.string().max(100) }), headers: z.object({ 'Idempotency-Key': z.string().min(1).max(200).optional() }),
      body: json(z.object({ reason: common.reason, ticketRef: common.ticketRef }).strict()) }, responses: { 200: response(Lever), ...errors } }), async c => {
    const operator = await operatorActor(c, 'operator'), body = c.req.valid('json'), leverId = c.req.valid('param').id;
    const ended = await mutate(c, operator, 'platform', { ...body, id: leverId }, async tx => {
      await lockChanges(tx);
      const { rows: [current] } = await tx.execute<LeverRow>(sql`SELECT ${leverColumns} FROM mx_levers WHERE id = ${leverId}`);
      if (!current) notFound('Lever');
      if (!current!.inForce) throw new ApiError(409, 'MX_LEVER_NOT_IN_FORCE', 'This lever has already ended.');
      if (current!.kind === 'drain') {
        if (!(await slotReady(tx, current!.target!, current!.version))) throw new ApiError(409, 'MX_SLOT_NOT_READY', `Slot ${current!.target} must say it is ready (its probes green, in a pull of the last ${PULL_FRESH_SECONDS} seconds) before its drain ends early.`);
      }
      const { rows: [row] } = await tx.execute<LeverRow & { endedVersion: number }>(sql`UPDATE mx_levers SET ended_at = statement_timestamp(), ended_by = ${operator.userId}, ended_version = nextval('mx_lever_versions')
        WHERE id = ${leverId} AND ${inForce} RETURNING ${leverColumns}, ended_version::int AS "endedVersion"`);
      if (!row) throw new ApiError(409, 'MX_LEVER_NOT_IN_FORCE', 'This lever has already ended.');
      const { endedVersion, ...lever } = row;
      return { result: { lever, endedVersion }, audit: { action: 'mx-lever-end', before: { id: lever.id, kind: lever.kind, target: lever.target, expiresAt: lever.expiresAt }, after: { endedAt: lever.endedAt }, reason: body.reason, ticketRef: body.ticketRef } };
    });
    changed('end', ended.lever, ended.endedVersion);
    return c.json(ended.lever, 200);
  });
}
