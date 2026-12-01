/** The levers' rules as our own inbound mail servers pull them (gateway/mailgw/src/mx/levers.rs), every 5 seconds from each
 * server, through the signed RPC (protocol/mx.ts, op config). The answer is signed too, over the request it answers (its
 * time and the SHA-256 of its body, which carries a fresh nonce and the slot) and the answer itself, so a server takes
 * only the answer to its own request: never one for another slot, another request or another deployment. Each rule gives
 * the time it has left, so a server's clock doesn't matter. A pull records the slot's state (mx_config_pulls) in the same
 * statement. Nothing here names a host, network or domain in a log line. */
import { createHash, createHmac } from 'node:crypto';
import { sql, type SQL } from 'drizzle-orm';
import { z } from 'zod';
import type { DbExecutor } from '../core/types.js';

export const CONFIG_SCOPE = '@mx-config';
export const CONFIG_SIGNATURE = 'x-bane-config-signature';
/** A slot whose last pull is older than this is stale: its rules may be out of date, and its state is unknown. */
export const PULL_FRESH_SECONDS = 30;
/** The most rules one answer holds (the server takes at most 256), and so the most levers in force at once. */
export const MAX_RULES = 200;

export const configReason = z.enum(['config_timeout', 'config_transport', 'config_denied', 'config_throttled', 'config_bad_request',
  'config_bad_response', 'config_server_error', 'config_signature', 'config_mismatch', 'config_version_old']);

export const configPull = z.object({
  op: z.literal('config'),
  slot: z.enum(['A', 'B']).nullable(),
  nonce: z.string().regex(/^[a-f0-9]{32}$/),
  applied: z.number().int().nonnegative().nullable(),
  // An older gateway can still pull rules. Its reports cannot authorize a drain.
  appliedAgeMs: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).nullable().default(null),
  configReason: configReason.nullable().default(null),
  stopping: z.boolean().default(true),
  ready: z.boolean(),
  drained: z.boolean(),
}).strict();
type Pull = z.infer<typeof configPull>;
type Rule = { kind: 'drain'; slot: string; expiresInMs: number } | { kind: 'network'; network: string; connections: number; expiresInMs: number } | { kind: 'domain'; domain: string; expiresInMs: number };

/** The newest version of the levers: that of the last lever started or ended. */
export const leverVersion = sql`(SELECT greatest(coalesce(max(created_version), 0), coalesce(max(ended_version), 0)) FROM mx_levers)`;

const gatewayKind = sql`kind IN ('drain', 'network', 'domain')`;
/** What a recording round must have applied. Keep expired/ended gateway mutations in the
 * history, and never step behind an answer from before the version split (migration 617). */
export const gatewayVersion = sql`(SELECT greatest((SELECT version FROM mx_gateway_version_floor),
  coalesce(max(created_version), 0), coalesce(max(ended_version), 0)) FROM mx_levers WHERE ${gatewayKind})`;

/** The latest time a drain of this slot ends (in the future while any is active). */
export const lastDrainEnd = (slot: SQL) => sql`coalesce((SELECT max(coalesce(ended_at, expires_at)) FROM mx_levers
  WHERE kind='drain' AND target=${slot}), '-infinity'::timestamptz)`;

/** One pull: the rules in force for the server's slot, under the version they are, and the slot's state recorded. */
export async function leverConfig(db: DbExecutor, p: Pull) {
  const serving = p.ready && !p.drained && !p.stopping && p.applied !== null && p.appliedAgeMs !== null && p.appliedAgeMs < PULL_FRESH_SECONDS * 1000 && !p.configReason;
  const { rows: [row] } = await db.execute<{ version: string; rules: { kind: Rule['kind']; target: string; connections: number | null; ms: number }[] }>(sql`WITH transition AS (SELECT ${lastDrainEnd(sql`${p.slot}::text`)} AS ended), pulled AS (
      INSERT INTO mx_config_pulls AS last(slot, version, ready, drained, stopping, applied_age_ms, config_reason, serving_since, pulled_at)
      SELECT ${p.slot}::text, ${p.applied}::bigint, ${p.ready}, ${p.drained}, ${p.stopping}, ${p.applied === null ? null : p.appliedAgeMs}::bigint, ${p.configReason},
        CASE WHEN ${serving} AND statement_timestamp() > (SELECT ended FROM transition) THEN statement_timestamp() END, statement_timestamp() WHERE ${p.slot}::text IS NOT NULL
      ON CONFLICT (slot) DO UPDATE SET version=excluded.version, ready=excluded.ready, drained=excluded.drained, stopping=excluded.stopping,
        applied_age_ms=excluded.applied_age_ms, config_reason=excluded.config_reason, pulled_at=excluded.pulled_at,
        serving_since=CASE WHEN excluded.serving_since IS NOT NULL AND last.version=excluded.version
          AND last.serving_since > (SELECT ended FROM transition)
          AND last.pulled_at > excluded.pulled_at - make_interval(secs => ${PULL_FRESH_SECONDS})
          THEN last.serving_since ELSE excluded.serving_since END
      WHERE last.pulled_at <= excluded.pulled_at)
    SELECT ${gatewayVersion}::text AS version, coalesce((SELECT json_agg(r ORDER BY r.created_version) FROM (
      SELECT kind, target, connections, created_version, greatest(1, ceil(extract(epoch FROM expires_at - now()) * 1000))::bigint AS ms FROM mx_levers
      WHERE ended_at IS NULL AND expires_at > now() AND ${gatewayKind} AND (kind <> 'drain' OR target = ${p.slot}::text)
      ORDER BY created_version LIMIT ${MAX_RULES}) r), '[]') AS rules`);
  const rules = row!.rules.map((r): Rule => r.kind === 'drain' ? { kind: 'drain', slot: r.target, expiresInMs: Number(r.ms) }
    : r.kind === 'network' ? { kind: 'network', network: r.target, connections: r.connections!, expiresInMs: Number(r.ms) }
    : { kind: 'domain', domain: r.target, expiresInMs: Number(r.ms) });
  return { version: Number(row!.version), slot: p.slot, nonce: p.nonce, rules };
}

/** The signature of an answer to a pull, with the mail servers' key. `at` and `content` are the request's own signed time
 * and body SHA-256 (x-bane-timestamp, x-bane-content). */
export const configSignature = (key: string, at: string, content: string, answer: string) =>
  createHmac('sha256', key).update(`MXCONFIG\n${at}\n${content}\n${createHash('sha256').update(answer).digest('hex')}`).digest('hex');
