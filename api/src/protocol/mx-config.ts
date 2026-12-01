/** The levers' rules as our own inbound mail servers pull them (gateway/mailgw/src/mx/levers.rs), every 5 seconds from each
 * server, through the signed RPC (protocol/mx.ts, op config). The answer is signed too, over the request it answers (its
 * time and the SHA-256 of its body, which carries a fresh nonce and the slot) and the answer itself, so a server takes
 * only the answer to its own request: never one for another slot, another request or another deployment. Each rule gives
 * the time it has left, so a server's clock doesn't matter. A pull records the slot's state (mx_config_pulls) in the same
 * statement. Nothing here names a host, network or domain in a log line. */
import { createHash, createHmac } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { z } from 'zod';
import type { DbExecutor } from '../core/types.js';

export const CONFIG_SCOPE = '@mx-config';
export const CONFIG_SIGNATURE = 'x-bane-config-signature';
/** A slot whose last pull is older than this is stale: its rules may be out of date, and its state is unknown. */
export const PULL_FRESH_SECONDS = 30;
/** The most rules one answer holds (the server takes at most 256), and so the most levers in force at once. */
export const MAX_RULES = 200;

export const configPull = z.object({
  op: z.literal('config'),
  slot: z.enum(['A', 'B']).nullable(),
  nonce: z.string().regex(/^[a-f0-9]{32}$/),
  applied: z.number().int().nonnegative().nullable(),
  ready: z.boolean(),
  drained: z.boolean(),
}).strict();
type Pull = z.infer<typeof configPull>;
type Rule = { kind: 'drain'; slot: string; expiresInMs: number } | { kind: 'network'; network: string; connections: number; expiresInMs: number } | { kind: 'domain'; domain: string; expiresInMs: number };

/** The newest version of the levers: that of the last lever started or ended. */
export const leverVersion = sql`(SELECT greatest(coalesce(max(created_version), 0), coalesce(max(ended_version), 0)) FROM mx_levers)`;

/** One pull: the rules in force for the server's slot, under the version they are, and the slot's state recorded. */
export async function leverConfig(db: DbExecutor, p: Pull) {
  const { rows: [row] } = await db.execute<{ version: string; rules: { kind: Rule['kind']; target: string; connections: number | null; ms: number }[] }>(sql`WITH pulled AS (
      INSERT INTO mx_config_pulls(slot, version, ready, drained, pulled_at) SELECT ${p.slot}::text, ${p.applied}::bigint, ${p.ready}, ${p.drained}, now() WHERE ${p.slot}::text IS NOT NULL
      ON CONFLICT (slot) DO UPDATE SET version = excluded.version, ready = excluded.ready, drained = excluded.drained, pulled_at = excluded.pulled_at)
    SELECT ${leverVersion}::text AS version, coalesce((SELECT json_agg(r ORDER BY r.created_version) FROM (
      SELECT kind, target, connections, created_version, greatest(1, ceil(extract(epoch FROM expires_at - now()) * 1000))::bigint AS ms FROM mx_levers
      WHERE ended_at IS NULL AND expires_at > now() AND kind IN ('drain', 'network', 'domain') AND (kind <> 'drain' OR target = ${p.slot}::text)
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
