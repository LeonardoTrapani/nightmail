/**
 * OIDC-independent break-glass CLI for runtime overrides and bounded held-mail release.
 * Connects directly to DATABASE_URL and writes matching `hosted_operator_audit` rows with via='script'.
 *
 * Usage:
 *   node --import tsx scripts/override.ts set <key> <value> --minutes <1..1440> --reason "..." [--ticket "..."] [--workspace <id>] [--source <src>] [--actor "..."]
 *   node --import tsx scripts/override.ts list [--all]
 *   node --import tsx scripts/override.ts end <id> --reason "..." [--ticket "..."] [--actor "..."]
 *   node --import tsx scripts/override.ts release-held [--limit <1..500>] [--workspace <id>] [--kind transactional|marketing] [--before <ISO>] [--override <ovr_id>] --reason "..." [--ticket "..."] [--actor "..."]
 */
import { parseArgs } from 'node:util';
import { Client } from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import { postgresConnection } from '../src/adapters/node.js';
import {
  OVERRIDE_KEYS,
  ReleaseHeldInput,
  RuntimeOverrideEndInput,
  RuntimeOverrideInput,
  endRuntimeOverride,
  listRuntimeOverrides,
  releaseHeldMailTx,
  setRuntimeOverride,
  writeScriptOperatorAudit,
} from '../src/operator/overrides.js';
import { dispatchWakeKey } from '../src/sending/dispatcher.js';

const USAGE = [
  'Usage:',
  `  override.ts set <${OVERRIDE_KEYS.join('|')}> <value> --minutes <1..1440> --reason "..." [--ticket "..."] [--workspace <id>] [--source <src>] [--actor "..."]`,
  '  override.ts list [--all]',
  '  override.ts end <id> --reason "..." [--ticket "..."] [--actor "..."]',
  '  override.ts release-held [--limit <1..500>] [--workspace <id>] [--kind transactional|marketing] [--before <ISO>] [--override <ovr_id>] --reason "..." [--ticket "..."] [--actor "..."]',
].join('\n');

const defaultActor = (flag?: string) => (flag?.trim() || process.env.OPERATOR_ACTOR?.trim() || process.env.USER?.trim() || 'script').slice(0, 100);

function parseValue(key: string, raw: string): unknown {
  if (key === 'origin.read_sample_rate') {
    const n = Number(raw);
    if (!raw.trim() || !Number.isFinite(n)) throw new Error(`origin.read_sample_rate requires a number between 0 and 1.\n${USAGE}`);
    return n;
  }
  return raw;
}

export async function runOverrideCli(client: Client, args: string[], write: (line: string) => void = line => console.log(line)) {
  const [command, ...rest] = args;
  const db = drizzle(client);
  if (command === 'list') {
    const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { all: { type: 'boolean', default: false } } });
    if (positionals.length) throw new Error(USAGE);
    const rows = await listRuntimeOverrides(db, !!values.all);
    write(JSON.stringify(rows, null, 2));
    return rows;
  }
  if (command === 'set') {
    const { positionals, values } = parseArgs({
      args: rest, allowPositionals: true, options: {
        minutes: { type: 'string' }, reason: { type: 'string' }, ticket: { type: 'string' },
        workspace: { type: 'string' }, source: { type: 'string' }, actor: { type: 'string' },
      },
    });
    const [key, rawValue] = positionals;
    if (positionals.length !== 2 || !key || rawValue === undefined) throw new Error(USAGE);
    const minutes = values.minutes !== undefined ? Number(values.minutes) : NaN;
    const scope = values.workspace || values.source ? { ...(values.workspace ? { workspaceId: values.workspace } : {}), ...(values.source ? { source: values.source } : {}) } : undefined;
    const parsed = RuntimeOverrideInput.safeParse({
      key, value: parseValue(key, rawValue), minutes, reason: values.reason,
      ...(values.ticket ? { ticketRef: values.ticket } : {}),
      ...(scope ? { scope } : {}),
    });
    if (!parsed.success) throw new Error(`${parsed.error.issues.map(i => `${i.path.join('.') || 'input'}: ${i.message}`).join('; ')}\n${USAGE}`);
    const actor = defaultActor(values.actor);
    const { row, audit } = await setRuntimeOverride(db, parsed.data, actor);
    await writeScriptOperatorAudit(db, actor, audit);
    write(JSON.stringify(row, null, 2));
    return row;
  }
  if (command === 'end') {
    const { positionals, values } = parseArgs({
      args: rest, allowPositionals: true, options: {
        reason: { type: 'string' }, ticket: { type: 'string' }, actor: { type: 'string' },
      },
    });
    const [overrideId] = positionals;
    if (positionals.length !== 1 || !overrideId) throw new Error(USAGE);
    const parsed = RuntimeOverrideEndInput.safeParse({ reason: values.reason, ...(values.ticket ? { ticketRef: values.ticket } : {}) });
    if (!parsed.success) throw new Error(`${parsed.error.issues.map(i => `${i.path.join('.') || 'input'}: ${i.message}`).join('; ')}\n${USAGE}`);
    const actor = defaultActor(values.actor);
    const { row, audit } = await endRuntimeOverride(db, overrideId, actor, parsed.data.reason, parsed.data.ticketRef);
    await writeScriptOperatorAudit(db, actor, audit);
    write(JSON.stringify(row, null, 2));
    return row;
  }
  if (command === 'release-held') {
    const { positionals, values } = parseArgs({
      args: rest, allowPositionals: true, options: {
        limit: { type: 'string' }, workspace: { type: 'string' }, kind: { type: 'string' },
        before: { type: 'string' }, override: { type: 'string' },
        reason: { type: 'string' }, ticket: { type: 'string' }, actor: { type: 'string' },
      },
    });
    if (positionals.length) throw new Error(USAGE);
    const parsed = ReleaseHeldInput.safeParse({
      ...(values.limit !== undefined ? { limit: Number(values.limit) } : {}),
      ...(values.workspace ? { workspaceId: values.workspace } : {}),
      ...(values.kind ? { kind: values.kind } : {}),
      ...(values.before ? { before: values.before } : {}),
      ...(values.override ? { overrideId: values.override } : {}),
      reason: values.reason,
      ...(values.ticket ? { ticketRef: values.ticket } : {}),
    });
    if (!parsed.success) throw new Error(`${parsed.error.issues.map(i => `${i.path.join('.') || 'input'}: ${i.message}`).join('; ')}\n${USAGE}`);
    const actor = defaultActor(values.actor);
    const { result, partitions, audit } = await releaseHeldMailTx(db, parsed.data);
    await writeScriptOperatorAudit(db, actor, audit);
    const output = { ...result, partitions };
    write(JSON.stringify(output, null, 2));
    return output;
  }
  throw new Error(USAGE);
}

if (import.meta.main) {
  const client = new Client(postgresConnection(process.env.DATABASE_URL));
  await client.connect();
  const cmd = process.argv[2];
  const mutates = cmd === 'set' || cmd === 'end' || cmd === 'release-held';
  try {
    if (mutates) await client.query('BEGIN');
    const out = await runOverrideCli(client, process.argv.slice(2));
    if (mutates) await client.query('COMMIT');
    if (cmd === 'release-held' && out && typeof out === 'object' && 'partitions' in out && Array.isArray(out.partitions)) {
      for (const p of out.partitions as { region: string; accountId?: string; priority: boolean }[]) {
        if (p.priority) await client.query('SELECT pg_notify($1, $2)', ['bane_priority', dispatchWakeKey(p.region, p.accountId)]).catch(() => {});
      }
    }
  } catch (error) {
    if (mutates) await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    await client.end();
  }
}