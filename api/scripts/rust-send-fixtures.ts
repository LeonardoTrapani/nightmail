// Generates the fixtures the Rust send path (gateway/api) is built and tested against, from TypeScript's own behaviour:
//   gateway/api/fixtures/send/statement-key.sql, statement-nokey.sql  TypeScript's one-statement admission text, cut
//   gateway/api/fixtures/send/policy.json                              the constant policy and the settings that feed it
//   gateway/api/fixtures/send/vectors.json                             request bodies and what TypeScript does with each
// Usage, from api/: node --import tsx scripts/rust-send-fixtures.ts           rewrites the four files
//                   node --import tsx scripts/rust-send-fixtures.ts --check   writes nothing; exits 1 naming the first stale file
// Nothing here touches a database: the real createApp() answers each request with app.fetch(request, runtime) over a fake
// db that records every statement (PgDialect.sqlToQuery) and returns crafted rows. The settings proofs load hundreds of
// configurations, which logs and remembers the features they disable, so the in-process entry point (rustSendFixtures,
// which the acceptance test calls) runs that part in a child process.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sql, type SQL } from 'drizzle-orm';
import { PgDialect } from 'drizzle-orm/pg-core';
import { createApp } from '../src/app.js';
import { loadConfig, CONFIG_KEYS } from '../src/config.js';
import { settingNames } from '../src/brand.js';
import type { Config, Runtime } from '../src/core/types.js';
import { admission } from '../src/sending/admission.js';
import { SingleSendInput, normalizeSender } from '../src/sending/schemas.js';
import { canonical, requestHash, validIdempotencyKey } from '../src/core/idempotency.js';
import { sesHeaders } from '../src/sending/mime.js';
import { regionPattern } from '../src/ses/region-state.js';
import { dispatchWakeKey } from '../src/sending/dispatcher.js';
import { peekHygieneLists, forgetHygieneLists } from '../src/audience/hygiene/lists.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Env = Record<string, string>;
const COMMAND = 'node --import tsx scripts/rust-send-fixtures.ts';
const DIR = 'gateway/api/fixtures/send';
const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const dialect = new PgDialect();
const ID = /email_[0-9a-f]{32}/g, ID_PLACEHOLDER = 'email_<ID>';
const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const stable = (value: unknown): string => JSON.stringify(sortKeys(value), null, 2) + '\n';
function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(k => [k, sortKeys((value as Record<string, unknown>)[k])]));
  return value;
}

// ----- Configurations --------------------------------------------------------------------------------------------------
// What .github/scripts/acceptance.sh gives the HTTP server (no MULTI_TENANT, ENABLE_LIVE_SES=false), with fixed
// stand-ins for its random and per-shard values. Never read from process.env: the output must not depend on who runs it.
const FIXTURE_ENV: Env = {
  AUTH_ALLOWED_SUBJECTS: 'acceptance-operator', ACCOUNT_REQUIRED_ACR: 'urn:anomaly:acr:google', ACCOUNT_CLIENT_ID: 'fixture', ACCOUNT_CLIENT_PRIVATE_KEY: 'unused-by-session-fixture',
  BANE_ROOT_SECRET: 'f'.repeat(72), ENABLE_LIVE_SES: 'false', AWS_EC2_METADATA_DISABLED: 'true', WEBHOOK_ALLOWED_HOSTS: 'example.com',
  S3_ACCESS_KEY_ID: 'S3RVER', S3_SECRET_ACCESS_KEY: 'S3RVER', S3_BUCKET: 'fixture', SIMULATED_SES_LATENCY_MS: '0', SIMULATED_SES_DELIVERY_DELAY_MS: '0',
  NIGHTMAIL_HYGIENE_LISTS: 'off', NIGHTMAIL_HYGIENE_DNS: 'off', PUBLIC_URL: 'http://127.0.0.1:8787', API_BASE_URL: 'http://127.0.0.1:8787', ACCOUNT_ISSUER: 'https://127.0.0.1:9787',
};
const PLATFORM_ACCOUNT = '111122223333', CREDS = { AWS_ACCESS_KEY_ID: 'AKIDFIXTURE', AWS_SECRET_ACCESS_KEY: 'fixture-secret' };
// The behaviour spec's hosted-sim (its section 4.4), with the platform account regional sending requires.
const HOSTED_SIM_ENV: Env = { ...FIXTURE_ENV, MULTI_TENANT: 'true', NIGHTMAIL_REGIONAL_SENDING: 'true', NIGHTMAIL_REQUIRE_DMARC_FOR_BULK: 'true', NIGHTMAIL_HOSTED_SCREEN: 'true',
  ENABLE_LIVE_SES: 'false', NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT };

// ----- Driving the real app over a fake database -------------------------------------------------------------------------
const TOKEN = 'nm_' + '0123456789abcdef'.repeat(4), WORKSPACE = 'default', KEY_ID = 'key_fixture';
type Statement = { sql: string; params: unknown[] };
type Run = { status: number; body: string; statements: Statement[] };
const param = (s: Statement, prefix: string) => s.params.find((p): p is string => typeof p === 'string' && p.startsWith(prefix));
const policyParam = (s: Statement) => param(s, '{"limits":');
function fakeDb(statements: Statement[]) {
  const db = {
    async execute(query: SQL) {
      const q = dialect.sqlToQuery(query), statement = { sql: q.sql, params: q.params };
      statements.push(statement);
      if (q.sql.includes('/* send admission')) {
        // Allowed, as send_admission answers a self-hosted send: each mail in the region it asked for, else the default.
        const policy = JSON.parse(policyParam(statement) ?? '{}') as { mails?: { region?: string }[] };
        const fast = q.sql.includes('credential AS MATERIALIZED');
        return { rows: [{ id: KEY_ID, workspace_id: WORKSPACE, permissions: ['manage'], domains: [], used: fast ? 1 : 0, max_requests: fast ? 1200 : 0,
          s: { allowed: true, mails: (policy.mails ?? []).map(m => ({ region: m.region ?? 'us-east-1', binding: null, connection: null })), billing: null, assets: [], shared: false },
          ineligible: null, max_send_rate: null }] };
      }
      if (q.sql.includes('FROM api_keys k LEFT JOIN mail_grant_objects')) return { rows: [{ id: KEY_ID, workspace_id: WORKSPACE, key_id: KEY_ID, permissions: ['manage'], domains: [],
        grant_id: null, agent_setup: false, expires_at: null, revoked_at: null, revoked_via: null, ended: false, max_requests: 1200, used: 1 }] };
      return { rows: [] };
    },
    async transaction<T>(fn: (tx: unknown) => Promise<T>) { return fn(db); },
  };
  return db;
}
function harness(config: Config) {
  const statements: Statement[] = [], db = fakeDb(statements);
  const runtime = { config, db, storage: { async put() { throw new Error('unused'); }, async delete() { throw new Error('unused'); }, async get() { return null; } } } as unknown as Runtime;
  // As src/server.ts sets it on Node: a transactional send wakes the dispatcher's priority partition.
  runtime.dispatch = async (region, account, _count, _kind, priority) => {
    if (priority) await runtime.db.execute(sql`SELECT pg_notify('bane_priority', ${dispatchWakeKey(region, account)})`);
  };
  const app = createApp();
  return async (body: string, key: string | null): Promise<Run> => {
    statements.length = 0;
    const headers: Record<string, string> = { authorization: 'Bearer ' + TOKEN, 'content-type': 'application/json' };
    if (key !== null) headers['idempotency-key'] = key;
    const response = await app.fetch(new Request(config.publicUrl + '/v1/emails/send', { method: 'POST', headers, body }), runtime);
    return { status: response.status, body: await response.text(), statements: [...statements] };
  };
}
const admissionOf = (run: Run) => run.statements.find(s => s.sql.includes('/* send admission'));

// ----- 1. The one-statement admission text -------------------------------------------------------------------------------
const CUT_START = 'submitted_rows AS MATERIALIZED', FINAL_SELECT = 'SELECT k.id,k.workspace_id,k.permissions,k.domains,k.used,k.max_requests,k.s,';
function cut(text: string) {
  const start = text.indexOf(CUT_START), end = text.lastIndexOf(FINAL_SELECT);
  if (start < 0 || end < start) throw new Error('The admission statement no longer has submitted_rows before its final SELECT: update rust-send-fixtures.ts.');
  return { head: text.slice(0, start), body: text.slice(start, end).replace(/\s+$/, ''), tail: text.slice(end) };
}
type Known = { path: string; key: string | null; hash: string | null };
/** What a placeholder carries, told by its value: the statement's parameters, recognised one by one. */
function describe(value: unknown, known: Known) {
  if (value === 1200) return 'max_requests (API_RATE_LIMIT_PER_MINUTE)';
  if (typeof value === 'boolean') return 'simulated';
  if (value === null) return 'scheduled_at (null)';
  if (typeof value !== 'string') return undefined;
  if (value === known.path) return 'request path';
  if (value === known.key) return 'Idempotency-Key';
  if (value === known.hash) return 'request hash';
  if (value === 'queued') return 'status (queued)';
  if (/^[0-9a-f]{64}$/.test(value)) return 'sha256 hex of the bearer token';
  if (/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value)) return 'app clock (last_used_at)';
  if (value.startsWith('[{"ord":0,')) return 'rows json';
  if (value.startsWith('{"limits":')) return 'policy json';
  if (value.startsWith('{"claim":')) return 'claim json {"claim":{path,key,hash,receipt}}';
  return undefined;
}
function headerLine(body: string, whole: string, params: unknown[], known: Known) {
  const used = (part: string) => [...new Set([...part.matchAll(/\$(\d+)\b/g)].map(m => Number(m[1])))].sort((a, b) => a - b);
  const name = (n: number) => {
    const d = describe(params[n - 1], known);
    if (!d) throw new Error('Placeholder $' + n + ' of the admission statement carries a value rust-send-fixtures.ts does not recognise: update describe().');
    return '$' + n + ' ' + d;
  };
  const inBody = used(body), inHead = used(whole).filter(n => !inBody.includes(n));
  if (used(whole).length !== params.length) throw new Error('The admission statement has parameters its text does not name.');
  return "-- Generated by '" + COMMAND + "' (in api/) from TypeScript's one-statement send admission (tryAtomicKeyAdmission, then admitSends with the credential identity) for a text-only transactional single send; do not edit. "
    + 'Text from "' + CUT_START + '" up to, not including, the final SELECT; trailing whitespace dropped. Placeholders here: ' + inBody.map(name).join(', ')
    + '. The head (credential CTEs, not in this file) uses: ' + inHead.map(name).join(', ') + '.';
}
const STATEMENT_BODY = JSON.stringify({ from: 'hello@acme.com', to: 'reader@example.net', subject: 'Hi', text: 'x' });
async function oneStatement(config: Config, key: string | null) {
  const send = harness(config);
  const warm = await send(STATEMENT_BODY, null); // A key this process just verified (bearerActor) takes the one-statement path next.
  if (warm.status !== 202) throw new Error('Warm-up send answered ' + warm.status + ': ' + warm.body);
  const run = await send(STATEMENT_BODY, key), statement = admissionOf(run);
  if (run.status !== 202 || run.statements.length !== 2 || !statement?.sql.includes('credential AS MATERIALIZED')) throw new Error('The send did not take the one-statement path (' + run.status + ', ' + run.statements.length + ' statements).');
  const hash = await requestHash(SingleSendInput.parse(JSON.parse(STATEMENT_BODY)));
  return { statement, parts: cut(statement.sql), known: { path: '/v1/emails/send', key, hash: key === null ? null : hash } };
}
/** The text with its placeholders renumbered from $1 in order of first use: to compare two numberings of one text. */
const renumbered = (text: string) => { const seen = new Map<string, number>(); return text.replace(/\$(\d+)\b/g, (_, n: string) => '$' + (seen.get(n) ?? seen.set(n, seen.size + 1).get(n))); };
/** The two statement files, and (for a person) the head and final SELECT that were cut off. */
export async function statementFiles() {
  const fixtureMulti = { ...loadConfig(FIXTURE_ENV), multiTenant: true }; // Only the fast path's own gate, as the in-process query-budget test sets it.
  const hostedSim = loadConfig(HOSTED_SIM_ENV);
  const files: Record<string, string> = {}, cutOff: Record<string, { head: string; tail: string }> = {};
  for (const [file, key] of [['statement-key.sql', 'fixture-key'], ['statement-nokey.sql', null]] as const) {
    const a = await oneStatement(fixtureMulti, key), b = await oneStatement(hostedSim, key);
    if (a.statement.sql !== b.statement.sql) throw new Error(file + ': the statement text differs between the fixture and hosted-sim configurations.');
    // The general path (every fixture send over HTTP) runs the same text after its actor principal, numbered from $5.
    const general = admissionOf(await harness(loadConfig(FIXTURE_ENV))(STATEMENT_BODY, key));
    if (!general || renumbered(cut(general.sql).body) !== renumbered(a.parts.body)) throw new Error(file + ": the general path's admission statement differs from the one-statement path's after submitted_rows.");
    files[DIR + '/' + file] = headerLine(a.parts.body, a.statement.sql, a.statement.params, a.known) + '\n' + a.parts.body + '\n';
    cutOff[file] = { head: a.parts.head, tail: a.parts.tail };
  }
  return { files, cutOff };
}

// ----- 2. The policy and the settings that feed it -----------------------------------------------------------------------
const PER_REQUEST = ['mails', 'cost', 'marketing', 'billable', 'claim'];
const OUTSIDE_SETTINGS = ['limits', 'stage', 'locks'];
// Policy keys no setting changes, each with why.
const CONSTANT: Record<string, string> = {
  caps: 'hostedSendCaps is { firstWeek: EVALUATION.limit }, a code constant (src/config.ts, src/standing-model.ts).',
  emailUc: 'RATES.emailUc, a code constant (src/billing/rates.ts).',
};
/** The policy send_admission is given for a send, as admission() renders it for a request with no keys of its own. */
async function policyFor(env: Env): Promise<Record<string, Json>> {
  const config = loadConfig(env);
  const query = dialect.sqlToQuery(await admission({ config } as unknown as Runtime, WORKSPACE, sql`NULL::jsonb`, { stage: 'send', locks: 'take' }));
  const raw = policyParam({ sql: query.sql, params: query.params });
  if (!raw) throw new Error('admission() no longer renders its request as a {"limits":…} parameter.');
  return JSON.parse(raw) as Record<string, Json>;
}
// Every setting that changes a policy key, proven: [key, setting, value, base] says that setting the value over the base
// (the fixture's environment plus what the base names) changes that key. A NIGHTMAIL_<x> setting is proven under each of
// its names (brand.ts settingNames).
const LIVE = { ENABLE_LIVE_SES: 'true', ...CREDS }, MT = { MULTI_TENANT: 'true', NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT };
const WS = 'ws_' + 'a'.repeat(32), BUILTIN = 'example.email', RUNTIME_CREDS = '{"accessKeyId":"A","secretAccessKey":"B"}';
type Proof = [key: string, env: string, value: string, base: Env];
const PROOFS: Proof[] = [
  ['simulated', 'ENABLE_LIVE_SES', 'true', CREDS],
  ['simulated', 'AWS_ACCESS_KEY_ID', 'AKIDFIXTURE', { ENABLE_LIVE_SES: 'true', AWS_SECRET_ACCESS_KEY: 'fixture-secret' }],
  ['simulated', 'AWS_SECRET_ACCESS_KEY', 'fixture-secret', { ENABLE_LIVE_SES: 'true', AWS_ACCESS_KEY_ID: 'AKIDFIXTURE' }],
  ['simulated', 'AWS_RUNTIME_CREDENTIALS', RUNTIME_CREDS, { ENABLE_LIVE_SES: 'true' }],
  ['multiTenant', 'MULTI_TENANT', 'true', {}],
  ['regional', 'NIGHTMAIL_REGIONAL_SENDING', 'true', MT],
  ['regional', 'MULTI_TENANT', 'true', { NIGHTMAIL_REGIONAL_SENDING: 'true', NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT }],
  ['trustedPool', 'NIGHTMAIL_TRUSTED_POOL', 'true', { ...MT, NIGHTMAIL_REGIONAL_SENDING: 'true' }],
  ['trustedPool', 'NIGHTMAIL_REGIONAL_SENDING', 'true', { ...MT, NIGHTMAIL_TRUSTED_POOL: 'true' }],
  ['trustedPool', 'MULTI_TENANT', 'true', { NIGHTMAIL_REGIONAL_SENDING: 'true', NIGHTMAIL_TRUSTED_POOL: 'true', NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT }],
  ['requireDmarc', 'NIGHTMAIL_REQUIRE_DMARC_FOR_BULK', 'true', MT],
  ['requireDmarc', 'ENABLE_LIVE_SES', 'true', { ...MT, ...CREDS, TYPESAFE_API_KEY: 'fixture-typesafe' }],
  ['requireDmarc', 'MULTI_TENANT', 'true', { NIGHTMAIL_REQUIRE_DMARC_FOR_BULK: 'true' }],
  ['platform', 'MULTI_TENANT', 'true', {}],
  ['platform', 'PUBLIC_URL', 'https://mail.example.org', MT],
  ['platform', 'NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE', WS, { ...MT, NIGHTMAIL_REGIONAL_SENDING: 'true' }],
  ['platform', 'NIGHTMAIL_REGIONAL_SENDING', 'true', { ...MT, NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE: WS }],
  ['platformWorkspace', 'NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE', WS, MT],
  ['platformWorkspace', 'MULTI_TENANT', 'true', { NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE: WS }],
  ['headroom', 'DISPATCH_DAILY_HEADROOM_PERCENT', '25', {}],
  ['builtin', 'NIGHTMAIL_BUILTIN_DOMAIN', BUILTIN, MT],
  ['builtin', 'NIGHTMAIL_BUILTIN_SEND_SCOPE', 'members', { ...MT, NIGHTMAIL_BUILTIN_DOMAIN: BUILTIN }],
  ['builtin', 'MULTI_TENANT', 'true', { NIGHTMAIL_BUILTIN_DOMAIN: BUILTIN }],
  ['builtin', 'PUBLIC_URL', 'https://app.' + BUILTIN, { ...MT, NIGHTMAIL_BUILTIN_DOMAIN: BUILTIN }],
  ['builtin', 'PREVIOUS_PUBLIC_URLS', 'https://app.' + BUILTIN, { ...MT, NIGHTMAIL_BUILTIN_DOMAIN: BUILTIN }],
  ['readiness', 'ENABLE_LIVE_SES', 'true', CREDS],
  ['readiness', 'AWS_ACCESS_KEY_ID', 'AKIDOTHER', LIVE],
  ['readiness', 'AWS_SECRET_ACCESS_KEY', 'other-secret', LIVE],
  ['readiness', 'AWS_SESSION_TOKEN', 'fixture-session', LIVE],
  ['readiness', 'AWS_RUNTIME_CREDENTIALS', RUNTIME_CREDS, LIVE],
  ['readiness', 'PUBLIC_URL', 'https://mail.example.org', LIVE],
  ['readiness', 'SES_FEEDBACK_URL', 'https://events.example.org/v1/events/ses', LIVE],
  ['readiness', 'MULTI_TENANT', 'true', { ...LIVE, NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT, TYPESAFE_API_KEY: 'fixture-typesafe' }],
];
// The two settings that decide the sending mode Rust owns (config.ts reads each as 'true' | 'false', default 'false').
const MODE = ['MULTI_TENANT', 'ENABLE_LIVE_SES'];
const aliases = (env: string) => env.startsWith('NIGHTMAIL_') ? settingNames(env.slice('NIGHTMAIL_'.length)) : [env];
// Discovery: every name config.ts reads (CONFIG_KEYS, earlier names included), set to each of these values over each of
// these bases. A (name, policy key) change no proof names fails the generator, so a setting that starts to feed the policy
// must be added above (and so reaches policy.json, and Rust).
const PROBE_VALUES = ['', 'true', 'false', 'on', 'off', '0', '1', '25', '100', '1,1', 'anyone', 'members', 'linked', 'embedded', 'reject', 'flag', 'nightmail', 'Nightmail',
  'https://mail.example.org', 'https://events.example.org/x', 'http://localhost:9', 'mail.example.org', BUILTIN, WS, 'lst_' + 'a'.repeat(32), '999988887777',
  'us-west-2', 'AKIDPROBE', 'x'.repeat(40), '{"accessKeyId":"P","secretAccessKey":"Q"}', '2026-01-01T00:00:00Z', 'urn:anomaly:acr:google'];
const PROBE_BASES: Env[] = [{}, LIVE, MT, { ...MT, NIGHTMAIL_REGIONAL_SENDING: 'true', NIGHTMAIL_TRUSTED_POOL: 'true', NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE: WS, NIGHTMAIL_BUILTIN_DOMAIN: BUILTIN },
  { ...MT, ...LIVE, NIGHTMAIL_REGIONAL_SENDING: 'true', TYPESAFE_API_KEY: 'fixture-typesafe' }];
const changedKeys = (a: Record<string, Json>, b: Record<string, Json>) => [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
async function tryPolicy(env: Env) { try { return await policyFor(env); } catch { return null; } }
/** policy.json's settings. It loads thousands of configurations: run it in a process of its own (settingsInChild). */
export async function policySettings() {
  const fixture = await policyFor(FIXTURE_ENV);
  const keys = Object.keys(fixture).filter(k => !OUTSIDE_SETTINGS.includes(k));
  const declared = new Map<string, Set<string>>(keys.map(k => [k, new Set()]));
  const problems: string[] = [];
  for (const [key, env, value, base] of PROOFS) for (const name of aliases(env)) {
    if (!declared.has(key)) { problems.push('a proof names policy.' + key + ', which the policy no longer has'); continue; }
    const before = await tryPolicy({ ...FIXTURE_ENV, ...base }), after = await tryPolicy({ ...FIXTURE_ENV, ...base, [name]: value });
    if (!before || !after) problems.push(name + '=' + value + ' over ' + JSON.stringify(base) + ': the configuration does not load');
    else if (!changedKeys(before, after).includes(key)) problems.push(name + '=' + value + ' over ' + JSON.stringify(base) + ' does not change policy.' + key);
    else declared.get(key)!.add(name);
  }
  for (const key of keys) if (!declared.get(key)!.size && !CONSTANT[key]) problems.push('policy.' + key + ' has no setting that feeds it and is not listed in CONSTANT');
  for (const key of Object.keys(CONSTANT)) if (!keys.includes(key) || declared.get(key)!.size) problems.push('CONSTANT lists ' + key + ', which the policy does not have or a setting changes');
  for (const base of PROBE_BASES) {
    const before = await policyFor({ ...FIXTURE_ENV, ...base });
    for (const name of CONFIG_KEYS) for (const value of PROBE_VALUES) {
      if ((base[name] ?? FIXTURE_ENV[name]) === value) continue;
      const after = await tryPolicy({ ...FIXTURE_ENV, ...base, [name]: value });
      if (after) for (const key of changedKeys(before, after)) if (!declared.get(key)?.has(name))
        problems.push(name + '=' + JSON.stringify(value) + ' over ' + JSON.stringify(base) + ' changes policy.' + key + ', and no proof in rust-send-fixtures.ts names that setting');
    }
  }
  if (problems.length) throw new Error('policy settings:\n  ' + [...new Set(problems)].join('\n  '));
  const settings: Record<string, Json> = Object.fromEntries(keys.filter(k => !CONSTANT[k]).map(k => [k, [...declared.get(k)!].sort()]));
  settings.constant = CONSTANT;
  settings.mode = Object.fromEntries(MODE.map(env => [env, { default: 'false', owned: 'unset or "false"', keys: keys.filter(k => declared.get(k)!.has(env)).sort() }]));
  return settings;
}
// ----- What the Rust server checks at start -------------------------------------------------------------------------------
// Rust owns sends only on the owned base: the fixture's environment with MULTI_TENANT and ENABLE_LIVE_SES absent or
// "false". policy.json's startup says, from probes over that base: which values of those two keep the default policy
// (mode), which settings change the policy there with some value (refuse: Rust refuses to start with any of them present),
// and why each other setting the policy names cannot change it there (ignored).
const ABSENT = '(absent)';
const without = (env: Env, ...names: string[]) => Object.fromEntries(Object.entries(env).filter(([k]) => !names.includes(k)));
const OWNED_ENV = without(FIXTURE_ENV, ...MODE);
const OWNED_BASES: Env[] = [OWNED_ENV, { ...OWNED_ENV, MULTI_TENANT: 'false', ENABLE_LIVE_SES: 'false' }];
const setTo = (env: Env, name: string, value: string): Env => value === ABSENT ? without(env, name) : { ...env, [name]: value };
// What a mode value is judged over: the owned base, and the owned base with each setting that changes the policy only together with a mode.
const MODE_COMPANIONS: Env[] = [{}, CREDS, { AWS_RUNTIME_CREDENTIALS: RUNTIME_CREDS }, { NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT },
  { NIGHTMAIL_REGIONAL_SENDING: 'true', NIGHTMAIL_PLATFORM_AWS_ACCOUNT: PLATFORM_ACCOUNT }, { NIGHTMAIL_REQUIRE_DMARC_FOR_BULK: 'true' },
  { NIGHTMAIL_BUILTIN_DOMAIN: BUILTIN }, { NIGHTMAIL_PLATFORM_DOMAIN_WORKSPACE: WS }, { TYPESAFE_API_KEY: 'fixture-typesafe' }];
const MODE_VALUES = [ABSENT, '', 'false', 'true', 'FALSE', 'True', '0', '1', 'off', 'no', ' false'];
export async function startupPolicy(settings: Record<string, Json>) {
  const problems: string[] = [];
  const owned = await policyFor(OWNED_ENV);
  for (const base of OWNED_BASES) if (stable(await policyFor(base)) !== stable(owned)) problems.push('the owned base ' + JSON.stringify(without(base, ...Object.keys(OWNED_ENV))) + ' does not render the default policy');
  // mode: each value of each mode setting (the other one absent), over every companion.
  const mode: Record<string, Json> = {};
  for (const name of MODE) {
    const values: string[] = [], other: Record<string, Json> = {};
    for (const value of MODE_VALUES) {
      if (!await tryPolicy(setTo(OWNED_ENV, name, value))) { other[value] = 'refused: the configuration does not load'; continue; }
      let change: Json = null;
      for (const companion of MODE_COMPANIONS) {
        const before = await tryPolicy({ ...OWNED_ENV, ...companion }), after = await tryPolicy(setTo({ ...OWNED_ENV, ...companion }, name, value));
        if (before && !after) { change = 'refused over ' + JSON.stringify(companion) + ': the configuration does not load'; break; }
        const keys = before && after ? changedKeys(before, after) : [];
        if (keys.length) { change = { changes: keys, over: companion }; break; }
      }
      if (change === null) values.push(value); else other[value] = change;
    }
    if (!values.includes(ABSENT) || !values.includes('false')) problems.push(name + ': absent and "false" must keep the default policy');
    if (Object.keys(other).length < 2) problems.push(name + ': fewer than two values change the policy or are refused');
    mode[name] = { default: values, other };
  }
  // refuse: every name config.ts reads (earlier names included), set to every probe value or removed, over each owned base.
  const values = [...new Set([ABSENT, ...PROBE_VALUES, ...PROOFS.map(p => p[2])])];
  const refuse: Record<string, Json> = {}, changing = new Set<string>();
  for (const base of OWNED_BASES) for (const name of CONFIG_KEYS) {
    if (MODE.includes(name)) continue;
    for (const value of values) {
      if (value === (base[name] ?? ABSENT)) continue;
      const after = await tryPolicy(setTo(base, name, value)), keys = after ? changedKeys(owned, after) : [];
      if (!keys.length) continue;
      changing.add(name);
      // The example is a value someone would set; the empty one is reported on its own (empty).
      if (!refuse[name] || ((refuse[name] as { example: string }).example === '' && value !== '')) refuse[name] = { example: value, key: keys[0]! };
    }
  }
  for (const name of Object.keys(refuse)) {
    const after = await tryPolicy(setTo(OWNED_ENV, name, '')), keys = after ? changedKeys(owned, after) : [];
    (refuse[name] as Record<string, Json>).empty = !after ? 'refused: the configuration does not load' : keys.length ? { changes: keys } : 'no change';
  }
  // ignored: the other names settings lists, with the modes their proofs needed.
  const named = [...new Set(Object.entries(settings).filter(([k]) => k !== 'constant' && k !== 'mode').flatMap(([, v]) => v as string[]))].sort();
  const ignored: Record<string, Json> = {};
  for (const name of named) {
    if (MODE.includes(name) || changing.has(name)) continue;
    if (!CONFIG_KEYS.includes(name)) { problems.push(name + ' is in settings but not in CONFIG_KEYS, so no probe covers it'); continue; }
    const proofs = PROOFS.filter(([, env]) => aliases(env).includes(name));
    const gates = [...new Set(proofs.flatMap(([, , , base]) => MODE.filter(m => base[m] === 'true')))].sort();
    if (!gates.length || proofs.some(([, , , base]) => !MODE.some(m => base[m] === 'true'))) { problems.push(name + ': a proof changes the policy without MULTI_TENANT or ENABLE_LIVE_SES, yet no probe on the owned base does'); continue; }
    const keys = [...new Set(proofs.map(([key]) => key))].sort();
    ignored[name] = 'changes the policy (' + keys.join(', ') + ') only with ' + gates.map(g => g + '=true').join(' or ') + '; no probe value changes it on the owned base';
  }
  for (const name of named) if (!MODE.includes(name) && !(name in refuse) && !(name in ignored)) problems.push(name + ' is in settings but in none of startup.mode, startup.refuse, startup.ignored');
  for (const name of Object.keys(refuse)) if (!named.includes(name)) problems.push(name + ' changes the policy on the owned base but settings does not list it');
  if (problems.length) throw new Error('startup:\n  ' + [...new Set(problems)].join('\n  '));
  return { base: 'the fixture environment (.github/scripts/acceptance.sh, fixed stand-ins) with MULTI_TENANT and ENABLE_LIVE_SES absent or "false"',
    rule: 'refuse to start when the send opt-in is on and any refuse name is present with any value (empty included), or a mode name holds a value outside its default list; ' + ABSENT + ' means the variable is not set',
    mode, refuse, ignored };
}
/** Both parts of policy.json that load configurations by the thousand. */
export async function policyFacts() { const settings = await policySettings(); return { settings, startup: await startupPolicy(settings) as unknown as Json }; }
type Facts = Awaited<ReturnType<typeof policyFacts>>;
const SETTINGS_MARK = 'RUST_SEND_FIXTURE_SETTINGS ';
function settingsInChild(): Facts {
  let out: string;
  try {
    out = execFileSync(process.execPath, ['--import', 'tsx', fileURLToPath(import.meta.url), '--settings'],
      { cwd: fileURLToPath(new URL('..', import.meta.url)), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 << 20 });
  } catch (error) {
    const stderr = String((error as { stderr?: unknown }).stderr ?? '');
    throw new Error('The settings proofs failed (' + COMMAND + ' --settings):\n' + (stderr.slice(stderr.indexOf('Error')) || String(error)));
  }
  const line = out.split('\n').find(l => l.startsWith(SETTINGS_MARK));
  if (!line) throw new Error('The settings process printed no result.');
  return JSON.parse(line.slice(SETTINGS_MARK.length)) as Facts;
}

// ----- 3. The body corpus ----------------------------------------------------------------------------------------------
type Vector = { name: string; body: string; idempotencyKey: string | null };
const B = { from: 'sender@example.com', to: 'reader@example.net', subject: 'Hello', text: 'Hi there' };
const at = (n: number, domain = 'example.net', prefix = 'r') => Array.from({ length: n }, (_, i) => prefix + (i + 1) + '@' + domain);
const headers = (n: number) => Array.from({ length: n }, (_, i) => ({ name: 'X-H' + String(i + 1).padStart(2, '0'), value: 'v' + (i + 1) }));
// Headers whose names and values total exactly `total` characters: X-Hnn names, values of at most 990.
function headersTotalling(total: number) {
  const out: { name: string; value: string }[] = [];
  for (let left = total, i = 1; left > 0; i++) {
    const name = 'X-H' + String(i).padStart(2, '0'), value = 'v'.repeat(Math.min(990, left - name.length));
    out.push({ name, value }); left -= name.length + value.length;
  }
  return out;
}
function corpus(): Vector[] {
  const out: Vector[] = [];
  const add = (name: string, body: string | Record<string, unknown>, idempotencyKey: string | null = 'key-' + name) => { out.push({ name, body: typeof body === 'string' ? body : JSON.stringify(body), idempotencyKey }); };
  // Shapes of the common body, and the spec's three hashes (3.6).
  add('minimal', B);
  add('minimal-no-key', B, null);
  add('known-288945', { from: 'hello@acme.com', to: 'reader@example.net', subject: 'Hi', text: 'x' });
  add('known-288945-reordered', { text: 'x', subject: 'Hi', to: 'reader@example.net', from: 'hello@acme.com' });
  add('known-288945-explicit-defaults', { from: 'hello@acme.com', to: 'reader@example.net', cc: [], bcc: [], replyTo: [], kind: 'transactional', attachments: [], subject: 'Hi', text: 'x' });
  add('known-ecac25', { from: 'hello@acme.com', to: ['reader@example.net'], subject: 'Hi', text: 'x' });
  add('known-c5c3e0', { from: 'hello@acme.com', to: 'reader@example.net', subject: 'Your receipt', html: '<p>Hi <a href="https://acme.com/r/1">receipt</a></p>', text: 'Hi' });
  add('to-array-one', { ...B, to: ['reader@example.net'] });
  add('to-array-several', { ...B, to: at(3) });
  add('cc-bcc-replyto', { ...B, cc: ['copy@example.net'], bcc: ['blind@example.net'], replyTo: ['replies@example.com', 'help@example.com'] });
  add('explicit-defaults', { ...B, cc: [], bcc: [], replyTo: [], kind: 'transactional', attachments: [] });
  add('key-order-reversed', Object.fromEntries(Object.entries({ ...B, cc: ['c@example.net'] }).reverse()));
  add('header-key-order', { ...B, headers: [{ value: 'one', name: 'X-Order' }] });
  add('pretty-printed-crlf-tabs', JSON.stringify({ ...B, cc: ['c@example.net'] }, null, '\t').replace(/\n/g, '\r\n'));
  add('spaced', ' { "from" : "sender@example.com" , "to" : [ "reader@example.net" ] , "subject" : "Hello" , "text" : "Hi there" } \n');
  add('escaped-solidus-and-unicode', '{"from":"sender@example.com","to":"reader@example.net","subject":"H\\u00e9llo \\/ x","text":"caf\\u00e9 \\ud83d\\ude00"}');
  add('fromName-ascii', { ...B, fromName: 'Acme Billing' });
  add('fromName-empty', { ...B, fromName: '' });
  add('fromName-200', { ...B, fromName: 'n'.repeat(200) });
  add('fromName-201', { ...B, fromName: 'n'.repeat(201) });
  add('fromName-non-ascii', { ...B, fromName: 'Élodie 日本語' });
  add('fromName-encoded-word', { ...B, fromName: '=?utf-8?q?Acme?=' });
  add('fromName-at-sign', { ...B, fromName: 'a@b' });
  add('fromName-angle', { ...B, fromName: 'Acme <x>' });
  add('fromName-nul', { ...B, fromName: 'Ac\u0000me' });
  add('tracking-true', { ...B, tracking: true });
  add('tracking-false', { ...B, tracking: false });
  add('screen-false', { ...B, screen: false });
  add('region-us-east-1', { ...B, region: 'us-east-1' });
  add('region-eu-west-1', { ...B, region: 'eu-west-1' });
  add('region-not-aws-shape', { ...B, region: 'Mars' });
  add('region-empty', { ...B, region: '' });
  add('region-41', { ...B, region: 'r'.repeat(41) });
  // Custom headers (spec 2.4).
  add('headers-empty', { ...B, headers: [] });
  add('headers-order', { ...B, headers: [{ name: 'X-B', value: '2' }, { name: 'X-A', value: '1' }] });
  add('headers-case', { ...B, headers: [{ name: 'x-custom-ID', value: 'abc' }] });
  add('headers-spaces-kept', { ...B, headers: [{ name: 'X-Pad', value: '  padded  ' }] });
  add('headers-references', { ...B, headers: [{ name: 'References', value: '<a@x.example> <b@x.example>' }] });
  add('headers-list-id-bulk', { ...B, headers: [{ name: 'List-Id', value: '<news.example.com>' }] });
  add('headers-list-help-bulk', { ...B, headers: [{ name: 'list-help', value: '<https://example.com/help>' }] });
  add('headers-precedence-bulk', { ...B, headers: [{ name: 'Precedence', value: 'bulk' }] });
  add('headers-precedence-padded-list', { ...B, headers: [{ name: 'PRECEDENCE', value: ' List ' }] });
  add('headers-precedence-other', { ...B, headers: [{ name: 'Precedence', value: 'first-class' }] });
  add('headers-reserved', { ...B, headers: [{ name: 'Subject', value: 'x' }] });
  add('headers-list-unsubscribe-reserved', { ...B, headers: [{ name: 'List-Unsubscribe', value: '<https://x.example>' }] });
  add('headers-repeated', { ...B, headers: [{ name: 'X-A', value: '1' }, { name: 'x-a', value: '2' }] });
  add('headers-tab-in-value', { ...B, headers: [{ name: 'X-A', value: 'a\tb' }] });
  add('headers-unknown-key', { ...B, headers: [{ name: 'X-A', value: '1', extra: 'x' }] });
  add('headers-in-reply-to', { ...B, headers: [{ name: 'In-Reply-To', value: '<m1@example.com>' }] });
  add('headers-15', { ...B, headers: headers(15) });
  add('headers-16', { ...B, headers: headers(16) });
  add('headers-13-with-unsubscribe', { ...B, headers: headers(13), unsubscribe: { url: 'https://example.com/u' } });
  add('headers-14-with-unsubscribe', { ...B, headers: headers(14), unsubscribe: { url: 'https://example.com/u' } });
  add('header-name-76', { ...B, headers: [{ name: 'X-' + 'n'.repeat(74), value: 'v' }] });
  add('header-name-77', { ...B, headers: [{ name: 'X-' + 'n'.repeat(75), value: 'v' }] });
  add('header-value-990', { ...B, headers: [{ name: 'X-A', value: 'v'.repeat(990) }] });
  add('header-value-991', { ...B, headers: [{ name: 'X-A', value: 'v'.repeat(991) }] });
  add('header-line-998', { ...B, headers: [{ name: 'X-' + 'n'.repeat(6), value: 'v'.repeat(988) }] });
  add('header-line-999', { ...B, headers: [{ name: 'X-' + 'n'.repeat(7), value: 'v'.repeat(988) }] });
  add('headers-total-8192', { ...B, headers: headersTotalling(8192) });
  add('headers-total-8193', { ...B, headers: headersTotalling(8193) });
  // unsubscribe (spec 2.5 and 2.8).
  const urls: [string, string][] = [['plain', 'https://example.com/u?t=1'], ['upper-host', 'https://EXAMPLE.com/u'], ['upper-scheme', 'HTTPS://example.com/u'],
    ['port', 'https://example.com:8443/u'], ['no-path', 'https://example.com'], ['fragment', 'https://example.com/u#f'], ['query-only', 'https://example.com?x=1'],
    ['http', 'http://example.com/u'], ['userinfo', 'https://user:pw@example.com/u'], ['at-in-path', 'https://example.com/a@b'], ['space', 'https://example.com/a b'],
    ['xn-label', 'https://xn--abc.com/'], ['double-dot-host', 'https://a..b/'], ['leading-hyphen', 'https://-a.com/'], ['underscore', 'https://a_b.com/'],
    ['empty-port', 'https://a.com:/x'], ['port-65535', 'https://a.com:65535/x'], ['port-65536', 'https://a.com:65536/x'], ['non-ascii-host', 'https://bücher.de/u'],
    ['ipv4', 'https://192.0.2.1/u'], ['backslash', 'https://example.com\\u'], ['tab', 'https://example.com/\tu'], ['length-1000', 'https://example.com/' + 'p'.repeat(980)],
    ['length-1001', 'https://example.com/' + 'p'.repeat(981)]];
  for (const [name, url] of urls) add('unsubscribe-' + name, { ...B, unsubscribe: { url } });
  add('unsubscribe-unknown-key', { ...B, unsubscribe: { url: 'https://example.com/u', x: 'y' } });
  // Recipients: the count limits, the bulk rule and its simulator exception.
  add('recipients-9', { ...B, to: at(9) });
  add('recipients-10-bulk', { ...B, to: at(10) });
  add('recipients-10-across-to-cc-bcc-bulk', { ...B, to: at(4), cc: at(3, 'example.org', 'c'), bcc: at(3, 'example.org', 'b') });
  add('recipients-10-simulator', { ...B, to: at(10, 'simulator.amazonses.com', 'success+') });
  add('recipients-10-simulator-upper-case', { ...B, to: at(10, 'SIMULATOR.AmazonSES.com', 'success+') });
  add('recipients-9-real-1-simulator', { ...B, to: [...at(9), 'success@simulator.amazonses.com'] });
  add('recipients-50', { ...B, to: at(30), cc: at(10, 'example.org', 'c'), bcc: at(10, 'example.org', 'b') });
  add('recipients-51', { ...B, to: at(30), cc: at(11, 'example.org', 'c'), bcc: at(10, 'example.org', 'b') });
  add('to-50', { ...B, to: at(50) });
  add('to-51', { ...B, to: at(51) });
  add('to-empty-array', { ...B, to: [] });
  add('cc-49', { ...B, cc: at(49, 'example.org', 'c') });
  add('cc-50', { ...B, cc: at(50, 'example.org', 'c') });
  add('replyto-10', { ...B, replyTo: at(10, 'example.com', 'reply') });
  add('replyto-11', { ...B, replyTo: at(11, 'example.com', 'reply') });
  add('duplicates-kept', { ...B, to: ['a@example.net', 'a@example.net', 'A@EXAMPLE.NET'] });
  // Recipients that draw warnings, as a process with no hygiene lists loaded answers (the 66-domain floor).
  add('warning-typo', { ...B, to: 'x@gmial.com' });
  add('warning-typo-upper-case', { ...B, to: 'X.Y@GMIAL.COM' });
  add('warning-role', { ...B, to: 'noreply@acme.com' });
  add('warning-role-plus', { ...B, to: 'abuse+ops@acme.com' });
  add('warning-role-upper-case', { ...B, to: 'NoReply@Acme.COM' });
  add('warning-disposable', { ...B, to: 'y@mailinator.com' });
  add('warning-disposable-upper-case', { ...B, to: 'y@MAILINATOR.com' });
  add('warning-disposable-subdomain-not-floor', { ...B, to: 'y@sub.mailinator.com' });
  add('warning-several-in-order', { ...B, to: ['noreply@acme.com', 'ok@example.net'], cc: ['x@gmial.com'], bcc: ['y@mailinator.com', 'postmaster@example.org'] });
  add('warning-duplicates', { ...B, to: ['y@mailinator.com', 'y@mailinator.com'], cc: ['y@mailinator.com'] });
  add('warning-none-plus-first', { ...B, to: '+noreply@acme.com' });
  add('case-mixed-addresses', { ...B, from: 'Sender@Example.COM', to: ['Reader@Example.NET'], cc: ['CC@EXAMPLE.ORG'], replyTo: ['Reply@Example.com'] });
  // Subject and text.
  add('subject-998', { ...B, subject: 's'.repeat(998) });
  add('subject-999', { ...B, subject: 's'.repeat(999) });
  add('subject-998-astral', { ...B, subject: '😀'.repeat(998) });
  add('subject-999-astral', { ...B, subject: '😀'.repeat(999) });
  add('subject-line-separator', { ...B, subject: 'a b' });
  add('subject-tab', { ...B, subject: 'a\tb' });
  add('subject-cr', { ...B, subject: 'a\rb' });
  add('subject-lf', { ...B, subject: 'a\nb' });
  add('subject-empty', { ...B, subject: '' });
  add('subject-absent', { from: B.from, to: B.to, text: B.text });
  add('text-absent', { from: B.from, to: B.to, subject: B.subject });
  add('text-empty', { ...B, text: '' });
  add('text-non-ascii', { ...B, text: 'Grüße, 日本語, 😀, ﬁ' });
  add('text-escapes', { ...B, text: 'quote " backslash \\ bs \b ff \f nl \n cr \r tab \t ctl \u0001 \u001f' });
  add('text-solidus-del-separators', { ...B, text: 'a/b \u007f c d e' });
  add('text-escaped-in-body', '{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"\\u0041\\n\\/\\u007f\\u2028"}');
  // JSON at the byte level.
  add('duplicate-key-last-wins', '{"from":"first@example.com","from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"Hi there"}');
  add('duplicate-key-invalid-last', '{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"Hi there","text":""}');
  add('bom', '﻿' + JSON.stringify(B));
  add('unknown-key', { ...B, extra: 'x' });
  add('proto-key', '{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"Hi there","__proto__":{}}');
  add('not-json', '{"from":');
  add('json-array', '[]');
  add('json-string', '"hello"');
  add('empty-body', '');
  add('trailing-garbage', JSON.stringify(B) + 'x');
  add('number-to', { ...B, to: 5 });
  add('number-text', { ...B, text: 1 });
  add('null-subject', { ...B, subject: null });
  add('null-cc', { ...B, cc: null });
  add('null-fromName', { ...B, fromName: null });
  add('null-region', { ...B, region: null });
  add('string-tracking', { ...B, tracking: 'true' });
  add('null-tracking', { ...B, tracking: null });
  add('kind-capitalised', { ...B, kind: 'Transactional' });
  // NUL and lone surrogates in each string field.
  add('nul-subject', { ...B, subject: 'a\u0000b' });
  add('nul-text', { ...B, text: 'a\u0000b' });
  add('nul-region', { ...B, region: 'us\u0000' });
  add('nul-from', { ...B, from: 'sen\u0000der@example.com' });
  add('nul-to', { ...B, to: 'rea\u0000der@example.net' });
  add('nul-header-value', { ...B, headers: [{ name: 'X-A', value: 'a\u0000' }] });
  add('nul-unsubscribe', { ...B, unsubscribe: { url: 'https://example.com/\u0000' } });
  add('nul-attachment', { ...B, attachments: ['att\u0000'] });
  add('lone-surrogate-subject', '{"from":"sender@example.com","to":"reader@example.net","subject":"a\\ud800b","text":"Hi there"}');
  add('lone-surrogate-text', '{"from":"sender@example.com","to":"reader@example.net","subject":"Hello","text":"\\udc00"}');
  add('lone-surrogate-fromName', '{"from":"sender@example.com","fromName":"\\ud800","to":"reader@example.net","subject":"Hello","text":"Hi there"}');
  // Shapes outside the common one.
  add('excluded-marketing', { ...B, kind: 'marketing' });
  add('excluded-template', { from: B.from, to: B.to, template: { name: 'welcome', data: { n: 1 } } });
  add('excluded-reply-address', { ...B, replyAddressId: 'mbx_1' });
  add('excluded-reply-mailbox', { ...B, replyMailboxId: 'mbx_1' });
  add('reply-both', { ...B, replyAddressId: 'mbx_1', replyMailboxId: 'mbx_2' });
  add('excluded-scheduled', { ...B, scheduledAt: '2030-01-01T00:00:00Z' });
  add('scheduled-and-reply', { ...B, scheduledAt: '2030-01-01T00:00:00Z', replyAddressId: 'mbx_1' });
  add('excluded-topic-transactional', { ...B, topicId: 'top_1' });
  add('excluded-marketing-topic', { ...B, kind: 'marketing', topicId: 'top_1' });
  add('excluded-marketing-unsubscribe', { ...B, kind: 'marketing', unsubscribe: { url: 'https://example.com/u' } });
  add('excluded-screen-true', { ...B, screen: true });
  add('excluded-name-from', { ...B, from: 'Acme <sender@example.com>' });
  add('excluded-name-from-quoted', { ...B, from: '"Acme, Inc." <sender@example.com>' });
  add('name-from-conflicting-fromName', { ...B, from: 'Acme <sender@example.com>', fromName: 'Other' });
  add('excluded-attachments', { ...B, attachments: ['att_1'] });
  add('excluded-html', { ...B, html: '<p>Hi</p>' });
  add('html-only', { from: B.from, to: B.to, subject: B.subject, html: '<p>Hi</p>' });
  add('excluded-too-many-headers', { ...B, headers: headers(15), unsubscribe: { url: 'https://example.com/u' } });
  // The Idempotency-Key header.
  add('idempotency-key-200', B, 'k'.repeat(200));
  add('idempotency-key-201', B, 'k'.repeat(201));
  add('idempotency-key-space', B, 'a b');
  add('idempotency-key-punctuation', B, '!~"\\{}');
  // Address grammar (spec 2.3).
  const domain189 = 'a'.repeat(63) + '.' + 'b'.repeat(63) + '.' + 'c'.repeat(57) + '.com', l64 = 'l'.repeat(64);
  const addresses: [string, string][] = [['apostrophe', "o'neil@example.net"], ['hyphen-end', 'a-@example.net'], ['plus', 'a+tag@b.co'], ['digit-label', 'a@1.co'],
    ['xn-tld', 'a@b.xn--ab'], ['xn-tld-upper', 'a@b.XN--ab'], ['xn-tld-short', 'a@b.xn--a'], ['mixed-case', 'Reader@Example.NET'], ['local-64', l64 + '@example.net'],
    ['local-65', l64 + 'l@example.net'], ['label-63', 'a@' + 'd'.repeat(63) + '.net'], ['label-64', 'a@' + 'd'.repeat(64) + '.net'],
    ['total-254', l64 + '@' + domain189], ['total-255', l64 + '@a' + domain189], ['trailing-dot-local', 'a.@example.net'], ['trailing-apostrophe', "a'@example.net"],
    ['leading-dot', '.a@example.net'], ['double-dot-local', 'a..b@example.net'], ['double-dot-domain', 'a@b..co'], ['trailing-dot-domain', 'a@b.co.'],
    ['percent', 'a%b@example.net'], ['slash', 'a/b@example.net'], ['two-at', 'a@b@c.co'], ['leading-hyphen-label', 'a@-b.net'], ['digit-tld', 'a@b.c0m'],
    ['hyphen-tld', 'a@b.co-m'], ['underscore-domain', 'a@b_c.net'], ['one-letter-tld', 'a@b.c'], ['no-dot', 'a@localhost'], ['ip-literal', 'a@[127.0.0.1]'],
    ['quoted', '"a b"@example.net'], ['non-ascii-domain', 'a@bücher.de'], ['trailing-space', 'a@example.net ']];
  for (const [name, address] of addresses) add('address-' + name, { ...B, to: address });
  add('address-from-mixed-case', { ...B, from: 'Sender@Example.COM' });
  add('address-from-plus', { ...B, from: 'sender+bounces@example.com' });
  add('address-from-subdomain', { ...B, from: 'sender@mail.example.com' });
  add('address-from-trailing-space', { ...B, from: 'sender@example.com ' });
  if (domain189.length !== 189) throw new Error('domain189 is ' + domain189.length + ' characters.');
  return out;
}

// Why a valid body is outside the shape Rust owns, in the order checked (a vector names the first). Plain names are
// TypeScript's own: its one-statement path falls through for them (front-door.ts tryAtomicKeyAdmission) or its general
// path refuses them (admitEmails: topicId; sesHeaders: tooManyHeaders; sendCall: idempotencyKey). "contract:" names are
// where the Rust send contract (its section 1) is narrower than TypeScript.
const EXCLUSIONS = ['marketing', 'template', 'replyAddressId', 'replyMailboxId', 'scheduledAt', 'topicId', 'inReplyTo', 'tooManyHeaders', 'idempotencyKey',
  'contract:screen', 'contract:nameFrom', 'contract:attachments', 'contract:nul', 'contract:html', 'contract:fromName', 'contract:region', 'contract:unsubscribeUrl',
  'contract:bom', 'contract:duplicateKey', 'contract:loneSurrogate', 'contract:bodySize'] as const;
type Exclusion = (typeof EXCLUSIONS)[number];
type Mail = ReturnType<typeof SingleSendInput.parse>;
const strings = (value: unknown): string[] => typeof value === 'string' ? [value] : Array.isArray(value) ? value.flatMap(strings) : value && typeof value === 'object' ? Object.values(value).flatMap(strings) : [];
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
/** Spec 2.8's unsubscribe URL: what Rust owns of the URLs TypeScript accepts. */
function contractUnsubscribe(url: string) {
  const m = /^https:\/\/([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::([0-9]{1,5}))?(?:[/?#][\x21-\x7e]*)?$/i.exec(url);
  if (!m || url.length > 1000 || /[@\\]/.test(url) || (m[2] !== undefined && Number(m[2]) > 65535)) return false;
  const labels = m[1]!.split('.');
  return /^[A-Za-z]/.test(labels.at(-1)!) && !labels.some(label => /^xn--/i.test(label));
}
/** Whether a JSON text names one key twice in an object (JSON.parse keeps the last). Only for texts JSON.parse accepts. */
function duplicateKey(text: string) {
  let i = 0;
  const ws = () => { while (i < text.length && ' \t\n\r'.includes(text[i]!)) i++; };
  const str = () => { const start = i++; while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1; i++; return JSON.parse(text.slice(start, i)) as string; };
  const value = (): boolean => {
    ws();
    if (text[i] === '{') {
      i++; ws(); const seen = new Set<string>(); let dup = false;
      if (text[i] === '}') { i++; return false; }
      for (;;) { ws(); const key = str(); dup ||= seen.has(key); seen.add(key); ws(); i++; dup = value() || dup; ws(); if (text[i++] === '}') return dup; }
    }
    if (text[i] === '[') {
      i++; ws(); let dup = false;
      if (text[i] === ']') { i++; return false; }
      for (;;) { dup = value() || dup; ws(); if (text[i++] === ']') return dup; }
    }
    if (text[i] === '"') { str(); return false; }
    while (i < text.length && !',]} \t\n\r'.includes(text[i]!)) i++;
    return false;
  };
  return value();
}
function exclusion(vector: Vector, mail: Mail): Exclusion | null {
  const m = mail as Mail & { replyAddressId?: string; replyMailboxId?: string; scheduledAt?: string };
  const checks: Record<Exclusion, () => boolean> = {
    marketing: () => m.kind === 'marketing', template: () => !!m.template, replyAddressId: () => !!m.replyAddressId, replyMailboxId: () => !!m.replyMailboxId,
    scheduledAt: () => !!m.scheduledAt, topicId: () => !!m.topicId, inReplyTo: () => !!m.headers?.some(h => h.name.toLowerCase() === 'in-reply-to'),
    tooManyHeaders: () => { try { sesHeaders((m.headers?.length ?? 0) + (m.unsubscribe && m.kind === 'transactional' ? 2 : 0)); return false; } catch { return true; } },
    idempotencyKey: () => vector.idempotencyKey !== null && !validIdempotencyKey(vector.idempotencyKey),
    'contract:screen': () => m.screen === true, 'contract:nameFrom': () => normalizeSender(m).from !== m.from, 'contract:attachments': () => m.attachments.length > 0,
    'contract:nul': () => strings(m).some(s => s.includes('\0')), 'contract:html': () => m.html !== undefined,
    'contract:fromName': () => m.fromName !== undefined && (!/^[\x20-\x7e]*$/.test(m.fromName) || /[@<>]/.test(m.fromName) || m.fromName.includes('=?')),
    'contract:region': () => m.region !== undefined && !regionPattern.test(m.region),
    'contract:unsubscribeUrl': () => !!m.unsubscribe && !contractUnsubscribe(m.unsubscribe.url),
    'contract:bom': () => vector.body.startsWith('﻿'), 'contract:duplicateKey': () => duplicateKey(vector.body.replace(/^﻿/, '')),
    'contract:loneSurrogate': () => strings(m).some(s => LONE.test(s)), 'contract:bodySize': () => Buffer.byteLength(vector.body) > 65536,
  };
  return EXCLUSIONS.find(name => checks[name]()) ?? null;
}
const KNOWN_HASHES: [string, string][] = [['known-288945', '288945779e932f905412c68dc7142f005ffbd637b58a1a8ea0e69948a78da883'],
  ['known-288945-reordered', '288945779e932f905412c68dc7142f005ffbd637b58a1a8ea0e69948a78da883'], ['known-288945-explicit-defaults', '288945779e932f905412c68dc7142f005ffbd637b58a1a8ea0e69948a78da883'],
  ['known-ecac25', 'ecac2587207b649406bcaa169450cd6a02d559e8341d69f58cbf594dc3fe7980'], ['known-c5c3e0', 'c5c3e0bfb240177c2d0447c4694799dbf028e546619189a791203eb7d0ef3bd1']];
const withPlaceholder = (text: string) => text.replace(ID, ID_PLACEHOLDER);
const placeheld = (text: string) => JSON.parse(withPlaceholder(text)) as Json;
async function vectorFile() {
  const bodies = corpus();
  if (new Set(bodies.map(v => v.name)).size !== bodies.length) throw new Error('Two vectors share a name.');
  // Warnings as a process that never loaded the hygiene lists answers them (the 66-domain floor), as Rust will.
  if (peekHygieneLists()) forgetHygieneLists();
  const send = harness(loadConfig(FIXTURE_ENV)), vectors: { name: string; body: string; idempotencyKey: string | null; typescript: Record<string, Json> }[] = [];
  for (const vector of bodies) {
    // As Hono reads it (c.req.json(): WHATWG UTF-8 decoding, which drops a leading BOM, then JSON.parse).
    const parsed = await new Request('http://fixture.invalid/', { method: 'POST', body: vector.body }).json().then(v => ({ ok: true as const, v }), () => ({ ok: false as const }));
    const result = parsed.ok ? SingleSendInput.safeParse(parsed.v) : null;
    const typescript: Record<string, Json> = { schema: !result ? 'unparseable' : result.success ? 'valid' : 'invalid' };
    if (result?.success) {
      const excluded = exclusion(vector, result.data), hashed = normalizeSender(result.data), text = canonical(hashed);
      Object.assign(typescript, { excluded, canonical: text, hash: sha256(text) });
      if (sha256(text) !== await requestHash(hashed)) throw new Error(vector.name + ": sha256 of the canonical text is not TypeScript's requestHash.");
      if (!excluded) {
        const run = await send(vector.body, vector.idempotencyKey), statement = admissionOf(run);
        if (run.status !== 202 || !statement) throw new Error(vector.name + ': TypeScript answered ' + run.status + ' for a body Rust would own: ' + run.body);
        const policy = JSON.parse(policyParam(statement)!) as Record<string, Json>, claim = param(statement, '{"claim":');
        const claimed = claim ? (JSON.parse(claim) as { claim: { hash: string; receipt: Json; path: string; key: string } }).claim : null;
        if ((vector.idempotencyKey === null) !== (claimed === null) || (claimed && (claimed.hash !== typescript.hash || claimed.key !== vector.idempotencyKey || claimed.path !== '/v1/emails/send')))
          throw new Error(vector.name + ": the statement's claim is not this request's.");
        const wake = run.statements.find(s => s.sql.includes('pg_notify'));
        Object.assign(typescript, { rows: placeheld(param(statement, '[{"ord":0,')!), policyMails: policy.mails!, billable: policy.billable!,
          claimReceipt: claimed ? placeheld(JSON.stringify(claimed.receipt)) : null, response: { status: run.status, body: withPlaceholder(run.body) },
          wake: wake ? String(wake.params[0]) : null });
      }
    }
    vectors.push({ name: vector.name, body: vector.body, idempotencyKey: vector.idempotencyKey, typescript });
  }
  for (const [name, hash] of KNOWN_HASHES) {
    const found = vectors.find(v => v.name === name)?.typescript.hash;
    if (found !== hash) throw new Error(name + ": hash " + found + " is not the spec's " + hash + '.');
  }
  return JSON.stringify({
    generated: COMMAND + ' (in api/); do not edit',
    configuration: 'the self-hosted simulated fixture (.github/scripts/acceptance.sh: no MULTI_TENANT, ENABLE_LIVE_SES=false), a working full-access key, the general path (which every fixture send over HTTP takes), no hygiene lists loaded',
    fields: {
      body: 'the exact request body, as a JSON string (BOM, duplicate keys, whitespace and escapes kept)',
      idempotencyKey: 'the Idempotency-Key header sent, or null for none',
      'typescript.schema': 'valid or invalid by SingleSendInput.safeParse of what c.req.json() reads (it drops a leading BOM); unparseable when that read fails',
      'typescript.excluded': 'valid bodies: null, or the first of exclusions that puts the request outside the shape Rust owns',
      'typescript.canonical, typescript.hash': "valid bodies: canonical() of the normalizeSender()ed schema output, and its sha256 (TypeScript's requestHash)",
      'typescript.rows, policyMails, billable, claimReceipt, response, wake': 'owned bodies (valid, excluded null): the rows and the policy parameters of the admission statement, the receipt it claims with the key (null without one), the 202 the general path answers, and the pg_notify payload; every email id is email_<ID>; the fake admission row resolves each mail to the region it asked for, else us-east-1',
    },
    exclusions: EXCLUSIONS,
    vectors,
  }, null, 1) + '\n';
}

// ----- The files ------------------------------------------------------------------------------------------------------
async function policyFile({ settings, startup }: Facts) {
  // From the statement: the policy parameter of a fixture send over the general path, without the request's own keys.
  const run = await harness(loadConfig(FIXTURE_ENV))(STATEMENT_BODY, 'policy-key'), statement = admissionOf(run), raw = statement && policyParam(statement);
  if (run.status !== 202 || !raw) throw new Error('The policy send answered ' + run.status + '.');
  const policy = JSON.parse(raw) as Record<string, Json>;
  for (const key of PER_REQUEST) delete policy[key];
  if (stable(policy) !== stable(await policyFor(FIXTURE_ENV))) throw new Error('The policy a send sends differs from what admission() renders for the same configuration.');
  const constant = settings.constant as Record<string, Json>;
  for (const key of Object.keys(policy)) if (!OUTSIDE_SETTINGS.includes(key) && !(key in settings) && !(key in constant)) throw new Error('policy.' + key + ' has no settings entry.');
  return stable({ generated: COMMAND + ' (in api/); do not edit', policy, settings, startup });
}
async function generate(facts: Facts) {
  const { files } = await statementFiles();
  return { ...files, [DIR + '/policy.json']: await policyFile(facts), [DIR + '/vectors.json']: await vectorFile() };
}
/** Every generated file, path from the repository root to content, as TypeScript generates it now. */
export async function rustSendFixtures(): Promise<Record<string, string>> { return generate(settingsInChild()); }
/** The first generated file whose checked-in copy differs (or is missing), or null when all are current. */
export function staleRustSendFixture(generated: Record<string, string>) {
  for (const [path, content] of Object.entries(generated)) {
    let current: string | null = null;
    try { current = readFileSync(ROOT + path, 'utf8'); } catch { /* A missing file is stale. */ }
    if (current !== content) return path;
  }
  return null;
}
export const RUST_SEND_FIXTURES_COMMAND = COMMAND;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // The proofs log every feature their configurations turn off; nobody needs those lines.
  const quiet = () => { for (const level of ['info', 'warn', 'error', 'log'] as const) console[level] = () => {}; };
  if (process.argv.includes('--settings')) {
    quiet();
    process.stdout.write(SETTINGS_MARK + JSON.stringify(await policyFacts()) + '\n');
    process.exit(0);
  }
  const say = { log: console.log, error: console.error };
  quiet();
  const generated = await generate(await policyFacts());
  if (process.argv.includes('--check')) {
    const stale = staleRustSendFixture(generated);
    if (stale) { say.error(stale + ' is stale: run ' + COMMAND + ' in api/ and commit the result.'); process.exit(1); }
    say.log('The Rust send fixtures are current.');
  } else {
    for (const [path, content] of Object.entries(generated)) { mkdirSync(dirname(ROOT + path), { recursive: true }); writeFileSync(ROOT + path, content, 'utf8'); }
    say.log('Wrote ' + Object.keys(generated).join(', ') + '.');
  }
  process.exit(0);
}
