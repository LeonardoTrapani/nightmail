// Fixtures for a Rust Hosted screened text-only send, generated from TypeScript (see rust-send-fixtures.ts, which calls
// hostedFixtureFiles from its child process and writes what it returns):
//   gateway/api/fixtures/hosted/statements/*.sql   every statement of the Hosted screened send, TypeScript's text and numbering
//   gateway/api/fixtures/hosted/manifest.json      their order, conditions, transactions and placeholders
//   gateway/api/fixtures/hosted/policy-prod.json, policy-dev.json   the policy parameter from api/wrangler.{prod,dev}.jsonc
//   gateway/api/fixtures/hosted/vectors-screen-*.json   classifier requests and what each verdict builds, for a text corpus
//   gateway/api/fixtures/hosted/classifier.json    classifier responses and failures: score, failover, breaker, hold
// As for the single send: the real createApp() answers each request with app.fetch over a fake db that records every
// statement and returns crafted rows (send_admission's answers are the fake's, not Postgres's), and the classifier is a fake
// globalThis.fetch. No database, no network. Configuration: the checked-in vars with made-up secrets (gaps, policy files).
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { sql, type SQL } from 'drizzle-orm';
import { PgDialect } from 'drizzle-orm/pg-core';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import type { Config, Runtime } from '../src/core/types.js';
import { admission } from '../src/sending/admission.js';
import { resolveHostedContentPolicy, formattedSender } from '../src/sending/mime.js';
import { dispatchWakeKey } from '../src/sending/dispatcher.js';
import { measureScreen } from '../src/screening/classifier.js';
import { SingleSendInput, normalizeSender } from '../src/sending/schemas.js';
import { peekHygieneLists, forgetHygieneLists } from '../src/audience/hygiene/lists.js';
import { isBuiltinHost } from '../src/domains/builtin-domain.js';
import { screenSnapshot } from '../src/screening/classifier.js';
import type { EmailSnapshot } from '../src/db/sending.js';

type J = any; // eslint-disable-line @typescript-eslint/no-explicit-any -- generated data, checked by the generator's own assertions
const COMMAND = 'node --import tsx scripts/rust-send-fixtures.ts';
const DIR = 'gateway/api/fixtures/hosted';
const API = fileURLToPath(new URL('../', import.meta.url));
const dialect = new PgDialect();
const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(k => [k, sortKeys((value as Record<string, unknown>)[k])]));
  return value;
}
const stable = (value: unknown) => JSON.stringify(sortKeys(value), null, 2) + '\n';
// The head as JSON with one-space indents, but a contentPolicy table's rows one per line (as the vectors are).
const ROWS = '"<rows, one per line>"';
const prettyHead = (head: Record<string, J>) => !head.contentPolicy ? JSON.stringify(head, null, 1)
  : JSON.stringify({ ...head, contentPolicy: { ...head.contentPolicy, rows: ROWS.slice(1, -1) } }, null, 1).replace(ROWS, () => '[\n' + head.contentPolicy.rows.map((r: J) => '   ' + JSON.stringify(r)).join(',\n') + '\n  ]');
const compactLines = (head: Record<string, unknown>, key: string, items: unknown[]) =>
  prettyHead(head).replace(/\n}$/, ',\n ' + JSON.stringify(key) + ': [\n' + items.map(item => '  ' + JSON.stringify(item)).join(',\n') + '\n ]\n}\n');

// ----- Configuration: the checked-in vars, and what they cannot hold ------------------------------------------------------
/** A wrangler .jsonc file as JSON: comments and trailing commas removed, strings kept. */
function jsonc(text: string): J {
  let out = '', i = 0, inString = false;
  while (i < text.length) {
    const c = text[i]!;
    if (inString) { out += c; if (c === '\\') { out += text[i + 1] ?? ''; i += 2; continue; } if (c === '"') inString = false; i++; continue; }
    if (c === '"') { inString = true; out += c; i++; continue; }
    if (c === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (c === '/' && text[i + 1] === '*') { i = text.indexOf('*/', i) + 2; continue; }
    out += c; i++;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}
const STAGES = { prod: 'api/wrangler.prod.jsonc', dev: 'api/wrangler.dev.jsonc' } as const;
type Stage = keyof typeof STAGES;
const stageVars = (stage: Stage): Record<string, string> => jsonc(readFileSync(API + STAGES[stage].slice(4), 'utf8')).vars;
const FAKE_CLASSIFIER_KEY = 'fixture-classifier-key';
// Values production binds as secrets (.github/scripts/deploy-worker.sh), made up here: the ones this path cannot start or
// screen without. Each is a named gap in the policy files.
const SECRETS: Record<string, { value: string; decides: string }> = {
  BANE_ROOT_SECRET: { value: 'f'.repeat(72), decides: 'nothing on this path (session signing, encryption)' },
  TYPESAFE_API_KEY: { value: FAKE_CLASSIFIER_KEY, decides: 'the classifier key (Jev); configuration refuses Hosted live screening without it (config.ts:358-359)' },
  AWS_ACCESS_KEY_ID: { value: 'made-up-access-key-id', decides: 'policy.simulated=false (live SES needs credentials, core/ses.ts:14)' },
  AWS_SECRET_ACCESS_KEY: { value: 'fixture-hosted-secret-not-a-real-key', decides: 'as AWS_ACCESS_KEY_ID' },
  ACCOUNT_CLIENT_PRIVATE_KEY: { value: 'fixture-account-client-key', decides: 'nothing on this path; configuration requires it beside ACCOUNT_CLIENT_ID (config.ts:347)' },
};
const stageEnv = (stage: Stage, extra: Record<string, string> = {}) => ({ ...stageVars(stage), ...Object.fromEntries(Object.entries(SECRETS).map(([k, v]) => [k, v.value])), ...extra });
const GAPS = [
  { name: 'JEVF_API_KEY', kind: 'secret, optional', decides: 'whether JevF is the primary classifier with Jev as its fallback (and its 500 ms primary deadline, breaker and failover) or Jev is the only one; not determinable from the repository. These fixtures use Jev alone, except classifier.json\'s failover table.' },
  { name: 'JEV_* / JEVF_* (endpoints, models, thresholds, deadlines, mode, primary)', kind: 'not in the vars files', decides: 'the classifier settings; the config.ts defaults apply unless set by hand as secrets (spec 0)' },
  { name: 'TYPESAFE_API_KEY, AWS credentials', kind: 'secrets', decides: 'see secrets: made up here' },
  { name: 'sender standing, connection rows, pool tier, probation', kind: 'database', decides: 'the content policy inputs: the fixtures read them from the precheck answer, which here is the fake database\'s' },
];

// ----- A fake database for the Hosted path ---------------------------------------------------------------------------
type Statement = { name: string; sql: string; params: unknown[] };
// poolTier: as provider_pool_regions.pool_tier, 'probation', 'trusted' or NULL (067_regional_bindings.sql:4); with legacy_names
// false, 'trusted' only in us-east-1 and 'probation' only in us-east-2 (its CHECK). region: the connection's (default: the first
// configured, us-east-2 on prod). failAdmission: the admission statement throws, as a failure inside the admit transaction does.
type Scenario = { workspace: string; kind: 'shared' | 'byo'; poolTier: string | null; legacyNames: boolean; probation: string | null; region?: string; failAdmission?: boolean };
const KEY_ID = 'key_hostedfixture', PERMISSIONS = ['send'], DOMAINS: string[] = [];
const ACCOUNT = (config: Config) => config.platformAccount ?? '000000000000';
function connectionOf(config: Config, s: Scenario) {
  const region = s.region ?? config.regions[0]!, account = s.kind === 'shared' ? ACCOUNT(config) : '444455556666';
  // regional_sender (110_platform_sender.sql:29) admits a connection only when its topic is in its own region and account.
  return { id: s.workspace, workspace_id: s.workspace, kind: s.kind, region, aws_account_id: account, tenant_state: 'ready',
    pool_tier: s.kind === 'shared' ? s.poolTier : null, legacy_names: s.legacyNames, pause_reason: null, paused_at: null,
    feedback_topic_arn: 'arn:aws:sns:' + region + ':' + account + ':nightmail-feedback' };
}
/** What every statement of the path is, by its text. */
function nameOf(text: string): string {
  if (text === 'BEGIN' || text === 'COMMIT' || text === 'ROLLBACK') return text;
  if (text.includes('/* send admission')) return text.includes('screen_counted AS') ? 'admission-counted' : 'admission';
  if (text.includes('FROM api_keys k LEFT JOIN mail_grant_objects')) return text.includes('idempotency_admits') ? 'credential-key' : 'credential';
  if (text.includes('idempotency_claim(')) return 'claim';
  if (text.includes('send_admission(') && text.includes('AS probation')) return 'precheck';
  if (text.includes('jsonb_to_recordset') && text.includes('cause.reason')) return 'eligibility';
  if (text.startsWith('UPDATE sending_idempotency SET result')) return 'claim-complete';
  if (text.startsWith('DELETE FROM sending_idempotency')) return 'claim-release';
  if (text.includes('INSERT INTO hosted_screen_hourly')) return 'screen-rejected';
  if (text.includes("current_setting('statement_timeout')")) return 'screen-calls-settings';
  if (text.includes('INSERT INTO content_screen_calls')) return 'screen-calls-insert';
  if (text.includes('pg_notify')) return 'wake';
  if (text.includes('FROM builtin_domains b WHERE b.workspace_id=') && text.includes('AS own')) return 'builtin-still-sends';
  if (text.includes('FROM workspace_members wm JOIN nightmail_users u')) return 'builtin-recipients';
  if (text.includes('builtin_parent p') && text.includes('AS waiting')) return 'builtin-setup';
  throw new Error('A statement of the Hosted send that rust-hosted-fixtures.ts does not know: ' + text.slice(0, 120));
}
function fakeDb(config: Config, s: Scenario, statements: Statement[]) {
  const record = (name: string, text: string, params: unknown[]) => { statements.push({ name, sql: text, params }); };
  const db = {
    async execute(query: SQL) {
      const q = dialect.sqlToQuery(query), name = nameOf(q.sql);
      record(name, q.sql, q.params);
      if (s.failAdmission && name.startsWith('admission')) throw new Error('fixture: the admission statement fails');
      const connection = connectionOf(config, s), region = connection.region;
      const decided = (policy: J) => {
        // send_admission refuses an oversize mail on a shared connection after every other rule (501:483-485).
        const item = (policy.mails ?? []).findIndex((m: J) => m.oversize);
        if (item >= 0 && s.kind === 'shared') return { allowed: false, code: 'CONTENT_TOO_LARGE_TO_SCREEN', item, billing: null };
        // The binding as regional_sender builds it (110_platform_sender.sql:29), for a shared and a bring-your-own connection alike.
        return { allowed: true, mails: (policy.mails ?? []).map(() => ({ region, binding: { domain: 'dom_fixture', connection: s.workspace, generation: 1, account: connection.aws_account_id, topic: connection.feedback_topic_arn }, connection })),
          billing: null, assets: [], shared: s.kind === 'shared' };
      };
      const policy = () => JSON.parse(q.params.find((p): p is string => typeof p === 'string' && p.startsWith('{"limits":')) ?? '{}');
      switch (name) {
        case 'credential': case 'credential-key': return { rows: [{ id: KEY_ID, workspace_id: s.workspace, key_id: KEY_ID, permissions: PERMISSIONS, domains: DOMAINS, grant_id: null, agent_setup: false,
          expires_at: null, revoked_at: null, revoked_via: null, ended: false, max_requests: config.apiRateLimitPerMinute, used: 1 }] };
        case 'claim': return { rows: [{ state: null }] };
        case 'precheck': return { rows: [{ s: decided(policy()), probation: s.probation }] };
        case 'admission': case 'admission-counted': return { rows: [{ id: KEY_ID, workspace_id: s.workspace, permissions: PERMISSIONS, domains: DOMAINS, used: 0, max_requests: 0, s: decided(policy()), ineligible: null, max_send_rate: 14 }] };
        case 'screen-calls-settings': return { rows: [{ statement: '0', lock: '0' }] };
        // A built-in sender's workspace: its built-in domain, no domain of its own, every recipient a member, set up.
        case 'builtin-still-sends': return { rows: [{ builtin: (q.params.find(Array.isArray) as string[])[0], own: [] }] };
        case 'builtin-recipients': return { rows: [{ members: q.params.find(Array.isArray) }] };
        case 'builtin-setup': return { rows: [{ name: 'builtin', pending: false, waiting: false, parent_ok: true }] };
        default: return { rows: [] };
      }
    },
    async transaction<T>(fn: (tx: unknown) => Promise<T>) {
      record('BEGIN', 'BEGIN', []);
      try { const value = await fn(db); record('COMMIT', 'COMMIT', []); return value; } catch (error) { record('ROLLBACK', 'ROLLBACK', []); throw error; }
    },
  };
  return db;
}
// ----- A fake classifier ---------------------------------------------------------------------------------------------
type Answer = { score: number } | { status: number; body?: string } | { fail: 'network' | 'timeout' | 'body-timeout' } | { raw: string };
// headers: names lower-cased; headerEntries: [name, value] in the order and casing TypeScript passed them.
// deadlineMs: the AbortSignal.timeout the request was made with (send() wraps it).
type Request = { method: string; url: string; headers: Record<string, string>; headerEntries: [string, string][]; body: string; deadlineMs: number | null };
// Every request of the generation (the self-checks of classifier.json's request; measuring marks measureClassifier's probes,
// which are checked but not counted), every fetch at all (fetches), the last AbortSignal.timeout asked for (the fetch that follows
// it in the same synchronous expression is its request), and the barrier: while holdUrl is set, answers for it wait in held.
const everyRequest: (Request & { measuring: boolean })[] = [], held: (() => void)[] = [];
let lastDeadline: number | null = null, holdUrl: string | null = null, arrivals = 0, fetches = 0, measuring = false;
let answering: (request: Request, index: number) => Answer = () => ({ score: 0.01 });
const seen: Request[] = [];
async function fakeFetch(input: unknown, init?: RequestInit): Promise<Response> {
  const given = init?.headers ?? {};
  const headerEntries: [string, string][] = given instanceof Headers ? [...given.entries()] : Array.isArray(given) ? given.map(([k, v]) => [String(k), String(v)])
    : Object.entries(given as Record<string, string>).map(([k, v]) => [k, String(v)]);
  const headers = Object.fromEntries(headerEntries.map(([k, v]) => [k.toLowerCase(), v]));
  const request: Request = { method: init?.method ?? 'GET', url: String(input), headers, headerEntries, body: String(init?.body ?? ''), deadlineMs: lastDeadline };
  seen.push(request); fetches++;
  everyRequest.push({ ...request, measuring });
  const answer = answering(request, seen.length - 1);
  if (request.url === holdUrl) { arrivals++; await new Promise<void>(resolve => held.push(resolve)); }
  if ('fail' in answer) {
    if (answer.fail === 'network') throw new TypeError('fetch failed');
    if (answer.fail === 'timeout') throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
    // Headers arrive, then the body times out.
    return new Response(new ReadableStream({ start(controller) { controller.error(new DOMException('The operation was aborted due to timeout', 'TimeoutError')); } }), { status: 200 });
  }
  if ('raw' in answer) return new Response(answer.raw, { status: 200, headers: { 'content-type': 'application/json' } });
  if ('status' in answer) return new Response(answer.body ?? null, { status: answer.status });
  return Response.json({ answers: { harm: { noul: answer.score } } });
}

// ----- Driving the real app --------------------------------------------------------------------------------------------
const TOKEN = 'nm_' + 'a1'.repeat(32), PATH = '/v1/emails/send';
// logs: the CONTENT_* lines TypeScript logged (deterministic fields only); hashed: every text sha256'd through crypto.subtle (the
// verdict cache key among them).
type Run = { status: number; body: string; statements: Statement[]; requests: Request[]; timing: string | null; logs: J[]; hashed: string[] };
const LOG_KEYS = ['level', 'code', 'classifier', 'model', 'outcome', 'phase', 'httpStatus', 'failoverReason', 'score', 'threshold', 'required', 'window', 'windows', 'message', 'errorType', 'errorMessage'];
const apps = new Map<Config, ReturnType<typeof createApp>>();
async function send(config: Config, scenario: Scenario, body: string, key: string | null, answer: typeof answering): Promise<Run> {
  const statements: Statement[] = [], db = fakeDb(config, scenario, statements);
  const runtime = { config, db, storage: {} } as unknown as Runtime;
  // As src/server.ts sets it on Node: a transactional send wakes the dispatcher's priority partition.
  runtime.dispatch = async (region, account, _count, _kind, priority) => { if (priority) await runtime.db.execute(sql`SELECT pg_notify('bane_priority', ${dispatchWakeKey(region, account)})`); };
  let app = apps.get(config);
  if (!app) apps.set(config, app = createApp());
  seen.length = 0; answering = answer;
  const logs: J[] = [], hashed: string[] = [];
  const restore = instrument(logs, hashed);
  try {
    const headers: Record<string, string> = { authorization: 'Bearer ' + TOKEN, 'content-type': 'application/json', ...(key === null ? {} : { 'idempotency-key': key }) };
    const response = await app.fetch(new Request(config.publicUrl + PATH, { method: 'POST', headers, body }), runtime);
    return { status: response.status, body: await response.text(), statements, requests: [...seen], timing: response.headers.get('server-timing'), logs, hashed };
  } finally { restore(); }
}
/** Swaps in the fake classifier and records the run's deadlines, CONTENT_* log lines and sha256 inputs; returns the undo. */
function instrument(logs: J[], hashed: string[]) {
  const previous = globalThis.fetch, timeout = AbortSignal.timeout, subtle = crypto.subtle, digestOf = subtle.digest, consoles = { info: console.info, warn: console.warn, error: console.error };
  globalThis.fetch = fakeFetch as typeof fetch;
  AbortSignal.timeout = (ms: number) => { lastDeadline = ms; return timeout.call(AbortSignal, ms); };
  (subtle as J).digest = function (algorithm: J, data: J) { hashed.push(new TextDecoder().decode(data)); return digestOf.call(subtle, algorithm, data); };
  for (const level of ['info', 'warn', 'error'] as const) console[level] = (line: unknown) => {
    try { const v = JSON.parse(String(line)); if (typeof v.code === 'string' && v.code.startsWith('CONTENT_')) logs.push(Object.fromEntries(LOG_KEYS.filter(k => k in v).map(k => [k, v[k]]))); } catch { /* not a JSON line */ }
  };
  return () => { globalThis.fetch = previous; AbortSignal.timeout = timeout; (subtle as J).digest = digestOf; Object.assign(console, consoles); lastDeadline = null; };
}
const scenario = (workspace: string, more: Partial<Scenario> = {}): Scenario => ({ workspace, kind: 'shared', poolTier: 'probation', legacyNames: false, probation: null, ...more });
// Hosted trusted-pool mail: shared, pool tier trusted, new names, in us-east-1 (067's CHECK); not required when transactional.
const TRUSTED: Partial<Scenario> = { poolTier: 'trusted', legacyNames: false, region: 'us-east-1' }, BYO: Partial<Scenario> = { kind: 'byo', poolTier: null };
const ws = (...parts: string[]) => 'ws_' + createHash('md5').update(parts.join('\n')).digest('hex');
const score = (value: number) => () => ({ score: value });

// ----- 1. The statements ---------------------------------------------------------------------------------------------
type Place = { carries: string; from: string; check?: (value: unknown) => boolean };
type Context = { workspace: string; key: string | null; hash: string; account: string; region: string; limit: number };
const is = (expected: unknown) => (value: unknown) => value === expected;
const json = (test: (v: J) => boolean) => (value: unknown) => { try { return typeof value === 'string' && test(JSON.parse(value)); } catch { return false; } };
const PLACES: Record<string, (c: Context) => Place[]> = {
  credential: c => [
    { carries: 'max_requests: the minute budget', from: 'configuration API_RATE_LIMIT_PER_MINUTE (10000 in both vars files)', check: is(c.limit) },
    { carries: 'the key hash: sha256 hex of the bearer token', from: 'request: Authorization: Bearer <token>', check: is(c.hash) },
    { carries: 'last_used_at: the server clock as ISO 8601 with milliseconds', from: 'server clock', check: v => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v) }],
  'credential-key': c => [PLACES.credential!(c)[0]!, PLACES.credential!(c)[1]!,
    { carries: 'the request path', from: 'request: /v1/emails/send', check: is(PATH) }, { carries: 'the Idempotency-Key', from: 'request header Idempotency-Key', check: is(c.key) },
    PLACES.credential!(c)[2]!],
  claim: c => [{ carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }, { carries: 'key id', from: 'credential result: id', check: is(KEY_ID) },
    { carries: 'the request path', from: 'request', check: is(PATH) }, { carries: 'the Idempotency-Key', from: 'request header', check: is(c.key) },
    { carries: "the request hash: sha256 hex of canonical(normalizeSender(schema output)) (vectors.json's hash)", from: 'request body', check: v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v) }],
  precheck: c => [{ carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) },
    { carries: 'the actor: {"id": key id, "domains": key domains}', from: 'credential result: id, domains', check: json(v => v.id === KEY_ID && Array.isArray(v.domains)) },
    { carries: 'the policy: policy-<stage>.json\'s policy with stage "send", locks "none", and the request\'s mails, cost, marketing, billable', from: 'configuration and request', check: json(v => v.stage === 'send' && v.locks === 'none' && Array.isArray(v.mails)) },
    { carries: 'workspace id again (the probation reason\'s sender_standing lookup)', from: 'credential result: workspace_id', check: is(c.workspace) }],
  eligibility: c => [{ carries: 'the recipients: [{ord, marketing false, destinations (to, cc, bcc lower-cased), reply_authors [], topic null}]', from: 'request', check: json(v => Array.isArray(v) && v[0].ord === 0) },
    { carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }],
  admission: c => [{ carries: 'key id', from: 'credential result: id', check: is(KEY_ID) }, { carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) },
    { carries: 'the key permissions', from: 'credential result: permissions', check: json(v => Array.isArray(v)) }, { carries: 'the key sender domains', from: 'credential result: domains', check: json(v => Array.isArray(v)) },
    { carries: 'the rows: [{ord, id, snapshot (with screenVerdict), screened, count_screened, marketing, destinations, reply_authors}] (vectors\' rows)', from: 'request and the verdict', check: json(v => Array.isArray(v) && typeof v[0].id === 'string') },
    { carries: 'the policy: policy-<stage>.json\'s policy with stage "send", locks "take", and the request\'s mails, cost, marketing, billable', from: 'configuration and request', check: json(v => v.stage === 'send' && v.locks === 'take') },
    { carries: 'simulated (false: live SES with credentials)', from: 'configuration', check: is(false) }, { carries: 'status', from: 'constant: queued', check: is('queued') },
    { carries: 'scheduled_at (null: not scheduled)', from: 'request', check: is(null) }],
  'claim-complete': c => [{ carries: 'the receipt (the 202 body without warnings)', from: 'the admission', check: json(v => typeof v.id === 'string') },
    { carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }, { carries: 'key id', from: 'credential result: id', check: is(KEY_ID) },
    { carries: 'the request path', from: 'request', check: is(PATH) }, { carries: 'the Idempotency-Key', from: 'request header', check: is(c.key) }],
  'claim-release': c => [{ carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }, { carries: 'key id', from: 'credential result: id', check: is(KEY_ID) },
    { carries: 'the request path', from: 'request', check: is(PATH) }, { carries: 'the Idempotency-Key', from: 'request header', check: is(c.key) }],
  'screen-rejected': c => [{ carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) },
    { carries: 'the judged mails: [{recipients: to, cc, bcc as sent, rejected: 1}]', from: 'request and the verdict', check: json(v => Array.isArray(v) && v[0].rejected === 1) }],
  'screen-calls-settings': () => [{ carries: 'statement_timeout for the write, in ms (calls.ts WRITE_MS)', from: 'constant 2000', check: is('2000') },
    { carries: 'lock_timeout for the write, in ms (calls.ts LOCK_MS)', from: 'constant 1500', check: is('1500') }],
  'screen-calls-insert': () => [{ carries: 'the call records: one per classifier request (content_screen_calls columns)', from: 'the classifier requests', check: json(v => Array.isArray(v) && v.length > 0) },
    { carries: 'the statement_timeout to restore', from: 'screen-calls-settings result: statement', check: is('0') }, { carries: 'the lock_timeout to restore', from: 'screen-calls-settings result: lock', check: is('0') }],
  wake: c => [{ carries: "dispatchWakeKey: '<aws account>:<region>' of the admitted mail's connection", from: 'admission result: s.mails[0].connection.aws_account_id and s.mails[0].region', check: is(c.account + ':' + c.region) }],
};
PLACES['admission-counted'] = PLACES.admission!;
const castOf = (text: string, n: number) => new RegExp('\\$' + n + '(?![0-9])(::[a-z_]+(?:\\[\\])?)').exec(text)?.[1]?.slice(2) ?? null;
// The path, in order. when: the condition for it to run at all; tx: the transaction it runs in; worker: where the Worker runs it.
const MANIFEST: { name: string; step: string; when: string; tx: string | null; worker: string; node: string }[] = [
  { name: 'credential', step: 'budget-db', when: 'no Idempotency-Key (or an invalid one, which the handler then refuses with 422)', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'credential-key', step: 'budget-db', when: 'a valid Idempotency-Key: the gate variant (idempotency_admits)', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'claim', step: 'claim-db', when: 'a valid Idempotency-Key; commits the pending claim before the classifier. A non-null state replays or answers 409, and nothing below runs', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'precheck', step: 'precheck-db', when: 'always (screened mail: mayScreenAtAccept, front-door.ts:596-600); a refusal is thrown here (then claim-release with a key)', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'eligibility', step: 'eligible-db', when: 'always for an API key (skipped only for system notice keys); an ineligible recipient is thrown here', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'screen-rejected', step: 'screen', when: 'a rejection (CONTENT_REJECTED_SPAM) of mail judged on a shared connection; errors swallowed', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'screen-calls-settings', step: 'screen', when: 'every classifier request made (none on a verdict-cache hit)', tx: 'screen-calls', worker: 'after the response (deferNudge, a new connection)', node: 'inline, inside the screen step, before the admission' },
  { name: 'screen-calls-insert', step: 'screen', when: 'as screen-calls-settings', tx: 'screen-calls', worker: 'after the response', node: 'inline, inside the screen step' },
  { name: 'claim-release', step: 'release-db', when: 'a valid Idempotency-Key and any refusal or failure after the claim: a rejection, a precheck or eligibility refusal, CONTENT_TOO_LARGE_TO_SCREEN for bring-your-own mail with screen: true, and anything that throws inside the admit transaction, after its ROLLBACK (idempotency.ts:130-131)', tx: null, worker: 'before the response', node: 'before the response' },
  { name: 'admission-counted', step: 'admit-db', when: 'a mail judged on a shared connection (count_screened): the screen_counted CTE', tx: 'admit (only with a valid Idempotency-Key; autocommit without one)', worker: 'before the response', node: 'before the response' },
  { name: 'admission', step: 'admit-db', when: 'no mail judged on a shared connection: held mail, BYO', tx: 'admit (only with a valid Idempotency-Key; autocommit without one)', worker: 'before the response', node: 'before the response' },
  { name: 'claim-complete', step: 'admit-db', when: 'a valid Idempotency-Key, after the admission, in its transaction', tx: 'admit', worker: 'before the response', node: 'before the response' },
  { name: 'wake', step: 'after admit-db', when: 'a 202 with at least one transactional mail not held (Node only: the Worker wakes a Durable Object instead)', tx: null, worker: 'not run: a Durable Object fetch after the response', node: 'awaited after the handler, before the response is written (app.ts:352)' },
];

// Statements recorded on the path but not owned by the Hosted send: a built-in sender's pre-queries (front-door.ts:572-575),
// before the claim and outside any transaction. The fake answers them as a set-up built-in domain whose recipients are members.
const NOT_OWNED: Record<string, string> = {
  'builtin-still-sends': 'a sender at a subdomain of the built-in domain (isBuiltinHost): assertBuiltinStillSends; refuses 409 OWN_DOMAIN_VERIFIED once a domain of its own verifies',
  'builtin-recipients': 'as builtin-still-sends, while NIGHTMAIL_BUILTIN_SEND_SCOPE=members: assertBuiltinRecipients; a recipient who is not a member is 422 BUILTIN_DOMAIN_RECIPIENT',
  'builtin-setup': 'as builtin-still-sends: awaitBuiltinSetup; waits (polling) while the built-in domain is still being set up',
};
// Each run's statements, with the classifier requests where they happen, by manifest name.
const sequence = (run: Run) => run.statements.map(s => s.name);
const CUT_START = 'submitted_rows AS MATERIALIZED', FINAL_SELECT = 'SELECT k.id,k.workspace_id,k.permissions,k.domains,k.used,k.max_requests,k.s,';
const renumbered = (text: string) => { const seen = new Map<string, number>(); return text.replace(/\$(\d+)\b/g, (_, n: string) => '$' + (seen.get(n) ?? seen.set(n, seen.size + 1).get(n))); };
const tail = (text: string) => text.slice(text.indexOf(CUT_START), text.lastIndexOf(FINAL_SELECT)).replace(/\s+$/, '');
const BODY = JSON.stringify({ from: 'sender@hosted.example', to: 'reader@example.net', subject: 'Your receipt', text: 'Thanks for your order.' });
async function stageStatements(stage: Stage) {
  const config = loadConfig(stageEnv(stage)), texts = new Map<string, Statement>(), runs: Record<string, string[]> = {};
  const record = async (label: string, s: Scenario, key: string | null, answer: typeof answering, body = BODY) => {
    const run = await send(config, s, body, key, answer);
    runs[label] = sequence(run);
    for (const st of run.statements) {
      if (['BEGIN', 'COMMIT', 'ROLLBACK', 'classifier'].includes(st.name)) continue;
      const before = texts.get(st.name);
      if (before && before.sql !== st.sql) throw new Error(stage + ': statement ' + st.name + ' has two texts.');
      if (!before && NOT_OWNED[st.name]) texts.set(st.name, st);
      else if (!before) {
        const places = PLACES[st.name]!({ workspace: s.workspace, key, hash: sha256(TOKEN), account: ACCOUNT(config), region: config.regions[0]!, limit: config.apiRateLimitPerMinute });
        if (places.length !== st.params.length) throw new Error(stage + ': ' + st.name + ' has ' + st.params.length + ' parameters; rust-hosted-fixtures.ts describes ' + places.length + '.');
        places.forEach((p, i) => { if (p.check && !p.check(st.params[i])) throw new Error(stage + ': ' + st.name + ' $' + (i + 1) + ' is not ' + p.carries + ': ' + JSON.stringify(st.params[i]).slice(0, 80)); });
        texts.set(st.name, st);
      }
    }
    return run;
  };
  await record('pass, no key', scenario(ws(stage, 'a')), null, score(0.01));
  await record('pass, key', scenario(ws(stage, 'b')), 'hosted-key-b', score(0.01));
  await record('reject, key', scenario(ws(stage, 'c')), 'hosted-key-c', score(0.99));
  await record('held, key', scenario(ws(stage, 'd')), 'hosted-key-d', () => ({ fail: 'network' }));
  await record('held, no key', scenario(ws(stage, 'e')), null, () => ({ fail: 'network' }));
  await record('cache hit, no key', scenario(ws(stage, 'a')), null, score(0.01)); // workspace a's verdict, an hour old at most
  await record('trusted reject, key', scenario(ws(stage, 'f'), TRUSTED), 'hosted-key-f', score(0.99));
  await record('byo unscreened, key', scenario(ws(stage, 'g'), BYO), 'hosted-key-g', score(0.01));
  await record('byo screen: true oversize, key', scenario(ws(stage, 'h'), BYO), 'hosted-key-h', score(0.01), JSON.stringify({ ...JSON.parse(BODY), screen: true, text: 'x'.repeat(65_537) }));
  await record('admission throws, key', scenario(ws(stage, 'i'), { failAdmission: true }), 'hosted-key-i', score(0.01));
  if (config.builtinDomain) await record('builtin sender, key', scenario(ws(stage, 'j')), 'hosted-key-j', score(0.01), JSON.stringify({ ...JSON.parse(BODY), from: 'sender@acme.' + config.builtinDomain }));
  return { config, texts, runs };
}
async function statementFiles(singleNoKey: string) {
  const prod = await stageStatements('prod'), dev = await stageStatements('dev'), differs: string[] = [];
  for (const [name, st] of prod.texts) if (!NOT_OWNED[name] && dev.texts.get(name)?.sql !== st.sql) differs.push(name);
  if (Object.keys(NOT_OWNED).some(name => !prod.texts.has(name))) throw new Error('A built-in pre-query was not recorded on the prod vars.');
  if (differs.length) throw new Error('The statement texts differ between the prod and dev vars: ' + differs.join(', '));
  const names = MANIFEST.map(m => m.name);
  if (new Set(names).size !== names.length) throw new Error('A manifest name repeats.');
  for (const label of Object.keys(prod.runs)) for (const name of prod.runs[label]!) if (!['BEGIN', 'COMMIT', 'ROLLBACK', 'classifier'].includes(name) && !names.includes(name) && !NOT_OWNED[name]) throw new Error(name + ' is recorded but not in the manifest.');
  for (const name of names) if (!prod.texts.has(name)) throw new Error(name + ' is in the manifest but no run recorded it.');
  // The admission with the actor principal, against the one-statement fixture's tail (statement-nokey.sql), renumbered.
  const single = renumbered(singleNoKey.split('\n').slice(1).join('\n').replace(/\s+$/, ''));
  const flat = (t: string) => t.replace(/\s+/g, ' ').trim();
  if (renumbered(tail(prod.texts.get('admission')!.sql)) !== single) throw new Error("The Hosted admission (actor principal) is not the one-statement fixture's tail after renumbering.");
  const counted = flat(renumbered(tail(prod.texts.get('admission-counted')!.sql))).replace(/ screen_counted AS \(.*?\), (?=links AS)/, ' ');
  if (counted !== flat(single)) throw new Error('admission-counted is not the one-statement tail plus the screen_counted CTE.');
  const files: Record<string, string> = {}, entries: J[] = [];
  MANIFEST.forEach((m, i) => {
    const st = prod.texts.get(m.name)!, places = PLACES[m.name]!({ workspace: '', key: '', hash: '', account: '', region: '', limit: 0 });
    const placeholders = places.map((p, n) => ({ n: n + 1, cast: castOf(st.sql, n + 1), carries: p.carries, from: p.from }));
    entries.push({ order: i + 1, ...m, file: 'statements/' + m.name + '.sql', placeholders });
    files[DIR + '/statements/' + m.name + '.sql'] = ['-- Generated by \'' + COMMAND + "' (in api/) from TypeScript's Hosted screened send on the production vars; do not edit.",
      '-- ' + m.name + ' (' + m.step + '): ' + m.when + '. Transaction: ' + (m.tx ?? 'none (autocommit)') + '. Worker: ' + m.worker + '; Node: ' + m.node + '.',
      ...placeholders.map(p => '-- $' + p.n + ' ' + (p.cast ? '::' + p.cast : '(no cast: sent as text)') + ': ' + p.carries + ' (from ' + p.from + ')'), st.sql].join('\n') + '\n';
  });
  const notOwned = Object.entries(NOT_OWNED).map(([name, when]) => {
    const st = prod.texts.get(name)!, placeholders = st.params.map((_, n) => ({ n: n + 1, cast: castOf(st.sql, n + 1) }));
    files[DIR + '/statements/' + name + '.sql'] = ['-- Generated by \'' + COMMAND + "' (in api/) from TypeScript's Hosted send of a built-in sender on the production vars; do not edit.",
      '-- ' + name + ' (recorded, not owned by the Hosted send): ' + when + '. Transaction: none (autocommit), before the claim.',
      ...placeholders.map(p => '-- $' + p.n + ' ' + (p.cast ? '::' + p.cast : '(no cast: sent as text)')), st.sql].join('\n') + '\n';
    return { name, when, file: 'statements/' + name + '.sql', placeholders };
  });
  files[DIR + '/manifest.json'] = stable({
    recordedNotOwned: { note: "a built-in sender's pre-queries, in this order before the claim (front-door.ts:572-575; recorded run 'builtin sender, key'); prod vars only (the dev vars set no built-in domain)", statements: notOwned },
    generated: COMMAND + ' (in api/); do not edit',
    configuration: 'the vars of api/wrangler.prod.jsonc with made-up secrets (policy-prod.json), Jev as the only classifier, a bearer API key with permission send and no sender domains, one text-only transactional send; the statement texts are the same with the dev vars (checked)',
    statements: entries,
    transactions: { admit: ['BEGIN', 'admission | admission-counted', 'claim-complete', 'COMMIT'], 'screen-calls': ['BEGIN', 'screen-calls-settings', 'screen-calls-insert', 'COMMIT'] },
    recorded: Object.fromEntries(Object.entries(prod.runs).map(([k, v]) => [k, v])),
    singleSendTail: { admission: "equal to statement-nokey.sql's text after renumbering", 'admission-counted': 'the same plus the screen_counted CTE (INSERT INTO hosted_screen_hourly), same parameters' },
    prodDev: 'identical statement texts; only parameter values differ (the policy JSON, the platform account in the wake)',
    notRecorded: [
      'SEND_LIMIT_REACHED side effects, awaited before the 429 is written (app.ts:490-493): limitReached inserts an account_notices row (auth/notices.ts) and dailyLimitAlert queues an operator card (operator/alerts.ts, only with OPERATOR_SLACK_WEBHOOK_URL)',
      'a built-in sender\'s pre-queries before the claim (front-door.ts:572-575) are recorded but not owned (recordedNotOwned); not recorded: their refusals (OWN_DOMAIN_VERIFIED, BUILTIN_DOMAIN_RECIPIENT, BUILTIN_DOMAIN_UNSUPPORTED) and awaitBuiltinSetup\'s polling while the domain is set up',
      'the billing recharge job (jobs row billing.recharge:<wid>) that billing_gate writes inside send_admission, in the precheck and the admission, when an auto-recharge account is below its threshold (593_billing_rate_single_source.sql:33-36); the fake database answers send_admission itself',
      'an existing claim: claim returning a non-null state replays the stored result or answers 409 (IDEMPOTENCY_IN_PROGRESS, IDEMPOTENCY_CONFLICT, IDEMPOTENCY_OUTCOME_UNKNOWN; idempotency.ts replay); the fake claim is always new',
      'every send_admission refusal other than CONTENT_TOO_LARGE_TO_SCREEN on a shared connection, and the ineligible-recipient refusal: the fake database allows them',
    ],
  });
  return { files, prod: prod.config, dev: dev.config };
}

// ----- 2. The policy parameter per stage ----------------------------------------------------------------------------------
async function policyFor(config: Config) {
  const query = dialect.sqlToQuery(await admission({ config } as unknown as Runtime, 'ws', sql`NULL::jsonb`, { stage: 'send', locks: 'take' }));
  return JSON.parse(query.params.find((p): p is string => typeof p === 'string' && p.startsWith('{"limits":'))!) as Record<string, J>;
}
const redactScreen = (screen: J) => screen && JSON.parse(JSON.stringify(screen).replaceAll(FAKE_CLASSIFIER_KEY, '<TYPESAFE_API_KEY>').replaceAll('fixture-jevf-key', '<JEVF_API_KEY>'));
async function policyFiles(settings: J) {
  const files: Record<string, string> = {};
  for (const stage of Object.keys(STAGES) as Stage[]) {
    const vars = stageVars(stage), config = loadConfig(stageEnv(stage)), policy = await policyFor(config);
    const sources: Record<string, J> = {};
    for (const key of Object.keys(policy).filter(k => !['limits', 'stage', 'locks'].includes(k))) {
      const names: string[] = settings[key] ?? [];
      sources[key] = settings.constant?.[key] ? { constant: settings.constant[key] }
        : { vars: Object.fromEntries(names.filter(n => n in vars).sort().map(n => [n, vars[n]])), secrets: names.filter(n => n in SECRETS).sort(), unset: names.filter(n => !(n in vars) && !(n in SECRETS)).sort() };
    }
    const withJevf = loadConfig(stageEnv(stage, { JEVF_API_KEY: 'fixture-jevf-key' }));
    files[DIR + '/policy-' + stage + '.json'] = stable({
      generated: COMMAND + ' (in api/); do not edit', vars: STAGES[stage],
      policy, sources, note: "sources: for each key, the settings policy.json's settings name for it that this vars file sets (with their values), the secrets among them and the ones it leaves unset",
      screen: { jevfKeyUnbound: redactScreen(config.screen), jevfKeyBound: redactScreen(withJevf.screen) },
      secrets: Object.fromEntries(Object.entries(SECRETS).map(([k, v]) => [k, v.decides])), gaps: GAPS,
    });
  }
  return files;
}

// ----- 3. The screening vectors --------------------------------------------------------------------------------------
type Vector = { name: string; body: string; idempotencyKey: string | null };
const B = { from: 'sender@example.com', to: 'reader@example.net', subject: 'Hello', text: 'Hi there' };
const exactly = (bytes: number, tailText = '') => 'x'.repeat(bytes - Buffer.byteLength(tailText)) + tailText;
/** Bodies that matter to the screen, beside the owned single-send shapes. */
function screenCorpus(): Vector[] {
  const out: Vector[] = [], add = (name: string, body: J) => out.push({ name: 'screen-' + name, body: JSON.stringify(body), idempotencyKey: 'hosted-screen-' + name });
  // Windows: 8,000 bytes of text each (no link signals for text mail), overlapping 256, cut on UTF-8 boundaries.
  for (const n of [7_999, 8_000, 8_001, 16_000, 23_233]) add('text-' + n + '-bytes', { ...B, text: exactly(n) });
  add('text-two-byte-across-8000', { ...B, text: 'a'.repeat(7_999) + 'é' + 'b'.repeat(10) });
  add('text-four-byte-across-8000', { ...B, text: 'a'.repeat(7_998) + '😀' + 'b'.repeat(10) });
  add('text-four-byte-at-overlap-start', { ...B, text: 'a'.repeat(7_742) + '😀' + 'c'.repeat(400) });
  add('text-65536-screened-bytes', { ...B, text: exactly(65_536) });
  add('text-65537-screened-bytes-oversize', { ...B, text: exactly(65_537) });
  add('text-whitespace-collapses-under-limit', { ...B, text: 'a  '.repeat(22_000) });
  add('text-multibyte-oversize', { ...B, text: 'é'.repeat(32_769) });
  // Folding: NFKC, then format controls, combining marks and default-ignorable code points removed; whitespace collapsed.
  add('nfkc-text', { ...B, text: 'ﬁle ＡＢＣ１２３ ①② x² Ⅻ ℌ ㎒ ﹏ ｶﾀｶﾅ' });
  add('nfkc-subject', { ...B, subject: 'Ｙｏｕｒ ｒｅｃｅｉｐｔ ①' });
  add('combining-marks', { ...B, text: 'café vs café, ño, ä̈' });
  add('format-controls', { ...B, text: 'zero​width soft­hyphen bom﻿in text rtl‮mark lrm‎' });
  // Bidi and format controls in the sender's name and the subject: what probation's copy keeps of them.
  add('format-controls-subject', { ...B, subject: 'Your rtl\u202Eorder\u202C, isolate\u2067x\u2069, zero\u200Bwidth, lrm\u200E rlm\u200F bom\uFEFF' });
  // (The schema refuses bidi embeddings and isolates in a sender's name, schemas.ts: the marks and format controls it accepts.)
  add('format-controls-fromName', { ...B, fromName: 'Acme zero\u200Bwidth soft\u00ADhyphen lrm\u200E rlm\u200F bom\uFEFF' });
  add('default-ignorable', { ...B, text: 'hangulㅤfiller variation️ selector ⁠joiner \u{E0041}tag' });
  add('emoji-sequences', { ...B, text: 'thumbs 👍🏽 flag 🇺🇸 family 👨‍👩‍👧 keycap 1️⃣' });
  add('whitespace-kinds', { ...B, text: '  leading\ttab\r\nCRLF\n\n\nblank lines nbsp em-space　ideographic  trailing  ' });
  add('unicode-line-separators', { ...B, text: 'one two three\u0085four' });
  // Sentences: de-duplicated in the sender and subject only, kept in order and repeated in the body.
  add('subject-repeated-sentences', { ...B, subject: 'Your order. Your order. Your order!' });
  add('subject-repeated-lines', { ...B, subject: 'Hi!\tHi! Hi?' });
  add('text-repeated-sentences', { ...B, text: 'Thanks. Thanks. Thanks.\nThanks.\n\nThanks!' });
  add('fromName-repeated-sentences', { ...B, fromName: 'Acme. Acme. Billing.' });
  add('fromName-nfkc', { ...B, fromName: 'Ｆｕｌｌ Ｗｉｄｔｈ' });
  // Lengths the request cuts for mail that is not required (BYO): the sender at 100 characters, the subject at 200.
  for (const n of [100, 101]) { let l = 1; while (formattedSender('s@example.com', 'n'.repeat(l)).length < n) l++; add('sender-' + n + '-characters', { ...B, from: 's@example.com', fromName: 'n'.repeat(l) }); }
  for (const n of [200, 201, 400]) add('subject-' + n + '-characters', { ...B, subject: 'S'.repeat(n) });
  add('subject-201-folding-to-200', { ...B, subject: 'S'.repeat(199) + 'ﬁ' });
  // Recipients: the count is a signal.
  add('recipients-cc-bcc', { ...B, to: ['a@example.net', 'b@example.net'], cc: ['c@example.net'], bcc: ['d@example.net', 'e@example.net'] });
  add('recipients-duplicates', { ...B, to: ['a@example.net', 'a@example.net', 'A@EXAMPLE.NET'] });
  // URLs in text mail: no link-host signal (signals come from HTML only, classifier.ts:346-347).
  add('urls-in-text', { ...B, text: 'Visit https://Example.com/a?b=1 or http://evil.example/login and //cdn.example/x, www.example.org, mailto:a@example.net' });
  add('url-label-mismatch-in-text', { ...B, text: 'Sign in at paypal.com: https://evil.example/paypal' });
  add('many-urls-in-text', { ...B, text: Array.from({ length: 200 }, (_, i) => 'https://host' + i + '.example/p').join(' ') });
  // The fields the screen reads beside the body.
  add('screen-true', { ...B, screen: true });
  add('screen-false', { ...B, screen: false });
  add('tracking-and-headers', { ...B, tracking: true, headers: [{ name: 'X-Order', value: '42' }], unsubscribe: { url: 'https://example.com/u' } });
  add('replyTo-and-region', { ...B, replyTo: ['help@example.com'], region: 'us-east-2' });
  add('escapes-and-quotes', { ...B, subject: 'Quote " and \\ backslash', text: 'Tab\there, "quoted", \u0001 control, \u007f del, </script>' });
  return out;
}
const placeheld = (text: string, ids: string[]) => text.replace(/email_[0-9a-f]{32}/g, id => { const i = ids.indexOf(id); return i < 0 ? 'email_<ID?>' : ids.length > 1 ? 'email_<ID' + i + '>' : 'email_<ID>'; }).replace(/req_[0-9a-f]{32}/g, 'req_<ID>');
const paramOf = (run: Run, name: string, prefix: string) => run.statements.find(s => s.name === name)?.params.find((p): p is string => typeof p === 'string' && p.startsWith(prefix));
const rowsOf = (run: Run) => { const raw = paramOf(run, run.statements.some(s => s.name === 'admission-counted') ? 'admission-counted' : 'admission', '[{"ord":0,'); return raw ? JSON.parse(raw) as J[] : null; };
/** The verdict cache key the run computed (screenSnapshot's digest input, captured from crypto.subtle), checked against the
 *  digest the run stored in its verdict when it stored one. Null when the run asked no classifier. */
function cacheKeyOf(label: string, run: Run) {
  const keys = run.hashed.filter(text => { try { const v = JSON.parse(text); return Array.isArray(v) && Array.isArray(v[1]) && v[1][0] === 'harm-v1'; } catch { return false; } });
  if (!keys.length) { if (run.requests.length) throw new Error(label + ': classifier requests without a verdict cache key.'); return null; }
  if (keys.length !== 1) throw new Error(label + ': ' + keys.length + ' verdict cache keys in one run.');
  const preimage = keys[0]!, digest = sha256(preimage), stored = rowsOf(run)?.[0]?.snapshot.screenVerdict?.digest;
  if (stored !== undefined && stored !== digest) throw new Error(label + ': the stored verdict digest is not sha256 of the captured cache key.');
  return { workspace: JSON.parse(preimage)[0] as string, preimage, sha256: digest };
}
function summary(run: Run, ids: string[]) {
  const rows = rowsOf(run), receipt = paramOf(run, 'claim-complete', '{'), wake = run.statements.find(s => s.name === 'wake'), cacheKey = cacheKeyOf('summary', run);
  return { status: run.status, response: placeheld(run.body, ids), sequence: sequence(run), rowFlags: rows ? rows.map(r => ({ screened: r.screened, count_screened: r.count_screened })) : null,
    screenVerdict: rows ? rows[0].snapshot.screenVerdict ?? null : null, receipt: receipt ? JSON.parse(placeheld(receipt, ids)) : null, wake: wake ? String(wake.params[0]) : null, ...(cacheKey ? { cacheKey } : {}) };
}
/** Whether a passing verdict counts the mail toward the Hosted screen counts (count_screened): the contentPolicy table's counted. */
const countedOf = (p: Pick<ReturnType<typeof resolveHostedContentPolicy>, 'hosted' | 'screened'>) => p.hosted && p.screened;
/** The content policy one run was decided under: its connection, sender and the body's screen field. */
function policyOf(config: Config, s: Scenario, body: string) {
  const parsed = SingleSendInput.parse(JSON.parse(body)), mail = normalizeSender(parsed);
  return resolveHostedContentPolicy(config, { shared: s.kind === 'shared', poolTier: s.kind === 'shared' ? s.poolTier : null, legacyNames: s.legacyNames, from: mail.from,
    probation: s.probation !== null, simulated: false, kind: mail.kind, screen: !!parsed.screen && mail.kind === 'transactional' });
}
/** TypeScript's rule for the stored flags (front-door.ts:456 screened = !heldForScreen; :397-401 held when no classifier answered;
 *  :403-408 a passed verdict, count_screened only when hosted): screened = true with a passed verdict, or with no verdict when
 *  the mail is not screened at all; false when held. */
function rowsMatchPolicy(label: string, run: Run, policy: ReturnType<typeof resolveHostedContentPolicy>) {
  for (const row of rowsOf(run) ?? []) {
    const v = row.snapshot.screenVerdict, passed = v?.status === 'passed';
    if (!policy.screened && (v || run.requests.length)) throw new Error(label + ': mail that is not screened was asked about or has a verdict.');
    if (row.screened !== (passed || !policy.screened)) throw new Error(label + ': screened=' + row.screened + ' against the rule.');
    if (row.count_screened !== (passed && countedOf(policy))) throw new Error(label + ': count_screened=' + row.count_screened + ' is not the contentPolicy table\'s counted.');
  }
}
const without = (row: J) => { const { screened: _a, count_screened: _b, id: _c, ...rest } = row; const { screenVerdict: _d, ...snapshot } = rest.snapshot; return { ...rest, snapshot }; };
async function vectorFiles(prod: Config, corpus: Vector[], owned: (v: Vector) => string | null) {
  if (peekHygieneLists()) forgetHygieneLists();
  const flag = loadConfig(stageEnv('prod', { JEV_SCREEN_MODE: 'flag' })), limit = prod.screenLimits.messageBytes;
  const all = [...corpus, ...screenCorpus()], out: J[] = [];
  if (new Set(all.map(v => v.name)).size !== all.length) throw new Error('Two screening vectors share a name.');
  for (const vector of all) {
    const parsed = SingleSendInput.safeParse(await new Request('http://fixture.invalid/', { method: 'POST', body: vector.body }).json().catch(() => undefined));
    if (!parsed.success) throw new Error(vector.name + ': not a valid single send.');
    const mail = normalizeSender(parsed.data), excluded = owned(vector);
    if (excluded === null && mail.html !== undefined) throw new Error(vector.name + ': owned by the single-send grammar but not text-only.');
    const measure = await measureScreen({ text: mail.text, html: mail.html }), oversize = measure.screenedBytes > limit;
    if (measure.signals.length) throw new Error(vector.name + ': text mail with link signals.');
    const key = vector.idempotencyKey, runOf = async (outcome: string, s: Scenario, answer: typeof answering, config = prod, body = vector.body) => {
      const run = await send(config, s, body, key, answer), policy = policyOf(config, s, body);
      rowsMatchPolicy(vector.name + ': ' + outcome, run, policy);
      const k = cacheKeyOf(vector.name + ': ' + outcome, run), pre = k && JSON.parse(k.preimage);
      if (pre && (pre[0] !== s.workspace || pre[2] !== policy.required)) throw new Error(vector.name + ': ' + outcome + "'s cache key is not for its workspace and required flag.");
      return run;
    };
    const withScreen = JSON.stringify({ ...JSON.parse(vector.body), screen: true }), { screen: _screen, ...unscreenedBody } = JSON.parse(vector.body), unscreened = JSON.stringify(unscreenedBody);
    const byoOutcomes = async () => {
      const plain = await runOf('byoUnscreened', scenario(ws(vector.name, 'byo-unscreened'), BYO), score(0.99), prod, unscreened);
      if (plain.requests.length) throw new Error(vector.name + ': bring-your-own mail without screen: true was sent to the classifier.');
      return { ...(unscreened === vector.body ? {} : { body: unscreened }), ...summary(plain, (rowsOf(plain) ?? []).map(r => r.id as string)) };
    };
    const pass = await runOf('pass', scenario(ws(vector.name, 'pass')), score(0.01));
    const ids = (rowsOf(pass) ?? []).map(r => r.id as string);
    const entry: J = { name: vector.name, body: vector.body, idempotencyKey: key, owned: excluded === null, ...(excluded ? { excluded } : {}),
      measure: { screenedBytes: measure.screenedBytes, limitBytes: limit, oversize, linkSignals: measure.signals, windows: pass.requests.length } };
    if (oversize) {
      if (pass.status !== 422 || pass.requests.length) throw new Error(vector.name + ': an oversize mail was not refused before the classifier.');
      entry.oversize = { status: pass.status, response: placeheld(pass.body, ids), sequence: sequence(pass) };
      // Bring-your-own with screen: true: send_admission refuses oversize only on a shared connection, so the precheck and
      // eligibility pass and the screen refuses it (then claim-release with a key). Without screen: true it is admitted.
      const byo = await runOf('oversizeByo', scenario(ws(vector.name, 'oversize-byo'), BYO), score(0.01), prod, withScreen);
      if (byo.status !== 422 || byo.requests.length) throw new Error(vector.name + ': oversize bring-your-own mail with screen: true was not refused before the classifier.');
      entry.oversizeByo = { adds: { screen: true }, status: byo.status, response: placeheld(byo.body, []), sequence: sequence(byo) };
      entry.oversizeByoUnscreened = await byoOutcomes();
      out.push(entry); continue;
    }
    if (pass.status !== 202 || !pass.requests.length) throw new Error(vector.name + ': the pass run answered ' + pass.status + ': ' + pass.body);
    // The requests, as sent: one per window, in window order.
    entry.requests = pass.requests.map(r => {
      if (JSON.stringify(JSON.parse(r.body)) !== r.body) throw new Error(vector.name + ': a classifier request body does not re-serialise byte-identically.');
      return { method: r.method, path: new URL(r.url).pathname, url: r.url, headers: r.headers, headersAsSent: r.headerEntries, body: r.body };
    });
    // The verdict cache key: sha256 of this JSON array (classifier.ts screenSnapshot), stored as the verdict's digest.
    const pv = rowsOf(pass)![0].snapshot.screenVerdict, s = prod.screen!;
    const preimage = JSON.stringify([ws(vector.name, 'pass'), ['harm-v1', s.primary, s.jevf ? [s.jevf.endpoint, s.jevf.model, s.jevf.threshold] : null, [s.jev.endpoint, s.jev.model, s.jev.threshold]], true,
      formattedSender(mail.from, mail.fromName), mail.kind, mail.subject, mail.text, mail.html, undefined, mail.to === undefined ? 0 : (Array.isArray(mail.to) ? mail.to.length : 1) + mail.cc.length + mail.bcc.length]);
    if (sha256(preimage) !== pv.digest) throw new Error(vector.name + ': the verdict cache key is not sha256 of the expected preimage.');
    entry.cacheKey = { workspace: ws(vector.name, 'pass'), preimage, sha256: pv.digest };
    entry.decides = 'with one score for every window, the first (decisiveVerdict keeps the earlier of equal verdicts); a flagged window wins over clean ones';
    const outcomes: J = { pass: { ...summary(pass, ids), rows: JSON.parse(placeheld(JSON.stringify(rowsOf(pass)), ids)) } };
    if (outcomes.pass.cacheKey.preimage !== preimage) throw new Error(vector.name + ': the captured pass cache key is not the reconstructed one.');
    // One at a time: the fake classifier's answer is global.
    const others: [string, () => Promise<Run>][] = [
      ['reject', () => runOf('reject', scenario(ws(vector.name, 'reject')), score(0.99))],
      ['held', () => runOf('held', scenario(ws(vector.name, 'held')), () => ({ fail: 'network' }))],
    ];
    for (const [name, start] of others) { const run = await start(), rids = (rowsOf(run) ?? []).map(r => r.id as string); outcomes[name] = summary(run, rids);
      const rows = rowsOf(run);
      if (rows && JSON.stringify(rows.map(without)) !== JSON.stringify(rowsOf(pass)!.map(without))) throw new Error(vector.name + ': the ' + name + ' rows differ from pass beyond the verdict and flags.'); }
    // Flagged but not rejected: mail that is not required under JEV_SCREEN_MODE=flag, which is bring-your-own mail with
    // screen: true and Hosted trusted-pool transactional mail (mime.ts:367-370). TypeScript stores screened = true with a passed
    // verdict (front-door.ts:403-408, 456), so with a high score in flag mode for mail that is not required; with no verdict for
    // mail that is not screened (bring-your-own without screen: true: no task, :305, so never held); false only when held (:397-401).
    const asked = withScreen;
    const flagged = await runOf('flagged', scenario(ws(vector.name, 'flagged'), BYO), score(0.99), flag, asked);
    outcomes.flagged = { body: asked, ...summary(flagged, (rowsOf(flagged) ?? []).map(r => r.id as string)) };
    entry.requestsByo = flagged.requests.length === pass.requests.length && flagged.requests.every((r, i) => r.body === pass.requests[i]!.body) ? 'same as requests'
      : flagged.requests.map(r => r.body);
    // Hosted trusted-pool mail: not required, so cut as bring-your-own mail is; rejected in reject mode, passed and counted in flag mode.
    if (!policyOf(prod, scenario('', TRUSTED), vector.body).trusted) throw new Error(vector.name + ': the trusted scenario is not trusted.');
    const trustedReject = await runOf('trustedReject', scenario(ws(vector.name, 'trusted-reject'), TRUSTED), score(0.99));
    const trustedFlagged = await runOf('trustedFlagged', scenario(ws(vector.name, 'trusted-flagged'), TRUSTED), score(0.99), flag);
    entry.requestsTrusted = trustedFlagged.requests.length === flagged.requests.length && trustedFlagged.requests.every((r, i) => r.body === flagged.requests[i]!.body) ? 'same as requestsByo'
      : trustedFlagged.requests.map(r => r.body);
    if (trustedReject.requests.some((r, i) => r.body !== trustedFlagged.requests[i]?.body)) throw new Error(vector.name + ': the trusted requests differ between reject and flag mode.');
    outcomes.trustedReject = summary(trustedReject, []);
    outcomes.trustedFlagged = summary(trustedFlagged, (rowsOf(trustedFlagged) ?? []).map(r => r.id as string));
    outcomes.byoUnscreened = await byoOutcomes();
    // The stored rows are pass's but for the verdict and flags (and the region of the trusted pool's connection).
    for (const [name, run] of [['trustedFlagged', trustedFlagged]] as const) {
      const rows = rowsOf(run)!.map(without), same = rowsOf(pass)!.map(without);
      if (JSON.stringify(rows) !== JSON.stringify(same)) throw new Error(vector.name + ': the ' + name + ' rows differ from pass beyond the verdict and flags: ' + JSON.stringify(rows).slice(0, 400) + ' / ' + JSON.stringify(same).slice(0, 400));
    }
    if (pass.requests.length > 1) {
      const last = pass.requests.length - 1, run = await runOf('reject-last', scenario(ws(vector.name, 'reject-last')), (_r, i) => ({ score: i === last ? 0.99 : 0.01 }));
      outcomes.rejectLastWindowOnly = { ...summary(run, []), note: 'every window clean but the last: the flagged window decides' };
    }
    // A sender on probation: the copy the screen read is what is stored (hostedCopy, probationCopy) for text mail.
    const probation = await runOf('probation', scenario(ws(vector.name, 'probation'), { probation: 'evaluation' }), score(0.01));
    const ps = rowsOf(probation)![0].snapshot, plain = rowsOf(pass)![0].snapshot, changed: J = {};
    for (const field of ['subject', 'text', 'fromName']) if (ps[field] !== plain[field]) changed[field] = ps[field];
    outcomes.probation = { ...summary(probation, (rowsOf(probation) ?? []).map(r => r.id as string)), copyChanges: Object.keys(changed).length ? changed : null };
    // A built-in sender (a subdomain of the built-in domain): its three pre-queries, then required and the probation copy.
    if (BUILTIN_VECTORS.includes(vector.name) && prod.builtinDomain) {
      const body = JSON.stringify({ ...JSON.parse(vector.body), from: 'sender@acme.' + prod.builtinDomain });
      if (!isBuiltinHost(prod, 'acme.' + prod.builtinDomain)) throw new Error('acme.<built-in domain> is not a built-in host.');
      const run = await runOf('builtin', scenario(ws(vector.name, 'builtin')), score(0.01), prod, body);
      if (sequence(run).slice(1, 4).join() !== Object.keys(NOT_OWNED).join() || run.status !== 202) throw new Error(vector.name + ': the built-in run is not credential, its three pre-queries, then a 202: ' + run.status + ' ' + sequence(run).join(','));
      outcomes.builtin = { body, requestBodies: run.requests.map(r => r.body), ...summary(run, (rowsOf(run) ?? []).map(r => r.id as string)) };
    }
    for (const [name, o] of Object.entries<J>(outcomes)) {
      if (['reject', 'rejectLastWindowOnly', 'trustedReject'].includes(name) && (o.rowFlags || o.status !== 422)) throw new Error(vector.name + ': ' + name + ' wrote a row or did not refuse: ' + JSON.stringify(o).slice(0, 1500));
    }
    if (outcomes.held.rowFlags.some((f: J) => f.screened) || outcomes.held.wake !== null) throw new Error(vector.name + ': the held mail is screened or woken.');
    // Each outcome's cache key as its differences from entry.cacheKey.preimage (the JSON array positions that differ, with their
    // values); rebuilt here and checked to give exactly the text the code hashed.
    const base = JSON.parse(entry.cacheKey.preimage) as unknown[];
    for (const [name, o] of Object.entries<J>(outcomes)) if (o.cacheKey) {
      const text = o.cacheKey.preimage as string, v = JSON.parse(text) as unknown[];
      if (v.length !== base.length) throw new Error(vector.name + ': ' + name + "'s cache key has " + v.length + ' positions.');
      const preimageDiffers = Object.fromEntries(v.flatMap((x, i) => JSON.stringify(x) === JSON.stringify(base[i]) ? [] : [[String(i), x]]));
      const rebuilt = JSON.stringify(base.map((x, i) => String(i) in preimageDiffers ? preimageDiffers[String(i)] : x));
      if (rebuilt !== text || sha256(rebuilt) !== o.cacheKey.sha256) throw new Error(vector.name + ': ' + name + "'s cache key does not rebuild from its differences.");
      if (v[0] !== o.cacheKey.workspace || typeof v[2] !== 'boolean') throw new Error(vector.name + ': ' + name + "'s cache key positions 0 and 2 are not its workspace and required.");
      delete preimageDiffers['0']; delete preimageDiffers['2']; // carried by workspace and required
      o.cacheKey = { workspace: o.cacheKey.workspace, required: v[2], sha256: o.cacheKey.sha256, preimageDiffers };
      const again = JSON.stringify(base.map((x, i) => i === 0 ? o.cacheKey.workspace : i === 2 ? o.cacheKey.required : String(i) in preimageDiffers ? preimageDiffers[String(i)] : x));
      if (again !== text || sha256(again) !== o.cacheKey.sha256) throw new Error(vector.name + ': ' + name + "'s compact cache key does not rebuild the hashed text.");
    }
    entry.outcomes = outcomes;
    out.push(entry);
  }
  return out;
}

// The vectors that also run from a built-in sender (outcomes.builtin): short, multi-window, folding, a sender name, recipients.
const BUILTIN_VECTORS = ['screen-text-16000-bytes', 'screen-nfkc-subject', 'screen-fromName-repeated-sentences', 'screen-format-controls-subject', 'screen-recipients-cc-bcc'];
const builtinCount = (vectors: J[]) => { const n = vectors.filter(v => v.outcomes?.builtin).length; if (n !== BUILTIN_VECTORS.length) throw new Error('outcomes.builtin on ' + n + ' vectors, not ' + BUILTIN_VECTORS.length + '.'); return n; };
// ----- 4. Classifier responses, failures and failover ---------------------------------------------------------------------
const CALL_KEYS = ['outcome', 'phase', 'http_status', 'request_bytes', 'response_bytes', 'window_index', 'windows', 'kind', 'required', 'region', 'sample_rate'];
const callsOf = (run: Run) => { const raw = paramOf(run, 'screen-calls-insert', '[{'); return raw ? (JSON.parse(raw) as J[]).map(c => Object.fromEntries(CALL_KEYS.filter(k => k in c).map(k => [k, c[k]]))) : []; };
const outcomeOf = (run: Run) => { const v = rowsOf(run)?.[0]?.snapshot.screenVerdict; return run.status === 422 ? 'rejected' : v?.status === 'passed' ? 'passed' : 'held'; };
const harm = (noul: string, extra = '') => '{' + extra + '"answers":{"harm":{"noul":' + noul + '}}}';
const RESPONSES: { name: string; answer: Answer }[] = [
  ...['0', '0.01', '0.6999', '0.7', '0.70', '1', '1.0', '7e-1', '1e-9'].map(n => ({ name: 'score ' + n, answer: { raw: harm(n) } })),
  ...['1.5', '-0.1', '"0.5"', 'null', 'true', '[0.1]', '{}'].map(n => ({ name: 'invalid score ' + n, answer: { raw: harm(n) } })),
  { name: 'model named by the answer', answer: { raw: harm('0.2', '"model":"jev-2026.11",') } },
  { name: 'model the answer names, refused (not [a-zA-Z0-9._:/-]{1,100})', answer: { raw: harm('0.2', '"model":"jev 2026!",') } },
  { name: 'usage and other fields', answer: { raw: harm('0.2', '"usage":{"input_tokens":120},"id":"x",') } },
  { name: 'no answers', answer: { raw: '{"model":"jev-latest"}' } },
  { name: 'no harm answer', answer: { raw: '{"answers":{"other":{"noul":0.1}}}' } },
  { name: 'not JSON', answer: { raw: 'ok' } },
  { name: 'empty body', answer: { raw: '' } },
  { name: 'body over 32768 bytes', answer: { raw: harm('0.1', '"pad":"' + 'p'.repeat(32_768) + '",') } },
  { name: 'body exactly 32768 bytes', answer: { raw: (() => { const t = harm('0.1', '"pad":"",'); return harm('0.1', '"pad":"' + 'p'.repeat(32_768 - Buffer.byteLength(t)) + '",'); })() } },
  ...[204, 302, 400, 401, 402, 403, 404, 408, 413, 422, 429, 451, 500, 502, 503, 504].map(status => ({ name: 'HTTP ' + status, answer: { status, body: status === 204 ? undefined : 'upstream' } as Answer })),
  { name: 'network failure before headers', answer: { fail: 'network' } },
  { name: 'deadline before headers', answer: { fail: 'timeout' } },
  { name: 'deadline while reading the body', answer: { fail: 'body-timeout' } },
];
async function responseTable(prod: Config) {
  const out: J[] = [];
  for (const [i, r] of RESPONSES.entries()) {
    const run = await send(prod, scenario(ws('response', String(i))), BODY, 'hosted-response-' + i, () => r.answer);
    if (run.requests.length !== 1) throw new Error(r.name + ': ' + run.requests.length + ' classifier requests with Jev alone.');
    const v = rowsOf(run)?.[0]?.snapshot.screenVerdict ?? null;
    out.push({ name: r.name, answer: r.answer, outcome: outcomeOf(run), verdict: v && { spam: v.spam, model: v.model }, status: run.status, response: placeheld(run.body, (rowsOf(run) ?? []).map(x => x.id)),
      call: callsOf(run), sequence: sequence(run), logs: run.logs });
  }
  return out;
}
const PRIMARY_FAILS: { name: string; answer: Answer }[] = [
  { name: 'timeout', answer: { fail: 'timeout' } }, { name: 'body timeout', answer: { fail: 'body-timeout' } }, { name: 'network', answer: { fail: 'network' } },
  { name: 'invalid score', answer: { raw: harm('2') } }, { name: 'not JSON', answer: { raw: 'ok' } },
  ...[302, 400, 401, 402, 403, 404, 413, 422, 429, 451, 500, 503].map(status => ({ name: 'HTTP ' + status, answer: { status, body: 'upstream' } as Answer })),
];
async function failoverTable() {
  // With a JevF key: JevF first (JEV_SCREEN_PRIMARY's default), Jev as its fallback.
  const config = loadConfig(stageEnv('prod', { JEVF_API_KEY: 'fixture-jevf-key' }));
  const jevf = config.screen!.jevf!.endpoint, who = (r: Request) => r.url === jevf ? 'jevf' : 'jev';
  let n = 0;
  const run = async (primary: Answer, backup: Answer = { raw: harm('0.01') }) => {
    const r = await send(config, scenario(ws('failover', String(n++))), BODY, 'hosted-failover-' + n, request => who(request) === 'jevf' ? primary : backup);
    return { classifiers: r.requests.map(who), outcome: outcomeOf(r), status: r.status, calls: callsOf(r).map(c => c.outcome), callRecords: callsOf(r), logs: r.logs };
  };
  const reset = () => run({ raw: harm('0.01') }); // a JevF success closes the breaker and clears its count
  const cases: J[] = [];
  for (const f of PRIMARY_FAILS) { await reset(); cases.push({ primary: f.name, answer: f.answer, ...(await run(f.answer)) }); }
  await reset();
  cases.push({ primary: 'HTTP 500', backup: 'HTTP 500', ...(await run({ status: 500 }, { status: 500 })) });
  await reset();
  cases.push({ primary: 'HTTP 500', backup: 'timeout', ...(await run({ status: 500 }, { fail: 'timeout' })) });
  // The breaker: three tripping failures in a row open it for 60 s; then one probe.
  // The clock is frozen at one instant plus the skew, so how long the steps take on this machine never changes what they see.
  const realNow = Date.now, base = realNow();
  let skew = 0;
  Date.now = () => base + skew;
  const steps: J[] = [];
  try {
    // The steps keep their outcome per call (calls); the cases carry the full call records and log lines.
    const step = async (label: string, primary: Answer) => { const { callRecords: _c, logs: _l, ...r } = await run(primary); steps.push({ step: label, ...r }); };
    await reset();
    for (const k of [1, 2, 3]) await step('JevF HTTP 500 #' + k, { status: 500 });
    await step('breaker open: JevF not asked', { raw: harm('0.01') });
    skew = 59_000; await step('59 s later: still open', { raw: harm('0.01') });
    skew = 61_000; await step('61 s later: one probe, it fails: open again for 60 s', { status: 500 });
    await step('open again', { raw: harm('0.01') });
    skew = 122_000; await step('61 s after that: the probe succeeds and closes it', { raw: harm('0.01') });
    await step('closed', { raw: harm('0.01') });
    for (const k of [1, 2, 3, 4]) await step('JevF HTTP 451 #' + k + ' (never trips)', { status: 451 });
    for (const k of [1, 2]) await step('JevF HTTP 500 #' + k, { status: 500 });
    await step('JevF HTTP 400: not failed over, held, and counts as a success for the breaker', { status: 400 });
    await step('JevF HTTP 500 again: count 1, still closed', { status: 500 });
    await step('closed', { raw: harm('0.01') });
  } finally { Date.now = realNow; }
  return { configuration: redactScreen(config.screen), cases, breaker: steps };
}
/** The classifier client's numbers, read through behaviour (classifier.ts exports none of its constants: DEADLINE_MS,
 *  WINDOW_CONCURRENCY, the 32768-byte cap, PRIMARY_FAILURES, PRIMARY_COOLDOWN_MS, TTL_MS, MAX_ENTRIES), each asserted by a run. */
async function measureClassifier(prod: Config) {
  measuring = true;
  try { return await measureClassifierRuns(prod); } finally { measuring = false; }
}
async function measureClassifierRuns(prod: Config) {
  const withJevf = loadConfig(stageEnv('prod', { JEVF_API_KEY: 'fixture-jevf-key' })), jevPrimary = loadConfig(stageEnv('prod', { JEVF_API_KEY: 'fixture-jevf-key', JEV_SCREEN_PRIMARY: 'jev' }));
  const jevUrl = withJevf.screen!.jev.endpoint, jevfUrl = withJevf.screen!.jevf!.endpoint, ok: Answer = { raw: harm('0.01') }, fail: Answer = { status: 500 };
  const per = (jevf: Answer, jev: Answer) => (r: Request) => r.url === jevfUrl ? jevf : jev;
  let n = 0;
  const go = (config: Config, answer: typeof answering, body = BODY) => send(config, scenario(ws('measure', String(n++))), body, null, answer);
  const one = (label: string, values: unknown[]) => { const s = [...new Set(values)]; if (s.length !== 1 || typeof s[0] !== 'number') throw new Error(label + ': ' + JSON.stringify(s)); return s[0] as number; };
  const deadlines = (r: Run, url: string) => r.requests.filter(x => x.url === url).map(x => x.deadlineMs);
  const jevAlone = one('Jev alone', deadlines(await go(prod, () => ok), jevUrl));
  const jevfFirst = one('JevF as primary', deadlines(await go(withJevf, () => ok), jevfUrl));
  const jevAfter = one('Jev as fallback', deadlines(await go(withJevf, per(fail, ok)), jevUrl));
  const jevFirst = one('Jev as primary', deadlines(await go(jevPrimary, () => ok), jevUrl));
  const jevfAfter = one('JevF as fallback', deadlines(await go(jevPrimary, per(ok, fail)), jevfUrl));
  // Concurrency, by a barrier, not a clock: every answer for the measured URL is held (the other classifier answers at once)
  // until no request has arrived for SETTLE event-loop turns, counted, then all released; the most held at once over the
  // run is the number in flight together. While all are held nothing can finish, so none can free a slot: the count cannot
  // be low because one finished early, and it is the requests actually unanswered at once, so it cannot be high. The window
  // path between requests is JavaScript only (no timer or thread-pool step: the cache key is hashed before the first
  // window), so SETTLE turns with no arrival mean none is coming; the fake ignores the AbortSignal deadlines, so a slow
  // machine cannot time a held request out. Checked: every window arrived and was held, and the count is below the windows.
  const SETTLE = 50, turn = () => new Promise<void>(resolve => setImmediate(resolve));
  const long = JSON.stringify({ ...JSON.parse(BODY), text: 'x'.repeat(60_000) }), most = async (config: Config, answer: typeof answering, url: string) => {
    holdUrl = url; arrivals = 0; held.length = 0;
    let done = false, most = 0;
    const running = go(config, answer, long).finally(() => { done = true; });
    try {
      while (!done) {
        for (let quiet = 0; quiet < SETTLE && !done; quiet++) { const before = arrivals; await turn(); if (arrivals !== before) quiet = -1; }
        most = Math.max(most, held.length);
        for (const release of held.splice(0)) release();
        await turn();
      }
      const r = await running, windows = r.requests.filter(x => x.url === url).length;
      if (arrivals !== windows || !(most >= 1 && most < windows)) throw new Error('concurrency at ' + url + ': ' + most + ' of ' + windows + ' windows, ' + arrivals + ' held');
      return most;
    } finally { holdUrl = null; for (const release of held.splice(0)) release(); }
  };
  const windowConcurrency = await most(prod, () => ok, jevUrl), jevAsFallback = await most(withJevf, per(fail, ok), jevUrl), jevfAsFallback = await most(jevPrimary, per(ok, fail), jevfUrl);
  // The response cap: the longest answer body read as an answer (binary search on the body's byte length).
  const padded = (bytes: number) => { const t = harm('0.1', '"pad":"",'); return harm('0.1', '"pad":"' + 'p'.repeat(bytes - Buffer.byteLength(t)) + '",'); };
  const read = async (bytes: number) => outcomeOf(await go(prod, () => ({ raw: padded(bytes) }))) === 'passed';
  let lo = 100, hi = 1 << 20;
  if (!(await read(lo)) || await read(hi)) throw new Error('the response cap is not between ' + lo + ' and ' + hi + ' bytes');
  while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (await read(mid)) lo = mid; else hi = mid; }
  const responseCapBytes = lo;
  // The breaker and the verdict cache, on a frozen clock moved by hand.
  const realNow = Date.now;
  let at = realNow() + 1e9;
  Date.now = () => at;
  try {
    const asked = async (answer: Answer) => (await go(withJevf, per(answer, ok))).requests.some(x => x.url === jevfUrl);
    const fresh = async () => { at += 1e9; if (!(await asked(ok))) throw new Error('the breaker did not close after a long wait'); };
    await fresh();
    // Thresholds as the verdict applies them (the breaker closed): flagged at the threshold, not just under it (reject mode, required mail).
    for (const [config, model] of [[prod, prod.screen!.jev], [withJevf, withJevf.screen!.jevf!]] as const) {
      const flagged = outcomeOf(await go(config, () => ({ score: model.threshold }))), under = outcomeOf(await go(config, () => ({ score: model.threshold - 1e-9 })));
      if (flagged !== 'rejected' || under !== 'passed') throw new Error(model.model + ' is not flagged at its threshold ' + model.threshold);
    }
    let failuresToOpen = 0;
    while (await asked(fail)) if (++failuresToOpen > 50) throw new Error('the breaker never opens');
    const openAfter = async (ms: number) => { await fresh(); for (let k = 0; k < failuresToOpen; k++) await asked(fail); at += ms; return !(await asked(ok)); };
    let open = 1, closed = 864e5;
    if (!(await openAfter(open)) || await openAfter(closed)) throw new Error('the breaker cooldown is not between 1 ms and a day');
    while (closed - open > 1) { const mid = Math.floor((open + closed) / 2); if (await openAfter(mid)) open = mid; else closed = mid; }
    const cooldownMs = closed;
    // TTL: the same mail in the same workspace d ms later is a hit until d reaches it.
    let probe = 0;
    const hitAfter = async (ms: number) => { const s = scenario(ws('ttl', String(probe))), body = JSON.stringify({ ...JSON.parse(BODY), subject: 'ttl ' + probe++ });
      await send(prod, s, body, null, () => ok); at += ms; return !(await send(prod, s, body, null, () => ok)).requests.length; };
    let hit = 1, miss = 30 * 864e5;
    if (!(await hitAfter(hit)) || await hitAfter(miss)) throw new Error('the verdict cache TTL is not between 1 ms and 30 days');
    while (miss - hit > 1) { const mid = Math.floor((hit + miss) / 2); if (await hitAfter(mid)) hit = mid; else miss = mid; }
    const ttlMs = miss;
    // Size: CAP distinct verdicts through screenSnapshot itself, then the newest ones looked up newest first until one misses
    // (a hit does not reorder the cache; the first miss re-inserts and evicts one already counted).
    const CAP = 12_000, runtime = { config: { ...prod, workspaceId: 'ws_cachesize' }, db: {}, storage: {} } as unknown as Runtime, restore = instrument([], []);
    const snap = (i: number) => ({ from: 's@example.com', to: ['r@example.net'], cc: [], bcc: [], subject: 'size ' + i, text: 't', kind: 'transactional', attachments: [], headers: [] }) as unknown as EmailSnapshot;
    let entries = 0;
    try {
      answering = () => ok;
      for (let i = 0; i < CAP; i++) await screenSnapshot(runtime, snap(i), true);
      for (let i = CAP - 1; i >= 0; i--) { const before = fetches; await screenSnapshot(runtime, snap(i), true); if (fetches > before) break; entries++; }
    } finally { restore(); }
    if (entries < 1 || entries >= CAP) throw new Error('the verdict cache size is not under ' + CAP + ': ' + entries);
    return { jevUrl, jevfUrl, withJevf, numbers: {
      primaryDeadlineMs: { jevAlone, jevfFirst, jevFirst }, fallbackDeadlineMs: { jev: jevAfter, jevf: jevfAfter },
      windowConcurrency, failoverConcurrency: { jevAsFallback, jevfAsFallback }, responseCapBytes,
      breaker: { failuresToOpen, cooldownMs }, verdictCache: { ttlMs, entries },
      measuredBy: 'runs of the real code (classifier.ts exports none of these constants): deadlines as passed to AbortSignal.timeout; concurrency the most requests held unanswered at once by a barrier that releases them only once no request has arrived for 50 event-loop turns (a 60,000-byte mail; no clock); responseCapBytes the longest answer body still read (binary search); the breaker\'s failures until JevF is skipped and the shortest wait after which it is probed (binary search, frozen clock); the cache\'s shortest age that misses and how many newest verdicts stay cached after 12,000 distinct ones',
    } };
  } finally { Date.now = realNow; }
}
/** classifier.json's request: the questions and each classifier as configured and as sent, checked on every request made. */
function requestFacts(m: Awaited<ReturnType<typeof measureClassifier>>) {
  const MARK = ',"questions":', first = everyRequest[0]!.body, questionsJson = first.slice(first.lastIndexOf(MARK) + MARK.length, -1), questions = JSON.parse(questionsJson);
  if (JSON.stringify(questions) !== questionsJson) throw new Error('the questions do not re-serialise byte-identically');
  const s = m.withJevf.screen!, configured = { jev: { endpoint: s.jev.endpoint, model: s.jev.model, threshold: s.jev.threshold }, jevf: { endpoint: s.jevf!.endpoint, model: s.jevf!.model, threshold: s.jevf!.threshold } };
  const sent: Record<string, { urls: Set<string>; models: Set<string>; headerNames: Set<string>; requests: number }> = {};
  for (const r of everyRequest) {
    const which = r.url === m.jevfUrl ? 'jevf' : r.url === m.jevUrl ? 'jev' : null, body = JSON.parse(r.body);
    if (!which) throw new Error('a classifier request to ' + r.url);
    if (!r.body.endsWith(MARK + questionsJson + '}') || JSON.stringify(body.questions) !== questionsJson) throw new Error('a request with other questions');
    if (body.model !== configured[which].model) throw new Error('a ' + which + ' request with model ' + body.model);
    if (typeof r.deadlineMs !== 'number') throw new Error('a request without a deadline');
    const t = sent[which] ??= { urls: new Set(), models: new Set(), headerNames: new Set(), requests: 0 };
    t.urls.add(r.url); t.models.add(body.model); t.headerNames.add(JSON.stringify(r.headerEntries.map(([k]) => k))); if (!r.measuring) t.requests++;
  }
  const classifiers = Object.fromEntries((['jev', 'jevf'] as const).map(c => {
    const t = sent[c]!;
    if (t.headerNames.size !== 1 || t.urls.size !== 1) throw new Error(c + ' requests differ in their URL or header names');
    return [c, { configured: configured[c], sent: { url: [...t.urls][0], model: [...t.models][0], headerNames: JSON.parse([...t.headerNames][0]!), requests: t.requests }, thresholdApplied: 'flagged at configured.threshold, not just under it (checked)' }];
  }));
  return { questions, questionsJson, classifiers, checked: 'every classifier request of this generation carries exactly questionsJson and its classifier\'s configured model, at sent.url with sent.headerNames' };
}
async function classifierFile(prod: Config) {
  const table = await responseTable(prod), failover = await failoverTable(), measured = await measureClassifier(prod), facts = requestFacts(measured);
  return stable({
    generated: COMMAND + ' (in api/); do not edit',
    request: {
      method: 'POST', url: 'the classifier endpoint (Jev: JEV_ENDPOINT, default https://api.typesafe.ai/v1/systemone; JevF: JEVF_ENDPOINT)', redirect: 'manual: a 3xx is a failure, never followed',
      headers: { authorization: 'Bearer <key> (TYPESAFE_API_KEY for Jev, JEVF_API_KEY for JevF)', 'content-type': 'application/json' },
      body: 'JSON.stringify({model, state, questions}) in that key order: see vectors-screen*.json requests for exact bytes',
      deadline: 'AbortSignal.timeout over the whole exchange, body read included: 500 ms for Jev, alone or as the fallback; JevF as primary min(500, JEVF_DEADLINE_MS); JevF as the fallback JEVF_DEADLINE_MS',
      responseCap: 'over 32768 body bytes: read stops, the answer is no score (invalid)',
      ...facts,
    },
    score: 'answers.harm.noul: a finite JSON number in [0, 1]; anything else is invalid. The verdict model is the answer\'s model when it matches ^[a-zA-Z0-9._:/-]{1,100}$, else the configured model. Flagged when score >= threshold (Jev 0.70, JevF 0.50 by default); rejected when flagged and (required or JEV_SCREEN_MODE=reject)',
    responses: { configuration: 'policy-prod.json with Jev alone (no JevF key): every failure holds the mail (202, screened=false, no wake)', table,
      logs: 'table[].logs and failover cases[].logs: the CONTENT_* lines TypeScript logged, in order, with their deterministic fields: one CONTENT_SCREEN_CALL per request (warn unless ok) and, for held mail, CONTENT_SCREEN_HELD with the last failure\'s message; table[].call and failover cases[].callRecords: the content_screen_calls row each request still writes, failed ones included, with its outcome (ok, timeout, network, invalid, http_<status>)' },
    failover: {
      rule: 'with a JevF key, a JevF failure fails over to Jev (the same request body but for model) when it is a timeout, a network failure, an invalid answer, or HTTP 401, 402, 403, 429, 451 or >= 500; any other failure (other 3xx and 4xx) holds the mail without asking Jev. Each window fails over on its own.',
      breakerRule: 'one breaker per (primary, endpoint, model) per process: 3 tripping failures in a row (every failover failure but HTTP 451) open it; while open (60 s) windows go straight to Jev; then one probe: success closes it, failure opens it for 60 s more. A non-failover failure counts as a success (resets the count); HTTP 451 leaves the count as it was.',
      concurrency: 'JevF as primary: Jev as the fallback keeps the window concurrency (4 per message); with Jev primary and JevF fallback, at most min(2, JEVF_MAX_CONCURRENCY) failover requests at once per runtime',
      ...failover, configuration: { ...failover.configuration, ...measured.numbers },
    },
    outOfScope: 'batch sends: after 4 unavailable answers in a row (BATCH_SCREEN_CONCURRENCY) the rest of the batch is held without asking (front-door.ts); a single send makes one task, so it never applies',
  });
}

// ----- The content policy, by its inputs ------------------------------------------------------------------------------
function contentPolicyTable(prod: Config) {
  const rows: J[] = [];
  for (const shared of [true, false]) for (const poolTier of shared ? ['standard', 'trusted', 'probation', null] : [null])
    for (const legacyNames of shared ? [false, true] : [false]) for (const probation of [null, 'evaluation', 'growth', 'standing'])
      for (const screen of [undefined, true, false]) for (const simulated of [false, true]) for (const kind of ['transactional'] as const)
        for (const from of ['sender@hosted.example', ...(prod.builtinDomain ? ['sender@' + prod.builtinDomain] : [])]) {
          const p = resolveHostedContentPolicy(prod, { shared, poolTier, legacyNames, from, probation: probation !== null, simulated, kind, screen });
          rows.push({ in: { shared, poolTier, legacyNames, probation, screen: screen ?? 'absent', simulated, from }, out: { hosted: p.hosted, trusted: p.trusted, rules: p.rules, screened: p.screened, required: p.required,
            counted: countedOf(p) } });
        }
  // A built-in sender is one at a subdomain of the built-in domain (isBuiltinHost); the apex rows above are not built-in.
  const sub = prod.builtinDomain && 'sender@acme.' + prod.builtinDomain;
  if (sub && (!isBuiltinHost(prod, sub.split('@')[1]!) || isBuiltinHost(prod, prod.builtinDomain!))) throw new Error('isBuiltinHost does not count the subdomain and not the apex.');
  if (sub) for (const shared of [true, false]) for (const poolTier of shared ? ['trusted', 'probation', null] : [null]) for (const legacyNames of shared ? [false, true] : [false])
    for (const probation of [null, 'evaluation', 'growth', 'standing']) for (const screen of [undefined, true, false]) for (const simulated of [false, true]) {
      const p = resolveHostedContentPolicy(prod, { shared, poolTier, legacyNames, from: sub, probation: probation !== null, simulated, kind: 'transactional', screen });
      rows.push({ in: { shared, poolTier, legacyNames, probation, screen: screen ?? 'absent', simulated, from: sub }, out: { hosted: p.hosted, trusted: p.trusted, rules: p.rules, screened: p.screened, required: p.required, counted: countedOf(p) } });
    }
  return { rule: "resolveHostedContentPolicy (mime.ts:364-370) on the prod vars; probation is the precheck's probation reason not null; counted: a passing verdict sets count_screened (the screen_counted CTE) only for Hosted (shared) mail; every vector run checks its rows against it (rowsMatchPolicy)", rows };
}

// ----- Everything -----------------------------------------------------------------------------------------------------
/** The vectors' part files on disk (under root) that this generation does not write: stale once the parts shrink. Writing
 *  deletes them; --check reports the first as stale. */
export function extraHostedParts(generated: Record<string, string>, root: string) {
  let names: string[] = [];
  try { names = readdirSync(root + DIR); } catch { /* no directory yet */ }
  return names.filter(n => /^vectors-screen(-\d+)?\.json$/.test(n)).map(n => DIR + '/' + n).filter(path => !(path in generated)).sort();
}
const LIMIT = 900_000; // a part's bytes before the next starts (a single vector may exceed it)
export async function hostedFixtureFiles(input: { singleNoKey: string; corpus: Vector[]; owned: (v: Vector) => string | null; settings: J }) {
  const { files, prod } = await statementFiles(input.singleNoKey);
  Object.assign(files, await policyFiles(input.settings));
  const vectors = await vectorFiles(prod, input.corpus, input.owned);
  const head = {
    generated: COMMAND + ' (in api/); do not edit',
    configuration: 'policy-prod.json (Jev alone), a bearer key with permission send; each run its own workspace (the verdict cache is per workspace); the fake database answers the precheck and admission as allowed, refusing only an oversize mail on a shared connection',
    fields: {
      body: 'the exact request body', idempotencyKey: 'the Idempotency-Key every outcome sends (null: none), each outcome in a workspace of its own', owned: 'inside the single-send grammar (vectors.json): excluded null',
      measure: 'screenedBytes: the UTF-8 bytes measureScreen counts (NFKC-folded text, whitespace collapsed); oversize: over limitBytes; linkSignals: always [] for text mail; windows: the classifier requests',
      oversize: 'present for oversize mail: refused before the classifier', requests: 'every classifier request of the pass run in window order: exact bytes (headers: names lower-cased; headersAsSent: [name, value] as TypeScript passed them)', requestsByo: 'the flagged run\'s requests (not required: sender cut at 100, subject at 200)',
      requestsTrusted: 'the trusted-pool runs\' requests (not required, cut as requestsByo; the same in reject and flag mode)',
      oversizeByo: 'oversize mail, bring-your-own, the body with adds (screen: true): passes the precheck and eligibility, refused by the screen before the classifier', oversizeByoUnscreened: 'oversize mail, bring-your-own without screen: true: admitted unscreened (as outcomes.byoUnscreened)',
      cacheKey: 'preimage and its sha256: the verdict digest; the workspace is the sender\'s (front-door.ts scopes the configuration to it)',
      outcomes: 'pass 0.01, reject 0.99, held (network failure), flagged (BYO, screen: true, JEV_SCREEN_MODE=flag, 0.99), rejectLastWindowOnly, probation (evaluation): status, response, sequence (manifest names), rowFlags, screenVerdict, receipt, wake',
      outcomesAdded: 'trustedReject (Hosted trusted pool: shared, pool tier trusted, legacy_names false, us-east-1; 0.99, reject mode), trustedFlagged (the same in JEV_SCREEN_MODE=flag: passed, screened and counted), byoUnscreened (bring-your-own without screen: true, body when it differs: never asked, screened=true, count_screened=false, no screen field)',
      screenedRule: 'TypeScript stores screened = true with a passed verdict, or with no verdict for mail that is not screened (bring-your-own without screen: true); false only when held (front-door.ts:397-408, 456). A high score passes only in flag mode for mail that is not required (bring-your-own with screen: true, Hosted trusted-pool transactional). count_screened = passed and contentPolicy counted.',
      outcomeCacheKey: 'outcomes.<name>.cacheKey on every outcome whose run asked a classifier: workspace, required, sha256 and preimageDiffers. The preimage is the vector\'s cacheKey.preimage parsed as a JSON array with position 0 set to workspace, position 2 to required and each position named in preimageDiffers (a decimal index; {} when none) to its value, then JSON.stringify: exactly the text screenSnapshot hashed (captured from the running code; the generator rebuilds every one and checks it, and sha256 against the stored verdict digest where the run stored one). Position 0 is the workspace and 2 required (false for flagged, trustedReject, trustedFlagged and bring-your-own); the probation run hashes its probation copy and the built-in run its own sender',
      builtinSender: 'a sender at a subdomain of the built-in domain (isBuiltinHost: the host ends in .<NIGHTMAIL_BUILTIN_DOMAIN>, here acme.nightmail.email); the apex itself is not built-in. Its mail is never trusted, always under the probation rules, and its send first runs three pre-queries (manifest recordedNotOwned)',
      outcomesBuiltin: 'outcomes.builtin on ' + BUILTIN_VECTORS.length + ' vectors: the body from sender@acme.<built-in domain> (body), its classifier request bodies (requestBodies) and the outcome at 0.01; the fake database answers its pre-queries as a set-up built-in domain whose recipients are members',
    },
    contentPolicy: contentPolicyTable(prod),
  };
  const parts: J[][] = [[]];
  let size = Buffer.byteLength(JSON.stringify(head, null, 1));
  for (const v of vectors) { const n = Buffer.byteLength(JSON.stringify(v)) + 4; if (size + n > LIMIT && parts.at(-1)!.length) { parts.push([]); size = 0; } parts.at(-1)!.push(v); size += n; }
  parts.forEach((part, i) => { files[DIR + '/vectors-screen' + (parts.length > 1 ? '-' + (i + 1) : '') + '.json'] = compactLines(i === 0 ? head : { generated: head.generated, part: i + 1 }, 'vectors', part); });
  files[DIR + '/classifier.json'] = await classifierFile(prod);
  return { files, counts: { statements: MANIFEST.length, vectors: vectors.length, multiWindow: vectors.filter(v => (v.measure.windows ?? 0) > 1).length, oversize: vectors.filter(v => v.oversize).length, builtin: builtinCount(vectors) } };
}
