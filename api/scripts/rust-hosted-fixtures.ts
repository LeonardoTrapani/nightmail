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
import { execFileSync } from 'node:child_process';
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
import { RISKS, peekHygieneLists, forgetHygieneLists } from '../src/audience/hygiene/lists.js';
import { isBuiltinHost } from '../src/domains/builtin-domain.js';
import { screenSnapshot } from '../src/screening/classifier.js';
import { externalMcpGrant } from '../src/auth/oidc-resource.js';
import { createAgentToken } from '../src/agent/token.js';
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
/** A list, or an object, marked for stableLined to write with one compact element (or key) a line. */
class Lined { constructor(readonly value: J) {} }
const lined = (value: J): J => new Lined(value);
function stableLined(value: J) {
  const marks: string[] = [], one = (x: J) => JSON.stringify(sortKeys(x));
  const written = (v: J) => Array.isArray(v) ? '[\n' + v.map(x => ' ' + one(x)).join(',\n') + '\n]' : '{\n' + Object.keys(v).sort().map(k => ' ' + JSON.stringify(k) + ':' + one(v[k])).join(',\n') + '\n}';
  const marked = (v: J): J => v instanceof Lined ? '\u0000' + (marks.push(written(v.value)) - 1) + '\u0000' : Array.isArray(v) ? v.map(marked) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, marked(x)])) : v;
  return stable(marked(value)).replace(/"\\u0000(\d+)\\u0000"/g, (_, i: string) => marks[Number(i)]!);
}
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
// The claim fence stays off here whatever a stage runs: the Rust server completes and frees a claim without it (no request it
// answers has a key anything else closes), so these are the statements it follows.
const stageEnv = (stage: Stage, extra: Record<string, string> = {}) => ({ ...stageVars(stage), NIGHTMAIL_CLAIM_FENCE: 'off', ...Object.fromEntries(Object.entries(SECRETS).map(([k, v]) => [k, v.value])), ...extra });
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
type Scenario = { workspace: string; kind: 'shared' | 'byo'; poolTier: string | null; legacyNames: boolean; probation: string | null; region?: string; failAdmission?: boolean;
  /** The refusal send_admission answers, in the precheck or only in the admission; the eligibility statement's rows; statements that throw. */
  decision?: { at: 'precheck' | 'admission'; value: J }; ineligible?: { at: 'eligibility' | 'admission'; rows: J[] }; failOn?: string[];
  /** An approval-backed key (the credential's grant_id) or an agent token (token): the grant statement's row, or null for none. */
  grant?: { id: string | null; row: J | null }; token?: string; tokenGone?: boolean; permissions?: string[]; domains?: string[]; used?: number };
const AGENT_TOKEN_ID = 'agt_' + 'f1'.repeat(16), GRANT_KEY = 'fixture_approval';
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
  if (text.includes('FROM nightmail_resource_grants g') && text.includes('FOR SHARE OF g, i, m, u')) return text.includes('FROM agent_tokens WHERE id') ? 'grant-agent-token' : 'grant';
  if (text.includes('grant_id AS key_id') && text.includes('FROM agent_tokens')) return 'credential-agent-token';
  if (text.includes('INSERT INTO account_notices')) return 'limit-notice';
  if (text.includes('INSERT INTO jobs(id,type,workspace_id,payload)') && text.includes('hosted_allowance_read')) return 'limit-operator-card';
  throw new Error('A statement of the Hosted send that rust-hosted-fixtures.ts does not know: ' + text.slice(0, 120));
}
function fakeDb(config: Config, s: Scenario, statements: Statement[]) {
  const record = (name: string, text: string, params: unknown[]) => { statements.push({ name, sql: text, params }); };
  const db = {
    async execute(query: SQL) {
      const q = dialect.sqlToQuery(query), name = nameOf(q.sql);
      record(name, q.sql, q.params);
      if (s.failAdmission && name.startsWith('admission')) throw new Error('fixture: the admission statement fails');
      if (s.failOn?.includes(name)) throw new Error('fixture: the ' + name + ' statement fails');
      const connection = connectionOf(config, s), region = connection.region;
      const decided = (policy: J) => {
        if (s.decision && s.decision.at === (name === 'precheck' ? 'precheck' : 'admission')) return s.decision.value;
        // send_admission refuses an oversize mail on a shared connection after every other rule (501:483-485).
        const item = (policy.mails ?? []).findIndex((m: J) => m.oversize);
        if (item >= 0 && s.kind === 'shared') return { allowed: false, code: 'CONTENT_TOO_LARGE_TO_SCREEN', item, billing: null };
        // The binding as regional_sender builds it (110_platform_sender.sql:29), for a shared and a bring-your-own connection alike.
        return { allowed: true, mails: (policy.mails ?? []).map(() => ({ region, binding: { domain: 'dom_fixture', connection: s.workspace, generation: 1, account: connection.aws_account_id, topic: connection.feedback_topic_arn }, connection })),
          billing: null, assets: [], shared: s.kind === 'shared' };
      };
      const policy = () => JSON.parse(q.params.find((p): p is string => typeof p === 'string' && p.startsWith('{"limits":')) ?? '{}');
      switch (name) {
        case 'credential': case 'credential-key': return { rows: [{ id: KEY_ID, workspace_id: s.workspace, key_id: KEY_ID, permissions: s.permissions ?? PERMISSIONS, domains: s.domains ?? DOMAINS, grant_id: s.grant?.id ?? null, agent_setup: false,
          expires_at: null, revoked_at: null, revoked_via: null, ended: false, max_requests: config.apiRateLimitPerMinute, used: s.used ?? 1 }] };
        case 'grant': case 'grant-agent-token': return { rows: s.grant?.row ? [s.grant.row] : [] };
        case 'credential-agent-token': return { rows: s.tokenGone ? [] : [{ id: AGENT_TOKEN_ID, workspace_id: s.workspace, key_id: 'mcp_' + GRANT_KEY, max_requests: config.apiRateLimitPerMinute, used: s.used ?? 1 }] };
        case 'claim': return { rows: [{ state: null }] };
        case 'precheck': return { rows: [{ s: decided(policy()), probation: s.probation }] };
        case 'admission': case 'admission-counted': return { rows: [{ id: KEY_ID, workspace_id: s.workspace, permissions: PERMISSIONS, domains: DOMAINS, used: 0, max_requests: 0, s: decided(policy()), ineligible: s.ineligible?.at === 'admission' ? s.ineligible.rows : null, max_send_rate: 14 }] };
        case 'eligibility': return { rows: s.ineligible?.at === 'eligibility' ? s.ineligible.rows : [] };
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
type Answer = { score: number } | { status: number; body?: string } | { fail: 'network' | 'timeout' | 'body-timeout' } | { raw: string } | { bytes: Buffer };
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
  if ('bytes' in answer) return new Response(new Uint8Array(answer.bytes), { status: 200, headers: { 'content-type': 'application/json' } });
  if ('status' in answer) return new Response(answer.body ?? null, { status: answer.status });
  return Response.json({ answers: { harm: { noul: answer.score } } });
}

// ----- Driving the real app --------------------------------------------------------------------------------------------
const TOKEN = 'nm_' + 'a1'.repeat(32), PATH = '/v1/emails/send';
// logs: the CONTENT_* lines TypeScript logged (deterministic fields only); hashed: every text sha256'd through crypto.subtle (the
// verdict cache key among them).
type Run = { status: number; body: string; statements: Statement[]; requests: Request[]; timing: string | null; logs: J[]; hashed: string[];
  /** Every JSON log line; the response's headers; how many statements had run when app.fetch answered. */
  lines: J[]; headers: Record<string, string>; statementsAtResponse: number };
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
  const logs: J[] = [], hashed: string[] = [], lines: J[] = [];
  const restore = instrument(logs, hashed, lines);
  try {
    const headers: Record<string, string> = { authorization: 'Bearer ' + (scenario.token ?? TOKEN), 'content-type': 'application/json', ...(key === null ? {} : { 'idempotency-key': key }) };
    const response = await app.fetch(new Request(config.publicUrl + PATH, { method: 'POST', headers, body }), runtime);
    const statementsAtResponse = statements.length;
    return { status: response.status, body: await response.text(), statements, requests: [...seen], timing: response.headers.get('server-timing'), logs, hashed, lines, headers: Object.fromEntries(response.headers), statementsAtResponse };
  } finally { restore(); }
}
/** Swaps in the fake classifier and records the run's deadlines, CONTENT_* log lines and sha256 inputs; returns the undo. */
function instrument(logs: J[], hashed: string[], lines: J[] = []) {
  const previous = globalThis.fetch, timeout = AbortSignal.timeout, subtle = crypto.subtle, digestOf = subtle.digest, consoles = { info: console.info, warn: console.warn, error: console.error };
  globalThis.fetch = fakeFetch as typeof fetch;
  AbortSignal.timeout = (ms: number) => { lastDeadline = ms; return timeout.call(AbortSignal, ms); };
  (subtle as J).digest = function (algorithm: J, data: J) { hashed.push(new TextDecoder().decode(data)); return digestOf.call(subtle, algorithm, data); };
  for (const level of ['info', 'warn', 'error'] as const) console[level] = (line: unknown) => {
    try { const v = JSON.parse(String(line)); lines.push(v); if (typeof v.code === 'string' && v.code.startsWith('CONTENT_')) logs.push(Object.fromEntries(LOG_KEYS.filter(k => k in v).map(k => [k, v[k]]))); } catch { /* not a JSON line */ }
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
// The daily-limit refusal's two statements (LIMIT_STATEMENTS). c.limit: hostedSendCaps.firstWeek and c.account: the headroom percent, as text.
PLACES['limit-notice'] = c => [
  { carries: "the notice id: 'ant_' and 32 lower-case hex digits (a random UUID without hyphens)", from: 'random, per statement (core/http.ts id)', check: v => typeof v === 'string' && /^ant_[0-9a-f]{32}$/.test(v) },
  { carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }, { carries: 'kind', from: 'constant: limit_reached', check: is('limit_reached') },
  { carries: "dedupe_key: 'limit:<workspace id>:<YYYY-MM-DD>', the server clock's UTC date", from: 'credential result: workspace_id, and the server clock', check: v => typeof v === 'string' && v.startsWith('limit:' + c.workspace + ':') && /^\d{4}-\d\d-\d\d$/.test(v.slice(('limit:' + c.workspace + ':').length)) },
  { carries: 'data: {}', from: 'constant: {}', check: is('{}') }, { carries: 'workspace id again (the condition: graded, a daily limit, not exempt, not paused)', from: 'credential result: workspace_id', check: is(c.workspace) },
  { carries: 'workspace id again (no such notice in 24 hours)', from: 'credential result: workspace_id', check: is(c.workspace) }, { carries: 'kind again', from: 'constant: limit_reached', check: is('limit_reached') }];
PLACES['limit-operator-card'] = c => {
  const key = { carries: "the job id's prefix; the statement appends the workspace id, ':' and the UTC date (YYYYMMDD) of the database's now()", from: 'constant: operator-alert:daily_limit:', check: is('operator-alert:daily_limit:') };
  const ago = (value: string) => ({ carries: 'an interval taken off the database\'s now() for the date in the job id', from: 'constant: ' + value, check: is(value) });
  return [key, ago('0'), { carries: 'the job type', from: 'constant: operator.alert', check: is('operator.alert') }, { carries: 'the card kind', from: 'constant: daily_limit', check: is('daily_limit') },
    { carries: 'hosted_allowance_read wid: workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }, { carries: 'hosted_allowance_read incoming: always 1, not the request\'s recipients', from: 'constant 1', check: is(1) }, { carries: 'hosted_allowance_read marketing', from: 'constant 0', check: is(0) },
    { carries: 'hosted_allowance_read first_week: hostedSendCaps.firstWeek, the policy\'s caps.firstWeek', from: 'configuration: the code constant EVALUATION.limit (src/standing-model.ts)', check: is(c.limit) },
    { carries: 'hosted_allowance_read headroom: dispatch.dailyHeadroomPercent, the policy\'s headroom', from: 'configuration: DISPATCH_DAILY_HEADROOM_PERCENT', check: v => String(v) === c.account },
    { carries: 'workspace id again', from: 'credential result: workspace_id', check: is(c.workspace) }, key, ago('0'), key, ago('1 day')];
};
const LIMIT_STATEMENTS: Record<string, string> = {
  'limit-notice': 'limitReached (auth/notices.ts): a SEND_LIMIT_REACHED refusal of the day window, MULTI_TENANT only; awaited, best effort',
  'limit-operator-card': 'dailyLimitAlert (operator/alerts.ts): the same refusal, only with OPERATOR_SLACK_WEBHOOK_URL (and MULTI_TENANT); awaited after limit-notice, best effort',
};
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
// The approval behind a credential: externalMcpGrant's statement on a send. c.key: the configuration's issuer; c.hash: the allowed
// subjects as JSON; c.limit: the multi-tenant flag, 1 or 0.
const grantTail = (c: Context): Place[] => [
  { carries: "the approval: 'mcp_' and the grant key", from: 'credential result: grant_id (an API key), or the agent token: grant', check: is('mcp_' + GRANT_KEY) }, { carries: 'the account issuer', from: 'configuration: ACCOUNT_ISSUER', check: is(c.key) },
  { carries: 'multi-tenant (a boolean)', from: 'configuration: MULTI_TENANT', check: is(c.limit === 1) }, { carries: 'the allowed subjects: a JSON array of strings ([] on Hosted)', from: 'configuration: AUTH_ALLOWED_SUBJECTS', check: is(c.hash) }];
PLACES.grant = c => [{ carries: 'workspace id', from: 'credential result: workspace_id', check: is(c.workspace) }, ...grantTail(c)];
PLACES['grant-agent-token'] = c => [{ carries: 'the agent token id', from: 'the agent token: id', check: is(AGENT_TOKEN_ID) }, { ...grantTail(c)[0]!, from: 'the agent token: grant' }, { ...grantTail(c)[0]!, from: 'the agent token: grant' }, ...grantTail(c).slice(1)];
PLACES['credential-agent-token'] = () => [{ carries: 'max_requests: the minute budget', from: 'configuration API_RATE_LIMIT_PER_MINUTE', check: v => typeof v === 'number' }, { carries: 'the agent token id', from: 'the agent token: id', check: is(AGENT_TOKEN_ID) }, { carries: 'workspace id', from: 'grant-agent-token result: workspace_id', check: v => typeof v === 'string' && v.startsWith('ws_') },
  { carries: 'the approval', from: 'the agent token: grant', check: is('mcp_' + GRANT_KEY) }, { carries: 'when the token expires, ISO 8601 with milliseconds', from: 'the agent token: exp', check: v => typeof v === 'string' && /Z$/.test(v) }, { carries: 'the token permissions as JSON', from: 'the agent token: permissions', check: json(v => Array.isArray(v)) }, { carries: 'the token sender domains as JSON', from: 'the agent token: domains', check: json(v => Array.isArray(v)) },
  { carries: 'last_used_at: the server clock as ISO 8601 with milliseconds', from: 'server clock', check: v => typeof v === 'string' && /Z$/.test(v) }];
const GRANT_STATEMENTS: Record<string, string> = {
  grant: "externalMcpGrant (auth/oidc-resource.ts) with use lasting and the workspace as a string: an API key whose credential row has a grant_id (bearerActor, auth/keys.ts), after the credential statement charged the minute budget and before the body is read, so before the claim; final WHERE active",
  'grant-agent-token': 'externalMcpGrant with use request and the agent-token form of the workspace: an agent token (nm_agent_...), before its credential statement; final WHERE expires_at > clock_timestamp()',
  'credential-agent-token': "an agent token's credential and minute budget, after grant-agent-token",
};
async function grantRuns(stage: Stage) {
  const config = loadConfig(stageEnv(stage)), texts = new Map<string, Statement>(), runs: Record<string, J> = {}, params: Record<string, Statement[]> = {};
  let n = 0;
  const row = (workspace: string, role: string, permissions: string[]) => ({ workspace_id: workspace, role, permissions, user_id: 'user_fixture' });
  const record = async (label: string, key: boolean, more: (workspace: string) => Partial<Scenario>, body = BODY) => {
    const workspace = ws(stage, 'grant', String(n++)), s = scenario(workspace, more(workspace)), run = await send(config, s, body, key ? 'hosted-grant-key' : null, score(0.01)), grantRow = s.grant?.row ?? null;
    for (const st of run.statements) if (GRANT_STATEMENTS[st.name]) {
      const before = texts.get(st.name), places = PLACES[st.name]!({ workspace, key: config.accountIssuer ?? null, hash: JSON.stringify(config.allowedSubjects), account: '', region: '', limit: config.multiTenant ? 1 : 0 });
      if (before && before.sql !== st.sql) throw new Error(st.name + ' has two texts.');
      if (places.length !== st.params.length) throw new Error(st.name + ' has ' + st.params.length + ' parameters, described ' + places.length + ': ' + JSON.stringify(st.params));
      places.forEach((x, i) => { if (!x.check!(st.params[i])) throw new Error(st.name + ' $' + (i + 1) + ' is not ' + x.carries + ': ' + JSON.stringify(st.params[i])); });
      texts.set(st.name, st);
    }
    const clean = (v: J) => JSON.parse(JSON.stringify(v).replaceAll(workspace, '<workspace>'));
    params[label] = run.statements; const request = run.lines.find(l => l.event === 'request');
    runs[label] = { key, grantRow: clean(grantRow), status: run.status, response: placeheld(run.body, (rowsOf(run) ?? []).map(r => r.id as string)), headers: statusHeaders(run), sequence: sequence(run), ...(body === BODY ? {} : { body }), ...(s.permissions ? { keyPermissions: s.permissions } : {}), ...(s.domains ? { keyDomains: s.domains } : {}), ...(request && run.status >= 400 ? { requestLog: { ...requestLine(run), principal: request.principal } } : {}) };
    return { run, workspace };
  };
  const all = ['read', 'send', 'manage'], approval = (role: string, permissions: string[], more: Partial<Scenario> = {}) => (workspace: string) => ({ grant: { id: GRANT_KEY, row: row(workspace, role, permissions) }, ...more });
  const none = (more: Partial<Scenario> = {}) => () => ({ grant: { id: GRANT_KEY, row: null }, ...more });
  for (const key of [false, true]) {
    const k = key ? ', key' : ', no key';
    await record('owner' + k, key, approval('owner', all)); await record('admin' + k, key, approval('admin', all)); await record('member' + k, key, approval('member', all));
    await record('no row' + k, key, none());
  }
  await record('owner, approval with manage only, key', true, approval('owner', ['manage'])); await record('owner, approval without manage, key', true, approval('owner', ['read', 'send'])); await record('owner, approval with no permissions, key', true, approval('owner', []));
  await record('member, approval with manage only (nothing left after the role), key', true, approval('member', ['manage'])); await record('a row for another workspace, key', true, () => ({ grant: { id: GRANT_KEY, row: row('ws_' + '0'.repeat(32), 'owner', all) } }));
  await record('owner, the key without send, key', true, approval('owner', all, { permissions: ['read'] })); await record('owner, the key with sender domains, key', true, approval('owner', all, { domains: ['hosted.example'] })); await record('owner, the key with manage, key', true, approval('owner', all, { permissions: ['read', 'send', 'manage'] }));
  await record('no row, an invalid body, key', true, none(), '{'); await record('no row, over the minute budget, key', true, none({ used: config.apiRateLimitPerMinute + 1 })); await record('no row, a duplicate whose key is held (uncharged), key', true, none({ used: null as unknown as number }));
  await record('the grant statement fails, key', true, approval('owner', all, { failOn: ['grant'] })); await record('owner, reject, key', true, approval('owner', all, { decision: { at: 'precheck', value: dayLimit() } }));
  const ordinary = await record('an ordinary key, key', true, () => ({}));
  const token = (permissions: string[], domains: string[] = []) => createAgentToken(config, { id: AGENT_TOKEN_ID, grant: 'mcp_' + GRANT_KEY, permissions: permissions as ('read' | 'send' | 'manage')[], domains, expiresAt: '2099-01-01T00:00:00.000Z' });
  const sendToken = await token(['send']), readToken = await token(['read']), manageToken = await token(['manage']), agent = (value: string, role: string, permissions: string[] | null) => (workspace: string) => ({ token: value, grant: { id: null, row: permissions && row(workspace, role, permissions) } });
  await record('agent token, owner, no key', false, agent(sendToken, 'owner', all)); await record('agent token, owner, key', true, agent(sendToken, 'owner', all)); await record('agent token, member, key', true, agent(sendToken, 'member', all)); await record('agent token, no row, key', true, agent(sendToken, 'owner', null));
  await record('agent token without send, owner, key', true, agent(readToken, 'owner', all)); await record('agent token with manage, the approval without it, key', true, agent(manageToken, 'member', all)); await record('agent token over the minute budget, key', true, w2 => ({ ...agent(sendToken, 'owner', all)(w2), used: config.apiRateLimitPerMinute + 1 }));
  for (const key of [false, true]) await record('agent token, its credential row gone (revoked or expired), ' + (key ? 'key' : 'no key'), key, w2 => ({ ...agent(sendToken, 'owner', all)(w2), tokenGone: true }));
  // What later statements carry, with the run's own values held: the same as an ordinary key's but for the agent token's actor.
  const later = (label: string, workspace: string) => {
    const digest = /"digest":"[0-9a-f]{64}"/g, at = params[label]!.findIndex(s => s.name === 'claim');
    return params[label]!.slice(at).filter(s => s.params.length && !s.name.startsWith('screen-calls')).map(s => ({ name: s.name, params: s.params.map(v => typeof v !== 'string' ? v : v.startsWith('{"limits":') ? '<the policy, as ' + s.name + ' of any run>' : v.replaceAll(workspace, '<workspace>').replace(/email_[0-9a-f]{32}/g, 'email_<ID>').replace(digest, '"digest":"<digest>"')) }));
  };
  const places: Record<string, string> = {}; Object.keys(runs).forEach((label, i) => { places[label] = ws(stage, 'grant', String(i)); });
  const of = (label: string) => later(label, places[label]!), base = of('an ordinary key, key'), differ = (label: string) => of(label).flatMap((s, i) => s.params.flatMap((v, j) => JSON.stringify(v) === JSON.stringify(base[i]?.params[j]) ? [] : [{ statement: s.name, n: j + 1, ordinary: base[i]?.params[j], here: v }]));
  if (ordinary.workspace !== places['an ordinary key, key']) throw new Error('the grant runs are not numbered as recorded.');
  if (differ('owner, key').length || differ('admin, key').length) throw new Error('an approval-backed key sends other parameters than an ordinary key: ' + JSON.stringify(differ('owner, key')));
  return { texts, runs, later: { ordinary: base, differences: Object.fromEntries(['owner, key', 'admin, key', 'owner, the key with sender domains, key', 'owner, the key with manage, key', 'agent token, owner, key'].map(label => [label, differ(label)])) } };
}
/** rolePermissions through externalMcpGrant itself: what an approval's permissions come to for each role. */
async function rolePermissionsTable(config: Config) {
  const out: J[] = [], all = ['read', 'send', 'manage'];
  for (const role of ['owner', 'admin', 'member']) for (let mask = 0; mask < 8; mask++) {
    const permissions = all.filter((_, i) => mask & (1 << i)), runtime = { config, db: { execute: async () => ({ rows: [{ workspace_id: 'ws_1', role, permissions, user_id: 'user_fixture' }] }) } } as unknown as Runtime, actor = await externalMcpGrant(runtime, 'mcp_' + GRANT_KEY, 'ws_1', undefined, 'lasting');
    out.push({ role, approval: permissions, acts: actor && actor.permissions, receivingConsent: actor && actor.receivingConsent, apiKeyWorks: !!actor?.permissions.includes('manage') });
  }
  return out;
}
const HOOK = 'https://hooks.slack.com/made-up-fixture-webhook';
/** A daily limit as hosted_allowance answers it (400_new_sender_start.sql hosted_allowance_read's keys): 500 recipients, all used. */
const allowance = (more: J = {}) => ({ cap: 500, marketingCap: 450, marketingDayCap: 450, used: 500, resetAt: '2026-11-30T10:00:00+00:00', nextChangeAt: '2026-11-30T10:00:00+00:00', marketingHourCap: 125, marketingHourUsed: 0, marketingHourResetAt: '2026-11-29T16:00:00+00:00',
  pauseReason: null, pendingCapOverride: null, exemptHostedQuotas: false, nextCap: null, nextCapAt: null, marketingHeld: false, marketingHoldReason: null, step: 'ok', ...more });
const dayLimit = (more: J = {}, incoming = 1) => ({ allowed: false, code: 'SEND_LIMIT_REACHED', window: 'day', reserved: false, allowance: allowance(more), incoming, marketing: 0, billing: null });
const statusHeaders = (run: Run) => Object.fromEntries(Object.entries(run.headers).filter(([k]) => ['content-type', 'retry-after', 'allow'].includes(k) || k.endsWith('-required-permission')));
const requestLine = (run: Run) => { const found = run.lines.filter(l => l.event === 'request'); if (found.length !== 1) throw new Error(found.length + ' request log lines.'); return { level: found[0].level, code: found[0].code ?? null, status: found[0].status }; };
/** The daily-limit refusal: what it answers and the statements its two side effects run, before the response is written. */
async function limitSideEffects(stage: Stage) {
  const texts = new Map<string, Statement>(), runs: Record<string, J> = {};
  let webhookSeen = false, n = 0;
  const record = async (label: string, webhook: boolean, key: boolean, more: Partial<Scenario> = {}, value: J = dayLimit(), body = BODY) => {
    const config = loadConfig(stageEnv(stage, webhook ? { OPERATOR_SLACK_WEBHOOK_URL: HOOK } : {}));
    if ((config.operatorSlackWebhookUrl === HOOK) !== webhook) throw new Error('the webhook setting did not take.');
    const s = scenario(ws(stage, 'limit', String(n++)), { decision: { at: 'precheck', value }, ...more }), run = await send(config, s, body, key ? 'hosted-limit-' + n : null, score(0.01));
    for (let turn = 0; turn < 50; turn++) await new Promise<void>(resolve => setImmediate(resolve));
    if (run.statementsAtResponse !== run.statements.length) throw new Error(label + ': a statement ran after the response.');
    for (const st of run.statements) if (LIMIT_STATEMENTS[st.name]) {
      if (st.params.some(v => String(v).includes('hooks.slack') || String(v).includes('made-up-fixture')) || st.sql.includes('hooks.slack')) webhookSeen = true;
      const before = texts.get(st.name), places = PLACES[st.name]!({ workspace: s.workspace, key: null, hash: '', account: String(config.dispatch.dailyHeadroomPercent), region: '', limit: config.hostedSendCaps.firstWeek });
      if (before && before.sql !== st.sql) throw new Error(st.name + ' has two texts.');
      if (places.length !== st.params.length) throw new Error(st.name + ' has ' + st.params.length + ' parameters, described ' + places.length + '.');
      places.forEach((x, i) => { if (!x.check!(st.params[i])) throw new Error(st.name + ' $' + (i + 1) + ' is not ' + x.carries + ': ' + JSON.stringify(st.params[i])); });
      texts.set(st.name, st);
    }
    runs[label] = { webhook, key, decision: value, body, status: run.status, response: placeheld(run.body, []), headers: statusHeaders(run), sequence: sequence(run), logs: run.lines.filter(l => ['NOTICE_NOT_QUEUED', 'OPERATOR_ALERT_NOT_QUEUED'].includes(l.code)).map(l => ({ level: l.level, code: l.code, kind: l.kind })),
      requestLog: requestLine(run), ...(more.failOn ? { failing: more.failOn } : {}) };
  };
  for (const webhook of [false, true]) for (const key of [false, true]) await record((webhook ? 'webhook' : 'no webhook') + ', ' + (key ? 'key' : 'no key'), webhook, key);
  await record('webhook, key, limit-notice fails', true, true, { failOn: ['limit-notice'] });
  await record('webhook, key, limit-operator-card fails', true, true, { failOn: ['limit-operator-card'] });
  await record('webhook, key, both fail', true, true, { failOn: ['limit-notice', 'limit-operator-card'] });
  await record('no webhook, no key, limit-notice fails', false, false, { failOn: ['limit-notice'] });
  await record('webhook, no key, nothing expires (resetAt null)', true, false, {}, dayLimit({ resetAt: null }));
  await record('webhook, key, more recipients than the limit', true, true, {}, dayLimit({ cap: 1, used: 0, marketingCap: 1, resetAt: null }, 2), JSON.stringify({ ...JSON.parse(BODY), to: ['a@example.net', 'b@example.net'] }));
  if (webhookSeen) throw new Error('the webhook URL reached a statement.');
  const same = (a: string, b: string) => JSON.stringify([runs[a].status, runs[a].response, runs[a].headers]) === JSON.stringify([runs[b].status, runs[b].response, runs[b].headers]);
  for (const label of ['no webhook, no key', 'no webhook, key', 'webhook, no key', 'webhook, key, limit-notice fails', 'webhook, key, limit-operator-card fails', 'webhook, key, both fail']) if (!same(label, 'webhook, key')) throw new Error(label + ' answers differently from webhook, key.');
  return { texts, runs };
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
  const limits = await limitSideEffects('prod'), limitsDev = await limitSideEffects('dev');
  const sideEffects = Object.entries(LIMIT_STATEMENTS).map(([name, when]) => {
    const st = limits.texts.get(name)!, places = PLACES[name]!({ workspace: '', key: null, hash: '', account: '', region: '', limit: 0 });
    if (limitsDev.texts.get(name)?.sql !== st.sql) throw new Error(name + ' differs between the prod and dev vars.');
    const placeholders = places.map((x, i) => ({ n: i + 1, cast: castOf(st.sql, i + 1), carries: x.carries, from: x.from }));
    files[DIR + '/statements/' + name + '.sql'] = ['-- Generated by \'' + COMMAND + "' (in api/) from TypeScript's daily-limit refusal on the production vars; do not edit.",
      '-- ' + name + ' (a side effect): ' + when + '. Transaction: none (autocommit), before the response is written.',
      ...placeholders.map(x => '-- $' + x.n + ' ' + (x.cast ? '::' + x.cast : '(no cast: sent as text)') + ': ' + x.carries + ' (from ' + x.from + ')'), st.sql].join('\n') + '\n';
    return { name, when, file: 'statements/' + name + '.sql', placeholders };
  });
  measuring = true; // checked, not counted in classifier.json's request.classifiers.*.sent.requests
  const grants = await grantRuns('prod'), grantsDev = await grantRuns('dev');
  measuring = false;
  const grantEntries = Object.entries(GRANT_STATEMENTS).map(([name, when]) => {
    const st = grants.texts.get(name)!, places = PLACES[name]!({ workspace: '', key: null, hash: '', account: '', region: '', limit: 0 });
    if (grantsDev.texts.get(name)?.sql !== st.sql) throw new Error(name + ' differs between the prod and dev vars.');
    const placeholders = places.map((x, i) => ({ n: i + 1, cast: castOf(st.sql, i + 1), carries: x.carries, from: x.from })), returns = /SELECT ([a-z_]+(?:, [a-z_]+)*) FROM locked/.exec(st.sql)?.[1]?.split(', ');
    if (name !== 'credential-agent-token' && !returns) throw new Error(name + ': the returned columns are not readable.');
    files[DIR + '/statements/' + name + '.sql'] = ['-- Generated by \'' + COMMAND + "' (in api/) from TypeScript's Hosted send by an approval-backed credential on the production vars; do not edit.",
      '-- ' + name + ': ' + when + '. Transaction: none (autocommit).', ...(returns ? ['-- returns: ' + returns.join(', ') + ' (at most one row)'] : []),
      ...placeholders.map(x => '-- $' + x.n + ' ' + (x.cast ? '::' + x.cast : '(no cast: sent as text)') + ': ' + x.carries + ' (from ' + x.from + ')'), st.sql].join('\n') + '\n';
    return { name, when, file: 'statements/' + name + '.sql', ...(returns ? { returns } : {}), placeholders };
  });
  files[DIR + '/manifest.json'] = stableLined({
    recordedGrant: {
      note: "an API key made by an MCP approval has a grant_id (the credential statement's mail_grant_objects join); bearerActor then runs grant, with the key id 'mcp_' + grant_id, and answers 401 AUTH_INVALID unless a row comes back for the key's workspace whose permissions, cut to the role's, include manage (so a member's approval never does). Such a key is never remembered for the one-statement path",
      order: 'API key: credential (the minute budget is charged there, and stays charged when the grant refuses), grant, then the body, the claim and the rest; a refusal makes no claim and releases none. Agent token: grant-agent-token, then credential-agent-token (so a refusal by the grant charges nothing)',
      actor: "the actor is the key's own: keyId the key id, permissions and domains the key's (not the approval's), credential 'apiKey', plus grantId (without 'mcp_'), receivingConsent and userId, which no later statement of a send carries; an agent token's actor has keyId 'mcp_' + the grant key, credential 'agentToken' and the token's permissions and domains (later.differences, checked)",
      prodDev: 'identical statement texts with the prod and dev vars (checked); the issuer parameter differs', statements: lined(grantEntries), runs: lined(grants.runs), later: { ordinary: lined(grants.later.ordinary), differences: lined(grants.later.differences) }, rolePermissions: lined(await rolePermissionsTable(prod.config)),
    },
    recordedSideEffects: {
      note: 'a SEND_LIMIT_REACHED refusal of the day window (admission.ts admitted sets limitReachedFor; the hour window, marketing only, does not) runs these in app.onError (app.ts:490-493), awaited one after the other before the response is written, on the Worker and on Node alike; with a key the claim is released first',
      before: 'checked: every statement of every run below had run when app.fetch answered, and none followed',
      failure: 'a statement that fails is swallowed: the same 429 is answered, the other one still runs, and one warn line is logged (logs: NOTICE_NOT_QUEUED, OPERATOR_ALERT_NOT_QUEUED)',
      webhook: 'OPERATOR_SLACK_WEBHOOK_URL only decides whether limit-operator-card runs: neither it nor anything derived from it is in a statement or a parameter (checked)',
      prodDev: 'identical statement texts with the prod and dev vars (checked)', statements: lined(sideEffects), runs: lined(limits.runs),
    },
    recordedNotOwned: { note: "a built-in sender's pre-queries, in this order before the claim (front-door.ts:572-575; recorded run 'builtin sender, key'); prod vars only (the dev vars set no built-in domain)", statements: lined(notOwned) },
    generated: COMMAND + ' (in api/); do not edit',
    configuration: 'the vars of api/wrangler.prod.jsonc with made-up secrets (policy-prod.json), Jev as the only classifier, a bearer API key with permission send and no sender domains, one text-only transactional send; the statement texts are the same with the dev vars (checked)',
    statements: lined(entries),
    transactions: { admit: ['BEGIN', 'admission | admission-counted', 'claim-complete', 'COMMIT'], 'screen-calls': ['BEGIN', 'screen-calls-settings', 'screen-calls-insert', 'COMMIT'] },
    recorded: lined(prod.runs),
    singleSendTail: { admission: "equal to statement-nokey.sql's text after renumbering", 'admission-counted': 'the same plus the screen_counted CTE (INSERT INTO hosted_screen_hourly), same parameters' },
    prodDev: 'identical statement texts; only parameter values differ (the policy JSON, the platform account in the wake)',
    notRecorded: [
      'the jobs the SEND_LIMIT_REACHED side effects queue (account.notify, operator.alert) when they run; the side effects themselves are in recordedSideEffects',
      'a built-in sender\'s pre-queries before the claim (front-door.ts:572-575) are recorded but not owned (recordedNotOwned); not recorded: their refusals (OWN_DOMAIN_VERIFIED, BUILTIN_DOMAIN_RECIPIENT, BUILTIN_DOMAIN_UNSUPPORTED) and awaitBuiltinSetup\'s polling while the domain is set up',
      'the billing recharge job (jobs row billing.recharge:<wid>) that billing_gate writes inside send_admission, in the precheck and the admission, when an auto-recharge account is below its threshold (593_billing_rate_single_source.sql:33-36); the fake database answers send_admission itself',
      'an existing claim: claim returning a non-null state replays the stored result or answers 409 (IDEMPOTENCY_IN_PROGRESS, IDEMPOTENCY_CONFLICT, IDEMPOTENCY_OUTCOME_UNKNOWN; idempotency.ts replay); the fake claim is always new',
      'the decisions send_admission reaches by itself: the fake database answers the refusals it is told to (refusals.json has each one, and the ineligible recipient)',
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
    files[DIR + '/policy-' + stage + '.json'] = stableLined({
      generated: COMMAND + ' (in api/); do not edit', vars: STAGES[stage],
      policy: lined(policy), sources: lined(sources), note: "sources: for each key, the settings policy.json's settings name for it that this vars file sets (with their values), the secrets among them and the ones it leaves unset",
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
    noteBodies(r.name, run, () => 'jev');
    const v = rowsOf(run)?.[0]?.snapshot.screenVerdict ?? null;
    out.push({ name: r.name, answer: r.answer, outcome: outcomeOf(run), verdict: v && { spam: v.spam, model: v.model }, status: run.status, response: placeheld(run.body, (rowsOf(run) ?? []).map(x => x.id)),
      call: callsOf(run), sequence: sequence(run), logs: run.logs });
  }
  return out;
}
// The classifier request body of every responses.table, failover.cases and failover.breaker run, by classifier; its length is the
// call record's request_bytes, request by request.
const tableBodies: Record<'jev' | 'jevf', Set<string>> = { jev: new Set(), jevf: new Set() };
function noteBodies(label: string, run: Run, who: (r: Request) => 'jev' | 'jevf') {
  const calls = callsOf(run);
  run.requests.forEach((r, i) => { tableBodies[who(r)].add(r.body); if (calls[i]?.request_bytes !== Buffer.byteLength(r.body)) throw new Error(label + ': request_bytes ' + calls[i]?.request_bytes + ' is not the request body\'s length.'); });
}
function requestBody() {
  const one = (which: 'jev' | 'jevf') => { const [body, ...rest] = [...tableBodies[which]]; if (body === undefined || rest.length) throw new Error('the table runs sent ' + (rest.length + 1) + ' ' + which + ' bodies.'); return { body, bytes: Buffer.byteLength(body) }; };
  return { send: BODY, classifier: { jev: one('jev'), jevf: one('jevf') }, checked: 'every responses.table, failover.cases and failover.breaker run (the resets between them included) sends this body with an Idempotency-Key of its own, and each classifier request it makes is exactly classifier.jev.body or classifier.jevf.body, whose bytes is the call record\'s request_bytes' };
}
const PRIMARY_FAILS: { name: string; answer: Answer }[] = [
  { name: 'timeout', answer: { fail: 'timeout' } }, { name: 'body timeout', answer: { fail: 'body-timeout' } }, { name: 'network', answer: { fail: 'network' } },
  { name: 'invalid score', answer: { raw: harm('2') } }, { name: 'not JSON', answer: { raw: 'ok' } },
  ...[302, 400, 401, 402, 403, 404, 413, 422, 429, 451, 500, 503].map(status => ({ name: 'HTTP ' + status, answer: { status, body: 'upstream' } as Answer })),
];
async function failoverTable() {
  // With a JevF key: JevF first (JEV_SCREEN_PRIMARY's default), Jev as its fallback.
  const config = loadConfig(stageEnv('prod', { JEVF_API_KEY: 'fixture-jevf-key' }));
  const jevf = config.screen!.jevf!.endpoint, who = (r: Request) => r.url === jevf ? 'jevf' as const : 'jev' as const;
  let n = 0;
  const run = async (primary: Answer, backup: Answer = { raw: harm('0.01') }) => {
    const r = await send(config, scenario(ws('failover', String(n++))), BODY, 'hosted-failover-' + n, request => who(request) === 'jevf' ? primary : backup);
    noteBodies('failover', r, who);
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
  // The windows of text mail without link signals: the longest text in one request, and how much of it the next one repeats.
  const letters = (bytes: number) => Array.from({ length: Math.ceil(bytes / 5) }, (_, i) => i.toString(36).padStart(5, 'z')).join('').slice(0, bytes); // no two stretches alike, so a window's place in it is certain
  const windowsOf = async (text: string) => (await go(prod, () => ok, JSON.stringify({ ...JSON.parse(BODY), text }))).requests.map(r => JSON.parse(r.body).state.email.body as string);
  let fits = 1000, splits = 60_000;
  if ((await windowsOf(letters(fits))).length !== 1 || (await windowsOf(letters(splits))).length < 2) throw new Error('the window is not between ' + fits + ' and ' + splits + ' bytes');
  while (splits - fits > 1) { const mid = (fits + splits) >> 1; if ((await windowsOf(letters(mid))).length === 1) fits = mid; else splits = mid; }
  const windowBytes = fits, long3 = letters(Math.floor(windowBytes * 3.5)), parts = await windowsOf(long3);
  const places = parts.map(x => { const i = long3.indexOf(x); if (i < 0 || long3.indexOf(x, i + 1) >= 0) throw new Error('a window is not one place of the text'); return i; });
  const overlapBytes = one('the overlap', places.slice(1).map((x, i) => places[i]! + parts[i]!.length - x));
  if (places[0] !== 0 || parts.slice(0, -1).some(x => Buffer.byteLength(x) !== windowBytes) || places.at(-1)! + parts.at(-1)!.length !== long3.length || parts.length < 4) throw new Error('the windows do not cover the text');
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
      windowBytes, overlapBytes, measuredByWindows: 'windowBytes: the longest text (ASCII, text-only mail, so no link signals) sent as one request (binary search); overlapBytes: how many bytes of each window of a text 3.5 windows long the next one repeats, found by place in a text no two stretches of which are alike; every window but the last is exactly windowBytes and together they cover the text. Multi-byte text may make a window a few bytes shorter (a window ends, and the next begins, on a character)',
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
// ----- 5. How TypeScript reads an answer (classifier.json responses.parse) ------------------------------------------------
// Each body is the HTTP 200 answer of a real run (Jev alone). A body is text (its UTF-8 bytes), bytes, or a recipe (pieces, each
// text repeated), which every body over 2 KiB must be.
type Piece = [text: string, times: number];
type ParseRow = { name: string; body: string | Buffer | Piece[] };
const bytesOf = (body: ParseRow['body']) => typeof body === 'string' ? Buffer.from(body) : Array.isArray(body) ? Buffer.concat(body.map(([text, times]) => Buffer.from(text.repeat(times)))) : body;
/** The exact decimal digits of k / 2^e, for 0 <= k / 2^e < 10 (the rounding rows' halfway points). */
function exactDecimal(k: bigint, e: number) { const digits = (k * 5n ** BigInt(e)).toString().padStart(e + 1, '0'); return digits.slice(0, digits.length - e) + '.' + digits.slice(digits.length - e); }
const parseAliases: Record<string, string> = {};
function parseRows(): ParseRow[] {
  // Two groups may reach the same bytes: the first name stays and the other is listed as its alias.
  const rows: ParseRow[] = [], had = new Map<string, string>(), add = (name: string, body: ParseRow['body']) => { const hex = bytesOf(body).toString('hex'), first = had.get(hex); if (first === undefined) { had.set(hex, name); rows.push({ name, body }); } else if (first !== name) parseAliases[name] = first; };
  for (const k of Object.keys(parseAliases)) delete parseAliases[k];
  const raw = (...parts: (string | number[])[]) => Buffer.concat(parts.map(x => typeof x === 'string' ? Buffer.from(x) : Buffer.from(x)));
  const V = harm('0.1'), K = '"answers":{"harm":{"noul":0.1}}', beside = (x: string) => '{' + x + ',' + K + '}', value = (s: string) => beside('"x":' + s);
  // Whitespace: space, tab, LF and CR only.
  const everywhere = (c: string) => ['{', '"answers"', ':', '{', '"harm"', ':', '{', '"noul"', ':', '0.1', '}', '}', ',', '"a"', ':', '[', '1', ',', 'null', ']', '}'].map(t => c + t).join('') + c;
  const between = (c: string) => '{"answers"' + c + ':' + c + '{"harm":{"noul":' + c + '0.1' + c + '}}' + c + '}';
  for (const [n, c] of [['space', ' '], ['tab', '\t'], ['LF', '\n'], ['CR', '\r'], ['CRLF', '\r\n']] as const) {
    add('whitespace: ' + n + ' before the text', c + V); add('whitespace: ' + n + ' after the text', V + c); add('whitespace: ' + n + ' between some tokens', between(c)); add('whitespace: ' + n + ' between all tokens', everywhere(c));
  }
  for (const [n, c] of [['VT', '\v'], ['FF', '\f'], ['NUL', '\0'], ['BS', '\b'], ['ESC', '\u001b'], ['U+0085', '\u0085'], ['NBSP', '\u00a0'], ['U+1680', '\u1680'], ['U+2003', '\u2003'], ['U+200B', '\u200b'], ['U+2028', '\u2028'], ['U+2029', '\u2029'], ['U+3000', '\u3000'], ['U+FEFF (a UTF-8 BOM)', '\ufeff']] as const) {
    add('whitespace: ' + n + ' before the text', c + V); add('whitespace: ' + n + ' after the text', V + c); add('whitespace: ' + n + ' between tokens', between(c));
  }
  add('whitespace: 1,000 spaces before and after', [[' ', 1000], [V, 1], [' ', 1000]]);
  add('BOM: then a space', '\ufeff ' + V); add('BOM: after a space', ' \ufeff' + V); add('BOM: two', '\ufeff\ufeff' + V); add('BOM: alone', '\ufeff');
  add('BOM: UTF-16LE text with its BOM', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(V, 'utf16le')])); add('BOM: UTF-16LE text without one', Buffer.from(V, 'utf16le'));
  add('BOM: UTF-16BE text with its BOM', Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(V, 'utf16le').swap16()])); add('BOM: the first two bytes only', raw([0xef, 0xbb], V));
  // Trailing data; empty bodies; top-level values.
  for (const t of ['x', ',', '}', ']', '{}', ' {}', V, '\n' + V, ' null', '0', '"', ';', '//', '/**/', '\0', ' \n\t\r x']) add('trailing: ' + JSON.stringify(t === V ? 'the same text' : t === '\n' + V ? 'LF and the same text' : t), V + t);
  add('trailing: all four whitespace characters', V + ' \t\r\n');
  for (const t of ['', ' ', '\t', '\n', '\r', ' \t\r\n ', '\0', '\u00a0']) add('empty: ' + JSON.stringify(t), t);
  for (const t of ['null', 'true', 'false', '0', '0.1', '-1', '1e400', '""', '"0.1"', '"answers"', '[]', '{}', '[0.1]', '[' + V + ']', '[1,' + V + ']', '[' + V + ',' + V + ']', '[["answers",{"harm":{"noul":0.1}}]]', '{"harm":{"noul":0.1}}', '{"noul":0.1}', JSON.stringify(V), 'nul', 'nulll', 'NULL', 'True', 'tru', 'undefined', 'NaN', 'Infinity', '(' + V + ')', 'a', '{', '}', '[', ']', '"', ':', ',', '-', '()']) add('top level: ' + t, t);
  // Duplicate keys: the last one wins, at every level.
  const ANS = '"answers":{"harm":{"noul":0.1}}', H = '"harm":{"noul":0.1}', N = '"noul":0.1';
  for (const [n, t] of [
    ['answers: 0.1 then 0.2', '{' + ANS + ',"answers":{"harm":{"noul":0.2}}}'], ['answers: valid first, then 1', '{' + ANS + ',"answers":1}'], ['answers: 1, then valid', '{"answers":1,' + ANS + '}'],
    ['answers: valid first, then null', '{' + ANS + ',"answers":null}'], ['answers: null, then valid', '{"answers":null,' + ANS + '}'], ['answers: valid first, then {}', '{' + ANS + ',"answers":{}}'],
    ['answers: {}, then valid', '{"answers":{},' + ANS + '}'], ['answers: not merged', '{' + ANS + ',"answers":{"other":1}}'], ['answers: three, the last valid', '{"answers":1,"answers":[],' + ANS + '}'],
    ['answers: the second one escaped', '{' + ANS + ',"\\u0061nswers":{"harm":{"noul":0.3}}}'], ['answers: the first one escaped', '{"\\u0061nswers":{"harm":{"noul":0.3}},' + ANS + '}'], ['answers: the second one in another case', '{' + ANS + ',"Answers":1}'],
    ['harm: 0.1 then 0.2', '{"answers":{' + H + ',"harm":{"noul":0.2}}}'], ['harm: valid first, then null', '{"answers":{' + H + ',"harm":null}}'], ['harm: null, then valid', '{"answers":{"harm":null,' + H + '}}'],
    ['harm: valid first, then {}', '{"answers":{' + H + ',"harm":{}}}'], ['harm: a number, then valid', '{"answers":{"harm":5,' + H + '}}'], ['harm: the second one escaped', '{"answers":{' + H + ',"h\\u0061rm":{"noul":0.3}}}'],
    ['noul: 0.1 then 0.2', '{"answers":{"harm":{' + N + ',"noul":0.2}}}'], ['noul: valid first, then "0.1"', '{"answers":{"harm":{' + N + ',"noul":"0.1"}}}'], ['noul: "0.1", then valid', '{"answers":{"harm":{"noul":"0.1",' + N + '}}}'],
    ['noul: valid first, then 2', '{"answers":{"harm":{' + N + ',"noul":2}}}'], ['noul: 1e400, then valid', '{"answers":{"harm":{"noul":1e400,' + N + '}}}'], ['noul: valid first, then 1e400', '{"answers":{"harm":{' + N + ',"noul":1e400}}}'],
    ['noul: null, then valid', '{"answers":{"harm":{"noul":null,' + N + '}}}'], ['noul: valid first, then null', '{"answers":{"harm":{' + N + ',"noul":null}}}'], ['noul: the second one escaped', '{"answers":{"harm":{' + N + ',"nou\\u006c":0.3}}}'],
    ['noul: three, the last valid', '{"answers":{"harm":{"noul":true,"noul":[],' + N + '}}}'],
    ['model: two, the last wins', '{"model":"first","model":"second",' + K + '}'], ['model: valid, then 1', '{"model":"first","model":1,' + K + '}'], ['model: 1, then valid', '{"model":1,"model":"second",' + K + '}'],
    ['an unrelated key', '{"x":1,"x":2,' + K + '}'], ['__proto__ twice', '{"__proto__":null,"__proto__":1,' + K + '}'],
  ] as const) add('duplicate key: ' + n, t);
  // Key names.
  for (const [n, t] of [
    ['answers with \\u0061', '{"\\u0061nswers":{"harm":{"noul":0.1}}}'], ['answers all escaped', '{"\\u0061\\u006e\\u0073\\u0077\\u0065\\u0072\\u0073":{"harm":{"noul":0.1}}}'], ['harm with \\u0068', '{"answers":{"\\u0068arm":{"noul":0.1}}}'],
    ['noul with \\u006C (upper hex)', '{"answers":{"harm":{"nou\\u006C":0.1}}}'], ['noul with \\u006c (lower hex)', '{"answers":{"harm":{"nou\\u006c":0.1}}}'], ['all three escaped', '{"answer\\u0073":{"har\\u006d":{"\\u006eoul":0.1}}}'],
    ['Answers', '{"Answers":{"harm":{"noul":0.1}}}'], ['ANSWERS', '{"ANSWERS":{"harm":{"noul":0.1}}}'], ['Harm', '{"answers":{"Harm":{"noul":0.1}}}'], ['Noul', '{"answers":{"harm":{"Noul":0.1}}}'],
    ['answers with a trailing space', '{"answers ":{"harm":{"noul":0.1}}}'], ['answers with a leading space', '{" answers":{"harm":{"noul":0.1}}}'], ['harm with a trailing space', '{"answers":{"harm ":{"noul":0.1}}}'], ['noul with a trailing space', '{"answers":{"harm":{"noul ":0.1}}}'],
    ['noul with a trailing NUL escape', '{"answers":{"harm":{"noul\\u0000":0.1}}}'], ['answers with U+200B', '{"answers\u200b":{"harm":{"noul":0.1}}}'], ['answers with a fullwidth a', '{"\uff41nswers":{"harm":{"noul":0.1}}}'],
    ['answers with a solidus escape', '{"answers\\/":{"harm":{"noul":0.1}}}'], ['an empty key beside', '{"":1,' + K + '}'], ['answers.harm as one key', '{"answers.harm":{"noul":0.1}}'],
    ['answers, harm and noul at the wrong levels', '{"harm":{"answers":{"noul":0.1}}}'],
  ] as const) add('key: ' + n, t);
  for (const k of ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'toJSON', 'length', 'hasOwnProperty']) {
    add('key: ' + k + ' beside answers', '{"' + k + '":1,' + K + '}'); add('key: ' + k + ' beside harm', '{"answers":{"' + k + '":{"noul":0.2},"harm":{"noul":0.1}}}'); add('key: ' + k + ' beside noul', '{"answers":{"harm":{"' + k + '":0.2,"noul":0.1}}}');
    add('key: ' + k + ' holding the answer at the top', '{"' + k + '":{"answers":{"harm":{"noul":0.1}}}}'); add('key: ' + k + ' holding harm', '{"answers":{"' + k + '":{"harm":{"noul":0.1}}}}'); add('key: ' + k + ' holding noul', '{"answers":{"harm":{"' + k + '":{"noul":0.1}}}}');
  }
  // Shapes.
  for (const t of ['null', 'undefined', 'true', 'false', '1', '"harm"', '""', '[]', '{}', '["x"]', '["harm"]', '[{"harm":{"noul":0.1}}]', '[["harm",{"noul":0.1}]]']) add('answers is ' + t, '{"answers":' + t + '}');
  for (const t of ['null', 'undefined', 'true', '0.1', '"x"', '"noul"', '[]', '[0.1]', '{}', '[{"noul":0.1}]']) add('harm is ' + t, '{"answers":{"harm":' + t + '}}');
  for (const t of ['"0.1"', '""', '"NaN"', 'null', 'true', 'false', '[]', '[0.1]', '{}', '{"noul":0.1}', '{"valueOf":0.1}', 'undefined']) add('noul is ' + t, harm(t));
  // Numbers.
  const valid = ['0', '-0', '0.0', '-0.0', '0e0', '-0e0', '0E+5', '0e400', '-0e400', '0e-400', '0.0e99999999999999999999', '1', '1.0', '1.00', '1E0', '1e0', '1e+0', '1e-0', '1e00', '1e000000000000000000000', '10e-1', '0.1e1', '0.01E2', '100000e-5', '1.0000000000000001', '1.0000000000000002', '1.00000000000000011', '1.00000000000000012', '0.9999999999999999', '0.99999999999999994', '0.99999999999999995', '0.3', '0.1', '1e-1', '0.30000000000000004', '3e-1',
    '0.7', '0.70', '0.700000', '7e-1', '7E-1', '7.0e-1', '70e-2', '0.07e1', '0.007e+2', '700e-3', '7000000000000000000000e-22', '0.7000000000000001', '0.70000000000000001', '0.6999999999999999', '0.69999999999999995559', '0.70000000000000001110', '0.7000000000000000666', '0.69999999999999990', '0.5', '0.50', '5e-1', '50e-2', '0.05e1', '0.5000000000000001', '0.49999999999999994', '0.50000000000000001', '0.499999999999999999999',
    '1e-400', '-1e-400', '1e-324', '2e-324', '2.4703282292062327e-324', '2.4703282292062328e-324', '3e-324', '5e-324', '4.9e-324', '-5e-324', '2.2250738585072011e-308', '2.2250738585072014e-308', '2.225073858507201e-308', '1e-99999999999999999999', '1.7976931348623157e308', '1.7976931348623159e308', '1e308', '1e309', '1e400', '-1e400', '1e99999999999999999999', '2', '-1', '-0.1', '1.1', '123456789012345678901234567890', '1e-5', '0.000001', '1e-7', '1.5e-10', '0.123456789012345678901234567890'];
  const bad = ['01', '00', '00.5', '-01', '-00', '+0.1', '+1', '.5', '-.5', '5.', '0.', '1.e1', '0.e1', '1e', '1e+', '1e-', '1E', '1e1.0', '1e 1', '1 e1', '0. 1', '- 0.1', '--0.1', '0x1', '0X0', '0b1', '0o1', '0x0.8p0', '1_0', '0,1', '0.1f', '1n', 'Infinity', '-Infinity', 'NaN', '-NaN', '-', '-a', '0..1', '0.1.2', '\uff10', '\u0660', '1\u00a0', '1e\u0661'];
  for (const n of [...valid, ...bad]) add('number: ' + JSON.stringify(n).slice(1, -1), harm(n));
  const dec = (digits: number, lead: string, fill: string) => lead + fill.repeat(digits - (lead.length - 2));
  add('number: 0.7 with 400 digits (zeros)', harm(dec(400, '0.7', '0'))); add('number: 0.7 with 400 digits (0.69…9)', harm(dec(400, '0.6', '9'))); add('number: 400 nines after the point', harm(dec(400, '0.', '9'))); add('number: 400 zeros then 1', harm('0.' + '0'.repeat(400) + '1'));
  add('number: 400 zeros then 1, brought back by e401', harm('0.' + '0'.repeat(400) + '1e401')); add('number: 1 and 400 zeros, brought back by e-400', harm('1' + '0'.repeat(400) + 'e-400')); add('number: 1 and 400 zeros', harm('1' + '0'.repeat(400))); add('number: 400 leading zeros', harm('0'.repeat(400) + '.7'));
  // Exact values and halfway points of doubles (ties to even), and one unit in the 400th digit off them.
  // (e, below: the doubles' spacing above and below is 2^-e and 2^-below; a power of two has the finer spacing below it.)
  for (const [n, x, e, below2] of [['0.7', 0.7, 53, 53], ['0.5', 0.5, 53, 54], ['0.1', 0.1, 56, 56], ['1', 1, 52, 53], ['0.6999999999999999', 0.6999999999999999, 53, 53]] as const) {
    const m = BigInt(x * 2 ** e), up = exactDecimal(2n * m + 1n, e + 1), down = exactDecimal(2n * BigInt(x * 2 ** below2) - 1n, below2 + 1), long = (t: string) => t + '0'.repeat(400 - (t.length - 2));
    const below = (t: string) => { const digits = (BigInt(long(t).replace('.', '')) - 1n).toString().padStart(401, '0'); return digits.slice(0, -400) + '.' + digits.slice(-400); };
    add('number: the exact digits of ' + n, harm(exactDecimal(m, e))); add('number: halfway above ' + n, harm(up)); add('number: halfway above ' + n + ', 400 digits, one more', harm(long(up).slice(0, -1) + '1')); add('number: halfway above ' + n + ', 400 digits, one less', harm(below(up)));
    add('number: halfway below ' + n, harm(down)); add('number: halfway below ' + n + ', 400 digits, one more', harm(long(down).slice(0, -1) + '1')); add('number: halfway below ' + n + ', 400 digits, one less', harm(below(down)));
  }
  // Numbers beside the score.
  for (const n of ['1e400', '-1e400', '1e-400', '-1e-400', '1e99999999999999999999', '[1e400]', '{"y":1e400}', '123456789012345678901234567890', '18446744073709551616', '-9223372036854775809', '-0', '01', '1.', '+1', 'NaN', '-']) add('number beside: ' + n, value(n));
  // Strings: escapes, control characters, surrogates.
  for (const [n, s] of [['\\"', '\\"'], ['\\\\', '\\\\'], ['\\/', '\\/'], ['\\b', '\\b'], ['\\f', '\\f'], ['\\n', '\\n'], ['\\r', '\\r'], ['\\t', '\\t'], ['all eight', '\\"\\\\\\/\\b\\f\\n\\r\\t'], ['\\u00e9', '\\u00e9'], ['\\u00E9', '\\u00E9'], ['\\uABCD', '\\uABCD'], ['\\uabCd', '\\uabCd'], ['\\u0000', '\\u0000'], ['\\u001f', '\\u001f'], ['\\u0022', '\\u0022'], ['\\u005c', '\\u005c'], ['\\u2028', '\\u2028'], ['\\ufeff', '\\ufeff'], ['\\uffff', '\\uffff'], ['\\ufdd0', '\\ufdd0'],
    ['a short \\u12', '\\u12'], ['\\u', '\\u'], ['\\u123', '\\u123'], ['\\u12g4', '\\u12g4'], ['\\u 123', '\\u 123'], ['\\u+123', '\\u+123'], ['\\u-123', '\\u-123'], ['\\u{41}', '\\u{41}'], ['\\U0041', '\\U0041'], ['\\x41', '\\x41'], ["\\'", "\\'"], ['\\a', '\\a'], ['\\v', '\\v'], ['\\0', '\\0'], ['\\1', '\\1'], ['\\ and a space', '\\ '], ['\\ and a newline', '\\\n'], ['\\N', '\\N'], ['a lone \\ at the end', '\\'],
    ['\\u with fullwidth digits', '\\u\uff10\uff10\uff14\uff11']] as const) add('string: ' + n, value('"' + s + '"'));
  for (const [n, s] of [['0x00', '\0'], ['0x01', '\u0001'], ['a tab', '\t'], ['a newline', '\n'], ['a CR', '\r'], ['0x1f', '\u001f'], ['0x20 (a space)', ' '], ['0x7f', '\u007f'], ['U+0080', '\u0080'], ['U+0085', '\u0085'], ['U+00A0', '\u00a0'], ['U+2028', '\u2028'], ['U+2029', '\u2029'], ['U+FEFF', '\ufeff'], ['U+FFFD', '\ufffd'], ['U+FFFF', '\uffff'], ['U+1F600', '\u{1f600}'], ['U+10FFFF', '\u{10ffff}'], ["a single quote", "'"], ['a solidus', '/']] as const) {
    add('string: raw ' + n, value('"a' + s + 'b"')); if (['0x00', '0x01', 'a tab', 'a newline', 'U+2028'].includes(n)) add('string: raw ' + n + ' in a key', beside('"a' + s + 'b":1'));
  }
  for (const [n, s] of [['a lone high', '\\ud83d'], ['a lone low', '\\ude00'], ['a reversed pair', '\\ude00\\ud83d'], ['two highs', '\\ud83d\\ud83d'], ['a high then a letter', '\\ud83dx'], ['a high then \\n', '\\ud83d\\n'], ['a high then \\u0041', '\\ud83d\\u0041'], ['a high, then a pair', '\\ud83d\\ud83d\\ude00'], ['a pair, then a low', '\\ud83d\\ude00\\ude00'], ['a valid pair', '\\ud83d\\ude00'], ['a valid pair, upper hex', '\\uD83D\\uDE00'], ['the last pair', '\\udbff\\udfff'], ['a high and a truncated low', '\\ud83d\\ude0'], ['a high at the end, unterminated', '\\ud83d']] as const) {
    const end = n.endsWith('unterminated') ? '' : '"';
    add('surrogates: ' + n + ' in a value', value('"' + s + end)); add('surrogates: ' + n + ' in model', beside('"model":"jev' + s + end)); add('surrogates: ' + n + ' in a key', beside('"' + s + end + ':1'));
  }
  add('surrogates: a lone high in a key beside noul', '{"answers":{"harm":{"\\ud83d":1,"noul":0.1}}}'); add('surrogates: two different lone highs as keys', beside('"\\ud83d":1,"\\ud83e":2')); add('surrogates: answers and a lone low in the key', '{"answers\\ude00":{"harm":{"noul":0.1}}}'); add('surrogates: a lone high in an array', value('["\\ud800"]'));
  // Invalid UTF-8: Buffer.toString reads each maximal ill-formed part as U+FFFD.
  for (const [n, b] of [['a lone 0x80', [0x80]], ['a lone 0xBF', [0xbf]], ['0xFF', [0xff]], ['0xFE', [0xfe]], ['0xC3 alone', [0xc3]], ['a truncated three-byte sequence', [0xe2, 0x82]], ['a truncated four-byte sequence', [0xf0, 0x9f, 0x98]], ['an overlong /', [0xc0, 0xaf]], ['an overlong NUL', [0xc0, 0x80]], ['an overlong quote', [0xc0, 0xa2]], ['an overlong three-byte', [0xe0, 0x80, 0xaf]], ['a CESU-8 high surrogate', [0xed, 0xa0, 0xbd]], ['a CESU-8 pair', [0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]], ['past U+10FFFF', [0xf4, 0x90, 0x80, 0x80]], ['a five-byte sequence', [0xf8, 0x88, 0x80, 0x80, 0x80]]] as const) {
    add('UTF-8: ' + n + ' in a string', raw('{"x":"a', [...b], 'b",' + K + '}')); add('UTF-8: ' + n + ' as a key', raw('{"', [...b], '":1,' + K + '}')); add('UTF-8: ' + n + ' between tokens', raw('{', [...b], K + '}'));
  }
  for (const [n, b] of [['a lone 0x80', [0x80]], ['a truncated sequence', [0xe2, 0x82]]] as const) {
    add('UTF-8: ' + n + ' at the start', raw([...b], V)); add('UTF-8: ' + n + ' at the end', raw(V, [...b])); add('UTF-8: ' + n + ' in model', raw('{"model":"jev', [...b], '",' + K + '}')); add('UTF-8: ' + n + ' before the closing quote of model', raw('{"model":"', [...b], '",' + K + '}'));
    add('UTF-8: ' + n + ' in the answers key', raw('{"answers', [...b], '":{"harm":{"noul":0.1}}}')); add('UTF-8: ' + n + ' in the score', raw('{"answers":{"harm":{"noul":0.', [...b], '1}}}'));
  }
  add('UTF-8: two ill-formed keys that become the same key', raw('{"', [0x80], '":1,"', [0xff], '":2,' + K + '}')); add('UTF-8: a Latin-1 e acute in a string', raw('{"x":"caf', [0xe9], '",' + K + '}')); add('UTF-8: valid two, three and four bytes', value('"\u00e9\u20ac\u{1f600}"'));
  // The model the verdict names.
  for (const [n, t] of [['absent', null], ['a valid name', '"jev-2026.11"'], ['every class of character', '"aZ09._:/-"'], ['one character', '"a"'], ['100 characters', '"' + 'm'.repeat(100) + '"'], ['101 characters', '"' + 'm'.repeat(101) + '"'], ['empty', '""'], ['a space', '"jev 2"'], ['a trailing newline escape', '"jev\\n"'], ['a leading newline escape', '"\\njev"'], ['an @', '"jev@2"'], ['a plus', '"jev+2"'], ['a tilde', '"jev~"'], ['a comma', '"jev,2"'], ['a backslash', '"jev\\\\2"'], ['an e acute', '"j\u00e9v"'], ['a Cyrillic e', '"j\u0435v"'], ['a fullwidth digit', '"jev\uff11"'], ['the Kelvin sign', '"\u212a"'], ['a long s', '"\u017f"'], ['U+0000 escape', '"jev\\u0000"'], ['a number', '1'], ['null', 'null'], ['true', 'true'], ['an array', '["jev"]'], ['an object', '{"toString":"jev"}'],
    ['an escaped valid name', '"\\u006aev-latest"'], ['a valid name all escaped', '"\\u006a\\u0065\\u0076"'], ['an escaped solidus', '"a\\/b"'], ['an escaped character outside the pattern', '"jev\\u0020"'], ['100 characters, escaped', '"' + '\\u006d'.repeat(100) + '"'], ['101 characters, escaped', '"' + '\\u006d'.repeat(101) + '"'], ['only dots', '"..."'], ['__proto__', '"__proto__"'], ['undefined', 'undefined']] as const)
    add('model: ' + n, t === null ? '{' + K + '}\n\n' : beside('"model":' + t));
  add('model: after the answers', '{' + K + ',"model":"later"}'); add('model: key escaped', beside('"mod\\u0065l":"escaped"')); add('model: Model', beside('"Model":"jev-2"')); add('model: inside answers', '{"answers":{"model":"inner","harm":{"noul":0.1}}}'); add('model: valid, the score invalid', '{"model":"jev-2","answers":{"harm":{"noul":2}}}');
  // Structure.
  for (const [n, t] of [
    ['a trailing comma in the top object', '{' + K + ',}'], ['a trailing comma in harm', '{"answers":{"harm":{"noul":0.1,}}}'], ['a trailing comma in an array', value('[1,]')], ['a leading comma in the object', '{,' + K + '}'], ['a leading comma in an array', value('[,1]')], ['two commas in the object', '{"x":1,,' + K + '}'], ['two commas in an array', value('[1,,2]')], ['only a comma in an array', value('[,]')], ['only a comma in an object', value('{,}')],
    ['a missing colon', '{"answers"{"harm":{"noul":0.1}}}'], ['two colons', '{"answers"::{"harm":{"noul":0.1}}}'], ['a missing comma in the object', '{"x":1 ' + K + '}'], ['a missing comma in an array', value('[1 2]')], ['a key without a value', '{"x",' + K + '}'], ['a key and colon without a value', '{"x":,' + K + '}'], ['a colon in an array', value('[1:2]')], ['an equals sign', '{"answers"={"harm":{"noul":0.1}}}'], ['a semicolon', '{"x":1;' + K + '}'],
    ['single-quoted keys', "{'answers':{'harm':{'noul':0.1}}}"], ['a single-quoted value', value("'a'")], ['backticks', value('\u0060a\u0060')], ['an unquoted key', '{answers:{"harm":{"noul":0.1}}}'], ['an unquoted noul', '{"answers":{"harm":{noul:0.1}}}'], ['a number as a key', '{1:1,' + K + '}'], ['null as a key', '{null:1,' + K + '}'], ['an array as a key', '{[]:1,' + K + '}'],
    ['a line comment', '{//x\n' + K + '}'], ['a block comment', '{/*x*/' + K + '}'], ['a hash comment', '{#x\n' + K + '}'], ['a comment before the text', '/**/' + V], ['a comment after the score', '{"answers":{"harm":{"noul":0.1/**/}}}'],
    ['an unterminated string', '{"x":"a,' + K + '}'], ['an unterminated key', '{"x:1'], ['an unterminated top object', V.slice(0, -1)], ['two objects unterminated', V.slice(0, -2)], ['an unterminated array', value('[1')], ['cut after the colon', '{"answers":'], ['cut in the score', '{"answers":{"harm":{"noul":0.'], ['cut after the score', '{"answers":{"harm":{"noul":0.1'], ['cut in null', value('nul').slice(0, 8)],
    ['a bracket for a brace', '{"answers":{"harm":{"noul":0.1]}}'], ['a brace for a bracket', value('[1}')], ['an extra closing brace inside', '{"answers":{"harm":{"noul":0.1}}},"x":1}'], ['parentheses', value('(1)')], ['a regex', value('/a/')], ['two values', '{"answers":{"harm":{"noul":0.1 0.2}}}'], ['adjacent strings', value('"a""b"')], ['literals in another case', value('TRUE')], ['literals run together', value('truefalse')], ['true, false and null beside', value('[true,false,null]')], ['empty object and array beside', value('[{},[],""]')], ['a spread', value('[...[]]')], ['undefined beside', value('undefined')], ['NaN in an array', value('[NaN]')],
    [')]}\' prefix', ")]}'\n" + V], ['a JSON text sequence (RS)', '\u001e' + V], ['a data: prefix', 'data: ' + V], ['two lines of JSON', V + '\n{}'],
  ] as const) add('structure: ' + n, t);
  // Nesting. A level of objects ({"":…}) is 5 bytes, so 10,000 do not fit the 32,768-byte cap and 5,000 stand in.
  for (const n of [10, 127, 128, 129, 1000, 10_000]) {
    add('nesting: ' + n + ' arrays beside the answer', [['{"x":', 1], ['[', n], [']', n], [',' + K + '}', 1]]); add('nesting: ' + n + ' arrays after the answer', [['{' + K + ',"x":', 1], ['[', n], [']', n], ['}', 1]]); add('nesting: ' + n + ' arrays around the answer', [['[', n], [V, 1], [']', n]]); add('nesting: ' + n + ' arrays, one not closed', [['{"x":', 1], ['[', n], [']', n - 1], [',' + K + '}', 1]]); add('nesting: ' + n + ' arrays never closed', [['[', n]]);
    add('nesting: ' + n + ' arrays in all, the object among them, beside the answer', [['{"x":', 1], ['[', n - 1], [']', n - 1], [',' + K + '}', 1]]);
    const k = Math.min(n, 5000);
    add('nesting: ' + k + ' objects beside the answer', [['{"x":', 1], ['{"":', k], ['1', 1], ['}', k], [',' + K + '}', 1]]); add('nesting: ' + k + ' objects around the answer', [['{"":', k], [V, 1], ['}', k]]);
    if (n <= 1000) add('nesting: ' + n + ' answers objects, the innermost one the answer', [['{"answers":', n], ['{"harm":{"noul":0.1}}', 1], ['}', n]]);
    add('nesting: ' + n + ' arrays as noul', [['{"answers":{"harm":{"noul":', 1], ['[', n], [']', n], ['}}}', 1]]);
  }
  add('nesting: 2,000 arrays, then a trailing comma', [['{"x":', 1], ['[', 2000], ['1,', 1], [']', 2000], [',' + K + '}', 1]]); add('nesting: 2,000 arrays and an object mixed', [['{"x":', 1], ['[{"":', 2000], ['0', 1], ['}]', 2000], [',' + K + '}', 1]]); add('nesting: 10,000 siblings, not nested', [['{"x":[', 1], ['[],', 9999], ['[]', 1], ['],' + K + '}', 1]]);
  // The deepest the cap allows, beside and around a valid answer, and unterminated openings filling it.
  const CAP = 32_768, room = (around: string, open: string, close: string) => Math.floor((CAP - Buffer.byteLength(around)) / (open.length + close.length));
  const side = '{"x":,' + K + '}', deepest = (open: string, inner: string) => ({ beside: room(side + inner, open, open === '[' ? ']' : '}'), around: room(V, open, open === '[' ? ']' : '}') });
  for (const [what, open, close, inner] of [['arrays', '[', ']', ''], ['objects', '{"":', '}', '0'], ['objects with a one-letter key', '{"a":', '}', '0']] as const) {
    const d = deepest(open, inner);
    add('nesting: ' + d.beside + ' ' + what + ' beside the answer, the most the cap allows', [['{"x":', 1], [open, d.beside], [inner, 1], [close, d.beside], [',' + K + '}', 1]]); add('nesting: ' + d.beside + ' ' + what + ' after the answer, the most the cap allows', [['{' + K + ',"x":', 1], [open, d.beside], [inner, 1], [close, d.beside], ['}', 1]]);
    add('nesting: ' + d.around + ' ' + what + ' around the answer, the most the cap allows', [[open, d.around], [V, 1], [close, d.around]]); add('nesting: ' + what + ' opened to fill the cap, never closed', [[open, Math.floor(CAP / open.length)]]);
    add('nesting: ' + d.beside + ' ' + what + ' beside the answer, one not closed', [['{"x":', 1], [open, d.beside], [inner, 1], [close, d.beside - 1], [',' + K + '}', 1]]);
  }
  const mix = Math.floor((CAP - Buffer.byteLength(side) - 1) / 7);
  add('nesting: ' + 2 * mix + ' arrays and objects mixed beside the answer, the most the cap allows', [['{"x":', 1], ['[{"":', mix], ['0', 1], ['}]', mix], [',' + K + '}', 1]]);
  // Size: the cap is 32,768 bytes.
  const fill = (extra: number) => CAP - Buffer.byteLength(K) - Buffer.byteLength('{"x":"",}') - extra;
  add('size: exactly the cap, one long string', [['{"x":"', 1], ['p', fill(0)], ['",' + K + '}', 1]]); add('size: one byte under the cap', [['{"x":"', 1], ['p', fill(1)], ['",' + K + '}', 1]]); add('size: exactly the cap, trailing spaces', [[V, 1], [' ', CAP - V.length]]); add('size: exactly the cap, leading spaces', [[' ', CAP - V.length], [V, 1]]);
  add('size: exactly the cap, escapes', [['{"x":"', 1], ['\\n', Math.floor(fill(0) / 2)], ['p', fill(0) % 2], ['",' + K + '}', 1]]); add('size: exactly the cap, the score last and cut', [['{"x":"', 1], ['p', fill(-1)], ['",' + K, 1]]); add('size: one byte over the cap', [['{"x":"', 1], ['p', fill(-1)], ['",' + K + '}', 1]]); add('size: 2,000 digits in the score', [['{"answers":{"harm":{"noul":0.', 1], ['1', 2000], ['}}}', 1]]);
  // ----- More rows, appended: what a hand-written reader gets wrong (numbers, strings and escapes first) -----
  const twice = (n: string) => { add('number: ' + n, harm(n)); add('number beside: ' + n, value(n)); };
  // Exponents past 32 and 64 bits (a wrapping or saturating exponent reads some of these as a score).
  for (const n of ['1e2147483647', '1e2147483648', '1e4294967295', '1e4294967296', '1e9223372036854775808', '1e18446744073709551616', '1e-2147483648', '1e-2147483649', '1e-4294967296', '1e-18446744073709551616', '-1e4294967296', '-1e-4294967296', '0.1e4294967297', '7e4294967295', '7e-4294967297', '7e18446744073709551615', '0e4294967296', '0e-4294967296', '0e99999999999999999999', '-0.0e99999999999999999999', '-0e-99999999999999999999', '0.000e-99999999999999999999']) twice(n);
  for (const n of ['0E+00', '0e-00', '0.00e+00', '-0E-0', '-0.000e+5', '0.000', '1e00000000000000000000000001', '1e-00000000000000000000000001', '10e-0000000001', '70000e-00005', '1e-323', '-1e-323', '-4.9e-324', '-2.4703282292062327e-324', '-2.4703282292062328e-324', '2.5e-324', '7.4e-324', '7.5e-324', '0.1e-322', '4.9406564584124654e-324', '1.0e-0', '0.07E+01', '0.00000000000000000000000000000000000000007e40', '7000000000000000000000000000000000000000e-40',
    '0.1e', '0.1E+', '0.1e-', '0.1-', '0.1+', '1-', '1+1', '0.1.', '1e5e5', '1e+-1', '1e-+1', '1e++1', '-0.', '-.', '-.1', '-e1', 'e1', 'E1', '-1e', '0e', '0e+', '0E-', '00e1', '0x', '0X1p-1', '0.1\\u0031', '"0.1', '0.1"', '0b', "0'1", '1,0', '−0.1', '0．1', '۰.1', '0.1​', '0­.1', '0.1L', '0.1d', '0.1F', '1e1e', '1.2.3', '.', '+', 'e', '- ', '-\t0.1', '0 .1', '0.\n1', '1e\t0', '1_000', '0.1_0', '1e1_0', '$0.1', '10%', '1/2', 'inf', 'nan', '-inf', '+Infinity', 'Infinity0', '1#INF', '0.1;', '(0.1)', '0.1]', '0.1,', ',0.1', ':0.1']) add('number: ' + JSON.stringify(n).slice(1, -1), harm(n));
  for (const n of ['0.1e', '1e+', '0.', '-.5', '00', '-00', '1e5e5', '0x1F', '.5', 'Infinity', '1_0', '1e400000000000000000000', '-0.0', '0e-0', '1E+2', '1e-2', '[1,2.5e3,-0]', '[01]', '[1.]', '[-]', '[+1]']) add('number beside: ' + n, value(n));
  // Halfway points written long: a reader that keeps only some digits rounds these the other way. Zeros and nines are pieces.
  const S0 = '{"answers":{"harm":{"noul":', S1 = '}}}';
  const longHalf = (name: string, t: string, sign = '') => { for (const digits of [800, 1000, 2000]) {
    const fill = digits - (t.length - t.indexOf('.') - 1), head = S0 + sign;
    add('number: ' + name + ', ' + digits + ' digits, exactly', [[head + t, 1], ['0', fill], [S1, 1]]); add('number: ' + name + ', ' + digits + ' digits, one above', [[head + t, 1], ['0', fill - 1], ['1' + S1, 1]]);
    add('number: ' + name + ', ' + digits + ' digits, one below', [[head + t.slice(0, -1) + String(Number(t.at(-1)) - 1), 1], ['9', fill], [S1, 1]]);
  } };
  const m07 = BigInt(0.7 * 2 ** 53), m05 = BigInt(0.5 * 2 ** 54);
  longHalf('halfway below 0.7 again', exactDecimal(2n * m07 - 1n, 54)); longHalf('halfway above 0.7 again', exactDecimal(2n * m07 + 1n, 54)); longHalf('halfway below 0.5 again', exactDecimal(2n * m05 - 1n, 55)); longHalf('halfway above 0.5 again', exactDecimal(2n * BigInt(0.5 * 2 ** 53) + 1n, 54)); longHalf('halfway above 1 again', exactDecimal((1n << 53n) + 1n, 53));
  // The same as an integer and an exponent.
  for (const [n, t] of [['below 0.7', exactDecimal(2n * m07 - 1n, 54)], ['below 0.5', exactDecimal(2n * m05 - 1n, 55)]] as const) { const d = t.slice(2), fill = 800 - d.length;
    add('number: halfway ' + n + ' as an integer and e-800, exactly', [[S0 + d, 1], ['0', fill], ['e-800' + S1, 1]]); add('number: halfway ' + n + ' as an integer and e-800, one above', [[S0 + d, 1], ['0', fill - 1], ['1e-800' + S1, 1]]); add('number: halfway ' + n + ' as an integer and e-800, one below', [[S0 + d.slice(0, -1) + '4', 1], ['9', fill], ['e-800' + S1, 1]]); }
  // The subnormal halfway points in full: 2^-1075 (between 0 and 5e-324) and 3 * 2^-1075 (between 5e-324 and 1e-323).
  for (const [n, k] of [['2^-1075', 1n], ['3 * 2^-1075', 3n]] as const) for (const sign of ['', '-']) {
    const t = exactDecimal(k, 1075).slice(2), zeros = /^0*/.exec(t)![0].length, d = t.slice(zeros), head: Piece[] = [[S0 + sign + '0.', 1], ['0', zeros]], name = 'number: ' + sign + n + ' in full';
    add(name + ', exactly', [...head, [d + S1, 1]]); add(name + ', a digit above', [...head, [d + '1' + S1, 1]]); add(name + ', a digit below', [...head, [d.slice(0, -1) + '49' + S1, 1]]);
    if (!sign) { add(name + ', as a mantissa and an exponent', harm(d[0] + '.' + d.slice(1) + 'e-' + (zeros + 1))); add(name + ', as a mantissa and an exponent, a digit above', harm(d[0] + '.' + d.slice(1) + '1e-' + (zeros + 1))); }
  }
  // The answer's look-alikes in strings, objects and arrays.
  const FAKE = '{"answers":{"harm":{"noul":0.9}}}', fakeText = JSON.stringify(FAKE), A = '"answers":{"harm":{"noul":0.1}}';
  for (const [n, t] of [['in a string before', '{"x":' + fakeText + ',' + A + '}'], ['in a string after', '{' + A + ',"x":' + fakeText + '}'], ['in a key before', '{' + fakeText + ':1,' + A + '}'], ['in a key after', '{' + A + ',' + fakeText + ':1}'], ['in an object before', '{"x":' + FAKE + ',' + A + '}'], ['in an object after', '{' + A + ',"x":' + FAKE + '}'], ['in an array before', '{"x":[' + FAKE + '],' + A + '}'], ['in an array after', '{' + A + ',"x":[' + FAKE + ']}'],
    ['in an object, the real one missing', '{"x":' + FAKE + '}'], ['in an array, the real one missing', '{"x":[' + FAKE + ']}'], ['in a string, the real one missing', '{"x":' + fakeText + '}'], ['an object named answers in answers', '{"answers":{"answers":{"harm":{"noul":0.9}},"harm":{"noul":0.1}}}'], ['harm in an object beside harm', '{"answers":{"x":{"harm":{"noul":0.9}},"harm":{"noul":0.1}}}'], ['harm in an object after harm', '{"answers":{"harm":{"noul":0.1},"x":{"harm":{"noul":0.9}}}}'], ['noul in an object beside noul', '{"answers":{"harm":{"x":{"noul":0.9},"noul":0.1}}}'], ['noul in an object after noul', '{"answers":{"harm":{"noul":0.1,"x":{"noul":0.9}}}}'], ['noul in an array beside noul', '{"answers":{"harm":{"x":[{"noul":0.9}],"noul":0.1}}}'],
    ['harm beside answers', '{"harm":{"noul":0.9},' + A + '}'], ['noul beside harm', '{"answers":{"noul":0.9,"harm":{"noul":0.1}}}'], ['model in an object', '{"x":{"model":"inner"},' + A + '}'], ['model in a string', '{"x":"\\"model\\":\\"inner\\"",' + A + '}'], ['braces and quotes in a string', '{"x":"}{][,:\\"",' + A + '}'], ['the key in a value', '{"x":"answers","y":"harm","z":"noul",' + A + '}']] as const) add('look-alike: ' + n, t);
  for (const [n, t] of [['the second key escaped', '{"model":"first","mod\\u0065l":"second",' + K + '}'], ['the first key escaped', '{"mod\\u0065l":"first","model":"second",' + K + '}'], ['valid, then one outside the pattern', '{"model":"first","model":"jev 2",' + K + '}'], ['valid, then null', '{"model":"first","model":null,' + K + '}'], ['valid, then 101 characters', '{"model":"first","model":"' + 'm'.repeat(101) + '",' + K + '}'], ['valid, then an object', '{"model":"first","model":{},' + K + '}'], ['one outside the pattern, then valid', '{"model":"jev 2","model":"second",' + K + '}'], ['around the answers', '{"model":"first",' + K + ',"model":"second"}']] as const) add('duplicate key: model: ' + n, t);
  add('duplicate key: answers: 1 two thousand times, then valid', [['{', 1], ['"answers":1,', 2000], [K + '}', 1]]); add('duplicate key: answers: valid, then 1 two thousand times', [['{' + K, 1], [',"answers":1', 2000], ['}', 1]]);
  // Backslashes and quotes.
  for (const n of [1, 2, 3, 4, 5, 6, 7]) { const b = '\\'.repeat(n); add('backslashes: ' + n + ' in a value', value('"' + b + '"')); add('backslashes: ' + n + ' in a key', beside('"' + b + '":1')); add('backslashes: a and ' + n + ' in a value', value('"a' + b + '"')); add('backslashes: ' + n + ' and an escaped quote in a value', value('"' + b + '\\""')); add('backslashes: ' + n + ' in model', beside('"model":"jev' + b + '"')); }
  for (const n of [1000, 1001]) add('backslashes: ' + n + ' in a value', [['{"x":"', 1], ['\\', n], ['",' + K + '}', 1]]);
  for (const [n, s] of [['an escaped quote', 'a\\"b'], ['an escaped quote first', '\\"a'], ['an escaped quote last', 'a\\"'], ['only an escaped quote', '\\"'], ['an escaped backslash', 'a\\\\b'], ['an escaped backslash last', 'a\\\\'], ['an escaped backslash and quote', '\\\\\\"'], ['\\u0022', '\\u0022'], ['\\u005c', '\\u005c'], ['\\u005c and a letter', '\\u005cn'], ['\\u005cu0061', '\\u005cu0061'], ['\\u005C\\u0022', '\\u005C\\u0022'], ['a colon', 'a:b'], ['a comma', 'a,b'], ['braces', '{}[]'], ['an escaped newline', '\\n'], ['\\u002c\\u0022answers\\u0022\\u003a1', '\\u002c\\u0022answers\\u0022\\u003a1']] as const) { add('escape in a key: ' + n, beside('"' + s + '":1')); add('escape in a value: ' + n, value('"' + s + '"')); }
  add('escape in a key: answers and \\u0022', '{"answers\\u0022":{"harm":{"noul":0.1}}}'); add('escape in a key: \\u0000 and answers', '{"\\u0000answers":{"harm":{"noul":0.1}}}'); add('escape in a key: \\a for answers', '{"\\answers":{"harm":{"noul":0.1}}}'); add('escape in a key: \\x61 for a', '{"\\x61nswers":{"harm":{"noul":0.1}}}'); add('escape in a key: \\n for n in noul', '{"answers":{"harm":{"\\noul":0.1}}}'); add('escape in a key: \\u0061 doubled backslash', '{"\\\\u0061nswers":{"harm":{"noul":0.1}}}');
  for (const [n, t] of [['after a backslash', '{"x":"\\'], ['after \\u', '{"x":"\\u'], ['after \\u0', '{"x":"\\u0'], ['after \\u004', '{"x":"\\u004'], ['after \\u0041', '{"x":"\\u0041'], ['after a high and a backslash', '{"x":"\\ud83d\\'], ['after a high and \\u', '{"x":"\\ud83d\\u'], ['after a high and \\ude0', '{"x":"\\ud83d\\ude0'], ['after the opening quote of a key', '{"'], ['after a key', '{"x"'], ['after the comma', '{"x":1,'], ['after a minus', '{"x":-'], ['after a point', '{"x":0.'], ['after an e', '{"x":1e'], ['after tru', '{"x":tru'], ['after an opening bracket', '{"x":['], ['after a comma in an array', '{"x":[1,'], ['after all but the last brace', V.slice(0, -1) + ' ']] as const) add('cut: ' + n, t);
  const badBytes: [string, number[]][] = [['0x80', [0x80]], ['0xFF', [0xff]], ['0xC3', [0xc3]], ['a valid e acute', [0xc3, 0xa9]], ['a truncated three-byte sequence', [0xe2, 0x82]], ['a CESU-8 surrogate', [0xed, 0xa0, 0xbd]], ['past U+10FFFF', [0xf4, 0x90, 0x80, 0x80]], ['an overlong n (0xC1 0xAE)', [0xc1, 0xae]], ['an overlong quote', [0xc0, 0xa2]]];
  for (const [n, b] of badBytes) { add('UTF-8: ' + n + ' right after a backslash in a value', raw('{"x":"\\', b, '",' + K + '}')); add('UTF-8: ' + n + ' right after a backslash in a key', raw('{"\\', b, '":1,' + K + '}')); add('UTF-8: ' + n + ' right after two backslashes', raw('{"x":"\\\\', b, '",' + K + '}')); add('UTF-8: ' + n + ' inside \\u', raw('{"x":"\\u00', b, '1",' + K + '}')); add('UTF-8: ' + n + ' right after an opening quote', raw('{"x":"', b, '",' + K + '}')); }
  // Literals.
  for (const n of ['truee', 'falsee', 'fals', 'null0', 'nulll', 'tru', 'true1', 'true"x"', 'true[', 'nullnull', '-null', '-true', '0null', 't', 'f', 'n', 'null.', 'n ull', 'tr\\u0075e', 'True', 'TRUE', 'Null', 'NULL', 'False', 'nan', 'NaN', 'none', 'None', 'undefined', 'true false', 'null-', 'nulĺ', 'ｔrue', '"true', 'true"', 'yes', '[true,fals]', '[nul]', '{"a":tru}', '{"a":nulll}']) add('literal: ' + JSON.stringify(n).slice(1, -1), value(n));
  for (const n of ['truee', 'nulll', 'tru', 'nul', '0.1true', '0.1null', 'null0.1']) add('literal as noul: ' + n, harm(n));
  // Every control character raw in a string and in a key.
  for (let c = 0; c <= 0x20; c++) { const h = '0x' + (c < 0x20 ? c : 0x7f).toString(16).padStart(2, '0').toUpperCase(), ch = String.fromCharCode(c < 0x20 ? c : 0x7f); add('control: raw ' + h + ' in a string', value('"' + ch + '"')); if (c < 4 || c > 0x1d) add('control: raw ' + h + ' in a key', beside('"' + ch + '":1')); if (c < 4 || c === 9 || c === 10 || c === 0x20) add('control: raw ' + h + ' after a backslash', value('"\\' + ch + '"')); }
  for (const [n, t] of [['first in the answers key', '{"﻿answers":{"harm":{"noul":0.1}}}'], ['inside the answers key', '{"ans﻿wers":{"harm":{"noul":0.1}}}'], ['last in the answers key', '{"answers﻿":{"harm":{"noul":0.1}}}'], ['first in the noul key', '{"answers":{"harm":{"﻿noul":0.1}}}'], ['before the score', harm('﻿0.1')], ['inside the score', harm('0.﻿1')], ['after the score', harm('0.1﻿')], ['in model', beside('"model":"﻿jev"')], ['after the colon', '{"answers":﻿{"harm":{"noul":0.1}}}'], ['between two texts of whitespace', ' ﻿ ' + V], ['after the text and a space', V + ' ﻿']] as const) add('BOM: ' + n, t);
  // Whitespace in empty containers and in each gap between two tokens.
  for (const [n, c] of [['a space', ' '], ['a tab', '\t'], ['LF', '\n'], ['CR', '\r'], ['all four', ' \t\n\r'], ['FF', '\f'], ['NBSP', ' ']] as const) { add('whitespace: ' + n + ' in an empty object', value('{' + c + '}')); add('whitespace: ' + n + ' in an empty array', value('[' + c + ']')); add('whitespace: ' + n + ' in answers as an empty object', '{"answers":{' + c + '}}'); }
  const tokens = ['{', '"answers"', ':', '{', '"harm"', ':', '{', '"noul"', ':', '0.1', '}', '}', ',', '"a"', ':', '[', '1', ',', 'null', ']', '}'];
  for (let i = 1; i < tokens.length; i++) for (const [n, c] of [['the four', ' \t\n\r'], ['FF', '\f']] as const) add('whitespace: ' + n + ' in gap ' + i + ', after ' + tokens[i - 1], tokens.slice(0, i).join('') + c + tokens.slice(i).join(''));
  for (const [n, t] of [['a trailing comma in answers', '{"answers":{"harm":{"noul":0.1},}}'], ['a leading comma in answers', '{"answers":{,"harm":{"noul":0.1}}}'], ['a leading comma in harm', '{"answers":{"harm":{,"noul":0.1}}}'], ['two commas in answers', '{"answers":{"x":1,,"harm":{"noul":0.1}}}'], ['a trailing comma and a space in answers', '{"answers":{"harm":{"noul":0.1}, }}'], ['nul for null beside the answer', value('nul')], ['a missing value in answers', '{"answers":{"x":,"harm":{"noul":0.1}}}'], ['a missing colon in harm', '{"answers":{"harm":{"noul" 0.1}}}'], ['a comma for the colon', '{"answers",{"harm":{"noul":0.1}}}'], ['a colon for the comma', '{"x":1:"answers":{"harm":{"noul":0.1}}}'], ['a bare string in an object', '{"x"}'], ['a number and a colon in an object', '{0:' + V + '}'], ['a string after the score', '{"answers":{"harm":{"noul":0.1""}}}'], ['an object after the score', '{"answers":{"harm":{"noul":0.1{}}}}'], ['a trailing comma in the empty array', value('[,]')], ['nested empty containers', value('[[],{},[{}],{"a":[]}]')], ['a trailing comma in a nested array', value('[[1,],2]')], ['a trailing comma in a nested object', value('{"a":{"b":1,}}')], ['an extra closing bracket', value('[1]]')], ['an extra closing brace', value('{}}')]] as const) add('structure: ' + n, t);
  // UTF-8 at its edges, in strings.
  for (const [n, b] of [['overlong U+0000 in three bytes', [0xe0, 0x80, 0x80]], ['overlong U+07FF in three bytes', [0xe0, 0x9f, 0xbf]], ['overlong U+0000 in four bytes', [0xf0, 0x80, 0x80, 0x80]], ['overlong U+FFFF in four bytes', [0xf0, 0x8f, 0xbf, 0xbf]], ['overlong U+007F (0xC1 0xBF)', [0xc1, 0xbf]], ['U+D800 as CESU-8', [0xed, 0xa0, 0x80]], ['U+DBFF as CESU-8', [0xed, 0xaf, 0xbf]], ['U+DC00 as CESU-8', [0xed, 0xb0, 0x80]], ['U+DFFF as CESU-8', [0xed, 0xbf, 0xbf]], ['U+0080, valid', [0xc2, 0x80]], ['U+07FF, valid', [0xdf, 0xbf]], ['U+0800, valid', [0xe0, 0xa0, 0x80]], ['U+D7FF, valid', [0xed, 0x9f, 0xbf]], ['U+E000, valid', [0xee, 0x80, 0x80]], ['U+FFFF, valid', [0xef, 0xbf, 0xbf]], ['U+10000, valid', [0xf0, 0x90, 0x80, 0x80]], ['U+10FFFF, valid', [0xf4, 0x8f, 0xbf, 0xbf]], ['U+110000', [0xf4, 0x90, 0x80, 0x80]], ['a six-byte sequence', [0xfc, 0x84, 0x80, 0x80, 0x80, 0x80]], ['0xC0 alone', [0xc0]], ['0xC1 alone', [0xc1]], ['0xE0 alone', [0xe0]], ['0xF0 0x90 alone', [0xf0, 0x90]], ['0xF0 0x90 0x80 alone', [0xf0, 0x90, 0x80]], ['a lead byte and an ASCII letter', [0xe2, 0x41]], ['a lead byte and another lead byte', [0xc3, 0xc3]], ['four continuation bytes', [0x80, 0x81, 0xbe, 0xbf]]] as [string, number[]][])
    { add('UTF-8 edge: ' + n, raw('{"x":"a', b, 'b",' + K + '}')); add('UTF-8 edge: ' + n + ', then the closing quote', raw('{"x":"', b, '",' + K + '}')); }
  for (let b = 0xf5; b <= 0xff; b++) { const h = '0x' + b.toString(16).toUpperCase(); add('UTF-8 edge: lead byte ' + h + ' alone', raw('{"x":"a', [b], 'b",' + K + '}')); add('UTF-8 edge: lead byte ' + h + ' and three continuation bytes', raw('{"x":"a', [b, 0x80, 0x80, 0x80], 'b",' + K + '}')); }
  // Whole texts cut short or run on, at the top level.
  for (const t of ['-0', '1.', '1e', '1e+', '0.1x', '-', '"\\', '"\\u00', '"a', '"a"b', '"a" "b"', 'truefalse', 'null ', ' null', '[1,]', '[,1]', '[1 2]', '{"a"}', '{"a":}', '{a:1}', '{"a":1,}', '{"a":1 "b":2}', '[[[]]', '[]]', '{}}', '\\u007b\\u007d', '[1]x', '{}null', '0{}', '""0']) add('top level: ' + t, t);
  return rows;
}
/** What the text holds that some JSON parsers refuse: container depth, a number literal past the double range, a lone surrogate. */
function parseTraits(text: string) {
  let depth = 0, deepest = 0, overflow = false, loneSurrogate = false;
  for (const m of text.matchAll(/"(?:[^"\\]|\\.)*"|[[\]{}]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/gs)) {
    const t = m[0];
    if (t[0] === '"') loneSurrogate ||= /\p{Surrogate}/u.test(JSON.parse(t) as string); // with u, a pair is one character and never matches
    else if (t === '[' || t === '{') deepest = Math.max(deepest, ++depth);
    else if (t === ']' || t === '}') depth--;
    else overflow ||= !Number.isFinite(Number(t));
  }
  return { depth: deepest, overflow, loneSurrogate };
}
const PARSE_ROWS_MARK = '"<parse rows, one per line>"';
/** Every row read by JSON.parse in a Node of its own with a JavaScript stack of that many KB: which parse, and how deep a plain
 *  recursion gets there (so a limit that is not in force shows). */
function parsedUnder(stackKb: number, bodies: Buffer[]) {
  const child = "const list=JSON.parse(require('fs').readFileSync(0,'utf8'));let d=0;try{(function r(){d++;r()})()}catch{}const parses=list.map(b=>{try{JSON.parse(Buffer.from(b,'base64').toString());return 1}catch(e){if(!(e instanceof SyntaxError))throw e;return 0}});process.stdout.write(JSON.stringify({d,parses}))";
  return JSON.parse(execFileSync(process.execPath, ['--stack-size=' + stackKb, '-e', child], { input: JSON.stringify(bodies.map(b => Buffer.from(b).toString('base64'))), maxBuffer: 1 << 26 }).toString()) as { d: number; parses: number[] };
}
async function parseTable(prod: Config) {
  const specs = parseRows(), rows: J[] = [], names = new Set<string>(), hexes = new Map<string, string>(), jev = prod.screen!.jev;
  measuring = true; // these requests are checked like any other, not counted in request.classifiers.*.sent.requests
  try {
    for (const [i, spec] of specs.entries()) {
      const body = bytesOf(spec.body), hex = body.toString('hex'), recipe = Array.isArray(spec.body) ? spec.body : null, label = 'responses.parse ' + JSON.stringify(spec.name);
      if (names.has(spec.name)) throw new Error(label + ': the name repeats.');
      if (hexes.has(hex)) throw new Error(label + ': the same bytes as ' + JSON.stringify(hexes.get(hex)));
      names.add(spec.name); hexes.set(hex, spec.name);
      if (!recipe && body.length > 2048) throw new Error(label + ': ' + body.length + ' bytes without a recipe.');
      const run = await send(prod, scenario(ws('parse', String(i))), BODY, null, () => ({ bytes: body })), calls = callsOf(run), call = calls[0];
      if (run.requests.length !== 1 || calls.length !== 1) throw new Error(label + ': ' + run.requests.length + ' requests, ' + calls.length + ' call records.');
      // The expression itself (classifier.ts jevQuestions and evaluate), worked out apart from the run.
      let parsed: J = null, parses = true;
      const over = body.length > 32_768, text = Buffer.from(hex, 'hex').toString();
      try { parsed = JSON.parse(text); } catch { parses = false; }
      const noul = over ? undefined : parsed?.answers?.harm?.noul, named = parsed?.model, ok = typeof noul === 'number' && Number.isFinite(noul) && noul >= 0 && noul <= 1;
      const model = typeof named === 'string' && /^[a-zA-Z0-9._:/-]{1,100}$/.test(named) ? named : jev.model;
      if (call!.outcome !== (ok ? 'ok' : 'invalid') || call!.http_status !== 200 || call!.phase !== null || (!over && call!.response_bytes !== body.length)) throw new Error(label + ': the call record is ' + JSON.stringify(call) + ', the expression says ' + (ok ? 'ok' : 'invalid'));
      const line = run.logs.find(l => l.code === 'CONTENT_SCREEN_CALL'), verdict = rowsOf(run)?.[0]?.snapshot.screenVerdict, mail = outcomeOf(run);
      if (mail !== (!ok ? 'held' : noul >= jev.threshold ? 'rejected' : 'passed')) throw new Error(label + ': the mail is ' + mail);
      const row: J = { name: spec.name, outcome: call!.outcome, parses };
      if (recipe) Object.assign(row, { recipe, sha256: createHash('sha256').update(body).digest('hex'), length: body.length }); else row.hex = hex;
      const validUtf8 = Buffer.from(text).equals(body);
      if (!validUtf8) row.invalidUtf8 = true;
      if (parses) { const t = parseTraits(text); if (t.depth >= 100) row.depth = t.depth; if (t.overflow) row.overflow = true; if (t.loneSurrogate) row.loneSurrogate = true; }
      if (ok) {
        // As the run recorded them: the stored verdict when the mail passed, the call's log line when it was rejected.
        const score = verdict ? verdict.spam : line.score, ran = verdict ? verdict.model : line.model;
        if (String(score) !== String(noul) || line.score !== score || ran !== model) throw new Error(label + ': the run read ' + score + ' and ' + ran + ', the expression ' + noul + ' and ' + model);
        Object.assign(row, { score, scoreText: String(score), model: ran, mail });
      } else if (verdict || line.score !== undefined) throw new Error(label + ': an invalid answer left a score.');
      if (recipe && !Buffer.concat((JSON.parse(JSON.stringify(row.recipe)) as Piece[]).map(([t, n]) => Buffer.from(t.repeat(n)))).equals(body)) throw new Error(label + ': the recipe does not rebuild the bytes.');
      rows.push(row);
    }
  } finally { measuring = false; }
  const bodies = specs.map(x => bytesOf(x.body)), small = parsedUnder(200, bodies), usual = parsedUnder(984, bodies);
  if (small.d >= usual.d / 2) throw new Error('responses.parse: --stack-size=200 did not shorten the stack: ' + small.d + ' and ' + usual.d + ' calls.');
  rows.forEach((r, i) => { if (!!small.parses[i] !== r.parses || !!usual.parses[i] !== r.parses) throw new Error('responses.parse ' + JSON.stringify(r.name) + ': JSON.parse answers differently under another stack size.'); });
  if (rows.length < 300) throw new Error('responses.parse has ' + rows.length + ' rows.');
  const strict = rows.filter(r => r.parses && !r.invalidUtf8), count = (test: (r: J) => boolean) => strict.filter(test).length;
  const deep = (r: J) => r.depth > 127, at = (r: J) => r.depth > 128;
  return { rows, table: {
    fields: {
      about: 'how TypeScript reads a classifier answer: each row is the body of an HTTP 200 answer, sent through the real code path with Jev alone (the send of responses.requestBody, no Idempotency-Key); outcome is the call record\'s. The generator works out JSON.parse(Buffer.from(hex, "hex").toString()), parsed?.answers?.harm?.noul and parsed?.model apart from the run and checks that the run agrees. These runs\' requests are checked but not counted in request.classifiers.*.sent.requests',
      hex: 'the body\'s bytes; absent with a recipe', recipe: 'for bodies over 2 KiB and the nesting rows: [[text, times], ...], the body being each text repeated times times, in order, as UTF-8; sha256 (of the bytes) and length (bytes) come with it and the generator checks that the recipe rebuilds the bytes',
      outcome: 'ok or invalid; an invalid answer holds the mail', parses: 'whether JSON.parse accepts the decoded text (from the expression; the run cannot tell a text that does not parse from one that parses without a score)',
      score: 'ok rows: the score as the run stored it, a JSON number, and scoreText the shortest string that reads back to it; a score of -0 is valid and stored as 0 (JSON.stringify), so both are 0', model: 'ok rows: the model the verdict names (the answer\'s, or the configured one)', mail: 'ok rows: passed, or rejected when score >= the Jev threshold (0.7, reject mode)',
      traits: 'on rows that parse: depth (nested containers, from 100 up), overflow (a number literal past the double range), loneSurrogate (a string or key with one after unescaping); invalidUtf8 (any row: the bytes are not valid UTF-8, which TypeScript reads as U+FFFD)',
      nesting: 'depth is no limit within the cap (the deepest row that parses is counts.deepest): every generation reads every row with JSON.parse in a Node started with --stack-size=200 and in one with --stack-size=984, and fails unless both agree with parses, no error but a SyntaxError appears, and a plain recursion in the first gets less than half as deep (so the smaller stack is in force)',
      aliases: 'names whose bytes another row already has, and that row\'s name',
      over: 'the one row over 32,768 bytes is invalid because reading stops, whatever JSON.parse would say',
    },
    counts: { rows: rows.length, ok: rows.filter(r => r.outcome === 'ok').length, invalid: rows.filter(r => r.outcome === 'invalid').length, parses: rows.filter(r => r.parses).length, parsesAsStrictJson: strict.length, deepest: Math.max(...rows.map(r => r.depth ?? 0)),
      strictJsonRefusedBy: { note: 'rows whose bytes are strict RFC 8259 JSON that JSON.parse accepts, refused by a parser with the named limit', nestingOver127: count(deep), nestingOver128: count(at), loneSurrogates: count(r => !!r.loneSurrogate), overflowingNumbers: count(r => !!r.overflow), anyWithNestingOver127: count(r => deep(r) || r.loneSurrogate || r.overflow), anyWithNestingOver128: count(r => at(r) || r.loneSurrogate || r.overflow), anyWithNestingOver128AndOk: count(r => (at(r) || r.loneSurrogate || r.overflow) && r.outcome === 'ok') } },
    aliases: parseAliases,
    rows: PARSE_ROWS_MARK.slice(1, -1),
  } };
}
async function classifierFile(prod: Config) {
  const table = await responseTable(prod), failover = await failoverTable(), parse = await parseTable(prod), measured = await measureClassifier(prod), facts = requestFacts(measured);
  return stableLined({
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
    responses: { configuration: 'policy-prod.json with Jev alone (no JevF key): every failure holds the mail (202, screened=false, no wake)', table: lined(table), parse: parse.table, requestBody: requestBody(),
      logs: 'table[].logs and failover cases[].logs: the CONTENT_* lines TypeScript logged, in order, with their deterministic fields: one CONTENT_SCREEN_CALL per request (warn unless ok) and, for held mail, CONTENT_SCREEN_HELD with the last failure\'s message; table[].call and failover cases[].callRecords: the content_screen_calls row each request still writes, failed ones included, with its outcome (ok, timeout, network, invalid, http_<status>)' },
    failover: {
      rule: 'with a JevF key, a JevF failure fails over to Jev (the same request body but for model) when it is a timeout, a network failure, an invalid answer, or HTTP 401, 402, 403, 429, 451 or >= 500; any other failure (other 3xx and 4xx) holds the mail without asking Jev. Each window fails over on its own.',
      breakerRule: 'one breaker per (primary, endpoint, model) per process: 3 tripping failures in a row (every failover failure but HTTP 451) open it; while open (60 s) windows go straight to Jev; then one probe: success closes it, failure opens it for 60 s more. A non-failover failure counts as a success (resets the count); HTTP 451 leaves the count as it was.',
      concurrency: 'JevF as primary: Jev as the fallback keeps the window concurrency (4 per message); with Jev primary and JevF fallback, at most min(2, JEVF_MAX_CONCURRENCY) failover requests at once per runtime',
      ...failover, cases: lined(failover.cases), breaker: lined(failover.breaker), configuration: { ...failover.configuration, ...measured.numbers },
    },
    outOfScope: 'batch sends: after 4 unavailable answers in a row (BATCH_SCREEN_CONCURRENCY) the rest of the batch is held without asking (front-door.ts); a single send makes one task, so it never applies',
  }).replace(PARSE_ROWS_MARK, () => '[\n' + parse.rows.map(r => '        ' + JSON.stringify(sortKeys(r))).join(',\n') + '\n      ]');
}

// ----- 6. Refusals (refusals.json) ---------------------------------------------------------------------------------------
type Decision = { code: string; variant: string; value: J; body?: J; byoAtAdmission?: boolean; scope?: 'anyone'; defensive?: string };
const billingGate = (availableUc: string, requiredUc: string, more: J = {}) => ({ mode: 'prepaid', enforcement: 'enforce', balanceUc: availableUc, promoUc: '0', openUc: '0', availableUc, freeSentLeft: 0, freeReceivedLeft: 0, monthCostUc: '0', monthWouldBeUc: '0', unpaidSince: null,
  receiveHold: false, receiveHeld: false, canRecharge: false, thresholdUc: '0', ok: false, enforced: true, requiredUc, ...more });
/** Every decision send_admission can return refused that refusal() handles, with realistic detail fields. */
function decisions(builtinHost: string, caps: Record<'members' | 'anyone', { perMinute: number; perDay: number }>): Decision[] {
  const out: Decision[] = [], add = (code: string, variant: string, more: J = {}, rest: Partial<Decision> = {}) => out.push({ code, variant, value: { billing: null, ...more, allowed: false, code }, ...rest });
  const own = { from: 'sender@' + builtinHost }, at = '2026-11-30T10:00:00.123456+00:00', item = { item: 0 }, host = { item: 0, host: builtinHost };
  for (const [n, a, r] of [['empty', '0', '40000'], ['negative', '-1234567890', '40000'], ['a fraction of a cent left', '39999', '40000'], ['a large requirement', '250000000', '98765432100'], ['one micro-cent', '1', '2'], ['a negative fraction', '-1', '40000'], ['minus a whole dollar', '-100000000', '100000000'], ['thousands', '-123456789012345', '123456789012345']] as const) add('BALANCE_EXHAUSTED', n, { billing: billingGate(a, r) });
  const why = ['Hosted sending is paused while we review this workspace.', 'Too many bounces: 5.2% of 1,000.', 'Quote " backslash \\ slash / <b>and &, é, 😀\nline   tab\t', ''];
  const NO_REASON = { defensive: 'the SQL answers this code only with a reason (501_marketing_ramp.sql:363, 444: IS NOT NULL)' };
  add('HOSTED_SENDING_PAUSED', 'no reason', { reason: null }, NO_REASON); for (const [i, reason] of why.entries()) add('HOSTED_SENDING_PAUSED', 'reason ' + (i + 1), { reason }); add('HOSTED_SENDING_PAUSED', 'the connection is paused', { ...item, reason: why[0] });
  add('HOSTED_SENDING_PAUSED', 'shadow billing would refuse too', { reason: null, billing: billingGate('-5', '40000', { enforcement: 'shadow', enforced: false }) }, NO_REASON);
  add('HOSTED_SENDING_PAUSED', 'a reason, shadow billing would refuse too', { reason: why[0], billing: billingGate('-5', '40000', { enforcement: 'shadow', enforced: false }) });
  add('MARKETING_HELD', 'no reason', { reason: null }); add('MARKETING_HELD', 'a reason', { reason: 'A campaign bounced at 6%.' });
  const ten = { to: Array.from({ length: 10 }, (_, i) => 'reader' + i + '@example.net') };
  add('SEND_LIMIT_REACHED', 'day', { window: 'day', reserved: false, allowance: allowance(), incoming: 1, marketing: 0 }); add('SEND_LIMIT_REACHED', 'day, nothing expires', { window: 'day', reserved: false, allowance: allowance({ resetAt: null }), incoming: 1, marketing: 0 });
  add('SEND_LIMIT_REACHED', 'day, more than the limit', { window: 'day', reserved: false, allowance: allowance({ cap: 5, marketingCap: 5, used: 0, resetAt: null }), incoming: 10, marketing: 0 }, { body: ten }); add('SEND_LIMIT_REACHED', 'day, a limit of none', { window: 'day', reserved: false, allowance: allowance({ cap: 0, marketingCap: 0, used: 0, resetAt: null }), incoming: 1, marketing: 0 });
  add('SEND_LIMIT_REACHED', 'day, thousands', { window: 'day', reserved: false, allowance: allowance({ cap: 50000, marketingCap: 45000, used: 49999 }), incoming: 10, marketing: 0 }, { body: ten });
  add('SEND_LIMIT_REACHED', 'day, the reserve (bulk evidence)', { window: 'day', reserved: true, allowance: allowance({ used: 445 }), incoming: 10, marketing: 10 }, { body: ten }); add('SEND_LIMIT_REACHED', 'day, the reserve, more than it', { window: 'day', reserved: true, allowance: allowance({ cap: 100, marketingCap: 5, used: 0 }), incoming: 10, marketing: 10 }, { body: ten });
  add('SEND_LIMIT_REACHED', 'hour (bulk evidence)', { window: 'hour', allowance: allowance({ used: 100, marketingHourUsed: 1250, marketingHourCap: 1250 }), incoming: 10, marketing: 10 }, { body: ten }); add('SEND_LIMIT_REACHED', 'hour, more than it', { window: 'hour', allowance: allowance({ used: 0, marketingHourUsed: 0, marketingHourCap: 5 }), incoming: 10, marketing: 10 }, { body: ten });
  add('RAMP_LIMIT_REACHED', 'now', { scheduled: false, step: 2, steps: 5, cap: 1000, used: 990, fits: 10, marketing: 25, backlog: null, budget: null, resetAt: at, retryAfter: 1234 }); add('RAMP_LIMIT_REACHED', 'now, none fit', { scheduled: false, step: 1, steps: 5, cap: 250, used: 250, fits: 0, marketing: 1, backlog: null, budget: null, resetAt: at, retryAfter: 1 });
  add('RAMP_LIMIT_REACHED', 'scheduled, over the step', { scheduled: true, step: 1, steps: 5, cap: 250, used: 0, fits: 250, marketing: 251, backlog: 0, budget: 6000, resetAt: at, retryAfter: 60 }); add('RAMP_LIMIT_REACHED', 'scheduled, over the day', { scheduled: true, step: 1, steps: 5, cap: 250, used: 0, fits: 250, marketing: 10, backlog: 5995, budget: 6000, resetAt: at, retryAfter: 60 });
  for (const c of ['LIST_QUALITY', 'BOUNCE_RATE_HIGH', 'COMPLAINT_RATE_HIGH', 'BLOCKLISTED']) add('RAMP_PAUSED', c, { campaignId: 'campaign_' + 'a1'.repeat(16), pauseCode: c });
  add('INVALID_SCHEDULE', 'only'); add('SCHEDULED_EMAIL_LIMIT_EXCEEDED', 'only', { cap: 100000 }); add('PENDING_EMAIL_LIMIT_EXCEEDED', 'the floor', { cap: 10000 }); add('PENDING_EMAIL_LIMIT_EXCEEDED', 'the ceiling', { cap: 200000 }); add('REGION_SETTINGS_NOT_INITIALIZED', 'only');
  for (const c of ['SENDER_DOMAIN_FORBIDDEN', 'PLATFORM_SENDER_REFUSED', 'SENDER_DOMAIN_NOT_VERIFIED', 'TRUSTED_POOL_DISABLED', 'REGION_NOT_CONFIGURED', 'SES_SETUP_REQUIRED', 'DUPLICATE_ATTACHMENT', 'ATTACHMENT_NOT_FOUND', 'ATTACHMENT_LIMIT_EXCEEDED', 'DUPLICATE_CONTENT_ID', 'ATTACHMENT_METADATA_INVALID', 'ENCODED_MESSAGE_TOO_LARGE']) add(c, 'only', item);
  add('SENDER_REGION_MISMATCH', 'only', item, { body: { region: 'us-west-2' } }); add('CONNECTION_REQUIRED', 'regional', { ...item, regional: true }); add('CONNECTION_REQUIRED', 'not regional', { ...item, regional: false });
  // Senders (migration 624): a workspace with a child, its sender the From domain's.
  const child = 'snd_' + 'a1'.repeat(16), sibling = 'snd_' + 'b2'.repeat(16);
  add('SENDER_DOMAIN_NOT_ASSIGNED', 'assigned to a child, sent as the root', { ...item, sender: null, owner: child }); add('SENDER_DOMAIN_NOT_ASSIGNED', 'not assigned to the child sending', { ...item, sender: sibling, owner: null });
  add('SENDER_DOMAIN_NOT_ASSIGNED', "another child's", { ...item, sender: sibling, owner: child }); add('SENDER_PAUSED', 'only', { sender: child }); add('SENDER_NOT_FOUND', 'only');
  add('SENDER_LIMIT_REACHED', 'only', { sender: child, cap: 100, used: 100, incoming: 1, resetAt: at }); add('SENDER_LIMIT_REACHED', 'more than the limit', { sender: child, cap: 5, used: 0, incoming: 10, resetAt: at }, { body: ten });
  add('TENANT_NOT_READY', 'being set up', { ...item, failed: false }); add('TENANT_NOT_READY', 'failed', { ...item, failed: true }); add('TENANT_NOT_READY', 'no state', { ...item, failed: null }); add('BULK_DMARC_REQUIRED', 'only', { ...item, host: 'sub.hosted.example' });
  for (const c of ['HOSTED_AUTO_PAUSE_REQUIRED', 'CAMPAIGN_PENDING_LIMIT_EXCEEDED', 'SENDER_BINDING_CHANGED', 'NOT_FOUND', 'CAMPAIGN_ARCHIVED', 'CAMPAIGN_LOCKED']) add(c, 'only');
  add('BUILTIN_DOMAIN_RECIPIENT', 'only', host, { body: own }); add('BUILTIN_DOMAIN_LIMIT', 'minute', { ...host, window: 'minute', cap: caps.members.perMinute, resetAt: at }, { body: own }); add('BUILTIN_DOMAIN_LIMIT', 'day', { ...host, window: 'day', cap: caps.members.perDay, resetAt: at }, { body: own });
  for (const field of ['from', 'campaign', 'scheduledAt', 'kind', 'attachments']) add('BUILTIN_DOMAIN_UNSUPPORTED', field, { ...host, field }, { body: own });
  add('BUILTIN_DOMAIN_UNAVAILABLE', 'only', host, { body: own }); add('BUILTIN_DOMAIN_REVOKED', 'only', host, { body: own }); add('OWN_DOMAIN_VERIFIED', 'only', { item: 0, host: 'own.example', builtin: builtinHost }, { body: own });
  // The rows from here on only vary what the formatters read, so their allowance and billing hold just those keys (fields.brief).
  const briefGate = (availableUc: string, requiredUc: string) => ({ mode: 'prepaid', enforcement: 'enforce', enforced: true, ok: false, availableUc, requiredUc });
  const briefAllowance = (more: J = {}) => ({ cap: 500, marketingCap: 450, used: 500, resetAt: '2026-11-30T10:00:00+00:00', ...more }), hourly = (more: J = {}) => briefAllowance({ used: 0, marketingHourCap: 125, marketingHourUsed: 0, marketingHourResetAt: '2026-11-29T16:00:00+00:00', ...more });
  // Every branch of the formatters. formatUsd: 4 decimals when 0 < |v| < 1,000,000 micro-cents, else 2, rounded half up, grouped.
  for (const v of ['4999', '5000', '14999', '15000', '994999', '995000', '999999', '1000000', '1499999', '1500000', '99499999', '99500000', '99999499999', '99999500000', '99999999499999', '99999999500000', '9223372036854775807']) add('BALANCE_EXHAUSTED', 'required ' + v + ', available minus that', { billing: briefGate('-' + v, v) });
  for (const v of ['999999', '1000000', '995000', '1500000', '99999500000']) add('BALANCE_EXHAUSTED', 'available ' + v, { billing: briefGate(v, '9000000000000') });
  add('BALANCE_EXHAUSTED', 'nothing required, in debt', { billing: briefGate('-1000000', '0') });
  // Counts: used is grouped, the limits are not; a whole-hour reset in each month (and on each weekday), another year, a leap day.
  for (const used of [0, 1, 999, 1000, 999999, 1000000, 1234567890]) add('SEND_LIMIT_REACHED', 'day, used ' + used, { window: 'day', reserved: false, allowance: briefAllowance({ cap: used, marketingCap: used, used, resetAt: null }), incoming: 1, marketing: 0 });
  for (const cap of [999, 1000, 1000000]) { add('SEND_LIMIT_REACHED', 'day, the reserve at ' + cap, { window: 'day', reserved: true, allowance: briefAllowance({ cap: 2000000, marketingCap: cap, used: cap }), incoming: 10, marketing: 10 }, { body: ten }); add('SEND_LIMIT_REACHED', 'hour, a limit of ' + cap, { window: 'hour', allowance: hourly({ marketingHourUsed: cap, marketingHourCap: cap }), incoming: 10, marketing: 10 }, { body: ten }); }
  add('SEND_LIMIT_REACHED', 'hour, some used', { window: 'hour', allowance: hourly({ marketingHourUsed: 1241, marketingHourCap: 1250 }), incoming: 10, marketing: 10 }, { body: ten }); add('SEND_LIMIT_REACHED', 'hour, exactly the limit', { window: 'hour', allowance: hourly({ marketingHourUsed: 25, marketingHourCap: 25 }), incoming: 25, marketing: 25 }, { body: { to: Array.from({ length: 25 }, (_, i) => 'reader' + i + '@example.net') } });
  add('SEND_LIMIT_REACHED', 'day, exactly the limit', { window: 'day', reserved: false, allowance: briefAllowance({ cap: 10, marketingCap: 10, used: 1, resetAt: null }), incoming: 10, marketing: 0 }, { body: ten });
  const times = ['2026-12-31T23:00:00+00:00', '2027-01-01T00:00:00+00:00', '2027-02-03T04:00:00+00:00', '2028-02-29T12:00:00+00:00', '2027-06-14T13:00:00+00:00'];
  // Times with a fraction, as the database's clock has them.
  const fractions = ['2027-03-09T09:00:00.5+00:00', '2027-04-30T10:00:00.1+00:00', '2027-05-01T01:00:00.0004+00:00', '2027-07-04T22:00:59.9995+00:00', '2027-08-11T11:00:00.000999+00:00', '2027-09-30T20:59:59.999999+00:00', '2027-10-05T05:00:00.12+00:00', '2027-11-11T18:00:00+00:00', '2026-12-31T23:59:59.999999+00:00', '2027-01-01T00:00:00.000001+00:00'];
  const everyTime = [...times, ...fractions].map(x => new Date(x));
  if (new Set(everyTime.map(x => x.getUTCMonth())).size !== 12 || new Set(everyTime.map(x => x.getUTCDay())).size !== 7) throw new Error('refusals: the reset times miss a month or a weekday.');
  for (const resetAt of times) add('SEND_LIMIT_REACHED', 'day, resets ' + resetAt, { window: 'day', reserved: false, allowance: briefAllowance({ resetAt }), incoming: 1, marketing: 0 });
  add('SEND_LIMIT_REACHED', 'hour, resets in another year', { window: 'hour', allowance: hourly({ marketingHourUsed: 125, marketingHourResetAt: '2027-01-01T00:00:00+00:00' }), incoming: 10, marketing: 10 }, { body: ten });
  for (const x of fractions) add('BUILTIN_DOMAIN_LIMIT', 'minute, resets ' + x, { ...host, window: 'minute', cap: caps.members.perMinute, resetAt: x }, { body: own });
  for (const x of ['2027-07-04T22:00:59.9995+00:00', '2026-12-31T23:59:59.999999+00:00', '2027-01-01T00:05:00+00:00']) add('RAMP_LIMIT_REACHED', 'now, opens ' + x, { scheduled: false, step: 1, steps: 5, cap: 250, used: 250, fits: 0, marketing: 1, backlog: null, budget: null, resetAt: x, retryAfter: 59 });
  add('BUILTIN_DOMAIN_LIMIT', 'day, resets in another year', { ...host, window: 'day', cap: caps.members.perDay, resetAt: '2027-01-01T00:00:00.25+00:00' }, { body: own });
  for (const k of [999, 1000, 1000000]) { add('RAMP_LIMIT_REACHED', 'now, ' + k + ' fit', { scheduled: false, step: 5, steps: 5, cap: k, used: 0, fits: k, marketing: k + 1, backlog: null, budget: null, resetAt: at, retryAfter: 3600 }); add('RAMP_LIMIT_REACHED', 'scheduled, over the step of ' + k, { scheduled: true, step: 3, steps: 5, cap: k, used: 0, fits: k, marketing: k + 1, backlog: 0, budget: 24 * k, resetAt: at, retryAfter: 60 });
    if (k !== 1000000) add('RAMP_LIMIT_REACHED', 'scheduled, a backlog of ' + k, { scheduled: true, step: 3, steps: 5, cap: k, used: 0, fits: k, marketing: 1, backlog: k, budget: k, resetAt: at, retryAfter: 60 }); add('SCHEDULED_EMAIL_LIMIT_EXCEEDED', 'a limit of ' + k, { cap: k }); add('PENDING_EMAIL_LIMIT_EXCEEDED', 'an override of ' + k, { cap: k }); }
  add('RAMP_LIMIT_REACHED', 'now, what is asked fits', { scheduled: false, step: 1, steps: 5, cap: 250, used: 0, fits: 250, marketing: 250, backlog: null, budget: null, resetAt: at, retryAfter: 60 }, { defensive: 'the SQL answers it only when more is asked than fits' });
  for (const [n, retryAfter] of [['0', 0], ['a fraction', 0.2], ['negative', -5], ['1.2', 1.2], ['1.0', 1.0], ['2.0', 2.0], ['59.999', 59.999]] as const) add('RAMP_LIMIT_REACHED', 'now, retry after ' + n, { scheduled: false, step: 1, steps: 5, cap: 250, used: 250, fits: 0, marketing: 1, backlog: null, budget: null, resetAt: at, retryAfter }, { defensive: 'the SQL answers a whole number of at least 1' });
  add('RAMP_LIMIT_REACHED', 'now, retry after a day', { scheduled: false, step: 1, steps: 5, cap: 250, used: 250, fits: 0, marketing: 1, backlog: null, budget: null, resetAt: at, retryAfter: 86400 }); add('PENDING_EMAIL_LIMIT_EXCEEDED', 'an override of none', { cap: 0 });
  // The other send scope, whose numbers and words the built-in refusals take from the configuration.
  for (const window of ['minute', 'day'] as const) add('BUILTIN_DOMAIN_LIMIT', window + ', anyone scope', { ...host, window, cap: window === 'minute' ? caps.anyone.perMinute : caps.anyone.perDay, resetAt: at }, { body: own, scope: 'anyone' });
  add('BUILTIN_DOMAIN_UNSUPPORTED', 'from, anyone scope', { ...host, field: 'from' }, { body: own, scope: 'anyone' });
  for (const [n, text] of [['999 bytes over', 'x'.repeat(65_536 + 999)], ['1,000 bytes over', 'x'.repeat(65_536 + 1000)], ['1,200,000 bytes', '€'.repeat(400_000)]] as const) add('CONTENT_TOO_LARGE_TO_SCREEN', n, item, { body: { text }, byoAtAdmission: true });
  // Content TypeScript found itself: the error it kept is thrown as found.
  add('INVALID_CONTENT', 'too many headers', item, { body: { headers: Array.from({ length: 15 }, (_, i) => ({ name: 'X-Fixture-' + i, value: String(i) })), unsubscribe: { url: 'https://example.com/u' } } });
  add('CONTENT_TOO_LARGE_TO_SCREEN', 'one byte over', item, { body: { text: 'x'.repeat(65_537) }, byoAtAdmission: true }); add('CONTENT_TOO_LARGE_TO_SCREEN', 'well over', item, { body: { text: 'y'.repeat(99_999) }, byoAtAdmission: true });
  return out;
}
const NO_ATTACHMENTS = 'not reachable: no attachments', NO_CAMPAIGN = "not reachable: a campaign's stage", MARKETING_KIND = 'not reachable: only kind marketing asks the ramp';
/** Whether a single text-only transactional Hosted send can be answered it, read from send_admission (the latest migration). */
const REACH: Record<string, string> = {
  BALANCE_EXHAUSTED: 'reachable', HOSTED_SENDING_PAUSED: 'reachable', MARKETING_HELD: 'reachable: with bulk evidence (bulkEvidence), which is charged as marketing', SEND_LIMIT_REACHED: 'reachable: the day window; the reserve and the hour window only with bulk evidence', RAMP_LIMIT_REACHED: MARKETING_KIND, RAMP_PAUSED: MARKETING_KIND,
  INVALID_SCHEDULE: 'not reachable: needs scheduledAt', SCHEDULED_EMAIL_LIMIT_EXCEEDED: 'not reachable: needs scheduledAt', PENDING_EMAIL_LIMIT_EXCEEDED: 'reachable', REGION_SETTINGS_NOT_INITIALIZED: 'reachable: a workspace without ses_installation_settings', SENDER_DOMAIN_FORBIDDEN: 'reachable: a key with sender domains', PLATFORM_SENDER_REFUSED: 'reachable', SENDER_DOMAIN_NOT_VERIFIED: 'reachable',
  SENDER_REGION_MISMATCH: 'reachable: with region', CONNECTION_REQUIRED: 'reachable: the regional variant', TRUSTED_POOL_DISABLED: 'not reachable: NIGHTMAIL_TRUSTED_POOL is true in the vars', TENANT_NOT_READY: 'reachable', BULK_DMARC_REQUIRED: 'reachable: from 5,000 recipients in 24 hours', REGION_NOT_CONFIGURED: 'not reachable: regional sending is on', SES_SETUP_REQUIRED: 'not reachable: self-hosted only',
  DUPLICATE_ATTACHMENT: NO_ATTACHMENTS, ATTACHMENT_NOT_FOUND: NO_ATTACHMENTS, ATTACHMENT_LIMIT_EXCEEDED: NO_ATTACHMENTS, DUPLICATE_CONTENT_ID: NO_ATTACHMENTS, ATTACHMENT_METADATA_INVALID: NO_ATTACHMENTS, ENCODED_MESSAGE_TOO_LARGE: 'not reachable: the schema bounds the text to 512 Ki characters, far below 40 MB encoded',
  HOSTED_AUTO_PAUSE_REQUIRED: NO_CAMPAIGN, CAMPAIGN_PENDING_LIMIT_EXCEEDED: NO_CAMPAIGN, SENDER_BINDING_CHANGED: NO_CAMPAIGN, NOT_FOUND: NO_CAMPAIGN, CAMPAIGN_ARCHIVED: NO_CAMPAIGN, CAMPAIGN_LOCKED: NO_CAMPAIGN,
  BUILTIN_DOMAIN_RECIPIENT: 'reachable: a built-in sender, only in a race (assertBuiltinRecipients refuses first, with its own body)', BUILTIN_DOMAIN_LIMIT: 'reachable: a built-in sender', BUILTIN_DOMAIN_UNSUPPORTED: 'not reachable: assertBuiltinInput refuses the same sends first, with its own body', BUILTIN_DOMAIN_UNAVAILABLE: "reachable: only a workspace whose built-in domain the configuration's parent no longer matches", BUILTIN_DOMAIN_REVOKED: 'reachable: a built-in sender', OWN_DOMAIN_VERIFIED: 'reachable: a built-in sender, only in a race (assertBuiltinStillSends refuses first, with its own body)',
  INVALID_CONTENT: 'reachable: more than 15 headers, the unsubscribe headers included (TOO_MANY_HEADERS)', CONTENT_TOO_LARGE_TO_SCREEN: 'reachable',
  SENDER_DOMAIN_NOT_ASSIGNED: 'reachable: a workspace with a child sender, from a domain assigned to the child', SENDER_PAUSED: 'not reachable: needs a sender named (senderId, or a key made for one)',
  SENDER_LIMIT_REACHED: 'not reachable: needs a sender named (senderId, or a key made for one)', SENDER_NOT_FOUND: 'not reachable: needs a sender named (senderId, or a key made for one)',
};
/** The codes of a switch in the source, between two marks; every case must be one this reads. */
function casesOf(file: string, from: string, to: string) {
  const source = readFileSync(API + file, 'utf8'), a = source.indexOf(from), b = source.indexOf(to, a), text = source.slice(a, b), found = [...text.matchAll(/\bcase '([A-Z_]+)'\s*:/g)].map(m => m[1]!);
  if (a < 0 || b < 0 || !found.length || [...text.matchAll(/\bcase\s+\S+\s*:/g)].length !== found.length) throw new Error(file + ': the cases of ' + from + ' are not all readable.');
  return found;
}
/** The codes the latest definition of a SQL function returns. */
function sqlCodes(fn: string) {
  const starts = new RegExp('CREATE (OR REPLACE )?FUNCTION ' + fn + '\\('), read = (f: string) => readFileSync(API + 'migrations/' + f, 'utf8');
  const file = readdirSync(API + 'migrations').filter(f => /^\d+_.*\.sql$/.test(f)).sort((a, b) => parseInt(a, 10) - parseInt(b, 10) || (a < b ? -1 : 1)).filter(f => starts.test(read(f))).at(-1)!, source = read(file), a = source.search(starts), body = source.slice(a, source.indexOf('END $$;', a));
  return { file, codes: [...new Set([...body.matchAll(/'code','([A-Z_]+)'/g)].map(m => m[1]!))].sort() };
}
async function refusalsFile(prod: Config) {
  const anyone = loadConfig(stageEnv('prod', { NIGHTMAIL_BUILTIN_SEND_SCOPE: 'anyone' })), caps = { members: (await policyFor(prod)).builtin, anyone: (await policyFor(anyone)).builtin };
  if (caps.members?.scope !== 'members' || caps.anyone?.scope !== 'anyone') throw new Error('refusals: the built-in policies are not members and anyone.');
  const builtinHost = 'acme.' + prod.builtinDomain, all = decisions(builtinHost, caps), cases = casesOf('src/sending/admission.ts', 'export function refusal(', 'Unknown admission refusal');
  const builtinCases = casesOf('src/domains/builtin-domain.ts', 'export function builtinRefusal(', 'default: return new ApiError'), admissionSql = sqlCodes('send_admission'), rampSql = sqlCodes('ramp_refusal');
  const missing = (a: string[], b: string[]) => [...new Set(a)].filter(c => !b.includes(c)), covered = all.map(d => d.code), sqlAll = [...admissionSql.codes, ...rampSql.codes];
  const problems: [string, string[]][] = [['no decision for', missing(cases, covered)], ['not handled by refusal()', missing(covered, cases)], ['no reachability for', missing(cases, Object.keys(REACH))], ['reachability for an unknown code', missing(Object.keys(REACH), cases)],
    ['in SQL but not in refusal()', missing(sqlAll, cases)], ['in refusal() but not in SQL', missing(cases, sqlAll)], ['in builtinRefusal but not in refusal()', missing(builtinCases, cases)]];
  for (const [what, list] of problems) if (list.length) throw new Error('refusals: ' + what + ': ' + list.join(', '));
  const sequences: Record<string, J> = {}, sets = new Map<string, string>(), rows: J[] = [], answered: Record<string, Set<string>> = {}, names = new Set<string>();
  const setOf = (value: J) => { const k = JSON.stringify(value); let id = sets.get(k); if (!id) { id = 'S' + (sets.size + 1); sets.set(k, id); sequences[id] = value; } return id; };
  let n = 0;
  /** Runs one case in each of its places, with and without a key: one row, its answer the same in every run or per run. */
  const record = async (head: J, places: readonly string[], of: (place: string) => Partial<Scenario>, body: string, requests: (place: string) => boolean, config = prod) => {
    const answers: Record<string, J> = {}, seqs: Record<string, string[]> = {};
    for (const place of places) for (const key of [false, true]) {
      const label = place + ', ' + (key ? 'key' : 'no key'), run = await send(config, scenario(ws('refusal', String(n++)), of(place)), body, key ? 'hosted-refusal-' + n : null, score(0.01));
      if (run.status < 400) throw new Error(JSON.stringify(head) + ' ' + label + ': answered ' + run.status);
      if (run.requests.length > 0 !== requests(place)) throw new Error(JSON.stringify(head) + ' ' + label + ': ' + run.requests.length + ' classifier requests.');
      const seq = sequence(run);
      if (key !== seq.includes('claim-release') || seq.includes('claim-complete') || seq.includes('wake') || (seq.filter(s => s === 'ROLLBACK').length === 1) !== (key && place === 'admission')) throw new Error(JSON.stringify(head) + ' ' + label + ': ' + seq.join());
      const extra = run.lines.filter(l => l.code && l.event !== 'request' && l.code !== 'CONTENT_SCREEN_CALL').map(l => ({ level: l.level, code: l.code })), request = run.lines.find(l => l.event === 'request');
      answers[label] = { status: run.status, headers: statusHeaders(run), response: placeheld(run.body, []), requestLog: { ...requestLine(run), ...(request.field ? { field: request.field } : {}) }, ...(extra.length ? { logs: extra } : {}) };
      seqs[label] = seq;
    }
    const list = Object.values(answers), one = list.every(a => JSON.stringify(a) === JSON.stringify(list[0])), text = JSON.parse(body).text as string;
    rows.push({ ...head, ...(body === BODY ? {} : { body: body.length > 2048 ? { text: text[0], times: text.length } : body }), ...(one ? list[0] : { answers }), sequences: setOf(seqs) });
    return list;
  };
  const decide = async (list: Decision[]) => { for (const d of list) {
    const name = d.code + ': ' + d.variant;
    if (names.has(name)) throw new Error('refusals: two rows named ' + name);
    names.add(name);
    const body = d.body ? JSON.stringify({ ...JSON.parse(BODY), ...d.body }) : BODY, list = await record({ code: d.code, variant: d.variant, decision: d.value, ...(d.scope ? { scope: d.scope } : {}), ...(d.defensive ? { defensive: d.defensive } : {}) }, ['precheck', 'admission'],
      place => ({ decision: { at: place as 'precheck' | 'admission', value: d.value }, ...(d.byoAtAdmission && place === 'admission' ? BYO : {}) }), body, place => place === 'admission' && !d.byoAtAdmission, d.scope ? anyone : prod);
    for (const a of list) (answered[d.code] ??= new Set()).add(JSON.parse(a.response).error.code);
  } };
  await decide(all.filter(d => !d.scope));
  const decided = rows.splice(0);
  for (const [variant, value] of [['a code refusal() does not know', { allowed: false, code: 'SOMETHING_NEW', item: 0, billing: null }], ['no code', { allowed: false, billing: null }]] as const)
    await record({ variant, decision: value }, ['precheck', 'admission'], place => ({ decision: { at: place as 'precheck' | 'admission', value } }), BODY, place => place === 'admission');
  const unknown = rows.splice(0);
  // The ineligible recipient: the eligibility statement's rows, and the admission statement's own.
  const source = readFileSync(API + 'src/sending/front-door.ts', 'utf8'), start = source.indexOf('export function recipientIneligibleReasonSql'), reasonSql = source.slice(start, source.indexOf('async function checkRecipientsEligible', start));
  const fixed = [...reasonSql.matchAll(/THEN '([a-z_]*[a-z])'/g)].map(m => m[1]!), risky = RISKS.map(r => 'risky_' + r);
  if (fixed.join() !== 'unsubscribed,contact_deleted,consent_missing,topic_unsubscribed' || !reasonSql.includes("coalesce(c.suppression_reason, 'suppressed')") || !reasonSql.includes("'risky_' || c.risk")) throw new Error('refusals: the ineligible reasons changed: ' + fixed.join());
  const suppressed = ['suppressed', 'hard_bounce', 'soft_bounce', 'complaint', 'transient', 'email_validation', 'manual'], two = JSON.stringify({ ...JSON.parse(BODY), to: ['a@example.net', 'B@example.net'], cc: ['c@example.net'] });
  const reason = (email: string, r: string) => ({ ord: 0, email, reason: r }), reader = 'reader@example.net';
  const ineligibles: [string, string, J[], string][] = [];
  for (const r of suppressed) ineligibles.push([r, 'reachable', [reason(reader, r)], BODY]);
  for (const r of [...fixed, ...risky]) ineligibles.push([r, 'not reachable: only kind marketing', [reason(reader, r)], BODY]);
  ineligibles.push(['two recipients', 'reachable', [reason('b@example.net', 'hard_bounce'), reason('c@example.net', 'complaint')], two], ['a free-text reason', 'reachable', [reason(reader, 'quote " and é')], BODY]);
  for (const [variant, reach, list, body] of ineligibles) await record({ variant, reach, rows: list }, ['eligibility', 'admission'], place => ({ ineligible: { at: place as 'eligibility' | 'admission', rows: list } }), body, place => place === 'admission');
  const ineligible = rows.splice(0);
  await decide(all.filter(d => d.scope)); // last, so the sequence names above stay
  decided.push(...rows.splice(0));
  // Bulk evidence: what the precheck's policy charges as marketing for transactional mail.
  const bulkEvidence: J[] = [], many = (k: number) => ({ to: Array.from({ length: k }, (_, i) => 'r' + i + '@example.net') });
  for (const [what, more] of [['1 recipient', {}], ['9 recipients', many(9)], ['10 recipients', many(10)], ['a List-Id header', { headers: [{ name: 'List-Id', value: '<x.example.com>' }] }], ['Precedence: bulk', { headers: [{ name: 'Precedence', value: 'bulk' }] }]] as [string, J][]) {
    const body = JSON.stringify({ ...JSON.parse(BODY), ...more }), run = await send(prod, scenario(ws('bulk', what)), body, null, score(0.01)), raw = paramOf(run, 'precheck', '{"limits":'), policy = raw ? JSON.parse(raw) : null;
    bulkEvidence.push(policy ? { what, body, cost: policy.cost, marketing: policy.marketing } : { what, body, refused: JSON.parse(run.body).error.code });
  }
  if (bulkEvidence[2].marketing !== 10 || bulkEvidence[1].marketing !== 0) throw new Error('bulk evidence changed: ' + JSON.stringify(bulkEvidence));
  const codes = cases.map(code => ({ code, reach: REACH[code], answers: [...answered[code]!].sort(), rows: decided.filter(r => r.code === code).length }));
  const lines = (list: J[]) => '[\n' + list.map(r => '    ' + JSON.stringify(sortKeys(r))).join(',\n') + '\n  ]', M = (s: string) => '<' + s + ', one per line>';
  let text = stable({
    generated: COMMAND + ' (in api/); do not edit',
    about: "every refusal the admission can answer on the single send, captured from the real app: the fake database's send_admission answers the decision once in the precheck and once in the admission statement, with and without an Idempotency-Key (4 runs a row), on the prod vars",
    fields: {
      send: "the request body when a row has no body; a row's body {text, times} is send with that character repeated as its text", decision: 'the JSON send_admission returned', answer: "status, headers (content-type, Retry-After, Allow and the Nightmail-Required-Permission header, names lower-cased), response (exact body, req_<ID> for the request id), requestLog (the request line's level, code, status and, when set, field) and logs (other lines): the same in all 4 runs, or per run under answers",
      sequences: 'the name of the statement sequences in sequences, by run; the classifier is asked before the admission statement (screen-calls-*)', transaction: 'in the admission with a key the refusal rolls the transaction back and then releases the claim; without a key there is no transaction',
      reach: 'codes[].reach: whether a single text-only transactional Hosted send can be answered it (read from the SQL in sqlFiles and the prod vars, not run)', answers: 'codes[].answers: the codes the responses carried', item: 'a single send ignores item', attachments: 'the attachment rows ran without attachments (with them, refusedAttachments reads the stored files first and answers every problem)',
      invalidContent: "INVALID_CONTENT and CONTENT_TOO_LARGE_TO_SCREEN throw the error TypeScript kept for the mail: the rows' bodies make it; in the admission the oversize mail ran on a bring-your-own connection without screen: true, the only way past the precheck",
      builtin: 'the built-in rows send from ' + builtinHost + ', so their sequences start with the built-in pre-queries', codes: "codes is read from refusal()'s switch (src/sending/admission.ts): generation fails when a case has no row or no reach, or when the SQL returns a code refusal() does not handle",
      scope: 'rows with scope anyone ran on the prod vars with NIGHTMAIL_BUILTIN_SEND_SCOPE=anyone; every other row on the prod vars (scope members), whose built-in caps in the decisions are the rendered policy\'s', brief: "rows that only vary a formatter's input carry an allowance or billing with just the keys the answer reads; the other rows carry every key the SQL returns", defensive: 'rows with defensive: a decision refusal() handles that the SQL cannot return, and why',
      limit: 'SEND_LIMIT_REACHED of the day window also runs limit-notice (manifest recordedSideEffects)', ineligible: "RECIPIENT_INELIGIBLE: rows are what the eligibility statement, or the admission statement's ineligible column, returned; suppression reasons are the contact's stored text",
    },
    send: BODY, sqlFiles: { send_admission: 'api/migrations/' + admissionSql.file, ramp_refusal: 'api/migrations/' + rampSql.file }, builtinRefusalCodes: builtinCases, counts: { codes: codes.length, rows: decided.length, unknown: unknown.length, ineligible: ineligible.length, runs: n }, sequences,
    bulkEvidence: M('bulk'), codes: M('codes'), rows: M('rows'), unknown: M('unknown'), ineligible: M('ineligible'),
  });
  for (const [k, list] of [['bulk', bulkEvidence], ['codes', codes], ['rows', decided], ['unknown', unknown], ['ineligible', ineligible]] as [string, J[]][]) text = text.replace(JSON.stringify(M(k)), () => lines(list));
  JSON.parse(text);
  return text;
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
  measuring = true; // the refusals' requests are checked, not counted in request.classifiers.*.sent.requests
  try { files[DIR + '/refusals.json'] = await refusalsFile(prod); } finally { measuring = false; }
  return { files, counts: { statements: MANIFEST.length, vectors: vectors.length, multiWindow: vectors.filter(v => (v.measure.windows ?? 0) > 1).length, oversize: vectors.filter(v => v.oversize).length, builtin: builtinCount(vectors) } };
}
