import { createRoute, z } from '@hono/zod-openapi';
import { and, asc, count, eq, gt, sql } from 'drizzle-orm';
import type { App, Ctx, DbExecutor } from '../core/types.js';
import { actor, lasting } from '../core/access.js';
import { ApiError, errors, notFound } from '../core/errors.js';
import { IdempotencyHeaders, idempotent, idempotentRequest } from '../core/idempotency.js';
import { IdParams, PageQuery, id, isoTime, json, page, response, security } from '../core/http.js';
import { utf8Bytes } from '../core/read-bounds.js';
import { paginate } from '../audience/schemas.js';
import { flows } from '../db/flows.js';
import { estimatedMaxSends, flowExample, flowJsonSchema } from './definition.js';
import { simulate } from './simulate.js';
import { flowDigest, validateDefinition } from './validate.js';
import { FLOW_LIMITS } from './limits.js';
import { Flow, FlowDraftInput, FlowSchemaResult, FlowSummary, FlowValidation, SimulateInput, SimulationResult } from './schemas.js';

const tags = ['Flows'];
type FlowRow = typeof flows.$inferSelect;
const summary = (row: FlowRow) => ({ id: row.id, workspaceId: row.workspaceId, name: row.name, state: row.state, revision: row.revision,
  // Activation, which sets these, comes later: until then a flow has no live version and no review.
  live: null, pendingReview: null, createdAt: isoTime(row.createdAt)!, updatedAt: isoTime(row.updatedAt)! });
const body = (row: FlowRow) => ({ ...summary(row), definition: row.draft });
const scoped = (workspaceId: string, flowId: string) => and(eq(flows.workspaceId, workspaceId), eq(flows.id, flowId));
const nameOf = (definition: Record<string, unknown>) => typeof definition.name === 'string' && definition.name.trim().length >= 1 && definition.name.length <= 120 ? definition.name : 'Untitled flow';
const DEPTH = 32;
/**
 * The bytes a JSON number takes in jsonb::text, which writes every numeric in full: 1e308 is 309 digits there. JSON.stringify
 * writes a number in fixed notation exactly as Postgres does unless it has an exponent, so only those are charged more.
 */
const numberBytes = (value: number) => {
  const text = JSON.stringify(value) ?? 'null', e = text.indexOf('e');
  return e < 0 ? text.length : e + Math.abs(Number(text.slice(e + 1))) + 2;
};
/**
 * A draft is stored as sent, valid or not, so it is bounded here: at most 64 KiB of compact JSON (numbers as wide as the
 * table stores them) and 32 levels deep, counted without recursion (checkDefinition reads it again, and the definition
 * itself is at most 6 levels). A list's or object's own brackets and commas are counted before any entry is looked at,
 * so a huge flat one is refused at once.
 */
export function boundedDraft(definition: Record<string, unknown>) {
  const limit = FLOW_LIMITS.definitionBytes, tooLarge = () => new ApiError(422, 'VALIDATION_FAILED', `A flow definition is at most ${limit / 1024} KiB of JSON.`, 'definition');
  let bytes = 0; const stack: [unknown, number][] = [[definition, 1]];
  while (stack.length) {
    const [value, depth] = stack.pop()!;
    if (depth > DEPTH) throw new ApiError(422, 'VALIDATION_FAILED', `A flow definition is at most ${DEPTH} levels deep.`, 'definition');
    if (Array.isArray(value)) {
      if ((bytes += 2 + Math.max(value.length - 1, 0)) > limit) throw tooLarge();
      for (let i = 0; i < value.length; i++) stack.push([value[i], depth + 1]);
    } else if (value !== null && typeof value === 'object') {
      if ((bytes += 2) > limit) throw tooLarge();
      let first = true;
      for (const key in value) {
        if (!Object.hasOwn(value, key)) continue;
        if ((bytes += utf8Bytes(JSON.stringify(key)) + (first ? 1 : 2)) > limit) throw tooLarge();
        first = false; stack.push([(value as Record<string, unknown>)[key], depth + 1]);
      }
    } else if ((bytes += typeof value === 'number' ? numberBytes(value) : utf8Bytes(JSON.stringify(value) ?? 'null')) > limit) throw tooLarge();
  }
  return definition;
}
/** The flows table's own bounds (migration 601), should a draft pass boundedDraft and still not fit: a refusal, not a failure. */
async function stored<T>(work: () => Promise<T>): Promise<T> {
  try { return await work(); } catch (error) {
    for (let e: unknown = error, i = 0; e instanceof Error && i < 5; e = e.cause, i++) {
      const { code, constraint } = e as { code?: unknown; constraint?: unknown };
      if (code === '23514' && (constraint === 'flows_draft_size' || constraint === 'flows_name_length')) throw new ApiError(422, 'VALIDATION_FAILED', 'This flow definition is too large to store. Remove steps or shorten text.', 'definition');
    }
    throw error;
  }
}
// Saving a flow outlives a temporary agent token (lastingRoute lists these routes for the MCP listing).
const manage = (c: Ctx) => { const a = actor(c, 'manage'); lasting(c, 'create or change flows'); return a; };
const versionConflict = (revision: number, sent: string) => new ApiError(409, 'VERSION_CONFLICT', `The draft is at revision ${revision}, not ${sent}. Read the flow again with getFlow, reapply your change and send its revision.`);
async function findFlow(db: DbExecutor, workspaceId: string, flowId: string, lock = false) {
  const query = db.select().from(flows).where(scoped(workspaceId, flowId));
  const [row] = await (lock ? query.for('update') : query);
  return row ?? notFound('Flow');
}

export function registerFlows(app: App) {
  // Before /v1/flows/{id}: schema is a path, not an ID.
  app.openapi(createRoute({ method: 'get', path: '/v1/flows/schema', operationId: 'getFlowSchema', tags, security, summary: 'Get the flow definition schema',
    description: 'The JSON Schema of exactly the flow definitions this release accepts, the limits a flow is held to, and an example to start from.',
    responses: { 200: response(FlowSchemaResult), ...errors } }), c => {
    actor(c);
    const { definitionBytes, steps, sends, waitMinMs, waitMaxMs, runMaxMs, flowsPerWorkspace, flowsPerTrigger, pilotEnrollments } = FLOW_LIMITS;
    return c.json({ schemaVersion: 1 as const, definition: flowJsonSchema(), limits: { definitionBytes, steps, sends, waitMinMs, waitMaxMs, runMaxMs, flowsPerWorkspace, activeFlowsPerEvent: flowsPerTrigger, pilotEnrollments }, example: flowExample() }, 200);
  });
  app.openapi(createRoute({ method: 'post', path: '/v1/flows', operationId: 'createFlow', tags, security, summary: 'Create a flow',
    description: `Save a new draft flow. The definition is stored as sent, even if it is incomplete; validateFlow and simulateFlow judge it, and nothing is sent until a person approves it. A workspace keeps at most ${FLOW_LIMITS.flowsPerWorkspace} flows.`,
    request: { headers: IdempotencyHeaders, body: json(FlowDraftInput) }, responses: { 201: response(Flow), ...errors } }), async c => {
    const a = manage(c), input = c.req.valid('json'), definition = boundedDraft(input.definition);
    // The key is claimed here, once the draft is bounded, not by the create middleware, which hashes a body before anything
    // has bounded it. Claim and flow commit together: a refusal or a failure leaves the key free for a retry.
    let replayed = false;
    const flow = await stored(() => idempotent(c.env.db, { ...idempotentRequest(c), workspaceId: a.workspaceId, actorKeyId: a.tokenId ?? a.keyId }, [input, a.permissions, a.domains], async tx => {
      // One workspace's creates take turns, so the limit is exact however many arrive at once.
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${'flows:' + a.workspaceId}, 0))`);
      const [{ n }] = await tx.select({ n: count() }).from(flows).where(eq(flows.workspaceId, a.workspaceId));
      if (n! >= FLOW_LIMITS.flowsPerWorkspace) throw new ApiError(409, 'FLOW_LIMIT_REACHED', `This workspace has ${FLOW_LIMITS.flowsPerWorkspace} flows, the most it may keep in this release. Change an existing draft instead.`);
      const [made] = await tx.insert(flows).values({ workspaceId: a.workspaceId, id: id('flw'), name: nameOf(definition), draft: definition, createdBy: a.userId ?? a.keyId }).returning();
      return body(made!);
    }, { replayed: async () => { replayed = true; } }));
    if (replayed) c.header('Idempotent-Replayed', 'true');
    c.header('ETag', `"${flow.revision}"`);
    return c.json(flow, 201);
  });
  app.openapi(createRoute({ method: 'get', path: '/v1/flows', operationId: 'listFlows', tags, security, summary: 'List flows', description: 'The workspace’s flows, without their definitions.',
    request: { query: PageQuery }, responses: { 200: response(page(FlowSummary)), ...errors } }), async c => {
    const a = actor(c), query = c.req.valid('query');
    const rows = await c.env.db.select().from(flows).where(and(eq(flows.workspaceId, a.workspaceId), query.cursor ? gt(flows.id, query.cursor) : undefined)).orderBy(asc(flows.id)).limit(query.limit + 1);
    return c.json(paginate(rows.map(summary), query.limit), 200);
  });
  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}', operationId: 'getFlow', tags, security, summary: 'Get a flow', description: 'A flow with its draft definition. Its revision is also the ETag.',
    request: { params: IdParams }, responses: { 200: response(Flow), ...errors } }), async c => {
    const a = actor(c), row = await findFlow(c.env.db, a.workspaceId, c.req.valid('param').id);
    c.header('ETag', `"${row.revision}"`);
    return c.json(body(row), 200);
  });
  app.openapi(createRoute({ method: 'put', path: '/v1/flows/{id}/draft', operationId: 'updateFlowDraft', tags, security, summary: 'Update a flow draft',
    description: 'Replace a flow’s draft definition. If-Match must carry the revision you read (409 VERSION_CONFLICT otherwise); the answer has the next one. What people are already enrolled in does not change.',
    request: { params: IdParams, headers: z.object({ 'if-match': z.string().max(32).describe('The revision you read, from getFlow or the last ETag, quoted or not.') }), body: json(FlowDraftInput) },
    responses: { 200: response(Flow), ...errors } }), async c => {
    const a = manage(c), flowId = c.req.valid('param').id, definition = boundedDraft(c.req.valid('json').definition);
    const sent = c.req.valid('header')['if-match'].replace(/^W\//, '').replace(/^"(.*)"$/, '$1');
    const row = await stored(() => c.env.db.transaction(async tx => {
      const found = await findFlow(tx, a.workspaceId, flowId, true);
      if (sent !== String(found.revision)) throw versionConflict(found.revision, sent);
      const [saved] = await tx.update(flows).set({ draft: definition, name: nameOf(definition), revision: found.revision + 1, updatedAt: sql`now()` }).where(scoped(a.workspaceId, flowId)).returning();
      return saved!;
    }));
    c.header('ETag', `"${row.revision}"`);
    return c.json(body(row), 200);
  });
  app.openapi(createRoute({ method: 'post', path: '/v1/flows/validate', operationId: 'validateFlow', tags, security, summary: 'Validate a flow definition',
    description: 'Every problem with a definition at once, structural and against this workspace: its sender, postal address, templates and topics. Saves and changes nothing; always 200.',
    request: { body: json(FlowDraftInput) }, responses: { 200: response(FlowValidation), ...errors } }), async c => {
    const a = actor(c), definition = boundedDraft(c.req.valid('json').definition);
    const result = await validateDefinition(c.env, c.env.db, a.workspaceId, definition);
    return c.json({ valid: !result.issues.length, issues: result.issues, estimatedMaxSends: result.definition ? estimatedMaxSends(result.definition) : 0 }, 200);
  });
  app.openapi(createRoute({ method: 'post', path: '/v1/flows/{id}/simulate', operationId: 'simulateFlow', tags, security, summary: 'Simulate a flow',
    description: 'Run a flow’s draft for a made-up person on a simulated clock: each step’s time, what it does and the subject the person would get, from today’s published templates. Reads and changes nothing: no contact, event, email or limit is touched.',
    request: { params: IdParams, body: json(SimulateInput) }, responses: { 200: response(SimulationResult), ...errors } }), async c => {
    const a = actor(c), input = c.req.valid('json'), row = await findFlow(c.env.db, a.workspaceId, c.req.valid('param').id);
    if (input.revision !== row.revision) throw versionConflict(row.revision, String(input.revision));
    const checked = await validateDefinition(c.env, c.env.db, a.workspaceId, row.draft);
    if (!checked.definition || checked.issues.length)
      throw Object.assign(new ApiError(422, 'FLOW_INVALID', `This draft has ${checked.issues.length} problem${checked.issues.length === 1 ? '' : 's'} (in details); fix them before simulating it. validateFlow lists them too.`), { details: checked.issues });
    const contact = input.contact ?? {};
    const { timeline, truncated } = simulate(checked.definition, checked.emails, {
      clock: input.clock, until: input.until, trigger: { properties: input.trigger?.properties ?? {} }, changes: input.changes ?? [],
      contact: { email: contact.email ?? 'lee@example.com', name: contact.name, properties: contact.properties ?? {}, tags: contact.tags ?? [], consent: contact.consent ?? 'subscribed', suppressed: contact.suppressed ?? false },
    });
    return c.json({ digest: await flowDigest(checked.definition, checked.templates, checked.postalAddress), timeline, truncated }, 200);
  });
}
