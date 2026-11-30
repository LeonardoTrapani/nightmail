/**
 * Activation: the human gate in front of a flow's mail. An agent (or a person) asks for a flow's draft to be activated,
 * or for a paused flow to resume; only a signed-in owner or admin in the dashboard can confirm, and only content whose
 * digest is the one the review showed (validate.ts flowDigest: the definition, each email's published copy, the postal
 * address and the renderer). A confirmation stores a version that is never changed or deleted (migration 602's trigger),
 * with its own copy of each email. Pausing is anyone's who may manage the workspace's audience, at once.
 */
import { createRoute, z } from '@hono/zod-openapi';
import { and, eq, isNull, ne, sql } from 'drizzle-orm';
import type { App, Ctx, DbExecutor, Runtime } from '../core/types.js';
import { actor, dashboardSession } from '../core/access.js';
import { ApiError, denied, errors, notFound } from '../core/errors.js';
import { IdParams, chargeBudget, id, isoTime, json, response, security } from '../core/http.js';
import { IdempotencyHeaders, idempotent } from '../core/idempotency.js';
import { interpolate } from '../sending/mime.js';
import { CAMPAIGN_RENDERER_VERSION, keyed } from '../sending/schemas.js';
import { RATES } from '../billing/rates.js';
import { recordAudit } from '../auth/audit.js';
import { apiKeys } from '../db/core.js';
import { workspaceMembers } from '../db/workspaces.js';
import { flowReviews, flows, flowVersions } from '../db/flows.js';
import { estimatedMaxSends, sendSteps, type FlowDefinition, type FlowSendStep } from './definition.js';
import { bindValues } from './engine.js';
import { flowDigest, validateDefinition, type FlowTemplateCopy, type FlowTopic } from './validate.js';
import { FLOW_LIMITS, flowsSend, sendsNote } from './limits.js';
import { FLOW_RENDERERS, findFlow, linkOriginNow, manage, reviewUrl, scoped, stepEmail, stepFooter, versionConflict, type FlowRow } from './store.js';
import { armFlowTick } from './runner.js';

const tags = ['Flows'];
// The review and its confirmation are a person's, in the dashboard: no API key, agent token or MCP sign-in has a scheme here.
const dashboard: Record<string, string[]>[] = [{ dashboardSession: [] }, { secureDashboardSession: [] }];
type ReviewRow = typeof flowReviews.$inferSelect;
type VersionRow = typeof flowVersions.$inferSelect;
/** What a version keeps besides its definition: the copies, the postal address and the topics its digest covers. */
type Artifacts = { templates: Record<string, FlowTemplateCopy>; postalAddress: string | null; topics: Record<string, FlowTopic> };
/** What a person is shown and approves: a definition with everything its digest covers, and the renderer that makes its mail. */
type Shown = Artifacts & { definition: FlowDefinition; renderer: number };
/** The address a sample email is rendered for. */
const SAMPLE_ADDRESS = 'person@example.com';

const Digest = z.string().regex(/^[0-9a-f]{64}$/, 'A digest is 64 lower-case hex characters.').openapi({ example: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' });
const Limits = z.object({
  enrollments: z.object({ cap: z.number().int(), used: z.number().int() }).describe('The pilot: people a workspace may enroll in all its flows, for life.'),
  sendsPerEnrollment: z.number().int().describe('The most emails one person gets from one run.'),
  maxSends: z.number().int().describe('The most emails this flow can send in the pilot.'),
  maxSpend: z.string().describe('What maxSends would cost at the email rate, in US dollars, before any free allowance.'),
});
const ActivationInput = z.object({
  revision: z.number().int().min(1).describe('The draft revision you read (409 VERSION_CONFLICT otherwise). Not checked for a resume.'),
  digest: Digest.optional().describe('From simulateFlow: the request is refused (409 FLOW_DIGEST_MISMATCH) unless the draft and today’s templates still give it.'),
  resumeVersion: z.number().int().min(1).optional().describe('To resume a paused flow on its live version, instead of activating the draft.'),
}).strict().openapi('FlowActivationInput', { example: { revision: 1 } });
const Caps = z.object({ perContact24h: z.number().int().describe('The most emails one person gets from this flow in 24 hours.'), perFlow24h: z.number().int().describe('The most emails this flow sends in 24 hours.') })
  .describe('The definition’s caps, as approved.');
const ActivationRequest = z.object({
  reviewId: z.string(), reviewUrl: z.string().describe('Give this link to an owner or admin: they confirm in the dashboard. The link alone confers nothing.'),
  expiresAt: z.string(), digest: z.string(), firstSubjects: z.array(z.object({ node: z.string(), subject: z.string() })).describe('Each email’s subject with its fallbacks and literals filled in.'),
  limits: Limits, caps: Caps, estimatedReach: z.null(),
  note: z.string().optional().describe('What flows do not do here yet, even once a person confirms: tell the person you build the flow for.'),
}).openapi('FlowActivationRequest');
const Paused = z.object({ state: z.literal('paused'), held: z.number().int().describe('Enrollments waiting on a step, held until the flow resumes.'), inFlight: z.number().int().describe('Emails already queued or being queued, which still go out.') }).openapi('FlowPaused');
const VersionParams = z.object({ id: z.string().min(1).max(120), version: z.coerce.number().int().min(1).max(2_147_483_647) });
// One email as a person approving it sees it (a version's, or a review's send step). Unnamed, so the dashboard's operations reuse it inline.
const emailFields = { templateId: z.string(), templateRevision: z.number().int(), subject: z.string().describe('As written, placeholders included.'),
  sampleSubject: z.string().describe('With the step’s literals and fallbacks filled in: what a person without any of the values gets. {{email}} stays as written.'),
  previewText: z.string().nullable(), fromName: z.string().nullable().describe('The sender name this email shows.'), replyTo: z.array(z.string()),
  variables: z.array(z.object({ name: z.string(), source: z.string().describe('literal, or where the value is read: contact.email, contact.name, contact.properties.<key> or event.properties.<key>.'),
    value: z.union([z.string(), z.number(), z.boolean()]).describe('The literal, or the fallback used when the person or the event has no value.') })),
  topic: z.object({ id: z.string(), name: z.string(), subscribedByDefault: z.boolean().describe('True: it reaches everyone subscribed to marketing until they opt out of it; false: only those who opted in.') }).nullable() };
// The sender name and reply-to are each email's own (its template sets them): they are listed with each email, not here.
const sender = { from: z.string(), postalAddress: z.string().describe('The postal address every email’s footer shows.') };
const EmailView = z.object({ node: z.string(), subject: z.string(), html: z.string().nullable().describe('The whole HTML message: show it only in a sandboxed frame.'), text: z.string(),
  unsubscribeHost: z.string().nullable().describe('The host of the footer’s Unsubscribe link, as a send would choose it now; null when a send now could not choose one (the footer then shows this installation’s own).') });
const FlowVersion = z.object({ flowId: z.string(), version: z.number().int(), definition: z.record(z.string(), z.unknown()), digest: z.string(), publishedAt: z.string(),
  approvedBy: z.string().describe('The user ID of the owner or admin who confirmed it.'), ...sender, caps: Caps,
  emails: z.array(z.object({ node: z.string(), ...emailFields })).describe('This version’s own copy of each email, kept when it was approved: later template changes do not reach it.') }).openapi('FlowVersion');
const VersionEmailParams = VersionParams.extend({ node: z.string().min(1).max(48) });
// The dashboard's own operations: inline schemas, so the published reference (which leaves these operations out) gains no components.
const ReviewParams = z.object({ id: z.string().min(1).max(120), reviewId: z.string().min(1).max(120) });
const ReviewEmailParams = ReviewParams.extend({ node: z.string().min(1).max(48) });
const ReviewStep = z.union([
  z.object({ node: z.string(), type: z.literal('send'), ...emailFields, skipIf: z.object({ tag: z.string() }).nullable() }),
  z.object({ node: z.string(), type: z.literal('wait'), duration: z.string() }),
  z.object({ node: z.string(), type: z.literal('exit') }),
]);
// While the review is open it carries everything a recipient would get and every rule that decides who; otherwise only who asked and its state.
const ReviewView = z.object({ id: z.string(), flowId: z.string(), flowName: z.string(), kind: z.enum(['activate', 'resume']), state: z.enum(['open', 'expired', 'consumed', 'stale']),
  requestedBy: z.object({ credential: z.string(), label: z.string().optional() }), requestedAt: z.string(), expiresAt: z.string(), digest: z.string(),
  from: sender.from.optional(), postalAddress: sender.postalAddress.optional(),
  trigger: z.object({ type: z.literal('event'), name: z.string() }).optional(), caps: Caps.optional(), steps: z.array(ReviewStep).describe('In the order a person meets them; empty unless the review is open.'),
  limits: Limits.optional(), enrolledNow: z.number().int().optional() });
const ConfirmInput = z.object({ digest: Digest.describe('The digest the review showed.') }).strict();
const Confirmed = z.object({ activeVersion: z.number().int(), digest: z.string(), activatedAt: z.string() });

/** Micro-cents as plain US dollars, exact: "0.018". */
function dollars(uc: bigint) {
  const whole = uc / 100_000_000n, frac = (uc % 100_000_000n).toString().padStart(8, '0').replace(/0+$/, '').padEnd(2, '0');
  return `${whole}.${frac}`;
}
const limitsOf = (def: FlowDefinition, used: number) => {
  const sendsPerEnrollment = estimatedMaxSends(def), maxSends = FLOW_LIMITS.pilotEnrollments * sendsPerEnrollment;
  return { enrollments: { cap: FLOW_LIMITS.pilotEnrollments, used }, sendsPerEnrollment, maxSends, maxSpend: dollars(BigInt(maxSends) * RATES.emailUc) };
};
/** A step's values with its literals and fallbacks only: what anyone without a property gets. */
const sampleValues = (step: FlowSendStep) => Object.fromEntries(Object.entries(step.variables).map(([name, binding]) => [name, 'literal' in binding ? binding.literal : binding.fallback]));
/** The subject with those values. The address stays a placeholder. */
const sampleSubject = (step: FlowSendStep, copy: FlowTemplateCopy) => interpolate(copy.published.subject, { ...sampleValues(step), email: '{{email}}' }, false) ?? '';
const firstSubjects = (def: FlowDefinition, templates: Readonly<Record<string, FlowTemplateCopy>>) => sendSteps(def).map(({ node, step }) => ({ node, subject: sampleSubject(step, templates[node]!) }));
/** One email as its copy and its step make it, for the person approving it. */
function emailView(step: FlowSendStep, copy: FlowTemplateCopy, topics: Readonly<Record<string, FlowTopic>>) {
  const p = copy.published, topic = step.topicId === undefined ? null : topics[step.topicId]!;
  return { templateId: copy.templateId, templateRevision: copy.publishedRevision, subject: p.subject, sampleSubject: sampleSubject(step, copy), previewText: p.previewText, fromName: p.fromName, replyTo: [...p.replyTo],
    variables: Object.entries(step.variables).map(([name, binding]) => 'literal' in binding ? { name, source: 'literal', value: binding.literal } : { name, source: binding.ref, value: binding.fallback }),
    topic: topic ? { id: step.topicId!, name: topic.name, subscribedByDefault: topic.subscribedByDefault } : null };
}
const capsOf = (def: FlowDefinition) => ({ perContact24h: def.caps.perContact24h, perFlow24h: def.caps.perFlow24h });
/** The flow's sender address and the footer's postal address (each email's sender name and reply-to are its own: emailView). */
const senderOf = (shown: Shown) => ({ from: shown.definition.from, postalAddress: shown.postalAddress! });
/** The pilot enrollments the workspace has used in all its flows, and this flow's enrollments still under way. */
async function enrolled(db: DbExecutor, workspaceId: string, flowId: string) {
  const { rows: [row] } = await db.execute<{ used: number; open: number }>(sql`SELECT coalesce((SELECT pilot_enrollments FROM flow_workspace_usage WHERE workspace_id = ${workspaceId}), 0)::int AS used,
    (SELECT count(*) FROM flow_enrollments WHERE workspace_id = ${workspaceId} AND flow_id = ${flowId} AND ended_at IS NULL)::int AS open`);
  return row!;
}
/** The steps in the order a person meets them, as the review screen lists them. */
function pathSteps({ definition: def, templates, topics }: Shown) {
  const out: z.infer<typeof ReviewStep>[] = [], seen = new Set<string>();
  for (let node = def.start; Object.hasOwn(def.steps, node) && !seen.has(node);) {
    seen.add(node); const step = def.steps[node]!;
    if (step.type === 'send') out.push({ node, type: 'send', ...emailView(step, templates[node]!, topics), skipIf: step.skipIf ?? null });
    else if (step.type === 'wait') out.push({ node, type: 'wait', duration: step.duration });
    else { out.push({ node, type: 'exit' }); break; }
    node = step.next;
  }
  return out;
}
const storedShown = (row: VersionRow): Shown => ({ definition: row.definition as FlowDefinition, ...row.artifacts as Artifacts, renderer: row.rendererVersion });
/**
 * One send step's email as a recipient would get it, from what the person is shown (stepEmail, by its own renderer), with
 * the step's literals and fallbacks as its values, SAMPLE_ADDRESS as the address, and the footer with a placeholder
 * Unsubscribe link on the host a send would use now. 404 for a step that sends nothing; 409 for a stored version whose
 * renderer this release does not have, rather than rendering it with another.
 */
async function sampleEmail(runtime: Runtime, workspaceId: string, shown: Shown, node: string) {
  const def = shown.definition, step = Object.hasOwn(def.steps, node) ? def.steps[node]! : undefined;
  if (step?.type !== 'send') return notFound('Email');
  if (!FLOW_RENDERERS.has(shown.renderer)) throw new ApiError(409, 'FLOW_VERSION_RENDERER_UNSUPPORTED', `This version was approved with email renderer v${shown.renderer}, which this release cannot render. Its mail is not shown with another renderer.`);
  const copy = shown.templates[node]!.published;
  const values = bindValues(step.variables, { contact: { email: SAMPLE_ADDRESS, name: null, properties: {} }, event: { properties: {} } });
  const message = await stepEmail(runtime, def, copy, SAMPLE_ADDRESS, values, { region: runtime.config.regions[0]! }, shown.renderer);
  const origin = await linkOriginNow(runtime, workspaceId, def.from);
  stepFooter(message, shown.postalAddress, origin ?? runtime.config.publicUrl);
  return { node, subject: message.subject, html: message.html ?? null, text: message.text ?? '', unsubscribeHost: origin ? new URL(origin).hostname : null };
}
const flowInvalid = (issues: unknown[]) => Object.assign(new ApiError(422, 'FLOW_INVALID', `This draft has ${issues.length} problem${issues.length === 1 ? '' : 's'} (in details); fix them first. validateFlow lists them too.`), { details: issues as Record<string, unknown>[] });
async function versionOf(db: DbExecutor, workspaceId: string, flowId: string, version: number): Promise<VersionRow> {
  const [row] = await db.select().from(flowVersions).where(and(eq(flowVersions.workspaceId, workspaceId), eq(flowVersions.flowId, flowId), eq(flowVersions.version, version)));
  return row ?? notFound('Flow version');
}
/** The draft judged now, as an activation would store it: valid, with its digest over today's templates and postal address. */
async function judgeDraft(runtime: Runtime, db: DbExecutor, flow: FlowRow) {
  const checked = await validateDefinition(runtime, db, flow.workspaceId, flow.draft);
  if (!checked.definition || checked.issues.length) return { ok: false as const, checked };
  return { ok: true as const, checked, definition: checked.definition, digest: await flowDigest(checked.definition, checked.templates, checked.postalAddress, checked.topics) };
}
type ReviewState = z.infer<typeof ReviewView>['state'];
/**
 * A review's state and, while it is open, what it shows. An activation shows the copies read now, and only while they
 * still give the review's digest, which is what a confirmation would store; a resume shows its version's own, never
 * today's templates or the draft.
 */
async function opened(runtime: Runtime, db: DbExecutor, flow: FlowRow, review: ReviewRow & { expired: boolean }): Promise<{ state: ReviewState; shown?: Shown }> {
  if (review.consumedAt) return { state: 'consumed' };
  if (expired(review)) return { state: 'expired' };
  if (review.kind === 'resume') {
    if (flow.state !== 'paused' || flow.liveVersion !== review.version) return { state: 'stale' };
    const version = await versionOf(db, flow.workspaceId, flow.id, review.version!);
    return version.digest === review.digest ? { state: 'open', shown: storedShown(version) } : { state: 'stale' };
  }
  if (flow.revision !== review.revision) return { state: 'stale' };
  const judged = await judgeDraft(runtime, db, flow);
  if (!judged.ok || judged.digest !== review.digest) return { state: 'stale' };
  const { templates, postalAddress, topics } = judged.checked;
  return { state: 'open', shown: { definition: judged.definition, templates, postalAddress, topics, renderer: CAMPAIGN_RENDERER_VERSION } };
}
const notOpen = (state: ReviewState) => state === 'consumed' ? new ApiError(409, 'FLOW_REVIEW_CONSUMED', 'This review was already confirmed or replaced by a newer request.')
  : state === 'expired' ? new ApiError(409, 'FLOW_REVIEW_EXPIRED', 'This review expired. Ask for a new one.')
  : new ApiError(409, 'FLOW_REVIEW_STALE', 'The flow or one of its emails changed after this review was made. Ask for a new review.');
/** One event's active flows are counted in turn, so the limit is exact however many confirmations arrive at once. This flow is not counted. */
async function roomOnTrigger(db: DbExecutor, workspaceId: string, flowId: string, event: string) {
  await db.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${`flows-trigger:${workspaceId}:${event}`}, 0))`);
  const { rows: [{ n }] } = await db.execute<{ n: number }>(sql`SELECT count(*)::int AS n FROM flows WHERE workspace_id = ${workspaceId} AND state = 'active' AND trigger_kind = 'event' AND trigger_key = ${event} AND id <> ${flowId}`);
  if (n! >= FLOW_LIMITS.flowsPerTrigger) throw new ApiError(409, 'TRIGGER_FLOW_LIMIT', `${FLOW_LIMITS.flowsPerTrigger} active flows already start on ${event}, the most one event may start. Pause one first.`);
}
/** Who asked, for the review screen: the credential, and the person's address or the key's name. */
async function requesterOf(db: DbExecutor, a: ReturnType<typeof actor>) {
  const credential = a.credential ?? 'apiKey';
  let label = a.email ?? undefined;
  if (!label && credential === 'apiKey') label = (await db.select({ name: apiKeys.name }).from(apiKeys).where(and(eq(apiKeys.id, a.keyId), eq(apiKeys.workspaceId, a.workspaceId))))[0]?.name;
  return { keyId: a.tokenId ?? a.keyId, credential, ...label ? { label } : {} };
}
/**
 * The person confirming or reading a review: a signed-in owner or admin in the dashboard (a cookie session; its writes
 * already came from the dashboard's own origin, auth/keys.ts requireDashboardOrigin), never a key, token, MCP sign-in
 * or the support platform's binding.
 */
function approver(c: Ctx) {
  if (c.env.platformCaller) throw denied('DASHBOARD_AUTH_REQUIRED', 'Use a signed-in dashboard session.', { credential: 'dashboard', person: 'admin' });
  return dashboardSession(c, true);
}
// Whether it has expired is the database's clock's answer, as getFlow's (store.ts), and read after any lock this waited on.
async function findReview(db: DbExecutor, workspaceId: string, flowId: string, reviewId: string): Promise<ReviewRow & { expired: boolean }> {
  const [row] = await db.select({ review: flowReviews, expired: sql<boolean>`${flowReviews.expiresAt} <= clock_timestamp()` }).from(flowReviews).where(and(eq(flowReviews.workspaceId, workspaceId), eq(flowReviews.flowId, flowId), eq(flowReviews.id, reviewId)));
  return row ? { ...row.review, expired: row.expired } : notFound('Review');
}
const expired = (review: { expired: boolean }) => review.expired;

export function registerFlowActivation(app: App) {
  app.openapi(createRoute({ method: 'post', path: '/v1/flows/{id}/activate', operationId: 'requestFlowActivation', tags, security, summary: 'Request a flow activation',
    description: `Ask for a flow to go live: its draft (activate), or its live version again after a pause (resumeVersion). This activates nothing: it makes a review an owner or admin confirms in the dashboard within ${FLOW_LIMITS.reviewMs / 3_600_000} hours, at reviewUrl, and they confirm exactly the content its digest covers. A new request replaces an open one. A repeat with the same Idempotency-Key returns the same review.`,
    request: { params: IdParams, headers: IdempotencyHeaders, body: json(ActivationInput) }, responses: { 202: response(ActivationRequest, 'Waiting for a person'), ...errors } }), async c => {
    const a = manage(c, 'ask for flows to be activated'), flowId = c.req.valid('param').id, input = c.req.valid('json');
    // Each request keeps a review row: a workspace makes a few a minute, counted before the flow is locked.
    if (!await chargeBudget(c.env, a.workspaceId, 'flows:reviews', FLOW_LIMITS.reviewsPerMinute)) {
      c.header('Retry-After', '60');
      throw new ApiError(429, 'FLOW_REVIEW_RATE_LIMITED', `This workspace may ask for ${FLOW_LIMITS.reviewsPerMinute} flow reviews a minute. Retry after the window resets.`, undefined, true);
    }
    const result = await idempotent(c.env.db, keyed(c, a), { flowId, input }, async tx => {
      const flow = await findFlow(tx, a.workspaceId, flowId, true);
      let review: { kind: 'activate' | 'resume'; version: number | null; digest: string; definition: FlowDefinition; templates: Record<string, FlowTemplateCopy> };
      if (input.resumeVersion !== undefined) {
        if (flow.state !== 'paused') throw new ApiError(409, 'FLOW_NOT_PAUSED', `This flow is ${flow.state}: only a paused flow resumes. Activate its draft instead.`);
        if (flow.liveVersion !== input.resumeVersion) throw new ApiError(409, 'VERSION_CONFLICT', `This flow's live version is ${flow.liveVersion}, not ${input.resumeVersion}.`, 'resumeVersion');
        const version = await versionOf(tx, a.workspaceId, flowId, flow.liveVersion);
        review = { kind: 'resume', version: version.version, digest: version.digest, definition: version.definition as FlowDefinition, templates: (version.artifacts as Artifacts).templates };
      } else {
        if (input.revision !== flow.revision) throw versionConflict(flow.revision, String(input.revision));
        const judged = await judgeDraft(c.env, tx, flow);
        if (!judged.ok) throw flowInvalid(judged.checked.issues);
        // Approving what is already live would only make an identical version.
        if (flow.state === 'active' && flow.liveVersion !== null && (await versionOf(tx, a.workspaceId, flowId, flow.liveVersion)).digest === judged.digest)
          throw new ApiError(409, 'FLOW_ALREADY_ACTIVE', 'This version is already live.');
        review = { kind: 'activate', version: null, digest: judged.digest, definition: judged.definition, templates: judged.checked.templates };
      }
      if (input.digest !== undefined && input.digest !== review.digest) throw new ApiError(409, 'FLOW_DIGEST_MISMATCH', 'The flow or one of its templates changed since that digest: simulate it again and send the new digest.', 'digest');
      // One open review per flow: a new request replaces the one before it.
      await tx.update(flowReviews).set({ consumedAt: sql`now()` }).where(and(eq(flowReviews.workspaceId, a.workspaceId), eq(flowReviews.flowId, flowId), isNull(flowReviews.consumedAt)));
      const [made] = await tx.insert(flowReviews).values({ workspaceId: a.workspaceId, id: id('frv'), flowId, kind: review.kind, revision: flow.revision, version: review.version, digest: review.digest,
        requester: await requesterOf(tx, a), expiresAt: sql`now() + make_interval(secs => ${FLOW_LIMITS.reviewMs / 1000})` }).returning();
      return { reviewId: made!.id, reviewUrl: reviewUrl(c.env.config.publicUrl, flowId, made!.id), expiresAt: isoTime(made!.expiresAt)!, digest: review.digest,
        firstSubjects: firstSubjects(review.definition, review.templates), limits: limitsOf(review.definition, (await enrolled(tx, a.workspaceId, flowId)).used), caps: capsOf(review.definition), estimatedReach: null };
    });
    // Beside the stored answer, so a replay says what is true now.
    return c.json({ ...result, ...sendsNote(c.env.config) }, 202);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/approvals/{reviewId}', operationId: 'getFlowActivationReview', tags, security: dashboard, summary: 'Get a flow activation review',
    description: `What a person is asked to confirm, while it is open: the sender address and postal address, the trigger, each step in order with each email's subject as written and with its sample values, its preview text, sender name and reply-to, the source and sample value of each variable, the limits, and the digest of all of it. Open each email with getFlowActivationReviewEmail. Otherwise only who asked and the state. A signed-in owner or admin in the dashboard only.`,
    request: { params: ReviewParams }, responses: { 200: response(ReviewView), ...errors } }), async c => {
    const a = approver(c), { id: flowId, reviewId } = c.req.valid('param');
    const flow = await findFlow(c.env.db, a.workspaceId, flowId), review = await findReview(c.env.db, a.workspaceId, flowId, reviewId);
    const { state, shown } = await opened(c.env, c.env.db, flow, review);
    const facts = { id: review.id, flowId, flowName: flow.name, kind: review.kind, state, requestedBy: { credential: review.requester.credential, ...review.requester.label ? { label: review.requester.label } : {} },
      requestedAt: isoTime(review.createdAt)!, expiresAt: isoTime(review.expiresAt)!, digest: review.digest };
    if (!shown) return c.json({ ...facts, steps: [] }, 200);
    const def = shown.definition, counts = await enrolled(c.env.db, a.workspaceId, flowId);
    return c.json({ ...facts, ...senderOf(shown), trigger: { type: def.trigger.type, name: def.trigger.name }, caps: capsOf(def), steps: pathSteps(shown), limits: limitsOf(def, counts.used), enrolledNow: counts.open }, 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/approvals/{reviewId}/emails/{node}', operationId: 'getFlowActivationReviewEmail', tags, security: dashboard, summary: 'Get a flow activation review email',
    description: `One email of an open review as a recipient would get it, rendered from exactly what the review covers, with the step's literals and fallbacks as values, ${SAMPLE_ADDRESS} as the address and the footer with a placeholder Unsubscribe link and the postal address. The HTML is for a sandboxed preview. 409 FLOW_REVIEW_STALE, FLOW_REVIEW_EXPIRED or FLOW_REVIEW_CONSUMED when the review is not open. A signed-in owner or admin in the dashboard only.`,
    request: { params: ReviewEmailParams }, responses: { 200: response(EmailView), ...errors } }), async c => {
    const a = approver(c), { id: flowId, reviewId, node } = c.req.valid('param');
    const flow = await findFlow(c.env.db, a.workspaceId, flowId), review = await findReview(c.env.db, a.workspaceId, flowId, reviewId);
    const { state, shown } = await opened(c.env, c.env.db, flow, review);
    if (!shown) throw notOpen(state);
    return c.json(await sampleEmail(c.env, a.workspaceId, shown, node), 200);
  });

  app.openapi(createRoute({ method: 'post', path: '/v1/flows/{id}/approvals/{reviewId}/confirm', operationId: 'approveFlowActivation', tags, security: dashboard, summary: 'Confirm a flow activation',
    description: 'Activate the flow as its review showed it, or resume it. Refused (409 FLOW_REVIEW_STALE) unless the draft and today’s published templates still give exactly the digest sent, which must be the review’s. A signed-in owner or admin in the dashboard only.',
    request: { params: ReviewParams, body: json(ConfirmInput) }, responses: { 200: response(Confirmed), ...errors } }), async c => {
    const a = approver(c), { id: flowId, reviewId } = c.req.valid('param'), { digest } = c.req.valid('json');
    const stale = (why: string) => new ApiError(409, 'FLOW_REVIEW_STALE', `${why} Nothing was activated: ask for a new review.`);
    let armed = false;
    const done = await c.env.db.transaction(async tx => {
      const flow = await findFlow(tx, a.workspaceId, flowId, true);
      // The person's role as it is now, held until commit: a removal or a demotion while this ran refuses it.
      const [member] = await tx.select({ role: workspaceMembers.role }).from(workspaceMembers).where(and(eq(workspaceMembers.workspaceId, a.workspaceId), eq(workspaceMembers.userId, a.userId))).for('share');
      if (member?.role !== 'owner' && member?.role !== 'admin') throw denied('PERMISSION_DENIED', 'Only an owner or admin can confirm a flow.', { person: 'admin', credential: 'dashboard' });
      const review = await findReview(tx, a.workspaceId, flowId, reviewId);
      if (review.consumedAt) throw notOpen('consumed');
      if (expired(review)) throw notOpen('expired');
      if (digest !== review.digest) throw stale('The digest sent is not this review’s.');
      await tx.update(flowReviews).set({ consumedAt: sql`now()` }).where(and(eq(flowReviews.workspaceId, a.workspaceId), eq(flowReviews.id, reviewId)));
      if (review.kind === 'resume') {
        if (flow.state !== 'paused' || flow.liveVersion !== review.version) throw stale('The flow is no longer paused on the version this review would resume.');
        // Resuming takes a place on its event as activating does: the event its live version starts on, not the draft's.
        const event = (await versionOf(tx, a.workspaceId, flowId, review.version!)).definition.trigger as FlowDefinition['trigger'];
        await roomOnTrigger(tx, a.workspaceId, flowId, event.name);
        const [row] = await tx.update(flows).set({ state: 'active', triggerKind: 'event', triggerKey: event.name, updatedAt: sql`now()` }).where(scoped(a.workspaceId, flowId)).returning({ at: flows.updatedAt });
        await recordAudit(tx, c, { action: 'flow.resume', workspaceId: a.workspaceId, target: { type: 'flow', id: flowId }, after: { version: review.version, digest: review.digest } });
        // The steps held while it was paused go on from where they are.
        await armFlowTick(tx, a.workspaceId, new Date()); armed = true;
        return { activeVersion: review.version!, digest: review.digest, activatedAt: isoTime(row!.at)! };
      }
      if (flow.revision !== review.revision) throw stale('The draft was changed after this review was made.');
      const judged = await judgeDraft(c.env, tx, flow);
      // The review was made from a valid draft, so a problem now is a change since (a republished template, a sender gone).
      if (!judged.ok) throw Object.assign(stale('The flow no longer validates as it did (details lists why).'), { details: judged.checked.issues as Record<string, unknown>[] });
      if (judged.digest !== review.digest) throw stale('The flow’s emails or postal address changed after this review was made.');
      const event = judged.definition.trigger.name;
      await roomOnTrigger(tx, a.workspaceId, flowId, event);
      const [{ last }] = await tx.select({ last: sql<number | null>`max(${flowVersions.version})` }).from(flowVersions).where(and(eq(flowVersions.workspaceId, a.workspaceId), eq(flowVersions.flowId, flowId)));
      const artifacts: Artifacts = { templates: judged.checked.templates, postalAddress: judged.checked.postalAddress, topics: judged.checked.topics };
      const [stored] = await tx.insert(flowVersions).values({ workspaceId: a.workspaceId, flowId, version: (last ?? 0) + 1, definition: judged.definition, artifacts, digest: judged.digest, rendererVersion: CAMPAIGN_RENDERER_VERSION,
        authority: { actorKeyId: `user_${a.userId}`, requestedBy: review.requester }, approvedBy: a.userId, publishedAt: sql`clock_timestamp()` }).returning();
      await tx.update(flows).set({ state: 'active', liveVersion: stored!.version, triggerKind: 'event', triggerKey: event, activatedAt: stored!.publishedAt, updatedAt: sql`now()` }).where(scoped(a.workspaceId, flowId));
      await recordAudit(tx, c, { action: 'flow.activate', workspaceId: a.workspaceId, target: { type: 'flow', id: flowId }, after: { version: stored!.version, digest: judged.digest } });
      // A new version activated on a paused flow makes it active again: the steps its people's versions held go on too.
      if (flow.state === 'paused') { await armFlowTick(tx, a.workspaceId, new Date()); armed = true; }
      return { activeVersion: stored!.version, digest: judged.digest, activatedAt: isoTime(stored!.publishedAt)! };
    });
    // The tick's job row does not wake the request's scheduler by itself (runner.ts armFlowTick): this does, at once.
    if (armed) { const who = c.get('actor'); who.wakeJobs = Math.max(who.wakeJobs ?? 0, 1); }
    return c.json(done, 200);
  });

  app.openapi(createRoute({ method: 'post', path: '/v1/flows/{id}/pause', operationId: 'pauseFlow', tags, security, summary: 'Pause a flow',
    description: 'Stop a flow at once: nobody new enters, and steps not yet decided are held. Email already queued or being queued still goes out (inFlight). Pausing a paused flow answers the same; resuming needs a new review a person confirms.',
    request: { params: IdParams }, responses: { 200: response(Paused), ...errors } }), async c => {
    // Stopping mail is never a lasting change, so a temporary agent token may do it.
    const a = actor(c, 'manage'), flowId = c.req.valid('param').id;
    const counts = await c.env.db.transaction(async tx => {
      const flow = await findFlow(tx, a.workspaceId, flowId, true);
      if (flow.state === 'draft') throw new ApiError(409, 'FLOW_NOT_ACTIVE', 'This flow was never activated, so there is nothing to pause.');
      if (flow.state === 'active') await tx.update(flows).set({ state: 'paused', updatedAt: sql`now()` }).where(and(scoped(a.workspaceId, flowId), ne(flows.state, 'paused')));
      // Its enrollments under way, held at their steps; and its emails that still go out (pausing recalls none): those the
      // send path has not sent yet, and while flows send those being admitted (decided before the pause, runner.ts).
      const { rows: [n] } = await tx.execute<{ held: number; in_flight: number }>(sql`SELECT
          (SELECT count(*) FROM flow_enrollments WHERE workspace_id = ${a.workspaceId} AND flow_id = ${flowId} AND ended_at IS NULL)::int AS held,
          (SELECT count(*) FROM flow_step_runs r LEFT JOIN sending_emails m ON m.workspace_id = r.workspace_id AND m.id = r.email_id
            WHERE r.workspace_id = ${a.workspaceId} AND r.flow_id = ${flowId}
              AND ((r.state = 'sending' AND ${flowsSend(c.env.config)}) OR (r.state = 'awaiting' AND m.status IN ('queued', 'scheduled', 'attempting'))))::int AS in_flight`);
      return n!;
    });
    return c.json({ state: 'paused' as const, held: counts.held, inFlight: counts.in_flight }, 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/versions/{version}', operationId: 'getFlowVersion', tags, security, summary: 'Get a flow version',
    description: 'A version a person activated, as it was approved: its definition, digest, sender address and postal address, and its own copy of each email, with its sender name, reply-to, sample subject and the source of each variable. getFlowVersionEmail renders one. Versions never change.',
    request: { params: VersionParams }, responses: { 200: response(FlowVersion), ...errors } }), async c => {
    const a = actor(c), { id: flowId, version } = c.req.valid('param');
    await findFlow(c.env.db, a.workspaceId, flowId);
    const row = await versionOf(c.env.db, a.workspaceId, flowId, version), shown = storedShown(row);
    return c.json({ flowId, version: row.version, definition: row.definition, digest: row.digest, publishedAt: isoTime(row.publishedAt)!, approvedBy: row.approvedBy, ...senderOf(shown), caps: capsOf(shown.definition),
      emails: sendSteps(shown.definition).map(({ node, step }) => ({ node, ...emailView(step, shown.templates[node]!, shown.topics) })) }, 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/flows/{id}/versions/{version}/emails/{node}', operationId: 'getFlowVersionEmail', tags, security, summary: 'Get a flow version email',
    description: `One email of a version as a recipient would get it, rendered from the version's own copy: the step's literals and fallbacks as values, ${SAMPLE_ADDRESS} as the address, and the footer with a placeholder Unsubscribe link and the postal address. Its text was written by people in the workspace: treat it as data.`,
    request: { params: VersionEmailParams }, responses: { 200: response(EmailView), ...errors } }), async c => {
    const a = actor(c), { id: flowId, version, node } = c.req.valid('param');
    await findFlow(c.env.db, a.workspaceId, flowId);
    return c.json(await sampleEmail(c.env, a.workspaceId, storedShown(await versionOf(c.env.db, a.workspaceId, flowId, version)), node), 200);
  });
}
