/**
 * A flow email's test: one real email of one send step's content, to one address the workspace owns, built and gated
 * exactly as a campaign test is (campaigns/routes.ts testCampaign): the same recipient rule and hourly budget
 * (admitCampaignTest), the campaign renderer in test mode (transactional, no tracking), the footer as recipients get it
 * with a placeholder unsubscribe link and no List-Unsubscribe headers, screened and metered as any send, its key claimed
 * first (claimedSend). It is marked testFlowId where a campaign's test is marked testCampaignId. It reads no contact and
 * touches no contact, enrollment or pilot count.
 */
import { createRoute, z } from '@hono/zod-openapi';
import type { App } from '../core/types.js';
import { actor } from '../core/access.js';
import { ApiError, errors } from '../core/errors.js';
import { IdParams, json, response, security } from '../core/http.js';
import { IdempotencyHeaders } from '../core/idempotency.js';
import { admitCampaignTest } from '../campaigns/views.js';
import { claimedSend, mayRunAcceptPolicy, prepareFrontDoor, sendCall, type Outgoing } from '../sending/front-door.js';
import { isSimulatedSes } from '../core/ses.js';
import { loadRuntimeOverrides, screenPolicyOverrides } from '../operator/overrides.js';
import { Address, CAMPAIGN_RENDERER_VERSION, draftRegion } from '../sending/schemas.js';
import { hostedCost, CAMPAIGN_TESTS } from '../sending/hosted-sending.js';
import { PropertiesInput } from '../audience/schemas.js';
import type { FlowSendStep } from './definition.js';
import { bindValues } from './engine.js';
import { FLOW_INPUT_LIMITS } from './limits.js';
import { validateDefinition } from './validate.js';
import { findFlow, linkOriginFor, stepEmail, stepFooter, versionConflict } from './store.js';

const EventProperties = z.record(z.string().min(1).max(64), z.union([z.string().max(1000), z.number().finite(), z.boolean(), z.null()]))
  .refine(v => Object.keys(v).length <= FLOW_INPUT_LIMITS.eventProperties, `At most ${FLOW_INPUT_LIMITS.eventProperties} properties are supported.`);
const TestEmailInput = z.object({
  revision: z.number().int().min(1).describe('The draft revision you read (409 VERSION_CONFLICT otherwise).'),
  node: z.string().min(1).max(48).describe('The send step whose email to send.'),
  to: Address.describe('One address this workspace owns: a member’s verified email, an address at one of its verified domains, or the SES mailbox simulator.'),
  sample: z.object({ name: z.string().trim().max(200).optional(), properties: PropertiesInput.optional(), event: z.object({ properties: EventProperties.optional() }).strict().optional() }).strict().optional()
    .describe('A made-up person and event to fill the step’s variables; each variable without a value here takes its fallback.'),
}).strict().openapi('FlowTestEmailInput', { example: { revision: 1, node: 'welcome', to: 'you@example.com', sample: { properties: { firstName: 'Ada' } } } });
const TestEmailReceipt = z.object({ emailId: z.string(), test: z.literal(true), simulated: z.boolean() }).openapi('FlowTestEmailQueued');

export function registerFlowTestEmail(app: App) {
  app.openapi(createRoute({ method: 'post', path: '/v1/flows/{id}/test-email', operationId: 'sendFlowTestEmail', tags: ['Flows'], security, summary: 'Send a flow test email',
    description: `Send one step's email from a flow's draft to one address, as a test: rendered from the template's published copy with the sample's values (fallbacks where it has none), transactional, without tracking or List-Unsubscribe headers, its footer showing a placeholder Unsubscribe link and the postal address. Gated as a campaign test is: only to an address the workspace owns (422 TEST_RECIPIENT_NOT_OWNED), at most ${CAMPAIGN_TESTS.perHour} tests a clock hour shared with campaign tests (429 CAMPAIGN_TEST_LIMIT), screened and metered. Touches no contact and enrolls nobody.`,
    // Its key is kept (a campaign test's expires with its email log: maintenance.ts SEND_PATH, whose partial indexes would need rebuilding).
    request: { params: IdParams, headers: IdempotencyHeaders, body: json(TestEmailInput) }, responses: { 202: response(TestEmailReceipt, 'Queued'), ...errors } }), async c => {
    const a = actor(c, 'send'), input = c.req.valid('json'), flowId = c.req.valid('param').id;
    // With its key claimed, judge the draft, render the step, take the test budget and admit it, as testCampaign does.
    const receipt = await claimedSend(sendCall(c), a, { flowId, input }, async () => {
      const flow = await findFlow(c.env.db, a.workspaceId, flowId);
      if (input.revision !== flow.revision) throw versionConflict(flow.revision, String(input.revision));
      const checked = await validateDefinition(c.env, c.env.db, a.workspaceId, flow.draft);
      if (!checked.definition || checked.issues.length) throw Object.assign(new ApiError(422, 'FLOW_INVALID', `This draft has ${checked.issues.length} problem${checked.issues.length === 1 ? '' : 's'} (in details); fix them before testing it. validateFlow lists them too.`), { details: checked.issues as Record<string, unknown>[] });
      const def = checked.definition, step = Object.hasOwn(def.steps, input.node) ? def.steps[input.node]! : undefined;
      if (step?.type !== 'send') throw new ApiError(422, 'FLOW_STEP_NOT_SEND', step ? `${input.node} is a ${step.type} step: test a send step.` : `This flow has no step ${input.node}.`, 'node');
      const copy = checked.templates[input.node]!.published, sample = input.sample ?? {};
      // The step's values from the sample, as the runner binds them; the renderer then adds only the address, as for every flow email.
      const values = bindValues((step as FlowSendStep).variables, { contact: { email: input.to, name: sample.name ?? null, properties: sample.properties ?? {} }, event: { properties: sample.event?.properties ?? {} } });
      // Rendered as the review shows the step (stepEmail), with the sample's values and the address it goes to.
      const message = await stepEmail(c.env, def, copy, input.to, values, await draftRegion(c.env, c.env.db, a, { from: def.from }), CAMPAIGN_RENDERER_VERSION);
      await admitCampaignTest(c.env, a, input.to);
      // The footer as a flow email's recipients get it, its link the placeholder on the host a send would use now (refused as a
      // send would be when there is none); no List-Unsubscribe.
      // A flow test is not a campaign's: testCampaignId is left out (a missing one is never direct delivery, as a test is not).
      const origin = await linkOriginFor(c.env, a.workspaceId, def.from), { testCampaignId: _, ...rest } = message;
      const snapshot = { ...rest, testFlowId: flowId, linkOrigin: origin };
      stepFooter(snapshot, checked.postalAddress, origin);
      const out: Outgoing[] = [{ snapshot, recipients: hostedCost(input.to), marketing: false }];
      if (!isSimulatedSes(c.env)) await loadRuntimeOverrides(c.env);
      if (mayRunAcceptPolicy(c.env, out, screenPolicyOverrides(c.env, a.workspaceId, 'api'))) await prepareFrontDoor(c.env, a, out, false);
      return { out };
    }, { batch: false });
    const queued = receipt as { id: string; simulated: boolean };
    return c.json({ emailId: queued.id, test: true as const, simulated: queued.simulated }, 202);
  });
}
