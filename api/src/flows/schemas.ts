import { z } from '@hono/zod-openapi';
import { Email, PropertiesInput } from '../audience/schemas.js';
import { FLOW_EVENT_NAME, FLOW_INPUT_LIMITS, FLOW_LIMITS, FLOW_TAG } from './limits.js';
import { flowExample } from './definition.js';
import { SIMULATION_MAX_CHANGES } from './simulate.js';

export const Tag = z.string().regex(FLOW_TAG, 'A tag is 1-48 lower-case letters, digits, _ and -, starting with a letter or digit.')
  .openapi('ContactTag', { example: 'trial', description: 'A contact tag: 1-48 lower-case letters, digits, _ and -, starting with a letter or digit.' });
export const ExternalId = z.string().min(1).max(FLOW_INPUT_LIMITS.externalIdBytes).regex(/^[\x21-\x7e]+$/, 'Use printable ASCII without spaces.')
  .openapi('ContactExternalId', { example: 'usr_42', description: `Your app's own ID for this person: 1-${FLOW_INPUT_LIMITS.externalIdBytes} printable ASCII characters, no spaces. One contact per ID and one ID per contact.` });
const Tags = (what: string) => z.array(Tag).max(FLOW_INPUT_LIMITS.tagsPerContact).optional().describe(what);
export const IdentifyInput = z.object({
  email: Email.optional().describe('The contact\u2019s address. Finds the contact, or creates one with marketing consent unknown.'),
  externalId: ExternalId.optional().describe('Alone, it must already belong to a contact. With email, it is given to that contact if neither has one yet.'),
  properties: PropertiesInput.optional().describe(`Merged into the contact\u2019s properties key by key (null is stored as null); the result must stay within 50 keys and 16 KiB of JSON.`),
  addTags: Tags(`Tags to add. A contact has at most ${FLOW_INPUT_LIMITS.tagsPerContact}.`),
  removeTags: Tags('Tags to remove, before addTags is applied.'),
}).strict().superRefine((v, ctx) => {
  if (v.email === undefined && v.externalId === undefined) ctx.addIssue({ code: 'custom', path: ['email'], message: 'Send email, externalId or both.' });
  if (v.addTags?.some(tag => v.removeTags?.includes(tag))) ctx.addIssue({ code: 'custom', path: ['removeTags'], message: 'A tag cannot be in both addTags and removeTags.' });
}).openapi('IdentifyContactInput', { example: { email: 'lee@example.com', externalId: 'usr_42', properties: { plan: 'free' }, addTags: ['trial'] } });
export const IdentifyResult = z.object({
  contactId: z.string(),
  created: z.boolean().describe('This request created the contact.'),
  changed: z.boolean().describe('This request changed the contact: created it, gave it its external ID, or changed its properties or tags.'),
  externalId: z.string().nullable().describe('The contact\u2019s external ID, or null when it has none.'),
  tags: z.array(z.string()).describe('The contact\u2019s tags after this request, sorted.'),
}).openapi('IdentifyContactResult');
export type IdentifyResult = z.infer<typeof IdentifyResult>;
// Receipts are kept FLOW_INPUT_LIMITS.retentionDays days (maintenance.ts), for the workspace, whichever credential sends them.
export const InputIdempotencyHeaders = z.object({
  'Idempotency-Key': z.string().optional().openapi({
    minLength: 1, maxLength: 200, pattern: '^[\\x21-\\x7E]+$', example: 'signup-usr_42',
    description: `Optional. Makes retries safe: a repeat with the same key and the same body returns the first answer, with Idempotent-Replayed: true, and changes nothing. A duplicate sent while the first is still running waits for it and gets the same answer. Reusing a key with a different body returns 409 IDEMPOTENCY_CONFLICT. Keys belong to the workspace and are kept ${FLOW_INPUT_LIMITS.retentionDays} days; a refused request keeps none.`,
  }),
});

export const EventName = z.string().max(80).regex(FLOW_EVENT_NAME, 'An event name is dotted lower-case words, such as user.signed_up.')
  .openapi('AppEventName', { example: 'user.signed_up', description: 'What happened, as dotted lower-case words (letters, digits and _), at most 80 characters: user.signed_up, order.paid. Names starting nightmail., email., contact., account., mailbox. or system. are ours (422 EVENT_NAME_RESERVED).' });
const EventProperties = z.record(z.string().min(1).max(64), z.union([z.string().max(1000), z.number().finite(), z.boolean(), z.null()]))
  .refine(v => Object.keys(v).length <= FLOW_INPUT_LIMITS.eventProperties, `At most ${FLOW_INPUT_LIMITS.eventProperties} properties are supported.`)
  .describe(`Up to ${FLOW_INPUT_LIMITS.eventProperties} keys with a string, number, boolean or null each. Kept with the event; they never change the contact.`);
export const TrackInput = z.object({
  name: EventName,
  contact: z.union([z.object({ email: Email }).strict(), z.object({ externalId: ExternalId }).strict()])
    .describe('Who it happened to: an existing contact, by its address or by your app\u2019s ID for them (identifyContact sets one). 422 CONTACT_NOT_IDENTIFIED for anyone else.'),
  occurredAt: z.string().datetime({ offset: true }).optional().describe('When it happened: at most 7 days ago and 5 minutes ahead. Defaults to when it was received.'),
  properties: EventProperties.optional(),
}).strict().openapi('TrackAppEventInput', { example: { name: 'user.signed_up', contact: { email: 'lee@example.com' }, properties: { plan: 'free' } } });
export type TrackInput = z.infer<typeof TrackInput>;
export const TrackReceipt = z.object({
  eventId: z.string(), receivedAt: z.string(),
  enrollments: z.array(z.object({ flowId: z.string(), enrollmentId: z.string() })).describe('The flows this event started for the contact.'),
  skipped: z.array(z.object({ flowId: z.string(), reason: z.string() })).describe('The flows this event could have started, and why it did not.'),
}).openapi('AppEventReceipt');
export type TrackReceipt = z.infer<typeof TrackReceipt>;
// Required: an event is recorded exactly once per key. Kept FLOW_INPUT_LIMITS.retentionDays days, as the event is.
export const TrackIdempotencyHeaders = z.object({
  'Idempotency-Key': z.string().openapi({
    minLength: 1, maxLength: 200, pattern: '^[\\x21-\\x7E]+$', example: 'signup-usr_42',
    description: `Required: one key per event, such as your own event ID. A repeat with the same key and the same body returns the first receipt, with Idempotent-Replayed: true, and records nothing. A duplicate sent while the first is still running waits for it and gets the same receipt. Reusing a key with a different body returns 409 IDEMPOTENCY_CONFLICT. Keys belong to the workspace and are kept ${FLOW_INPUT_LIMITS.retentionDays} days; a refused event keeps none.`,
  }),
});

// ---- Flow definitions (routes.ts) ----
// A draft's definition as sent: any object up to 64 KiB of JSON. A draft may be invalid; validateFlow and simulateFlow judge it.
export const DefinitionInput = z.record(z.string(), z.unknown()).describe(`A flow definition (getFlowSchema has its JSON Schema and an example), at most ${FLOW_LIMITS.definitionBytes / 1024} KiB of JSON. A draft may be incomplete or invalid; validateFlow lists its problems.`);
export const FlowDraftInput = z.object({ definition: DefinitionInput }).strict().openapi('FlowDraftInput', { example: { definition: flowExample() } });
const FlowLive = z.object({ version: z.number().int(), digest: z.string(), publishedAt: z.string() }).nullable().describe('The version people are enrolled in, or null while the flow has never been activated.');
const FlowReview = z.object({ id: z.string(), kind: z.enum(['activate', 'resume']), expiresAt: z.string(), reviewUrl: z.string() }).nullable().describe('An activation waiting for a person to confirm it, or null.');
const flowFields = { id: z.string(), workspaceId: z.string(), name: z.string().describe('The definition’s name, or Untitled flow while it has none.'), state: z.enum(['draft', 'active', 'paused']),
  revision: z.number().int().describe('Counts saves of the draft; send it as If-Match to updateFlowDraft and as revision to simulateFlow.'), live: FlowLive, pendingReview: FlowReview, createdAt: z.string(), updatedAt: z.string() };
export const FlowSummary = z.object(flowFields).openapi('FlowSummary');
export const Flow = z.object({ ...flowFields, definition: z.record(z.string(), z.unknown()).describe('The draft as last saved.') }).openapi('Flow');
export const FlowIssue = z.object({ pointer: z.string().describe('A JSON Pointer into the definition; empty for the workspace as a whole.'), node: z.string().optional().describe('The step it is about.'),
  code: z.string(), message: z.string(), hint: z.string().optional() }).openapi('FlowIssue');
export const FlowValidation = z.object({ valid: z.boolean(), issues: z.array(FlowIssue).describe('Every problem at once, structural and against this workspace (sender, postal address, templates, topics).'),
  estimatedMaxSends: z.number().int().describe('The most emails one person can get from one run; 0 while the definition’s shape is wrong.') }).openapi('FlowValidation');
const Scalar = z.union([z.string().max(2000), z.number().finite(), z.boolean()]);
const SimulatedProperties = (most: number) => z.record(z.string().min(1).max(80), z.union([Scalar, z.null()])).refine(v => Object.keys(v).length <= most, `At most ${most} properties are supported.`);
const Consent = z.enum(['subscribed', 'unknown', 'unsubscribed']);
const Instant = z.string().datetime({ offset: true });
export const SimulateInput = z.object({
  revision: z.number().int().min(1).describe('The draft revision you read: a different one is 409 VERSION_CONFLICT.'),
  clock: Instant.describe('When the event arrives, and the simulated clock starts.'),
  contact: z.object({ email: Email.optional(), name: z.string().max(200).optional(), properties: SimulatedProperties(50).optional(), tags: z.array(Tag).max(FLOW_INPUT_LIMITS.tagsPerContact).optional(),
    consent: Consent.optional(), suppressed: z.boolean().optional() }).strict().optional()
    .describe('A made-up person; no contact is read. Defaults: lee@example.com, no name, properties or tags, consent subscribed, not suppressed.'),
  trigger: z.object({ properties: SimulatedProperties(FLOW_INPUT_LIMITS.eventProperties).optional() }).strict().optional().describe('The event’s properties.'),
  changes: z.array(z.object({ at: Instant, patch: z.object({ addTags: z.array(Tag).max(FLOW_INPUT_LIMITS.tagsPerContact).optional(), removeTags: z.array(Tag).max(FLOW_INPUT_LIMITS.tagsPerContact).optional(),
    properties: SimulatedProperties(50).optional(), consent: Consent.optional(), suppressed: z.boolean().optional(), deleted: z.boolean().optional() }).strict() }).strict()).max(SIMULATION_MAX_CHANGES).optional()
    .describe(`What happens to the person and when, in time order (at most ${SIMULATION_MAX_CHANGES}). A change at the same instant as a step applies first.`),
  until: Instant.optional().describe('Where the clock stops, at most 90 days after clock. Defaults to 90 days.'),
}).strict().openapi('SimulateFlowInput', { example: { revision: 1, clock: '2026-11-29T09:00:00Z', contact: { email: 'lee@example.com', properties: { firstName: 'Lee' } } } });
export const SimulationResult = z.object({
  note: z.string().optional().describe('What flows do not do here yet, and so how to read the timeline: tell the person you build the flow for.'),
  dryRun: z.literal(true).describe('Always true: a simulation sends and changes nothing.'),
  digest: z.string().describe('What a person approving this draft would approve: the definition with today’s published templates and the postal address, as sha256 hex.'),
  timeline: z.array(z.object({ at: z.string(), node: z.string(), result: z.enum(['sent', 'would_send', 'skipped', 'waited', 'completed', 'would_complete', 'exited', 'not_enrolled'])
      .describe('would_send: an email flows do not send here yet (note). would_complete: the end of a path that passes one.'), reason: z.string().optional(),
    subject: z.string().optional().describe('The subject as this person would get it.'), templateId: z.string().optional(), templateRevision: z.number().int().optional(), nextAt: z.string().optional(),
    onceSending: z.literal(true).optional().describe('While flows do not send (note), after the first email: the path once they do. Until then the person waits at that email.') })),
  truncated: z.boolean().describe('The clock reached until before the run ended.'),
}).openapi('FlowSimulation');
export const FlowSchemaResult = z.object({
  schemaVersion: z.literal(1), definition: z.record(z.string(), z.unknown()).describe('The JSON Schema (2020-12) of exactly what this release accepts.'),
  limits: z.object({ definitionBytes: z.number().int(), steps: z.number().int(), sends: z.number().int(), waitMinMs: z.number().int(), waitMaxMs: z.number().int(), runMaxMs: z.number().int(),
    flowsPerWorkspace: z.number().int(), activeFlowsPerEvent: z.number().int(), pilotEnrollments: z.number().int() }),
  note: z.string().optional().describe('What flows do not do here yet: tell the person you build the flow for.'),
  example: z.record(z.string(), z.unknown()).describe('The welcome flow: three emails, the second skipped for a person tagged upgraded.'),
}).openapi('FlowSchema');
