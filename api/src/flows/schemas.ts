import { z } from '@hono/zod-openapi';
import { Email, PropertiesInput } from '../audience/schemas.js';
import { FLOW_EVENT_NAME, FLOW_INPUT_LIMITS, FLOW_TAG } from './limits.js';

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
