import { z } from '@hono/zod-openapi';
import { Email, PropertiesInput } from '../audience/schemas.js';
import { FLOW_INPUT_LIMITS, FLOW_TAG } from './limits.js';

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
