import { createRoute, type z } from '@hono/zod-openapi';
import { and, eq, inArray, lte, sql } from 'drizzle-orm';
import type { App, DbExecutor } from '../core/types.js';
import { actor } from '../core/access.js';
import { ApiError, errors } from '../core/errors.js';
import { chargeBudget, digest, json, response, rowId, security } from '../core/http.js';
import { idempotencyKey, requestHash } from '../core/idempotency.js';
import { contacts } from '../db/audience.js';
import { contactIdentities, contactTags, flowInputReceipts } from '../db/flows.js';
import { PropertiesInput, isContactSizeCheckViolation } from '../audience/schemas.js';
import { riskFor, type Risk } from '../audience/hygiene/lists.js';
import { productName } from '../brand.js';
import { FLOW_INPUT_LIMITS } from './limits.js';
import { IdentifyInput, IdentifyResult, InputIdempotencyHeaders } from './schemas.js';

/** A request's receipt for its retries: the operation, its Idempotency-Key's SHA-256 and the hash of what it asked. */
export type InputReceipt = { op: string; key: string; hash: string };
export async function inputReceipt(op: string, key: string | undefined, request: unknown): Promise<InputReceipt | undefined> {
  return key === undefined ? undefined : { op, key: await digest(key), hash: await requestHash(request) };
}
/**
 * `work` in `tx`, under the receipt of the request's Idempotency-Key when it sent one. The key is claimed first, before any
 * contact lock: a duplicate running at the same time waits on the claim, then replays what the first stored. The same key
 * with another request is 409 IDEMPOTENCY_CONFLICT. The answer is stored in the same transaction, so a refused request
 * (it rolls back) keeps no receipt, and its key can be sent again.
 */
export async function withReceipt<T extends Record<string, unknown>>(tx: DbExecutor, workspaceId: string, receipt: InputReceipt | undefined,
  work: () => Promise<{ result: T; contactId: string | null }>): Promise<{ result: T; replayed: boolean }> {
  if (!receipt) return { result: (await work()).result, replayed: false };
  const held = and(eq(flowInputReceipts.workspaceId, workspaceId), eq(flowInputReceipts.op, receipt.op), eq(flowInputReceipts.keyDigest, receipt.key));
  // A key whose receipt has expired is a new request, whether or not retention has removed the receipt yet.
  await tx.delete(flowInputReceipts).where(and(held, lte(flowInputReceipts.expiresAt, sql`now()`)));
  const claimed = await tx.insert(flowInputReceipts).values({ workspaceId, op: receipt.op, keyDigest: receipt.key, requestHash: receipt.hash,
    expiresAt: sql`now() + make_interval(days => ${FLOW_INPUT_LIMITS.retentionDays})` }).onConflictDoNothing().returning({ op: flowInputReceipts.op });
  if (!claimed.length) {
    const [first] = await tx.select({ requestHash: flowInputReceipts.requestHash, result: flowInputReceipts.result }).from(flowInputReceipts).where(held);
    if (first && first.requestHash !== receipt.hash) throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', 'This Idempotency-Key was already used with a different request. Use a new key for a new request.');
    // Stored with its claim in one transaction, so missing only when the receipt went in between (it expired).
    if (!first?.result) throw new ApiError(409, 'IDEMPOTENCY_IN_PROGRESS', 'A request with this Idempotency-Key is still running. Retry with the same key.', undefined, true);
    return { result: first.result as T, replayed: true };
  }
  const { result, contactId } = await work();
  await tx.update(flowInputReceipts).set({ result, contactId }).where(held);
  return { result, replayed: false };
}

export type Contact = typeof contacts.$inferSelect;
const identityConflict = (message: string, retryable = false, field = 'externalId') => {
  const error = new ApiError(409, 'CONTACT_IDENTITY_CONFLICT', message, field, retryable);
  if (retryable) error.retryAfterSeconds = 1;
  return error;
};
const notIdentified = () => new ApiError(422, 'CONTACT_NOT_IDENTIFIED', 'No contact has this external ID. Send it with the contact\u2019s email to give it to them.', 'externalId');
/**
 * The contact an external ID belongs to, locked (FOR UPDATE to change it, FOR SHARE to record an event about it). The ID
 * is looked up first, then the contact is locked and the ID read again, in that order: every writer locks the contact
 * before its ID. `missing` is the caller's answer for an ID no contact has.
 */
export async function byExternalId(tx: DbExecutor, workspaceId: string, externalId: string, strength: 'update' | 'share' = 'update', missing = notIdentified, field = 'externalId'): Promise<Contact> {
  const named = and(eq(contactIdentities.workspaceId, workspaceId), eq(contactIdentities.externalId, externalId));
  const [bound] = await tx.select({ contactId: contactIdentities.contactId }).from(contactIdentities).where(named);
  if (!bound) throw missing();
  const [contact] = await tx.select().from(contacts).where(and(eq(contacts.workspaceId, workspaceId), eq(contacts.id, bound.contactId))).for(strength);
  // Deleted while this request waited for it (its ID went with it): the caller's answer for a deleted contact.
  if (contact?.deletedAt) return contact;
  // The ID's row is locked only while it is still this contact's. One that moved (or went) ends the request at once:
  // following it would lock a second contact while holding this one, out of the email order writers of several take.
  if (contact && (await tx.select({ contactId: contactIdentities.contactId }).from(contactIdentities).where(and(named, eq(contactIdentities.contactId, contact.id))).for(strength)).length) return contact;
  throw identityConflict('This external ID changed contacts while the request ran. Retry it.', true, field);
}

/**
 * identifyContact's change, in `tx`. Lock order: the contact first (found by its address, deleted ones included, or by
 * its external ID), then its identity and tag rows, as deleteContact takes them. Writes properties only when they change
 * (an update of a contact fires its statement trigger, migration 405) and never consent, suppression or risk.
 */
async function identify(tx: DbExecutor, workspaceId: string, input: z.infer<typeof IdentifyInput>, risk: unknown) {
  let contact: Contact | undefined, created = false;
  if (input.email !== undefined) {
    const byEmail = () => tx.select().from(contacts).where(and(eq(contacts.workspaceId, workspaceId), eq(contacts.email, input.email!))).for('update');
    [contact] = await byEmail();
    if (!contact) {
      // As createContact: marketing consent unknown, no consent record, the hygiene risk checked before the transaction.
      [contact] = await tx.insert(contacts).values({ id: rowId('con'), workspaceId, email: input.email, properties: input.properties ?? {}, risk: risk as Risk }).onConflictDoNothing().returning();
      if (contact) created = true;
      else [contact] = await byEmail(); // Another request made it first.
    }
  } else contact = await byExternalId(tx, workspaceId, input.externalId!);
  if (!contact) throw new ApiError(409, 'CONTACT_IDENTITY_CONFLICT', 'The contact changed while the request ran. Retry it.', 'email', true);
  if (contact.deletedAt) throw new ApiError(409, 'CONTACT_DELETED', 'This address belongs to a deleted contact, and identifying never restores one. A contact import can.', input.email !== undefined ? 'email' : 'externalId');
  // Only this contact's own identity row is locked: another contact's is never taken without that contact. Whether the ID
  // is someone else's (already, or by a request that got there first) is the insert's conflict, which waits for no lock.
  const id = contact.id;
  const [own] = await tx.select().from(contactIdentities).where(and(eq(contactIdentities.workspaceId, workspaceId), eq(contactIdentities.contactId, id))).for('update');
  let externalId = own?.externalId ?? null, changed = created;
  if (input.externalId !== undefined && externalId !== input.externalId) {
    if (own) throw identityConflict('This contact already has another external ID.');
    const [bound] = await tx.insert(contactIdentities).values({ workspaceId, externalId: input.externalId, contactId: id }).onConflictDoNothing().returning({ externalId: contactIdentities.externalId });
    if (!bound) throw identityConflict('This external ID belongs to another contact.');
    externalId = input.externalId; changed = true;
  }
  const supplied = Object.entries(input.properties ?? {});
  if (!created && supplied.some(([key, value]) => !Object.hasOwn(contact.properties, key) || contact.properties[key] !== value)) {
    const properties = { ...contact.properties, ...input.properties }, fits = PropertiesInput.safeParse(properties);
    if (!fits.success) throw new ApiError(422, 'VALIDATION_FAILED', `With these properties merged in, the contact\u2019s would break a limit: ${fits.error.issues[0]?.message ?? 'at most 50 keys and 16 KiB of JSON'}`, 'properties');
    await tx.update(contacts).set({ properties, updatedAt: new Date().toISOString() }).where(and(eq(contacts.workspaceId, workspaceId), eq(contacts.id, id)));
    changed = true;
  }
  const tagged = and(eq(contactTags.workspaceId, workspaceId), eq(contactTags.contactId, id));
  const remove = [...new Set(input.removeTags ?? [])], add = [...new Set(input.addTags ?? [])];
  if (remove.length && (await tx.delete(contactTags).where(and(tagged, inArray(contactTags.tag, remove))).returning({ tag: contactTags.tag })).length) changed = true;
  if (add.length && (await tx.insert(contactTags).values(add.map(tag => ({ workspaceId, contactId: id, tag }))).onConflictDoNothing().returning({ tag: contactTags.tag })).length) changed = true;
  const tags = (await tx.select({ tag: contactTags.tag }).from(contactTags).where(tagged)).map(row => row.tag).sort();
  if (tags.length > FLOW_INPUT_LIMITS.tagsPerContact) throw new ApiError(422, 'CONTACT_TAGS_LIMIT', `A contact can have at most ${FLOW_INPUT_LIMITS.tagsPerContact} tags; this would give it ${tags.length}. Remove some with removeTags.`, 'addTags');
  const result: IdentifyResult = { contactId: id, created, changed, externalId, tags };
  return { result, contactId: id };
}

export function registerFlowInputs(app: App) {
  app.openapi(createRoute({ method: 'post', path: '/v1/contacts/identify', operationId: 'identifyContact', tags: ['Flows'], security, summary: 'Identify a contact',
    description: `Tell ${productName} who one of your app's users is: find or create the contact by email, or find it by your app's own ID (externalId), and merge in properties and tags, in one call. With both, the ID is given to the address's contact. Never changes consent, suppression or risk, and never restores a deleted contact. ${FLOW_INPUT_LIMITS.identifyPerMinute} calls a minute per workspace.`,
    request: { headers: InputIdempotencyHeaders, body: json(IdentifyInput) }, responses: { 200: response(IdentifyResult), ...errors } }), async c => {
    const identity = actor(c, 'editContent'), input = c.req.valid('json'), key = idempotencyKey(c.req.header('Idempotency-Key'));
    if (!await chargeBudget(c.env, identity.workspaceId, 'flows:identify', FLOW_INPUT_LIMITS.identifyPerMinute)) {
      c.header('Retry-After', '60');
      throw new ApiError(429, 'FLOW_INPUT_RATE_LIMITED', `This workspace allows ${FLOW_INPUT_LIMITS.identifyPerMinute} identify calls per minute. Retry after the window resets.`, undefined, true);
    }
    const risk = input.email === undefined ? undefined : await riskFor(c.env, input.email, identity.workspaceId), receipt = await inputReceipt('identify', key, input);
    try {
      const { result, replayed } = await c.env.db.transaction(tx => withReceipt(tx, identity.workspaceId, receipt, () => identify(tx, identity.workspaceId, input, risk)));
      if (replayed) c.header('Idempotent-Replayed', 'true');
      return c.json(result, 200);
    } catch (err) {
      if (isContactSizeCheckViolation(err)) throw new ApiError(422, 'VALIDATION_FAILED', 'Contact properties must total at most 16 KiB of JSON.', 'properties');
      throw err;
    }
  });
}
