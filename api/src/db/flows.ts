import { sql } from 'drizzle-orm';
import { index, jsonb, pgTable, primaryKey, text, timestamp, uniqueIndex } from 'drizzle-orm/pg-core';

// Flows' inputs (src/flows/inputs.ts, migration 599): a contact's external ID and tags, and the answers kept for retries.
const scope = () => ({ workspaceId: text('workspace_id').notNull() });
const at = (name: string) => timestamp(name, { withTimezone: true, mode: 'string' });
export const contactIdentities = pgTable('audience_contact_identities', { ...scope(), externalId: text('external_id').notNull(), contactId: text('contact_id').notNull(), createdAt: at('created_at').notNull().defaultNow() },
  t => [primaryKey({ columns: [t.workspaceId, t.externalId] }), uniqueIndex('audience_contact_identities_contact').on(t.workspaceId, t.contactId)]);
export const contactTags = pgTable('audience_contact_tags', { ...scope(), contactId: text('contact_id').notNull(), tag: text('tag').notNull(), addedAt: at('added_at').notNull().defaultNow() },
  t => [primaryKey({ columns: [t.workspaceId, t.contactId, t.tag] }), index('audience_contact_tags_tag').on(t.workspaceId, t.tag, t.contactId)]);
export const flowInputReceipts = pgTable('flow_input_receipts', { ...scope(), op: text('op').notNull(), keyDigest: text('key_digest').notNull(), requestHash: text('request_hash').notNull(),
  contactId: text('contact_id'), result: jsonb('result').$type<Record<string, unknown>>(), createdAt: at('created_at').notNull().defaultNow(), expiresAt: at('expires_at').notNull() },
  t => [primaryKey({ columns: [t.workspaceId, t.op, t.keyDigest] }), index('flow_input_receipts_expiry').on(t.expiresAt), index('flow_input_receipts_contact').on(t.workspaceId, t.contactId).where(sql`${t.contactId} IS NOT NULL`)]);
