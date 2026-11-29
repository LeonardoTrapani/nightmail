import { sql } from 'drizzle-orm';
import { date, index, integer, jsonb, pgTable, primaryKey, text, timestamp, uniqueIndex } from 'drizzle-orm/pg-core';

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
// App events (src/flows/events.ts, migration 600), and how many a workspace recorded each UTC day.
export const flowEvents = pgTable('flow_events', { ...scope(), id: text('id').notNull(), contactId: text('contact_id').notNull(), name: text('name').notNull(), occurredAt: at('occurred_at').notNull(),
  receivedAt: at('received_at').notNull().defaultNow(), properties: jsonb('properties').$type<Record<string, string | number | boolean | null>>().notNull().default({}) },
  t => [primaryKey({ columns: [t.workspaceId, t.id] }), index('flow_events_contact').on(t.workspaceId, t.contactId, t.name, t.occurredAt.desc()), index('flow_events_received').on(t.receivedAt)]);
export const flowInputUsage = pgTable('flow_input_usage', { ...scope(), day: date('day', { mode: 'string' }).notNull(), events: integer('events').notNull().default(0) },
  t => [primaryKey({ columns: [t.workspaceId, t.day] })]);
// A workspace's flows (src/flows/routes.ts, migration 601): each one's draft, and once activation exists its live version.
export const flows = pgTable('flows', { ...scope(), id: text('id').notNull(), name: text('name').notNull(), state: text('state').$type<'draft' | 'active' | 'paused'>().notNull().default('draft'),
  revision: integer('revision').notNull().default(1), draft: jsonb('draft').$type<Record<string, unknown>>().notNull(), liveVersion: integer('live_version'), triggerKind: text('trigger_kind'), triggerKey: text('trigger_key'),
  activatedAt: at('activated_at'), createdBy: text('created_by').notNull(), createdAt: at('created_at').notNull().defaultNow(), updatedAt: at('updated_at').notNull().defaultNow() },
  t => [primaryKey({ columns: [t.workspaceId, t.id] }), index('flows_active_trigger').on(t.workspaceId, t.triggerKind, t.triggerKey).where(sql`${t.state} = 'active'`)]);
// Activation (src/flows/activation.ts, migration 602): what a person confirmed, kept unchanged, and the requests waiting for one.
export const flowVersions = pgTable('flow_versions', { ...scope(), flowId: text('flow_id').notNull(), version: integer('version').notNull(), definition: jsonb('definition').$type<Record<string, unknown>>().notNull(),
  artifacts: jsonb('artifacts').$type<Record<string, unknown>>().notNull(), digest: text('digest').notNull(), rendererVersion: integer('renderer_version').notNull(), authority: jsonb('authority').$type<Record<string, unknown>>().notNull(),
  approvedBy: text('approved_by').notNull(), publishedAt: at('published_at').notNull() },
  t => [primaryKey({ columns: [t.workspaceId, t.flowId, t.version] })]);
export const flowReviews = pgTable('flow_reviews', { ...scope(), id: text('id').notNull(), flowId: text('flow_id').notNull(), kind: text('kind').$type<'activate' | 'resume'>().notNull(), revision: integer('revision').notNull(),
  version: integer('version'), digest: text('digest').notNull(), requester: jsonb('requester').$type<{ keyId: string; credential: string; label?: string }>().notNull(), createdAt: at('created_at').notNull().defaultNow(),
  expiresAt: at('expires_at').notNull(), consumedAt: at('consumed_at') },
  t => [primaryKey({ columns: [t.workspaceId, t.id] }), uniqueIndex('flow_reviews_open').on(t.workspaceId, t.flowId).where(sql`${t.consumedAt} IS NULL`), index('flow_reviews_retired').on(sql`(coalesce(${t.consumedAt}, ${t.expiresAt}))`)]);
