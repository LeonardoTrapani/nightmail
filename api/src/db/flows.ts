import { sql } from 'drizzle-orm';
import { date, index, integer, jsonb, pgTable, primaryKey, text, timestamp, unique, uniqueIndex } from 'drizzle-orm/pg-core';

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

// Enrollment (src/flows/enroll.ts and runner.ts, migration 604): who entered each flow once, each person's run through a
// version, the steps it reached, and the pilot enrollments a workspace used; and sending (migration 605): a send step's
// email and when it was admitted, and each flow's tally of emails.
export const flowPeople = pgTable('flow_people', { ...scope(), flowId: text('flow_id').notNull(), contactId: text('contact_id').notNull(), firstEntryAt: at('first_entry_at').notNull().defaultNow() },
  t => [primaryKey({ columns: [t.workspaceId, t.flowId, t.contactId] })]);
export type EnrollmentState = 'active' | 'completed' | 'exited' | 'failed' | 'unknown';
export const flowEnrollments = pgTable('flow_enrollments', { ...scope(), id: text('id').notNull(), flowId: text('flow_id').notNull(), version: integer('version').notNull(), contactId: text('contact_id').notNull(),
  entryKey: text('entry_key').notNull(), triggerContext: jsonb('trigger_context').$type<Record<string, unknown>>().notNull(), state: text('state').$type<EnrollmentState>().notNull().default('active'),
  reason: text('reason'), startedAt: at('started_at').notNull().defaultNow(), endedAt: at('ended_at') },
  t => [primaryKey({ columns: [t.workspaceId, t.id] }), unique('flow_enrollments_entry').on(t.workspaceId, t.flowId, t.contactId, t.entryKey),
    uniqueIndex('flow_enrollments_open').on(t.workspaceId, t.flowId, t.contactId).where(sql`${t.endedAt} IS NULL`), index('flow_enrollments_contact').on(t.workspaceId, t.contactId), index('flow_enrollments_flow').on(t.workspaceId, t.flowId, t.id)]);
export type StepState = 'pending' | 'sending' | 'awaiting' | 'sent' | 'skipped' | 'done' | 'rejected' | 'unknown' | 'cancelled';
const live = sql`state IN ('pending', 'sending', 'awaiting')`;
export const flowStepRuns = pgTable('flow_step_runs', { ...scope(), enrollmentId: text('enrollment_id').notNull(), node: text('node').notNull(), flowId: text('flow_id').notNull(), contactId: text('contact_id').notNull(),
  state: text('state').$type<StepState>().notNull().default('pending'), dueAt: at('due_at').notNull(), settledAt: at('settled_at'), decision: jsonb('decision').$type<Record<string, unknown>>(),
  startedAt: at('started_at'), emailId: text('email_id'), admittedAt: at('admitted_at'), checks: integer('checks').notNull().default(0) },
  t => [primaryKey({ columns: [t.workspaceId, t.enrollmentId, t.node] }),
    index('flow_step_runs_due').on(t.dueAt, t.workspaceId).where(live), index('flow_step_runs_workspace_due').on(t.workspaceId, t.dueAt).where(live),
    uniqueIndex('flow_step_runs_email').on(t.workspaceId, t.emailId).where(sql`${t.emailId} IS NOT NULL`), index('flow_step_runs_admitted').on(t.workspaceId, t.flowId, t.admittedAt).where(sql`${t.admittedAt} IS NOT NULL`),
    index('flow_step_runs_in_doubt').on(t.workspaceId, t.flowId).where(sql`${t.state} = 'sending'`)]);
// Each flow's admitted emails, with no contact, for its per-flow daily cap (runner.ts); kept 25 hours.
export const flowSendTally = pgTable('flow_send_tally', { ...scope(), flowId: text('flow_id').notNull(), at: at('at').notNull() },
  t => [index('flow_send_tally_flow').on(t.workspaceId, t.flowId, t.at)]);
export const flowWorkspaceUsage = pgTable('flow_workspace_usage', { workspaceId: text('workspace_id').primaryKey(), pilotEnrollments: integer('pilot_enrollments').notNull() });
