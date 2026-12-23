import { bigint, bigserial, boolean, customType, index, integer, smallint,jsonb, pgTable, primaryKey, text, timestamp, unique, uniqueIndex } from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';
import type { HostStatus } from '../core/states.js';

/** Workspace-wide readers may see durable mail, but not an ended inbox's mail while GC drains. */
export function retainedMail(probe: 'exists' | 'perMessage' = 'exists') {
  const liveLink = sql`FROM mailbox_messages l JOIN mailboxes b ON b.id=l.mailbox_id WHERE l.message_id=${mailMessages.id}
    AND (b.delete_after IS NULL OR b.delete_after>statement_timestamp())`;
  // On the ordered Messages page, EXISTS inside the OR can build a hash of every live link before LIMIT.
  // A scalar probe seeks by message ID instead. The page can still scan past long runs of nonretained mail.
  const linked = probe === 'perMessage'
    ? sql`COALESCE((SELECT true ${liveLink} LIMIT 1), false)`
    : sql`EXISTS(SELECT ${liveLink})`;
  return sql`(${mailMessages.lifecycle}='default' OR ${linked})`;
}

export type MailAddress = { name: string | null; address: string };
export type MailHeader = { name: string; value: string };
export type MxReport = {
  state: 'active' | 'missing' | 'conflict' | 'mixed' | 'wrong_region' | 'null_mx' | 'cname' | 'error';
  expected: { type: 'MX'; name: string; value: string; priority: number };
  records: { priority: number; host: string; provider: string | null }[];
  providers: string[];
  /** The CNAME target when `state` is cname: an MX can't coexist with a CNAME (RFC 1034). */
  target?: string;
  /** Mail for the name may be split: several MX records, or another host at the same or better preference than SES. */
  split?: boolean;
  message: string;
  checkedAt: string;
};
// Keep the existing CHECK constraint and default. Only the DB uses the old enum spelling.
const catchAll = customType<{data:'create_address'|'store';driverData:'create_mailbox'|'store'}>({
  dataType: () => 'text', toDriver: v => v === 'store' ? v : 'create_mailbox', fromDriver: v => v === 'store' ? v : 'create_address',
});
export type MailboxPermission = 'read' | 'send' | 'modify' | 'create';
export type SendLimits = { perHour: number; perDay: number; perRecipientPerHour: number; perThreadPer10Minutes: number };
export type Verdicts = { simulated?:boolean; spf?: string; dkim?: string; dmarc?: string; spam?: string; virus?: string; /** Set at ingest by forwardEligibility (mailbox-ingest.ts); without it a message is never forwarded. */ forwardEligible?: boolean; /** Set by the store (ingest/store.ts): whether this delivery's author was verified, as received. An object, so no response that lists verdicts shows it. */ author?: { verified: boolean }; origin?: string; fields?: boolean; /** Internal marker for client-append body parsing; an object so publicVerdicts omits it. */ body?: { parsed?: boolean }; toCount?: number; ccCount?: number; replyToCount?: number; referencesCount?: number };

const scope = () => ({ workspaceId: text('workspace_id').notNull() });
const ts = (name: string) => timestamp(name, { withTimezone: true, mode: 'string' });

export const mailboxWriteLanes = pgTable('mailbox_write_lanes', { workspaceId:text('workspace_id').notNull(), lane: text('lane').$type<'address' | 'ingest' | 'events'>().notNull() }, t=>[primaryKey({columns:[t.workspaceId,t.lane]})]);

export const mailboxRegions = pgTable('mailbox_regions', {
  workspaceId: text('workspace_id').notNull(), region: text('region').notNull(),
  accountId: text('account_id'), bucket: text('bucket'), topicArn: text('topic_arn'), ruleSetName: text('rule_set_name'),
  reconcileLeaseUntil: ts('reconcile_lease_until'), lastReconciledAt: ts('last_reconciled_at'), lastError: text('last_error'),
  updatedAt: ts('updated_at').notNull().defaultNow(),
}, t => [primaryKey({ columns: [t.workspaceId, t.region] })]);

export const mailboxDomains = pgTable('mailbox_domains', {
  id: text('id').primaryKey(), ...scope(), domainId: text('domain_id').notNull(), name: text('name').notNull(), receivingHost:text('receiving_host'), region: text('region').notNull(),
  status: text('status').$type<HostStatus>().notNull(), catchAll: catchAll('catch_all').notNull().default(sql`'store'`),
  mx: jsonb('mx').$type<MxReport | null>(), mxMisses:smallint('mx_misses').notNull().default(0),lastError: text('last_error'), enabledAt: ts('enabled_at'), checkedAt: ts('checked_at'),
  // One row is one receiving host of a domain (its host is coalesce(receiving_host,name)). The domain's first row has no
  // parent; every further host (the root, reply., acme. ...) points at it and shares its SES domain. Hosted: when a routing
  // host's MX went missing (two-hour grace) and the last DNS issue found there.
  lostSince: ts('lost_since'), issue: jsonb('issue').$type<import('../domains/receiving/host.js').ReceivingIssue | null>(),
  parentId: text('parent_id'), acceptSubdomains: boolean('accept_subdomains').notNull().default(false),
  metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
  createdAt: ts('created_at').notNull().defaultNow(), updatedAt: ts('updated_at').notNull().defaultNow(),
}, t => [unique('mailbox_domains_name').on(t.workspaceId, t.name), uniqueIndex('mailbox_domains_domain').on(t.workspaceId, t.domainId).where(sql`${t.parentId} IS NULL`),
  uniqueIndex('mailbox_domains_routing_host').on(t.receivingHost).where(sql`${t.receivingHost} IS NOT NULL AND ${t.status} IN ('active','provisioning')`), index('mailbox_domains_region').on(t.workspaceId, t.region, t.status)]);

export const mailboxes = pgTable('mailboxes', {
  id: text('id').primaryKey(), ...scope(), key:text('key'), domainId: text('domain_id').notNull(), address: text('address').notNull(), displayName: text('display_name'),
  rules: jsonb('rules').$type<string[]>().notNull().default([]), metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
  origin: text('origin').$type<'api' | 'auto'>().notNull().default('api'),
  sendLimits: jsonb('send_limits').$type<Partial<SendLimits>>().notNull().default({}),
  requireDmarc: boolean('require_dmarc').notNull().default(false),
  expiresAt: ts('expires_at'),
  kind: text('kind').$type<'inbox' | 'address'>().notNull().default('address'), deleteAfter: ts('delete_after'),
  /** forever: its mail's raw is kept until deleted (a persistent inbox, or an address a mail app opens). ephemeral: an expiring inbox. */
  retentionMode: text('retention_mode').$type<'default' | 'forever' | 'ephemeral'>().notNull().default('default'),
  createdAt: ts('created_at').notNull().defaultNow(), updatedAt: ts('updated_at').notNull().defaultNow(),
}, t => [index('mailboxes_page').on(t.workspaceId, t.id), index('mailboxes_domain').on(t.workspaceId, t.domainId), index('mailboxes_inbox_page').on(t.workspaceId, t.id).where(sql`${t.kind} = 'inbox'`)]);

export const mailboxAddresses = pgTable('mailbox_addresses', {
  ...scope(), address: text('address').notNull(), mailboxId: text('mailbox_id').notNull(), kind: text('kind').$type<'primary' | 'alias' | 'public'>().notNull(),
  createdAt: ts('created_at').notNull().defaultNow(),
}, t => [primaryKey({ columns: [t.workspaceId, t.address] }), index('mailbox_addresses_mailbox').on(t.mailboxId), uniqueIndex('mailbox_addresses_one_public').on(t.mailboxId).where(sql`${t.kind} = 'public'`)]);

export const mailThreads = pgTable('mail_threads', {
  id: text('id').primaryKey(), ...scope(), subject: text('subject').notNull().default(''), messageCount: integer('message_count').notNull().default(0),
  lastMessageAt: ts('last_message_at').notNull().defaultNow(), createdAt: ts('created_at').notNull().defaultNow(),
});

export const mailMessages = pgTable('mail_messages', {
  mime:jsonb('mime').$type<import('../mailbox/mime-index.js').MimePart>(),
  lifecycle:text('lifecycle').notNull().default('default'),
  id: text('id').primaryKey(), ...scope(), direction: text('direction').$type<'inbound' | 'outbound'>().notNull(), threadId: text('thread_id').notNull(),
  region: text('region'), domainId: text('domain_id'), sesMessageId: text('ses_message_id'), sendingEmailId: text('sending_email_id'),
  messageId: text('message_id'), inReplyTo: text('in_reply_to'), references: jsonb('references').$type<string[]>().notNull().default([]),
  subject: text('subject').notNull().default(''), fromAddress: text('from_address').notNull().default(''), fromName: text('from_name'),
  to: jsonb('to').$type<MailAddress[]>().notNull().default([]), cc: jsonb('cc').$type<MailAddress[]>().notNull().default([]),
  bcc: jsonb('bcc').$type<MailAddress[]>().notNull().default([]), replyTo: jsonb('reply_to').$type<MailAddress[]>().notNull().default([]),
  envelopeFrom: text('envelope_from'), envelopeTo: jsonb('envelope_to').$type<string[]>().notNull().default([]),
  sentAt: ts('sent_at'), receivedAt: ts('received_at').notNull().defaultNow(),
  text: text('text'), html: text('html'), bodyTruncated: boolean('body_truncated').notNull().default(false), snippet: text('snippet').notNull().default(''),
  headers: jsonb('headers').$type<MailHeader[]>().notNull().default([]), attachmentCount: integer('attachment_count').notNull().default(0), sizeBytes: integer('size_bytes'),
  rawBucket: text('raw_bucket'), rawKey: text('raw_key'), verdicts: jsonb('verdicts').$type<Verdicts>().notNull().default({}),
  spam: boolean('spam').notNull().default(false), automated: boolean('automated').notNull().default(false), status: text('status').notNull().default('received'),
  senderMailboxId: text('sender_mailbox_id'), errorCode: text('error_code'), suppressionReason: text('suppression_reason'),
  createdAt: ts('created_at').notNull().defaultNow(), updatedAt: ts('updated_at').notNull().defaultNow(),
}, t => [index('mail_messages_tenant_page').on(t.workspaceId, t.direction, t.receivedAt.desc(), t.id.desc())]);

export const mailboxMessages = pgTable('mailbox_messages', {
  heldReason:text('held_reason'),
  mailboxId: text('mailbox_id').notNull(), messageId: text('message_id').notNull(), ...scope(), threadId: text('thread_id').notNull(),
  direction: text('direction').$type<'inbound' | 'outbound'>().notNull(), read: boolean('read').notNull().default(false), receivedAt: ts('received_at').notNull(),
  labels: text('labels').array().notNull().default([]),
}, t => [primaryKey({ columns: [t.mailboxId, t.messageId] }), index('mailbox_messages_message_mailbox').on(t.messageId, t.mailboxId),
  index('mailbox_messages_tenant_thread_page').on(t.workspaceId, t.threadId, t.receivedAt.desc(), t.messageId.desc())]);

export const mailboxThreads = pgTable('mailbox_threads', {
  mailboxId: text('mailbox_id').notNull(), threadId: text('thread_id').notNull(), ...scope(),
  subject: text('subject').notNull().default(''), snippet: text('snippet').notNull().default(''), participants: jsonb('participants').$type<MailAddress[]>().notNull().default([]),
  messageCount: integer('message_count').notNull().default(0), unreadCount: integer('unread_count').notNull().default(0),
  lastMessageAt: ts('last_message_at').notNull(), lastInboundAt: ts('last_inbound_at'),
  archived: boolean('archived').notNull().default(false), starred: boolean('starred').notNull().default(false), spam: boolean('spam').notNull().default(false),
  trashedAt: ts('trashed_at'), labels: text('labels').array().notNull().default([]), createdAt: ts('created_at').notNull().defaultNow(),
}, t => [primaryKey({ columns: [t.mailboxId, t.threadId] }), index('mailbox_threads_workspace_page').on(t.workspaceId, t.lastMessageAt.desc(), t.threadId.desc())]);

export const mailAttachments = pgTable('mail_attachments', {
  sourceId:text('source_attachment_id'),
  id: text('id').primaryKey(), ...scope(), messageId: text('message_id').notNull(), filename: text('filename').notNull(), contentType: text('content_type').notNull(),
  sizeBytes: integer('size_bytes').notNull(), contentId: text('content_id'), disposition: text('disposition').$type<'attachment' | 'inline'>().notNull(),
  sha256: text('sha256').notNull(), bucket: text('bucket').notNull(), storageKey: text('storage_key').notNull(), createdAt: ts('created_at').notNull().defaultNow(),
});

export const mailReceipts = pgTable('mail_receipts', {
  workspaceId: text('workspace_id').notNull(), sesMessageId: text('ses_message_id').notNull(),
  region: text('region').notNull(), bucket: text('bucket').notNull(), objectKey: text('object_key').notNull(), recipients: jsonb('recipients').$type<string[]>().notNull(),
  notification: jsonb('notification').$type<Record<string, unknown>>().notNull(), status: text('status').$type<'pending' | 'held' | 'processed' | 'failed'>().notNull().default('pending'),
  recoveryAttempts:smallint('recovery_attempts').notNull().default(0),lastRecoveredAt:ts('last_recovered_at'),settledBy:text('settled_by'),
  error: text('error'), createdAt: ts('created_at').notNull().defaultNow(), processedAt: ts('processed_at'),
  /** When the write that stored its message committed (migration 517). */ committedAt: ts('committed_at'),
}, t => [primaryKey({ columns: [t.workspaceId, t.sesMessageId] })]);

export const mailReceiptHolds=pgTable('mail_receipt_holds',{
  bucket:text('bucket').notNull(),sesMessageId:text('ses_message_id').notNull(),region:text('region').notNull(),topicArn:text('topic_arn').notNull(),
  bindingWorkspace:text('binding_workspace'),owners:jsonb('owners').$type<Record<string,string[]>>().notNull(),recipients:jsonb('recipients').$type<string[]>().notNull(),notification:jsonb('notification').$type<Record<string,unknown>>().notNull(),
  receivedAt:ts('received_at').notNull(),expiresAt:ts('expires_at').notNull(),nextCheck:ts('next_check').notNull().defaultNow(),status:text('status').notNull().default('held'),error:text('error'),
},t=>[primaryKey({columns:[t.bucket,t.sesMessageId]})]);

export const mailboxKeys = pgTable('mailbox_keys', {
  id: text('id').primaryKey(), ...scope(), name: text('name').notNull(), hash: text('hash').notNull().unique(), prefix: text('prefix').notNull(),
  mailboxIds: jsonb('mailbox_ids').$type<string[] | null>(), permissions: jsonb('permissions').$type<MailboxPermission[]>().notNull(),
  // The agent inbox this key belongs to: it stops working when the inbox is deleted (inbox_end).
  inboxId: text('inbox_id'),
  expiresAt: ts('expires_at'),
  createdAt: ts('created_at').notNull().defaultNow(), lastUsedAt: ts('last_used_at'), revokedAt: ts('revoked_at'),
});

export const mailboxEvents = pgTable('mailbox_events', {
  seq: bigserial('seq', { mode: 'number' }).primaryKey(), ...scope(), type: text('type').notNull(), mailboxId: text('mailbox_id'), threadId: text('thread_id'), messageId: text('message_id'),
  data: jsonb('data').$type<Record<string, unknown>>().notNull(), createdAt: ts('created_at').notNull().defaultNow(),
});

/**
 * Every endpoint, of every type, is one row (migration 322): a webhook (mwh_ ID) or a Slack, Discord or forward
 * endpoint (con_ ID). Deliveries, routes, grants, attempt fences and forward-once rows reference its ID. The table keeps
 * its first name, mailbox_webhooks.
 */
export const endpoints = pgTable('mailbox_webhooks', {
  id: text('id').primaryKey(), ...scope(),
  type: text('type').$type<'webhook' | 'slack' | 'discord' | 'forward'>().notNull().default('webhook'),
  /** The endpoint name rules call and routes can name (endpoints.<key>); unique in the workspace across every type. Optional for a webhook. */
  key: text('key'),
  // Webhooks: where and how they post, and the events they subscribe to (none for a route-only webhook).
  url: text('url'), encryptedSecret: text('encrypted_secret'), encryptedHeaders: text('encrypted_headers'),
  name: text('name'), description: text('description').notNull().default(''),
  eventTypes: jsonb('event_types').$type<string[]>().notNull(), mailboxIds: jsonb('mailbox_ids').$type<string[] | null>(),
  format: text('format').$type<'bane' | 'inbound'>().notNull().default('bane'), junk: text('junk').$type<'skip' | 'include'>().notNull().default('skip'),
  include: jsonb('include').$type<('message' | 'raw')[]>().notNull().default([]), timeoutSeconds: smallint('timeout_seconds').notNull().default(5), retryAttempts: smallint('retry_attempts').notNull().default(9),
  /** Slack and Discord: the URL; forward: the recipient address. Encrypted, bound to `<workspace>:endpoint:<id>`. */
  encryptedTarget: text('encrypted_target'),
  // A forward's confirmation by emailed link: always verified for other types.
  verified: boolean('verified').notNull().default(true), proofHash: text('proof_hash'), expiresAt: ts('expires_at'), requestedAt: ts('requested_at'),
  requestFrom: text('request_from'), confirmedAt: ts('confirmed_at'), declinedAt: ts('declined_at'), preverifiedBy: text('preverified_by'),
  // Policy overrides (all three or none); null means the type's default (DEFAULT_POLICY).
  perMinute: integer('per_minute'), retryOnTimeout: boolean('retry_on_timeout'), idempotent: boolean('idempotent'),
  paused: boolean('paused').notNull().default(false),
  // Held when the approval that created or changed it was removed: resuming takes the URL again.
  reconfirm: boolean('reconfirm').notNull().default(false),
  createdAt: ts('created_at').notNull().defaultNow(), updatedAt: ts('updated_at').notNull().defaultNow(),
});
export type EndpointRecord = typeof endpoints.$inferSelect;

export const mailboxWebhookDeliveries = pgTable('mailbox_webhook_deliveries', {
  id: text('id').primaryKey(), ...scope(), webhookId: text('webhook_id').notNull(), eventSeq: bigint('event_seq', { mode: 'number' }),
  generation:integer('generation').notNull().default(0),payload: jsonb('payload').$type<Record<string, unknown>>().notNull(), status: text('status').$type<'pending' | 'delivered' | 'failed' | 'paused'>().notNull().default('pending'),
  attemptCount: integer('attempt_count').notNull().default(0), lastStatusCode: integer('last_status_code'), lastError: text('last_error'),
  createdAt: ts('created_at').notNull().defaultNow(), updatedAt: ts('updated_at').notNull().defaultNow(),
});
