import { pgTable, text, timestamp, integer, jsonb, index } from 'drizzle-orm/pg-core';
import type { Permission } from '../core/types.js';
export const apiKeys = pgTable('api_keys', {
  id: text('id').primaryKey(), workspaceId: text('workspace_id').notNull(),
  name: text('name').notNull(),
  hash: text('hash').notNull().unique(), prefix: text('prefix').notNull(),
  permissions: jsonb('permissions').$type<Permission[]>().notNull(), domains: jsonb('domains').$type<string[]>().notNull(),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).defaultNow().notNull(),
  lastUsedAt: timestamp('last_used_at', { withTimezone: true, mode: 'string' }),
  revokedAt: timestamp('revoked_at', { withTimezone: true, mode: 'string' }),
  // When the key stops working; null: never (migration 360).
  expiresAt: timestamp('expires_at', { withTimezone: true, mode: 'string' }),
  // The agent setup that made it (migration 469): such a key never administers keys (core/access.ts keyAdminRefusal).
  agentSetupId: text('agent_setup_id'),
  // What that agent said it is, its claim (migration 510): listApiKeys agent.client.
  agentClient: text('agent_client'),
  // The child sender it sends as (migration 621, src/senders/): it then only sends, as that sender. Null for every other key.
  senderId: text('sender_id'),
});
export const agentTokens = pgTable('agent_tokens', {
  id: text('id').primaryKey(), workspaceId: text('workspace_id').notNull(), grantId: text('grant_id').notNull(),
  permissions: jsonb('permissions').$type<Permission[]>().notNull(), domains: jsonb('domains').$type<string[]>().notNull(), purpose: text('purpose').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true, mode: 'string' }).notNull(), revokedAt: timestamp('revoked_at', { withTimezone: true, mode: 'string' }),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).defaultNow().notNull(), lastUsedAt: timestamp('last_used_at', { withTimezone: true, mode: 'string' }),
}, t => [index('agent_tokens_workspace_page').on(t.workspaceId, t.id), index('agent_tokens_grant').on(t.workspaceId, t.grantId), index('agent_tokens_expiry').on(t.expiresAt)]);
export const jobs = pgTable('jobs', {
  id: text('id').primaryKey(), workspaceId: text('workspace_id').notNull(),
  type: text('type').notNull(),
  payload: jsonb('payload').$type<Record<string, unknown>>().notNull(), status: text('status').notNull().default('pending'),
  attempts: integer('attempts').notNull().default(0), availableAt: timestamp('available_at', { withTimezone: true, mode: 'string' }).defaultNow().notNull(),
  leaseUntil: timestamp('lease_until', { withTimezone: true, mode: 'string' }), lastError: text('last_error'),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).defaultNow().notNull(),
}, t => [index('jobs_due_idx').on(t.status, t.availableAt)]);
