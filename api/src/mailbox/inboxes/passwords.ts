import { createRoute, z } from '@hono/zod-openapi';
import { createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { sql } from 'drizzle-orm';
import { auditContext, auditInsert } from '../../auth/audit.js';
import { actorMailAccess, agentCredentialRefusal, lasting } from '../../core/access.js';
import { ApiError, denied, errors, fullAccessRefusal, type Required } from '../../core/errors.js';
import { id, isoTime, json, response, security } from '../../core/http.js';
import type { App, Ctx, MailboxAccess } from '../../core/types.js';
import { inboxStoreReady } from '../objects.js';

export function passwordDigest(pepper: string, value: string) {
  return createHmac('sha256', hkdfSync('sha256', pepper, '', 'bane:protocol-password:v1', 32))
    .update(value.replace(/[ -]/g, '').toLowerCase())
    .digest('hex');
}
const protocol = z.enum(['imap', 'smtp']);
const item = z.object({ id: z.string(), name: z.string(), protocols: z.array(protocol), createdAt: z.string() });
const base = '/v1/inboxes/{id}/app-passwords',
  inboxId = z.string().min(1).max(120),
  params = z.object({ id: inboxId }),
  meta = { tags: ['Agent inboxes'], security };
const managerRequired = (c: Ctx) => {
  const a = c.get('actor'), need: Required = { permission: 'configuration', level: 'write', ...(a?.role === 'member' ? { person: 'admin' } : { scope: 'workspace' }) };
  return a?.credential === 'apiKey' ? fullAccessRefusal('ADMIN_REQUIRED', a, 'Mail client passwords need', need) : denied('ADMIN_REQUIRED', 'An unrestricted workspace manager must grant mail client access.', need);
};
export function registerInboxPasswords(app: App, access: (c: Ctx) => MailboxAccess) {
  const manager = (c: Ctx, change = false) => {
    const v = access(c);
    if (!v.admin || v.mailboxIds || c.get('actor')?.role === 'member')
      throw managerRequired(c);
    // A password outlives the token that asks for it, like an API key or an inbound key.
    if (change) lasting(c, 'create or revoke mail client passwords');
    return v.workspaceId;
  };
  app.openapi(
    createRoute({
      ...meta,
      method: 'post',
      path: base,
      operationId: 'createInboxAppPassword',
      summary: 'Create an inbox app password',
      description: 'Password shown once. Grants a mail client (IMAP, SMTP) access to a permanent mailbox: a persistent inbox, or a permanent receiving address by its ID. An expiring or sandbox inbox and a temporary address are refused (INBOX_UNAVAILABLE). An address’s first password makes it keep the full copy of each message it receives from then on, as a persistent inbox does: that mail counts toward stored mail and is erased when the address is deleted. Mail it received earlier keeps its 90 days.',
      request: {
        params,
        body: json(
          z
            .object({
              name: z.string().trim().min(1).max(100),
              protocols: z.array(protocol).min(1).max(2),
              perDay: z.number().int().min(1).max(2000).optional().openapi({ deprecated: true, description: 'Deprecated and not enforced: an inbox has no daily send cap of its own.' }),
              perMonth: z.number().int().min(1).max(62000).optional().openapi({ deprecated: true, description: 'Deprecated and not enforced: an inbox has no monthly send cap of its own.' }),
            })
            .strict(),
        ),
      },
      responses: { 201: response(item.extend({ password: z.string() })), ...errors },
    }),
    async (c) => {
      const wid = manager(c, true);
      // Inbox routes authenticate after the /v1 guard, so the agent key's refusal is checked here too (core/access.ts).
      if (c.get('actor')?.agentSetup) throw agentCredentialRefusal();
      const bid = c.req.valid('param').id,
        q = c.req.valid('json'),
        kid = id('app'),
        password = Buffer.from(randomBytes(16)).toString('hex').match(/.{4}/g)!.join('-'),
        hash = passwordDigest(c.env.config.authSecret, password),
        protocols = [...new Set(q.protocols)];
      const actor = c.get('actor');
      const grant = actor?.grantId ?? null;
      // Hosted, kept mail goes to the inbox store, as createInbox requires of a persistent inbox.
      if (!inboxStoreReady(c.env)) throw new ApiError(503, 'INBOXES_UNAVAILABLE', 'Mail app access is not enabled on this deployment yet.');
      // A permanent address keeps its mail from its first password on (migration 632 inbox_keep_for_mail_apps), in the
      // transaction that issues it: refused or rolled back, the address stays as it was.
      const { rows } = await c.env.db.transaction(async tx => {
        const { rows: [kept] } = await tx.execute<{ state: 'ready' | 'policy' | 'unavailable' }>(sql`SELECT inbox_keep_for_mail_apps(${wid},${bid},${c.env.config.multiTenant}) AS state`);
        if (kept?.state === 'policy') throw new ApiError(409, 'BYO_KEPT_POLICY_REQUIRED', 'Update the BYO receiving stack to kept-v1 and have the installation operator verify the binding before opening an address in a mail app.');
        const issued = await tx.execute<{ created: string }>(
        sql`WITH allowed AS (UPDATE inbox_state s SET protocol_passwords=protocol_passwords+1 FROM mailboxes b WHERE b.id=s.inbox_id AND b.workspace_id=${wid} AND b.id=${bid} AND b.retention_mode='forever' AND b.expires_at IS NULL AND b.delete_after IS NULL AND inbox_lock_visible(b.workspace_id,b.id,true) AND protocol_passwords<20 RETURNING s.inbox_id), issued AS (INSERT INTO inbox_app_passwords(id,inbox_id,name,hash,protocols) SELECT ${kid},inbox_id,${q.name},${hash},${sql.param(protocols)}::text[] FROM allowed RETURNING id,created_at), bound AS (INSERT INTO mail_grant_objects SELECT ${grant}::text,${wid},'protocol',id FROM issued WHERE ${grant}::text IS NOT NULL),
          audit AS (${auditInsert(auditContext(c), { action: 'app_password.create', workspaceId: wid, target: { type: 'app_password', id: sql`issued.id` }, after: { name: q.name, inboxId: bid, protocols } }, { from: sql`issued` })}) SELECT created_at::text AS created FROM issued`,
        );
        if (!issued.rows.length)
          throw new ApiError(
            409,
            'INBOX_UNAVAILABLE',
            'Choose a permanent address or a persistent inbox with fewer than 20 app passwords. An expiring or sandbox inbox and a temporary address can’t open in a mail app.',
          );
        return issued;
      });
      c.header('Cache-Control', 'no-store');
      return c.json({ id: kid, name: q.name, protocols, password, createdAt: rows[0]!.created }, 201);
    },
  );
  app.openapi(
    createRoute({
      ...meta,
      method: 'get',
      path: base,
      operationId: 'listInboxAppPasswords',
      summary: 'List an inbox’s app passwords',
      description: 'List active app passwords without their secrets.',
      request: { params },
      responses: { 200: response(z.object({ data: z.array(item) })), ...errors },
    }),
    async (c) => {
      const wid = manager(c),
        bid = c.req.valid('param').id;
      const r = await c.env.db.execute<z.infer<typeof item>>(
        sql`SELECT p.id,name,protocols,created_at::text AS "createdAt" FROM inbox_app_passwords p JOIN inbox_state s USING(inbox_id) WHERE s.workspace_id=${wid} AND inbox_id=${bid} AND revoked_at IS NULL ORDER BY created_at`,
      );
      return c.json({ data: r.rows }, 200);
    },
  );
  // Every inbox's passwords in one list, for the API keys page. Same guard as a single inbox's list; it is not a
  // mailbox route, so the workspace credential is checked directly (receiving consent and member refusal: core/access.ts).
  app.openapi(
    createRoute({
      ...meta,
      method: 'get',
      path: '/v1/app-passwords',
      operationId: 'listAppPasswords',
      summary: 'List every inbox’s app passwords',
      description: 'List the newest 500 active app passwords across the workspace, without secrets. With inboxId, list all active passwords of that inbox, oldest first, with the timestamps of the per-inbox list.',
      request: { query: z.object({ inboxId: inboxId.optional() }) },
      responses: { 200: response(z.object({ data: z.array(item.extend({ inboxId: z.string(), inboxAddress: z.string() })) }).openapi('AppPasswordList')), ...errors },
    }),
    async (c) => {
      const { inboxId } = c.req.valid('query');
      if (inboxId !== undefined) {
        const wid = manager(c);
        const { rows } = await c.env.db.execute<z.infer<typeof item> & { inboxId: string; inboxAddress: string }>(
          sql`SELECT p.id,p.name,p.protocols,p.created_at::text AS "createdAt",s.inbox_id AS "inboxId",b.address AS "inboxAddress"
            FROM inbox_app_passwords p JOIN inbox_state s USING(inbox_id) JOIN mailboxes b ON b.workspace_id=s.workspace_id AND b.id=s.inbox_id
            WHERE s.workspace_id=${wid} AND s.inbox_id=${inboxId} AND p.revoked_at IS NULL ORDER BY p.created_at`,
        );
        return c.json({ data: rows }, 200);
      }
      const a = c.get('actor');
      if (!actorMailAccess(a)?.admin || a.role === 'member')
        throw managerRequired(c);
      const r = await c.env.db.execute<z.infer<typeof item> & { inboxId: string; inboxAddress: string }>(
        sql`SELECT p.id,p.name,p.protocols,p.created_at::text AS "createdAt",s.inbox_id AS "inboxId",b.address AS "inboxAddress" FROM inbox_app_passwords p JOIN inbox_state s USING(inbox_id) JOIN mailboxes b ON b.workspace_id=s.workspace_id AND b.id=s.inbox_id WHERE s.workspace_id=${a.workspaceId} AND p.revoked_at IS NULL ORDER BY p.created_at DESC,p.id LIMIT 500`,
      );
      return c.json({ data: r.rows.map(row => ({ ...row, createdAt: isoTime(row.createdAt)! })) }, 200);
    },
  );
  app.openapi(
    createRoute({
      ...meta,
      method: 'delete',
      path: base + '/{passwordId}',
      operationId: 'revokeInboxAppPassword',
      summary: 'Revoke an inbox app password',
      description: 'Revoke a mail client password and invalidate sessions.',
      request: { params: params.extend({ passwordId: z.string().min(1).max(120) }) },
      responses: { 200: response(z.object({ revoked: z.boolean() })), ...errors },
    }),
    async (c) => {
      const wid = manager(c, true),
        { id, passwordId } = c.req.valid('param');
      const { rows } = await c.env.db.execute<{ ok: boolean }>(
        sql`WITH revoked AS MATERIALIZED (SELECT inbox_revoke_password(${wid},${id},${passwordId}) ok),
          audit AS (${auditInsert(auditContext(c), { action: 'app_password.revoke', workspaceId: wid, target: { type: 'app_password', id: passwordId }, before: { inboxId: id } }, { from: sql`revoked`, where: sql`revoked.ok` })}) SELECT ok FROM revoked`,
      );
      if (!rows[0]?.ok) throw new ApiError(404, 'NOT_FOUND', 'No such active password.');
      return c.json({ revoked: true }, 200);
    },
  );
}
