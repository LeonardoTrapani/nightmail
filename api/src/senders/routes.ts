import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { actor } from '../core/access.js';
import { ApiError, databaseCodeOf, errors, notFound } from '../core/errors.js';
import { IdParams, isoTime, json, page, PageQuery, response, rowId, security } from '../core/http.js';
import type { App, Ctx, DbExecutor } from '../core/types.js';
import { hostedAllowance, type HostedAllowance } from '../sending/hosted-sending.js';

/**
 * A workspace's senders (gate.ts, migration 620): the root, which is the workspace itself, and the children under it, one
 * level for now. A child sends from the domains assigned to it, through the workspace's own sending (its SES tenant, its
 * standing, its bounce and complaint lines), within a daily limit carved from the workspace's: the children's limits
 * together never exceed the workspace's own daily limit, and each child's recipients count against both (send_admission,
 * migration 624). Pausing a child stops its sends alone, the mail it already queued included (gate.ts senderSends). Billing, members and sign-in stay the workspace's.
 */
const DomainName = z.string().trim().toLowerCase().regex(/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/);
const Name = z.string().trim().min(1).max(100);
const ClientReference = z.string().trim().min(1).max(200).describe('Your own ID for it (a customer or account ID in your system), unique in the workspace.');
const DailyLimit = z.number().int().min(0).max(100_000_000).describe('Recipients it may send to in any rolling 24 hours. The children\u2019s limits together may not exceed the workspace\u2019s own daily limit when it has one (409 SENDER_LIMIT_EXCEEDS_WORKSPACE).');
const Domains = z.array(DomainName).max(50).describe('Domains of this workspace (domain names, as createDomain added them) assigned to it: their mail then goes only through it. Replaces what it had; a domain assigned to another child is refused (409 DOMAIN_ASSIGNED).');
export const Sender = z.object({
  id: z.string(), parentId: z.string().nullable().describe('Null for the root sender, the workspace itself.'), name: z.string(), clientReference: z.string().nullable(),
  status: z.enum(['active', 'paused']).describe('paused: its sends are refused with 403 SENDER_PAUSED and the mail it already queued waits until it is active again; other senders are unaffected. The root is always active.'),
  dailyLimit: z.number().int().nullable().describe('A child\u2019s daily limit. Null for the root, whose limit is the workspace\u2019s own.'),
  domains: z.array(z.string()).describe('The domains assigned to it. The root\u2019s is empty: it sends from every domain not assigned to a child.'),
  createdAt: z.string(), updatedAt: z.string(),
}).openapi('Sender');
const SenderInput = z.object({
  name: Name, clientReference: ClientReference.optional(), dailyLimit: DailyLimit,
  parentId: z.string().min(1).max(120).optional().describe('The root sender\u2019s ID: a child hangs under the root (one level for now). Omit for the root.'),
  domains: Domains.default([]),
}).strict().openapi('CreateSender');
const SenderPatch = z.object({
  name: Name.optional(), clientReference: ClientReference.nullable().optional().describe('null removes it.'), dailyLimit: DailyLimit.optional(),
  status: z.enum(['active', 'paused']).optional().describe('paused stops a child\u2019s sends at once and holds the mail it already queued; active resumes them and sends what was held.'), domains: Domains.optional(),
}).strict().openapi('UpdateSender');

type Row = { id: string; parent_id: string | null; name: string; client_reference: string | null; status: 'active' | 'paused'; daily_limit: number | null; domains: string[]; created_at: string; updated_at: string };
const columns = sql`s.id, s.parent_id, s.name, s.client_reference, s.status, s.daily_limit, s.created_at::text, s.updated_at::text,
  coalesce((SELECT jsonb_agg(dc.name ORDER BY dc.name) FROM domain_claims dc WHERE dc.workspace_id = s.workspace_id AND dc.sender_id = s.id), '[]'::jsonb) AS domains`;
const view = (r: Row) => Sender.parse({ id: r.id, parentId: r.parent_id, name: r.name, clientReference: r.client_reference, status: r.status, dailyLimit: r.daily_limit, domains: r.domains,
  createdAt: isoTime(r.created_at)!, updatedAt: isoTime(r.updated_at)! });

/** The workspace's root sender: made with the workspace (migration 620), and here for one that has none yet. */
const ensureRoot = (db: DbExecutor, workspaceId: string) => db.execute(sql`INSERT INTO senders(id, workspace_id, name)
  SELECT ${rowId('snd')}, ${workspaceId}, coalesce((SELECT name FROM workspaces WHERE id = ${workspaceId}), 'Workspace') ON CONFLICT DO NOTHING`);
async function read(db: DbExecutor, workspaceId: string, senderId: string) {
  const { rows: [row] } = await db.execute<Row>(sql`SELECT ${columns} FROM senders s WHERE s.workspace_id = ${workspaceId} AND s.id = ${senderId}`);
  return row ?? notFound('Sender');
}
const referenced = <T>(work: Promise<T>) => work.catch(error => {
  throw databaseCodeOf(error) === '23505' ? new ApiError(409, 'SENDER_EXISTS', 'Another sender in this workspace has this clientReference.', 'clientReference') : error;
});
/**
 * Every change takes the root's row first, so changes to one workspace's senders take turns: two children made at once
 * can't both fit under the workspace's limit. The children's limits are then summed with `carving` more and `except`
 * left out, against the workspace's daily limit as admission counts it (none: no daily limit, nothing to exceed).
 */
async function lockRoot(tx: DbExecutor, workspaceId: string) {
  await ensureRoot(tx, workspaceId);
  const { rows: [root] } = await tx.execute<{ id: string }>(sql`SELECT id FROM senders WHERE workspace_id = ${workspaceId} AND parent_id IS NULL FOR UPDATE`);
  return root!.id;
}
async function fitsWorkspace(c: Ctx, tx: DbExecutor, workspaceId: string, carving: number, except?: string) {
  const { rows: [row] } = await tx.execute<{ carved: number; allowance: HostedAllowance | null }>(sql`SELECT coalesce(sum(daily_limit), 0)::bigint::float8 AS carved, ${hostedAllowance(c.env.config, workspaceId, 0, 0, true)} AS allowance
    FROM senders WHERE workspace_id = ${workspaceId} AND parent_id IS NOT NULL ${except ? sql`AND id <> ${except}` : sql``}`);
  const cap = row?.allowance?.cap ?? null;
  if (cap !== null && row!.carved + carving > cap) {
    const error = new ApiError(409, 'SENDER_LIMIT_EXCEEDS_WORKSPACE', `The workspace sends at most ${cap.toLocaleString('en-US')} recipients a day, and its children already have ${row!.carved.toLocaleString('en-US')} of them: ${Math.max(0, cap - row!.carved).toLocaleString('en-US')} are left for this one.`, 'dailyLimit');
    error.details = [{ workspaceDailyLimit: cap, carved: row!.carved, available: Math.max(0, cap - row!.carved) }];
    throw error;
  }
}
/** Assigns exactly `names` of the workspace's domains to the sender, and frees the others it had. */
async function assignDomains(tx: DbExecutor, workspaceId: string, senderId: string, names: string[]) {
  const wanted = [...new Set(names)];
  const { rows } = await tx.execute<{ name: string; sender_id: string | null }>(sql`SELECT name, sender_id FROM domain_claims
    WHERE workspace_id = ${workspaceId} AND (name = ANY(${sql.param(wanted)}::text[]) OR sender_id = ${senderId}) ORDER BY name FOR UPDATE`);
  const missing = wanted.find(name => !rows.some(r => r.name === name));
  if (missing) throw new ApiError(422, 'DOMAIN_NOT_FOUND', `This workspace has no domain ${missing}: add it first (createDomain).`, 'domains');
  const taken = rows.find(r => wanted.includes(r.name) && r.sender_id !== null && r.sender_id !== senderId);
  if (taken) throw new ApiError(409, 'DOMAIN_ASSIGNED', `${taken.name} is assigned to sender ${taken.sender_id}. Remove it there first.`, 'domains');
  await tx.execute(sql`UPDATE domain_claims SET sender_id = CASE WHEN name = ANY(${sql.param(wanted)}::text[]) THEN ${senderId} END
    WHERE workspace_id = ${workspaceId} AND (name = ANY(${sql.param(wanted)}::text[]) OR sender_id = ${senderId})`);
}

export function registerSenders(app: App) {
  const tags = ['Senders'];
  app.openapi(createRoute({ method: 'get', path: '/v1/senders', operationId: 'listSenders', summary: 'List senders', tags, security,
    description: 'The workspace\u2019s senders, oldest first: the root (the workspace itself) and the children under it.', request: { query: PageQuery }, responses: { 200: response(page(Sender)), ...errors } }), async c => {
    const a = actor(c), q = c.req.valid('query');
    await ensureRoot(c.env.db, a.workspaceId);
    const { rows } = await c.env.db.execute<Row>(sql`SELECT ${columns} FROM senders s WHERE s.workspace_id = ${a.workspaceId} ${q.cursor ? sql`AND s.id > ${q.cursor}` : sql``} ORDER BY s.id LIMIT ${q.limit + 1}`);
    return c.json({ data: rows.slice(0, q.limit).map(view), nextCursor: rows.length > q.limit ? rows[q.limit - 1]!.id : null }, 200);
  });
  app.openapi(createRoute({ method: 'post', path: '/v1/senders', operationId: 'createSender', summary: 'Create a sender', tags, security,
    description: 'A child sender under the root: one of your own customers, say, sending from their own domains within a daily limit carved from the workspace\u2019s. Give its domains here or with updateSender, then send as it with senderId on sendEmail and sendEmailBatch, or with a key made for it (createApiKey senderId).',
    request: { body: json(SenderInput) }, responses: { 201: response(Sender), ...errors } }), async c => {
    const a = actor(c, 'manage'), input = c.req.valid('json'), id = rowId('snd');
    await c.env.db.transaction(async tx => {
      const root = await lockRoot(tx, a.workspaceId);
      if (input.parentId !== undefined && input.parentId !== root) {
        const { rows: [parent] } = await tx.execute(sql`SELECT FROM senders WHERE workspace_id = ${a.workspaceId} AND id = ${input.parentId}`);
        if (!parent) throw new ApiError(404, 'NOT_FOUND', 'Parent sender was not found.', 'parentId');
        throw new ApiError(422, 'SENDER_DEPTH_LIMIT', 'A child sender hangs under the root sender: a child can\u2019t have children yet.', 'parentId');
      }
      await fitsWorkspace(c, tx, a.workspaceId, input.dailyLimit);
      await referenced(tx.execute(sql`INSERT INTO senders(id, workspace_id, parent_id, name, client_reference, daily_limit) VALUES (${id}, ${a.workspaceId}, ${root}, ${input.name}, ${input.clientReference ?? null}, ${input.dailyLimit})`));
      if (input.domains.length) await assignDomains(tx, a.workspaceId, id, input.domains);
    });
    return c.json(view(await read(c.env.db, a.workspaceId, id)), 201);
  });
  app.openapi(createRoute({ method: 'get', path: '/v1/senders/{id}', operationId: 'getSender', summary: 'Get a sender', tags, security, request: { params: IdParams }, responses: { 200: response(Sender), ...errors } }), async c => {
    const a = actor(c);
    await ensureRoot(c.env.db, a.workspaceId);
    return c.json(view(await read(c.env.db, a.workspaceId, c.req.valid('param').id)), 200);
  });
  app.openapi(createRoute({ method: 'patch', path: '/v1/senders/{id}', operationId: 'updateSender', summary: 'Update a sender', tags, security,
    description: 'Rename a sender or change its clientReference; for a child also its daily limit (a higher one must still fit under the workspace\u2019s), its domains, or pause it (status paused: its sends are refused at once, and mail it already queued is held until it is resumed) and resume it. The root\u2019s limit and status are the workspace\u2019s own.',
    request: { params: IdParams, body: json(SenderPatch) }, responses: { 200: response(Sender), ...errors } }), async c => {
    const a = actor(c, 'manage'), input = c.req.valid('json'), id = c.req.valid('param').id;
    await c.env.db.transaction(async tx => {
      await lockRoot(tx, a.workspaceId);
      const { rows: [row] } = await tx.execute<{ parent_id: string | null; daily_limit: number | null }>(sql`SELECT parent_id, daily_limit FROM senders WHERE workspace_id = ${a.workspaceId} AND id = ${id} FOR UPDATE`);
      if (!row) notFound('Sender');
      if (row.parent_id === null && (input.dailyLimit !== undefined || input.status !== undefined || input.domains !== undefined))
        throw new ApiError(422, 'SENDER_ROOT_FIXED', 'The root sender is the workspace itself: its limit and status are the workspace\u2019s, and it sends from every domain not assigned to a child. Rename it, or change a child.', input.dailyLimit !== undefined ? 'dailyLimit' : input.status !== undefined ? 'status' : 'domains');
      if (input.dailyLimit !== undefined && input.dailyLimit > row.daily_limit!) await fitsWorkspace(c, tx, a.workspaceId, input.dailyLimit, id);
      await referenced(tx.execute(sql`UPDATE senders SET name = coalesce(${input.name ?? null}, name),
        client_reference = CASE WHEN ${input.clientReference !== undefined} THEN ${input.clientReference ?? null} ELSE client_reference END,
        daily_limit = coalesce(${input.dailyLimit ?? null}::int, daily_limit), status = coalesce(${input.status ?? null}, status), updated_at = now()
        WHERE workspace_id = ${a.workspaceId} AND id = ${id}`));
      if (input.domains) await assignDomains(tx, a.workspaceId, id, input.domains);
    });
    return c.json(view(await read(c.env.db, a.workspaceId, id)), 200);
  });
}
