// A workspace owner's request to have the workspace and its data deleted (Settings → Workspace, the Delete workspace
// card): one open request per workspace, recorded for the operators, who carry it out by hand. Nothing else changes
// when one is made: sending, receiving, keys, members and billing keep working, and cancelling deletes the row. Every
// operation is a hosted dashboard session's, and an owner's; a request and a cancellation write their audit row in the
// same transaction, and the operators' card is queued after it commits.
import { createRoute, z } from '@hono/zod-openapi';
import { and, eq, sql } from 'drizzle-orm';
import { recordAudit } from './audit.js';
import { ApiError, denied, errors } from '../core/errors.js';
import { dashboardSession } from '../core/access.js';
import { json, response } from '../core/http.js';
import type { App, DbExecutor } from '../core/types.js';
import { workspaceMembers, workspaces } from '../db/workspaces.js';
import { alertDeletionRequest } from '../operator/alerts.js';

const WorkspaceDeletionRequest = z.object({ requested: z.boolean(), requestedAt: z.string().nullable() }).openapi('WorkspaceDeletionRequest');
const path = '/v1/workspaces/current/deletion-request';
const security: Record<string, string[]>[] = [{ dashboardSession: [] }, { secureDashboardSession: [] }];
const tags = ['Workspaces'];
type RequestRow = { requestedAt: Date };

/** The answer all three operations give: whether a request is open, and when it was made. */
const requestView = (requestedAt: Date | null) => ({ requested: requestedAt !== null, requestedAt: requestedAt === null ? null : new Date(requestedAt).toISOString() });

/** administer's locks (the workspace row, then the caller's role as it is now), for operations that are an owner's alone. */
async function lockOwner(db: DbExecutor, { workspaceId, userId }: { workspaceId: string; userId: string }) {
  await db.select({ id: workspaces.id }).from(workspaces).where(eq(workspaces.id, workspaceId)).for('no key update');
  const [member] = await db.select({ role: workspaceMembers.role }).from(workspaceMembers).where(and(eq(workspaceMembers.workspaceId, workspaceId), eq(workspaceMembers.userId, userId)));
  if (member?.role !== 'owner') throw denied('OWNER_REQUIRED', 'Only an owner can request deletion of a workspace.', { person: 'owner' });
}

export function registerWorkspaceDeletion(app: App) {
  app.openapi(createRoute({ method: 'get', path, operationId: 'getWorkspaceDeletionRequest', tags, security,
    summary: 'Get the workspace deletion request',
    responses: { 200: response(WorkspaceDeletionRequest), ...errors } }), async c => {
    const a = dashboardSession(c);
    const requestedAt = await c.env.db.transaction(async db => {
      await lockOwner(db, a);
      const { rows: [row] } = await db.execute<RequestRow>(sql`SELECT requested_at AS "requestedAt" FROM workspace_deletion_requests WHERE workspace_id = ${a.workspaceId}`);
      return row?.requestedAt ?? null;
    });
    return c.json(requestView(requestedAt), 200);
  });

  app.openapi(createRoute({ method: 'post', path, operationId: 'requestWorkspaceDeletion', tags, security,
    summary: 'Request deletion of the workspace',
    request: { body: json(z.object({ confirm: z.string().trim().min(1).max(120) }).strict()) },
    responses: { 200: response(WorkspaceDeletionRequest), ...errors } }), async c => {
    const a = dashboardSession(c), { confirm } = c.req.valid('json');
    // One open request per workspace: asking again answers with the request already open, without a second audit row
    // or card, and never moves its time.
    const { requestedAt, changed } = await c.env.db.transaction(async db => {
      await lockOwner(db, a);
      const { rows: [workspace] } = await db.execute<{ name: string }>(sql`SELECT name FROM workspaces WHERE id = ${a.workspaceId}`);
      if (confirm !== workspace!.name.trim()) throw new ApiError(422, 'CONFIRMATION_MISMATCH', "Type the workspace's name exactly to confirm.", 'confirm');
      // The installation's own workspace (the one that may own PUBLIC_URL's domain) is never deleted.
      if (a.workspaceId === c.env.config.platformDomainWorkspace) throw new ApiError(409, 'WORKSPACE_PROTECTED', 'This workspace cannot be deleted.');
      const { rows: [created] } = await db.execute<RequestRow>(sql`INSERT INTO workspace_deletion_requests(workspace_id, requested_by, requested_email)
        VALUES (${a.workspaceId}, ${a.userId}, ${a.email}) ON CONFLICT (workspace_id) DO NOTHING RETURNING requested_at AS "requestedAt"`);
      if (!created) {
        const { rows: [open] } = await db.execute<RequestRow>(sql`SELECT requested_at AS "requestedAt" FROM workspace_deletion_requests WHERE workspace_id = ${a.workspaceId}`);
        return { requestedAt: open?.requestedAt ?? null, changed: false };
      }
      await recordAudit(db, c, { action: 'workspace.deletion_request', workspaceId: a.workspaceId, target: { type: 'workspace', id: a.workspaceId }, after: { requested: true } });
      return { requestedAt: created.requestedAt, changed: true };
    });
    // After the commit: the alert never throws, and a card that can't be queued changes neither the request nor this answer.
    if (changed) await alertDeletionRequest(c.env, c.env.db, a.workspaceId, 'deletion_requested');
    return c.json(requestView(requestedAt), 200);
  });

  app.openapi(createRoute({ method: 'delete', path, operationId: 'cancelWorkspaceDeletionRequest', tags, security,
    summary: 'Cancel the workspace deletion request',
    responses: { 200: response(WorkspaceDeletionRequest), ...errors } }), async c => {
    const a = dashboardSession(c);
    const changed = await c.env.db.transaction(async db => {
      await lockOwner(db, a);
      const deleted = await db.execute(sql`DELETE FROM workspace_deletion_requests WHERE workspace_id = ${a.workspaceId} RETURNING requested_at`);
      if (!deleted.rowCount) return false;
      await recordAudit(db, c, { action: 'workspace.deletion_cancel', workspaceId: a.workspaceId, target: { type: 'workspace', id: a.workspaceId }, before: { requested: true }, after: { requested: false } });
      return true;
    });
    if (changed) await alertDeletionRequest(c.env, c.env.db, a.workspaceId, 'deletion_cancelled');
    return c.json(requestView(null), 200);
  });
}
