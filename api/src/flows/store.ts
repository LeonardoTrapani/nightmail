import { and, eq, gt, inArray, isNull, or, sql } from 'drizzle-orm';
import type { Ctx, DbExecutor, Runtime } from '../core/types.js';
import { actor, lasting } from '../core/access.js';
import { ApiError, notFound } from '../core/errors.js';
import { isoTime } from '../core/http.js';
import { flowReviews, flows, flowVersions } from '../db/flows.js';
import type { CampaignDraft } from '../db/sending.js';
import { campaignMessage } from '../campaigns/views.js';
import { linkChoice } from '../domains/link-domains.js';
import { footerParts } from '../sending/front-door.js';
import { CAMPAIGN_RENDERER_VERSION, unsubscribePlaceholder } from '../sending/schemas.js';
import type { FlowDefinition, FlowScalar } from './definition.js';
import type { FlowTemplateCopy } from './validate.js';

/** What the flows routes share: finding a flow in its workspace, who may save or activate one, and how a flow reads. */
export type FlowRow = typeof flows.$inferSelect;
export const scoped = (workspaceId: string, flowId: string) => and(eq(flows.workspaceId, workspaceId), eq(flows.id, flowId));
export async function findFlow(db: DbExecutor, workspaceId: string, flowId: string, lock = false): Promise<FlowRow> {
  const query = db.select().from(flows).where(scoped(workspaceId, flowId));
  const [row] = await (lock ? query.for('update') : query);
  return row ?? notFound('Flow');
}
// Saving a flow or asking for its activation outlives a temporary agent token (lastingRoute lists these routes for the MCP listing).
export const manage = (c: Ctx, what = 'create or change flows') => { const a = actor(c, 'manage'); lasting(c, what); return a; };
export const versionConflict = (revision: number, sent: string) => new ApiError(409, 'VERSION_CONFLICT', `The draft is at revision ${revision}, not ${sent}. Read the flow again with getFlow, reapply your change and send its revision.`);
/** Where a person reviews an activation: a dashboard page that asks them to sign in. The link alone confers nothing. */
export const reviewUrl = (publicUrl: string, flowId: string, reviewId: string) => new URL(`/flows/${encodeURIComponent(flowId)}/review/${encodeURIComponent(reviewId)}`, publicUrl).href;

/** Flows as the API shows them: each one's live version, and the review waiting for a person (open and unexpired). */
export async function flowViews(db: DbExecutor, publicUrl: string, workspaceId: string, rows: FlowRow[]) {
  const ids = rows.map(row => row.id), live = rows.filter(row => row.liveVersion !== null);
  const [versions, reviews] = ids.length ? await Promise.all([
    live.length ? db.select({ flowId: flowVersions.flowId, version: flowVersions.version, digest: flowVersions.digest, publishedAt: flowVersions.publishedAt }).from(flowVersions)
      .where(and(eq(flowVersions.workspaceId, workspaceId), or(...live.map(row => and(eq(flowVersions.flowId, row.id), eq(flowVersions.version, row.liveVersion!)))))) : [],
    db.select({ id: flowReviews.id, flowId: flowReviews.flowId, kind: flowReviews.kind, revision: flowReviews.revision, version: flowReviews.version, expiresAt: flowReviews.expiresAt }).from(flowReviews)
      .where(and(eq(flowReviews.workspaceId, workspaceId), inArray(flowReviews.flowId, ids), isNull(flowReviews.consumedAt), gt(flowReviews.expiresAt, sql`now()`))),
  ]) : [[], []];
  const versionOf = new Map(versions.map(v => [v.flowId, v])), reviewOf = new Map(reviews.map(r => [r.flowId, r]));
  return rows.map(row => {
    // Pending only while it can still be confirmed: an activation of this draft revision, a resume of the version the flow
    // is paused on. A template or postal address changed since is found when the review is opened (it is then stale).
    const version = versionOf.get(row.id), found = reviewOf.get(row.id);
    const review = found && (found.kind === 'activate' ? found.revision === row.revision : row.state === 'paused' && row.liveVersion === found.version) ? found : undefined;
    return { id: row.id, workspaceId: row.workspaceId, name: row.name, state: row.state, revision: row.revision,
      live: version ? { version: version.version, digest: version.digest, publishedAt: isoTime(version.publishedAt)! } : null,
      pendingReview: review ? { id: review.id, kind: review.kind, expiresAt: isoTime(review.expiresAt)!, reviewUrl: reviewUrl(publicUrl, row.id, review.id) } : null,
      createdAt: isoTime(row.createdAt)!, updatedAt: isoTime(row.updatedAt)! };
  });
}

/**
 * The origin of the links in a flow email from `from`, as the marketing send path would choose it now (linkChoice, as
 * admitEmails asks it), refused as that path would refuse it. Reads only: a marketing choice records nothing.
 */
export const linkOriginFor = async (runtime: Runtime, workspaceId: string, from: string) => (await linkChoice(runtime, runtime.db, workspaceId, from, 'marketing')).origin;
/** linkOriginFor, or null when the send path would refuse to choose one now. */
export async function linkOriginNow(runtime: Runtime, workspaceId: string, from: string): Promise<string | null> {
  try { return await linkOriginFor(runtime, workspaceId, from); }
  catch (error) { if (error instanceof ApiError) return null; throw error; }
}
/** The email renderers this release renders: a stored version's own number is used, never another (previews and sends alike; campaigns/materialize.ts supports the same). */
export const FLOW_RENDERERS: ReadonlySet<number> = new Set([1, CAMPAIGN_RENDERER_VERSION]);
/**
 * One send step's email as a recipient gets it, for a preview, a test send or (runner.ts) a real one: its published copy through the campaign
 * renderer as a campaign test uses it (campaignMessage in test mode: transactional, no tracking), rendered by `renderer`,
 * with the values the caller bound as the defaults; the renderer adds only the address it goes to. A template's own
 * unsubscribe page is never used (flows refuse one: validate.ts). stepFooter adds the footer.
 */
export async function stepEmail(runtime: Runtime, def: FlowDefinition, copy: FlowTemplateCopy['published'], to: string, values: Record<string, FlowScalar>, region: { region: string; regionPinned?: boolean }, renderer: number) {
  const draft: CampaignDraft = { name: def.name, from: def.from, ...copy.fromName ? { fromName: copy.fromName } : {}, ...copy.previewText !== null ? { previewText: copy.previewText } : {}, replyTo: copy.replyTo,
    region: region.region, ...region.regionPinned === undefined ? {} : { regionPinned: region.regionPinned }, subject: copy.subject, ...copy.html !== null ? { html: copy.html } : {},
    attachments: [], tracking: false, audience: {}, defaults: values };
  return campaignMessage(runtime, draft, { id: 'test-recipient', email: to, properties: {} }, true, null, undefined, false, false, renderer);
}
/** The footer a flow email's recipients get, as a campaign test shows it: a placeholder Unsubscribe link on origin, and the postal address. */
export const stepFooter = (parts: { html?: string; text?: string }, postalAddress: string | null, origin: string) => footerParts(parts, unsubscribePlaceholder(origin), { postalAddress });
