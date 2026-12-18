import { createRoute, z } from '@hono/zod-openapi';
import { and, desc, eq, inArray, isNotNull, isNull, lt, or, sql } from 'drizzle-orm';
import { Buffer } from 'node:buffer';
import { actor } from '../core/access.js';
import { ApiError, requiredOf, unrestrictedRequired, errors, notFound } from '../core/errors.js';
import { chargeRenderBudget, id, IdParams, json, literalSearch, PageQuery, page, response, rowId, security } from '../core/http.js';
import type { Actor, App, DbExecutor, Runtime } from '../core/types.js';
import { assertResponseWithinLimit, MEMORY_LIMITS, reserveMemory, type MemoryLease } from '../core/isolate-memory.js';
import { streamBase64JsonResponse } from '../core/read-bounds.js';
import { attachments } from '../db/sending.js';
import { templateAssetLinks, templateAssets, templates } from '../db/templates.js';
import { BlockContentError, renderBlockHtml, renderBlockText, validateBlockHtml } from '../campaigns/blocks.js';
import { readPublicImage } from '../adapters/public-image.js';
import { readOwnMailObject } from '../mailbox/object-route.js';
import { AttachmentContentId, AttachmentFilename, AttachmentMetadata, decodeBase64, MAX_ATTACHMENT_BASE64, mailAddress, MAX_JSON_ATTACHMENT_BYTES, senderDisplayName, unsubscribePageUrl, validateAttachment, type AttachmentMetadataInput } from './outbound-content.js';
import { productName } from '../brand.js';
import { SEND_LIMITS } from './limits.js';
import { noteEnqueued } from '../core/jobs.js';
import { templateAssetKey } from '../core/storage-keys.js';
import { uploadReservation } from '../core/upload-reservation.js';
import { PREVIEW_ROUTE_NOTE, previewResponses, refuseHead, renderPreview } from './preview-images.js';

// Template assets (inline images) upload as base64 JSON, so they keep the JSON file limit, also for their total.
const MAX_ASSET_BYTES = MAX_JSON_ATTACHMENT_BYTES;
const Address = mailAddress();
const BlockHtml = z.string().max(512 * 1024).describe(`${productName} block HTML shared with the visual editor and renderer. Email-safe inline styles support color, typography, spacing, borders, radius and dimensions. May use {{placeholders}}, as campaigns do: a campaign created from the template copies them and fills them from each contact and its own defaults. Call getContentGuide before writing.`).optional();
const AssetIds = z.array(z.string().regex(/^tasset_[0-9a-f]{32}$/)).max(SEND_LIMITS.attachments).default([]);
const DraftFields = { name: z.string().trim().min(1).max(200), description: z.string().trim().max(500).default(''), subject: z.string().max(998).refine(value => !/[\r\n]/.test(value), 'Subject cannot contain line breaks.').default(''), previewText: z.string().max(200).optional(), fromName: senderDisplayName().optional(), replyTo: z.array(Address).max(10).default([]), html: BlockHtml, attachments: AssetIds, unsubscribePageUrl: unsubscribePageUrl().optional() };
const TemplateDraftSchema = z.object(DraftFields).strict().openapi('CampaignTemplateDraft');
const Template = z.object({ id: z.string(), url: z.string().url(), revision: z.number().int(), draft: TemplateDraftSchema, published: z.union([TemplateDraftSchema, z.null()]), publishedRevision: z.number().int().nullable(), archivedAt: z.string().nullable(), createdAt: z.string(), updatedAt: z.string() }).openapi('CampaignTemplate');
const TemplateSummary = Template.omit({ draft: true, published: true }).extend({ name: z.string(), description: z.string(), subject: z.string(), published: z.boolean() }).openapi('CampaignTemplateSummary');
const TemplateCreate = z.object({ name: DraftFields.name, description: DraftFields.description.optional() }).strict().openapi('CreateCampaignTemplate');
const TemplateUpdate = z.object({ revision: z.number().int().positive(), draft: TemplateDraftSchema }).strict().openapi('UpdateCampaignTemplate');
const TemplateRevision = z.object({ revision: z.number().int().positive() }).strict();
const TemplateArchive = z.object({ archived: z.boolean() }).strict();
const TemplatePreview = z.object({ html: z.string(), text: z.string(), revision: z.number().int(), published: z.boolean() }).openapi('CampaignTemplatePreview');
// Not AttachmentUpload's content text: a template asset is uploaded only as base64 JSON here (never POST /v1/attachments/upload),
// gets a tasset_ ID for the template's attachments, and shares the JSON file limit with the template's other assets.
const AssetInput = AttachmentMetadata.extend({ content: z.string().min(4).max(MAX_ATTACHMENT_BASE64).describe(`Base64 (standard or URL-safe alphabet; line breaks are accepted). No data URLs. At most ${MAX_ASSET_BYTES / 1024 / 1024} MiB decoded: a template asset is uploaded only here, as base64 JSON. List the returned tasset_ ID in the template draft\u2019s attachments; together a template\u2019s assets are at most ${MAX_ASSET_BYTES / 1024 / 1024} MiB (413 TEMPLATE_ASSETS_TOO_LARGE).`) }).strict().openapi('TemplateAssetUpload');
const Asset = z.object({ id: z.string(), filename: z.string(), contentType: z.string(), size: z.number().int(), disposition: z.enum(['attachment', 'inline']), contentId: z.string().nullable(), createdAt: z.string() }).openapi('TemplateAsset');
const ImageImport = z.object({ url: z.string().url().max(2048), filename: AttachmentFilename.optional(), contentId: AttachmentContentId.optional() }).strict().openapi('TemplateImageImport');
const ImportedImage = z.object({ asset: Asset, src: z.string().regex(/^cid:/) }).openapi('ImportedTemplateImage');
const TemplatePreviewImage = z.object({ data: z.string().describe('Canonical base64 PNG screenshot.'), mimeType: z.literal('image/png'), revision: z.number().int(), published: z.boolean() }).openapi('CampaignTemplatePreviewImage');
const Removed = z.object({ id: z.string(), deleted: z.literal(true) });
const Query = PageQuery.extend({ search: z.string().trim().min(1).max(200).optional(), archived: z.enum(['true', 'false']).default('false'), publishedOnly: z.enum(['true', 'false']).default('false') });

function assertContent(html?: string, complete = false) { if (!html) return; try { validateBlockHtml(html, { complete }); } catch (error) { if (error instanceof BlockContentError) throw new ApiError(422, 'TEMPLATE_CONTENT_INVALID', error.message, 'html'); throw error; } }
function templateUrl(runtime: Runtime, templateId: string) { return new URL(`/campaigns/templates/${encodeURIComponent(templateId)}`, runtime.config.publicUrl).href; }
function view(runtime: Runtime, row: typeof templates.$inferSelect) { return Template.parse({ ...row, published: row.published ?? null, publishedRevision: row.publishedRevision ?? null, archivedAt: row.archivedAt ?? null, url: templateUrl(runtime, row.id) }); }
const templateSummaryColumns = {
  id: templates.id,
  revision: templates.revision,
  publishedRevision: templates.publishedRevision,
  archivedAt: templates.archivedAt,
  createdAt: templates.createdAt,
  updatedAt: templates.updatedAt,
  name: sql<string>`coalesce(${templates.draft}->>'name', '')`,
  description: sql<string>`coalesce(${templates.draft}->>'description', '')`,
  subject: sql<string>`coalesce(${templates.draft}->>'subject', '')`,
  published: sql<boolean>`${templates.published} IS NOT NULL`,
};
type TemplateSummaryRow = { id: string; revision: number; publishedRevision: number | null; archivedAt: string | null; createdAt: string; updatedAt: string; name: string; description: string; subject: string; published: boolean };
function summary(runtime: Runtime, row: TemplateSummaryRow) { return TemplateSummary.parse({ id: row.id, url: templateUrl(runtime, row.id), revision: row.revision, publishedRevision: row.publishedRevision ?? null, archivedAt: row.archivedAt ?? null, createdAt: row.createdAt, updatedAt: row.updatedAt, name: row.name, description: row.description, subject: row.subject, published: row.published }); }
async function findTemplate(db: DbExecutor, workspaceId: string, templateId: string, lock = false) { const query = db.select().from(templates).where(and(eq(templates.workspaceId, workspaceId), eq(templates.id, templateId))).limit(1); const [row] = lock ? await query.for('update') : await query; return row ?? notFound('Template'); }
async function assetRows(db: DbExecutor, workspaceId: string, ids: string[], lock = false) { const unique = [...new Set(ids)]; if (unique.length !== ids.length) throw new ApiError(422, 'DUPLICATE_TEMPLATE_ASSET', 'Template asset IDs must be unique.'); const query = db.select().from(templateAssets).where(and(eq(templateAssets.workspaceId, workspaceId), inArray(templateAssets.id, unique))).orderBy(templateAssets.id); const rows = unique.length ? lock ? await query.for('update') : await query : []; if (rows.length !== unique.length) throw new ApiError(422, 'TEMPLATE_ASSET_NOT_FOUND', 'A template asset was not found.'); if (rows.reduce((sum, row) => sum + row.size, 0) > MAX_ASSET_BYTES) throw new ApiError(413, 'TEMPLATE_ASSETS_TOO_LARGE', 'Template assets may total at most 8 MiB.'); return unique.map(value => rows.find(row => row.id === value)!); }
async function replaceLinks(db: DbExecutor, workspaceId: string, templateId: string, stage: 'draft' | 'published', ids: string[]) { await assetRows(db, workspaceId, ids, true); await db.delete(templateAssetLinks).where(and(eq(templateAssetLinks.workspaceId, workspaceId), eq(templateAssetLinks.templateId, templateId), eq(templateAssetLinks.stage, stage))); if (ids.length) await db.insert(templateAssetLinks).values(ids.map(assetId => ({ workspaceId, templateId, assetId, stage }))); }
async function checksum(bytes: Uint8Array) { return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>)), byte => byte.toString(16).padStart(2, '0')).join(''); }
// A template asset is an uploaded file like an attachment: it counts against the workspace's stored-file cap, reserved
// before its object is written (migration 514 counts template_assets in sending_asset_usage).
async function saveAsset(runtime: Runtime, identity: Actor, metadata: AttachmentMetadataInput, bytes: Uint8Array) {
  const input = validateAttachment(metadata, bytes, MAX_ASSET_BYTES), assetId = id('tasset'), storageKey = templateAssetKey(identity.workspaceId, assetId), hash = await checksum(bytes);
  const upload = uploadReservation(runtime, identity.workspaceId, assetId, storageKey, bytes, input.contentType);
  try {
    await upload.put();
    return await runtime.db.transaction(async db => {
      await upload.claim(db);
      const [row] = await db.insert(templateAssets).values({ id: assetId, workspaceId: identity.workspaceId, ...input, contentId: input.contentId ?? null, size: bytes.length, storageKey, checksum: hash }).returning();
      return Asset.parse(row);
    });
  } finally { await upload.refund(); }
}
// The cursor regex bounds each field on its own; a real date also fits its month (February 29 only in a leap year), or
// Postgres refuses it with 22008 and the page request is a 500. Date.parse is no check: it rolls February 31 into March.
const calendarDay = (value: string) => {
  const year = Number(value.slice(0, 4)), month = Number(value.slice(5, 7)), day = Number(value.slice(8, 10));
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return day <= (month === 2 ? (leap ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31);
};
function readTemplateCursor(value?: string) {
  if (!value) return null;
  try { const parsed = z.tuple([z.string().regex(/^(?!0000)\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])[ T](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:0\d|1[0-5])(?::?[0-5]\d)?)$/).refine(calendarDay), z.string().min(1).max(120)]).parse(JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))); return { at: parsed[0], id: parsed[1] }; }
  catch { throw new ApiError(422, 'INVALID_CURSOR', 'Use the returned template cursor with the same filters.', 'cursor'); }
}
function templateCursor(rows: { updatedAt: string; id: string }[], limit: number) { const last = rows[limit - 1]; return rows.length > limit && last ? Buffer.from(JSON.stringify([last.updatedAt, last.id])).toString('base64url') : null; }

export async function instantiateTemplate(runtime: Runtime, db: DbExecutor, identity: Actor, templateId: string) {
  const template = await findTemplate(db, identity.workspaceId, templateId, true);
  if (template.archivedAt || !template.published || !template.publishedRevision) throw new ApiError(409, 'TEMPLATE_NOT_AVAILABLE', 'Choose a published, active template.');
  const source = await assetRows(db, identity.workspaceId, template.published.attachments, true);
  const cloned = source.map(asset => ({ id: id('attachment'), workspaceId: identity.workspaceId, uploadedBy: identity.tokenId ?? identity.keyId, filename: asset.filename, contentType: asset.contentType, size: asset.size, disposition: asset.disposition, contentId: asset.contentId, storageKey: asset.storageKey, checksum: asset.checksum, sourceTemplateAssetId: asset.id }));
  if (cloned.length) await db.insert(attachments).values(cloned);
  return { draft: { ...template.published, tracking: true, defaults: {}, attachments: cloned.map(asset => asset.id) }, templateId: template.id, templateRevision: template.publishedRevision };
}

function manageTemplates(c: Parameters<typeof actor>[0]) {
  const value = actor(c, 'editContent');
  if (value.domains.length) throw unrestrictedRequired(value, 'Templates need', requiredOf(c, 'editContent'));
  return value;
}

export function registerTemplates(app: App) {
  app.openapi(createRoute({ method: 'get', path: '/v1/templates', operationId: 'listCampaignTemplates', tags: ['Templates'], security, request: { query: Query }, responses: { 200: response(page(TemplateSummary)), ...errors } }), async c => { const identity = actor(c), query = c.req.valid('query'), cursor = readTemplateCursor(query.cursor), search = query.search ? literalSearch(query.search) : undefined; const rows = await c.env.db.select(templateSummaryColumns).from(templates).where(and(eq(templates.workspaceId, identity.workspaceId), query.archived === 'true' ? isNotNull(templates.archivedAt) : isNull(templates.archivedAt), query.publishedOnly === 'true' ? isNotNull(templates.published) : undefined, cursor ? or(lt(templates.updatedAt, cursor.at), and(eq(templates.updatedAt, cursor.at), lt(templates.id, cursor.id))) : undefined, search ? or(sql`${templates.draft}->>'name' ILIKE ${search}`, sql`${templates.draft}->>'description' ILIKE ${search}`) : undefined)).orderBy(desc(templates.updatedAt), desc(templates.id)).limit(query.limit + 1); return c.json({ data: rows.slice(0, query.limit).map(row => summary(c.env, row)), nextCursor: templateCursor(rows, query.limit) }, 200); });
  app.openapi(createRoute({ method: 'post', path: '/v1/templates', operationId: 'createCampaignTemplate', tags: ['Templates'], security, request: { body: json(TemplateCreate) }, responses: { 201: response(Template), ...errors } }), async c => { const identity = manageTemplates(c), input = c.req.valid('json'); const [row] = await c.env.db.insert(templates).values({ id: id('tpl'), workspaceId: identity.workspaceId, draft: TemplateDraftSchema.parse({ name: input.name, description: input.description ?? '' }) }).returning(); return c.json(view(c.env, row!), 201); });
  app.openapi(createRoute({ method: 'get', path: '/v1/templates/{id}', operationId: 'getCampaignTemplate', tags: ['Templates'], security, request: { params: IdParams }, responses: { 200: response(Template), ...errors } }), async c => c.json(view(c.env, await findTemplate(c.env.db, actor(c).workspaceId, c.req.valid('param').id)), 200));
  app.openapi(createRoute({ method: 'patch', path: '/v1/templates/{id}', operationId: 'updateCampaignTemplate', tags: ['Templates'], security, request: { params: IdParams, body: json(TemplateUpdate) }, responses: { 200: response(Template), ...errors } }), async c => { const identity = manageTemplates(c), input = c.req.valid('json'); assertContent(input.draft.html); const row = await c.env.db.transaction(async db => { const current = await findTemplate(db, identity.workspaceId, c.req.valid('param').id, true); if (current.archivedAt) throw new ApiError(409, 'TEMPLATE_ARCHIVED', 'Restore this template before editing.'); if (current.revision !== input.revision) throw new ApiError(409, 'STALE_TEMPLATE_REVISION', 'The template changed. Load the latest revision before saving.'); await replaceLinks(db, identity.workspaceId, current.id, 'draft', input.draft.attachments); const [updated] = await db.update(templates).set({ draft: input.draft, revision: current.revision + 1, updatedAt: new Date().toISOString() }).where(and(eq(templates.workspaceId, identity.workspaceId), eq(templates.id, current.id))).returning(); return updated!; }); return c.json(view(c.env, row), 200); });
  app.openapi(createRoute({ method: 'post', path: '/v1/templates/{id}/publish', operationId: 'publishCampaignTemplate', tags: ['Templates'], security, request: { params: IdParams, body: json(TemplateRevision) }, responses: { 200: response(Template), ...errors } }), async c => { const identity = manageTemplates(c), revision = c.req.valid('json').revision; const row = await c.env.db.transaction(async db => { const current = await findTemplate(db, identity.workspaceId, c.req.valid('param').id, true); if (current.archivedAt) throw new ApiError(409, 'TEMPLATE_ARCHIVED', 'Restore this template before publishing.'); if (current.revision !== revision) throw new ApiError(409, 'STALE_TEMPLATE_REVISION', 'The template changed. Load the latest revision before publishing.'); assertContent(current.draft.html, true); await replaceLinks(db, identity.workspaceId, current.id, 'published', current.draft.attachments); const [updated] = await db.update(templates).set({ published: current.draft, publishedRevision: current.revision, updatedAt: new Date().toISOString() }).where(and(eq(templates.workspaceId, identity.workspaceId), eq(templates.id, current.id))).returning(); return updated!; }); return c.json(view(c.env, row), 200); });
  app.openapi(createRoute({ method: 'get', path: '/v1/templates/{id}/preview', operationId: 'previewCampaignTemplate', tags: ['Templates'], security, request: { params: IdParams, query: z.object({ published: z.enum(['true', 'false']).default('false') }) }, responses: { 200: response(TemplatePreview), ...errors } }), async c => { const identity = actor(c), row = await findTemplate(c.env.db, identity.workspaceId, c.req.valid('param').id), published = c.req.valid('query').published === 'true', draft = published ? row.published : row.draft; if (!draft) throw new ApiError(404, 'NOT_FOUND', 'This template has no published revision.'); assertContent(draft.html); const html = draft.html ? renderBlockHtml(draft.html, { title: draft.subject }) : ''; return c.json({ html, text: draft.html ? renderBlockText(draft.html) : '', revision: published ? row.publishedRevision! : row.revision, published }, 200); });
  app.openapi(createRoute({ method: 'get', path: '/v1/templates/{id}/preview-image', operationId: 'renderCampaignTemplatePreviewImage', description: 'Renders a template draft or published revision as a full-page PNG. Inline template assets are embedded, so agents can verify the result without browser automation.' + PREVIEW_ROUTE_NOTE, tags: ['Templates'], security, request: { params: IdParams, query: z.object({ published: z.enum(['true', 'false']).default('false') }) }, responses: { ...previewResponses(TemplatePreviewImage), ...errors } }), async c => {
    refuseHead(c);
    const identity = actor(c, 'send'), row = await findTemplate(c.env.db, identity.workspaceId, c.req.valid('param').id), published = c.req.valid('query').published === 'true', draft = published ? row.published : row.draft;
    if (!draft) throw new ApiError(404, 'NOT_FOUND', 'This template has no published revision.');
    // Nothing to render is the caller's to fix, answered before the renderer is asked (it fails on an empty page) and before the render budget.
    if (!draft.html?.trim()) throw new ApiError(422, 'TEMPLATE_INCOMPLETE', published ? 'This template’s published revision has no content to render. Add content to its draft and publish it, then preview it.' : 'This template has no content to render yet. Add content to its draft, then preview it.', 'html');
    if (!c.env.renderHtmlImage) throw new ApiError(503, 'PREVIEW_RENDERING_UNAVAILABLE', 'Visual template preview rendering is not configured.', undefined, true);
    await chargeRenderBudget(c, identity.workspaceId);
    assertContent(draft.html);
    const inline = (await assetRows(c.env.db, identity.workspaceId, draft.attachments)).filter(asset => asset.disposition === 'inline' && asset.contentId), render = c.env.renderHtmlImage;
    const link = await renderPreview(c.env, identity.workspaceId, renderBlockHtml(draft.html, { title: draft.subject }), inline, async item => {
      const stored = await c.env.storage.get(item.storageKey);
      if (!stored || stored.body.length !== item.size || await checksum(stored.body) !== item.checksum) throw new ApiError(503, 'TEMPLATE_ASSET_STORAGE_UNAVAILABLE', 'An inline template image is missing or changed.', undefined, true);
      return stored.body;
    }, async (page, grow) => {
      try { return await render(page, grow); }
      catch (error) { if (error instanceof ApiError) throw error; throw new ApiError(503, 'PREVIEW_RENDERING_FAILED', 'The visual template preview could not be rendered. Try again.', undefined, true); }
    }, { revision: published ? row.publishedRevision! : row.revision, published });
    c.header('Location', link.url);
    return c.json({ ...link, mimeType: 'image/png' as const }, 303);
  });
  app.openapi(createRoute({ method: 'patch', path: '/v1/templates/{id}/archive', operationId: 'setCampaignTemplateArchived', tags: ['Templates'], security, request: { params: IdParams, body: json(TemplateArchive) }, responses: { 200: response(Template), ...errors } }), async c => { const identity = manageTemplates(c), archived = c.req.valid('json').archived; const [row] = await c.env.db.update(templates).set({ archivedAt: archived ? new Date().toISOString() : null, updatedAt: new Date().toISOString() }).where(and(eq(templates.workspaceId, identity.workspaceId), eq(templates.id, c.req.valid('param').id))).returning(); return c.json(view(c.env, row ?? notFound('Template')), 200); });
  app.openapi(createRoute({ method: 'delete', path: '/v1/templates/{id}', operationId: 'deleteCampaignTemplate', tags: ['Templates'], security, request: { params: IdParams }, responses: { 200: response(Removed), ...errors } }), async c => { const identity = manageTemplates(c), templateId = c.req.valid('param').id; await c.env.db.transaction(async db => { const current = await findTemplate(db, identity.workspaceId, templateId, true); await db.delete(templateAssetLinks).where(and(eq(templateAssetLinks.workspaceId, identity.workspaceId), eq(templateAssetLinks.templateId, current.id))); await db.delete(templates).where(and(eq(templates.workspaceId, identity.workspaceId), eq(templates.id, current.id))); }); return c.json({ id: templateId, deleted: true as const }, 200); });
  app.openapi(createRoute({ method: 'post', path: '/v1/template-assets', operationId: 'uploadTemplateAsset', tags: ['Templates'], security, request: { body: json(AssetInput) }, responses: { 201: response(Asset), ...errors } }), async c => { const identity = manageTemplates(c), { content, ...metadata } = c.req.valid('json'); return c.json(await saveAsset(c.env, identity, metadata, decodeBase64(content)), 201); });
  app.openapi(createRoute({ method: 'post', path: '/v1/template-assets/import', operationId: 'importTemplateImage', description: 'Downloads a public HTTPS PNG, JPEG, GIF or WebP into private global template assets. Add asset.id to draft.attachments and use src in an img block. This is preferred over hotlinking and requires no browser automation or base64 in model context.', tags: ['Templates'], security, request: { body: json(ImageImport) }, responses: { 201: response(ImportedImage), ...errors } }), async c => {
    const identity = manageTemplates(c), input = c.req.valid('json');
    if (!c.env.importPublicImage) throw new ApiError(503, 'PUBLIC_IMAGE_IMPORT_UNAVAILABLE', 'Public image importing is not configured for this installation.', undefined, true);
    await chargeRenderBudget(c, identity.workspaceId);
    // Nightmail's own download links are read in process: a Worker cannot fetch its own domain.
    const own = await readOwnMailObject(c.env, input.url, identity.workspaceId);
    const imported = own ? await readPublicImage(own, true) : await c.env.importPublicImage(input.url), hash = await checksum(imported.data), extension = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/gif': 'gif', 'image/webp': 'webp' }[imported.contentType];
    const contentId = input.contentId ?? `image-${hash.slice(0, 16)}`;
    const asset = await saveAsset(c.env, identity, { filename: input.filename ?? `image-${hash.slice(0, 12)}.${extension}`, contentType: imported.contentType, disposition: 'inline', contentId }, imported.data);
    return c.json({ asset, src: `cid:${contentId}` }, 201);
  });
  app.openapi(createRoute({ method: 'get', path: '/v1/template-assets/{id}', operationId: 'getTemplateAsset', tags: ['Templates'], security, request: { params: IdParams }, responses: { 200: response(Asset), ...errors } }), async c => { const identity = actor(c), [row] = await c.env.db.select().from(templateAssets).where(and(eq(templateAssets.workspaceId, identity.workspaceId), eq(templateAssets.id, c.req.valid('param').id))).limit(1); return c.json(Asset.parse(row ?? notFound('Template asset')), 200); });
  app.openapi(createRoute({ method: 'get', path: '/v1/template-assets/{id}/content', operationId: 'getTemplateAssetContent', tags: ['Templates'], security, request: { params: IdParams }, responses: { 200: response(Asset.extend({ content: z.string() })), ...errors } }), async c => {
    const identity = actor(c), [row] = await c.env.db.select().from(templateAssets).where(and(eq(templateAssets.workspaceId, identity.workspaceId), eq(templateAssets.id, c.req.valid('param').id))).limit(1);
    if (!row) notFound('Template asset');
    assertResponseWithinLimit(c.req.raw, Math.ceil(row.size / 3) * 4 + 512);
    let lease: MemoryLease;
    try {
      lease = await reserveMemory(row.size * 1.15 + 1024 * 1024, { route: 'template.asset', workspaceId: identity.workspaceId, signal: c.req.raw.signal, idleMs: MEMORY_LIMITS.streamIdleMs, maxMs: MEMORY_LIMITS.streamMaxMs });
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') return new Response(null, { status: 499 }) as never;
      if (error instanceof ApiError && (error.status === 429 || error.status === 503)) c.header('Retry-After', '1');
      throw error;
    }
    let file: Uint8Array;
    try {
      const stored = await c.env.storage.get(row.storageKey);
      if (!stored || stored.body.length !== row.size || await checksum(stored.body) !== row.checksum) throw new ApiError(503, 'TEMPLATE_ASSET_STORAGE_UNAVAILABLE', 'A template asset is missing or changed.', undefined, true);
      file = stored.body;
    } catch (error) { lease.release(); throw error; }
    const jsonMeta = JSON.stringify({ ...Asset.parse(row), content: '' });
    return streamBase64JsonResponse(c, lease, jsonMeta, file, {
      idleMs: MEMORY_LIMITS.streamIdleMs,
      maxMs: MEMORY_LIMITS.streamMaxMs,
      timeoutError: () => new ApiError(504, 'DOWNLOAD_TIMEOUT', 'The template asset was not read in time.'),
    }) as never;
  });
  app.openapi(createRoute({ method: 'delete', path: '/v1/template-assets/{id}', operationId: 'deleteTemplateAsset', tags: ['Templates'], security, request: { params: IdParams }, responses: { 200: response(Removed), ...errors } }), async c => {
    const identity = manageTemplates(c), assetId = c.req.valid('param').id, wid = identity.workspaceId;
    const outcome = await c.env.db.transaction(async db => {
      // Lock the asset first in its own statement so a waiting DELETE sees a fresh READ COMMITTED snapshot
      // after a concurrent replaceLinks/instantiateTemplate commits, then check, delete and enqueue in one CTE.
      await db.execute(sql`SELECT FROM template_assets WHERE workspace_id = ${wid} AND id = ${assetId} FOR UPDATE`);
      const { rows: [row] } = await db.execute<{ found: boolean; in_use: boolean }>(sql`
        WITH target AS (
          SELECT id, storage_key FROM template_assets WHERE workspace_id = ${wid} AND id = ${assetId}
        ), in_use AS (
          SELECT EXISTS (SELECT 1 FROM template_asset_links WHERE workspace_id = ${wid} AND asset_id = ${assetId})
            OR EXISTS (SELECT 1 FROM sending_attachments WHERE workspace_id = ${wid} AND source_template_asset_id = ${assetId}) AS used
        ), deleted AS (
          DELETE FROM template_assets
          WHERE workspace_id = ${wid} AND id = ${assetId} AND NOT (SELECT used FROM in_use)
          RETURNING id, storage_key
        ), queued AS (
          INSERT INTO jobs (id, workspace_id, type, payload)
          SELECT ${rowId('job')}, ${wid}, 'maintenance.deleteAttachment', jsonb_build_object('key', storage_key)
          FROM deleted
          RETURNING 1
        )
        SELECT EXISTS (SELECT 1 FROM target) AS found, (SELECT used FROM in_use) AS in_use, (SELECT count(*)::int FROM queued) AS queued`);
      return row;
    });
    if (!outcome?.found) notFound('Template asset');
    if (outcome.in_use) throw new ApiError(409, 'TEMPLATE_ASSET_IN_USE', 'Remove this asset from template drafts, published revisions, and retained campaigns first.');
    noteEnqueued(1);
    return c.json({ id: assetId, deleted: true as const }, 200);
  });
}
