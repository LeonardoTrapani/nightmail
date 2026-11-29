import { and, eq, inArray, sql } from 'drizzle-orm';
import { ApiError } from '../core/errors.js';
import { digest } from '../core/http.js';
import { canonical } from '../core/idempotency.js';
import type { DbExecutor, Runtime } from '../core/types.js';
import { topicRule } from '../audience/topics.js';
import { placeholderKeys } from '../campaigns/materialize.js';
import { renderCampaignContent } from '../campaigns/views.js';
import type { TemplateDraft } from '../db/templates.js';
import { topics as topicTable } from '../db/audience.js';
import { actorJson, admission, refusal, type Admitted, type Refused } from '../sending/admission.js';
import { workspacePostalAddress } from '../sending/front-door.js';
import { interpolate, validateHtmlUrls, validateInterpolationTemplate } from '../sending/mime.js';
import { CAMPAIGN_RENDERER_VERSION, loadParse5, SendInput } from '../sending/schemas.js';
import { checkDefinition, type FlowDefinition, type FlowIssue, type FlowSendStep, sendSteps } from './definition.js';
import { FLOW_LIMITS } from './limits.js';

/**
 * A flow definition judged against its workspace: checkDefinition's structural issues plus what only the workspace can
 * answer (its sender, its postal address, the templates and topics the steps name), all in one answer. It reads and never
 * writes or holds a lock, and every statement is scoped to the workspace, so another workspace's ids are simply not found.
 */
/** What a flow email copies from its template's published version: everything a recipient sees but the footer. */
export type FlowTemplateCopy = { templateId: string; publishedRevision: number; published: { subject: string; previewText: string | null; fromName: string | null; replyTo: string[]; html: string | null; unsubscribePageUrl: string | null } };
export type FlowEmail = { templateId: string; templateRevision: number; subject: string };
/** A topic a step is about, as the person approving sees it: its name, and who it reaches without their choice. */
export type FlowTopic = { name: string; subscribedByDefault: boolean };
/** topics: each topic the steps name, by ID. */
export type FlowValidation = { definition: FlowDefinition | null; issues: FlowIssue[]; emails: Record<string, FlowEmail>; templates: Record<string, FlowTemplateCopy>; postalAddress: string | null; topics: Record<string, FlowTopic> };

// The refusals of the sender check that are about the From address itself: not verified (built-in domain rules
// included), refused by policy or outside the region, or without the DMARC that bulk mail needs. Holds, balance and setup
// states are a send's to meet at its time, not the definition's.
const SENDER_REFUSALS = new Set(['SENDER_DOMAIN_NOT_VERIFIED', 'PLATFORM_SENDER_REFUSED', 'SENDER_DOMAIN_FORBIDDEN', 'SENDER_REGION_MISMATCH', 'REGION_NOT_CONFIGURED', 'BULK_DMARC_REQUIRED',
  'BUILTIN_DOMAIN_REVOKED', 'BUILTIN_DOMAIN_UNAVAILABLE', 'BUILTIN_DOMAIN_UNSUPPORTED', 'BUILTIN_DOMAIN_RECIPIENT', 'OWN_DOMAIN_VERIFIED']);
/**
 * Whether the workspace may send marketing from this address, asked the way a campaign launch asks it (campaigns/launch.ts):
 * send_admission at stage launch, outside the send locks. That check locks the sender claim it reads, so inside a
 * transaction it runs in a savepoint rolled back at once; on the pool it is one statement, and its lock ends with it.
 */
async function senderRefusal(runtime: Runtime, db: DbExecutor, workspaceId: string, from: string): Promise<string | null> {
  const decision = await admission(runtime, workspaceId, actorJson({ keyId: 'flow', domains: [] }), { stage: 'launch', locks: 'none', billable: 0, autoPause: true,
    mails: [{ host: from.split('@')[1]!.toLowerCase(), kind: 'marketing', attachments: [], bodyBytes: 0 }] });
  const read = async () => (await db.execute<{ s: Admitted | Refused }>(sql`SELECT ${decision} AS s`)).rows[0]!.s;
  let d: Admitted | Refused;
  if (db === runtime.db) d = await read();
  else {
    await db.execute(sql`SAVEPOINT flow_sender_check`);
    try { d = await read(); } finally { await db.execute(sql`ROLLBACK TO SAVEPOINT flow_sender_check`); await db.execute(sql`RELEASE SAVEPOINT flow_sender_check`); }
  }
  if (d.allowed || !SENDER_REFUSALS.has(d.code)) return null;
  const error = refusal(runtime, d);
  return error instanceof ApiError ? error.message : 'This workspace cannot send marketing from this address.';
}

type TemplateRow = { id: string; archived: boolean; published: TemplateDraft | null; published_revision: number | null; linked: boolean };
const copyOf = (row: TemplateRow & { published: TemplateDraft; published_revision: number }): FlowTemplateCopy => {
  const p = row.published;
  return { templateId: row.id, publishedRevision: row.published_revision, published: { subject: p.subject, previewText: p.previewText ?? null, fromName: p.fromName ?? null, replyTo: [...p.replyTo ?? []], html: p.html ?? null, unsubscribePageUrl: p.unsubscribePageUrl ?? null } };
};
const at = (node: string, ...rest: string[]) => '/' + ['steps', node, ...rest].join('/');
const contextual = (pointer: string, node: string | undefined, code: string, message: string, hint?: string): FlowIssue => ({ pointer, ...node === undefined ? {} : { node }, code, message, ...hint ? { hint } : {} });

/**
 * What a send refuses in a published copy, as the send schema itself refuses it (SendInput: a subject without line breaks
 * of at most 998 characters, and HTML or text within the body limit), plus a subject of only spaces, which it lets through.
 * A template can be published without a subject or a body, so this is where a flow finds out.
 */
function sendRefusals(subject: string, rendered: { html?: string; text?: string }): string[] {
  const reasons = new Set<string>();
  if (!subject.trim()) reasons.add('it has no subject.');
  if (!rendered.html && !rendered.text) reasons.add('it has no content to send.');
  const checked = SendInput.safeParse({ from: 'flow@example.com', to: 'lee@example.com', kind: 'marketing', subject: subject.trim() ? subject : undefined, html: rendered.html, text: rendered.text });
  for (const problem of checked.success ? [] : checked.error.issues) {
    const field = problem.path[0] === 'subject' ? 'its subject' : problem.path[0] === 'html' || problem.path[0] === 'text' ? 'its content' : undefined;
    if (!field) continue; // The missing subject or content, said above.
    reasons.add(problem.code === 'too_big' ? `${field} is longer than ${problem.maximum.toLocaleString('en-US')} characters.`
      : problem.code === 'custom' && field === 'its subject' ? 'its subject has a line break.' : `${field} is refused: ${problem.message}`);
  }
  return [...reasons];
}
/** The variables tried, at most, to name the one that makes a step's filled-in email unsendable (templateIssues). */
const BLAME_TRIES = 8;
/** Why the copy, filled in with these values as a send fills it, could not be sent: the send's own checks, and its links. */
async function filledRefusals(subject: string, rendered: { html?: string; text?: string }, values: Record<string, unknown>): Promise<string[]> {
  try {
    const all = { ...values, email: 'person@example.com' }, parse = rendered.html ? await loadParse5() : undefined;
    const filled = { html: interpolate(rendered.html, all, true, false, parse), text: interpolate(rendered.text, all, false) };
    const reasons = sendRefusals(interpolate(subject, all, false) ?? '', filled);
    if (!reasons.length) await validateHtmlUrls(filled.html);
    return reasons;
  } catch (error) {
    if (error instanceof ApiError) return [error.message];
    throw error;
  }
}
/** The published copy's own problems: whether it renders as a campaign would render it, and the placeholders it uses. */
async function templateIssues(runtime: Runtime, node: string, step: FlowSendStep, copy: FlowTemplateCopy): Promise<FlowIssue[]> {
  const p = copy.published, pointer = at(node, 'template', 'id');
  // A template's own unsubscribe page: a flow's sends use the standard unsubscribe link, so the review would show another.
  if (p.unsubscribePageUrl) return [contextual(at(node, 'template'), node, 'UNSUPPORTED_IN_THIS_RELEASE', 'This template sets its own unsubscribe page, which flows do not use yet. Remove it from the template, or use a template without one.')];
  let rendered: { html?: string; text?: string };
  try {
    rendered = await renderCampaignContent(runtime, { subject: p.subject, html: p.html ?? undefined });
    validateInterpolationTemplate(p.subject, false);
    if (rendered.html) validateInterpolationTemplate(rendered.html, true, await loadParse5());
    validateInterpolationTemplate(rendered.text, false);
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    return [contextual(pointer, node, 'TEMPLATE_CONTENT_INVALID', `Template ${copy.templateId} does not render: ${error.message} Fix and publish it again.`)];
  }
  const unsendable = sendRefusals(p.subject, rendered).map(why => contextual(at(node, 'template'), node, 'TEMPLATE_CONTENT_INVALID', `Template ${copy.templateId} cannot be sent: ${why} Fix it and publish it again.`));
  if (unsendable.length) return unsendable;
  // Campaigns never fill in preview text, so a placeholder there is the template's to fix: binding it would not help.
  const preview = placeholderKeys({ subject: p.previewText ?? '' }, {}).map(name =>
    contextual(at(node, 'template'), node, 'TEMPLATE_CONTENT_INVALID', `Preview text is not personalised: remove {{${name}}} from this template's preview text.`));
  // email is always the person's address; every other placeholder must be one of the step's variables.
  const used = new Set(placeholderKeys({ subject: p.subject }, rendered));
  const unbound = [...used].filter(name => name !== 'email' && !Object.hasOwn(step.variables, name)).map(name =>
    contextual(at(node, 'variables', name), node, 'UNBOUND_TEMPLATE_VARIABLE', `Template ${copy.templateId} uses {{${name}}}, which this step does not set. Add ${name} to its variables.`,
      `For example "${name}": {"ref": "contact.properties.${name}", "fallback": "..."} or {"literal": "..."}.`));
  if (preview.length || unbound.length) return [...preview, ...unbound];
  // Filled in with the step's literals and fallbacks (what the review shows, and what a person without the values gets),
  // the email must still be sendable: one filled render (one HTML parse) per step. The variable to blame is the one whose
  // value, replaced, makes it so; each try is another filled render, and validateFlow is any reader's, so at most
  // BLAME_TRIES of the variables the template uses are tried, in the step's order (else the template is named).
  const values = Object.fromEntries(Object.entries(step.variables).map(([name, binding]) => [name, 'literal' in binding ? binding.literal : binding.fallback]));
  const reasons = await filledRefusals(p.subject, rendered, values);
  if (!reasons.length) return [];
  for (const [name, binding] of Object.entries(step.variables).filter(([name]) => used.has(name)).slice(0, BLAME_TRIES)) if (!(await filledRefusals(p.subject, rendered, { ...values, [name]: 'x' })).length)
    return [contextual(at(node, 'variables', name), node, 'TEMPLATE_CONTENT_INVALID', `With ${name}'s ${'literal' in binding ? 'literal' : 'fallback'} filled in, this email cannot be sent: ${reasons.join(' ')} Change the ${'literal' in binding ? 'literal' : 'fallback'}.`)];
  return [contextual(at(node, 'template'), node, 'TEMPLATE_CONTENT_INVALID', `With this step's literals and fallbacks filled in, this email cannot be sent: ${reasons.join(' ')} Change them or the template.`)];
}

/** The structural and contextual issues of a candidate flow, every one at once. A definition is valid when issues is empty. */
export async function validateDefinition(runtime: Runtime, db: DbExecutor, workspaceId: string, input: unknown): Promise<FlowValidation> {
  const { definition, issues } = checkDefinition(input), emails: Record<string, FlowEmail> = {}, templates: Record<string, FlowTemplateCopy> = {}, topics: Record<string, FlowTopic> = {};
  if (!definition) return { definition, issues, emails, templates, postalAddress: null, topics };
  const found: FlowIssue[] = [];
  const fromIssue = await senderRefusal(runtime, db, workspaceId, definition.from);
  if (fromIssue) found.push(contextual('/from', undefined, 'FROM_NOT_VERIFIED', fromIssue, 'Verify the domain with POST /v1/domains, or send from a domain this workspace has verified.'));
  const postalAddress = await workspacePostalAddress(runtime, db, workspaceId);
  if (!postalAddress) found.push(contextual('', undefined, 'POSTAL_ADDRESS_REQUIRED', 'Add a postal address to this workspace: every marketing email shows one in its footer.', 'An owner or admin sets it in the workspace settings.'));
  // Every send step, in the order the steps are written. Past the send limit (already an issue) the templates are not read.
  const sends = Object.entries(definition.steps).filter((entry): entry is [string, FlowSendStep] => entry[1].type === 'send');
  if (sends.length <= FLOW_LIMITS.sends && sends.length) {
    const ids = [...new Set(sends.map(([, step]) => step.template.id))];
    const { rows } = await db.execute<TemplateRow>(sql`SELECT t.id, t.archived_at IS NOT NULL AS archived, t.published, t.published_revision,
        EXISTS (SELECT FROM template_asset_links l WHERE l.workspace_id=t.workspace_id AND l.template_id=t.id AND l.stage='published') AS linked
      FROM campaign_templates t WHERE t.workspace_id=${workspaceId} AND t.id IN (${sql.join(ids.map(value => sql`${value}`), sql`, `)})`);
    const byId = new Map(rows.map(row => [row.id, row]));
    for (const [node, step] of sends) {
      const row = byId.get(step.template.id), pointer = at(node, 'template', 'id');
      if (!row) { found.push(contextual(pointer, node, 'TEMPLATE_NOT_FOUND', `Template ${step.template.id} was not found in this workspace. Use the id of one of its templates.`)); continue; }
      if (row.archived || !row.published || !row.published_revision) { found.push(contextual(pointer, node, 'TEMPLATE_NOT_PUBLISHED', `Template ${row.id} is ${row.archived ? 'archived' : 'not published'}. ${row.archived ? 'Restore and publish it' : 'Publish it'}, or use another template.`)); continue; }
      const copy = copyOf(row as TemplateRow & { published: TemplateDraft; published_revision: number });
      if (step.template.revision !== copy.publishedRevision) found.push(contextual(at(node, 'template', 'revision'), node, 'TEMPLATE_REVISION_CHANGED',
        `This step names revision ${step.template.revision} of template ${row.id}, but its published revision is ${copy.publishedRevision}. Preview it again, then set revision to ${copy.publishedRevision}.`));
      if (row.linked || row.published!.attachments?.length) found.push(contextual(pointer, node, 'TEMPLATE_HAS_ATTACHMENTS', `Template ${row.id} has attachments or linked files, which flow emails cannot carry yet. Remove them and publish it again, or use another template.`));
      found.push(...await templateIssues(runtime, node, step, copy));
      templates[node] = copy;
      emails[node] = { templateId: copy.templateId, templateRevision: copy.publishedRevision, subject: copy.published.subject };
    }
    // A topic of this workspace that is not archived (topicRule, as a campaign's topic is checked at launch).
    for (const topicId of new Set(sends.flatMap(([, step]) => step.topicId === undefined ? [] : [step.topicId]))) {
      const missing = await topicRule(db, workspaceId, topicId, true).then(() => false, (error: unknown) => { if (error instanceof ApiError && error.code === 'TOPIC_NOT_FOUND') return true; throw error; });
      if (missing) for (const [node, step] of sends) if (step.topicId === topicId) found.push(contextual(at(node, 'topicId'), node, 'TOPIC_NOT_FOUND', `Topic ${topicId} was not found in this workspace or is archived. Use one of its active topics, or remove topicId.`));
    }
    // Their names and reach, for the person approving: a version keeps them, so its review shows what it was approved with.
    const named = [...new Set(sends.flatMap(([, step]) => step.topicId === undefined ? [] : [step.topicId]))];
    if (named.length) for (const row of await db.select({ id: topicTable.id, name: topicTable.name, subscribedByDefault: topicTable.subscribedByDefault }).from(topicTable).where(and(eq(topicTable.workspaceId, workspaceId), inArray(topicTable.id, named))))
      topics[row.id] = { name: row.name, subscribedByDefault: row.subscribedByDefault };
  }
  return { definition, issues: [...issues, ...found], emails, templates, postalAddress, topics };
}

/**
 * What a person approving a flow approves, as one sha256 hex: the definition, each send step's published copy (in path
 * order), the postal address its footer shows, the topics it is about with their names and reach (the review shows them)
 * and the renderer that turns them into mail. Any change to one changes it.
 */
export async function flowDigest(definition: FlowDefinition, templates: Readonly<Record<string, FlowTemplateCopy>>, postalAddress: string | null, topics: Readonly<Record<string, FlowTopic>>): Promise<string> {
  const pinned = sendSteps(definition).map(({ node }) => {
    if (!Object.hasOwn(templates, node)) throw new Error(`No template copy for send step ${node}`);
    const copy = templates[node]!;
    return { node, templateId: copy.templateId, publishedRevision: copy.publishedRevision, published: copy.published };
  });
  const named = [...new Set(sendSteps(definition).flatMap(({ step }) => step.topicId === undefined ? [] : [step.topicId]))].sort().map(id => ({ id, name: topics[id]?.name ?? null, subscribedByDefault: topics[id]?.subscribedByDefault ?? null }));
  return digest(canonical({ v: 1, definition, templates: pinned, postalAddress, topics: named, rendererVersion: CAMPAIGN_RENDERER_VERSION }));
}
