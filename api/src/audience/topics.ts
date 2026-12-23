import { createRoute, z } from '@hono/zod-openapi';
import { and, asc, eq, gt, isNotNull, isNull, sql, type SQL } from 'drizzle-orm';
import { actor } from '../core/access.js';
import { ApiError, databaseCodeOf, errors, notFound } from '../core/errors.js';
import { IdParams, isoTime, json, page, PageQuery, response, rowId, security, statementTimedOut } from '../core/http.js';
import type { App, Database, DbExecutor } from '../core/types.js';
import { topics } from '../db/audience.js';
import { noteEnqueued } from '../core/jobs.js';

/**
 * Topics: the kinds of marketing mail a workspace sends ("Product updates", "Events"), and each contact's choice about
 * each one (migration 541). A marketing send or campaign may name one topic; its one-click unsubscribe then opts the
 * person out of that topic alone. A contact's marketing consent stays the switch for everything: a topic is sent only to
 * contacts subscribed to marketing who did not opt out of it (or, for a topic nobody gets by default, opted in).
 * A topic is never deleted, only archived: sends launched with it keep honoring its opt-outs, and it can come back.
 * A workspace without topics reads and writes none of this.
 */
export const TOPICS_MAX = 100;
const Name = z.string().trim().min(1).max(100);
const Description = z.string().trim().max(300);
const TopicInput = z.object({
  name: Name.describe('Shown to recipients on the preference page, e.g. "Product updates". Unique among the workspace\u2019s topics that aren\u2019t archived, ignoring case.'),
  description: Description.default('').describe('One line under the name on the preference page.'),
  subscribedByDefault: z.boolean().default(true).describe('What a contact who never chose gets: true sends the topic to everyone subscribed to marketing until they opt out of it; false only to those who opted in. Fixed when the topic is made.'),
}).strict();
const TopicPatch = z.object({
  name: Name.optional(), description: Description.optional(),
  archived: z.boolean().optional().describe('true archives the topic: it leaves the topic list and the preference page, and new sends can\u2019t name it, while sends already launched with it keep skipping the people who opted out of it. false brings it back, with every choice made about it.'),
}).strict().describe('subscribedByDefault is fixed when the topic is made: it can\u2019t change who gets the topic without their choice.');
const TopicQuery = PageQuery.extend({ archived: z.enum(['true', 'false']).default('false').describe('true lists the archived topics instead.'), counts: z.enum(['true', 'false']).default('false').describe('true adds each topic\u2019s counts (counts).') }).openapi('ListTopicsQuery');
const TopicCounts = z.object({ optedIn: z.number().int(), optedOut: z.number().int() }).nullable().describe('With counts=true on listTopics: how many contacts have opted in to the topic and out of it (each recorded choice, a deleted contact\u2019s included), as of the read. null when counting took longer than its time limit.');
export const Topic = z.object({ id: z.string(), workspaceId: z.string(), name: z.string(), description: z.string(), subscribedByDefault: z.boolean(), archivedAt: z.string().nullable(), createdAt: z.string(), updatedAt: z.string(), counts: TopicCounts.optional() }).openapi('Topic');
export const ContactTopic = z.object({
  topicId: z.string(), name: z.string(),
  subscribed: z.boolean().describe('Whether sends with this topic reach the contact, as far as the topic goes: the contact\u2019s own choice, or the topic\u2019s default without one. Mail is still sent only while the contact is subscribed to marketing and not suppressed.'),
  chosen: z.boolean().describe('true when a choice about this topic was recorded for the contact; false when subscribed is the topic\u2019s default.'),
  updatedAt: z.string().nullable().describe('When the choice was last recorded; null without one.'),
}).openapi('ContactTopic');

const limitReached = () => new ApiError(409, 'TOPIC_LIMIT_REACHED', `A workspace has at most ${TOPICS_MAX} topics that aren\u2019t archived. Archive one you no longer send.`);
// The unique index on the names of topics that aren't archived (migration 541) settles two writes racing for one name.
const named = <T>(work: Promise<T>) => work.catch(error => { throw databaseCodeOf(error) === '23505' ? new ApiError(409, 'TOPIC_EXISTS', 'The workspace already has a topic with this name.', 'name') : error; });
const activeCount = (workspaceId: string) => sql`(SELECT count(*) FROM audience_topics WHERE workspace_id = ${workspaceId} AND archived_at IS NULL)`;
const topicView = (row: typeof topics.$inferSelect) => ({ id: row.id, workspaceId: row.workspaceId, name: row.name, description: row.description, subscribedByDefault: row.subscribedByDefault, archivedAt: isoTime(row.archivedAt), createdAt: isoTime(row.createdAt)!, updatedAt: isoTime(row.updatedAt)! });

/** Every topic that isn't archived, and `include` whether archived or not, with the contact's state of each (none for a
 *  null contact: each topic's default), oldest first. */
export async function topicStates(db: DbExecutor, workspaceId: string, contactId: string | null, include: string | null) {
  const { rows } = await db.execute<{ id: string; name: string; description: string; subscribed: boolean; chosen: boolean; updatedAt: string | null; archived: boolean }>(sql`
    SELECT t.id, t.name, t.description, coalesce(c.subscribed, t.subscribed_by_default) AS subscribed, c.topic_id IS NOT NULL AS chosen, c.updated_at AS "updatedAt", t.archived_at IS NOT NULL AS archived
    FROM audience_topics t LEFT JOIN audience_contact_topics c ON c.workspace_id = t.workspace_id AND c.topic_id = t.id AND c.contact_id = ${contactId}
    WHERE t.workspace_id = ${workspaceId} AND (t.archived_at IS NULL OR t.id = ${include}) ORDER BY t.id`);
  return rows.map(row => ({ ...row, updatedAt: isoTime(row.updatedAt) }));
}
/** Every topic that isn't archived with the contact's state of it, oldest first (ContactTopic, plus its description). */
export async function contactTopicStates(db: DbExecutor, workspaceId: string, contactId: string) {
  return (await topicStates(db, workspaceId, contactId, null)).map(({ id, archived: _, ...row }) => ({ topicId: id, ...row }));
}

/** A send's topic as its audience reads it (src/audience/counts.ts consented). subscribedByDefault never changes. */
export type TopicRule = { id: string; subscribedByDefault: boolean };
/**
 * The topic a send names: TOPIC_NOT_FOUND unless the workspace has it, and, with `active`, it isn't archived (a new send
 * or launch). A launched send reads it again with `active` false: archiving a topic never lets its opt-outs through.
 */
export async function topicRule(db: DbExecutor, workspaceId: string, topicId: string, active = true): Promise<TopicRule> {
  const [row] = await db.select({ id: topics.id, subscribedByDefault: topics.subscribedByDefault }).from(topics)
    .where(and(eq(topics.workspaceId, workspaceId), eq(topics.id, topicId), active ? isNull(topics.archivedAt) : undefined)).limit(1);
  if (!row) throw new ApiError(422, 'TOPIC_NOT_FOUND', `Topic ${topicId} was not found${active ? ' or is archived' : ''}.`, 'topicId');
  return row;
}
/** Each contact's recorded choice about one topic known in advance, beside it as `topic_choice` (at most one row: the
 *  table's key), for a whole audience read by one join; nothing without a topic. Read it with topicChoiceReaches. */
export const topicChoiceJoin = (topic: TopicRule | null | undefined, workspace: SQL, contact: SQL) => topic
  ? sql`LEFT JOIN audience_contact_topics topic_choice ON topic_choice.workspace_id = ${workspace} AND topic_choice.topic_id = ${topic.id} AND topic_choice.contact_id = ${contact}` : sql``;
/** Whether the topic's sends reach a contact, as far as the topic goes: its choice, or the topic's default without one. */
export const topicChoiceReaches = (topic: TopicRule) => sql`coalesce(topic_choice.subscribed, ${topic.subscribedByDefault})`;
/** The same for a topic each row names (`topic`, an ID or NULL for none): accept and dispatch, a few rows at a time, each
 *  read by key. Archived topics count; an unknown one reaches nobody. */
export const topicAllows = (workspace: SQL, contact: SQL, topic: SQL) => sql`(${topic} IS NULL OR coalesce(
  (SELECT ct.subscribed FROM audience_contact_topics ct WHERE ct.workspace_id = ${workspace} AND ct.topic_id = ${topic} AND ct.contact_id = ${contact}),
  (SELECT t.subscribed_by_default FROM audience_topics t WHERE t.workspace_id = ${workspace} AND t.id = ${topic}), false))`;
/** The topics a send names (`ids`, distinct): TOPIC_NOT_FOUND, at `field(i)` of the first, unless the workspace has each
 *  and none is archived. One read per request, never per recipient. */
export async function assertTopics(db: DbExecutor, workspaceId: string, ids: (string | undefined)[], field: (index: number) => string) {
  const named = [...new Set(ids.filter((id): id is string => !!id))];
  if (!named.length) return;
  const { rows } = await db.execute<{ id: string }>(sql`SELECT id FROM audience_topics WHERE workspace_id = ${workspaceId} AND id = ANY(${sql.param(named)}::text[]) AND archived_at IS NULL`);
  const found = new Set(rows.map(row => row.id)), index = ids.findIndex(id => id && !found.has(id));
  if (index >= 0) throw new ApiError(422, 'TOPIC_NOT_FOUND', `Topic ${ids[index]} was not found or is archived.`, field(index));
}

/**
 * Records choices about topics for a contact its caller holds FOR UPDATE: each choice is stored, and each one that
 * changes whether the topic reaches the contact gets a consent record with its topic and a contact.subscription_changed
 * event with topicId. An unknown or archived topic is refused (TOPIC_NOT_FOUND). `resubscribe`: whether turning back on
 * a topic the contact opted out of is allowed (RESUBSCRIBE_CONFIRMATION_REQUIRED otherwise). `archived`: an archived topic
 * is accepted too (a recipient's unsubscribe from mail sent before it was archived). Returns the topics it changed.
 */
export async function recordTopicChoices(tx: DbExecutor, workspaceId: string, contact: { id: string; email: string }, choices: { topicId: string; subscribed: boolean }[],
  decision: { source: string; policyVersion?: string; evidence?: string; occurredAt: string; actorKeyId: string | null }, resubscribe: boolean, archived = false): Promise<string[]> {
  const ids = choices.map(choice => choice.topicId);
  const { rows: current } = await tx.execute<{ id: string; subscribed: boolean; chosen: boolean | null }>(sql`
    SELECT t.id, coalesce(c.subscribed, t.subscribed_by_default) AS subscribed, c.subscribed AS chosen
    FROM audience_topics t LEFT JOIN audience_contact_topics c ON c.workspace_id = t.workspace_id AND c.contact_id = ${contact.id} AND c.topic_id = t.id
    WHERE t.workspace_id = ${workspaceId} AND t.id = ANY(${sql.param(ids)}::text[]) ${archived ? sql`` : sql`AND t.archived_at IS NULL`} ORDER BY t.id FOR SHARE OF t`);
  const known = new Map(current.map(row => [row.id, row]));
  const missing = ids.find(id => !known.has(id));
  if (missing) throw new ApiError(422, 'TOPIC_NOT_FOUND', `Topic ${missing} was not found.`, 'topicId');
  if (!resubscribe && choices.some(choice => choice.subscribed && known.get(choice.topicId)!.chosen === false))
    throw new ApiError(409, 'RESUBSCRIBE_CONFIRMATION_REQUIRED', 'The contact opted out of this topic before: confirm they asked for it again (confirmResubscribe).', 'confirmResubscribe');
  const at = new Date().toISOString();
  await tx.execute(sql`INSERT INTO audience_contact_topics (workspace_id, contact_id, topic_id, subscribed, updated_at)
    SELECT ${workspaceId}, ${contact.id}, c."topicId", c.subscribed, ${at} FROM jsonb_to_recordset(${JSON.stringify(choices)}::jsonb) c("topicId" text, subscribed boolean)
    ON CONFLICT (workspace_id, contact_id, topic_id) DO UPDATE SET subscribed = excluded.subscribed, updated_at = excluded.updated_at`);
  const changed = choices.filter(choice => known.get(choice.topicId)!.subscribed !== choice.subscribed);
  if (changed.length) {
    const auditRows = changed.map(choice => ({
      id: rowId('cns'),
      topicId: choice.topicId,
      status: choice.subscribed ? 'subscribed' as const : 'unsubscribed' as const,
    }));
    const events = auditRows.map(row => ({
      id: row.id,
      type: 'contact.subscription_changed' as const,
      createdAt: at,
      workspaceId,
      region: null,
      data: { contactId: contact.id, status: row.status, source: decision.source, topicId: row.topicId },
    }));
    const jobRows: { id: string; type: string; payload: Record<string, unknown> }[] = [];
    for (let i = 0; i < events.length; i += 100) {
      const slice = events.slice(i, i + 100);
      jobRows.push(slice.length === 1
        ? { id: rowId('job'), type: 'operation.publish', payload: { event: slice[0]! } }
        : { id: rowId('job'), type: 'operation.publishBatch', payload: { events: slice } });
    }
    await tx.execute(sql`WITH audited AS (
      INSERT INTO audience_consent_audit (id, workspace_id, contact_id, email, status, source, policy_version, evidence, actor_key_id, topic_id, occurred_at)
      SELECT r.id, ${workspaceId}, ${contact.id}, ${contact.email}, r.status, ${decision.source}, ${decision.policyVersion ?? null}, ${decision.evidence ?? null}, ${decision.actorKeyId}, r."topicId", ${decision.occurredAt}::timestamptz
      FROM jsonb_to_recordset(${JSON.stringify(auditRows)}::jsonb) AS r(id text, "topicId" text, status text)
    ) INSERT INTO jobs (id, workspace_id, type, payload)
      SELECT j.id, ${workspaceId}, j.type, j.payload
      FROM jsonb_to_recordset(${JSON.stringify(jobRows)}::jsonb) AS j(id text, type text, payload jsonb)`);
    noteEnqueued(jobRows.length);
  }
  return changed.map(choice => choice.topicId);
}

/** The choices recorded about each of `ids`, by side, in one statement of at most TOPIC_COUNTS_MS (each topic's choices are
 *  its key prefix); null when that runs out, so the topic list never waits on a large workspace's counts. */
const TOPIC_COUNTS_MS = 1000;
async function topicCounts(db: DbExecutor, workspaceId: string, ids: string[]): Promise<Map<string, { optedIn: number; optedOut: number }> | null> {
  if (!ids.length) return new Map();
  return (db as Database).transaction(async tx => {
    await tx.execute(sql.raw(`SET LOCAL statement_timeout = '${TOPIC_COUNTS_MS}ms'`));
    const { rows } = await tx.execute<{ id: string; opted_in: number; opted_out: number }>(sql`SELECT topic_id AS id, count(*) FILTER (WHERE subscribed)::int AS opted_in, count(*) FILTER (WHERE NOT subscribed)::int AS opted_out
      FROM audience_contact_topics WHERE workspace_id = ${workspaceId} AND topic_id = ANY(${sql.param(ids)}::text[]) GROUP BY topic_id`);
    return new Map(rows.map(row => [row.id, { optedIn: row.opted_in, optedOut: row.opted_out }]));
  }).catch(error => { if (statementTimedOut(error)) return null; throw error; });
}

export function registerTopics(app: App) {
  const tags = ['Audience'];
  app.openapi(createRoute({ method: 'get', path: '/v1/topics', operationId: 'listTopics', tags, security, description: 'The workspace\u2019s topics, oldest first: the kinds of marketing mail it sends. A marketing send or campaign may name one, and its one-click unsubscribe then opts the person out of that topic only. A contact\u2019s choices are on getContact (topics) and set with updateContactConsent (topicId).', request: { query: TopicQuery }, responses: { 200: response(page(Topic)), ...errors } }), async c => {
    const a = actor(c), query = c.req.valid('query');
    const rows = await c.env.db.select().from(topics).where(and(eq(topics.workspaceId, a.workspaceId), query.archived === 'true' ? isNotNull(topics.archivedAt) : isNull(topics.archivedAt), query.cursor ? gt(topics.id, query.cursor) : undefined)).orderBy(asc(topics.id)).limit(query.limit + 1);
    const listed = rows.slice(0, query.limit), counted = query.counts === 'true' ? await topicCounts(c.env.db, a.workspaceId, listed.map(row => row.id)) : undefined;
    return c.json({ data: listed.map(row => ({ ...topicView(row), ...counted === undefined ? {} : { counts: counted ? counted.get(row.id) ?? { optedIn: 0, optedOut: 0 } : null } })), nextCursor: rows.length > query.limit ? rows[query.limit - 1]!.id : null }, 200);
  });
  app.openapi(createRoute({ method: 'post', path: '/v1/topics', operationId: 'createTopic', tags, security, description: `Make a topic, a kind of marketing mail recipients can opt out of on its own (up to ${TOPICS_MAX} that aren\u2019t archived). Recipients see its name and description on the preference page. subscribedByDefault is fixed once made.`, request: { body: json(TopicInput) }, responses: { 201: response(Topic), ...errors } }), async c => {
    const a = actor(c, 'manage'), input = c.req.valid('json'), now = new Date().toISOString();
    const [row] = (await named(c.env.db.execute<{ id: string }>(sql`INSERT INTO audience_topics (id, workspace_id, name, description, subscribed_by_default, created_at, updated_at)
      SELECT ${rowId('top')}, ${a.workspaceId}, ${input.name}, ${input.description}, ${input.subscribedByDefault}, ${now}, ${now} WHERE ${activeCount(a.workspaceId)} < ${TOPICS_MAX} RETURNING id`))).rows;
    if (!row) throw limitReached();
    const [created] = await c.env.db.select().from(topics).where(and(eq(topics.workspaceId, a.workspaceId), eq(topics.id, row.id)));
    return c.json(topicView(created!), 201);
  });
  app.openapi(createRoute({ method: 'patch', path: '/v1/topics/{id}', operationId: 'updateTopic', tags, security, description: 'Rename a topic, change its description, or archive it (archived) or bring it back. Who gets it by default is fixed when it is made.', request: { params: IdParams, body: json(TopicPatch) }, responses: { 200: response(Topic), ...errors } }), async c => {
    const a = actor(c, 'manage'), { archived, ...input } = c.req.valid('json'), now = new Date().toISOString(), id = c.req.valid('param').id;
    const [found] = await c.env.db.select().from(topics).where(and(eq(topics.workspaceId, a.workspaceId), eq(topics.id, id)));
    if (!found) notFound('Topic');
    const restoring = archived === false && found.archivedAt !== null;
    const [row] = await named(c.env.db.update(topics).set({ ...input, ...archived === undefined ? {} : { archivedAt: archived ? found.archivedAt ?? now : null }, updatedAt: now })
      .where(and(eq(topics.workspaceId, a.workspaceId), eq(topics.id, id), restoring ? sql`${activeCount(a.workspaceId)} < ${TOPICS_MAX}` : undefined)).returning());
    if (!row) throw limitReached();
    return c.json(topicView(row), 200);
  });
}
