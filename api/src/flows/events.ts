import { createRoute } from '@hono/zod-openapi';
import { and, eq, sql } from 'drizzle-orm';
import type { App, DbExecutor } from '../core/types.js';
import { actor } from '../core/access.js';
import { ApiError, databaseCodeOf, errors } from '../core/errors.js';
import { chargeBudget, isoTime, json, response, rowId, security } from '../core/http.js';
import { idempotencyKey } from '../core/idempotency.js';
import { utf8Bytes } from '../core/read-bounds.js';
import { contacts } from '../db/audience.js';
import { propertiesByteLength } from '../audience/schemas.js';
import { productName } from '../brand.js';
import { FLOW_INPUT_LIMITS, FLOW_RESERVED_EVENT_PREFIX } from './limits.js';
import { byExternalId, inputReceipt, withReceipt, type Contact } from './inputs.js';
import { TrackIdempotencyHeaders, TrackInput, TrackReceipt } from './schemas.js';
import { enrollContact } from './enroll.js';

const DAY_MS = 86_400_000, PAST_MS = 7 * DAY_MS, AHEAD_MS = 5 * 60_000;
const notIdentified = () => new ApiError(422, 'CONTACT_NOT_IDENTIFIED', 'No contact has this address or external ID. Create the contact first, for example with identifyContact.', 'contact');
/** An event as it was stored. */
export type AppEvent = { id: string; name: string; occurredAt: string; receivedAt: string; properties: Record<string, string | number | boolean | null> };

/**
 * What a new event starts: the flows it enrolls the contact in, and the ones it could have but did not, with why. Runs in
 * the event's transaction after the event is stored, the contact held FOR SHARE, so a refusal later in the request undoes
 * it with the event (enroll.ts).
 */
export async function enrollFromEvent(tx: DbExecutor, workspaceId: string, contact: Contact, event: AppEvent): Promise<Pick<TrackReceipt, 'enrollments' | 'skipped'>> {
  return enrollContact(tx, workspaceId, contact, event);
}

/** The contact an event names, held FOR SHARE until the event is stored: a deletion waits for it, then erases the event. */
async function eventContact(tx: DbExecutor, workspaceId: string, who: TrackInput['contact']): Promise<Contact> {
  if ('externalId' in who) {
    const contact = await byExternalId(tx, workspaceId, who.externalId, 'share', notIdentified, 'contact');
    if (contact.deletedAt) throw notIdentified();
    return contact;
  }
  const [contact] = await tx.select().from(contacts).where(and(eq(contacts.workspaceId, workspaceId), eq(contacts.email, who.email))).for('share');
  if (!contact || contact.deletedAt) throw notIdentified();
  return contact;
}

// The table's own bound on properties (migration 600), for an event the size check above did not foresee.
const eventSizeViolation = (err: unknown) => databaseCodeOf(err) === '23514' && [err, (err as { cause?: unknown })?.cause].some(e => /flow_events_properties_size/.test(String((e as { constraint?: unknown } | null)?.constraint ?? '')));
const tooLarge = () => new ApiError(413, 'EVENT_TOO_LARGE', `An event is at most ${FLOW_INPUT_LIMITS.eventBytes / 1024} KiB of JSON.`);

export function registerAppEvents(app: App) {
  // Who may record an event is decided before its body is read as JSON and validated (app.ts bounds the raw bytes first).
  app.use('/v1/app-events', async (c, next) => { if (c.req.method === 'POST') actor(c, 'editContent'); await next(); });
  app.openapi(createRoute({ method: 'post', path: '/v1/app-events', operationId: 'trackAppEvent', tags: ['Flows'], security, summary: 'Record an app event',
    description: `Tell ${productName} that something happened to one of your app's users (user.signed_up, order.paid), so the flows it starts can run. The contact must already exist. Recorded exactly once per Idempotency-Key, kept ${FLOW_INPUT_LIMITS.retentionDays} days, and never changes the contact. ${FLOW_INPUT_LIMITS.eventsPerMinute} events a minute and ${FLOW_INPUT_LIMITS.eventsPerDay.toLocaleString('en-US')} a UTC day per workspace.`,
    request: { headers: TrackIdempotencyHeaders, body: json(TrackInput) }, responses: { 202: response(TrackReceipt, 'Recorded'), ...errors } }), async c => {
    const identity = actor(c, 'editContent'), input = c.req.valid('json'), key = idempotencyKey(c.req.header('Idempotency-Key'))!;
    // Checks that need no database come first; a refused event writes nothing. Its size is counted as the table stores it:
    // jsonb writes a number such as 1e308 out in full (propertiesByteLength).
    const properties = input.properties ?? {}, wide = propertiesByteLength(properties) - utf8Bytes(JSON.stringify(properties));
    if (utf8Bytes(JSON.stringify(input)) + wide > FLOW_INPUT_LIMITS.eventBytes) throw tooLarge();
    if (FLOW_RESERVED_EVENT_PREFIX.test(input.name)) throw new ApiError(422, 'EVENT_NAME_RESERVED', `Event names starting ${input.name.split('.')[0]}. are ${productName}’s own. Name your event after your app, such as user.signed_up.`, 'name');
    if (!await chargeBudget(c.env, identity.workspaceId, 'flows:events', FLOW_INPUT_LIMITS.eventsPerMinute)) {
      c.header('Retry-After', '60');
      throw new ApiError(429, 'APP_EVENT_RATE_LIMITED', `This workspace allows ${FLOW_INPUT_LIMITS.eventsPerMinute} app events per minute. Retry after the window resets.`, undefined, true);
    }
    const receipt = await inputReceipt('track', key, input), w = identity.workspaceId;
    try {
      const { result, replayed } = await c.env.db.transaction(tx => withReceipt(tx, w, receipt, async () => {
        // Checked for a new event only: a retry of one already recorded replays its receipt for as long as the receipt is kept.
        const now = Date.now(), occurred = input.occurredAt === undefined ? undefined : Date.parse(input.occurredAt);
        if (occurred !== undefined && (occurred < now - PAST_MS || occurred > now + AHEAD_MS)) throw new ApiError(422, 'EVENT_TIME_OUT_OF_RANGE', 'occurredAt must be within the last 7 days and at most 5 minutes ahead.', 'occurredAt');
        const contact = await eventContact(tx, w, input.contact);
        // One database instant decides the UTC day that is counted, the reset time and the event's received_at.
        const id = rowId('evt');
        const { rows: [stored] } = await tx.execute<{ occurred_at: string | null; received_at: string | null; reset_at: string }>(sql`WITH at AS (SELECT clock_timestamp() AS t),
          counted AS (INSERT INTO flow_input_usage(workspace_id, day, events) SELECT ${w}, (at.t AT TIME ZONE 'UTC')::date, 1 FROM at
            ON CONFLICT (workspace_id, day) DO UPDATE SET events = flow_input_usage.events + 1 WHERE flow_input_usage.events < ${FLOW_INPUT_LIMITS.eventsPerDay} RETURNING events),
          made AS (INSERT INTO flow_events(workspace_id, id, contact_id, name, occurred_at, received_at, properties)
            SELECT ${w}, ${id}, ${contact.id}, ${input.name}, coalesce(${input.occurredAt ?? null}::timestamptz, at.t), at.t, ${JSON.stringify(properties)}::jsonb FROM at WHERE EXISTS (SELECT FROM counted)
            RETURNING occurred_at, received_at)
          SELECT (SELECT occurred_at::text FROM made) AS occurred_at, (SELECT received_at::text FROM made) AS received_at,
            ((((at.t AT TIME ZONE 'UTC')::date + 1)::timestamp) AT TIME ZONE 'UTC')::text AS reset_at FROM at`);
        if (!stored?.received_at) throw new ApiError(429, 'APP_EVENT_DAILY_LIMIT', `This workspace has recorded ${FLOW_INPUT_LIMITS.eventsPerDay.toLocaleString('en-US')} app events today (UTC). More are accepted from midnight UTC.`, undefined, true, isoTime(stored!.reset_at)!);
        const event: AppEvent = { id, name: input.name, occurredAt: isoTime(stored.occurred_at)!, receivedAt: isoTime(stored.received_at)!, properties };
        const started = await enrollFromEvent(tx, w, contact, event);
        return { result: { eventId: id, receivedAt: event.receivedAt, ...started } satisfies TrackReceipt, contactId: contact.id };
      }));
      if (replayed) c.header('Idempotent-Replayed', 'true');
      // An enrollment armed its workspace's tick with a raw job row, which the request's own wake does not see.
      else if (result.enrollments.length) identity.wakeJobs = Math.max(identity.wakeJobs ?? 0, 1);
      return c.json(result, 202);
    } catch (err) {
      if (eventSizeViolation(err)) throw tooLarge();
      throw err;
    }
  });
}
