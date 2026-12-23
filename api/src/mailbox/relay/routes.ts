// Reply through forwards: the switch on a forward and its setup test (getEndpointReplyForwarding,
// setEndpointReplyForwarding). Turning it on sends the forward's recipient one test email; the switch goes on when
// their reply to it arrives and passes the sender check (replies.ts completeTest), which proves, in their own mail
// app, that a reply reaches Nightmail and can be told to be theirs. Only for a workspace an operator turned reply
// forwarding on for: everywhere else these answer 404 REPLY_FORWARDING_UNAVAILABLE, which says so.
import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { ApiError, errors, wrapModuleLoad } from '../../core/errors.js';
import { receivingAdmin } from '../../core/access.js';
import { isoTime, json, response, security } from '../../core/http.js';
import type { App, Ctx, DbExecutor } from '../../core/types.js';
import { docsUrl, productName } from '../../brand.js';
import { decrypt } from '../../webhooks/crypto.js';
import { resolveForwardSender, targetBinding } from '../../webhooks/endpoints.js';
import { automatedFromName, prescreenDomainSend, prescreenMailboxSend, screensMailboxSend, sendFromDomain, sendFromMailbox } from '../send.js';
import type { Prescreen } from '../../sending/front-door.js';
import { ADDRESS, lockMailboxLane } from '../store.js';
import { loopMark, newCopyId, recipientHash, relayCharge, relayConflict, relayWorkspace, TESTS_PER_HOUR } from './replies.js';

const Name = z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/).describe('The forward endpoint’s name.');
export const ReplyForwarding = z.object({
  status: z.enum(['off', 'testing', 'on']).describe('off: replies go straight from the recipient’s own address, as forwards always worked. testing: a test email was sent and the switch turns on when the recipient’s reply to it arrives. on: forwarded mail comes from the address it was sent to, and the recipient’s Reply or Reply all goes out from that address.'),
  address: z.string().nullable().describe('The address the test email was sent from. null when off.'),
  recipient: z.string().describe('The forward’s recipient: the test email goes to it, and the reply must come from it.'),
  testSentAt: z.string().nullable().describe('When the last test email was sent.'),
  failure: z.object({ code: z.string().describe('Stable code: OTHER_ADDRESS, DKIM_MISSING, DKIM_FAILED, DKIM_COVERAGE, DKIM_UNATTRIBUTED, SPF_FALLBACK_REFUSED, FROM_MISMATCH, DUPLICATE_HEADERS, MALFORMED_HEADERS, CONFLICT or FORWARD_OFF.'), message: z.string().describe('What went wrong and what to fix, for people.'), at: z.string() }).nullable()
    .describe('Why the last reply to a test did not turn the switch on. null when none failed.'),
  nextStep: z.string().describe('What to do next, for people and agents.'),
}).openapi('EndpointReplyForwarding');
type Row = { id: string; key: string; type: string; verified: boolean; paused: boolean; declined_at: string | null; encrypted_target: string; request_from: string | null; status: 'off' | 'testing' | 'on'; test_copy: string | null; test_at: string | null;
  failure: { code: string; at: string } | null; test_from: string | null };

/** What to fix, by the reason the reply to a test was refused. */
export function failureMessage(code: string, recipient: string) {
  const domain = recipient.split('@')[1] ?? '';
  if (code === 'OTHER_ADDRESS' || code === 'FROM_MISMATCH') return `The reply came from another address. Reply from ${recipient}. If your mail app sends as the business address, remove it from the app’s “Send mail as” or alias list.`;
  if (code === 'DKIM_MISSING' || code === 'SPF_FALLBACK_REFUSED') return `Mail from ${domain} isn’t signed with DKIM for ${domain}. Turn on DKIM signing for ${domain} with your mail provider, then send the test again.`;
  if (code === 'DKIM_COVERAGE') return `The DKIM signature on mail from ${domain} doesn’t cover the headers that say which email is being answered, so ${productName} can’t tell a real reply from a copied one. Reply forwarding can’t be used with this mail provider yet.`;
  if (code === 'CONFLICT') return 'Another forward for the same address already has replies on. Only one forward per address can.';
  if (code === 'FORWARD_OFF') return 'The forward was stopped or paused before the reply arrived.';
  return `${productName} couldn’t confirm the reply came from ${recipient}. Check that ${domain} publishes DMARC and signs mail with DKIM, then send the test again.`;
}
async function view(c: Ctx, w: string, row: Row): Promise<z.infer<typeof ReplyForwarding>> {
  const recipient = await decrypt(c.env, row.encrypted_target, targetBinding(w, row.id));
  const failure = row.status !== 'on' && row.failure ? { code: row.failure.code, message: failureMessage(row.failure.code, recipient), at: isoTime(row.failure.at)! } : null;
  const nextStep = row.status === 'on' ? `Replies are on. Mail forwarded to ${recipient} comes from the address it was sent to; their Reply or Reply all goes out from that address to everyone on the email. Turn it off with setEndpointReplyForwarding { "enabled": false }.`
    : row.status === 'testing' ? failure ? `${failure.message} Send a new test with setEndpointReplyForwarding { "enabled": true }.`
      : `A test email was sent to ${recipient}. They reply to it with anything, from ${recipient}; the switch turns on when the reply arrives. If they replied and nothing changed, the reply did not reach ${productName}: the business address may be saved as an alias in their mail app, or its domain's mail may still be handled by Microsoft 365 or Google Workspace.`
    : `Off. Turn it on with setEndpointReplyForwarding { "enabled": true }: ${recipient} gets one test email to reply to.`;
  return { status: row.status, address: row.status === 'off' ? null : row.test_from, recipient, testSentAt: isoTime(row.test_at), failure, nextStep };
}
const select = (w: string, name: string) => sql`SELECT h.id,h.key,h.type,h.verified,h.paused,h.declined_at,h.encrypted_target,h.request_from,h.relay_replies_status AS status,h.relay_replies_test_copy AS test_copy,h.relay_replies_test_at AS test_at,
  h.relay_replies_failure AS failure,(SELECT c.business_address FROM mail_forward_copies c WHERE c.workspace_id=h.workspace_id AND c.endpoint_id=h.id AND c.is_setup_test ORDER BY c.created_at DESC LIMIT 1) AS test_from
  FROM mailbox_webhooks h WHERE h.workspace_id=${w} AND h.key=${name}`;
async function find(db: DbExecutor, w: string, name: string) {
  if (!await relayWorkspace(db, w)) throw new ApiError(404, 'REPLY_FORWARDING_UNAVAILABLE', "Reply forwarding isn't turned on for this workspace.");
  const { rows: [row] } = await db.execute<Row>(select(w, name));
  if (!row) throw new ApiError(404, 'NOT_FOUND', `No endpoint named ${name}. List them with listEndpoints.`);
  if (row.type !== 'forward') throw new ApiError(422, 'NOT_A_FORWARD', 'Only a forward endpoint has reply forwarding.');
  return row;
}

/** The address a forward's test is sent from: the first address a route forwards to it that can send, else the forward's resolved sender. */
async function testSender(c: Ctx, tx: DbExecutor, w: string, row: Row) {
  const { rows: [route] } = await tx.execute<{ match: string }>(sql`SELECT r.match FROM mail_routes r WHERE r.workspace_id=${w} AND r.enabled AND position('*' IN r.match)=0 AND jsonb_typeof(r.destinations)='array' AND r.destinations ? ${row.id}
    AND EXISTS(SELECT FROM mailbox_domains d WHERE d.workspace_id=r.workspace_id AND d.status='active' AND lower(coalesce(d.receiving_host,d.name))=split_part(r.match,'@',2)) ORDER BY r.created_at,r.id LIMIT 1`);
  const business = route && ADDRESS.test(route.match) ? route.match : null;
  const chosen = await resolveForwardSender(c.env, tx, w, business ?? '', row.request_from);
  return { box: chosen.box, from: business && chosen.recipientCanSend ? business : chosen.from };
}
/**
 * Sends the test email and marks the forward as testing. A new test replaces the one before: only a reply to the latest
 * counts. It is from a name (automatedFromName), as text and as HTML in the account emails' layout (renderNotice), with
 * nothing to follow: the reply is the step.
 */
async function buildTestMessage(c: Ctx, db: DbExecutor, w: string, row: Row) {
  const recipient = (await decrypt(c.env, row.encrypted_target, targetBinding(w, row.id))).toLowerCase(), { box, from } = await testSender(c, db, w, row), copyId = newCopyId(from);
  const { renderNotice } = await wrapModuleLoad(() => import('../../auth/customer-notices.js'));
  const { subject, text, html } = renderNotice({ subject: `Reply to turn on replies from ${from}`, lines: [
    { text: `Reply to this email with anything, from ${recipient}.`, tone: 'strong' },
    `When your reply arrives, email forwarded to you comes from the address it was sent to, such as ${from}, and your Reply or Reply all goes out from that address to everyone on the email you answer.`,
  ], why: 'If you didn’t ask for this, ignore this email: nothing changes.' }, c.env.config.publicUrl);
  const testMsg = {
    asWorkspace: true, actor: { workspaceId: w, keyId: 'relay-note:' + row.id, permissions: ['send' as const], domains: [] }, scope: { workspaceId: w }, from, fromName: await automatedFromName(db, w, box ?? { address: from, displayName: null }, from),
    to: [recipient], cc: [], bcc: [], replyTo: [], subject, text, html, screen: true,
    inReplyTo: null, references: [copyId], autoSubmitted: 'auto-generated' as const, headers: [await loopMark(c.env, w, 'test:' + copyId), { name: 'X-Auto-Response-Suppress', value: 'All' }], attachments: [],
  };
  return { recipient, box, from, copyId, testMsg };
}
async function startTest(c: Ctx, tx: DbExecutor, w: string, row: Row, prescreen?: Prescreen) {
  if (!row.verified || row.declined_at || row.paused) throw new ApiError(409, 'FORWARD_NOT_CONFIRMED', 'Reply forwarding needs a forward its recipient has allowed and that is not paused.');
  const other = await relayConflict(tx, w, row.id);
  if (other) throw new ApiError(409, 'REPLY_FORWARDING_CONFLICT', `${other.key ?? 'Another forward'} already has replies on for an address this forward is on. Only one forward per address can: turn it off there first.`);
  if (!await relayCharge(tx, w, 'relay-test-hourly:' + row.id, TESTS_PER_HOUR, 'hour')) throw new ApiError(429, 'REPLY_TEST_LIMIT', `At most ${TESTS_PER_HOUR} test emails per forward per hour.`, undefined, true);
  const { recipient, box, from, copyId, testMsg } = await buildTestMessage(c, tx, w, row);
  const sent = box ? await sendFromMailbox(c.env, tx, { ...testMsg, mailbox: box, prescreen }) : await sendFromDomain(c.env, tx, { ...testMsg, prescreen });
  const snapshot = { from, replyTo: [], to: [recipient], cc: [], bccOnly: false, messageId: null, references: [], subject: '' };
  await tx.execute(sql`INSERT INTO mail_forward_copies(copy_id,workspace_id,endpoint_id,email_id,recipient,business_address,snapshot,is_setup_test) VALUES(${copyId},${w},${row.id},${sent.message.sendingEmailId},${recipient},${from},${JSON.stringify(snapshot)}::jsonb,true)`);
  // Only a forward still allowed and not paused: one stopped while the test was being sent keeps what the Stop left, and the test is not sent.
  if (!(await tx.execute(sql`UPDATE mailbox_webhooks SET relay_replies_enabled=false,relay_replies_status='testing',relay_replies_test_copy=${copyId},relay_replies_test_at=now(),relay_replies_failure=NULL,relay_replies_auth_mode=NULL,relay_replies_signer=NULL,
    relay_replies_recipient_hash=${await recipientHash(c.env, w, recipient)},updated_at=now() WHERE workspace_id=${w} AND id=${row.id} AND verified AND declined_at IS NULL AND NOT paused RETURNING 1`)).rowCount)
    throw new ApiError(409, 'FORWARD_NOT_CONFIRMED', 'Reply forwarding needs a forward its recipient has allowed and that is not paused.');
}

export function registerReplyForwarding(app: App) {
  const meta = { security, tags: ['Endpoints'] }, path = '/v1/endpoints/{name}/reply-forwarding', params = z.object({ name: Name });
  const gate = `Available to workspaces ${productName} has turned reply forwarding on for; otherwise 404 REPLY_FORWARDING_UNAVAILABLE. What a relayed reply carries, hides and keeps: ${docsUrl}/receiving#privacy-when-replying-from-a-forwarded-address.`;
  app.openapi(createRoute({ ...meta, method: 'get', path, operationId: 'getEndpointReplyForwarding', summary: 'Read a forward’s reply forwarding',
    description: `Whether a forward’s recipient can answer forwarded mail from their own inbox and have the reply go out from the address the mail was sent to, the state of its setup test and, when a test reply was refused, what to fix. ${gate}`,
    request: { params }, responses: { 200: response(ReplyForwarding), ...errors } }), async c => {
    const w = receivingAdmin(c).workspaceId;
    return c.json(await view(c, w, await find(c.env.db, w, c.req.valid('param').name)), 200);
  });
  app.openapi(createRoute({ ...meta, method: 'put', path, operationId: 'setEndpointReplyForwarding', summary: 'Turn reply forwarding on or off',
    description: `enabled true emails the forward’s recipient one test message and answers status testing; the switch turns on by itself when their reply to it arrives from the recipient’s address and passes the sender check. Sending it again sends a new test (at most ${TESTS_PER_HOUR} an hour); only a reply to the latest counts. Only one forward per address can have replies on (409 REPLY_FORWARDING_CONFLICT). enabled false turns it off at once: forwards go back to coming from the workspace with Reply-To set to the sender. ${gate}`,
    request: { params, body: json(z.object({ enabled: z.boolean() }).strict()) }, responses: { 200: response(ReplyForwarding), ...errors } }), async c => {
    const w = receivingAdmin(c, 'change reply forwarding').workspaceId, name = c.req.valid('param').name, { enabled } = c.req.valid('json');
    const current = await find(c.env.db, w, name);
    let prescreen: Prescreen | undefined;
    if (enabled && current.verified && !current.declined_at && !current.paused && await screensMailboxSend(c.env, true)) {
      try {
        const { box, testMsg } = await buildTestMessage(c, c.env.db, w, current);
        prescreen = box ? await prescreenMailboxSend(c.env, { ...testMsg, mailbox: box }) : await prescreenDomainSend(c.env, testMsg);
      } catch { /* refused inside the transaction, or held unscreened */ }
    }
    await c.env.db.transaction(async tx => {
      // The address lane serializes endpoint writes. The forward's own row is written last, after the test's send, in the
      // order a forward takes its locks (sendForward): holding the row across a send could deadlock with one.
      await lockMailboxLane(tx, w, 'address');
      const { rows: [row] } = await tx.execute<Row>(select(w, name));
      if (!row) throw new ApiError(404, 'NOT_FOUND', `No endpoint named ${name}. List them with listEndpoints.`);
      if (enabled) await startTest(c, tx, w, row, prescreen);
      else await tx.execute(sql`UPDATE mailbox_webhooks SET relay_replies_enabled=false,relay_replies_status='off',relay_replies_test_copy=NULL,relay_replies_failure=NULL,updated_at=now() WHERE workspace_id=${w} AND id=${row.id}`);
    });
    if (enabled) c.get('actor').wakeJobs = 1;
    return c.json(await view(c, w, await find(c.env.db, w, name)), 200);
  });
}