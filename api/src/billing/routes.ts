import { createRoute, z } from '@hono/zod-openapi';
import { sql } from 'drizzle-orm';
import { actor, actorMailAccess, dashboardSession } from '../core/access.js';
import { ApiError, requiredOf, unrestrictedRequired, errors, notFound } from '../core/errors.js';
import { json, response, security } from '../core/http.js';
import type { Actor, App, Ctx, DbExecutor } from '../core/types.js';
import { mutate, operatorActor, operatorRequestHash, type OperatorAudit, type OperatorIdentity } from '../operator/routes.js';
import { operatorContext, recordAudit } from '../auth/audit.js';
import { MicroCentsJson } from './money.js';
import { BILLING_LIMITS, CREDIT, dollars } from './rates.js';
import { readBilling } from './state.js';
import { chargeSavedCardTopUp, createCardSetup, createCheckoutTopUp, getPayment, listPayments, refundTopUp, removePaymentMethod, setAutoRecharge } from './stripe/client.js';
import type { BillingPosition, LedgerKind } from './types.js';
import { productName } from '../brand.js';

// The billing API (hosted only): the balance, usage by meter, the ledger and payments for owners, admins and manage
// credentials, and the money routes. Who may do what:
// - Every billing route refuses domain-restricted keys (403 UNRESTRICTED_KEY_REQUIRED), as /v1/usage does.
// - Reads: any credential with read sees GET /v1/billing, with amounts only for manage (owner and admin sessions,
//   manage keys and grants). The ledger and payments need manage.
// - A top-up link (a Stripe Checkout URL a person opens) needs manage: an agent can ask for one but never pays.
// - Charging the saved card, auto-recharge and the payment method need a signed-in owner or admin in the dashboard.
// Stripe itself is package B (stripe.ts); these handlers only authorize, validate and shape.

const MicroCents = MicroCentsJson;
const FreeAllowance = z.object({ limit: z.number().int(), used: z.number().int().describe('Used this month, settled and unsettled.'), left: z.number().int() });
const Prices = z.object({ emailPerThousand: z.string().describe('USD per 1,000 emails, sent (per recipient) or received (per message).'), decisionPerThousand: z.string().openapi({ deprecated: true, description: 'Deprecated: AI decisions are free, so this is always "0.00".' }), omenPerThousand: z.string().openapi({ deprecated: true, description: 'Deprecated: decisionPerThousand, always "0.00".' }), storagePerGbMonth: z.string().describe('USD per GB-month for received mail older than 90 days, beyond the free GB.'),
  freeEmails: z.number().int().describe('The sent allowance (same as freeSentEmails), kept for older clients. Each direction has its own allowance, counted separately (freeSentEmails, freeReceivedEmails).'),
  freeSentEmails: z.number().int().describe('Sent emails (each recipient) free each calendar month (UTC).'),
  freeReceivedEmails: z.number().int().describe('Received messages free each calendar month (UTC), separate from the sent allowance.'),
  freeStorageBytes: z.number().int(), topUpMinCents: z.number().int(), currency: z.literal('USD') });
export const BillingSummarySchema = z.object({
  enforcement: z.enum(['off', 'shadow', 'enforce']).describe('off: nothing is metered for billing. shadow: usage is recorded and priced but nothing is charged. enforce: usage is taken from the balance hourly.'),
  mode: z.enum(['prepaid', 'exempt']).describe('prepaid: usage is taken from the balance. exempt: the workspace is free (see freePlan).'),
  state: z.object({
    sending: z.enum(['ok', 'low', 'paused']).describe('paused: sends get 402 BALANCE_EXHAUSTED until credit is added.'),
    receiving: z.enum(['ok', 'grace', 'held']).describe('grace: the balance is below $0 and received mail is still accepted until grace.receiveHoldAt; held: new received mail is stored but not delivered until a top-up. While the installation doesn’t hold received mail, receiving stays ok.'),
    autoRecharge: z.enum(['off', 'on', 'pending', 'failed', 'capped']),
  }),
  balance: z.object({ paid: MicroCents, promo: MicroCents.describe('Promotional credit: spent first, never refunded.'), unsettled: MicroCents.describe('Usage not yet taken from the balance (settled hourly).'), available: MicroCents.describe('paid + promo − unsettled.') })
    .nullable().describe('Null unless the caller is an owner or admin session, or a manage key or grant.'),
  free: z.object({ month: z.string().regex(/^\d{4}-\d{2}$/),
    emails: FreeAllowance.describe('The sent allowance (same as sent), kept for older clients. Each direction has its own allowance: see sent and received.'),
    sent: FreeAllowance.describe('Free sent emails this month, each recipient counting once. Sends beyond it are charged even while received mail is still free.'),
    received: FreeAllowance.nullable().describe('Free received messages this month, separate from the sent allowance. Null unless the credential may read every received message (owners, admins and manage credentials), as in GET /v1/usage.'),
    storage: z.object({ limitBytes: z.number().int(), agedBytes: z.string().describe('Bytes of received mail older than 90 days.') }) }),
  monthToDate: z.object({ cost: MicroCents.describe('This month’s usage cost after the free allowance, settled and unsettled, charged or not.') }).nullable(),
  grace: z.object({ unpaidSince: z.string().nullable(), receiveHoldAt: z.string().nullable().describe('When new received mail starts being held; null when nothing is owed or the installation doesn’t hold received mail.'), writeOffAt: z.string().nullable() }),
  autoRecharge: z.object({ enabled: z.boolean(), thresholdCents: z.number().int(), amountCents: z.number().int(), monthlyCapCents: z.number().int(), monthTotalCents: z.number().int(),
    disabledReason: z.string().nullable().describe(`Why ${productName} turned auto-recharge off (a card decline code, dispute or a removed card).`), pending: z.boolean() }).nullable(),
  paymentMethod: z.object({ brand: z.string(), last4: z.string(), expMonth: z.number().int(), expYear: z.number().int() }).nullable(),
  prices: Prices,
  topUpUrl: z.string().describe('Where a person adds credit.'),
  freePlan: z.object({ until: z.string().nullable().describe('When the free plan ends; null: no end date.') }).nullable()
    .describe('Set when Anomaly made this workspace free (mode exempt): nothing is charged and sending never pauses for the balance. Usage is still measured, and monthToDate shows what it would cost.'),
}).openapi('BillingSummary');
const LedgerEntry = z.object({
  id: z.string(), at: z.string(), kind: z.enum(['topup', 'usage', 'grant', 'refund_hold', 'refund_release', 'dispute', 'dispute_reversal', 'write_off', 'adjustment', 'expire']),
  amount: MicroCents.describe('paid + promo; negative takes from the balance.'), paid: MicroCents, promo: MicroCents, balanceAfter: MicroCents.describe('Paid and promotional balance after this entry.'),
  description: z.string(), detail: z.record(z.string(), z.unknown()), paymentId: z.string().nullable(), invoiceUrl: z.string().nullable(),
  expiresAt: z.string().nullable().describe('For a top-up: when its remaining credit expires, 12 months after purchase. Unused credit is not refundable.'),
}).openapi('BillingLedgerEntry');
const Payment = z.object({
  id: z.string(), at: z.string(), kind: z.enum(['checkout', 'saved_card', 'recharge', 'setup']), status: z.enum(['created', 'pending', 'requires_action', 'succeeded', 'failed', 'canceled', 'expired']),
  amountCents: z.number().int().describe('Credit bought, excluding tax.'), taxCents: z.number().int().nullable(), totalCents: z.number().int().nullable(),
  card: z.object({ brand: z.string(), last4: z.string() }).nullable(), invoiceUrl: z.string().nullable(), invoicePdf: z.string().nullable(), receiptUrl: z.string().nullable(),
  failure: z.object({ code: z.string(), message: z.string() }).nullable(),
}).openapi('BillingPayment');
const UsagePoint = z.object({ start: z.string().describe('Start of the period, UTC.'), meter: z.enum(['send', 'receive', 'omen', 'storage', 'byo_send', 'byo_receive']),
  quantity: z.string().describe('send: recipients; receive: messages; omen: emails checked by AI decisions, which are free (the meter keeps its name from before the rename); storage: billable byte-days beyond the free GB; byo_*: reported only, $0.') }).openapi('BillingUsagePoint');
const TopUpAmount = z.number().int().min(CREDIT.minTopUpCents).max(CREDIT.maxTopUpCents).describe(`Whole US cents, ${dollars(CREDIT.minTopUpCents)} to ${dollars(CREDIT.maxTopUpCents)}, excluding tax.`);
const Cursor = z.string().regex(/^\d{1,19}$/).optional();

/** Hosted only, and workspace-wide: a key restricted to domains never reads or moves money. */
function billingActor(c: Ctx, permission: 'read' | 'manage') {
  if (!c.env.config.multiTenant) notFound('Endpoint');
  const a = actor(c, permission);
  if (a.domains.length) throw unrestrictedRequired(a, 'Billing needs', requiredOf(c, permission));
  return a;
}
const seesMoney = (a: Actor) => a.permissions.includes('manage');
/** Who started a payment, for billing_payment_attempts.created_by. */
const createdBy = (a: Actor) => a.credential === 'dashboard' && a.keyId.startsWith('user_') ? `user:${a.keyId.slice(5)}` : `key:${a.keyId}`;
/** A signed-in owner or admin of a Hosted workspace. Keys, grants and agent tokens get 403 DASHBOARD_AUTH_REQUIRED. */
function moneySession(c: Ctx) {
  const session = dashboardSession(c, true);
  return { ...session, actor: `user:${session.userId}` };
}
/** The summary plus, for a free workspace, when its free plan ends (one more statement, only then). */
async function summary(c: Ctx, workspaceId: string, view: { amounts: boolean; received: boolean }) {
  const b = await readBilling(c.env.db, workspaceId, { ...view, publicUrl: c.env.config.publicUrl.replace(/\/$/, '') });
  if (b.mode !== 'exempt') return { ...b, freePlan: null };
  const { rows: [row] } = await c.env.db.execute<{ until: string | null }>(sql`SELECT to_char((billing_free_state(${workspaceId})->>'until')::timestamptz AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS until`);
  return { ...b, freePlan: { until: row?.until ?? null } };
}

// ---------- ledger wording ----------
const count = (n: unknown) => Number(n ?? 0).toLocaleString('en-US');
type MeterDetail = { quantity?: number | string };
const when = (at: Date, day: boolean) => at.toLocaleString('en-US', { ...(day ? { month: 'short', day: 'numeric' } : {}), hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC' });
/** " Nov 12, 13:00–15:00 UTC" for the closed hours a settlement covered (billing_settle's detail.from/to). */
function period(from: unknown, to: unknown) {
  const a = typeof from === 'string' ? new Date(from) : null, b = typeof to === 'string' ? new Date(to) : null;
  if (!a || !b || Number.isNaN(a.getTime()) || Number.isNaN(b.getTime())) return '';
  return a.toISOString().slice(0, 10) === new Date(b.getTime() - 1).toISOString().slice(0, 10) ? ` ${when(a, true)}–${when(b, false)} UTC` : ` ${when(a, true)} – ${when(b, true)} UTC`;
}
/** A ledger row in plain words. Operator notes (reason, ticket) stay internal. */
function describe(kind: LedgerKind, detail: Record<string, unknown>) {
  switch (kind) {
    case 'usage': {
      // A month settled at an earlier rate version, posted again at the version that replaced it: the larger free
      // allowance (migrations 367 and 476), or free AI decisions (380).
      const repriced = detail.repriced as { freeSent?: unknown; freeReceived?: unknown; decisionUc?: unknown } | undefined;
      if (repriced && typeof repriced === 'object') return 'decisionUc' in repriced ? `Usage ${detail.usageMonth}: AI decisions refunded, as AI rules are free`
        : `Usage ${detail.usageMonth}: repriced at ${count(repriced.freeSent)} sent and ${count(repriced.freeReceived)} received free`;
      const meters = (typeof detail.meters === 'object' && detail.meters ? detail.meters : detail) as Record<string, MeterDetail | undefined>;
      const q = (m: string) => Number(meters[m]?.quantity ?? 0);
      const parts = [q('send') + q('receive') ? `${count(q('send') + q('receive'))} emails` : '', q('omen') ? `${count(q('omen'))} AI decisions` : '', q('storage') ? 'stored mail' : '',
        q('byo_send') + q('byo_receive') ? `${count(q('byo_send') + q('byo_receive'))} emails on your AWS` : ''].filter(Boolean);
      return `Usage${period(detail.from, detail.to)}: ${parts.join(', ') || 'none'}${detail.charged === false ? ' (not charged)' : ''}`;
    }
    case 'topup': return detail.recharge === true ? 'Auto-recharge' : 'Credit added';
    case 'grant': return `Promotional credit from ${productName}`;
    case 'adjustment': return `Adjustment by ${productName}`;
    case 'refund_hold': return 'Refund';
    case 'refund_release': return 'Refund canceled: credit restored';
    case 'dispute': return 'Card payment disputed';
    case 'dispute_reversal': return 'Dispute closed in your favor: credit restored';
    case 'write_off': return 'Unpaid balance written off';
    case 'expire': return 'Credit expired, 12 months after purchase';
  }
}
const INTERNAL = new Set(['reason', 'ticketRef', 'operator', 'operatorId', 'note']);
export const publicDetail = (detail: Record<string, unknown>) => Object.fromEntries(Object.entries(detail ?? {}).filter(([key]) => !INTERNAL.has(key)));

type LedgerRow = { id: string; at: string; kind: LedgerKind; payment_id: string | null; invoice_url: string | null; expires_at: string | null; paid_uc: string; promo_uc: string; balance_after_uc: string; promo_after_uc: string; detail: Record<string, unknown> };
/** One page of the ledger, newest first, with each top-up's or refund's payment and its invoice link (one statement). */
async function ledgerPage(db: DbExecutor, workspaceId: string, cursor: string | undefined, limit: number) {
  const { rows } = await db.execute<LedgerRow>(sql`SELECT l.id::text,to_char(l.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS at,l.kind,x.payment_id,p.invoice_url,
      l.paid_uc::text,l.promo_uc::text,l.balance_after_uc::text,l.promo_after_uc::text,l.detail,
      to_char(c.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS expires_at
    FROM (SELECT * FROM billing_ledger WHERE workspace_id=${workspaceId} ${cursor ? sql`AND id<${cursor}::bigint` : sql``} ORDER BY id DESC LIMIT ${limit + 1}) l
    CROSS JOIN LATERAL (SELECT CASE WHEN l.source_id LIKE 'attempt:%' THEN substr(l.source_id,9) ELSE l.detail->>'attemptId' END AS payment_id) x
    LEFT JOIN billing_payment_attempts p ON p.workspace_id=l.workspace_id AND p.id=x.payment_id
    LEFT JOIN billing_credit_lots c ON l.kind='topup' AND c.workspace_id=l.workspace_id AND c.source_id=l.source_id
    ORDER BY l.id DESC`);
  const page = rows.slice(0, limit);
  return { rows: page, nextCursor: rows.length > limit ? page.at(-1)!.id : null };
}

export function registerBilling(app: App) {
  app.openapi(createRoute({ method: 'get', path: '/v1/billing', operationId: 'getBilling', tags: ['Billing'], security, summary: 'Read the balance and billing state',
    description: 'Hosted only. The prepaid balance, this month’s free allowances (sent and received, counted separately) and cost, whether sending or receiving is paused for an empty balance, auto-recharge and the saved card, and the prices. Amounts are null unless the caller is an owner or admin session, or a manage key or grant. Keys restricted to domains get 403.',
    responses: { 200: response(BillingSummarySchema), ...errors } }), async c => {
    const a = billingActor(c, 'read');
    return c.json(await summary(c, a.workspaceId, { amounts: seesMoney(a), received: actorMailAccess(a)?.admin === true }), 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/billing/usage', operationId: 'getBillingUsage', tags: ['Billing'], security, summary: 'Metered usage by day, hour or month',
    description: 'Hosted only. Metered quantities per meter and period, UTC: the counts billing prices (sent recipients, received messages, stored bytes) and the emails AI decisions checked, which are free. Received mail and AI decisions are listed only for credentials that may read every received message (owners, admins and manage credentials). At most 400 days, or 31 days by the hour.',
    request: { query: z.object({ from: z.iso.date().optional().describe('First day, UTC (default: the first of this month).'), to: z.iso.date().optional().describe('Last day, inclusive (default: today).'),
      granularity: z.enum(['hour', 'day', 'month']).default('day'), meter: z.enum(['send', 'receive', 'omen', 'decision', 'storage', 'byo_send', 'byo_receive']).optional().describe('decision is the omen meter: AI decisions.') }) },
    responses: { 200: response(z.object({ data: z.array(UsagePoint) })), ...errors } }), async c => {
    const a = billingActor(c, 'read'), { meter: asked, ...q } = c.req.valid('query'), meter = asked === 'decision' ? 'omen' : asked, today = new Date().toISOString().slice(0, 10);
    const from = q.from ?? `${today.slice(0, 7)}-01`, to = q.to ?? today, days = (Date.parse(to) - Date.parse(from)) / 86_400_000;
    if (days < 0) throw new ApiError(422, 'VALIDATION_FAILED', 'from must be on or before to.', 'from');
    if (days >= (q.granularity === 'hour' ? 31 : 400)) throw new ApiError(422, 'VALIDATION_FAILED', q.granularity === 'hour' ? 'By the hour, ask for at most 31 days.' : 'Ask for at most 400 days.', 'from');
    // Received volume (and the AI decisions it triggers) belongs to whoever may list every received message, the same rule
    // as GET /v1/usage: anyone else could poll it around a probe to learn which addresses take mail.
    const hidden = actorMailAccess(a)?.admin === true ? [] : ['receive', 'byo_receive', 'omen'];
    if (meter && hidden.includes(meter)) return c.json({ data: [] }, 200);
    const unit = q.granularity;
    const { rows } = await c.env.db.execute<z.infer<typeof UsagePoint>>(sql`SELECT to_char(date_trunc(${unit},hour,'UTC') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS start,meter,sum(quantity)::text AS quantity
      FROM billing_usage_hourly WHERE workspace_id=${a.workspaceId} AND hour>=(${from}::date)::timestamp AT TIME ZONE 'UTC' AND hour<(${to}::date+1)::timestamp AT TIME ZONE 'UTC'
        ${meter ? sql`AND meter=${meter}` : sql``} ${hidden.length ? sql`AND meter NOT IN ('receive','byo_receive','omen')` : sql``}
      GROUP BY 1,2 HAVING sum(quantity)<>0 ORDER BY 1,2`);
    return c.json({ data: rows }, 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/billing/ledger', operationId: 'listBillingLedger', tags: ['Billing'], security, summary: 'Balance history',
    description: 'Hosted only; owners, admins and manage credentials. Every change to the balance, newest first: top-ups, hourly usage, promotional credit, refunds and adjustments, with the balance after each.',
    request: { query: z.object({ cursor: Cursor.describe('nextCursor from the previous page.'), limit: z.coerce.number().int().min(1).max(100).default(50) }) },
    responses: { 200: response(z.object({ data: z.array(LedgerEntry), nextCursor: z.string().nullable() })), ...errors } }), async c => {
    const a = billingActor(c, 'manage'), q = c.req.valid('query');
    const page = await ledgerPage(c.env.db, a.workspaceId, q.cursor, q.limit);
    return c.json({ data: page.rows.map(row => {
      const paid = BigInt(row.paid_uc), promo = BigInt(row.promo_uc);
      return { id: row.id, at: row.at, kind: row.kind, amount: (paid + promo).toString(), paid: row.paid_uc, promo: row.promo_uc, balanceAfter: (BigInt(row.balance_after_uc) + BigInt(row.promo_after_uc)).toString(),
        description: describe(row.kind, row.detail ?? {}), detail: publicDetail(row.detail), paymentId: row.payment_id, invoiceUrl: row.invoice_url, expiresAt: row.expires_at };
    }), nextCursor: page.nextCursor }, 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/billing/payments', operationId: 'listBillingPayments', tags: ['Billing'], security, summary: 'Payments and their invoices',
    description: 'Hosted only; owners, admins and manage credentials. Card payments for credit, newest first, with status, tax and invoice and receipt links.',
    request: { query: z.object({ cursor: z.string().max(200).optional().describe('nextCursor from the previous page.'), limit: z.coerce.number().int().min(1).max(100).default(50) }) },
    responses: { 200: response(z.object({ data: z.array(Payment), nextCursor: z.string().nullable() })), ...errors } }), async c => {
    const a = billingActor(c, 'manage'), q = c.req.valid('query');
    return c.json(await listPayments(c.env.db, a.workspaceId, q.cursor ?? null, q.limit), 200);
  });

  app.openapi(createRoute({ method: 'get', path: '/v1/billing/payments/{id}', operationId: 'getBillingPayment', tags: ['Billing'], security, summary: 'One payment',
    description: 'Hosted only; owners, admins and manage credentials. The dashboard polls this after Stripe Checkout returns, until the status is final.',
    request: { params: z.object({ id: z.string().min(1).max(100) }) }, responses: { 200: response(Payment), ...errors } }), async c => {
    const a = billingActor(c, 'manage');
    const payment = await getPayment(c.env.db, a.workspaceId, c.req.valid('param').id);
    return payment ? c.json(payment, 200) : notFound('Payment');
  });

  app.openapi(createRoute({ method: 'post', path: '/v1/billing/top-ups', operationId: 'createBillingTopUp', tags: ['Billing'], security, summary: 'Add credit',
    description: 'Hosted only; a signed-in owner or admin in the dashboard. checkout returns a Stripe Checkout URL to open; saved_card charges the saved card now and returns its status. Credit appears when Stripe confirms the payment.',
    request: { body: json(z.object({ amountCents: TopUpAmount, method: z.enum(['checkout', 'saved_card']) }).strict()) },
    responses: { 201: response(z.object({ attemptId: z.string(), status: Payment.shape.status, checkoutUrl: z.string().nullable(), expiresAt: z.string().nullable() })), ...errors } }), async c => {
    const session = moneySession(c), body = c.req.valid('json');
    if (body.method === 'checkout') {
      const r = await createCheckoutTopUp(c.env, { workspaceId: session.workspaceId, amountCents: body.amountCents, actor: session.actor, billingEmail: session.email ?? null });
      return c.json({ attemptId: r.attemptId, status: 'pending' as const, checkoutUrl: r.url, expiresAt: r.expiresAt }, 201);
    }
    const r = await chargeSavedCardTopUp(c.env, { workspaceId: session.workspaceId, amountCents: body.amountCents, actor: session.actor });
    return c.json({ attemptId: r.attemptId, status: r.status, checkoutUrl: null, expiresAt: null }, 201);
  });

  app.openapi(createRoute({ method: 'post', path: '/v1/billing/top-up-links', operationId: 'createBillingTopUpLink', tags: ['Billing'], security, summary: 'Create a link to add credit',
    description: 'Hosted only; owners, admins and manage credentials. Returns a Stripe Checkout link for a person to open and pay; the caller never handles card details. The link expires in 23 hours.',
    request: { body: json(z.object({ amountCents: TopUpAmount }).strict()) },
    responses: { 201: response(z.object({ attemptId: z.string(), url: z.string(), expiresAt: z.string() })), ...errors } }), async c => {
    const a = billingActor(c, 'manage'), body = c.req.valid('json');
    const r = await createCheckoutTopUp(c.env, { workspaceId: a.workspaceId, amountCents: body.amountCents, actor: createdBy(a), billingEmail: a.credential === 'dashboard' ? a.email ?? null : null });
    return c.json({ attemptId: r.attemptId, url: r.url, expiresAt: r.expiresAt }, 201);
  });

  const limit = BILLING_LIMITS.autoRecharge;
  const AutoRecharge = z.object({
    enabled: z.boolean(),
    thresholdCents: z.number().int().min(limit.minThresholdCents).max(limit.maxThresholdCents).describe(`Recharge when the balance falls below this (${dollars(limit.minThresholdCents)} to ${dollars(limit.maxThresholdCents)}).`),
    amountCents: z.number().int().min(limit.minAmountCents).max(limit.maxAmountCents).describe(`Credit to add each time (${dollars(limit.minAmountCents)} to ${dollars(limit.maxAmountCents)}).`),
    monthlyCapCents: z.number().int().min(limit.minAmountCents).max(limit.maxMonthlyCapCents).describe(`At most this much auto-recharge per calendar month (UTC), at least amountCents and up to ${dollars(limit.maxMonthlyCapCents)}.`),
  }).strict().refine(v => v.monthlyCapCents >= v.amountCents, { message: 'monthlyCapCents must be at least amountCents.', path: ['monthlyCapCents'] }).openapi('BillingAutoRecharge');
  app.openapi(createRoute({ method: 'put', path: '/v1/billing/auto-recharge', operationId: 'updateBillingAutoRecharge', tags: ['Billing'], security, summary: 'Set auto-recharge',
    description: `Hosted only; a signed-in owner or admin in the dashboard. ${productName} charges the saved card when the balance falls below the threshold, up to the monthly limit. Turning it on needs a saved card (409 PAYMENT_METHOD_REQUIRED) and clears a previous decline.`,
    request: { body: json(AutoRecharge) }, responses: { 200: response(BillingSummarySchema), ...errors } }), async c => {
    const session = moneySession(c);
    await setAutoRecharge(c.env, session.workspaceId, c.req.valid('json'));
    return c.json(await summary(c, session.workspaceId, { amounts: true, received: true }), 200);
  });

  app.openapi(createRoute({ method: 'post', path: '/v1/billing/payment-method', operationId: 'createBillingCardSetup', tags: ['Billing'], security, summary: 'Save or replace the card',
    description: 'Hosted only; a signed-in owner or admin in the dashboard. Returns a Stripe Checkout URL that saves a card for auto-recharge and one-click top-ups. Nothing is charged.',
    responses: { 201: response(z.object({ checkoutUrl: z.string(), expiresAt: z.string() })), ...errors } }), async c => {
    const session = moneySession(c);
    const r = await createCardSetup(c.env, { workspaceId: session.workspaceId, actor: session.actor, billingEmail: session.email ?? null });
    return c.json({ checkoutUrl: r.url, expiresAt: r.expiresAt }, 201);
  });

  app.openapi(createRoute({ method: 'delete', path: '/v1/billing/payment-method', operationId: 'deleteBillingPaymentMethod', tags: ['Billing'], security, summary: 'Remove the saved card',
    description: 'Hosted only; a signed-in owner or admin in the dashboard. Removes the card from Stripe and turns auto-recharge off.',
    responses: { 200: response(BillingSummarySchema), ...errors } }), async c => {
    const session = moneySession(c);
    await removePaymentMethod(c.env, session.workspaceId);
    return c.json(await summary(c, session.workspaceId, { amounts: true, received: true }), 200);
  });

  registerOperatorBilling(app);
}

// ---------- operator tools (hidden from the public OpenAPI document) ----------
// Each change goes through the operator API's mutate(): Idempotency-Key, and a billing.* audit row (#137) with the
// reason, before and after, in the same transaction as the money (billing_post). Refunds call Stripe, which never
// runs inside a transaction: package B holds the amount first, and the audit row commits right after.
const Reason = z.string().trim().min(10).max(1000).describe('Why, for the audit log (at least 10 characters).');
const RefundBasis = z.enum(['billing_error', 'legal']);
const WorkspaceParam = z.object({ wid: z.string().min(1).max(100) });
const Mutation = z.object({ 'Idempotency-Key': z.string().min(1).max(200).optional() });
// Money moves only under a key: a retried request (a lost response, a timeout) returns the first answer instead of
// crediting, debiting or refunding through Stripe a second time.
const MoneyMutation = z.object({ 'Idempotency-Key': z.string().min(1).max(200).describe('Required: a retry with the same key moves no money twice.') });
type Account = { mode: string; balance_uc: string; promo_uc: string; unpaid_since: string | null; free_via: string | null; free_until: string | null; free_reason: string | null };
const accountOf = async (tx: DbExecutor, wid: string, lock = false) => (await tx.execute<Account>(sql`SELECT mode,balance_uc::text,promo_uc::text,unpaid_since::text,free_via,free_until::text,free_reason
  FROM billing_accounts WHERE workspace_id=${wid} ${lock ? sql`FOR UPDATE` : sql``}`)).rows[0] ?? { mode: 'prepaid', balance_uc: '0', promo_uc: '0', unpaid_since: null, free_via: null, free_until: null, free_reason: null };
const FreeUntil = z.iso.datetime({ offset: true }).nullable().optional().describe('When it ends (in the future, at most 5 years ahead); omit or null for no end.');
function futureUntil(until: string | null | undefined) {
  if (!until) return null;
  const at = Date.parse(until);
  if (!(at > Date.now()) || at > Date.now() + 5 * 366 * 86_400_000) throw new ApiError(422, 'VALIDATION_FAILED', 'until must be in the future and at most 5 years ahead.', 'until');
  return new Date(at).toISOString();
}
async function existingWorkspace(db: DbExecutor, wid: string) {
  const { rows: [row] } = await db.execute<{ id: string }>(sql`SELECT id FROM workspaces WHERE id=${wid}`);
  if (!row) notFound('Workspace');
}
type Posted = { applied: boolean; entryId?: string; balanceUc: string; promoUc: string };
type MoneyWork = (tx: DbExecutor, before: Account, who: string, operatorId: string) => Promise<Posted | Account>;
/** One operator money change in the caller's transaction, with the account before and after and the audit row to write (billingAudit). */
async function moneyWork(tx: DbExecutor, operator: OperatorIdentity, wid: string, body: { reason: string; ticketRef?: string }, action: string, change: MoneyWork) {
  // Lock order: the account first (billing_post locks it again, then writes the ledger).
  await tx.execute(sql`INSERT INTO billing_accounts(workspace_id) VALUES (${wid}) ON CONFLICT DO NOTHING`);
  const before = await accountOf(tx, wid, true);
  const posted = await change(tx, before, `operator:${operator.userId}`, operator.userId);
  const after = await accountOf(tx, wid);
  return { result: { ok: true as const, ...('applied' in posted ? { applied: posted.applied, entryId: posted.entryId ?? null } : {}), account: after },
    audit: { action, before, after, reason: body.reason, ticketRef: body.ticketRef } };
}
/** Credit granted by an operator: promotional credit is a grant (spent first, never refunded); paid credit is an adjustment to the paid bucket. `source` makes it once. */
const credit = (wid: string, body: { bucket: 'promo' | 'paid'; reason: string; ticketRef?: string }, uc: bigint, source: (operatorId: string) => string): MoneyWork => (tx, _before, who, operatorId) => {
  const key = source(operatorId), detail = { reason: body.reason, ...(body.ticketRef ? { ticketRef: body.ticketRef } : {}) };
  return body.bucket === 'promo' ? post(tx, wid, 'grant', `grant:${key}`, 0n, uc, detail, who) : post(tx, wid, 'adjustment', `adjustment:${key}`, uc, 0n, detail, who);
};
/**
 * Promotional credit an operator grants, in the caller's transaction, as POST /v1/operator/billing/{wid}/credits does:
 * an approved support proposal (support-approvals.ts) runs it, with the approval as the ledger source (so once), and
 * writes the same billing audit row.
 */
export const grantPromoCredit = (tx: DbExecutor, operator: OperatorIdentity, wid: string, body: { amountCents: number; reason: string; ticketRef?: string }, source: string) =>
  moneyWork(tx, operator, wid, body, 'billing-credit-promo', credit(wid, { ...body, bucket: 'promo' }, BigInt(body.amountCents) * 1_000_000n, () => source));
const post = async (tx: DbExecutor, wid: string, kind: LedgerKind, source: string, paid: bigint, promo: bigint, detail: Record<string, unknown>, who: string) =>
  (await tx.execute<{ r: Posted }>(sql`SELECT billing_post(${wid}::text,${kind}::text,${source}::text,${paid.toString()}::bigint,${promo.toString()}::bigint,${JSON.stringify(detail)}::jsonb,${who}::text) AS r`)).rows[0]!.r;
const isoAt = (column: ReturnType<typeof sql>) => sql`to_char(${column} AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')`;
/**
 * An operator's billing change in the audit trail (#137): billing.<action>, kept 7 years (retention 'billing'), with the
 * reason, ticket, before and after, in the transaction that makes the change. workspaceId null is a person's flag.
 */
export const billingAudit = (tx: DbExecutor, c: Ctx, operator: OperatorIdentity, workspaceId: string | null, audit: OperatorAudit & { userId?: string }) =>
  recordAudit(tx, operatorContext(c, { id: operator.userId, role: operator.role, via: 'console', userId: operator.userId }), {
    action: `billing.${audit.action.replace(/^billing-/, '').replace(/-/g, '_')}`, workspaceId, userId: audit.userId ?? null,
    target: workspaceId ? { type: 'workspace', id: workspaceId } : { type: 'user', id: audit.userId ?? null },
    before: audit.before, after: audit.after, reason: audit.reason, ticketRef: audit.ticketRef ?? null, retention: 'billing' });
/** The ledger source of an operator's money change: the operator and their Idempotency-Key (MoneyMutation requires it). */
const sourceKey = (c: Ctx, operatorId: string) => `${operatorId}:${c.req.header('Idempotency-Key')}`;
/** The stored answer to an earlier request with this Idempotency-Key, for a route that calls Stripe outside mutate(). */
async function priorResponse<T>(c: Ctx, operatorId: string, key: string, hash: string) {
  const { rows: [prior] } = await c.env.db.execute<{ request_hash: string; response: T }>(sql`SELECT request_hash,response FROM operator_idempotency WHERE operator_id=${operatorId} AND key=${key}`);
  if (prior && prior.request_hash !== hash) throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', 'This Idempotency-Key was used for a different request.');
  return prior?.response ?? null;
}

const OperatorFree = z.object({ free: z.boolean(), via: z.enum(['workspace', 'account']).nullable(), until: z.string().nullable(),
  workspace: z.object({ at: z.string(), until: z.string().nullable(), reason: z.string().nullable(), by: z.string().nullable(), expired: z.boolean() }).nullable(),
  people: z.array(z.object({ userId: z.string(), email: z.string(), role: z.string(), free: z.object({ reason: z.string(), until: z.string().nullable(), grantedAt: z.string(), grantedBy: z.string(), live: z.boolean() }).nullable() })) });

function registerOperatorBilling(app: App) {
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'get', path: '/v1/operator/billing/{wid}', operationId: 'operatorGetBilling', request: { params: WorkspaceParam },
    responses: { 200: response(z.object({ account: z.unknown().nullable(), position: z.unknown(), ledger: z.array(z.unknown()), payments: z.array(z.unknown()), refunds: z.array(z.unknown()), notices: z.array(z.unknown()),
      free: OperatorFree, decisions: z.object({ month: z.number().int(), day: z.number().int() }).describe('AI decisions metered this UTC month and in the last 24 hours. They are free, so this is what they cost Nightmail.') })), ...errors } }), async c => {
    await operatorActor(c, 'operator:read');
    const wid = c.req.valid('param').wid;
    await existingWorkspace(c.env.db, wid);
    const { rows: [row] } = await c.env.db.execute<{ account: unknown; position: BillingPosition; ledger: unknown[]; notices: unknown[]; refunds: unknown[]; free: unknown; decisions: { month: number; day: number } }>(sql`SELECT
      (SELECT to_jsonb(a) FROM billing_accounts a WHERE a.workspace_id=${wid}) AS account, billing_position(${wid}) AS position,
      coalesce((SELECT jsonb_agg(to_jsonb(l) ORDER BY l.id DESC) FROM (SELECT * FROM billing_ledger WHERE workspace_id=${wid} ORDER BY id DESC LIMIT 50) l),'[]') AS ledger,
      coalesce((SELECT jsonb_agg(to_jsonb(n) ORDER BY n.created_at DESC) FROM (SELECT * FROM billing_notices WHERE workspace_id=${wid} ORDER BY created_at DESC LIMIT 50) n),'[]') AS notices,
      coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.created_at DESC) FROM (SELECT * FROM billing_refunds WHERE workspace_id=${wid} ORDER BY created_at DESC LIMIT 50) r),'[]') AS refunds,
      (SELECT jsonb_build_object('month', coalesce(sum(quantity) FILTER (WHERE hour >= date_trunc('month', now(), 'UTC')), 0), 'day', coalesce(sum(quantity) FILTER (WHERE hour > date_trunc('hour', now(), 'UTC') - interval '1 day'), 0))
        FROM billing_usage_hourly WHERE workspace_id=${wid} AND meter='omen' AND hour >= least(date_trunc('month', now(), 'UTC'), date_trunc('hour', now(), 'UTC') - interval '1 day')) AS decisions,
      billing_free_state(${wid}) || jsonb_build_object(
        'workspace', (SELECT jsonb_build_object('at',${isoAt(sql`free_at`)},'until',${isoAt(sql`free_until`)},'reason',free_reason,'by',free_by,'expired',coalesce(free_until<=now(),false))
          FROM billing_accounts WHERE workspace_id=${wid} AND free_at IS NOT NULL),
        'people', coalesce((SELECT jsonb_agg(jsonb_build_object('userId',m.user_id,'email',u.email,'role',m.role,'free',f.free) ORDER BY m.role,u.email)
          FROM workspace_members m JOIN nightmail_users u ON u.id=m.user_id
          LEFT JOIN LATERAL (SELECT jsonb_build_object('reason',p.reason,'until',${isoAt(sql`p.until`)},'grantedAt',${isoAt(sql`p.granted_at`)},'grantedBy',p.granted_by,'live',p.until IS NULL OR p.until>now()) AS free
            FROM billing_user_identities(m.user_id) i JOIN billing_free_people p ON p.issuer=i.issuer AND p.subject=i.subject ORDER BY p.granted_at DESC LIMIT 1) f ON true
          WHERE m.workspace_id=${wid}),'[]')) AS free`);
    const payments = (await listPayments(c.env.db, wid, null, 50)).data;
    const free = row!.free as z.infer<typeof OperatorFree>;
    return c.json({ account: row!.account, position: row!.position, ledger: row!.ledger, payments, refunds: row!.refunds, notices: row!.notices, decisions: row!.decisions,
      free: { ...free, until: free.until ? new Date(free.until).toISOString() : null } }, 200);
  });

  const moneyChange = async (c: Ctx, wid: string, body: { reason: string; ticketRef?: string }, action: string, change: MoneyWork) => {
    const operator = await operatorActor(c, 'operator');
    await existingWorkspace(c.env.db, wid);
    return mutate(c, operator, wid, body, tx => moneyWork(tx, operator, wid, body, action, change), (tx, audit) => billingAudit(tx, c, operator, wid, audit));
  };
  const Done = z.object({ ok: z.literal(true), applied: z.boolean().optional(), entryId: z.string().nullable().optional(), account: z.unknown() });

  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/billing/{wid}/credits', operationId: 'operatorGrantBillingCredit',
    request: { params: WorkspaceParam, headers: MoneyMutation, body: json(z.object({ amountCents: z.number().int().min(1).max(100_000), bucket: z.enum(['promo', 'paid']).default('promo'), reason: Reason,
      ticketRef: z.string().trim().min(1).max(200).optional() }).strict()) }, responses: { 200: response(Done), ...errors } }), async c => {
    const wid = c.req.valid('param').wid, body = c.req.valid('json'), uc = BigInt(body.amountCents) * 1_000_000n;
    return c.json(await moneyChange(c, wid, body, `billing-credit-${body.bucket}`, credit(wid, body, uc, operatorId => sourceKey(c, operatorId))), 200);
  });

  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/billing/{wid}/adjustments', operationId: 'operatorAdjustBilling',
    request: { params: WorkspaceParam, headers: MoneyMutation, body: json(z.object({ amountCents: z.number().int().min(-1_000_000).max(1_000_000).refine(v => v !== 0, 'Use a non-zero amount.'), reason: Reason,
      ticketRef: z.string().trim().min(1).max(200).optional() }).strict()) }, responses: { 200: response(Done), ...errors } }), async c => {
    const wid = c.req.valid('param').wid, body = c.req.valid('json');
    return c.json(await moneyChange(c, wid, body, 'billing-adjustment', (tx, _before, who, operatorId) =>
      post(tx, wid, 'adjustment', `adjustment:${sourceKey(c, operatorId)}`, BigInt(body.amountCents) * 1_000_000n, 0n, { reason: body.reason, ...(body.ticketRef ? { ticketRef: body.ticketRef } : {}) }, who)), 200);
  });

  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/billing/{wid}/write-off', operationId: 'operatorWriteOffBilling',
    request: { params: WorkspaceParam, headers: MoneyMutation, body: json(z.object({ reason: Reason, ticketRef: z.string().trim().min(1).max(200).optional() }).strict()) }, responses: { 200: response(Done), ...errors } }), async c => {
    const wid = c.req.valid('param').wid, body = c.req.valid('json');
    return c.json(await moneyChange(c, wid, body, 'billing-write-off', (tx, before, who, operatorId) => {
      const owed = -BigInt(before.balance_uc);
      if (owed <= 0n) throw new ApiError(409, 'NOTHING_OWED', 'This workspace owes nothing.');
      // A write-off is not a payment: unpaid_since stays, so a receive hold lasts until a real top-up.
      return post(tx, wid, 'write_off', `write_off:${wid}:manual:${sourceKey(c, operatorId)}`, owed, 0n, { reason: body.reason, manual: true }, who);
    }), 200);
  });

  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'put', path: '/v1/operator/billing/{wid}/mode', operationId: 'operatorSetBillingMode',
    request: { params: WorkspaceParam, headers: Mutation, body: json(z.object({ mode: z.enum(['prepaid', 'exempt']), reason: Reason, ticketRef: z.string().trim().min(1).max(200).optional() }).strict()) },
    responses: { 200: response(Done), ...errors } }), async c => {
    const wid = c.req.valid('param').wid, body = c.req.valid('json');
    // exempt turns the workspace's free flag on with no end; prepaid turns it off. A free owner's account still keeps
    // it free (see /free and /people/{userId}/free).
    return c.json(await moneyChange(c, wid, body, 'billing-mode', async (tx, before, who) => {
      await tx.execute(sql`SELECT billing_set_mode(${wid}, ${body.mode}, ${body.reason}, ${who})`);
      return before;
    }), 200);
  });

  const FreeBody = z.object({ free: z.boolean(), until: FreeUntil, reason: Reason, ticketRef: z.string().trim().min(1).max(200).optional() }).strict();
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'put', path: '/v1/operator/billing/{wid}/free', operationId: 'operatorSetWorkspaceFree',
    request: { params: WorkspaceParam, headers: Mutation, body: json(FreeBody) }, responses: { 200: response(Done), ...errors } }), async c => {
    const wid = c.req.valid('param').wid, body = c.req.valid('json'), until = body.free ? futureUntil(body.until) : null;
    if (!body.free && body.until) throw new ApiError(422, 'VALIDATION_FAILED', 'until applies only when making the workspace free.', 'until');
    return c.json(await moneyChange(c, wid, body, body.free ? 'billing-free-on' : 'billing-free-off', async (tx, before, who) => {
      await tx.execute(sql`SELECT billing_set_workspace_free(${wid}, ${body.free}, ${body.reason}, ${until}::timestamptz, ${who})`);
      return before;
    }), 200);
  });

  // A person's flag: every workspace they own is free while they own it. Bound to their sign-in identity, not an email.
  // One audit row for the person (workspace 'platform') and one for each workspace it changes, all in one transaction.
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'put', path: '/v1/operator/billing/people/{userId}/free', operationId: 'operatorSetPersonFree',
    request: { params: z.object({ userId: z.string().min(1).max(100) }), headers: Mutation, body: json(FreeBody) },
    responses: { 200: response(z.object({ ok: z.literal(true), workspaces: z.array(z.object({ workspaceId: z.string(), free: z.boolean(), via: z.string().nullable(), until: z.string().nullable(), mode: z.string() })) })), ...errors } }), async c => {
    const operator = await operatorActor(c, 'operator'), userId = c.req.valid('param').userId, body = c.req.valid('json'), until = body.free ? futureUntil(body.until) : null, who = `operator:${operator.userId}`;
    if (!body.free && body.until) throw new ApiError(422, 'VALIDATION_FAILED', 'until applies only when making the account free.', 'until');
    const { rows: [person] } = await c.env.db.execute<{ id: string | null; identities: number }>(sql`SELECT (SELECT id FROM nightmail_users WHERE id=${userId}) AS id,(SELECT count(*)::int FROM billing_user_identities(${userId})) AS identities`);
    if (!person?.id) notFound('User');
    if (body.free && !person.identities) throw new ApiError(422, 'NO_SIGN_IN_IDENTITY', 'This person has no sign-in identity to bind a free account to; they need to sign in once first.');
    type Changed = { workspaceId: string; free: boolean; via: string | null; until: string | null; mode: string };
    return c.json(await mutate(c, operator, 'platform', body, async tx => {
      const owned = (await tx.execute<{ id: string; mode: string | null }>(sql`SELECT m.workspace_id AS id,a.mode FROM workspace_members m LEFT JOIN billing_accounts a USING (workspace_id) WHERE m.user_id=${userId} AND m.role='owner'`)).rows;
      const { rows: [r] } = await tx.execute<{ r: Changed[] }>(sql`SELECT billing_set_person_free(${userId}, ${body.free}, ${body.reason}, ${until}::timestamptz, ${who}) AS r`);
      const workspaces = r!.r.map(w => ({ ...w, until: w.until ? new Date(w.until).toISOString() : null }));
      for (const w of workspaces) {
        const was = owned.find(o => o.id === w.workspaceId)?.mode ?? 'prepaid';
        if (was !== w.mode) await billingAudit(tx, c, operator, w.workspaceId, { action: body.free ? 'billing-free-owner-on' : 'billing-free-owner-off', before: { mode: was }, after: { mode: w.mode, via: w.via, userId }, reason: body.reason, ticketRef: body.ticketRef });
      }
      return { result: { ok: true as const, workspaces }, audit: { action: body.free ? 'billing-free-account-on' : 'billing-free-account-off', before: { userId }, after: { userId, until, workspaces: workspaces.map(w => w.workspaceId) }, reason: body.reason, ticketRef: body.ticketRef } };
    }, (tx, audit) => billingAudit(tx, c, operator, null, { ...audit, userId })), 200);
  });

  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/billing/{wid}/refunds', operationId: 'operatorRefundTopUp',
    request: { params: WorkspaceParam, headers: MoneyMutation, body: json(z.object({ attemptId: z.string().min(1).max(100), amountCents: z.number().int().min(1).max(1_000_000).optional(),
      basis: RefundBasis.describe('Why this charge is refunded. Unused credit is not refundable otherwise; an account Anomaly closes is refunded with close-refund.'), reason: Reason,
      ticketRef: z.string().trim().min(1).max(200).optional() }).strict()) }, responses: { 200: response(z.object({ refundId: z.string(), status: z.string() })), ...errors } }), async c => {
    const operator = await operatorActor(c, 'operator'), wid = c.req.valid('param').wid, body = c.req.valid('json'), key = c.req.valid('header')['Idempotency-Key'], hash = operatorRequestHash(c, body);
    await existingWorkspace(c.env.db, wid);
    const prior = await priorResponse<{ refundId: string; status: string }>(c, operator.userId, key, hash);
    if (prior) return c.json(prior, 200);
    // Stripe is called outside any transaction (package B holds the amount first). The audit row, and the key that makes
    // a retry return this refund, commit in the transaction that writes the refund_hold ledger row: all or nothing.
    const refund = await refundTopUp(c.env, { workspaceId: wid, attemptId: body.attemptId, amountCents: body.amountCents, basis: body.basis, reason: body.reason, operator: `operator:${operator.userId}`,
      onHeld: async (tx, held) => {
        const after = await accountOf(tx, wid), before = { ...after, balance_uc: (BigInt(after.balance_uc) + held.amountUc).toString() };
        await billingAudit(tx, c, operator, wid, { action: 'billing-refund', before, after: { ...after, refundId: held.refundId, amountUc: held.amountUc.toString() }, reason: body.reason, ticketRef: body.ticketRef });
        if (!(await tx.execute(sql`INSERT INTO operator_idempotency(operator_id,key,request_hash,response) VALUES(${operator.userId},${key},${hash},${JSON.stringify({ refundId: held.refundId, status: 'held' })}::jsonb)
          ON CONFLICT DO NOTHING RETURNING 1`)).rows.length) throw new ApiError(409, 'IDEMPOTENCY_IN_PROGRESS', 'A request with this Idempotency-Key is already refunding; read the refund before trying again.', undefined, true);
      } });
    await c.env.db.execute(sql`UPDATE operator_idempotency SET response=${JSON.stringify(refund)}::jsonb WHERE operator_id=${operator.userId} AND key=${key}`);
    return c.json(refund, 200);
  });

  // Anomaly closing an account without cause refunds what is left of every top-up (each against its own card charge,
  // newest first). Repeating it refunds nothing more: each refund holds its amount first, and only unspent, unexpired
  // paid credit is refundable. Promotional credit never is.
  app.openapi(createRoute({ hide: true, tags: ['Operator'], security, method: 'post', path: '/v1/operator/billing/{wid}/close-refund', operationId: 'operatorRefundOnClosure',
    request: { params: WorkspaceParam, headers: MoneyMutation, body: json(z.object({ reason: Reason, ticketRef: z.string().trim().min(1).max(200).optional() }).strict()) },
    responses: { 200: response(z.object({ refunds: z.array(z.object({ refundId: z.string(), attemptId: z.string(), amountCents: z.number().int(), status: z.string() })) })), ...errors } }), async c => {
    const operator = await operatorActor(c, 'operator'), wid = c.req.valid('param').wid, body = c.req.valid('json'), key = c.req.valid('header')['Idempotency-Key'], hash = operatorRequestHash(c, body);
    await existingWorkspace(c.env.db, wid);
    type Closed = { refunds: { refundId: string; attemptId: string; amountCents: number; status: string }[] };
    const prior = await priorResponse<Closed>(c, operator.userId, key, hash);
    if (prior) return c.json(prior, 200);
    const { rows: lots } = await c.env.db.execute<{ attempt_id: string; cents: number }>(sql`SELECT substr(source_id,9) AS attempt_id, (remaining_uc/1000000)::int AS cents FROM billing_credit_lots
      WHERE workspace_id=${wid} AND kind='topup' AND source_id LIKE 'attempt:%' AND expired_at IS NULL AND remaining_uc >= 1000000 ORDER BY expires_at DESC, created_at DESC`);
    const refunds = [];
    for (const lot of lots) {
      try {
        const r = await refundTopUp(c.env, { workspaceId: wid, attemptId: lot.attempt_id, basis: 'account_closure', reason: body.reason, operator: `operator:${operator.userId}`,
          onHeld: async (tx, held) => {
            const after = await accountOf(tx, wid), before = { ...after, balance_uc: (BigInt(after.balance_uc) + held.amountUc).toString() };
            await billingAudit(tx, c, operator, wid, { action: 'billing-refund-closure', before, after: { ...after, refundId: held.refundId, amountUc: held.amountUc.toString() }, reason: body.reason, ticketRef: body.ticketRef });
          } });
        refunds.push({ refundId: r.refundId, attemptId: lot.attempt_id, amountCents: lot.cents, status: r.status });
      } catch (error) { if (!(error instanceof ApiError && error.code === 'REFUND_EXCEEDS_BALANCE')) throw error; }   // spent meanwhile: nothing left of it
    }
    // Each refund holds its amount before Stripe is called, so even a concurrent retry refunds nothing twice; the key
    // makes a retry answer with these refunds.
    await c.env.db.execute(sql`INSERT INTO operator_idempotency(operator_id,key,request_hash,response) VALUES(${operator.userId},${key},${hash},${JSON.stringify({ refunds })}::jsonb) ON CONFLICT DO NOTHING`);
    return c.json({ refunds }, 200);
  });
}

