//! R2 single-round-trip read handlers for Billing & Usage (hosted only):
//! - `GET /v1/billing` (`getBilling`, api/src/billing/routes.ts and state.ts billingSummary)
//! - `GET /v1/billing/usage` (`getBillingUsage`, api/src/billing/routes.ts)
//! - `GET /v1/billing/ledger` (`listBillingLedger`, api/src/billing/routes.ts ledgerPage, describe and publicDetail)
//! - `GET /v1/billing/payments` (`listBillingPayments`, api/src/billing/stripe/client.ts listPayments)
//! - `GET /v1/billing/payments/{id}` (`getBillingPayment`, api/src/billing/stripe/client.ts getPayment)
//! - `GET /v1/usage` (`getUsage`, api/src/billing/usage.ts)
//!
//! Every statement gates its data tables on the same checks the handler makes afterwards, so a key that is refused reads
//! nothing, and none of them selects a Stripe identifier, a Checkout URL, a card fingerprint or a ledger row's actor.

use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::{
    BillingLedgerQuery, BillingPaymentsQuery, BillingUsageQuery, build_bounded_page_json,
    encode_pipe_cursor, iso_any, iso_req, not_found, page_json, run,
};
use crate::respond::{
    Failure, PERSON_ADMIN, PERSON_ADMIN_WORKSPACE, SENT_MAIL_READ, SENT_MAIL_READ_WORKSPACE,
};

/// api/src/billing/routes.ts billingActor for a read, behind app.ts's unrestrictedRoute and agentSetupRefusal guards: a
/// working key of a hosted installation (`$4`) on no sender domain, not an agent's setup key, that reads.
macro_rules! billing_read_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND $4::bool AND jsonb_array_length(credential.domains) = 0 AND NOT credential.agent_setup AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// billingActor for the ledger and payments: the same key with full access.
macro_rules! billing_manage_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND $4::bool AND jsonb_array_length(credential.domains) = 0 AND NOT credential.agent_setup AND credential.permissions ? 'manage'"
        )
    };
}

/// api/src/billing/usage.ts behind unrestrictedRoute: a working key of a hosted installation (`$4`) on no sender domain
/// that reads. An agent's setup key reads it too.
macro_rules! usage_gate {
    () => {
        concat!(
            auth_ok!(),
            " AND $4::bool AND jsonb_array_length(credential.domains) = 0 AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')"
        )
    };
}

/// api/src/billing/stripe/client.ts paymentColumns over `billing_payment_attempts p`: what paymentView reads and no more.
macro_rules! payment_fields {
    () => {
        "'id', p.id, 'kind', p.kind, 'status', p.status, 'amountUc', p.amount_uc::text, 'chargedCents', p.charged_cents, 'taxCents', p.tax_cents, 'cardBrand', p.card_brand, 'cardLast4', p.card_last4, 'invoiceUrl', p.invoice_url, 'invoicePdf', p.invoice_pdf, 'receiptUrl', p.receipt_url, 'failureCode', p.failure_code, 'failureMessage', p.failure_message, 'atText', p.created_at::text"
    };
}

// Each statement's parameter types are a constant of their own, as db.rs has SEND_KEY_PARAMS: a constant's borrow lasts.
const BILLING_PARAMS: &[Type] = auth_params!(Type::BOOL);
const BILLING_USAGE_PARAMS: &[Type] = auth_params!(
    Type::BOOL,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT
);
const LEDGER_PARAMS: &[Type] = auth_params!(Type::BOOL, Type::INT8, Type::INT8);
const PAYMENTS_PARAMS: &[Type] = auth_params!(Type::BOOL, Type::INT8, Type::TEXT, Type::TEXT);
const PAYMENT_PARAMS: &[Type] = auth_params!(Type::BOOL, Type::TEXT);
const USAGE_PARAMS: &[Type] = auth_params!(Type::BOOL, Type::TEXT, Type::TEXT);

/// Parameters: `$4` whether the installation is hosted. api/src/billing/state.ts billingAccountQuery, and for a free
/// workspace routes.ts summary's free plan end in the same statement. The position is read once, behind the gate
/// (OFFSET 0 keeps the planner from copying the call into both places that read it).
static READ_GET_BILLING: Statement = read_statement!(
    "read_get_billing",
    BILLING_PARAMS,
    r#"SELECT bp.pos AS billing_pos, b.low_balance_uc::text AS low_balance_uc, b.recharge_enabled,
  b.recharge_threshold_uc::text AS recharge_threshold_uc, b.recharge_amount_uc::text AS recharge_amount_uc,
  b.recharge_month_cap_uc::text AS recharge_month_cap_uc, b.recharge_month::text AS recharge_month,
  b.recharge_month_total_uc::text AS recharge_month_total_uc, b.recharge_pending_attempt, b.recharge_disabled_reason,
  b.card_brand, b.card_last4, b.card_exp_month, b.card_exp_year,
  (SELECT msa.aged_bytes::text FROM mail_storage_aged msa WHERE msa.workspace_id = credential.workspace_id) AS aged_bytes,
  CASE WHEN bp.pos->>'mode' = 'exempt' THEN
    to_char((billing_free_state(credential.workspace_id)->>'until')::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
  END AS free_until
FROM (SELECT billing_position(credential.workspace_id) AS pos WHERE "#,
    billing_read_gate!(),
    r#" OFFSET 0) bp
LEFT JOIN billing_accounts b ON b.workspace_id = credential.workspace_id
WHERE "#,
    billing_read_gate!()
);

/// Parameters: `$4` hosted, `$5` whether the asked days are in range (the handler refuses the others after the key),
/// `$6` granularity, `$7` first day, `$8` last day (inclusive), `$9` meter. Received mail and the AI decisions it
/// triggers are listed only for a key with full access, as TypeScript hides them.
static READ_GET_BILLING_USAGE: Statement = read_statement!(
    "read_get_billing_usage",
    BILLING_USAGE_PARAMS,
    r#"SELECT coalesce(jsonb_agg(jsonb_build_object('start', r.bucket_start, 'meter', r.meter, 'quantity', r.quantity)
    ORDER BY r.bucket_start, r.meter), '[]'::jsonb) AS items
FROM (
  SELECT to_char(date_trunc($6::text, u.hour, 'UTC') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS bucket_start,
    u.meter, sum(u.quantity)::text AS quantity
  FROM billing_usage_hourly u
  WHERE "#,
    billing_read_gate!(),
    r#" AND $5::bool
    AND u.workspace_id = credential.workspace_id
    AND u.hour >= ($7::date)::timestamp AT TIME ZONE 'UTC'
    AND u.hour < ($8::date + 1)::timestamp AT TIME ZONE 'UTC'
    AND ($9::text IS NULL OR u.meter = $9::text)
    AND (credential.permissions ? 'manage' OR u.meter NOT IN ('receive', 'byo_receive', 'omen'))
  GROUP BY 1, 2
  HAVING sum(u.quantity) <> 0
  ORDER BY 1, 2
) r"#
);

/// Parameters: `$4` hosted, `$5` limit, `$6` the last ledger ID of the page before. api/src/billing/routes.ts ledgerPage,
/// newest first. `detail` is read whole for the wording; `publicDetail` is publicDetail's object as Postgres writes it,
/// without the operator's notes.
static READ_LIST_BILLING_LEDGER: Statement = read_statement!(
    "read_list_billing_ledger",
    LEDGER_PARAMS,
    r#"SELECT coalesce(jsonb_agg(t.obj ORDER BY t.rn), '[]'::jsonb) AS items
FROM (
  SELECT row_number() OVER (ORDER BY l.id DESC) AS rn,
    jsonb_build_object('id', l.id::text,
      'at', to_char(l.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
      'kind', l.kind, 'paymentId', x.payment_id, 'invoiceUrl', p.invoice_url,
      'expiresAt', to_char(c.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'paidUc', l.paid_uc::text, 'promoUc', l.promo_uc::text,
      'balanceAfterUc', l.balance_after_uc::text, 'promoAfterUc', l.promo_after_uc::text,
      'detail', l.detail,
      'publicDetail', CASE WHEN jsonb_typeof(l.detail) = 'object'
        THEN (l.detail - ARRAY['reason', 'ticketRef', 'operator', 'operatorId', 'note'])::text ELSE '{}' END) AS obj
  FROM (
    SELECT bl.id, bl.workspace_id, bl.kind, bl.source_id, bl.paid_uc, bl.promo_uc, bl.balance_after_uc,
      bl.promo_after_uc, bl.detail, bl.created_at
    FROM billing_ledger bl
    WHERE "#,
    billing_manage_gate!(),
    r#" AND bl.workspace_id = credential.workspace_id
      AND ($6::bigint IS NULL OR bl.id < $6::bigint)
    ORDER BY bl.id DESC
    LIMIT ($5::bigint + 1)
  ) l
  CROSS JOIN LATERAL (
    SELECT CASE WHEN l.source_id LIKE 'attempt:%' THEN substr(l.source_id, 9) ELSE l.detail->>'attemptId' END AS payment_id
  ) x
  LEFT JOIN billing_payment_attempts p ON p.workspace_id = l.workspace_id AND p.id = x.payment_id
  LEFT JOIN billing_credit_lots c ON l.kind = 'topup' AND c.workspace_id = l.workspace_id AND c.source_id = l.source_id
) t"#
);

/// Parameters: `$4` hosted, `$5` limit, `$6` and `$7` the cursor's time and payment ID. Newest first.
static READ_LIST_BILLING_PAYMENTS: Statement = read_statement!(
    "read_list_billing_payments",
    PAYMENTS_PARAMS,
    r#"SELECT coalesce(jsonb_agg(t.obj ORDER BY t.rn), '[]'::jsonb) AS items
FROM (
  SELECT row_number() OVER (ORDER BY p.created_at DESC, p.id DESC) AS rn,
    jsonb_build_object("#,
    payment_fields!(),
    r#") AS obj
  FROM billing_payment_attempts p
  WHERE "#,
    billing_manage_gate!(),
    r#" AND p.workspace_id = credential.workspace_id
    AND ($6::text IS NULL OR (p.created_at, p.id) < ($6::timestamptz, $7::text))
  ORDER BY p.created_at DESC, p.id DESC
  LIMIT ($5::bigint + 1)
) t"#
);

/// Parameters: `$4` hosted, `$5` the payment's ID.
static READ_GET_BILLING_PAYMENT: Statement = read_statement!(
    "read_get_billing_payment",
    PAYMENT_PARAMS,
    "SELECT jsonb_build_object(",
    payment_fields!(),
    r#") AS item
FROM billing_payment_attempts p
WHERE "#,
    billing_manage_gate!(),
    r#" AND p.workspace_id = credential.workspace_id AND p.id = $5::text
LIMIT 1"#
);

/// Parameters: `$4` hosted, `$5` the start of this UTC month, `$6` DISPATCH_DAILY_HEADROOM_PERCENT. The counts of
/// api/src/billing/usage.ts and api/src/sending/hosted-sending.ts hostedAllowance as it reads for display: one
/// incoming recipient, no marketing, the evaluation's limit (api/src/standing-model.ts EVALUATION.limit, 500). The
/// received counts are a full-access key's only.
static READ_GET_USAGE: Statement = read_statement!(
    "read_get_usage",
    USAGE_PARAMS,
    r#"SELECT
  (SELECT count(*)::int FROM sending_emails e
    WHERE e.workspace_id = credential.workspace_id AND e.created_at >= $5::timestamptz) AS sent,
  CASE WHEN credential.permissions ? 'manage' THEN
    (SELECT count(*)::int FROM mail_messages m
      WHERE m.workspace_id = credential.workspace_id AND m.direction = 'inbound' AND m.received_at >= $5::timestamptz)
  END AS received,
  (SELECT greatest(0, coalesce(sum(u.quantity), 0))::int FROM billing_usage_hourly u
    WHERE u.workspace_id = credential.workspace_id AND u.meter = 'send' AND u.hour >= $5::timestamptz) AS billed_sent,
  CASE WHEN credential.permissions ? 'manage' THEN
    (SELECT greatest(0, coalesce(sum(u.quantity), 0))::int FROM billing_usage_hourly u
      WHERE u.workspace_id = credential.workspace_id AND u.meter = 'receive' AND u.hour >= $5::timestamptz)
  END AS billed_received,
  (SELECT allowance FROM hosted_allowance_read(credential.workspace_id, 1, 0, 500, NULL, NULL, $6::text::numeric)) AS allowance,
  (SELECT bc.mode FROM billing_config bc WHERE bc.singleton) AS enforcement
WHERE "#,
    usage_gate!()
);

static STATEMENTS: [&Statement; 6] = [
    &READ_GET_BILLING,
    &READ_GET_BILLING_USAGE,
    &READ_LIST_BILLING_LEDGER,
    &READ_LIST_BILLING_PAYMENTS,
    &READ_GET_BILLING_PAYMENT,
    &READ_GET_USAGE,
];

pub(crate) fn statements() -> &'static [&'static Statement] {
    &STATEMENTS
}

/// api/src/brand.ts productName.
const PRODUCT_NAME: &str = "Nightmail";
/// api/src/core/errors.ts RESTRICTED_AREAS, for the two areas read here.
const BILLING_AREA: &str = "Billing needs";
const NUMBERS_AREA: &str = "Workspace-wide numbers need";

// api/src/billing/rates.ts RATES and CREDIT, in micro-cents (1¢ = 1,000,000 µ¢).
const EMAIL_UC: i128 = 20_000;
const OMEN_UC: i128 = 0;
const STORAGE_UC_PER_GB_MONTH: i128 = 25_000_000;
const FREE_SENT_EMAILS: i64 = 5000;
const FREE_RECEIVED_EMAILS: i64 = 20_000;
const FREE_STORAGE_BYTES: i64 = 1_000_000_000;
const MIN_TOP_UP_CENTS: i64 = 2000;
const UC_PER_CENT: i128 = 1_000_000;
/// api/src/standing-model.ts EVALUATION.limit (config.ts hostedSendCaps.firstWeek): the one step of usageSteps. The
/// usage statement passes the same number to hosted_allowance_read.
const EVALUATION_LIMIT: i64 = 500;
/// api/src/billing/usage.ts usageSteps, with EVALUATION.recipients (500), GROWTH.start (1,000) and GROWTH.hours (24).
const STEP_REQUIRES: &str = "The evaluation: a new workspace's first 500 real recipients. It ends once their delivery results are in, about an hour after the 500th; then sending grows from 1,000 recipients an hour for 24 clean hours.";

/// billing_position's mode (migration 315 dropped invoiced) and billing_config.mode.
const MODES: [&str; 2] = ["prepaid", "exempt"];
const ENFORCEMENTS: [&str; 3] = ["off", "shadow", "enforce"];
/// api/src/billing/routes.ts Payment kind and status (billing_payment_attempts' checks).
const PAYMENT_KINDS: [&str; 4] = ["checkout", "saved_card", "recharge", "setup"];
const PAYMENT_STATUSES: [&str; 7] = [
    "created",
    "pending",
    "requires_action",
    "succeeded",
    "failed",
    "canceled",
    "expired",
];

const DAY_MS: i64 = 86_400_000;
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// What a statement is given in place of a time this process could not write: the handler then fails after the key.
const EPOCH_DAY: &str = "1970-01-01";
const EPOCH_ISO: &str = "1970-01-01T00:00:00.000Z";

/// A billing route's checks in TypeScript's order: app.ts refuses a key limited to sender domains (unrestrictedRoute),
/// then an agent's setup key (agentSetupRefusal); billingActor then answers 404 on a self-hosted installation before it
/// looks at the key's permissions.
fn billing_actor(key: &KeyRow, hosted: bool, manage: bool) -> Result<(), Failure> {
    auth::require_unrestricted(key, BILLING_AREA, &PERSON_ADMIN_WORKSPACE)?;
    auth::require_not_agent_setup_billing(key)?;
    if !hosted {
        return Err(not_found("Endpoint"));
    }
    if manage {
        auth::require_manage(key, &PERSON_ADMIN)
    } else {
        auth::require_read(key, &PERSON_ADMIN)
    }
}

/// getUsage's checks: unrestrictedRoute, then the handler's 404 on a self-hosted installation, then a key that reads.
fn usage_actor(key: &KeyRow, hosted: bool) -> Result<(), Failure> {
    auth::require_unrestricted(key, NUMBERS_AREA, &SENT_MAIL_READ_WORKSPACE)?;
    if !hosted {
        return Err(not_found("Endpoint"));
    }
    auth::require_read(key, &SENT_MAIL_READ)
}

/// `rows.slice(0, limit)` of a page read with one row to spare, and whether that row was there.
fn shown(items: Value, limit: i64) -> Result<(Vec<Value>, bool), Failure> {
    let Value::Array(mut rows) = items else {
        return Err(Failure::internal());
    };
    let limit = usize::try_from(limit).map_err(|_| Failure::internal())?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    Ok((rows, more))
}

/// A stored row outside what the statement writes is this server's failure.
fn parsed<T: DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

/// `BigInt(text)` of an amount Postgres wrote: a whole number of micro-cents. Anything else is a SyntaxError there.
fn amount(text: &str) -> Result<i128, Failure> {
    if text.len() > 30 {
        return Err(Failure::internal());
    }
    text.parse().map_err(|_| Failure::internal())
}

/// `Number(uc / 1_000_000n)`: whole cents, cut towards zero.
fn cents(uc: i128) -> Result<i64, Failure> {
    i64::try_from(uc / UC_PER_CENT).map_err(|_| Failure::internal())
}

/// JavaScript's truthiness of a nullable string.
fn filled(text: Option<&str>) -> bool {
    text.is_some_and(|text| !text.is_empty())
}

/// api/src/billing/rates.ts rateUsd for a whole number of cents: "0.25".
fn usd(cents: i128) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// rates.ts perThousandUsd: a thousand at a price in micro-cents each cost a thousandth of that number in cents.
fn per_thousand_usd(each_uc: i128) -> String {
    usd(each_uc / 1000)
}

// ---------- GET /v1/billing ----------

/// api/src/billing/types.ts BillingPosition, as billing_position writes it (migration 386).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Position {
    mode: String,
    enforcement: String,
    balance_uc: String,
    promo_uc: String,
    open_uc: String,
    available_uc: String,
    free_sent_left: i64,
    free_received_left: i64,
    month_would_be_uc: Option<String>,
    unpaid_since: Option<String>,
    receive_hold: bool,
    receive_held: bool,
}

/// api/src/billing/state.ts BillingAccountRow without its position: every column is null for a workspace with no
/// billing account. `free_until` is routes.ts summary's, read only for a free workspace.
#[derive(Debug, Default)]
struct Account {
    low_balance_uc: Option<String>,
    recharge_enabled: Option<bool>,
    recharge_threshold_uc: Option<String>,
    recharge_amount_uc: Option<String>,
    recharge_month_cap_uc: Option<String>,
    recharge_month: Option<String>,
    recharge_month_total_uc: Option<String>,
    recharge_pending_attempt: Option<String>,
    recharge_disabled_reason: Option<String>,
    card_brand: Option<String>,
    card_last4: Option<String>,
    card_exp_month: Option<i16>,
    card_exp_year: Option<i16>,
    aged_bytes: Option<String>,
    free_until: Option<String>,
}

fn account(row: &Row) -> Result<Account, Failure> {
    Ok(Account {
        low_balance_uc: column(row, "low_balance_uc")?,
        recharge_enabled: column(row, "recharge_enabled")?,
        recharge_threshold_uc: column(row, "recharge_threshold_uc")?,
        recharge_amount_uc: column(row, "recharge_amount_uc")?,
        recharge_month_cap_uc: column(row, "recharge_month_cap_uc")?,
        recharge_month: column(row, "recharge_month")?,
        recharge_month_total_uc: column(row, "recharge_month_total_uc")?,
        recharge_pending_attempt: column(row, "recharge_pending_attempt")?,
        recharge_disabled_reason: column(row, "recharge_disabled_reason")?,
        card_brand: column(row, "card_brand")?,
        card_last4: column(row, "card_last4")?,
        card_exp_month: column(row, "card_exp_month")?,
        card_exp_year: column(row, "card_exp_year")?,
        aged_bytes: column(row, "aged_bytes")?,
        free_until: column(row, "free_until")?,
    })
}

/// api/src/billing/routes.ts BillingSummarySchema, in the order billingSummary and summary write it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Summary<'a> {
    enforcement: &'a str,
    mode: &'a str,
    state: State,
    balance: Option<Balance>,
    free: Free<'a>,
    month_to_date: Option<MonthToDate<'a>>,
    grace: Grace<'a>,
    auto_recharge: Option<AutoRecharge<'a>>,
    payment_method: Option<PaymentMethod<'a>>,
    prices: Prices,
    top_up_url: String,
    free_plan: Option<FreePlan<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct State {
    sending: &'static str,
    receiving: &'static str,
    auto_recharge: &'static str,
}

#[derive(Debug, Serialize)]
struct Balance {
    paid: String,
    promo: String,
    unsettled: String,
    available: String,
}

#[derive(Debug, Serialize)]
struct Free<'a> {
    month: &'a str,
    emails: FreeAllowance,
    sent: FreeAllowance,
    received: Option<FreeAllowance>,
    storage: Storage<'a>,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct FreeAllowance {
    limit: i64,
    used: i64,
    left: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Storage<'a> {
    limit_bytes: i64,
    aged_bytes: &'a str,
}

#[derive(Debug, Serialize)]
struct MonthToDate<'a> {
    cost: Option<&'a str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Grace<'a> {
    unpaid_since: Option<&'a str>,
    receive_hold_at: Option<String>,
    write_off_at: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutoRecharge<'a> {
    enabled: bool,
    threshold_cents: i64,
    amount_cents: i64,
    monthly_cap_cents: i64,
    month_total_cents: i64,
    disabled_reason: Option<&'a str>,
    pending: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PaymentMethod<'a> {
    brand: &'a str,
    last4: &'a str,
    exp_month: i16,
    exp_year: i16,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Prices {
    email_per_thousand: String,
    decision_per_thousand: String,
    omen_per_thousand: String,
    storage_per_gb_month: String,
    free_emails: i64,
    free_sent_emails: i64,
    free_received_emails: i64,
    free_storage_bytes: i64,
    top_up_min_cents: i64,
    currency: &'static str,
}

#[derive(Debug, Serialize)]
struct FreePlan<'a> {
    until: Option<&'a str>,
}

/// What is left of a month's free allowance, and so what was used.
fn free_allowance(limit: i64, left: i64) -> Result<FreeAllowance, Failure> {
    let used = limit.checked_sub(left).ok_or_else(Failure::internal)?;
    Ok(FreeAllowance { limit, used, left })
}

/// api/src/billing/state.ts billingSummary with routes.ts summary's freePlan. `manages` is both of TypeScript's views
/// for a key on no sender domain: amounts (seesMoney) and the received allowance (actorMailAccess as an administrator).
fn billing_summary(
    position: Value,
    row: &Account,
    manages: bool,
    public_url: &str,
    now: i64,
) -> Result<String, Failure> {
    let p: Position = parsed(position)?;
    if !MODES.contains(&p.mode.as_str()) || !ENFORCEMENTS.contains(&p.enforcement.as_str()) {
        return Err(Failure::internal());
    }
    let now_iso = clock::iso(now).ok_or_else(Failure::internal)?;
    let month = now_iso.get(..7).ok_or_else(Failure::internal)?;
    let (bal, promo) = (amount(&p.balance_uc)?, amount(&p.promo_uc)?);
    let (open, available) = (amount(&p.open_uc)?, amount(&p.available_uc)?);
    let prepaid = p.mode == "prepaid";
    let enforced = p.enforcement == "enforce" && prepaid;
    let low_balance = amount(row.low_balance_uc.as_deref().unwrap_or("500000000"))?;
    let out_of_credit = available < 0 || (available < EMAIL_UC && p.free_sent_left == 0);
    let sending = if enforced && out_of_credit {
        "paused"
    } else if prepaid && bal + promo < low_balance {
        "low"
    } else {
        "ok"
    };
    // Grace counts down to a receive hold, so there is none while holds are off.
    let owes = filled(p.unpaid_since.as_deref());
    let receiving = if p.receive_held {
        "held"
    } else if owes && p.receive_hold {
        "grace"
    } else {
        "ok"
    };
    let this_month = format!("{month}-01");
    let month_total = if row.recharge_month.as_deref() == Some(this_month.as_str()) {
        amount(row.recharge_month_total_uc.as_deref().unwrap_or("0"))?
    } else {
        0
    };
    let cap = amount(
        row.recharge_month_cap_uc
            .as_deref()
            .unwrap_or("50000000000"),
    )?;
    let recharge = amount(row.recharge_amount_uc.as_deref().unwrap_or("2500000000"))?;
    let enabled = row.recharge_enabled.unwrap_or(false);
    let pending = filled(row.recharge_pending_attempt.as_deref());
    let auto_recharge = if !enabled {
        if filled(row.recharge_disabled_reason.as_deref()) {
            "failed"
        } else {
            "off"
        }
    } else if pending {
        "pending"
    } else if month_total + recharge > cap {
        "capped"
    } else {
        "on"
    };
    let sent = free_allowance(FREE_SENT_EMAILS, p.free_sent_left)?;
    let received = if manages {
        Some(free_allowance(FREE_RECEIVED_EMAILS, p.free_received_left)?)
    } else {
        None
    };
    // `Date.parse` of what billing_position wrote; a time it cannot read throws in toISOString there.
    let unpaid = if owes {
        let since = p.unpaid_since.as_deref().unwrap_or_default();
        Some(clock::ms_from_iso(since).ok_or_else(Failure::internal)?)
    } else {
        None
    };
    let later = |ms: i64, days: i64| clock::iso(ms + days * DAY_MS).ok_or_else(Failure::internal);
    let receive_hold_at = match unpaid {
        Some(ms) if p.receive_hold => Some(later(ms, 7)?),
        _ => None,
    };
    let write_off_at = unpaid.map(|ms| later(ms, 60)).transpose()?;
    let auto = if manages {
        let threshold = amount(row.recharge_threshold_uc.as_deref().unwrap_or("1000000000"))?;
        Some(AutoRecharge {
            enabled,
            threshold_cents: cents(threshold)?,
            amount_cents: cents(recharge)?,
            monthly_cap_cents: cents(cap)?,
            month_total_cents: cents(month_total)?,
            disabled_reason: row.recharge_disabled_reason.as_deref(),
            pending,
        })
    } else {
        None
    };
    let payment_method = match row.card_last4.as_deref() {
        Some(last4) if manages && !last4.is_empty() => Some(PaymentMethod {
            brand: row.card_brand.as_deref().unwrap_or("card"),
            last4,
            exp_month: row.card_exp_month.unwrap_or(0),
            exp_year: row.card_exp_year.unwrap_or(0),
        }),
        _ => None,
    };
    let summary = Summary {
        enforcement: &p.enforcement,
        mode: &p.mode,
        state: State {
            sending,
            receiving,
            auto_recharge,
        },
        balance: manages.then(|| Balance {
            paid: bal.to_string(),
            promo: promo.to_string(),
            unsettled: open.to_string(),
            available: available.to_string(),
        }),
        free: Free {
            month,
            emails: sent,
            sent,
            received,
            storage: Storage {
                limit_bytes: FREE_STORAGE_BYTES,
                aged_bytes: row.aged_bytes.as_deref().unwrap_or("0"),
            },
        },
        // This month's usage, settled or not, charged or not: a free workspace's usage is still measured.
        month_to_date: manages.then_some(MonthToDate {
            cost: p.month_would_be_uc.as_deref(),
        }),
        grace: Grace {
            unpaid_since: p.unpaid_since.as_deref(),
            receive_hold_at,
            write_off_at,
        },
        auto_recharge: auto,
        payment_method,
        prices: Prices {
            email_per_thousand: per_thousand_usd(EMAIL_UC),
            decision_per_thousand: per_thousand_usd(OMEN_UC),
            omen_per_thousand: per_thousand_usd(OMEN_UC),
            storage_per_gb_month: usd(STORAGE_UC_PER_GB_MONTH / UC_PER_CENT),
            free_emails: FREE_SENT_EMAILS,
            free_sent_emails: FREE_SENT_EMAILS,
            free_received_emails: FREE_RECEIVED_EMAILS,
            free_storage_bytes: FREE_STORAGE_BYTES,
            top_up_min_cents: MIN_TOP_UP_CENTS,
            currency: "USD",
        },
        top_up_url: format!("{public_url}/settings#billing"),
        free_plan: (p.mode == "exempt").then_some(FreePlan {
            until: row.free_until.as_deref(),
        }),
    };
    serde_json::to_string(&summary).map_err(|_| Failure::internal())
}

pub(crate) async fn get_billing(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_BILLING,
        &[&settings.multi_tenant],
        |key, row| {
            billing_actor(key, settings.multi_tenant, false)?;
            // A hosted installation answers here only with PUBLIC_URL set (Target::supported_by), and the statement
            // answers every key these checks let through with its position. Without either, nothing is guessed.
            let public_url = settings
                .public_url
                .as_deref()
                .ok_or_else(Failure::internal)?;
            let Some(position) = column::<Option<Value>>(row, "billing_pos")? else {
                return Err(Failure::internal());
            };
            billing_summary(
                position,
                &account(row)?,
                key.manages(),
                public_url,
                clock::unix_ms(),
            )
        },
    )
    .await
}

// ---------- GET /v1/billing/usage ----------

/// api/src/billing/routes.ts UsagePoint, in the order the statement's columns are in TypeScript.
#[derive(Debug, Deserialize, Serialize)]
struct UsagePoint {
    start: String,
    meter: String,
    quantity: String,
}

#[derive(Debug, Serialize)]
struct UsagePoints<'a> {
    data: &'a [UsagePoint],
}

/// The days asked for: `from` defaults to the first of this month and `to` to today (UTC), and `days` is
/// `(Date.parse(to) - Date.parse(from)) / 86_400_000`. Nothing when a day is not one this process can read.
struct Span {
    from: String,
    to: String,
    days: Option<i64>,
}

fn usage_span(query: &BillingUsageQuery, today: &str) -> Span {
    let from = query
        .from
        .clone()
        .unwrap_or_else(|| format!("{}-01", today.get(..7).unwrap_or_default()));
    let to = query.to.clone().unwrap_or_else(|| today.to_owned());
    let days = clock::days_from_date(&to)
        .zip(clock::days_from_date(&from))
        .map(|(to, from)| to - from);
    Span { from, to, days }
}

/// getBillingUsage's two refusals of a range, both on `from`.
fn range_refusal(days: i64, hourly: bool) -> Option<Failure> {
    let most = if hourly { 31 } else { 400 };
    let message = if days < 0 {
        "from must be on or before to."
    } else if days < most {
        return None;
    } else if hourly {
        "By the hour, ask for at most 31 days."
    } else {
        "Ask for at most 400 days."
    };
    let mut failure = Failure::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "VALIDATION_FAILED",
        message,
    );
    failure.field = Some("from");
    Some(failure)
}

fn usage_points(items: Value) -> Result<String, Failure> {
    let Value::Array(rows) = items else {
        return Err(Failure::internal());
    };
    let data = rows
        .into_iter()
        .map(parsed::<UsagePoint>)
        .collect::<Result<Vec<_>, _>>()?;
    serde_json::to_string(&UsagePoints { data: &data }).map_err(|_| Failure::internal())
}

pub(crate) async fn get_billing_usage(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &BillingUsageQuery,
) -> Read {
    let today = clock::now_iso();
    let span = usage_span(query, today.get(..10).unwrap_or_default());
    let hourly = query.granularity == "hour";
    let range_ok = span
        .days
        .is_some_and(|days| range_refusal(days, hourly).is_none());
    // decision is the omen meter: AI decisions.
    let meter = query
        .meter
        .as_deref()
        .map(|meter| if meter == "decision" { "omen" } else { meter });
    let (from, to) = if span.days.is_some() {
        (span.from.as_str(), span.to.as_str())
    } else {
        (EPOCH_DAY, EPOCH_DAY)
    };
    let granularity = query.granularity.as_str();
    run(
        db,
        settings,
        key_hash,
        &READ_GET_BILLING_USAGE,
        &[
            &settings.multi_tenant,
            &range_ok,
            &granularity,
            &from,
            &to,
            &meter,
        ],
        |key, row| {
            billing_actor(key, settings.multi_tenant, false)?;
            let days = span.days.ok_or_else(Failure::internal)?;
            if let Some(refusal) = range_refusal(days, hourly) {
                return Err(refusal);
            }
            usage_points(column(row, "items")?)
        },
    )
    .await
}

// ---------- GET /v1/billing/ledger ----------

/// api/src/billing/routes.ts LedgerRow as the statement read it. `detail` is the stored object, for the wording;
/// `public_detail` is the text of what publicDetail keeps of it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredEntry {
    id: String,
    at: String,
    kind: String,
    payment_id: Option<String>,
    invoice_url: Option<String>,
    expires_at: Option<String>,
    paid_uc: String,
    promo_uc: String,
    balance_after_uc: String,
    promo_after_uc: String,
    detail: Value,
    public_detail: String,
}

/// `value[name]` of what JSON.parse made: only an object has a member of that name.
fn prop<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.as_object().and_then(|members| members.get(name))
}

/// `typeof value === 'object' && value`: an object or an array.
fn object_like(value: &&Value) -> bool {
    value.is_object() || value.is_array()
}

/// JavaScript's `String(value)` (a template literal's), with nothing for a missing member.
fn js_string(value: Option<&Value>) -> String {
    match value {
        None => "undefined".to_owned(),
        Some(Value::Null) => "null".to_owned(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => {
            let written = number.to_string();
            js_json(&written).unwrap_or(written)
        }
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                other => js_string(Some(other)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".to_owned(),
    }
}

/// A whole number written in another base, as a JavaScript numeric string may be.
fn radix_number(digits: &str, radix: u32) -> f64 {
    if digits.is_empty() {
        return f64::NAN;
    }
    let mut value = 0.0_f64;
    for digit in digits.chars() {
        match digit.to_digit(radix) {
            Some(digit) => value = value * f64::from(radix) + f64::from(digit),
            None => return f64::NAN,
        }
    }
    value
}

/// JavaScript's `Number(text)`.
fn string_to_number(text: &str) -> f64 {
    let text = text.trim();
    match text {
        "" => return 0.0,
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(digits) = text.strip_prefix(prefix) {
            return radix_number(digits, radix);
        }
    }
    // Rust also reads "inf" and "nan", which JavaScript does not.
    let decimal = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b'e' | b'E' | b'+' | b'-'));
    if decimal {
        text.parse().unwrap_or(f64::NAN)
    } else {
        f64::NAN
    }
}

/// JavaScript's `Number(value ?? 0)`.
fn number_or_zero(value: Option<&Value>) -> f64 {
    match value {
        None | Some(Value::Null) => 0.0,
        Some(Value::Bool(flag)) => f64::from(u8::from(*flag)),
        Some(Value::Number(number)) => number.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(text)) => string_to_number(text),
        Some(list @ Value::Array(_)) => string_to_number(&js_string(Some(list))),
        Some(Value::Object(_)) => f64::NAN,
    }
}

/// `number.toLocaleString('en-US')`: digits grouped in threes, at most three decimals.
fn en_us(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value.is_infinite() {
        return format!("{sign}\u{221e}");
    }
    let fixed = format!("{:.3}", value.abs());
    let (whole, fraction) = fixed.split_once('.').unwrap_or((fixed.as_str(), ""));
    let fraction = fraction.trim_end_matches('0');
    let mut out = String::from(sign);
    for (at, digit) in whole.chars().enumerate() {
        if at > 0 && (whole.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    if !fraction.is_empty() {
        out.push('.');
        out.push_str(fraction);
    }
    out
}

/// routes.ts count: `Number(n ?? 0).toLocaleString('en-US')`.
fn count(value: Option<&Value>) -> String {
    en_us(number_or_zero(value))
}

/// A number JavaScript takes for true: not zero and not NaN.
fn truthy(value: f64) -> bool {
    value != 0.0 && !value.is_nan()
}

/// routes.ts when: "Nov 12, 13:00" in UTC on a 24-hour clock, or the time alone.
fn when(ms: i64, day: bool) -> String {
    let (_, month, date) = clock::civil_from_days(ms.div_euclid(DAY_MS));
    let time = ms.rem_euclid(DAY_MS);
    let clock_time = format!("{:02}:{:02}", time / 3_600_000, time / 60_000 % 60);
    if !day {
        return clock_time;
    }
    let name = usize::try_from(month - 1)
        .ok()
        .and_then(|index| MONTHS.get(index))
        .copied()
        .unwrap_or_default();
    format!("{name} {date}, {clock_time}")
}

/// routes.ts period: " Nov 12, 13:00–15:00 UTC" for the closed hours a settlement covered (billing_settle's
/// detail.from and detail.to, timestamps as jsonb writes them), or nothing.
fn period(from: Option<&Value>, to: Option<&Value>) -> String {
    let read = |value: Option<&Value>| value.and_then(Value::as_str).and_then(clock::ms_from_iso);
    let (Some(start), Some(end)) = (read(from), read(to)) else {
        return String::new();
    };
    if start.div_euclid(DAY_MS) == (end - 1).div_euclid(DAY_MS) {
        format!(" {}\u{2013}{} UTC", when(start, true), when(end, false))
    } else {
        format!(" {} \u{2013} {} UTC", when(start, true), when(end, true))
    }
}

/// routes.ts describe for a usage row: a month posted again at a later rate version, or what the hours metered.
fn usage_description(detail: &Value) -> String {
    if let Some(repriced) = prop(detail, "repriced").filter(object_like) {
        let month = js_string(prop(detail, "usageMonth"));
        return if prop(repriced, "decisionUc").is_some() {
            format!("Usage {month}: AI decisions refunded, as AI rules are free")
        } else {
            format!(
                "Usage {month}: repriced at {} sent and {} received free",
                count(prop(repriced, "freeSent")),
                count(prop(repriced, "freeReceived"))
            )
        };
    }
    let meters = prop(detail, "meters").filter(object_like).unwrap_or(detail);
    let quantity =
        |meter: &str| number_or_zero(prop(meters, meter).and_then(|of| prop(of, "quantity")));
    let mut parts: Vec<String> = Vec::new();
    let emails = quantity("send") + quantity("receive");
    if truthy(emails) {
        parts.push(format!("{} emails", en_us(emails)));
    }
    let decisions = quantity("omen");
    if truthy(decisions) {
        parts.push(format!("{} AI decisions", en_us(decisions)));
    }
    if truthy(quantity("storage")) {
        parts.push("stored mail".to_owned());
    }
    let own = quantity("byo_send") + quantity("byo_receive");
    if truthy(own) {
        parts.push(format!("{} emails on your AWS", en_us(own)));
    }
    let listed = if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join(", ")
    };
    let charged = if prop(detail, "charged") == Some(&Value::Bool(false)) {
        " (not charged)"
    } else {
        ""
    };
    format!(
        "Usage{}: {listed}{charged}",
        period(prop(detail, "from"), prop(detail, "to"))
    )
}

/// routes.ts describe: a ledger row in plain words. A kind the ledger's check does not allow is this server's failure.
fn describe(kind: &str, detail: &Value) -> Result<String, Failure> {
    let words = match kind {
        "usage" => usage_description(detail),
        "topup" => {
            if prop(detail, "recharge") == Some(&Value::Bool(true)) {
                "Auto-recharge".to_owned()
            } else {
                "Credit added".to_owned()
            }
        }
        "grant" => format!("Promotional credit from {PRODUCT_NAME}"),
        "adjustment" => format!("Adjustment by {PRODUCT_NAME}"),
        "refund_hold" => "Refund".to_owned(),
        "refund_release" => "Refund canceled: credit restored".to_owned(),
        "dispute" => "Card payment disputed".to_owned(),
        "dispute_reversal" => "Dispute closed in your favor: credit restored".to_owned(),
        "write_off" => "Unpaid balance written off".to_owned(),
        "expire" => "Credit expired, 12 months after purchase".to_owned(),
        _ => return Err(Failure::internal()),
    };
    Ok(words)
}

fn put<T: Serialize + ?Sized>(object: &mut Object, name: &str, value: &T) -> Result<(), Failure> {
    object.member(name, value).ok_or_else(Failure::internal)
}

/// api/src/billing/routes.ts LedgerEntry, in the order listBillingLedger writes it. The detail keeps the order
/// JavaScript lists its members in.
fn ledger_entry(row: &StoredEntry) -> Result<String, Failure> {
    let (paid, promo) = (amount(&row.paid_uc)?, amount(&row.promo_uc)?);
    let after = amount(&row.balance_after_uc)? + amount(&row.promo_after_uc)?;
    let detail = js_json(&row.public_detail).ok_or_else(Failure::internal)?;
    let mut entry = Object::open();
    put(&mut entry, "id", &row.id)?;
    put(&mut entry, "at", &row.at)?;
    put(&mut entry, "kind", &row.kind)?;
    put(&mut entry, "amount", &(paid + promo).to_string())?;
    put(&mut entry, "paid", &row.paid_uc)?;
    put(&mut entry, "promo", &row.promo_uc)?;
    put(&mut entry, "balanceAfter", &after.to_string())?;
    put(
        &mut entry,
        "description",
        &describe(&row.kind, &row.detail)?,
    )?;
    entry.raw("detail", &detail);
    put(&mut entry, "paymentId", &row.payment_id)?;
    put(&mut entry, "invoiceUrl", &row.invoice_url)?;
    put(&mut entry, "expiresAt", &row.expires_at)?;
    Ok(entry.close())
}

/// One page of the ledger: the cursor is the last shown row's ID.
fn ledger_page(items: Value, limit: i64) -> Result<String, Failure> {
    let (rows, more) = shown(items, limit)?;
    let entries = rows
        .into_iter()
        .map(|row| {
            let row: StoredEntry = parsed(row)?;
            let written = ledger_entry(&row)?;
            Ok((row.id, written))
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    build_bounded_page_json(&entries, more, usize::MAX, |last| Some(last.to_owned()))
        .ok_or_else(Failure::internal)
}

pub(crate) async fn list_billing_ledger(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &BillingLedgerQuery,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_BILLING_LEDGER,
        &[&settings.multi_tenant, &query.limit, &query.cursor],
        |key, row| {
            billing_actor(key, settings.multi_tenant, true)?;
            ledger_page(column(row, "items")?, query.limit)
        },
    )
    .await
}

// ---------- GET /v1/billing/payments and /v1/billing/payments/{id} ----------

/// api/src/billing/stripe/client.ts PaymentRow as the statement read it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredPayment {
    id: String,
    kind: String,
    status: String,
    amount_uc: String,
    charged_cents: Option<i32>,
    tax_cents: Option<i32>,
    card_brand: Option<String>,
    card_last4: Option<String>,
    invoice_url: Option<String>,
    invoice_pdf: Option<String>,
    receipt_url: Option<String>,
    failure_code: Option<String>,
    failure_message: Option<String>,
    at_text: String,
}

/// api/src/billing/routes.ts Payment, in the order paymentView writes it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Payment {
    id: String,
    at: String,
    kind: String,
    status: String,
    amount_cents: i64,
    tax_cents: Option<i32>,
    total_cents: Option<i32>,
    card: Option<Card>,
    invoice_url: Option<String>,
    invoice_pdf: Option<String>,
    receipt_url: Option<String>,
    failure: Option<PaymentFailure>,
}

#[derive(Debug, Serialize)]
struct Card {
    brand: String,
    last4: String,
}

#[derive(Debug, Serialize)]
struct PaymentFailure {
    code: String,
    message: String,
}

/// stripe/client.ts paymentView. A card shows once either of its fields is there; only a missing brand reads "card".
fn payment_view(row: StoredPayment) -> Result<Payment, Failure> {
    if !PAYMENT_KINDS.contains(&row.kind.as_str())
        || !PAYMENT_STATUSES.contains(&row.status.as_str())
    {
        return Err(Failure::internal());
    }
    let at = iso_req(&row.at_text)?;
    let amount_cents = cents(amount(&row.amount_uc)?)?;
    let card = if filled(row.card_last4.as_deref()) || filled(row.card_brand.as_deref()) {
        Some(Card {
            brand: row.card_brand.unwrap_or_else(|| "card".to_owned()),
            last4: row.card_last4.unwrap_or_default(),
        })
    } else {
        None
    };
    let failure = match row.failure_code {
        Some(code) if !code.is_empty() => {
            let message = row.failure_message.unwrap_or_else(|| code.clone());
            Some(PaymentFailure { code, message })
        }
        _ => None,
    };
    Ok(Payment {
        id: row.id,
        at,
        kind: row.kind,
        status: row.status,
        amount_cents,
        tax_cents: row.tax_cents,
        total_cents: row.charged_cents,
        card,
        invoice_url: row.invoice_url,
        invoice_pdf: row.invoice_pdf,
        receipt_url: row.receipt_url,
        failure,
    })
}

/// stripe/client.ts listPayments: the cursor is the last shown row's time, as Postgres wrote it, and ID.
fn payments_page(items: Value, limit: i64) -> Result<String, Failure> {
    let (rows, more) = shown(items, limit)?;
    let rows = rows
        .into_iter()
        .map(parsed::<StoredPayment>)
        .collect::<Result<Vec<_>, _>>()?;
    let next = if more {
        rows.last()
            .map(|last| encode_pipe_cursor(&last.at_text, &last.id))
    } else {
        None
    };
    let data = rows
        .into_iter()
        .map(payment_view)
        .collect::<Result<Vec<_>, _>>()?;
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

fn payment_body(item: Value) -> Result<String, Failure> {
    let payment = payment_view(parsed(item)?)?;
    serde_json::to_string(&payment).map_err(|_| Failure::internal())
}

pub(crate) async fn list_billing_payments(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &BillingPaymentsQuery,
) -> Read {
    let cursor_at = query.cursor.as_ref().map(|cursor| cursor.at.as_str());
    let cursor_id = query.cursor.as_ref().map(|cursor| cursor.id.as_str());
    run(
        db,
        settings,
        key_hash,
        &READ_LIST_BILLING_PAYMENTS,
        &[&settings.multi_tenant, &query.limit, &cursor_at, &cursor_id],
        |key, row| {
            billing_actor(key, settings.multi_tenant, true)?;
            payments_page(column(row, "items")?, query.limit)
        },
    )
    .await
}

pub(crate) async fn get_billing_payment(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &READ_GET_BILLING_PAYMENT,
        &[&settings.multi_tenant, &id],
        |key, row| {
            billing_actor(key, settings.multi_tenant, true)?;
            let Some(item) = column::<Option<Value>>(row, "item")? else {
                return Err(not_found("Payment"));
            };
            payment_body(item)
        },
    )
    .await
}

// ---------- GET /v1/usage ----------

/// api/src/billing/usage.ts Usage, in the order the handler writes it.
#[derive(Debug, Serialize)]
struct Usage<'a> {
    billing: UsageBilling<'a>,
    pricing: Pricing,
    month: Month<'a>,
    daily: Option<Daily>,
    steps: [Step; 1],
    simulated: bool,
}

#[derive(Debug, Serialize)]
struct UsageBilling<'a> {
    enabled: bool,
    enforcement: &'a str,
}

/// usage.ts PRICING.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Pricing {
    currency: &'static str,
    per_thousand: f64,
    free_emails: i64,
    free_sent_emails: i64,
    free_received_emails: i64,
    free_storage_bytes: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Month<'a> {
    from: &'a str,
    sent: i32,
    received: Option<i32>,
    billed_sent: i32,
    billed_received: Option<i32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Daily {
    cap: Option<i64>,
    used: i64,
    reset_at: Option<String>,
    step: Option<i64>,
}

#[derive(Debug, Serialize)]
struct Step {
    cap: i64,
    requires: &'static str,
}

/// What the usage statement counted. The received counts are null for a key that may not read every received message.
#[derive(Debug)]
struct Counts {
    sent: i32,
    received: Option<i32>,
    billed_sent: Option<i32>,
    billed_received: Option<i32>,
}

/// api/src/sending/hosted-sending.ts HostedAllowance, for what getUsage shows of it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredAllowance {
    cap: Option<i64>,
    used: Value,
    reset_at: Option<String>,
}

/// `Number(used)` of the recipients hosted_allowance_read summed: a whole number, written as a number or as text.
fn whole(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64().or_else(|| {
            let float = number.as_f64()?;
            if float.fract() == 0.0 && float.abs() < 9e15 {
                format!("{float:.0}").parse().ok()
            } else {
                None
            }
        }),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// The rolling daily limit. A cap that matches no step was set by the score, a warning or an operator; none is past
/// every step.
fn daily(allowance: Value) -> Result<Daily, Failure> {
    let stored: StoredAllowance = parsed(allowance)?;
    let reset_at = stored
        .reset_at
        .as_deref()
        .filter(|at| !at.is_empty())
        .map(iso_any)
        .transpose()?;
    Ok(Daily {
        cap: stored.cap,
        used: whole(&stored.used).ok_or_else(Failure::internal)?,
        reset_at,
        step: (stored.cap == Some(EVALUATION_LIMIT)).then_some(0),
    })
}

/// usage.ts compute. `receiving` is actorMailAccess as an administrator: a key with full access on no sender domain.
fn usage_body(
    counts: &Counts,
    allowance: Option<Value>,
    enforcement: Option<&str>,
    receiving: bool,
    month: &str,
    simulated: bool,
) -> Result<String, Failure> {
    let enforcement = enforcement.unwrap_or("off");
    if !ENFORCEMENTS.contains(&enforcement) {
        return Err(Failure::internal());
    }
    let daily = match allowance {
        None | Some(Value::Null) => None,
        Some(allowance) => Some(daily(allowance)?),
    };
    let usage = Usage {
        billing: UsageBilling {
            enabled: enforcement == "enforce",
            enforcement,
        },
        pricing: Pricing {
            currency: "USD",
            // `Number(RATES.emailUc) * 1000 / 100_000_000`: 20,000 µ¢ an email is $0.20 per 1,000.
            per_thousand: 20_000.0 * 1000.0 / 100_000_000.0,
            free_emails: FREE_SENT_EMAILS,
            free_sent_emails: FREE_SENT_EMAILS,
            free_received_emails: FREE_RECEIVED_EMAILS,
            free_storage_bytes: FREE_STORAGE_BYTES,
        },
        month: Month {
            from: month,
            sent: counts.sent,
            received: receiving.then(|| counts.received.unwrap_or(0)),
            billed_sent: counts.billed_sent.unwrap_or(0),
            billed_received: receiving.then(|| counts.billed_received.unwrap_or(0)),
        },
        daily,
        steps: [Step {
            cap: EVALUATION_LIMIT,
            requires: STEP_REQUIRES,
        }],
        simulated,
    };
    serde_json::to_string(&usage).map_err(|_| Failure::internal())
}

pub(crate) async fn get_usage(db: &Database, settings: &Owned, key_hash: &str) -> Read {
    // `new Date(Date.UTC(year, month, 1)).toISOString()`.
    let month = clock::iso(clock::unix_ms()).and_then(|now| {
        now.get(..7)
            .map(|month| format!("{month}-01T00:00:00.000Z"))
    });
    let since = month.as_deref().unwrap_or(EPOCH_ISO);
    let headroom = settings.daily_headroom_percent.as_deref().unwrap_or("10");
    run(
        db,
        settings,
        key_hash,
        &READ_GET_USAGE,
        &[&settings.multi_tenant, &since, &headroom],
        |key, row| {
            usage_actor(key, settings.multi_tenant)?;
            let month = month.as_deref().ok_or_else(Failure::internal)?;
            // A hosted installation answers here only with ENABLE_LIVE_SES read (Target::supported_by), and the
            // statement counts for every key these checks let through. Without either, nothing is guessed.
            let live = settings.live_enabled.ok_or_else(Failure::internal)?;
            let Some(sent) = column::<Option<i32>>(row, "sent")? else {
                return Err(Failure::internal());
            };
            let counts = Counts {
                sent,
                received: column(row, "received")?,
                billed_sent: column(row, "billed_sent")?,
                billed_received: column(row, "billed_received")?,
            };
            let enforcement: Option<String> = column(row, "enforcement")?;
            // api/src/core/ses.ts isSimulatedSes.
            let simulated = !live || !settings.aws_configured;
            usage_body(
                &counts,
                column(row, "allowance")?,
                enforcement.as_deref(),
                key.manages(),
                month,
                simulated,
            )
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::*;
    use crate::auth::tests::key;
    use crate::reads::{PipeCursor, decode_pipe_cursor};

    const FULL_ACCESS_KEY: &str = "create one in the dashboard under API keys → Create key → Full access, or with a full-access key via POST /v1/api-keys";

    /// Every `$n` a statement names.
    fn placeholders(sql: &str) -> BTreeSet<usize> {
        let mut found = BTreeSet::new();
        let mut rest = sql;
        while let Some(at) = rest.find('$') {
            rest = &rest[at + 1..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(number) = digits.parse() {
                found.insert(number);
            }
        }
        found
    }

    /// What this module adds to the shared statement: the LATERAL payload.
    fn payload(statement: &Statement) -> &str {
        statement
            .sql
            .split_once("LEFT JOIN LATERAL (")
            .map(|(_, payload)| payload)
            .unwrap()
    }

    fn at(text: &str) -> i64 {
        clock::ms_from_iso(text).unwrap()
    }

    fn body(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn every_statement_is_registered_once_and_binds_each_parameter() {
        let names: Vec<_> = statements()
            .iter()
            .map(|statement| statement.name)
            .collect();
        assert_eq!(
            names,
            [
                "read_get_billing",
                "read_get_billing_usage",
                "read_list_billing_ledger",
                "read_list_billing_payments",
                "read_get_billing_payment",
                "read_get_usage",
            ]
        );
        for statement in statements() {
            let expected: BTreeSet<usize> = (1..=statement.params.len()).collect();
            assert_eq!(placeholders(statement.sql), expected, "{}", statement.name);
            let own: BTreeSet<usize> = (4..=statement.params.len()).collect();
            assert!(
                placeholders(payload(statement)).is_superset(&own),
                "{}",
                statement.name
            );
            assert_eq!(
                statement.params[..3],
                [Type::INT4, Type::TEXT, Type::TEXT],
                "{}",
                statement.name
            );
            // Every route here is hosted only: `$4` is the installation's multi-tenancy.
            assert_eq!(statement.params[3], Type::BOOL, "{}", statement.name);
        }
        assert_eq!(READ_GET_BILLING.params.len(), 4);
        assert_eq!(
            READ_GET_BILLING_USAGE.params[4..],
            [Type::BOOL, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT]
        );
        assert_eq!(
            READ_LIST_BILLING_LEDGER.params[4..],
            [Type::INT8, Type::INT8]
        );
        assert_eq!(
            READ_LIST_BILLING_PAYMENTS.params[4..],
            [Type::INT8, Type::TEXT, Type::TEXT]
        );
        assert_eq!(READ_GET_BILLING_PAYMENT.params[4..], [Type::TEXT]);
        assert_eq!(READ_GET_USAGE.params[4..], [Type::TEXT, Type::TEXT]);
    }

    #[test]
    fn every_payload_is_gated_and_reads_no_secret() {
        for statement in statements() {
            let payload = payload(statement);
            assert!(payload.contains(auth_ok!()), "{}", statement.name);
            for gate in [
                "$4::bool",
                "jsonb_array_length(credential.domains) = 0",
                "credential.permissions ? 'manage'",
            ] {
                assert!(payload.contains(gate), "{} lacks {gate}", statement.name);
            }
            for never in [
                "touched",
                "hash",
                "stripe_",
                "checkout_url",
                "card_fingerprint",
                "role_arn",
                "external_id",
                ".actor",
            ] {
                assert!(!payload.contains(never), "{} names {never}", statement.name);
            }
            // The credential's and the budget's own columns keep their names.
            for taken in [
                " AS key_id",
                " AS workspace_id",
                " AS permissions",
                " AS domains",
                " AS expires_at",
                " AS revoked_at",
                " AS ended",
                " AS used",
            ] {
                assert!(!payload.contains(taken), "{} takes{taken}", statement.name);
            }
        }
        // An agent's setup key is refused billing, and reads usage.
        for billing in &STATEMENTS[..5] {
            assert!(
                payload(billing).contains("NOT credential.agent_setup"),
                "{}",
                billing.name
            );
        }
        assert!(!payload(&READ_GET_USAGE).contains("agent_setup"));
        // The ledger and payments are a full-access key's: reading is not enough.
        for managed in &STATEMENTS[2..5] {
            assert!(
                !payload(managed).contains("credential.permissions ? 'read'"),
                "{}",
                managed.name
            );
        }
        // The position is read once and behind the gate; an out-of-range usage request scans nothing.
        let billing = payload(&READ_GET_BILLING);
        assert_eq!(billing.matches("billing_position(").count(), 1);
        assert_eq!(billing.matches(auth_ok!()).count(), 2);
        assert!(payload(&READ_GET_BILLING_USAGE).contains("AND $5::bool"));
        // The allowance is read as TypeScript reads it for display, at the evaluation's limit.
        assert!(payload(&READ_GET_USAGE).contains(&format!(
            "hosted_allowance_read(credential.workspace_id, 1, 0, {EVALUATION_LIMIT}, NULL, NULL, $6::text::numeric)"
        )));
    }

    #[test]
    fn billing_refuses_in_typescripts_order() {
        // A key limited to sender domains first, whatever else is true of it or of the installation.
        let refused = billing_actor(&key(&["manage"], &["example.com"]), false, false).unwrap_err();
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(
            refused.message,
            format!(
                "This key is limited to the sender domain example.com. Billing needs a full-access key: {FULL_ACCESS_KEY}."
            )
        );
        assert_eq!(
            refused.required.unwrap().header,
            r#"scope="workspace"; person=admin"#
        );

        // Then an agent's setup key, before the 404 of a self-hosted installation.
        let mut agent = key(&["manage"], &[]);
        agent.agent_setup = true;
        for hosted in [false, true] {
            let refused = billing_actor(&agent, hosted, false).unwrap_err();
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            assert_eq!(refused.code, "PERMISSION_DENIED");
            assert_eq!(
                refused.message,
                "A key an agent received at setup can't read or change billing. An owner or admin does that in the dashboard (Settings → Billing)."
            );
            assert_eq!(refused.required.unwrap().header, "person=admin");
        }

        // Self-hosted: 404 before the key's permissions are looked at.
        for manage in [false, true] {
            let missing = billing_actor(&key(&["send"], &[]), false, manage).unwrap_err();
            assert_eq!(missing.status, StatusCode::NOT_FOUND);
            assert_eq!(missing.code, "NOT_FOUND");
            assert_eq!(missing.message, "Endpoint was not found.");
        }

        let refused = billing_actor(&key(&["send"], &[]), true, false).unwrap_err();
        assert_eq!(refused.code, "PERMISSION_DENIED");
        assert_eq!(
            refused.message,
            format!(
                "This key can only send. Add Read to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}."
            )
        );
        assert_eq!(refused.required.unwrap().header, "person=admin");

        let refused = billing_actor(&key(&["read"], &[]), true, true).unwrap_err();
        assert_eq!(refused.code, "PERMISSION_DENIED");
        assert_eq!(
            refused.message,
            format!(
                "This key can only read. Make it Full access in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}."
            )
        );
        assert_eq!(refused.required.unwrap().header, "person=admin");

        assert_eq!(billing_actor(&key(&["read"], &[]), true, false), Ok(()));
        assert_eq!(billing_actor(&key(&["manage"], &[]), true, false), Ok(()));
        assert_eq!(billing_actor(&key(&["manage"], &[]), true, true), Ok(()));
    }

    #[test]
    fn usage_refuses_in_typescripts_order() {
        let refused = usage_actor(&key(&["send"], &["example.com"]), false).unwrap_err();
        assert_eq!(refused.code, "UNRESTRICTED_KEY_REQUIRED");
        assert_eq!(
            refused.message,
            format!(
                "This key can only send from example.com. Workspace-wide numbers need a full-access key: {FULL_ACCESS_KEY}. Needs Sent mail: read on the whole workspace."
            )
        );
        assert_eq!(
            refused.required.unwrap().header,
            r#"sent_mail=read; scope="workspace""#
        );

        let missing = usage_actor(&key(&["send"], &[]), false).unwrap_err();
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        assert_eq!(missing.message, "Endpoint was not found.");

        let refused = usage_actor(&key(&["send"], &[]), true).unwrap_err();
        assert_eq!(refused.code, "PERMISSION_DENIED");
        assert_eq!(
            refused.message,
            format!(
                "This key can only send. Add Read to it in the dashboard (API keys → Edit; it keeps its secret), or use a full-access key: {FULL_ACCESS_KEY}. Needs Sent mail: read."
            )
        );
        assert_eq!(refused.required.unwrap().header, "sent_mail=read");

        // An agent's setup key reads usage: only billing refuses it.
        let mut agent = key(&["read"], &[]);
        agent.agent_setup = true;
        assert_eq!(usage_actor(&agent, true), Ok(()));
        assert_eq!(usage_actor(&key(&["manage"], &[]), true), Ok(()));
    }

    fn position() -> Value {
        json!({
            "mode": "prepaid", "enforcement": "enforce", "balanceUc": "1500000000", "promoUc": "250000000",
            "openUc": "40000", "availableUc": "1749960000", "freeSentLeft": 0, "freeReceivedLeft": 19990,
            "freeEmailsLeft": 0, "monthCostUc": "40000", "monthWouldBeUc": "40000", "unpaidSince": null,
            "receiveHold": false, "receiveHeld": false, "canRecharge": true, "thresholdUc": "1000000000"
        })
    }

    fn with_card() -> Account {
        Account {
            recharge_enabled: Some(true),
            recharge_threshold_uc: Some("1000000000".into()),
            recharge_amount_uc: Some("2500000000".into()),
            recharge_month_cap_uc: Some("50000000000".into()),
            recharge_month: Some("2026-12-01".into()),
            recharge_month_total_uc: Some("5000000000".into()),
            card_brand: Some("visa".into()),
            card_last4: Some("4242".into()),
            card_exp_month: Some(4),
            card_exp_year: Some(2030),
            ..Account::default()
        }
    }

    const NOW: &str = "2026-12-18T10:00:00.000Z";
    const ORIGIN: &str = "https://app.example";

    /// The summary a full-access key reads of `position()` after `change`, for the account `row`.
    fn summarized(change: &dyn Fn(&mut Value), row: &Account) -> Value {
        let mut position = position();
        change(&mut position);
        body(&billing_summary(position, row, true, ORIGIN, at(NOW)).unwrap())
    }

    #[test]
    fn a_billing_summary_is_written_as_typescript_writes_it() {
        let written = billing_summary(position(), &with_card(), true, ORIGIN, at(NOW)).unwrap();
        assert_eq!(
            written,
            concat!(
                r#"{"enforcement":"enforce","mode":"prepaid","#,
                r#""state":{"sending":"ok","receiving":"ok","autoRecharge":"on"},"#,
                r#""balance":{"paid":"1500000000","promo":"250000000","unsettled":"40000","available":"1749960000"},"#,
                r#""free":{"month":"2026-12","emails":{"limit":5000,"used":5000,"left":0},"#,
                r#""sent":{"limit":5000,"used":5000,"left":0},"received":{"limit":20000,"used":10,"left":19990},"#,
                r#""storage":{"limitBytes":1000000000,"agedBytes":"0"}},"#,
                r#""monthToDate":{"cost":"40000"},"#,
                r#""grace":{"unpaidSince":null,"receiveHoldAt":null,"writeOffAt":null},"#,
                r#""autoRecharge":{"enabled":true,"thresholdCents":1000,"amountCents":2500,"monthlyCapCents":50000,"#,
                r#""monthTotalCents":5000,"disabledReason":null,"pending":false},"#,
                r#""paymentMethod":{"brand":"visa","last4":"4242","expMonth":4,"expYear":2030},"#,
                r#""prices":{"emailPerThousand":"0.20","decisionPerThousand":"0.00","omenPerThousand":"0.00","#,
                r#""storagePerGbMonth":"0.25","freeEmails":5000,"freeSentEmails":5000,"freeReceivedEmails":20000,"#,
                r#""freeStorageBytes":1000000000,"topUpMinCents":2000,"currency":"USD"},"#,
                r#""topUpUrl":"https://app.example/settings#billing","freePlan":null}"#
            )
        );
    }

    #[test]
    fn a_reader_sees_no_amounts_and_no_received_allowance() {
        let written = billing_summary(position(), &with_card(), false, ORIGIN, at(NOW)).unwrap();
        let summary = body(&written);
        for hidden in ["balance", "monthToDate", "autoRecharge", "paymentMethod"] {
            assert_eq!(summary[hidden], Value::Null, "{hidden}");
        }
        assert_eq!(summary["free"]["received"], Value::Null);
        assert_eq!(
            summary["free"]["sent"],
            json!({"limit": 5000, "used": 5000, "left": 0})
        );
        assert_eq!(
            summary["state"],
            json!({"sending": "ok", "receiving": "ok", "autoRecharge": "on"})
        );
    }

    #[test]
    fn a_billing_summary_states_what_the_balance_allows() {
        let plain = Account::default();

        // Enforced and prepaid: paused below zero, or with less than one email's price and no free sends left.
        let paused = summarized(&|p| p["availableUc"] = json!("-1"), &plain);
        assert_eq!(paused["state"]["sending"], "paused");
        let paused = summarized(&|p| p["availableUc"] = json!("19999"), &plain);
        assert_eq!(paused["state"]["sending"], "paused");
        let free_left = summarized(
            &|p| {
                p["availableUc"] = json!("19999");
                p["freeSentLeft"] = json!(1);
            },
            &plain,
        );
        assert_eq!(free_left["state"]["sending"], "ok");
        // Not enforced: never paused, low under the account's (or the default $5) threshold.
        let low = summarized(
            &|p| {
                p["enforcement"] = json!("shadow");
                p["balanceUc"] = json!("499999999");
                p["promoUc"] = json!("0");
                p["availableUc"] = json!("-5");
            },
            &plain,
        );
        assert_eq!(low["state"]["sending"], "low");
        // No account row: auto-recharge is off with the defaults, and there is no card.
        assert_eq!(low["state"]["autoRecharge"], "off");
        assert_eq!(
            low["autoRecharge"],
            json!({"enabled": false, "thresholdCents": 1000, "amountCents": 2500, "monthlyCapCents": 50000,
                "monthTotalCents": 0, "disabledReason": null, "pending": false})
        );
        assert_eq!(low["paymentMethod"], Value::Null);

        let failed = Account {
            recharge_disabled_reason: Some("card_declined".into()),
            ..Account::default()
        };
        assert_eq!(
            summarized(&|_| {}, &failed)["state"]["autoRecharge"],
            "failed"
        );
        let pending = Account {
            recharge_pending_attempt: Some("bpa_1".into()),
            ..with_card()
        };
        let summary = summarized(&|_| {}, &pending);
        assert_eq!(summary["state"]["autoRecharge"], "pending");
        assert_eq!(summary["autoRecharge"]["pending"], true);
        // $475 this month and $25 more reaches the $500 limit exactly; any more of it is over.
        let at_cap = Account {
            recharge_month_total_uc: Some("47500000000".into()),
            ..with_card()
        };
        assert_eq!(summarized(&|_| {}, &at_cap)["state"]["autoRecharge"], "on");
        let capped = Account {
            recharge_month_total_uc: Some("47501000000".into()),
            ..with_card()
        };
        assert_eq!(
            summarized(&|_| {}, &capped)["state"]["autoRecharge"],
            "capped"
        );
        // Another month's total does not count.
        let earlier = Account {
            recharge_month: Some("2026-11-01".into()),
            recharge_month_total_uc: Some("50000000000".into()),
            ..with_card()
        };
        let summary = summarized(&|_| {}, &earlier);
        assert_eq!(summary["state"]["autoRecharge"], "on");
        assert_eq!(summary["autoRecharge"]["monthTotalCents"], 0);
    }

    #[test]
    fn grace_counts_from_the_unpaid_time_and_a_free_workspace_has_a_plan() {
        let plain = Account::default();
        let owed = summarized(
            &|p| {
                p["unpaidSince"] = json!("2026-12-01T00:00:00.5+00:00");
                p["receiveHold"] = json!(true);
            },
            &plain,
        );
        assert_eq!(owed["state"]["receiving"], "grace");
        assert_eq!(
            owed["grace"],
            json!({"unpaidSince": "2026-12-01T00:00:00.5+00:00", "receiveHoldAt": "2026-12-08T00:00:00.500Z",
                "writeOffAt": "2027-01-30T00:00:00.500Z"})
        );
        // While the installation holds no received mail there is no grace to count down, only the write-off.
        let unheld = summarized(
            &|p| p["unpaidSince"] = json!("2026-12-01T00:00:00+00:00"),
            &plain,
        );
        assert_eq!(unheld["state"]["receiving"], "ok");
        assert_eq!(unheld["grace"]["receiveHoldAt"], Value::Null);
        assert_eq!(unheld["grace"]["writeOffAt"], "2027-01-30T00:00:00.000Z");
        let held = summarized(
            &|p| {
                p["unpaidSince"] = json!("2026-12-01T00:00:00+00:00");
                p["receiveHold"] = json!(true);
                p["receiveHeld"] = json!(true);
            },
            &plain,
        );
        assert_eq!(held["state"]["receiving"], "held");

        let free = Account {
            free_until: Some("2027-06-01T00:00:00Z".into()),
            ..Account::default()
        };
        let exempt = summarized(&|p| p["mode"] = json!("exempt"), &free);
        assert_eq!(exempt["mode"], "exempt");
        assert_eq!(exempt["freePlan"], json!({"until": "2027-06-01T00:00:00Z"}));
        // A free workspace is never paused or low for its balance.
        let exempt = summarized(
            &|p| {
                p["mode"] = json!("exempt");
                p["availableUc"] = json!("-1");
                p["balanceUc"] = json!("-1");
                p["promoUc"] = json!("0");
            },
            &plain,
        );
        assert_eq!(exempt["state"]["sending"], "ok");
        assert_eq!(exempt["freePlan"], json!({"until": null}));

        // A position outside what billing_position writes is a failure, not a guess.
        for (member, value) in [
            ("mode", json!("invoiced")),
            ("enforcement", json!("on")),
            ("balanceUc", json!("1.5")),
            ("unpaidSince", json!("yesterday")),
        ] {
            let mut position = position();
            position[member] = value;
            let failed = billing_summary(position, &plain, true, ORIGIN, at(NOW)).unwrap_err();
            assert_eq!(failed.status, StatusCode::INTERNAL_SERVER_ERROR, "{member}");
        }
    }

    fn usage_query(from: Option<&str>, to: Option<&str>) -> BillingUsageQuery {
        BillingUsageQuery {
            from: from.map(str::to_owned),
            to: to.map(str::to_owned),
            granularity: "day".to_owned(),
            meter: None,
        }
    }

    #[test]
    fn usage_days_default_to_this_month_and_are_bounded() {
        let span = usage_span(&usage_query(None, None), "2026-12-18");
        assert_eq!(
            (span.from.as_str(), span.to.as_str(), span.days),
            ("2026-12-01", "2026-12-18", Some(17))
        );
        let span = usage_span(
            &usage_query(Some("2026-12-02"), Some("2026-12-01")),
            "2026-12-18",
        );
        assert_eq!(span.days, Some(-1));
        assert_eq!(usage_span(&usage_query(None, None), "").days, None);

        let refused = range_refusal(-1, false).unwrap();
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code, "VALIDATION_FAILED");
        assert_eq!(refused.message, "from must be on or before to.");
        assert_eq!(refused.field, Some("from"));
        assert_eq!(range_refusal(0, true), None);
        assert_eq!(range_refusal(30, true), None);
        let refused = range_refusal(31, true).unwrap();
        assert_eq!(refused.message, "By the hour, ask for at most 31 days.");
        assert_eq!(refused.field, Some("from"));
        assert_eq!(range_refusal(399, false), None);
        let refused = range_refusal(400, false).unwrap();
        assert_eq!(refused.message, "Ask for at most 400 days.");
    }

    #[test]
    fn usage_points_keep_typescripts_member_order() {
        let items = json!([
            {"meter": "send", "start": "2026-12-01T00:00:00Z", "quantity": "12"},
            {"meter": "storage", "start": "2026-12-01T00:00:00Z", "quantity": "-3"}
        ]);
        assert_eq!(
            usage_points(items).unwrap(),
            concat!(
                r#"{"data":[{"start":"2026-12-01T00:00:00Z","meter":"send","quantity":"12"},"#,
                r#"{"start":"2026-12-01T00:00:00Z","meter":"storage","quantity":"-3"}]}"#
            )
        );
        assert_eq!(usage_points(json!([])).unwrap(), r#"{"data":[]}"#);
        assert!(usage_points(Value::Null).is_err());
    }

    #[test]
    fn numbers_read_and_print_as_javascript_does() {
        for (value, written) in [
            (0.0, "0"),
            (999.0, "999"),
            (1000.0, "1,000"),
            (1_234_567.0, "1,234,567"),
            (-1234.5, "-1,234.5"),
            (1234.5678, "1,234.568"),
            (f64::NAN, "NaN"),
        ] {
            assert_eq!(en_us(value), written);
        }
        assert_eq!(string_to_number(" 42 "), 42.0);
        assert_eq!(string_to_number(""), 0.0);
        assert_eq!(string_to_number("1e3"), 1000.0);
        assert_eq!(string_to_number("0x10"), 16.0);
        assert!(string_to_number("abc").is_nan());
        assert!(string_to_number("nan").is_nan());
        assert!(string_to_number("inf").is_nan());
        assert_eq!(number_or_zero(None), 0.0);
        assert_eq!(number_or_zero(Some(&Value::Null)), 0.0);
        assert_eq!(number_or_zero(Some(&json!(true))), 1.0);
        assert_eq!(number_or_zero(Some(&json!("34"))), 34.0);
        assert_eq!(number_or_zero(Some(&json!([5]))), 5.0);
        assert!(number_or_zero(Some(&json!({}))).is_nan());
        assert_eq!(js_string(None), "undefined");
        assert_eq!(js_string(Some(&Value::Null)), "null");
        assert_eq!(js_string(Some(&json!("2026-11"))), "2026-11");
        assert_eq!(js_string(Some(&json!(12))), "12");
        assert_eq!(js_string(Some(&json!([1, null, "a"]))), "1,,a");
    }

    #[test]
    fn a_ledger_row_is_described_in_plain_words() {
        let usage = json!({
            "meters": {"send": {"quantity": 1200}, "receive": {"quantity": "34"}, "omen": {"quantity": 5},
                "storage": {"quantity": 0}},
            "charged": false, "from": "2026-11-12T13:00:00+00:00", "to": "2026-11-12T15:00:00+00:00",
            "usageMonth": "2026-11"
        });
        assert_eq!(
            describe("usage", &usage).unwrap(),
            "Usage Nov 12, 13:00\u{2013}15:00 UTC: 1,234 emails, 5 AI decisions (not charged)"
        );
        // Hours that end at midnight are still one day's; past it both ends carry their day.
        let to_midnight =
            json!({"from": "2026-11-12T23:00:00+00:00", "to": "2026-11-13T00:00:00+00:00"});
        assert_eq!(
            describe("usage", &to_midnight).unwrap(),
            "Usage Nov 12, 23:00\u{2013}00:00 UTC: none"
        );
        let two_days = json!({"from": "2026-11-12T23:00:00+00:00", "to": "2026-11-13T01:00:00+00:00",
            "meters": {"storage": {"quantity": 9}}, "charged": true});
        assert_eq!(
            describe("usage", &two_days).unwrap(),
            "Usage Nov 12, 23:00 \u{2013} Nov 13, 01:00 UTC: stored mail"
        );
        // Before the meters had a member of their own they were the detail's.
        let earlier = json!({"send": {"quantity": 3}, "byo_send": {"quantity": 2}, "byo_receive": {"quantity": 1}});
        assert_eq!(
            describe("usage", &earlier).unwrap(),
            "Usage: 3 emails, 3 emails on your AWS"
        );
        assert_eq!(describe("usage", &json!({})).unwrap(), "Usage: none");
        assert_eq!(describe("usage", &Value::Null).unwrap(), "Usage: none");

        let repriced =
            json!({"repriced": {"freeSent": 5000, "freeReceived": 20000}, "usageMonth": "2026-10"});
        assert_eq!(
            describe("usage", &repriced).unwrap(),
            "Usage 2026-10: repriced at 5,000 sent and 20,000 received free"
        );
        let refunded = json!({"repriced": {"decisionUc": 0}, "usageMonth": "2026-10"});
        assert_eq!(
            describe("usage", &refunded).unwrap(),
            "Usage 2026-10: AI decisions refunded, as AI rules are free"
        );

        for (kind, detail, words) in [
            ("topup", json!({"recharge": true}), "Auto-recharge"),
            ("topup", json!({"recharge": "true"}), "Credit added"),
            ("topup", json!({}), "Credit added"),
            ("grant", json!({}), "Promotional credit from Nightmail"),
            ("adjustment", json!({}), "Adjustment by Nightmail"),
            ("refund_hold", json!({}), "Refund"),
            (
                "refund_release",
                json!({}),
                "Refund canceled: credit restored",
            ),
            ("dispute", json!({}), "Card payment disputed"),
            (
                "dispute_reversal",
                json!({}),
                "Dispute closed in your favor: credit restored",
            ),
            ("write_off", json!({}), "Unpaid balance written off"),
            (
                "expire",
                json!({}),
                "Credit expired, 12 months after purchase",
            ),
        ] {
            assert_eq!(describe(kind, &detail).unwrap(), words, "{kind}");
        }
        assert!(describe("invoice", &json!({})).is_err());
    }

    fn stored_entry(id: &str) -> Value {
        json!({
            "id": id, "at": "2026-12-01T10:00:00.123456Z", "kind": "topup", "paymentId": "bpa_1",
            "invoiceUrl": "https://stripe.example/i", "expiresAt": "2027-12-01T10:00:00Z",
            "paidUc": "2000000000", "promoUc": "0", "balanceAfterUc": "2500000000", "promoAfterUc": "100",
            "detail": {"attemptId": "bpa_1", "recharge": true, "note": "an operator's"},
            "publicDetail": r#"{"recharge": true, "attemptId": "bpa_1"}"#
        })
    }

    const ENTRY: &str = concat!(
        r#"{"id":"42","at":"2026-12-01T10:00:00.123456Z","kind":"topup","amount":"2000000000","#,
        r#""paid":"2000000000","promo":"0","balanceAfter":"2500000100","description":"Auto-recharge","#,
        r#""detail":{"recharge":true,"attemptId":"bpa_1"},"paymentId":"bpa_1","#,
        r#""invoiceUrl":"https://stripe.example/i","expiresAt":"2027-12-01T10:00:00Z"}"#
    );

    #[test]
    fn the_ledger_pages_by_id_and_adds_both_balances() {
        let page = ledger_page(json!([stored_entry("42")]), 50).unwrap();
        assert_eq!(page, format!(r#"{{"data":[{ENTRY}],"nextCursor":null}}"#));

        // The row to spare is never looked into, and the cursor is the last shown row's ID.
        let page = ledger_page(json!([stored_entry("42"), {"id": "41"}]), 1).unwrap();
        assert_eq!(page, format!(r#"{{"data":[{ENTRY}],"nextCursor":"42"}}"#));
        assert_eq!(
            ledger_page(json!([]), 50).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );

        // Usage takes from both buckets: the amount is their sum, and nothing links to a payment.
        let mut usage = stored_entry("43");
        for (member, value) in [
            ("kind", json!("usage")),
            ("paidUc", json!("-30000")),
            ("promoUc", json!("-10000")),
            ("paymentId", Value::Null),
            ("invoiceUrl", Value::Null),
            ("expiresAt", Value::Null),
            ("detail", json!({})),
            ("publicDetail", json!("{}")),
        ] {
            usage[member] = value;
        }
        let page = body(&ledger_page(json!([usage]), 50).unwrap());
        assert_eq!(
            page["data"][0],
            json!({"id": "43", "at": "2026-12-01T10:00:00.123456Z", "kind": "usage", "amount": "-40000",
                "paid": "-30000", "promo": "-10000", "balanceAfter": "2500000100", "description": "Usage: none",
                "detail": {}, "paymentId": null, "invoiceUrl": null, "expiresAt": null})
        );

        let mut unknown = stored_entry("44");
        unknown["kind"] = json!("invoice");
        assert!(ledger_page(json!([unknown]), 50).is_err());
    }

    fn stored_payment(id: &str, at: &str) -> Value {
        json!({
            "id": id, "kind": "checkout", "status": "succeeded", "amountUc": "2000000000", "chargedCents": 2140,
            "taxCents": 140, "cardBrand": "visa", "cardLast4": "4242", "invoiceUrl": "https://stripe.example/i",
            "invoicePdf": null, "receiptUrl": null, "failureCode": null, "failureMessage": null, "atText": at
        })
    }

    const PAID_AT: &str = "2026-12-01 10:00:00.123456+00";
    const PAYMENT: &str = concat!(
        r#"{"id":"bpa_1","at":"2026-12-01T10:00:00.123Z","kind":"checkout","status":"succeeded","#,
        r#""amountCents":2000,"taxCents":140,"totalCents":2140,"card":{"brand":"visa","last4":"4242"},"#,
        r#""invoiceUrl":"https://stripe.example/i","invoicePdf":null,"receiptUrl":null,"failure":null}"#
    );

    /// The payment `stored_payment("bpa_1", PAID_AT)` is after `change`, as it is answered.
    fn viewed(change: &dyn Fn(&mut Value)) -> Value {
        let mut stored = stored_payment("bpa_1", PAID_AT);
        change(&mut stored);
        body(&payment_body(stored).unwrap())
    }

    #[test]
    fn a_payment_is_written_as_payment_view_writes_it() {
        assert_eq!(
            payment_body(stored_payment("bpa_1", PAID_AT)).unwrap(),
            PAYMENT
        );

        // A card shows once either field is there; only a missing brand reads "card".
        let no_card = viewed(&|p| {
            p["cardBrand"] = Value::Null;
            p["cardLast4"] = Value::Null;
        });
        assert_eq!(no_card["card"], Value::Null);
        let empty = viewed(&|p| {
            p["cardBrand"] = json!("");
            p["cardLast4"] = json!("");
        });
        assert_eq!(empty["card"], Value::Null);
        let unbranded = viewed(&|p| p["cardBrand"] = Value::Null);
        assert_eq!(unbranded["card"], json!({"brand": "card", "last4": "4242"}));
        let brand_only = viewed(&|p| p["cardLast4"] = Value::Null);
        assert_eq!(brand_only["card"], json!({"brand": "visa", "last4": ""}));
        // A failure without a message says its code.
        let declined = viewed(&|p| {
            p["status"] = json!("failed");
            p["failureCode"] = json!("card_declined");
        });
        assert_eq!(
            declined["failure"],
            json!({"code": "card_declined", "message": "card_declined"})
        );
        let worded = viewed(&|p| {
            p["failureCode"] = json!("card_declined");
            p["failureMessage"] = json!("Your card was declined.");
        });
        assert_eq!(
            worded["failure"],
            json!({"code": "card_declined", "message": "Your card was declined."})
        );
        // Cents are cut, not rounded.
        let cut = viewed(&|p| p["amountUc"] = json!("2000999999"));
        assert_eq!(cut["amountCents"], 2000);

        for (member, value) in [("kind", json!("invoice")), ("status", json!("refunded"))] {
            let mut stored = stored_payment("bpa_1", PAID_AT);
            stored[member] = value;
            assert!(payment_body(stored).is_err(), "{member}");
        }
    }

    #[test]
    fn payments_page_by_the_stored_time_and_id() {
        let first = stored_payment("bpa_1", PAID_AT);
        let spare = stored_payment("bpa_0", "2026-11-30 09:00:00+00");
        let page = payments_page(json!([first.clone()]), 50).unwrap();
        assert_eq!(page, format!(r#"{{"data":[{PAYMENT}],"nextCursor":null}}"#));

        let page = body(&payments_page(json!([first, spare]), 1).unwrap());
        assert_eq!(page["data"].as_array().unwrap().len(), 1);
        let cursor = page["nextCursor"].as_str().unwrap();
        assert_eq!(cursor, encode_pipe_cursor(PAID_AT, "bpa_1"));
        assert_eq!(
            decode_pipe_cursor(cursor),
            Some(PipeCursor {
                at: PAID_AT.to_owned(),
                id: "bpa_1".to_owned(),
            })
        );
        assert_eq!(
            payments_page(json!([]), 50).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
    }

    const MONTH: &str = "2026-12-01T00:00:00.000Z";

    fn counted() -> Counts {
        Counts {
            sent: 12,
            received: Some(3),
            billed_sent: Some(40),
            billed_received: Some(2),
        }
    }

    #[test]
    fn usage_is_written_as_typescript_writes_it() {
        let allowance = json!({"cap": 500, "marketingCap": 450, "used": 40, "resetAt": "2026-12-19T10:00:00+00:00",
            "step": "ok"});
        let written = usage_body(
            &counted(),
            Some(allowance),
            Some("shadow"),
            true,
            MONTH,
            false,
        )
        .unwrap();
        let expected = [
            r#"{"billing":{"enabled":false,"enforcement":"shadow"},"#,
            r#""pricing":{"currency":"USD","perThousand":0.2,"freeEmails":5000,"freeSentEmails":5000,"#,
            r#""freeReceivedEmails":20000,"freeStorageBytes":1000000000},"#,
            r#""month":{"from":"2026-12-01T00:00:00.000Z","sent":12,"received":3,"billedSent":40,"billedReceived":2},"#,
            r#""daily":{"cap":500,"used":40,"resetAt":"2026-12-19T10:00:00.000Z","step":0},"#,
            r#""steps":[{"cap":500,"requires":""#,
            STEP_REQUIRES,
            r#""}],"simulated":false}"#,
        ]
        .concat();
        assert_eq!(written, expected);
    }

    /// What getUsage answers as the daily limit for an allowance.
    fn daily_of(allowance: Value) -> Value {
        let written = usage_body(&counted(), Some(allowance), None, true, MONTH, false).unwrap();
        body(&written)["daily"].clone()
    }

    #[test]
    fn usage_hides_received_counts_and_places_the_daily_limit() {
        // A key that only reads never learns the received counts, whatever the statement answered.
        let reader = body(&usage_body(&counted(), None, None, false, MONTH, true).unwrap());
        assert_eq!(reader["month"]["received"], Value::Null);
        assert_eq!(reader["month"]["billedReceived"], Value::Null);
        assert_eq!(reader["month"]["sent"], 12);
        // No billing configuration reads as off, and no hosted sending as no daily limit to show.
        assert_eq!(
            reader["billing"],
            json!({"enabled": false, "enforcement": "off"})
        );
        assert_eq!(reader["daily"], Value::Null);
        assert_eq!(reader["simulated"], true);

        let nothing = Counts {
            sent: 0,
            received: None,
            billed_sent: None,
            billed_received: None,
        };
        let empty = body(&usage_body(&nothing, None, Some("enforce"), true, MONTH, false).unwrap());
        assert_eq!(
            empty["month"],
            json!({"from": MONTH, "sent": 0, "received": 0, "billedSent": 0, "billedReceived": 0})
        );
        assert_eq!(
            empty["billing"],
            json!({"enabled": true, "enforcement": "enforce"})
        );

        // Good standing: no daily limit, so past every step.
        assert_eq!(
            daily_of(json!({"cap": null, "used": "7", "resetAt": null})),
            json!({"cap": null, "used": 7, "resetAt": null, "step": null})
        );
        // A limit the score, a warning or an operator set matches no step.
        assert_eq!(
            daily_of(json!({"cap": 200, "used": 200, "resetAt": "2026-12-18T11:00:00+00:00"})),
            json!({"cap": 200, "used": 200, "resetAt": "2026-12-18T11:00:00.000Z", "step": null})
        );
        assert_eq!(daily_of(Value::Null), Value::Null);
        assert!(usage_body(&counted(), None, Some("on"), true, MONTH, false).is_err());
    }
}
