//! The database: the pool, every statement this server runs, and what its failures mean to a caller.

use std::error::Error as _;
use std::io;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use deadpool_postgres::{
    Hook, HookError, Manager, ManagerConfig, Object, Pool, RecyclingMethod, Transaction,
};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::{FromSql, Json, ToSql, Type};
use tokio_postgres::{Error, IsolationLevel, NoTls, Row};
use tokio_postgres_rustls::MakeRustlsConnect;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::auth::KeyRow;
use crate::clock;
use crate::config::{Connection, Owned, Statements};
use crate::emails::{Found, MailRow, strings};
use crate::health;
use crate::respond::Failure;

/// node-postgres's connectionTimeoutMillis (api/src/adapters/node.ts): waiting for a connection and making one.
const CHECKOUT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a read or other non-send statement waits for its answer, aligned with the edge Worker's 5 s read deadline
/// (api/src/adapters/origin-edge.ts).
pub(crate) const READ_STATEMENT_DEADLINE: Duration = Duration::from_secs(5);
/// How long a send-admission statement waits for its answer. Above every statement's 5 s lock wait so a lock-timeout
/// rollback (55P03) arrives before the client deadline reports SEND_RESULT_UNKNOWN.
pub(crate) const STATEMENT_DEADLINE: Duration = Duration::from_secs(15);
/// Server-side `statement_timeout` applied on direct connections (via startup `options`, not on pooler port 6432).
/// Set below the matching client deadline so Postgres cancels slow work cleanly (57014) and the connection is recycled.
pub(crate) const READ_STATEMENT_TIMEOUT: Duration = Duration::from_millis(4_500);
pub(crate) const SEND_STATEMENT_TIMEOUT: Duration = Duration::from_millis(14_000);
/// How long an abandoned statement may keep its pool slot while waiting for the empty-query fence before closing.
const ABANDONED_READ: Duration = Duration::from_secs(2);
const ABANDONED_SEND: Duration = Duration::from_secs(5);

pub struct Statement {
    pub name: &'static str,
    pub sql: &'static str,
    pub params: &'static [Type],
    admits_send: bool,
}

impl Statement {
    /// A non-send statement (bounded by READ_STATEMENT_DEADLINE).
    pub const fn read(name: &'static str, params: &'static [Type], sql: &'static str) -> Self {
        Self {
            name,
            sql,
            params,
            admits_send: false,
        }
    }

    /// A non-send write statement (bounded by READ_STATEMENT_DEADLINE).
    pub const fn write(name: &'static str, params: &'static [Type], sql: &'static str) -> Self {
        Self {
            name,
            sql,
            params,
            admits_send: false,
        }
    }

    /// A send-admission write statement (bounded by `STATEMENT_DEADLINE`; timeout or lost
    /// connection yields `SEND_RESULT_UNKNOWN`, never retried).
    pub const fn send_write(
        name: &'static str,
        params: &'static [Type],
        sql: &'static str,
    ) -> Self {
        Self {
            name,
            sql,
            params,
            admits_send: true,
        }
    }
}

/// The one email of an ID that a key may see: api/src/sending/schemas.ts mailWhere over api/src/campaigns/views.ts emailColumns.
macro_rules! visible_email {
    ($gate:literal, $workspace:literal, $id:literal, $permissions:literal, $domains:literal) => {
        concat!(
            r#"  SELECT e.campaign_id IS NULL AND e.snapshot->'untrustedContent' IS DISTINCT FROM 'false'::jsonb AS untrusted_content,
    e.id AS email_id, e.region, e.campaign_id, e.from_address,
    coalesce(e.snapshot->>'fromName', CASE WHEN e.review_id IS NOT NULL THEN
      (SELECT cr.draft->>'fromName' FROM sending_campaign_reviews cr WHERE cr.id = e.review_id AND cr.workspace_id = e.workspace_id) END) AS from_name,
    e.snapshot->>'kind' AS kind, e.to_addresses, e.cc_addresses, e.bcc_addresses, e.subject, e.status, e.provider_id, e.simulated,
    e.attempt_started_at::text AS attempt_started_at, e.error_code, e.suppression_reason, e.scheduled_at::text AS scheduled_at,
    e.created_at::text AS created_at, e.updated_at::text AS updated_at, e.sender_id AS email_sender_id
  FROM sending_emails e
"#,
            r#"  WHERE "#,
            $gate,
            r#"("#,
            $permissions,
            r#" ? 'manage' OR "#,
            $permissions,
            r#" ? 'read')
    AND e.workspace_id = "#,
            $workspace,
            r#" AND e.id = "#,
            $id,
            r#"
    AND (jsonb_array_length("#,
            $domains,
            r#") = 0 OR (
      EXISTS (SELECT FROM jsonb_array_elements_text("#,
            $domains,
            r#") d(name)
        WHERE (reverse(lower(split_part(e.from_address, '@', 2))) || '.') COLLATE "C" >= reverse(lower(d.name)) || '.'
          AND (reverse(lower(split_part(e.from_address, '@', 2))) || '.') COLLATE "C" < reverse(lower(d.name)) || '/')
      AND e.campaign_id IS NULL AND e.snapshot->'testCampaignId' = 'null'::jsonb))
    AND ((jsonb_array_length("#,
            $domains,
            r#") = 0 AND "#,
            $permissions,
            r#" ? 'manage')
      OR NOT (e.snapshot @> '{"mailbox":true}'::jsonb
        OR EXISTS (SELECT FROM mail_messages m WHERE m.workspace_id = e.workspace_id AND m.sending_email_id = e.id)))
  LIMIT 1"#
        )
    };
}

/// The key, its charge and, for a working key no approval stands behind, the email: credentialCtes and apiKeyRow of
/// api/src/auth/keys.ts. Sender keys, and approval keys in the dedicated read slot, are handed back uncharged.
/// An empty chargeable also leaves budget empty, so touched updates nothing. Parameters: the minute budget, the
/// key's hash, this process's clock, the email's ID, reads only. The final query must not name `touched`.
pub static KEY_GET_EMAIL: Statement = Statement {
    admits_send: false,
    name: "key_get_email",
    params: &[Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL],
    sql: concat!(
        r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2 ), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests FROM credential WHERE NOT credential.ended AND credential.sender_id IS NULL
        AND (NOT $5 OR credential.grant_id IS NULL)
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = $3::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    )
"#,
        r#"SELECT credential.id AS key_id, credential.workspace_id, credential.permissions, credential.domains, credential.grant_id, credential.sender_id, credential.agent_setup,
  credential.expires_at, credential.revoked_at, credential.revoked_via, credential.ended, credential.max_requests, budget.used, mail.*
FROM credential LEFT JOIN budget ON true
LEFT JOIN LATERAL (
"#,
        visible_email!(
            "NOT credential.ended AND budget.used <= credential.max_requests AND credential.grant_id IS NULL AND credential.sender_id IS NULL\n    AND ",
            "credential.workspace_id",
            "$4",
            "credential.permissions",
            "credential.domains"
        ),
        "\n) mail ON true"
    ),
};

/// For a key an approval made: whether that approval is active and manages the key's workspace (api/src/auth/oidc-resource.ts
/// externalMcpGrant, for lasting use), and the email. No row when it does not. Parameters: the key's workspace, the approval,
/// the issuer, multi-tenant, the allowed subjects, the email's ID, the key's permissions and domains. Never part of the
/// statement above: that one updates api_keys, and revoking an approval locks the approval first and the key after it.
pub static GRANT_GET_EMAIL: Statement = Statement {
    admits_send: false,
    name: "grant_get_email",
    params: &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::JSONB,
        Type::TEXT,
        Type::JSONB,
        Type::JSONB,
    ],
    sql: concat!(
        r#"WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
locked AS MATERIALIZED (SELECT m.workspace_id, m.role, g.permissions, i.user_id, g.expires_at, nightmail_approval_active(g) AS active FROM deadline, nightmail_resource_grants g
JOIN nightmail_oidc_identities i ON (g.issuer, g.subject, g.user_id) = (i.issuer, i.subject, i.user_id)
JOIN nightmail_users u ON u.id=i.user_id
JOIN workspace_members m ON m.workspace_id = $1 AND m.user_id = i.user_id
WHERE g.id = $2 AND g.issuer = $3 AND NOT g.revoked
  AND m.role IN ('owner','admin','member')
  AND ($4 OR (m.role IN ('owner','admin') AND $5::jsonb ? i.subject)) FOR SHARE OF g, i, m, u),
approval AS MATERIALIZED (
  SELECT workspace_id FROM locked WHERE active AND role IN ('owner','admin') AND 'manage' = ANY(permissions)
)
SELECT mail.*
FROM approval
LEFT JOIN LATERAL (
"#,
        visible_email!("", "approval.workspace_id", "$6", "$7", "$8"),
        "\n) mail ON true"
    ),
};

/// api/src/operator/health/counters.ts WRITE_LIMITS, verbatim: what the health write runs under, transaction-local.
pub static HEALTH_LIMITS: Statement = Statement {
    admits_send: false,
    name: "health_limits",
    params: &[],
    sql: "SELECT set_config('lock_timeout','1000',true),set_config('statement_timeout','3000',true)",
};

/// api/src/operator/health/counters.ts flushCounters, verbatim as drizzle sends it. Parameter: the batch. It writes the rows
/// in key order, so two processes writing the same minute never deadlock.
pub static HEALTH_MINUTES: Statement = Statement {
    admits_send: false,
    name: "health_minutes",
    params: &[Type::JSONB],
    sql: "INSERT INTO health_minutes AS m (minute,kind,key,n,errors,ms,slowest,hist)
      SELECT date_trunc('minute',now()),r.kind,r.key,r.n,r.errors,r.ms,r.slowest,CASE WHEN r.hist IS NOT NULL THEN ARRAY(SELECT jsonb_array_elements_text(r.hist)::int) END
      FROM jsonb_to_recordset($1::jsonb) r(kind text,key text,n int,errors int,ms bigint,slowest int,hist jsonb) ORDER BY r.kind,r.key
      ON CONFLICT (minute,kind,key) DO UPDATE SET n=m.n+excluded.n,errors=m.errors+excluded.errors,ms=m.ms+excluded.ms,slowest=greatest(m.slowest,excluded.slowest),
        hist=CASE WHEN m.hist IS NULL THEN excluded.hist WHEN excluded.hist IS NULL THEN m.hist ELSE ARRAY(SELECT a+b FROM unnest(m.hist,excluded.hist) WITH ORDINALITY u(a,b,i) ORDER BY i) END",
};

/// TypeScript's one-statement send admission from submitted_rows up to its final SELECT, as api/scripts/rust-send-fixtures.ts
/// generates it (never edited here; an acceptance test fails when it is stale). The first line is the generator's comment.
const SEND_KEY_FIXTURE: &str = include_str!("../fixtures/send/statement-key.sql");
const SEND_NOKEY_FIXTURE: &str = include_str!("../fixtures/send/statement-nokey.sql");

/// A fixture's SQL: everything after its header comment line.
fn fixture_sql(file: &'static str) -> &'static str {
    file.split_once('\n').map_or("", |(_, sql)| sql)
}

/// Strips all leading `--` comment lines and blank lines from a generated hosted fixture SQL file.
pub(crate) fn hosted_fixture_sql(mut file: &'static str) -> &'static str {
    while let Some((line, rest)) = file.split_once('\n') {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            file = rest;
        } else {
            break;
        }
    }
    file
}

/// S1's head: the lock deadline, the key and its charge (credentialCtes and apiKeyRow of api/src/auth/keys.ts, as getEmail
/// has them, so the row says why a key did not work), then principal as TypeScript's one-statement path names it.
///
/// No admission without a working key no approval stands behind: chargeable holds a row only for a key that has not
/// ended, has no grant and was not made for a sender (the CASE decides that before the idempotency gate is asked).
/// budget_charge and budget read chargeable alone, and touched joins budget, so for an ended, grant-backed or sender's
/// key nothing is charged or touched, and principal's used is NULL. The fixture's state CTE answers a NULL used with
/// {busy} before it would call send_admission, raw_submitted keeps only a decision that says allowed, and every write
/// after it (the email row, links, tokens) reads raw_submitted: so nothing is claimed, decided or written. A key made
/// for a sender is TypeScript's to answer: S1 writes nothing for it, as for an approval's key, and routes.rs passes the
/// request through. The 5 s lock deadline is the first CTE, which the key lookup selects from, transaction-local to the
/// statement's own implicit transaction.
macro_rules! send_head {
    ($gate:literal, $clock:literal) => {
        concat!(
            r#"/* send admission: idempotency claim, send_admission, the send's rows (named first: pg_stat_activity keeps a statement's first 1 KB) */
  WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout),
  credential AS MATERIALIZED (
  SELECT k.id, k.workspace_id, k.id AS key_id, k.permissions, k.domains, g.grant_id, k.agent_setup_id IS NOT NULL AS agent_setup,
    k.sender_id, k.expires_at::text AS expires_at, k.revoked_at::text AS revoked_at, CASE WHEN k.revoked_at IS NOT NULL THEN (SELECT a.via FROM audit_events a WHERE a.workspace_id = k.workspace_id AND a.target_type = 'api_key'
  AND a.target_id = k.id AND a.action = 'api_key.revoke' ORDER BY a.at DESC, a.id DESC LIMIT 1) END AS revoked_via,
      (k.revoked_at IS NOT NULL OR coalesce(k.expires_at <= now(), false)) AS ended, $1::int AS max_requests
  FROM deadline, api_keys k LEFT JOIN mail_grant_objects g ON g.workspace_id=k.workspace_id AND g.kind='api_key' AND g.resource=k.id
  WHERE k.hash = $2), chargeable AS MATERIALIZED (
      SELECT workspace_id, key_id, max_requests FROM credential WHERE "#,
            $gate,
            r#"
    ), budget_charge AS (
      INSERT INTO api_request_budgets AS b(workspace_id, key_id, window_start, used)
      SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c
      WHERE NOT EXISTS (
        SELECT 1 FROM api_request_budgets e
        WHERE e.workspace_id = c.workspace_id AND e.key_id = c.key_id
          AND e.window_start = date_trunc('minute', now()) AND e.used > c.max_requests
      )
      ON CONFLICT (workspace_id, key_id) DO UPDATE SET
        used = CASE WHEN b.window_start = excluded.window_start THEN least(b.used + 1, (SELECT max_requests + 1 FROM credential)) ELSE 1 END,
        window_start = excluded.window_start
      WHERE b.window_start <> excluded.window_start OR b.used <= (SELECT max_requests FROM credential)
      RETURNING used
    ), budget AS (
      SELECT used FROM budget_charge
      UNION ALL
      SELECT c.max_requests + 1 AS used FROM chargeable c WHERE NOT EXISTS (SELECT 1 FROM budget_charge)
    ), touched AS (
      UPDATE "api_keys" k SET last_used_at = "#,
            $clock,
            r#"::timestamptz FROM credential, budget WHERE k.id = credential.id
        AND (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute')
    ), principal AS MATERIALIZED (SELECT k.*,b.used FROM credential k LEFT JOIN budget b ON true),
  "#
        )
    };
}

/// S1's final SELECT: the key's facts, its charge, the decision and the recipients refused. It never names touched.
const SEND_FINAL: &str = "  SELECT k.workspace_id, k.permissions, k.domains, k.grant_id, k.sender_id, k.agent_setup, k.expires_at, k.revoked_at, k.revoked_via, k.ended,
    k.max_requests, k.used, k.s, (SELECT jsonb_agg(to_jsonb(i)) FROM ineligible i) AS ineligible
  FROM state k";

fn send_statement(
    name: &'static str,
    head: &str,
    fixture: &'static str,
    params: &'static [Type],
) -> Statement {
    let sql = format!("{head}{}{SEND_FINAL}", fixture_sql(fixture));
    Statement {
        admits_send: true,
        name,
        // Made once per process.
        sql: Box::leak(sql.into_boxed_str()),
        params,
    }
}

/// S1 with an Idempotency-Key, placeholders as TypeScript numbers them: $1 the minute budget, $2 the key's hash, $3 the
/// path and $4 the key (the gate), $5 the clock, $6 rows, $7-$10 the path and key again, $11 the request hash, $12 the
/// policy, $13 the claim, $14 simulated, $15 the status, $16 scheduled_at (NULL).
pub static SEND_KEY: LazyLock<Statement> = LazyLock::new(|| {
    let head = send_head!(
        "CASE WHEN credential.ended OR credential.grant_id IS NOT NULL OR credential.sender_id IS NOT NULL THEN false
        WHEN NOT (credential.permissions ?| ARRAY['manage','send']) THEN true
        ELSE idempotency_admits(credential.workspace_id, credential.id, $3, $4) END",
        "$5"
    );
    send_statement("send_key", head, SEND_KEY_FIXTURE, SEND_KEY_PARAMS)
});
const SEND_KEY_PARAMS: &[Type] = &[
    Type::INT4,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
];

/// S1 without one: $1 the minute budget, $2 the key's hash, $3 the clock, $4 rows, $5 the policy, $6 simulated, $7 the
/// status, $8 scheduled_at (NULL).
pub static SEND_NOKEY: LazyLock<Statement> = LazyLock::new(|| {
    let head = send_head!(
        "NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL",
        "$3"
    );
    send_statement("send_nokey", head, SEND_NOKEY_FIXTURE, SEND_NOKEY_PARAMS)
});
const SEND_NOKEY_PARAMS: &[Type] = &[
    Type::INT4,
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
];

/// S2, api/src/server.ts runtime.dispatch: the dispatcher's wake for a newly queued transactional send. Parameter:
/// dispatchWakeKey (api/src/sending/dispatcher.ts), the account or nothing, a colon and the region.
/// One row, so one notification, per key, in the order given: a single send's one region, or each region of a batch
/// (app.ts calls dispatch once per region). One statement, so one round trip, whatever the count. Its commit waits for
/// the database's one notification lock, which every notifying transaction takes in turn: 5 s at most.
pub static SEND_WAKE: Statement = Statement {
    admits_send: false,
    name: "send_wake",
    params: &[Type::TEXT_ARRAY],
    sql: "WITH deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout) \
          SELECT pg_notify('bane_priority', key) FROM deadline, unnest($1::text[]) AS key",
};

/// Postgres's jit setting, read once at start when sends are on (admit.rs check_jit). A JIT-compiled S1 costs about 50 ms
/// a send: it is sent unnamed, so planned (and compiled) every time.
pub static JIT_SETTING: Statement = Statement {
    admits_send: false,
    name: "jit_setting",
    params: &[],
    sql: "SELECT current_setting('jit') AS jit",
};

/// Transaction-local 5 s lock wait applied at the start of every `WriteTx`, matching `read_statement!`.
pub(crate) static WRITE_LOCK_TIMEOUT: Statement = Statement::write(
    "write_lock_timeout",
    &[],
    "SELECT set_config('lock_timeout','5000',true)",
);

/// Everything this server sends, for `--check-statements`.
pub fn statements() -> Vec<&'static Statement> {
    let mut all = vec![
        &KEY_GET_EMAIL,
        &GRANT_GET_EMAIL,
        LazyLock::force(&SEND_KEY),
        LazyLock::force(&SEND_NOKEY),
        &SEND_WAKE,
        &HEALTH_LIMITS,
        &HEALTH_MINUTES,
        &JIT_SETTING,
        &WRITE_LOCK_TIMEOUT,
    ];
    all.extend(crate::reads::statements());
    all.extend(crate::writes::statements());
    all.extend(crate::sends::statements());
    all.extend(crate::dispatch::statements());
    all
}

/// Structured Postgres error metadata for write handlers that map specific SQLSTATEs or constraints
/// (never retains or exposes Postgres error message text).
#[derive(Debug)]
pub(crate) struct DbError {
    pub(crate) failure: Box<Failure>,
    pub(crate) sqlstate: Option<String>,
    pub(crate) constraint: Option<String>,
}

impl DbError {
    pub(crate) fn from_failure(failure: Failure) -> Self {
        let sqlstate = failure.database_code.clone();
        Self {
            failure: Box::new(failure),
            sqlstate,
            constraint: None,
        }
    }

    pub(crate) fn from_pg(error: &Error) -> Self {
        let (sqlstate, constraint) = match error.as_db_error() {
            Some(db) => (
                Some(db.code().code().to_owned()),
                db.constraint().map(str::to_owned),
            ),
            None => (None, None),
        };
        Self {
            failure: Box::new(failure(error)),
            sqlstate,
            constraint,
        }
    }

    pub(crate) fn into_failure(self) -> Failure {
        *self.failure
    }

    pub(crate) fn code(&self) -> Option<&str> {
        self.sqlstate.as_deref()
    }

    pub(crate) fn is_unique(&self, constraint: Option<&str>) -> bool {
        self.code() == Some("23505")
            && constraint.is_none_or(|name| self.constraint.as_deref() == Some(name))
    }

    pub(crate) fn is_check(&self, constraint: &str) -> bool {
        self.code() == Some("23514") && self.constraint.as_deref() == Some(constraint)
    }

    pub(crate) fn is_lock_timeout(&self) -> bool {
        self.code() == Some("55P03")
    }
}

/// Checked-out pool connection reserved for one write transaction. Dropping it without calling
/// `recycle` (after a successful `commit` or `rollback`) closes the connection so an aborted,
/// timed-out, or uncommitted transaction never leaks back into the pool.
pub(crate) struct WriteConn {
    in_flight: InFlight,
    statements: Statements,
}

impl WriteConn {
    /// Opens a transaction and sets `lock_timeout = '5000'` transaction-locally, bounded by `deadline`.
    pub(crate) async fn transaction(&mut self, deadline: Instant) -> Result<WriteTx<'_>, Failure> {
        let connection = self.in_flight.0.as_mut().ok_or_else(Failure::internal)?;
        let tx = match timeout_at(deadline, connection.transaction()).await {
            Ok(Ok(tx)) => tx,
            Ok(Err(error)) => return Err(failure(&error)),
            Err(_) => return Err(unavailable()),
        };
        let mut wtx = WriteTx {
            tx,
            statements: self.statements,
            deadline,
            poisoned: false,
            aborted: false,
        };
        wtx.query(&WRITE_LOCK_TIMEOUT, &[])
            .await
            .map_err(DbError::into_failure)?;
        Ok(wtx)
    }

    /// Opens a `READ ONLY` transaction (optionally `REPEATABLE READ`) bounded by `deadline`,
    /// setting `lock_timeout = '5000'` transaction-locally. Used by multi-statement R5c reads
    /// (`getNewsletter` `walkingTheKey` and `getInboundThread` repeatable-read snapshot).
    pub(crate) async fn transaction_read_only(
        &mut self,
        deadline: Instant,
        repeatable_read: bool,
    ) -> Result<WriteTx<'_>, Failure> {
        let connection = self.in_flight.0.as_mut().ok_or_else(Failure::internal)?;
        let mut builder = connection.build_transaction().read_only(true);
        if repeatable_read {
            builder = builder.isolation_level(IsolationLevel::RepeatableRead);
        }
        let tx = match timeout_at(deadline, builder.start()).await {
            Ok(Ok(tx)) => tx,
            Ok(Err(error)) => return Err(failure(&error)),
            Err(_) => return Err(unavailable()),
        };
        let mut wtx = WriteTx {
            tx,
            statements: self.statements,
            deadline,
            poisoned: false,
            aborted: false,
        };
        wtx.query(&WRITE_LOCK_TIMEOUT, &[])
            .await
            .map_err(DbError::into_failure)?;
        Ok(wtx)
    }

    /// Returns a clean connection to the pool. Call only after `WriteTx::commit` succeeded or
    /// `WriteTx::rollback` returned `true`.
    pub(crate) fn recycle(self) {
        let _ = self.in_flight.recycle();
    }
}

/// One typed parameter bound into a [`CompiledSql`] query.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SqlParam {
    Text(String),
    Bool(bool),
    Int4(i32),
    Int8(i64),
}

impl SqlParam {
    fn as_typed(&self) -> (&(dyn ToSql + Sync), Type) {
        match self {
            Self::Text(v) => (v, Type::TEXT),
            Self::Bool(v) => (v, Type::BOOL),
            Self::Int4(v) => (v, Type::INT4),
            Self::Int8(v) => (v, Type::INT8),
        }
    }
}

/// Builds an unnamed parameterized SQL query strictly from `&'static str` SQL fragments and typed
/// `$1..$N` placeholders (for AST-compiled segment and AudienceQL queries). Because `push` accepts
/// only `&'static str`, caller strings can never be interpolated into SQL text.
#[derive(Clone, Debug, Default)]
pub(crate) struct CompiledSql {
    sql: String,
    params: Vec<SqlParam>,
}

impl CompiledSql {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push(&mut self, fragment: &'static str) -> &mut Self {
        self.sql.push_str(fragment);
        self
    }

    pub(crate) fn bind(&mut self, value: SqlParam) -> &mut Self {
        use std::fmt::Write as _;
        self.params.push(value);
        // Writing to a String does not fail.
        write!(self.sql, "${}", self.params.len()).unwrap_or_default();
        self
    }

    #[cfg(test)]
    pub(crate) fn sql(&self) -> &str {
        &self.sql
    }

    #[cfg(test)]
    pub(crate) fn param_count(&self) -> usize {
        self.params.len()
    }
}

/// Active Postgres transaction for a non-send write. Enforces `deadline` on every statement, commit,
/// and rollback; marks itself `poisoned` on timeout or connection-level errors so the caller never
/// recycles a dirty socket.
pub(crate) struct WriteTx<'a> {
    tx: Transaction<'a>,
    statements: Statements,
    deadline: Instant,
    poisoned: bool,
    /// Set when any statement on this transaction failed; cleared only when `ROLLBACK TO SAVEPOINT`
    /// succeeds. Prevents `commit` / `commit_send` from returning `Ok(())` when Postgres replies
    /// `ROLLBACK` to `COMMIT` on an aborted transaction (`tokio-postgres` ignores that tag).
    aborted: bool,
}

impl WriteTx<'_> {
    pub(crate) async fn query(
        &mut self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, DbError> {
        let sent = async {
            match self.statements {
                Statements::Unnamed => {
                    let typed: Vec<_> = values
                        .iter()
                        .copied()
                        .zip(statement.params.iter().cloned())
                        .collect();
                    self.tx.query_typed(statement.sql, &typed).await
                }
                Statements::Prepared => {
                    let prepared = self
                        .tx
                        .prepare_typed_cached(statement.sql, statement.params)
                        .await;
                    match prepared {
                        Ok(prepared) => self.tx.query(&prepared, values).await,
                        Err(error) => Err(error),
                    }
                }
            }
        };
        let Ok(rows) = timeout_at(self.deadline, sent).await else {
            self.poisoned = true;
            self.aborted = true;
            tracing::warn!(
                code = "DATABASE_STATEMENT_DEADLINE",
                statement = statement.name
            );
            return Err(DbError::from_failure(unavailable()));
        };
        match rows {
            Ok(rows) => Ok(rows),
            Err(error) => {
                self.aborted = true;
                let reusable = error.code().is_some_and(|code| {
                    code != &SqlState::INVALID_SQL_STATEMENT_NAME && !code.code().starts_with("08")
                });
                if !reusable {
                    self.poisoned = true;
                }
                Err(DbError::from_pg(&error))
            }
        }
    }

    /// Executes an AST-compiled [`CompiledSql`] query using Postgres's unnamed statement protocol
    /// (never cached in the per-connection prepared-statement map) within `self.deadline`.
    pub(crate) async fn query_compiled(
        &mut self,
        name: &'static str,
        query: &CompiledSql,
    ) -> Result<Vec<Row>, DbError> {
        let typed: Vec<_> = query.params.iter().map(SqlParam::as_typed).collect();
        let Ok(rows) = timeout_at(self.deadline, self.tx.query_typed(&query.sql, &typed)).await
        else {
            self.poisoned = true;
            self.aborted = true;
            tracing::warn!(code = "DATABASE_STATEMENT_DEADLINE", statement = name);
            return Err(DbError::from_failure(unavailable()));
        };
        match rows {
            Ok(rows) => Ok(rows),
            Err(error) => {
                self.aborted = true;
                let reusable = error.code().is_some_and(|code| {
                    code != &SqlState::INVALID_SQL_STATEMENT_NAME && !code.code().starts_with("08")
                });
                if !reusable {
                    self.poisoned = true;
                }
                Err(DbError::from_pg(&error))
            }
        }
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[cfg(test)]
    pub(crate) fn is_aborted(&self) -> bool {
        self.aborted
    }

    pub(crate) async fn savepoint(&mut self, name: &'static str) -> Result<(), DbError> {
        self.exec_savepoint("SAVEPOINT", name).await
    }

    pub(crate) async fn release_savepoint(&mut self, name: &'static str) -> Result<(), DbError> {
        self.exec_savepoint("RELEASE SAVEPOINT", name).await
    }

    pub(crate) async fn rollback_savepoint(&mut self, name: &'static str) -> Result<(), DbError> {
        self.exec_savepoint("ROLLBACK TO SAVEPOINT", name).await
    }

    async fn exec_savepoint(
        &mut self,
        verb: &'static str,
        name: &'static str,
    ) -> Result<(), DbError> {
        if self.poisoned
            || name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(DbError::from_failure(Failure::internal()));
        }
        let sql = format!("{verb} {name}");
        let Ok(res) = timeout_at(self.deadline, self.tx.batch_execute(&sql)).await else {
            self.poisoned = true;
            self.aborted = true;
            tracing::warn!(code = "DATABASE_STATEMENT_DEADLINE", statement = name);
            return Err(DbError::from_failure(unavailable()));
        };
        match res {
            Ok(()) => {
                // Postgres only allows entering a savepoint from a non-aborted (sub)transaction, so
                // a successful rollback to savepoint restores an active transaction state.
                if verb == "ROLLBACK TO SAVEPOINT" {
                    self.aborted = false;
                }
                Ok(())
            }
            Err(error) => {
                self.aborted = true;
                let reusable = error.code().is_some_and(|code| {
                    code != &SqlState::INVALID_SQL_STATEMENT_NAME && !code.code().starts_with("08")
                });
                if !reusable {
                    self.poisoned = true;
                }
                Err(DbError::from_pg(&error))
            }
        }
    }

    /// Commits a transaction that executed send admission. Any timeout or ambiguous commit failure
    /// (`None`, `08003`, `08006`, `08007`, `40003`, `57P01`, `57P02`, `57P03`, `XX000`) returns
    /// `SEND_RESULT_UNKNOWN`. Refuses an already-aborted transaction (`25P02`) so Postgres's
    /// `ROLLBACK` reply to `COMMIT` is never reported as success.
    pub(crate) async fn commit_send(self) -> Result<(), Failure> {
        if self.poisoned {
            return Err(Failure::internal());
        }
        if self.aborted {
            return Err(refused("25P02", ""));
        }
        match timeout_at(self.deadline, self.tx.commit()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                let code = error.code().map(SqlState::code);
                if matches!(
                    code,
                    None | Some(
                        "08003"
                            | "08006"
                            | "08007"
                            | "40003"
                            | "57P01"
                            | "57P02"
                            | "57P03"
                            | "XX000"
                    )
                ) {
                    Err(Failure {
                        database_code: code.map(str::to_owned),
                        ..Failure::send_result_unknown()
                    })
                } else {
                    Err(failure(&error))
                }
            }
            Err(_) => Err(Failure::send_result_unknown()),
        }
    }

    /// Commits the transaction within `deadline`. Returns `Ok(())` when safe to recycle `WriteConn`.
    /// Refuses an already-aborted transaction (`25P02`) instead of letting `COMMIT` report `Ok(())`.
    pub(crate) async fn commit(self) -> Result<(), Failure> {
        if self.poisoned {
            return Err(Failure::internal());
        }
        if self.aborted {
            return Err(refused("25P02", ""));
        }
        match timeout_at(self.deadline, self.tx.commit()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(failure(&error)),
            Err(_) => Err(unavailable()),
        }
    }

    /// Rolls back the transaction within `deadline` unless poisoned. Returns `true` only when the
    /// rollback completed cleanly and the parent `WriteConn` may be recycled.
    pub(crate) async fn rollback(self) -> bool {
        if self.poisoned {
            return false;
        }
        matches!(
            timeout_at(self.deadline, self.tx.rollback()).await,
            Ok(Ok(()))
        )
    }
}

/// What S1's one row says: the key, the decision (state.s) and the recipients the send can't go to.
#[derive(Debug)]
pub struct SendRow {
    pub key: KeyRow,
    pub decision: Option<Value>,
    pub ineligible: Option<Value>,
}

/// What S1 is given beyond the key: the rows, the policy and, with an Idempotency-Key, the key, the request hash and
/// the claim.
pub struct Admission<'a> {
    /// The route's path: /v1/emails/send or /v1/emails/batch.
    pub path: &'static str,
    pub rows: &'a Value,
    pub policy: &'a Value,
    pub claim: Option<(&'a str, &'a str, &'a Value)>,
}

pub struct Database {
    pool: Pool,
    /// Taken once at shutdown. Late requests must not start another cleanup task.
    abandoned: Mutex<Option<JoinSet<()>>>,
    statements: Statements,
    /// How long a request waits for a connection.
    checkout: Duration,
    /// How long a connection may idle, and be used at all from its start, before it is closed.
    idle: Duration,
    lifetime: Duration,
    /// How long a send-admission statement waits for its answer (non-send statements are capped at READ_STATEMENT_DEADLINE).
    deadline: Duration,
    /// How long an abandoned send connection may hold its pool slot (non-send statements are capped at ABANDONED_READ).
    abandoned_wait: Duration,
}

/// The pool's fast recycling checks only for a closed socket. Until a statement is complete,
/// even cancellation (a disconnected probe or an aborted task) must discard the connection.
struct InFlight(Option<Object>);

impl InFlight {
    fn recycle(mut self) -> bool {
        if self.0.as_ref().is_none_or(|client| client.is_closed()) {
            return false;
        }
        drop(self.0.take());
        true
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            drop(Object::take(connection));
        }
    }
}

impl Database {
    /// Connects to nothing yet. TLS trusts the built-in roots and nothing else.
    pub fn new(connection: &Connection) -> Option<Self> {
        let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        Self::trusting(connection, roots)
    }

    /// `new` with the roots given: a test's own.
    fn trusting(connection: &Connection, roots: RootCertStore) -> Option<Self> {
        let recycling = ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        };
        let postgres = connection.postgres.clone();
        // Only "require" gets a TLS connector: tokio-postgres never falls back to clear text then. Anything else never TLS.
        let manager = if postgres.get_ssl_mode() == SslMode::Require {
            let tls = MakeRustlsConnect::new(tls(roots)?);
            Manager::from_config(postgres, tls, recycling)
        } else {
            Manager::from_config(postgres, NoTls, recycling)
        };
        let (idle, lifetime) = (connection.idle, connection.lifetime);
        // Checked as a connection is taken: one past either limit is closed and the next (or a new one) taken instead.
        let fresh = Hook::sync_fn(move |_, metrics| {
            if metrics.last_used() < idle && metrics.age() < lifetime {
                Ok(())
            } else {
                Err(HookError::message("expired"))
            }
        });
        let pool = Pool::builder(manager)
            .max_size(connection.pool)
            .pre_recycle(fresh);
        Some(Self {
            pool: pool.build().ok()?,
            abandoned: Mutex::new(Some(JoinSet::new())),
            statements: connection.statements,
            checkout: CHECKOUT_TIMEOUT,
            idle,
            lifetime,
            deadline: STATEMENT_DEADLINE,
            abandoned_wait: ABANDONED_SEND,
        })
    }

    /// Closes the idle connections past either limit, so none is held open long after its last use: in the background,
    /// for as long as the process runs.
    pub async fn sweep_every(&self, mut shutdown: watch::Receiver<()>) {
        let every = (self.idle.min(self.lifetime) / 2).max(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(every) => self.sweep(),
            }
        }
    }

    /// The checkout and the read share the probe's deadline. No named statements or application tables.
    pub async fn ready(&self, end: Instant) -> bool {
        let Ok(Ok(connection)) = timeout_at(end, self.pool.get()).await else {
            return false;
        };
        let probe = InFlight(Some(connection));
        let Some(client) = probe.0.as_ref() else {
            return false;
        };
        if let Ok(Ok(rows)) = timeout_at(end, client.query_typed("SELECT 1", &[])).await
            && let [row] = rows.as_slice()
            && row.len() == 1
            && matches!(row.try_get::<_, i32>(0), Ok(1))
            && Instant::now() < end
        {
            return probe.recycle();
        }
        false
    }

    /// Give abandoned statements the remaining request drain, not their full abandon window. Dropping
    /// the set aborts any stragglers so the last counter write can acquire a pool slot.
    pub async fn drain(&self, end: Instant) {
        let Some(mut tasks) = self
            .abandoned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        if timeout_at(end, async { while tasks.join_next().await.is_some() {} })
            .await
            .is_err()
        {
            tracing::warn!(code = "DATABASE_DRAIN_EXPIRED");
        }
    }

    pub fn close(&self) {
        self.pool.close();
    }

    fn sweep(&self) {
        let (idle, lifetime) = (self.idle, self.lifetime);
        let swept = self
            .pool
            .retain(|_, metrics| metrics.last_used() < idle && metrics.age() < lifetime);
        drop(swept.removed);
    }

    /// The same with a shorter wait for a connection: a test's.
    #[cfg(test)]
    pub fn with_checkout(self, checkout: Duration) -> Self {
        Self { checkout, ..self }
    }

    /// The same with a shorter wait for a statement's answer: a test's.
    #[cfg(test)]
    pub fn with_deadline(self, deadline: Duration) -> Self {
        Self { deadline, ..self }
    }

    async fn connection(&self) -> Result<Object, Failure> {
        match timeout(self.checkout, self.pool.get()).await {
            Ok(Ok(connection)) => Ok(connection),
            Ok(Err(deadpool_postgres::PoolError::Backend(error))) => Err(failure(&error)),
            Ok(Err(_)) => Err(Failure::internal()),
            Err(_) => Err(unavailable()),
        }
    }

    /// Unnamed: parse, bind and execute in one round trip, safe behind a transaction pooler. Prepared: prepared once on this
    /// connection with the declared types, then executed by name. Sent once, never again, whatever the outcome.
    pub(crate) async fn query(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, Failure> {
        let request = InFlight(Some(self.connection().await?));
        let connection = request.0.as_ref().ok_or_else(Failure::internal)?;
        // Checkout and preparation cannot enqueue mail. Once execution starts, a lost
        // answer can follow a commit even if the client never saw a row.
        let mut admitting = false;
        let sent = async {
            match self.statements {
                Statements::Unnamed => {
                    let typed: Vec<_> = values
                        .iter()
                        .copied()
                        .zip(statement.params.iter().cloned())
                        .collect();
                    admitting = statement.admits_send;
                    connection.query_typed(statement.sql, &typed).await
                }
                Statements::Prepared => {
                    let prepared = connection
                        .prepare_typed_cached(statement.sql, statement.params)
                        .await;
                    match prepared {
                        Ok(prepared) => {
                            admitting = statement.admits_send;
                            connection.query(&prepared, values).await
                        }
                        Err(error) => Err(error),
                    }
                }
            }
        };
        let deadline = if statement.admits_send {
            self.deadline
        } else {
            self.deadline.min(READ_STATEMENT_DEADLINE)
        };
        let Ok(rows) = timeout(deadline, sent).await else {
            tracing::warn!(
                code = "DATABASE_STATEMENT_DEADLINE",
                statement = statement.name
            );
            self.abandon(request, admitting);
            return Err(if admitting {
                Failure::send_result_unknown()
            } else {
                unavailable()
            });
        };
        // The server no longer knows a statement this connection's cache holds (a pooler that does not track them):
        // every later use of the connection would fail the same way. Discard connection exceptions (08) and driver
        // errors too. Ordinary refusals (57014 cancelled, 55P03 a lock wait cut short, ...) end the statement's
        // implicit transaction and leave Postgres ready for the next one.
        let reusable = match &rows {
            Ok(_) => true,
            Err(error) => error.code().is_some_and(|code| {
                code != &SqlState::INVALID_SQL_STATEMENT_NAME && !code.code().starts_with("08")
            }),
        };
        if reusable {
            request.recycle();
        }
        rows.map_err(|error| {
            let code = error.code().map(SqlState::code);
            if admitting && matches!(code, None | Some("08003" | "08006" | "08007" | "40003")) {
                Failure {
                    database_code: code.map(str::to_owned),
                    ..Failure::send_result_unknown()
                }
            } else {
                failure(&error)
            }
        })
    }

    /// Checks out a connection for a transactional write (`WriteConn::transaction`).
    pub(crate) async fn connect_write(&self) -> Result<WriteConn, Failure> {
        let connection = self.connection().await?;
        Ok(WriteConn {
            in_flight: InFlight(Some(connection)),
            statements: self.statements,
        })
    }

    pub async fn key_get_email(
        &self,
        rate_limit: i32,
        key_hash: &str,
        id: &str,
        reads_only: bool,
    ) -> Result<Option<KeyRow>, Failure> {
        let values: [&(dyn ToSql + Sync); 5] =
            [&rate_limit, &key_hash, &clock::now_iso(), &id, &reads_only];
        let rows = self.query(&KEY_GET_EMAIL, &values).await?;
        rows.first().map(key_row).transpose()
    }

    /// S1: sent once, never retried. Nothing without a row (an unknown key).
    pub async fn send_admission(
        &self,
        rate_limit: i32,
        key_hash: &str,
        admission: &Admission<'_>,
    ) -> Result<Option<SendRow>, Failure> {
        let clock = clock::now_iso();
        let (simulated, status, scheduled_at) = (true, "queued", None::<&str>);
        let rows = match admission.claim {
            Some((key, hash, claim)) => {
                let values: [&(dyn ToSql + Sync); 16] = [
                    &rate_limit,
                    &key_hash,
                    &admission.path,
                    &key,
                    &clock,
                    admission.rows,
                    &admission.path,
                    &key,
                    &admission.path,
                    &key,
                    &hash,
                    admission.policy,
                    claim,
                    &simulated,
                    &status,
                    &scheduled_at,
                ];
                self.query(&SEND_KEY, &values).await?
            }
            None => {
                let values: [&(dyn ToSql + Sync); 8] = [
                    &rate_limit,
                    &key_hash,
                    &clock,
                    admission.rows,
                    admission.policy,
                    &simulated,
                    &status,
                    &scheduled_at,
                ];
                self.query(&SEND_NOKEY, &values).await?
            }
        };
        rows.first().map(send_row).transpose()
    }

    /// The jit setting, as current_setting gives it.
    pub async fn jit(&self) -> Result<Option<String>, Failure> {
        let rows = self.query(&JIT_SETTING, &[]).await?;
        rows.first().map(|row| column(row, "jit")).transpose()
    }

    /// S2.
    pub async fn send_wake(&self, keys: &[String]) -> Result<(), Failure> {
        self.query(&SEND_WAKE, &[&keys]).await.map(drop)
    }

    /// Nothing when the approval is not active.
    pub async fn grant_get_email(
        &self,
        settings: &Owned,
        key: &KeyRow,
        grant_id: &str,
        id: &str,
    ) -> Result<Option<Found>, Failure> {
        let values: [&(dyn ToSql + Sync); 8] = [
            &key.workspace_id,
            &format!("mcp_{grant_id}"),
            &settings.account_issuer,
            &settings.multi_tenant,
            &Json(&settings.allowed_subjects),
            &id,
            &Json(&key.permissions),
            &Json(&key.domains),
        ];
        let rows = self.query(&GRANT_GET_EMAIL, &values).await?;
        Ok(rows.first().map(mail_row))
    }

    /// Writes the health counters in a transaction of their own (flushCounters): START TRANSACTION, the limits, the insert, COMMIT, all
    /// within `deadline` (the connection included). A connection whose write did not commit is closed: its rollback, or a
    /// statement still running, must never be in front of a request's statement on the same connection.
    pub async fn write_health(&self, rows: &[health::Row], deadline: Duration) -> bool {
        let end = Instant::now() + deadline;
        let Ok(Ok(connection)) = timeout_at(end, self.pool.get()).await else {
            return false;
        };
        let mut write = InFlight(Some(connection));
        let Some(connection) = write.0.as_mut() else {
            return false;
        };
        let batch = Json(rows);
        let written = timeout_at(end, async {
            let transaction = connection.transaction().await?;
            transaction.query_typed(HEALTH_LIMITS.sql, &[]).await?;
            let params: [(&(dyn ToSql + Sync), Type); 1] = [(&batch, Type::JSONB)];
            transaction.query_typed(HEALTH_MINUTES.sql, &params).await?;
            transaction.commit().await
        })
        .await;
        if matches!(written, Ok(Ok(()))) {
            write.recycle();
            return true;
        }
        false
    }

    /// The connections the pool holds.
    #[cfg(test)]
    pub fn connections(&self) -> usize {
        self.pool.status().size
    }

    /// Has Postgres check every statement against its schema; the failing one's name and SQLSTATE.
    pub async fn check(&self) -> Result<(), String> {
        let code = |failure: Failure| failure.database_code.unwrap_or_else(|| "-----".into());
        let connection = self.connection().await;
        let connection = connection.map_err(|failed| format!("connect {}", code(failed)))?;
        for statement in statements() {
            let prepared = connection.prepare_typed(statement.sql, statement.params);
            prepared
                .await
                .map_err(|error| format!("{} {}", statement.name, code(failure(&error))))?;
        }
        Ok(())
    }

    /// A connection whose statement is still running past its deadline, which may yet commit (a send it admits stays
    /// admitted, as when a connection is lost mid-statement). Its answer is never read. The connection stays out of the pool
    /// briefly until Postgres answers an empty query sent behind the statement (or the bounded wait expires), so the pool
    /// avoids immediate connection pileup without wedging slots behind a stalled read or socket, and is then closed, never
    /// reused. Cancelling the statement would take a second connection, and a cancel through a transaction pooler can reach
    /// another client's statement.
    fn abandon(&self, request: InFlight, admitting: bool) {
        let mut abandoned = self
            .abandoned
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(tasks) = abandoned.as_mut() else {
            return;
        };
        while tasks.try_join_next().is_some() {}
        let wait = if admitting {
            self.abandoned_wait
        } else {
            self.abandoned_wait.min(ABANDONED_READ)
        };
        tasks.spawn(async move {
            if let Some(connection) = &request.0 {
                drop(timeout(wait, connection.simple_query("")).await);
            }
            drop(request);
        });
    }
}

/// The server's chain verified against `roots` and its host name always, no client certificate, on the crypto provider
/// installed at start (main).
/// Shared rustls client config trusting only built-in webpki roots (reused by direct `LISTEN` sessions).
pub(crate) fn tls_config() -> Option<ClientConfig> {
    let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    tls(roots)
}

fn tls(roots: RootCertStore) -> Option<ClientConfig> {
    let provider = CryptoProvider::get_default()?.clone();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(config)
}

pub(crate) fn column<'a, T: FromSql<'a>>(row: &'a Row, name: &str) -> Result<T, Failure> {
    row.try_get(name).map_err(|_| Failure::internal())
}

pub(crate) fn list(row: &Row, name: &str) -> Result<Vec<String>, Failure> {
    let value: Value = column(row, name)?;
    let list = strings(&value).ok_or_else(Failure::internal)?;
    Ok(list.into_iter().map(str::to_owned).collect())
}

fn key_row(row: &Row) -> Result<KeyRow, Failure> {
    key_columns(row, mail_row(row))
}

fn send_row(row: &Row) -> Result<SendRow, Failure> {
    Ok(SendRow {
        key: key_columns(row, Ok(None))?,
        decision: column(row, "s")?,
        ineligible: column(row, "ineligible")?,
    })
}

pub(crate) fn key_columns(row: &Row, mail: Found) -> Result<KeyRow, Failure> {
    Ok(KeyRow {
        workspace_id: column(row, "workspace_id")?,
        permissions: list(row, "permissions")?,
        domains: list(row, "domains")?,
        grant_id: column(row, "grant_id")?,
        sender_id: column(row, "sender_id")?,
        agent_setup: column(row, "agent_setup")?,
        expires_at: column(row, "expires_at")?,
        revoked_at: column(row, "revoked_at")?,
        revoked_via: column(row, "revoked_via")?,
        ended: column(row, "ended")?,
        max_requests: column(row, "max_requests")?,
        used: column(row, "used")?,
        mail,
    })
}

fn mail_row(row: &Row) -> Found {
    let Some(id) = column(row, "email_id")? else {
        return Ok(None);
    };
    Ok(Some(MailRow {
        untrusted_content: column(row, "untrusted_content")?,
        id,
        region: column(row, "region")?,
        campaign_id: column(row, "campaign_id")?,
        from: column(row, "from_address")?,
        from_name: column(row, "from_name")?,
        kind: column(row, "kind")?,
        to: column(row, "to_addresses")?,
        cc: column(row, "cc_addresses")?,
        bcc: column(row, "bcc_addresses")?,
        subject: column(row, "subject")?,
        status: column(row, "status")?,
        provider_id: column(row, "provider_id")?,
        simulated: column(row, "simulated")?,
        attempt_started_at: column(row, "attempt_started_at")?,
        error_code: column(row, "error_code")?,
        suppression_reason: column(row, "suppression_reason")?,
        scheduled_at: column(row, "scheduled_at")?,
        created_at: column(row, "created_at")?,
        updated_at: column(row, "updated_at")?,
        sender_id: column(row, "email_sender_id")?,
    }))
}

/// What a driver error is to the caller. Its text is never logged or answered.
fn failure(error: &Error) -> Failure {
    let Some(database) = error.as_db_error() else {
        let dropped = error
            .source()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .is_some_and(|source| connection_lost(source.kind()));
        return if dropped || error.is_closed() {
            unavailable()
        } else {
            Failure::internal()
        };
    };
    refused(database.code().code(), database.message())
}

/// api/src/core/errors.ts TRANSIENT_SOCKET_CODES, and a connection that ended (TRANSIENT_DRIVER_MESSAGE).
fn connection_lost(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::*;
    matches!(
        kind,
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | BrokenPipe
            | TimedOut
            | UnexpectedEof
    )
}

/// api/src/core/errors.ts describeApiFailure, for what Postgres refused.
fn refused(code: &str, message: &str) -> Failure {
    let transient = matches!(
        code,
        "58000"
            | "53300"
            | "57P01"
            | "57P02"
            | "57P03"
            | "25006"
            | "53100"
            | "57014"
            | "55P03"
            | "25P04"
    );
    let mut failure =
        if transient || code.starts_with("08") || code == "XX000" && read_only_cluster(message) {
            unavailable()
        } else {
            match code {
            "40P01" | "40001" => Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "DATABASE_CONFLICT",
                "The request conflicted with a concurrent change and was rolled back. Retry it.",
            )
            .retry("1"),
            "22021" | "22P05" => Failure::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_FAILED",
                "Request fields are invalid: text cannot contain the NUL character (U+0000).",
            ),
            _ => Failure::internal(),
        }
        };
    // Logged only in the shape Postgres gives it: a server that puts other text there does not write our log lines.
    let shaped = code.len() == 5
        && code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
    failure.database_code = shaped.then(|| code.to_owned());
    failure
}

fn read_only_cluster(message: &str) -> bool {
    message
        .strip_prefix("pg_readonly: invalid statement because cluster is read-only")
        .is_some_and(|rest| {
            !rest.starts_with(|next: char| next.is_ascii_alphanumeric() || next == '_')
        })
}

fn unavailable() -> Failure {
    Failure::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "DATABASE_UNAVAILABLE",
        "The database is briefly unavailable. Retry the request.",
    )
    .retry("1")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::crypto::ring;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    /// One answer of the stand-in below.
    pub(crate) enum Reply {
        /// Columns with their types, and one row of values in the binary format (none at all for no row).
        Rows(Vec<(&'static str, Type)>, Option<Vec<Option<Vec<u8>>>>),
        Error(&'static str, &'static str),
        /// Nothing until the sender speaks, then no row.
        Held(oneshot::Receiver<()>),
        HangUp,
    }

    /// What arrived before one Sync, or one simple Query: each message's tag, in order, the Parse (or Query) message's
    /// contents and the Bind message's.
    pub(crate) struct Seen {
        pub tags: String,
        pub parse: Vec<u8>,
        pub bind: Vec<u8>,
    }

    /// The SSLRequest code.
    const TLS_REQUEST: [u8; 4] = 80_877_103_u32.to_be_bytes();

    /// Speaks just enough of Postgres's protocol to one connection at a time to answer each statement with the next reply.
    /// A request for TLS is answered "N" and ends that connection, seen as "N" with whatever arrived after the answer.
    pub(crate) async fn stand_in(
        replies: Vec<Reply>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<Seen>) {
        serve(replies, None).await
    }

    /// The same behind TLS with this certificate chain. Each connection is seen first as "tls", after its request for it.
    async fn stand_in_tls(
        replies: Vec<Reply>,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<Seen>) {
        let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        serve(replies, Some(TlsAcceptor::from(Arc::new(config)))).await
    }

    async fn serve(
        replies: Vec<Reply>,
        tls: Option<TlsAcceptor>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<Seen>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, seen) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut replies = replies.into_iter();
            while let Ok((stream, _)) = listener.accept().await {
                accept(stream, tls.as_ref(), &mut replies, &sender).await;
            }
        });
        (address, seen)
    }

    async fn accept(
        mut stream: TcpStream,
        tls: Option<&TlsAcceptor>,
        replies: &mut std::vec::IntoIter<Reply>,
        sender: &mpsc::UnboundedSender<Seen>,
    ) -> Option<()> {
        let seen = |tags: &str, parse: Vec<u8>| {
            let bind = Vec::new();
            let tags = tags.to_owned();
            sender.send(Seen { tags, parse, bind }).unwrap_or_default();
        };
        let requested = startup(&mut stream).await? == TLS_REQUEST;
        let Some(acceptor) = tls else {
            if !requested {
                return session(stream, replies, sender).await;
            }
            stream.write_all(b"N").await.ok()?;
            let mut after = Vec::new();
            stream.read_to_end(&mut after).await.ok()?;
            seen("N", after);
            return None;
        };
        if !requested {
            return None;
        }
        stream.write_all(b"S").await.ok()?;
        let mut stream = acceptor.accept(stream).await.ok()?;
        seen("tls", Vec::new());
        startup(&mut stream).await?;
        session(stream, replies, sender).await
    }

    /// The startup message (or the request for TLS) without its length.
    async fn startup(stream: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
        let length = stream.read_u32().await.ok()?;
        let mut startup = vec![0; usize::try_from(length).ok()?.checked_sub(4)?];
        stream.read_exact(&mut startup).await.ok()?;
        Some(startup)
    }

    /// One connection after its startup message.
    async fn session(
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        replies: &mut std::vec::IntoIter<Reply>,
        sender: &mpsc::UnboundedSender<Seen>,
    ) -> Option<()> {
        let mut greeting = message(b'R', &0_u32.to_be_bytes());
        greeting.extend(message(b'Z', b"I"));
        stream.write_all(&greeting).await.ok()?;
        while let Some(request) = request(&mut stream).await {
            // START TRANSACTION, COMMIT or ROLLBACK: seen, and always taken.
            if request.tags == "Q" {
                sender.send(request).unwrap_or_default();
                stream.write_all(&message(b'C', b"OK\0")).await.ok()?;
                stream.write_all(&message(b'Z', b"I")).await.ok()?;
                continue;
            }
            // A prepared statement being closed.
            if request.tags == "CS" {
                stream.write_all(&message(b'3', b"")).await.ok()?;
                stream.write_all(&message(b'Z', b"I")).await.ok()?;
                continue;
            }
            let tags = request.tags.clone();
            let declared = declared(&request.parse).to_vec();
            sender.send(request).unwrap_or_default();
            let answer = match replies.next() {
                Some(Reply::Rows(columns, values)) => rows(&tags, &declared, &columns, values),
                Some(Reply::Error(code, text)) => {
                    let fields = format!("SERROR\0C{code}\0M{text}\0\0");
                    message(b'E', fields.as_bytes())
                }
                Some(Reply::Held(released)) => {
                    // The test ended, or let go: either way this connection is done waiting.
                    released.await.ok()?;
                    rows(&tags, &declared, &[], None)
                }
                Some(Reply::HangUp) | None => return None,
            };
            // A client that closed its connection (a write past its deadline) is not waiting for this.
            stream.write_all(&answer).await.ok()?;
            stream.write_all(&message(b'Z', b"I")).await.ok()?;
        }
        None
    }

    async fn request(stream: &mut (impl AsyncRead + Unpin)) -> Option<Seen> {
        let mut seen = Seen {
            tags: String::new(),
            parse: Vec::new(),
            bind: Vec::new(),
        };
        loop {
            let tag = stream.read_u8().await.ok()?;
            let length = stream.read_u32().await.ok()?;
            let mut body = vec![0; length as usize - 4];
            stream.read_exact(&mut body).await.ok()?;
            seen.tags.push(tag.into());
            match tag {
                b'P' => seen.parse = body,
                b'B' => seen.bind = body,
                b'Q' => {
                    seen.parse = body;
                    return Some(seen);
                }
                b'S' => return Some(seen),
                b'X' => return None,
                _ => {}
            }
        }
    }

    /// The parameter types a Parse message declares, as a ParameterDescription carries them (Postgres echoes them).
    fn declared(parse: &[u8]) -> &[u8] {
        parse.splitn(3, |byte| *byte == 0).nth(2).unwrap_or(&[0, 0])
    }

    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![tag];
        message.extend(u32::try_from(body.len() + 4).unwrap().to_be_bytes());
        message.extend(body);
        message
    }

    /// The answer to what was sent: ParseComplete for a Parse, BindComplete for a Bind, the parameters and columns for a
    /// Describe, the row and the end for an Execute.
    fn rows(
        tags: &str,
        declared: &[u8],
        columns: &[(&str, Type)],
        values: Option<Vec<Option<Vec<u8>>>>,
    ) -> Vec<u8> {
        let count = u16::try_from(columns.len()).unwrap().to_be_bytes();
        let mut description = count.to_vec();
        for (name, kind) in columns {
            description.extend(name.as_bytes());
            description.extend([0; 7]);
            description.extend(kind.oid().to_be_bytes());
            description.extend((-1_i16).to_be_bytes());
            description.extend((-1_i32).to_be_bytes());
            description.extend(1_u16.to_be_bytes());
        }
        let mut answer = Vec::new();
        if tags.contains('P') {
            answer.extend(message(b'1', b""));
        }
        if tags.contains('B') {
            answer.extend(message(b'2', b""));
        }
        if tags.contains('D') {
            answer.extend(message(b't', declared));
            answer.extend(message(b'T', &description));
        }
        if !tags.contains('E') {
            return answer;
        }
        if let Some(values) = values {
            let mut data = count.to_vec();
            for value in values {
                let length = value
                    .as_ref()
                    .map_or(-1, |v| i32::try_from(v.len()).unwrap());
                data.extend(length.to_be_bytes());
                data.extend(value.unwrap_or_default());
            }
            answer.extend(message(b'D', &data));
        }
        answer.extend(message(b'C', b"SELECT 1\0"));
        answer
    }

    fn code_of(failure: &Failure) -> (u16, &'static str, bool, Option<&'static str>) {
        (
            failure.status.as_u16(),
            failure.code,
            failure.retryable,
            failure.retry_after,
        )
    }

    #[test]
    fn what_postgres_refuses_reads_as_the_typescript_api_says_it() {
        let transient = (503, "DATABASE_UNAVAILABLE", true, Some("1"));
        let conflict = (503, "DATABASE_CONFLICT", true, Some("1"));
        let text = (422, "VALIDATION_FAILED", false, None);
        let internal = (500, "INTERNAL_ERROR", false, None);
        for (codes, expected) in [
            (
                &[
                    "58000", "53300", "57P01", "57P02", "57P03", "25006", "53100", "57014",
                    "55P03", "25P04", "08000", "08006", "08P01",
                ][..],
                transient,
            ),
            (&["40P01", "40001"], conflict),
            (&["22021", "22P05"], text),
            (
                &[
                    "XX000", "21000", "28P01", "3D000", "42P01", "42703", "42883", "53200",
                    "57000", "40003", "0A000",
                ],
                internal,
            ),
        ] {
            for code in codes {
                let failure = refused(code, "never shown");
                assert_eq!(code_of(&failure), expected, "{code}");
                assert_eq!(failure.database_code.as_deref(), Some(*code));
                assert!(!failure.message.contains("never shown"));
            }
        }
        for code in ["", "42P0", "42P011", "42p01", "42P0\n", "\"x\":1"] {
            let failure = refused(code, "never shown");
            assert_eq!(code_of(&failure), internal, "{code:?}");
            assert_eq!(failure.database_code, None, "{code:?}");
        }
        assert_eq!(
            refused("08006", "").message,
            "The database is briefly unavailable. Retry the request."
        );
        assert_eq!(
            refused("40001", "").message,
            "The request conflicted with a concurrent change and was rolled back. Retry it."
        );
        assert_eq!(
            refused("22021", "").message,
            "Request fields are invalid: text cannot contain the NUL character (U+0000)."
        );
        assert_eq!(
            refused("42P01", "").message,
            "Unexpected server failure. Use the request ID to locate the server log."
        );
    }

    #[test]
    fn a_read_only_cluster_is_told_by_its_message() {
        let prefix = "pg_readonly: invalid statement because cluster is read-only";
        for (message, expected) in [
            (prefix.to_owned(), 503),
            (format!("{prefix}, retry"), 503),
            (format!("{prefix} x"), 503),
            (format!("{prefix}x"), 500),
            (format!("{prefix}_"), 500),
            (format!(" {prefix}"), 500),
        ] {
            assert_eq!(refused("XX000", &message).status, expected, "{message}");
        }
        assert_eq!(refused("XX001", prefix).status, 500);
    }

    #[test]
    fn a_lost_connection_is_unavailable() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::TimedOut,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(connection_lost(kind));
        }
        assert!(!connection_lost(io::ErrorKind::HostUnreachable));
        assert!(!connection_lost(io::ErrorKind::InvalidInput));
    }

    #[test]
    fn every_parameter_a_statement_names_is_declared() {
        for statement in statements() {
            let last = statement.params.len();
            for n in 1..=last {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} ${n}",
                    statement.name
                );
            }
            assert!(!statement.sql.contains(&format!("${}", last + 1)));
        }
        let mut names: Vec<_> = statements()
            .iter()
            .map(|statement| statement.name)
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), statements().len());
    }

    /// The text between `start` and the first `end` after it.
    fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
        let from = text.find(start).unwrap() + start.len();
        let to = text[from..].find(end).unwrap();
        &text[from..from + to]
    }

    /// S1 is TypeScript's generated text between this server's head and final SELECT, and no branch of it reaches the
    /// charge, the touch or the decision for a key that has ended or an approval made (db.rs send_head says why; the
    /// real-database proof is the acceptance test).
    #[test]
    fn s1_is_the_generated_admission_behind_a_head_that_admits_only_working_keys() {
        let key_gate = "CASE WHEN credential.ended OR credential.grant_id IS NOT NULL OR credential.sender_id IS NOT NULL THEN false\n        WHEN NOT (credential.permissions ?| ARRAY['manage','send']) THEN true\n        ELSE idempotency_admits(credential.workspace_id, credential.id, $3, $4) END";
        let nokey_gate =
            "NOT credential.ended AND credential.grant_id IS NULL AND credential.sender_id IS NULL";
        for (statement, file, gate, clock, admission) in [
            (&*SEND_KEY, SEND_KEY_FIXTURE, key_gate, "$5", "$12::jsonb"),
            (
                &*SEND_NOKEY,
                SEND_NOKEY_FIXTURE,
                nokey_gate,
                "$3",
                "$5::jsonb",
            ),
        ] {
            let (comment, sql) = file.split_once('\n').unwrap();
            assert!(
                comment.starts_with(
                    "-- Generated by 'node --import tsx scripts/rust-send-fixtures.ts'"
                )
            );
            assert!(sql.starts_with("submitted_rows AS MATERIALIZED"));
            assert_eq!(
                statement.sql.matches(sql).count(),
                1,
                "{} holds the fixture verbatim",
                statement.name
            );
            assert!(!statement.sql.contains("-- Generated"));
            let (head, rest) = statement.sql.split_once(sql).unwrap();
            assert_eq!(rest, SEND_FINAL);
            assert!(!rest.contains("touched") && !sql.contains("touched"));
            assert!(head.starts_with("/* send admission: "));
            // The lock deadline first, and the key read from it.
            let first = between(head, "WITH ", ",\n");
            assert_eq!(
                first,
                "deadline AS MATERIALIZED (SELECT set_config('lock_timeout','5000',true) AS lock_timeout)"
            );
            assert!(
                between(head, "credential AS MATERIALIZED (", "), chargeable")
                    .contains("FROM deadline, api_keys k ")
            );
            // Charged only past the gate; nothing else reads the key's rows to write.
            assert_eq!(
                between(
                    head,
                    "SELECT workspace_id, key_id, max_requests FROM credential WHERE ",
                    "\n    ), budget_charge"
                ),
                gate
            );
            let charge = between(head, "budget_charge AS (", "), budget AS");
            // Its rows are chargeable's; credential is read only for the limit.
            assert!(charge.contains("SELECT c.workspace_id, c.key_id, date_trunc('minute', now()), 1 FROM chargeable c\n"));
            assert_eq!(charge.matches("FROM credential").count(), 2);
            assert_eq!(charge.matches("(SELECT max_requests").count(), 2);
            let budget = between(head, "budget AS (", "), touched");
            assert!(
                budget.contains("FROM budget_charge") && budget.contains("FROM chargeable c WHERE")
            );
            let touched = between(head, "touched AS (", "), principal");
            assert!(touched.contains(&format!(
                "{clock}::timestamptz FROM credential, budget WHERE"
            )));
            assert!(head.ends_with("principal AS MATERIALIZED (SELECT k.*,b.used FROM credential k LEFT JOIN budget b ON true),\n  "));
            // The decision is asked only of a charged key: a NULL used is answered first.
            let state = between(sql, "state AS MATERIALIZED (", "), raw_submitted");
            assert!(state.trim_start().starts_with("SELECT k.*, CASE WHEN k.used IS NULL THEN jsonb_build_object('previous',NULL,'busy',true) WHEN k.used<=k.max_requests AND k.permissions ?| ARRAY['manage','send'] THEN "));
            assert_eq!(statement.sql.matches("send_admission(").count(), 1);
            assert!(state.contains(&format!("send_admission(k.workspace_id, jsonb_build_object('id',k.id,'domains',k.domains), {admission}")));
            // Every write reads only a decision that allowed.
            assert!(
                between(sql, "raw_submitted AS MATERIALIZED (", "\n  ),")
                    .contains("WHERE k.s->>'allowed'='true'")
            );
            assert!(
                between(sql, " submitted AS MATERIALIZED (", "),")
                    .contains("FROM raw_submitted WHERE NOT EXISTS (SELECT 1 FROM ineligible)")
            );
            for (write, end) in [
                ("inserted AS (", "),\n"),
                ("links AS (", "),\n"),
                ("tokens AS (", ")\n"),
            ] {
                assert!(
                    between(sql, write, end).contains(" FROM submitted"),
                    "{write}"
                );
            }
            assert_eq!(statement.sql.matches("INSERT INTO").count(), 4);
            assert_eq!(
                statement.sql.matches("UPDATE ").count(),
                2,
                "the budget's upsert and touched"
            );
        }
        // getEmail never charges a sender's key, and skips approval charges only in the dedicated read slot.
        assert_eq!(
            between(
                KEY_GET_EMAIL.sql,
                "SELECT workspace_id, key_id, max_requests FROM credential WHERE ",
                "\n    ), budget_charge"
            ),
            "NOT credential.ended AND credential.sender_id IS NULL\n        AND (NOT $5 OR credential.grant_id IS NULL)"
        );
        assert!(KEY_GET_EMAIL.sql.contains(
            "NOT credential.ended AND budget.used <= credential.max_requests AND credential.grant_id IS NULL AND credential.sender_id IS NULL\n    AND "
        ));
        assert!(
            KEY_GET_EMAIL
                .sql
                .contains("credential.grant_id, credential.sender_id, credential.agent_setup")
        );
        for statement in [&*SEND_KEY, &*SEND_NOKEY] {
            assert!(
                statement
                    .sql
                    .contains("k.grant_id, k.sender_id, k.agent_setup")
            );
        }
    }

    #[test]
    fn the_touch_stays_out_of_the_final_query() {
        assert_eq!(KEY_GET_EMAIL.sql.matches("touched").count(), 1);
        assert!(!KEY_GET_EMAIL.sql.contains("FOR SHARE"));
        assert_eq!(
            GRANT_GET_EMAIL
                .sql
                .matches("FOR SHARE OF g, i, m, u")
                .count(),
            1
        );
        assert!(!GRANT_GET_EMAIL.sql.contains("api_keys"));
    }

    #[tokio::test]
    async fn the_check_names_the_statement_that_failed() {
        let empty = || Reply::Rows(vec![], None);
        for (replies, expected) in [
            ((0..statements().len()).map(|_| empty()).collect(), Ok(())),
            (
                vec![Reply::Error("42P01", "x")],
                Err("key_get_email 42P01".to_owned()),
            ),
            (
                vec![empty(), Reply::Error("42703", "x")],
                Err("grant_get_email 42703".to_owned()),
            ),
            (
                vec![empty(), empty(), Reply::Error("42P01", "x")],
                Err("send_key 42P01".to_owned()),
            ),
            (
                vec![
                    empty(),
                    empty(),
                    empty(),
                    empty(),
                    empty(),
                    empty(),
                    Reply::Error("42P01", "x"),
                ],
                Err("health_minutes 42P01".to_owned()),
            ),
        ] {
            let (address, _seen) = stand_in(replies).await;
            assert_eq!(database(address).check().await, expected);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let refused = database(address).check().await;
        assert_eq!(refused, Err("connect -----".to_owned()));
    }

    pub(crate) fn database(address: SocketAddr) -> Database {
        let url = format!("postgres://api@{address}/test");
        Database::new(&Connection {
            postgres: url.parse().unwrap(),
            pool: 1,
            statements: Statements::Unnamed,
            idle: Duration::from_secs(30),
            lifetime: Duration::from_secs(1800),
        })
        .unwrap()
    }

    /// One connection at most, through the configuration's own rules.
    fn connection(url: &str, statements: &str) -> Connection {
        let env = |name: &str| match name {
            "DATABASE_URL" => Some(url.into()),
            "NIGHTMAIL_DB_POOL" => Some("1".into()),
            "NIGHTMAIL_DB_STATEMENTS" => Some(statements.into()),
            _ => None,
        };
        Connection::load(env).unwrap().unwrap()
    }

    /// As main does at start.
    fn crypto() {
        ring::default_provider().install_default().ok();
    }

    /// A certificate authority of the test's own.
    fn authority(name: &str) -> (rcgen::Issuer<'static, rcgen::KeyPair>, RootCertStore) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        (rcgen::Issuer::new(params, key), roots)
    }

    /// A server certificate for `name` from `issuer`.
    fn server(
        name: &str,
        issuer: &rcgen::Issuer<'static, rcgen::KeyPair>,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, issuer).unwrap();
        let key = PrivatePkcs8KeyDer::from(key.serialize_der());
        (vec![certificate.der().clone()], key.into())
    }

    /// Why the pool could not connect, with every cause.
    async fn refusal(database: &Database) -> String {
        let Err(deadpool_postgres::PoolError::Backend(error)) = database.pool.get().await else {
            panic!("connected");
        };
        let mut text = error.to_string();
        let mut cause = error.source();
        while let Some(source) = cause {
            text.push_str(&format!(" / {source}"));
            cause = source.source();
        }
        text
    }

    fn tls_url(address: SocketAddr, extra: &str) -> String {
        let port = address.port();
        format!("postgres://api@localhost:{port}/test?hostaddr=127.0.0.1&sslmode=require{extra}")
    }

    #[tokio::test]
    async fn tls_verifies_the_chain_and_the_host_name() {
        crypto();
        let empty = || Reply::Rows(vec![], None);
        let (issuer, roots) = authority("test CA");
        let (chain, key) = server("localhost", &issuer);
        let replies = (0..statements().len()).map(|_| empty()).collect();
        let (address, mut seen) = stand_in_tls(replies, chain, key).await;
        let trusted = |address| {
            let connection = connection(&tls_url(address, ""), "unnamed");
            Database::trusting(&connection, roots.clone()).unwrap()
        };
        assert_eq!(trusted(address).check().await, Ok(()));
        let handshake = seen.recv().await.unwrap();
        assert_eq!(handshake.tags, "tls");
        assert_eq!(seen.recv().await.unwrap().tags, "PDS");

        // From the trusted authority, for another name.
        let (chain, key) = server("db.example", &issuer);
        let (address, mut seen) = stand_in_tls(vec![], chain, key).await;
        let refused = refusal(&trusted(address)).await;
        assert!(
            refused.contains(r#"certificate not valid for name "localhost""#),
            "{refused}"
        );
        // To a request, what TypeScript answers a certificate its own TLS refuses (not one of api/src/core/errors.ts's
        // transient failures): a retry does not mend it.
        let get = trusted(address);
        let failed = get
            .key_get_email(1200, "hash", "em_1", false)
            .await
            .unwrap_err();
        assert_eq!(code_of(&failed), (500, "INTERNAL_ERROR", false, None));
        assert!(seen.try_recv().is_err(), "no session");

        // For the right name, from an authority not trusted.
        let (other, _) = authority("other CA");
        let (chain, key) = server("localhost", &other);
        let (address, mut seen) = stand_in_tls(vec![], chain, key).await;
        let refused = refusal(&trusted(address)).await;
        assert!(
            refused.contains("invalid peer certificate: UnknownIssuer"),
            "{refused}"
        );
        assert!(seen.try_recv().is_err(), "no session");
    }

    #[tokio::test]
    async fn a_server_without_tls_is_a_failed_connection_and_hears_nothing_more() {
        crypto();
        let (address, mut seen) = stand_in(vec![]).await;
        let (_, roots) = authority("test CA");
        let database = Database::trusting(&connection(&tls_url(address, ""), "unnamed"), roots);
        let database = database.unwrap();
        assert!(
            refusal(&database)
                .await
                .contains("server does not support TLS")
        );
        let answered = seen.recv().await.unwrap();
        assert_eq!(answered.tags, "N");
        assert_eq!(
            answered.parse, b"",
            "nothing in clear text after the answer"
        );
        assert_eq!(database.check().await, Err("connect -----".to_owned()));
        // As TypeScript answers "The server does not support SSL connections".
        let failed = database.key_get_email(1200, "hash", "em_1", false).await;
        let failed = failed.unwrap_err();
        assert_eq!(code_of(&failed), (500, "INTERNAL_ERROR", false, None));
    }

    /// The other kind of failed handshake, as errors.ts sorts it (a reset or ended connection): briefly unavailable.
    #[tokio::test]
    async fn a_connection_that_ends_at_the_request_for_tls_is_unavailable() {
        crypto();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                // The request is read, and the connection closed without an answer.
                drop(startup(&mut stream).await);
            }
        });
        let (_, roots) = authority("test CA");
        let database = Database::trusting(&connection(&tls_url(address, ""), "unnamed"), roots);
        let database = database.unwrap();
        let failed = database.key_get_email(1200, "hash", "em_1", false).await;
        let failed = failed.unwrap_err();
        let unavailable = (503, "DATABASE_UNAVAILABLE", true, Some("1"));
        assert_eq!(code_of(&failed), unavailable);
    }

    #[test]
    fn production_trusts_the_built_in_roots() {
        crypto();
        let url = "postgres://db.example/db?sslmode=verify-full&sslrootcert=system";
        assert!(Database::new(&connection(url, "prepared")).is_some());
    }

    #[tokio::test]
    async fn prepared_statements_are_prepared_once_per_connection() {
        let empty = || Reply::Rows(vec![], None);
        let replies = vec![
            empty(),
            empty(),
            empty(),
            Reply::Error("26000", "prepared statement \"s9\" does not exist"),
            empty(),
            empty(),
        ];
        let (address, mut seen) = stand_in(replies).await;
        let url = format!("postgres://api@{address}/test");
        let database = Database::new(&connection(&url, "prepared")).unwrap();
        let get = || database.key_get_email(1200, "hash", "em_1", false);
        assert!(get().await.unwrap().is_none());
        let prepare = seen.recv().await.unwrap();
        assert_eq!(prepare.tags, "PDS");
        let name_end = prepare.parse.iter().position(|byte| *byte == 0).unwrap();
        let name = prepare.parse[..name_end].to_vec();
        assert!(!name.is_empty(), "named");
        assert!(
            prepare.parse[name_end..].starts_with(format!("\0{}\0", KEY_GET_EMAIL.sql).as_bytes())
        );
        let mut types = vec![0, 5];
        for kind in KEY_GET_EMAIL.params {
            types.extend(kind.oid().to_be_bytes());
        }
        assert_eq!(declared(&prepare.parse), types.as_slice(), "declared types");
        let by_name = [&b"\0"[..], &name, b"\0"].concat();
        let execute = seen.recv().await.unwrap();
        assert_eq!(execute.tags, "BES");
        assert!(execute.bind.starts_with(&by_name));

        assert!(get().await.unwrap().is_none());
        let again = seen.recv().await.unwrap();
        assert_eq!(again.tags, "BES", "prepared already");
        assert!(again.bind.starts_with(&by_name));

        // Unknown to the server: answered as any database error, and the connection is closed.
        let failed = get().await.unwrap_err();
        assert_eq!(code_of(&failed), (500, "INTERNAL_ERROR", false, None));
        assert_eq!(failed.database_code.as_deref(), Some("26000"));
        assert_eq!(seen.recv().await.unwrap().tags, "BES");
        assert_eq!(database.connections(), 0);

        // A new connection prepares again.
        assert!(get().await.unwrap().is_none());
        assert_eq!(seen.recv().await.unwrap().tags, "PDS");
        assert_eq!(seen.recv().await.unwrap().tags, "BES");
        assert_eq!(database.connections(), 1);
    }
    fn limited(address: SocketAddr, idle: Duration, lifetime: Duration) -> Database {
        let url = format!("postgres://api@{address}/test");
        Database::new(&Connection {
            postgres: url.parse().unwrap(),
            pool: 1,
            statements: Statements::Unnamed,
            idle,
            lifetime,
        })
        .unwrap()
    }

    impl Database {
        /// When the connection a request would be given now was made.
        async fn made(&self) -> std::time::Instant {
            Object::metrics(&self.pool.get().await.unwrap()).created
        }
    }

    #[tokio::test]
    async fn a_connection_idle_past_its_limit_is_replaced() {
        let (address, _seen) = stand_in(vec![]).await;
        let database = limited(address, Duration::from_secs(1), Duration::from_secs(60));
        let first = database.made().await;
        assert_eq!(database.made().await, first, "used again within the limit");
        tokio::time::sleep(Duration::from_millis(1300)).await;
        // The stand-in serves one connection at a time: the new one is answered only once the old one has closed.
        let second = database.made().await;
        assert_ne!(second, first);
        assert_eq!(database.connections(), 1);
        // The sweep closes an idle one without waiting for a request.
        tokio::time::sleep(Duration::from_millis(1300)).await;
        database.sweep();
        assert_eq!(database.connections(), 0);
    }

    #[tokio::test]
    async fn a_connection_past_its_lifetime_is_replaced_however_busy() {
        let (address, _seen) = stand_in(vec![]).await;
        let database = limited(address, Duration::from_secs(60), Duration::from_secs(2));
        let born = tokio::time::Instant::now();
        let first = database.made().await;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(database.made().await, first);
        }
        tokio::time::sleep_until(born + Duration::from_millis(2300)).await;
        database.sweep();
        assert_eq!(database.connections(), 0);
        assert_ne!(database.made().await, first);
    }

    #[tokio::test]
    async fn a_refused_statement_leaves_a_usable_connection_and_an_unknown_name_none() {
        let replies = vec![
            Reply::Error("55P03", "canceling statement due to lock timeout"),
            Reply::Error("57014", "canceling statement due to user request"),
            Reply::Rows(vec![], None),
            Reply::Error("26000", "prepared statement \"s9\" does not exist"),
        ];
        let (address, mut seen) = stand_in(replies).await;
        let database = database(address);
        let get = || database.key_get_email(1200, "hash", "em_1", false);
        let first = database.made().await;
        for code in ["55P03", "57014"] {
            let failed = get().await.unwrap_err();
            assert_eq!(code_of(&failed).0, 503);
            assert_eq!(failed.database_code.as_deref(), Some(code));
            assert_eq!(database.made().await, first, "kept after {code}");
        }
        assert!(get().await.unwrap().is_none());
        assert_eq!(
            get().await.unwrap_err().database_code.as_deref(),
            Some("26000")
        );
        assert_eq!(database.connections(), 0, "closed after 26000");
        for _ in 0..4 {
            assert_eq!(seen.recv().await.unwrap().tags, "PBDES");
        }
    }

    #[tokio::test]
    async fn an_abandoned_read_releases_its_pool_slot_when_its_wait_expires() {
        let (_release, released) = oneshot::channel();
        let (address, _seen) = stand_in(vec![Reply::Held(released)]).await;
        let mut database = database(address).with_deadline(Duration::from_millis(50));
        database.abandoned_wait = Duration::from_millis(100);
        let started = std::time::Instant::now();
        let failed = database
            .key_get_email(1200, "hash", "em_1", false)
            .await
            .unwrap_err();
        assert_eq!(
            code_of(&failed),
            (503, "DATABASE_UNAVAILABLE", true, Some("1"))
        );
        assert_eq!(database.connections(), 1, "held during fence wait");
        tokio::time::timeout(Duration::from_secs(2), async {
            while database.connections() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("abandoned slot released");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn prepared_send_timeout_before_execute_stays_retryable_and_after_execute_is_unknown() {
        let (_release_prep, released_prep) = oneshot::channel();
        let (address, _seen) = stand_in(vec![Reply::Held(released_prep)]).await;
        let mut database = Database::new(&Connection {
            postgres: format!("postgres://api@{address}/test").parse().unwrap(),
            pool: 1,
            statements: Statements::Prepared,
            idle: Duration::from_secs(30),
            lifetime: Duration::from_secs(1800),
        })
        .unwrap()
        .with_deadline(Duration::from_millis(50));
        database.abandoned_wait = Duration::from_millis(50);
        let empty_rows = serde_json::json!([]);
        let policy = serde_json::json!({});
        let admission = Admission {
            path: "/v1/emails/send",
            rows: &empty_rows,
            policy: &policy,
            claim: None,
        };
        let prep = database
            .send_admission(1200, "hash", &admission)
            .await
            .unwrap_err();
        assert_eq!(
            code_of(&prep),
            (503, "DATABASE_UNAVAILABLE", true, Some("1"))
        );

        let (_release_exec, released_exec) = oneshot::channel();
        let (address, _seen) =
            stand_in(vec![Reply::Rows(vec![], None), Reply::Held(released_exec)]).await;
        let mut database = Database::new(&Connection {
            postgres: format!("postgres://api@{address}/test").parse().unwrap(),
            pool: 1,
            statements: Statements::Prepared,
            idle: Duration::from_secs(30),
            lifetime: Duration::from_secs(1800),
        })
        .unwrap()
        .with_deadline(Duration::from_millis(50));
        database.abandoned_wait = Duration::from_millis(50);
        let exec = database
            .send_admission(1200, "hash", &admission)
            .await
            .unwrap_err();
        assert_eq!(code_of(&exec), (503, "SEND_RESULT_UNKNOWN", false, None));
    }

    #[test]
    fn compiled_sql_binds_sequential_typed_placeholders() {
        let mut q = CompiledSql::new();
        q.push("SELECT id FROM audience_contacts WHERE workspace_id = ")
            .bind(SqlParam::Text("ws_1".to_owned()))
            .push(" AND suppressed = ")
            .bind(SqlParam::Bool(false))
            .push(" AND score >= ")
            .bind(SqlParam::Int4(5))
            .push(" LIMIT ")
            .bind(SqlParam::Int8(10));
        assert_eq!(
            q.sql(),
            "SELECT id FROM audience_contacts WHERE workspace_id = $1 AND suppressed = $2 AND score >= $3 LIMIT $4"
        );
        assert_eq!(q.param_count(), 4);
    }

    async fn tx_stand_in(
        on_query: impl Fn(&str, usize) -> Reply + Send + 'static,
        on_simple: impl Fn(&str, usize) -> SimpleReply + Send + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut q_idx = 0usize;
            let mut s_idx = 0usize;
            let mut tx_aborted = false;
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            if startup(&mut stream).await.is_none() {
                return;
            }
            let mut greeting = message(b'R', &0_u32.to_be_bytes());
            greeting.extend(message(b'Z', b"I"));
            if stream.write_all(&greeting).await.is_err() {
                return;
            }
            while let Some(req) = request(&mut stream).await {
                if req.tags == "Q" {
                    let sql = str::from_utf8(&req.parse)
                        .unwrap_or("")
                        .trim_end_matches('\0');
                    let reply = on_simple(sql, s_idx);
                    s_idx += 1;
                    match reply {
                        SimpleReply::Ok(tag) => {
                            let wire_tag = if sql == "COMMIT" && tx_aborted {
                                tx_aborted = false;
                                "ROLLBACK"
                            } else {
                                if sql.starts_with("ROLLBACK") {
                                    tx_aborted = false;
                                }
                                tag
                            };
                            let mut body = wire_tag.as_bytes().to_vec();
                            body.push(0);
                            if stream.write_all(&message(b'C', &body)).await.is_err() {
                                return;
                            }
                            let state = if tx_aborted { b"E" } else { b"T" };
                            if stream.write_all(&message(b'Z', state)).await.is_err() {
                                return;
                            }
                        }
                        SimpleReply::Error(code, text) => {
                            tx_aborted = true;
                            let fields = format!("SERROR\0C{code}\0M{text}\0\0");
                            if stream
                                .write_all(&message(b'E', fields.as_bytes()))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            if stream.write_all(&message(b'Z', b"E")).await.is_err() {
                                return;
                            }
                        }
                        SimpleReply::HangUp => return,
                    }
                    continue;
                }
                let sql = req
                    .parse
                    .splitn(3, |&b| b == 0)
                    .nth(1)
                    .and_then(|s| str::from_utf8(s).ok())
                    .unwrap_or("");
                let declared = declared(&req.parse).to_vec();
                let reply = on_query(sql, q_idx);
                q_idx += 1;
                let wire = match reply {
                    Reply::Rows(cols, vals) => rows(&req.tags, &declared, &cols, vals),
                    Reply::Error(code, text) => {
                        tx_aborted = true;
                        let fields = format!("SERROR\0C{code}\0M{text}\0\0");
                        message(b'E', fields.as_bytes())
                    }
                    Reply::Held(rx) => {
                        drop(rx.await);
                        rows(&req.tags, &declared, &[], None)
                    }
                    Reply::HangUp => return,
                };
                if stream.write_all(&wire).await.is_err() {
                    return;
                }
                let state = if tx_aborted { b"E" } else { b"T" };
                if stream.write_all(&message(b'Z', state)).await.is_err() {
                    return;
                }
            }
        });
        address
    }

    enum SimpleReply {
        Ok(&'static str),
        Error(&'static str, &'static str),
        HangUp,
    }

    #[tokio::test]
    async fn commit_send_maps_ambiguous_shutdown_and_internal_errors_to_unknown() {
        for code in [
            "08003", "08006", "08007", "40003", "57P01", "57P02", "57P03", "XX000",
        ] {
            let addr = tx_stand_in(
                |_, _| Reply::Rows(vec![], None),
                move |sql, _| {
                    if sql == "COMMIT" {
                        SimpleReply::Error(code, "commit interrupted")
                    } else {
                        SimpleReply::Ok("OK")
                    }
                },
            )
            .await;
            let db = database(addr);
            let mut conn = db.connect_write().await.unwrap();
            let tx = conn
                .transaction(Instant::now() + Duration::from_secs(2))
                .await
                .unwrap();
            let err = tx.commit_send().await.unwrap_err();
            assert_eq!(
                code_of(&err),
                (503, "SEND_RESULT_UNKNOWN", false, None),
                "{code}"
            );
            assert_eq!(err.database_code.as_deref(), Some(code), "{code}");
        }

        // Socket hangup during COMMIT also returns SEND_RESULT_UNKNOWN with no SQLSTATE.
        let addr = tx_stand_in(
            |_, _| Reply::Rows(vec![], None),
            |sql, _| {
                if sql == "COMMIT" {
                    SimpleReply::HangUp
                } else {
                    SimpleReply::Ok("OK")
                }
            },
        )
        .await;
        let db = database(addr);
        let mut conn = db.connect_write().await.unwrap();
        let tx = conn
            .transaction(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        let err = tx.commit_send().await.unwrap_err();
        assert_eq!(code_of(&err), (503, "SEND_RESULT_UNKNOWN", false, None));
        assert_eq!(err.database_code, None);

        // Definitive rollback errors on COMMIT stay distinct from SEND_RESULT_UNKNOWN.
        for (code, expected) in [
            ("40001", (503, "DATABASE_CONFLICT", true, Some("1"))),
            ("40P01", (503, "DATABASE_CONFLICT", true, Some("1"))),
            ("25P02", (500, "INTERNAL_ERROR", false, None)),
            ("23505", (500, "INTERNAL_ERROR", false, None)),
        ] {
            let addr = tx_stand_in(
                |_, _| Reply::Rows(vec![], None),
                move |sql, _| {
                    if sql == "COMMIT" {
                        SimpleReply::Error(code, "rolled back")
                    } else {
                        SimpleReply::Ok("OK")
                    }
                },
            )
            .await;
            let db = database(addr);
            let mut conn = db.connect_write().await.unwrap();
            let tx = conn
                .transaction(Instant::now() + Duration::from_secs(2))
                .await
                .unwrap();
            let err = tx.commit_send().await.unwrap_err();
            assert_eq!(code_of(&err), expected, "{code}");
            assert_eq!(err.database_code.as_deref(), Some(code), "{code}");
        }
    }

    #[tokio::test]
    async fn commit_and_commit_send_refuse_aborted_transactions_unless_savepoint_recovers() {
        static PROBE: Statement = Statement::read("test_probe", &[], "SELECT 1");

        // Non-poisoning query error leaves WriteTx aborted; neither commit nor commit_send may
        // report Ok(()) even though Postgres answers CommandComplete("ROLLBACK") to COMMIT.
        for use_send in [false, true] {
            let addr = tx_stand_in(
                |_, i| {
                    if i == 0 {
                        Reply::Rows(vec![], None)
                    } else {
                        Reply::Error("57014", "canceled")
                    }
                },
                |_, _| SimpleReply::Ok("OK"),
            )
            .await;
            let db = database(addr);
            let mut conn = db.connect_write().await.unwrap();
            let mut tx = conn
                .transaction(Instant::now() + Duration::from_secs(2))
                .await
                .unwrap();
            assert!(tx.query(&PROBE, &[]).await.is_err());
            assert!(!tx.is_poisoned());
            assert!(tx.is_aborted());
            let err = if use_send {
                tx.commit_send().await.unwrap_err()
            } else {
                tx.commit().await.unwrap_err()
            };
            assert_eq!(code_of(&err), (500, "INTERNAL_ERROR", false, None));
            assert_eq!(err.database_code.as_deref(), Some("25P02"));
        }

        // Failed ROLLBACK TO SAVEPOINT (3B001) keeps WriteTx aborted so commit_send refuses.
        let addr = tx_stand_in(
            |_, i| {
                if i == 0 {
                    Reply::Rows(vec![], None)
                } else {
                    Reply::Error("57014", "canceled")
                }
            },
            |sql, _| {
                if sql.starts_with("ROLLBACK TO SAVEPOINT") {
                    SimpleReply::Error("3B001", "no such savepoint")
                } else {
                    SimpleReply::Ok("OK")
                }
            },
        )
        .await;
        let db = database(addr);
        let mut conn = db.connect_write().await.unwrap();
        let mut tx = conn
            .transaction(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        tx.savepoint("runtime_overrides_read").await.unwrap();
        assert!(tx.query(&PROBE, &[]).await.is_err());
        assert!(
            tx.rollback_savepoint("runtime_overrides_read")
                .await
                .is_err()
        );
        assert!(tx.is_aborted());
        let err = tx.commit_send().await.unwrap_err();
        assert_eq!(code_of(&err), (500, "INTERNAL_ERROR", false, None));
        assert_eq!(err.database_code.as_deref(), Some("25P02"));

        // Successful ROLLBACK TO SAVEPOINT clears aborted so commit_send succeeds.
        let addr = tx_stand_in(
            |_, i| {
                if i == 0 {
                    Reply::Rows(vec![], None)
                } else {
                    Reply::Error("57014", "canceled")
                }
            },
            |_, _| SimpleReply::Ok("OK"),
        )
        .await;
        let db = database(addr);
        let mut conn = db.connect_write().await.unwrap();
        let mut tx = conn
            .transaction(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        tx.savepoint("runtime_overrides_read").await.unwrap();
        assert!(tx.query(&PROBE, &[]).await.is_err());
        assert!(tx.is_aborted());
        tx.rollback_savepoint("runtime_overrides_read")
            .await
            .unwrap();
        assert!(!tx.is_aborted());
        tx.release_savepoint("runtime_overrides_read")
            .await
            .unwrap();
        assert!(!tx.is_aborted());
        tx.commit_send().await.unwrap();
    }
}
