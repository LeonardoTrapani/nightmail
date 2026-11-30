//! The statements of the Hosted, content-screened send, in TypeScript's own texts and transactions
//! (gateway/api/fixtures/hosted/statements, manifest.json), and how each is sent. Nothing here decides anything: a
//! statement's answer is read into what it says and no more.
//!
//! Deadlines. A request's statements share one budget ([Statements]): each waits, for its connection and its answer, for
//! the smaller of what any statement here may (db.rs) and what the budget has left, and once it is spent nothing more is
//! sent. Past its wait a statement's connection is abandoned (db.rs abandon): it never goes back to the pool, and is
//! closed once Postgres has answered behind the statement still running, which rolls an open transaction back. The call
//! records' transaction has TypeScript's own limits besides (2 s, lock waits 1.5 s, given up on after 2.5 s in all, its
//! connection abandoned alike). No connection is held while the classifier is asked: each statement takes one and gives
//! it back.

use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use deadpool_postgres::Object;
use serde_json::Value;
use tokio::runtime::Handle;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::{Json, ToSql, Type};

use super::{Database, Statement, abandon, column, failure, key_columns, unavailable};
use crate::auth::KeyRow;
use crate::clock;
use crate::config;
use crate::respond::Failure;

/// api/src/screening/calls.ts WRITE_MS, LOCK_MS and WAIT_MS.
const WRITE_MS: &str = "2000";
const LOCK_MS: &str = "1500";
const CALLS_WAIT: Duration = Duration::from_millis(2500);

/// A fixture's SQL: the text after its header comment lines, without the line ending the generator adds.
fn text(file: &'static str) -> &'static str {
    let mut rest = file;
    while rest.starts_with("--") {
        rest = rest.split_once('\n').map_or("", |(_, rest)| rest);
    }
    rest.strip_suffix('\n').unwrap_or(rest)
}

macro_rules! hosted {
    ($statement:ident, $name:literal, $params:expr) => {
        static $statement: LazyLock<Statement> = LazyLock::new(|| Statement {
            name: $name,
            sql: text(include_str!(concat!(
                "../../fixtures/hosted/statements/",
                $name,
                ".sql"
            ))),
            params: $params,
        });
    };
}

const ADMISSION_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::BOOL,
    Type::TEXT,
    // $9::timestamptz of a text parameter, as every other statement here sends a time.
    Type::TEXT,
];

hosted!(
    CREDENTIAL,
    "credential",
    &[Type::INT4, Type::TEXT, Type::TEXT]
);
hosted!(
    CREDENTIAL_KEY,
    "credential-key",
    &[Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT]
);
hosted!(
    CLAIM,
    "claim",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT]
);
hosted!(
    PRECHECK,
    "precheck",
    &[Type::TEXT, Type::JSONB, Type::JSONB, Type::TEXT]
);
hosted!(ELIGIBILITY, "eligibility", &[Type::JSONB, Type::TEXT]);
hosted!(
    SCREEN_REJECTED,
    "screen-rejected",
    &[Type::TEXT, Type::JSONB]
);
hosted!(
    SCREEN_CALLS_SETTINGS,
    "screen-calls-settings",
    &[Type::TEXT, Type::TEXT]
);
hosted!(
    SCREEN_CALLS_INSERT,
    "screen-calls-insert",
    &[Type::JSONB, Type::TEXT, Type::TEXT]
);
hosted!(
    CLAIM_RELEASE,
    "claim-release",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT]
);
hosted!(ADMISSION_COUNTED, "admission-counted", ADMISSION_PARAMS);
hosted!(ADMISSION, "admission", ADMISSION_PARAMS);
hosted!(
    CLAIM_COMPLETE,
    "claim-complete",
    &[Type::JSONB, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT]
);
hosted!(WAKE, "wake", &[Type::TEXT]);
hosted!(
    LIMIT_NOTICE,
    "limit-notice",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT
    ]
);
hosted!(
    LIMIT_OPERATOR_CARD,
    "limit-operator-card",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::INT4,
        Type::INT4,
        // headroom is numeric: a whole percent, which Postgres takes an int for.
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT
    ]
);

/// Every statement of the manifest's `statements`, in its order.
pub(crate) fn statements() -> [&'static Statement; 13] {
    [
        &CREDENTIAL,
        &CREDENTIAL_KEY,
        &CLAIM,
        &PRECHECK,
        &ELIGIBILITY,
        &SCREEN_REJECTED,
        &SCREEN_CALLS_SETTINGS,
        &SCREEN_CALLS_INSERT,
        &CLAIM_RELEASE,
        &ADMISSION_COUNTED,
        &ADMISSION,
        &CLAIM_COMPLETE,
        &WAKE,
    ]
}

/// The same of the manifest's `recordedSideEffects`: what a send refused at the daily limit queues.
pub(crate) fn side_effects() -> [&'static Statement; 2] {
    [&LIMIT_NOTICE, &LIMIT_OPERATOR_CARD]
}

/// statements/approval.sql, once the fixtures record it: None until then, and the mode does not start
/// (hosted/settings.rs load). Set to Some(include_str!(...)); its parameters are externalMcpGrant's, in its text's order.
pub(crate) const APPROVAL: Option<&str> = None;

/// What the tests run in its place until then: the same parameters, and no text of TypeScript's.
#[cfg(test)]
const AWAITED: Option<&str> = Some("SELECT approval, $1, $2, $3, $4, $5");
#[cfg(not(test))]
const AWAITED: Option<&str> = None;

static APPROVAL_STATEMENT: LazyLock<Option<Statement>> = LazyLock::new(|| {
    APPROVAL.or(AWAITED).map(|file| Statement {
        name: "approval",
        sql: text(file),
        params: &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BOOL, Type::JSONB],
    })
});

/// The approval's statement, when there is one.
pub(crate) fn approval() -> Option<&'static Statement> {
    APPROVAL_STATEMENT.as_ref()
}

/// An approval's row.
pub(crate) struct Approval {
    pub workspace: String,
    pub role: String,
    pub permissions: Vec<String>,
}

/// What the credential statement says of the key: its row, and its id.
pub(crate) struct Credential {
    pub id: String,
    pub key: KeyRow,
}

/// An Idempotency-Key's claim: whose it is.
#[derive(Clone, Copy)]
pub(crate) struct Scope<'a> {
    pub workspace: &'a str,
    pub actor: &'a str,
    pub path: &'a str,
    pub key: &'a str,
}

/// What the precheck says: send_admission's decision, and whether the workspace is on probation.
pub(crate) struct Precheck {
    pub decision: Option<Value>,
    pub probation: bool,
}

/// What the admission is given: the key's facts, the row and the policy. Simulated is false (live SES), the status is
/// queued and nothing is scheduled.
pub(crate) struct Admitting<'a> {
    pub actor: &'a str,
    pub workspace: &'a str,
    pub permissions: &'a [String],
    pub domains: &'a [String],
    pub rows: &'a Value,
    pub policy: &'a Value,
    /// Whether the mail counts as screened on a shared connection: the statement with screen_counted.
    pub counted: bool,
}

/// What the admission says: send_admission's decision and the recipients refused.
#[derive(Debug)]
pub(crate) struct Admitted {
    pub decision: Option<Value>,
    pub ineligible: Option<Value>,
}

/// Why the call records were not written.
pub(crate) enum Unwritten {
    /// Not within [CALLS_WAIT].
    Late,
    Failed(Failure),
}

impl Admitting<'_> {
    fn statement(&self) -> &'static Statement {
        if self.counted {
            &ADMISSION_COUNTED
        } else {
            &ADMISSION
        }
    }
}

fn admitted(rows: &[Row]) -> Result<Admitted, Failure> {
    let row = rows.first().ok_or_else(Failure::internal)?;
    Ok(Admitted {
        decision: column(row, "s")?,
        ineligible: column(row, "ineligible")?,
    })
}

/// One request's statements, under one budget.
pub(crate) struct Statements<'d> {
    database: &'d Database,
    /// Nothing is waited for past this, whatever is left.
    until: Instant,
    left: Mutex<Duration>,
}

impl Database {
    /// Statements that may wait `budget` in all, and never past `until`.
    pub(crate) fn within(&self, budget: Duration, until: Instant) -> Statements<'_> {
        Statements {
            database: self,
            until,
            left: Mutex::new(budget),
        }
    }

    /// The dispatcher's wake (server.ts runtime.dispatch), after the answer: no request's budget.
    pub(crate) async fn hosted_wake(&self, key: &str) -> Result<(), Failure> {
        self.query(&WAKE, &[&key]).await.map(drop)
    }
}

impl Statements<'_> {
    fn left(&self) -> std::sync::MutexGuard<'_, Duration> {
        self.left.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `work`, given how long it may wait (at most `most`), and takes what it waited from the budget. Not run at all
    /// once the budget is spent: nothing is sent that would not be waited for.
    async fn spend<T, F: Future<Output = Result<T, Failure>>>(
        &self,
        most: Duration,
        work: impl FnOnce(Duration) -> F,
    ) -> Result<T, Failure> {
        let started = Instant::now();
        let wait = (*self.left())
            .min(self.until.saturating_duration_since(started))
            .min(most);
        if wait.is_zero() {
            return Err(unavailable());
        }
        let done = work(wait).await;
        let mut left = self.left();
        *left = left.saturating_sub(started.elapsed());
        done
    }

    async fn connection(&self) -> Result<Object, Failure> {
        self.spend(self.database.checkout, |wait| {
            self.database.connection(wait)
        })
        .await
    }

    /// One statement sent alone, once.
    async fn query(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, Failure> {
        let connection = self.connection().await?;
        self.spend(self.database.deadline, |wait| {
            self.database.ask(connection, statement, values, wait)
        })
        .await
    }

    pub(crate) async fn hosted_credential(
        &self,
        rate_limit: i32,
        key_hash: &str,
        gate: Option<(&str, &str)>,
    ) -> Result<Option<Credential>, Failure> {
        let clock = clock::now_iso();
        let rows = match gate {
            Some((path, key)) => {
                let values: [&(dyn ToSql + Sync); 5] =
                    [&rate_limit, &key_hash, &path, &key, &clock];
                self.query(&CREDENTIAL_KEY, &values).await?
            }
            None => {
                let values: [&(dyn ToSql + Sync); 3] = [&rate_limit, &key_hash, &clock];
                self.query(&CREDENTIAL, &values).await?
            }
        };
        let credential = |row| {
            Ok(Credential {
                id: column(row, "id")?,
                key: key_columns(row, Ok(None))?,
            })
        };
        rows.first().map(credential).transpose()
    }

    /// The approval behind a key, when it is active for the key's workspace (oidc-resource.ts externalMcpGrant for lasting
    /// use). [APPROVAL]'s statement: without it the mode does not start, and nothing is answered as approved.
    pub(crate) async fn hosted_approval(
        &self,
        settings: &config::Owned,
        workspace: &str,
        grant: &str,
    ) -> Result<Option<Approval>, Failure> {
        let Some(statement) = approval() else {
            return Err(Failure::internal());
        };
        let values: [&(dyn ToSql + Sync); 5] = [
            &workspace,
            &format!("mcp_{grant}"),
            &settings.account_issuer,
            &settings.multi_tenant,
            &Json(&settings.allowed_subjects),
        ];
        let rows = self.query(statement, &values).await?;
        let approval = |row: &Row| {
            Ok(Approval {
                workspace: column(row, "workspace_id")?,
                role: column(row, "role")?,
                permissions: column(row, "permissions")?,
            })
        };
        rows.first().map(approval).transpose()
    }

    /// The claim, committed before anything slow runs: nothing when this request now owns the key, else what holds it.
    pub(crate) async fn hosted_claim(
        &self,
        scope: Scope<'_>,
        hash: &str,
    ) -> Result<Option<Value>, Failure> {
        let values: [&(dyn ToSql + Sync); 5] = [
            &scope.workspace,
            &scope.actor,
            &scope.path,
            &scope.key,
            &hash,
        ];
        let rows = self.query(&CLAIM, &values).await?;
        let row = rows.first().ok_or_else(Failure::internal)?;
        column(row, "state")
    }

    pub(crate) async fn hosted_precheck(
        &self,
        workspace: &str,
        actor: &Value,
        policy: &Value,
    ) -> Result<Precheck, Failure> {
        let values: [&(dyn ToSql + Sync); 4] = [&workspace, actor, policy, &workspace];
        let rows = self.query(&PRECHECK, &values).await?;
        let row = rows.first().ok_or_else(Failure::internal)?;
        let probation: Option<String> = column(row, "probation")?;
        Ok(Precheck {
            decision: column(row, "s")?,
            probation: probation.is_some(),
        })
    }

    /// The recipients the send can't go to, in order.
    pub(crate) async fn hosted_eligibility(
        &self,
        recipients: &Value,
        workspace: &str,
    ) -> Result<Vec<Value>, Failure> {
        let values: [&(dyn ToSql + Sync); 2] = [recipients, &workspace];
        let rows = self.query(&ELIGIBILITY, &values).await?;
        let recipient = |row: &Row| {
            let (email, reason): (String, String) = (column(row, "email")?, column(row, "reason")?);
            Ok(serde_json::json!({ "ord": 0, "email": email, "reason": reason }))
        };
        rows.iter().map(recipient).collect()
    }

    pub(crate) async fn hosted_rejected(
        &self,
        workspace: &str,
        judged: &Value,
    ) -> Result<(), Failure> {
        let values: [&(dyn ToSql + Sync); 2] = [&workspace, judged];
        self.query(&SCREEN_REJECTED, &values).await.map(drop)
    }

    /// The call records, in their own transaction under TypeScript's own limits (calls.ts flushScreenCalls).
    pub(crate) async fn hosted_screen_calls(&self, records: &Value) -> Result<(), Unwritten> {
        let until = Instant::now() + CALLS_WAIT;
        let written = async {
            let mut transaction = self.hosted_begin().await?;
            let limits: [&(dyn ToSql + Sync); 2] = [&WRITE_MS, &LOCK_MS];
            let before = transaction.query(&SCREEN_CALLS_SETTINGS, &limits).await;
            let before = match before.and_then(restored) {
                Ok(before) => before,
                Err(failure) => {
                    transaction.rollback().await;
                    return Err(failure);
                }
            };
            let values: [&(dyn ToSql + Sync); 3] = [records, &before.0, &before.1];
            if let Err(failure) = transaction.query(&SCREEN_CALLS_INSERT, &values).await {
                transaction.rollback().await;
                return Err(failure);
            }
            transaction.commit().await
        };
        match timeout_at(until, written).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) if Instant::now() >= until => Err(Unwritten::Late),
            Ok(Err(failure)) => Err(Unwritten::Failed(failure)),
            Err(_) => Err(Unwritten::Late),
        }
    }

    /// Frees a claim this request owns and has no result for.
    pub(crate) async fn hosted_release(&self, scope: Scope<'_>) -> Result<(), Failure> {
        let values: [&(dyn ToSql + Sync); 4] =
            [&scope.workspace, &scope.actor, &scope.path, &scope.key];
        self.query(&CLAIM_RELEASE, &values).await.map(drop)
    }

    /// The admission without an Idempotency-Key: one statement, committed with its answer.
    pub(crate) async fn hosted_admit(
        &self,
        admitting: &Admitting<'_>,
    ) -> Result<Admitted, Failure> {
        let values = AdmissionValues::new(admitting);
        let rows = self.query(admitting.statement(), &values.list()).await?;
        admitted(&rows)
    }

    /// BEGIN on a connection of its own.
    pub(crate) async fn hosted_begin(&self) -> Result<Transaction<'_>, Failure> {
        let mut transaction = Transaction {
            statements: self,
            connection: Some(self.connection().await?),
        };
        transaction.command("BEGIN").await?;
        Ok(transaction)
    }

    /// The workspace's notice of a send refused at its daily limit (auth/notices.ts limitReached).
    pub(crate) async fn hosted_limit_notice(&self, workspace: &str) -> Result<(), Failure> {
        const KIND: &str = "limit_reached";
        let id = format!("ant_{}", uuid::Uuid::new_v4().simple());
        let today = clock::now_iso();
        let dedupe = format!("limit:{workspace}:{}", today.get(..10).unwrap_or_default());
        let data = Value::Object(serde_json::Map::new());
        let values: [&(dyn ToSql + Sync); 8] = [
            &id, &workspace, &KIND, &dedupe, &data, &workspace, &workspace, &KIND,
        ];
        self.query(&LIMIT_NOTICE, &values).await.map(drop)
    }

    /// The operators' card for the same (operator/alerts.ts dailyLimitAlert): one recipient incoming, none marketing.
    pub(crate) async fn hosted_limit_operator_card(
        &self,
        workspace: &str,
        first_week: i32,
        headroom: i32,
    ) -> Result<(), Failure> {
        const PREFIX: &str = "operator-alert:daily_limit:";
        let values: [&(dyn ToSql + Sync); 14] = [
            &PREFIX,
            &"0",
            &"operator.alert",
            &"daily_limit",
            &workspace,
            &1_i32,
            &0_i32,
            &first_week,
            &headroom,
            &workspace,
            &PREFIX,
            &"0",
            &PREFIX,
            &"1 day",
        ];
        self.query(&LIMIT_OPERATOR_CARD, &values).await.map(drop)
    }
}

/// The limits the settings statement found, to put back.
fn restored(rows: Vec<Row>) -> Result<(String, String), Failure> {
    let row = rows.first().ok_or_else(Failure::internal)?;
    Ok((column(row, "statement")?, column(row, "lock")?))
}

/// The admission's parameters that must outlive its sending.
struct AdmissionValues<'a> {
    admitting: &'a Admitting<'a>,
    permissions: Json<&'a [String]>,
    domains: Json<&'a [String]>,
    simulated: bool,
    status: &'static str,
    scheduled_at: Option<&'static str>,
}

impl<'a> AdmissionValues<'a> {
    fn new(admitting: &'a Admitting<'a>) -> Self {
        Self {
            admitting,
            permissions: Json(admitting.permissions),
            domains: Json(admitting.domains),
            simulated: false,
            status: "queued",
            scheduled_at: None,
        }
    }
    fn list(&self) -> [&(dyn ToSql + Sync); 9] {
        [
            &self.admitting.actor,
            &self.admitting.workspace,
            &self.permissions,
            &self.domains,
            self.admitting.rows,
            self.admitting.policy,
            &self.simulated,
            &self.status,
            &self.scheduled_at,
        ]
    }
}

/// An open transaction on a connection of its own. Its connection goes back to the pool only after COMMIT or ROLLBACK
/// answered; whatever else ends it (an error after which it is not rolled back, a deadline, its request dropped)
/// abandons the connection, which closes it and so rolls the transaction back.
pub(crate) struct Transaction<'s> {
    statements: &'s Statements<'s>,
    connection: Option<Object>,
}

impl Transaction<'_> {
    async fn query(
        &mut self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, Failure> {
        let Some(connection) = &self.connection else {
            return Err(Failure::internal());
        };
        let database = self.statements.database;
        let answered = self
            .statements
            .spend(database.deadline, |wait| async move {
                let rows = database.answered(connection, statement, values, wait).await;
                rows.ok_or_else(unavailable)
            })
            .await;
        match answered {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(error)) => {
                // As Database::ask: a connection whose cache the server no longer knows is never used again.
                if error.code() == Some(&SqlState::INVALID_SQL_STATEMENT_NAME) {
                    self.give_up();
                }
                Err(failure(&error))
            }
            Err(late) => {
                self.give_up();
                Err(late)
            }
        }
    }

    async fn command(&mut self, command: &'static str) -> Result<(), Failure> {
        let Some(connection) = &self.connection else {
            return Err(Failure::internal());
        };
        let database = self.statements.database;
        let done = self
            .statements
            .spend(database.deadline, |wait| async move {
                match timeout(wait, connection.batch_execute(command)).await {
                    Ok(done) => done.map_err(|error| failure(&error)),
                    Err(_) => {
                        tracing::warn!(code = "DATABASE_STATEMENT_DEADLINE", statement = command);
                        Err(unavailable())
                    }
                }
            })
            .await;
        if done.is_err() {
            self.give_up();
        }
        done
    }

    /// The admission, inside the transaction.
    pub(crate) async fn admit(&mut self, admitting: &Admitting<'_>) -> Result<Admitted, Failure> {
        let values = AdmissionValues::new(admitting);
        admitted(&self.query(admitting.statement(), &values.list()).await?)
    }

    /// The claim's result, with the mail it admitted.
    pub(crate) async fn complete(
        &mut self,
        scope: Scope<'_>,
        receipt: &Value,
    ) -> Result<(), Failure> {
        let values: [&(dyn ToSql + Sync); 5] = [
            receipt,
            &scope.workspace,
            &scope.actor,
            &scope.path,
            &scope.key,
        ];
        self.query(&CLAIM_COMPLETE, &values).await.map(drop)
    }

    /// Whether it committed. After an error it may have: the claim's result says.
    pub(crate) async fn commit(mut self) -> Result<(), Failure> {
        self.command("COMMIT").await?;
        // Ended: the connection is the pool's again.
        drop(self.connection.take());
        Ok(())
    }

    pub(crate) async fn rollback(mut self) {
        if self.command("ROLLBACK").await.is_ok() {
            drop(self.connection.take());
        }
    }

    fn give_up(&mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        // A task of its own waits behind what may still run; without a runtime (it is ending) the connection just closes.
        if Handle::try_current().is_ok() {
            abandon(connection);
        } else {
            drop(Object::take(connection));
        }
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        self.give_up();
    }
}

#[cfg(test)]
mod tests;
