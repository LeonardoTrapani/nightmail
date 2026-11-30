//! POST /v1/emails/send on a Hosted installation, content-screened and text-only (NIGHTMAIL_RS_SENDS=hosted-screened):
//! TypeScript's statements in TypeScript's order around the classifier (api/src/sending/front-door.ts admitEmails,
//! claimedSend, prepareFrontDoor, admitSends; api/src/core/idempotency.ts idempotent). Off by default.
//!
//! Once the credential statement has run, the request is this server's to finish: it charged the key's minute budget,
//! and it is charged once. Nothing passes through to TypeScript after it. What this server may answer is decided before
//! it ([Hosted::owns]).
//!
//! What is stored as screened is the screen's own outcome for this mail ([screened_row], the one place it is read):
//! there is no other way here to a row, a receipt, an answer or a wake. A mail this process did not get judged has no
//! outcome: nothing of it is admitted ([unjudged]).
//!
//! A request outlives its client (routes.rs send_hosted runs it in a task of its own), so the listener's connection cap
//! does not bound this work: [IN_FLIGHT] does, for the whole process. One taken before the first statement is held until
//! the request and its wake have ended, however they end; without one the send is not this server's and passes through,
//! nothing charged or written. Nothing bounds one customer's share of them: one can take them all, and then the others'
//! sends are TypeScript's to answer, as without this server.

use std::ffi::OsString;
use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout};

use crate::admit::{self, Note, truthy};
use crate::auth::{self, KeyRow};
use crate::classify::{self, Call, CallRecord, Client, Loaded, Screened, Unjudged};
use crate::clock;
use crate::config;
use crate::db::Database;
use crate::db::hosted::{Admitted, Admitting, Approval, Scope, Statements, Unwritten};
use crate::log;
use crate::respond::{Failure, RequestId};
use crate::screen::{Facts, Mail, Policy, Screenable, Switches, policy};
use crate::send::{self, Send};

mod refusal;
pub(crate) mod settings;

pub use settings::Settings;

/// The path, which Idempotency-Key claims are scoped to.
const PATH: &str = "/v1/emails/send";

/// What a request's statements may wait for in all before it ends: twelve seconds for the flow's, two for the claim's
/// release, one for what a daily limit queues.
const STATEMENTS: Duration = Duration::from_secs(12);
const RELEASE: Duration = Duration::from_secs(2);
const SIDE_EFFECTS: Duration = Duration::from_secs(1);
/// No request is worked on for longer than this, its body read, whatever the settings.
const CAP: Duration = Duration::from_secs(30);
/// More than the classifier's own deadlines add up to, so that they end a screen, and this only one that they did not.
const SLACK: Duration = Duration::from_millis(500);
/// How long a screen is waited for: the classifier's worst case (classify.rs longest) for the most windows a mail owned here
/// has, as the screen module cuts them.
fn screening(classifier: &classify::Settings, limit_bytes: usize) -> Duration {
    let text = "x".repeat(limit_bytes.min(send::MAX_BODY));
    let longest = Mail {
        from: "sender@example.com",
        from_name: None,
        subject: "",
        text: &text,
        recipients: 1,
    };
    match Screenable::new(longest) {
        Some(mail) => classifier.longest(mail.measure(limit_bytes).windows()) + SLACK,
        None => CAP,
    }
    .min(CAP)
}

/// Requests (with their wakes) at once in this process. Each asks at most four windows at once, so 64 of them are the 256
/// exchanges classify.rs allows (EXCHANGES): a window waits for its own workspace's share (SHARE, sixteen four-window mails)
/// and for the classifier's address, never for an exchange. Each runs at most 14 statements and
/// commands, so 64 that all wait for the database at once ask it for 896: 224 on each of the default pool's four
/// connections, which serves them within the 12 s a request's may wait in all at up to 53 ms each. The listener's cap
/// (1,024 connections) is sixteen times it: past it a send is answered by TypeScript, not refused.
const IN_FLIGHT: usize = 64;
const _: () = assert!(IN_FLIGHT * classify::WINDOW_CONCURRENCY <= classify::EXCHANGES);

/// What the mode runs on: its settings and the classifier.
pub struct Hosted {
    settings: Settings,
    screener: Screener,
    /// How long a screen is waited for; past it the request is answered 503 ([unjudged]).
    screening: Duration,
    in_flight: Arc<Semaphore>,
}

/// Who screens: the classifier client, or a test's own answers.
enum Screener {
    Client(Box<Client>),
    #[cfg(test)]
    Scripted(tests::Script),
}

impl Screener {
    async fn screen(&self, mail: &Screenable<'_>, policy: &Policy, call: &Call<'_>) -> Screened {
        match self {
            // Dropped with the wait for it: its requests' sockets go with it.
            Screener::Client(client) => client.screen(mail, policy, call).await,
            #[cfg(test)]
            Screener::Scripted(script) => {
                script.held().await;
                script.panics("screen");
                script.screen(mail, policy, call)
            }
        }
    }
}

impl Screener {
    fn classifier(&self) -> &classify::Settings {
        match self {
            Screener::Client(client) => client.settings(),
            #[cfg(test)]
            Screener::Scripted(script) => script.classifier(),
        }
    }

    /// Panics where a test's script says to.
    #[cfg(test)]
    fn panics(&self, at: &str) {
        if let Screener::Scripted(script) = self {
            script.panics(at);
        }
    }
}

/// An answer: what the request line, the counters and the response are made of.
pub struct Answer {
    /// The caller's workspace, once its key was accepted.
    pub workspace: Option<String>,
    /// Each step TypeScript times, in the order they first ran.
    pub steps: Vec<(&'static str, Duration)>,
    pub result: Result<String, Failure>,
    /// The dispatcher's wake, after a new admission that wakes it.
    pub wake: Option<String>,
}

/// The request's steps (core/http.ts timed and timedStep). Each runs at most once here.
#[derive(Default)]
struct Steps(Vec<(&'static str, Duration)>);

impl Steps {
    async fn time<T>(&mut self, name: &'static str, work: impl Future<Output = T>) -> T {
        let started = Instant::now();
        let done = work.await;
        self.0.push((name, started.elapsed()));
        done
    }
}

type Stop = Box<Stopped>;

/// A request that ended without an admission.
struct Stopped {
    failure: Failure,
    note: Option<Note>,
    daily_limit: bool,
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Box::new(Stopped {
            failure,
            note: None,
            daily_limit: false,
        })
    }
}

/// A database answer that is not what TypeScript's own would be: 500, and written down. Nothing was admitted.
fn unreadable(code: &'static str) -> Stop {
    Box::new(Stopped {
        failure: Failure::internal(),
        note: Some((code, None)),
        daily_limit: false,
    })
}

/// A mail this process did not get judged, for want of room or of time of its own: nothing was admitted, 503, and written
/// down. The classifier has not failed, so the mail is not held (TypeScript, with neither bound, would have had its verdict
/// and may have refused it). The code is TypeScript's for a content screen that cannot be had, which on this path it only
/// answers with no classifier configured (front-door.ts unavailableScreenError, to be retried in 30 s); the answer is this
/// server's own, and room frees within about a second.
fn unjudged(code: &'static str) -> Stop {
    let failure = Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "CONTENT_SCREEN_UNAVAILABLE",
        "The content screen could not be consulted in time. Retry shortly.",
    );
    Box::new(Stopped {
        failure: failure.retry("1"),
        note: Some((code, None)),
        daily_limit: false,
    })
}

/// An admitted mail: its answer, and its wake.
struct Queued {
    answer: String,
    wake: Option<String>,
}

/// One request: what every step needs.
struct Request<'a> {
    hosted: &'a Hosted,
    db: &'a Statements<'a>,
    send: &'a Send,
    mail: Screenable<'a>,
    /// The email's id, made before the classifier is asked (its records name it).
    email: String,
    key: KeyRow,
    key_id: String,
}

impl Hosted {
    /// Nothing when the classifier's configuration is not one Rust screens under: every send then passes through, and one
    /// line says why. `settings` were loaded from the same environment.
    pub fn start(
        settings: Settings,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, config::Invalid> {
        let classifier = match classify::load(env)? {
            Loaded::Rust(classifier) => classifier,
            Loaded::NotRusts(reason) => {
                let fields = vec![
                    ("code", "HOSTED_SENDS_PASS_THROUGH".into()),
                    ("reason", reason.into()),
                ];
                log::write("warn", fields);
                return Ok(None);
            }
        };
        if classifier.jevf_disabled {
            let fields = vec![
                ("code", "OPTIONAL_FEATURE_DISABLED".into()),
                ("feature", "secondaryClassifier".into()),
            ];
            log::write("error", fields);
        }
        let client = Client::new(classifier).ok_or(config::Invalid("NIGHTMAIL_RS_SENDS"))?;
        Ok(Some(Self::of(settings, Screener::Client(Box::new(client)))))
    }

    /// A test's own classifier client, at its fake.
    #[cfg(test)]
    pub(crate) fn asking(settings: Settings, client: Client) -> Self {
        Self::of(settings, Screener::Client(Box::new(client)))
    }

    /// A test's own screen answers.
    #[cfg(test)]
    pub(crate) fn scripted(settings: Settings, script: tests::Script) -> Self {
        Self::of(settings, Screener::Scripted(script))
    }

    fn of(settings: Settings, screener: Screener) -> Self {
        Self {
            screening: screening(screener.classifier(), settings.limit_bytes),
            settings,
            screener,
            in_flight: Arc::new(Semaphore::new(IN_FLIGHT)),
        }
    }

    /// Room for one more request: held until it and its wake have ended. None when there is none now (never waited for).
    pub(crate) fn room(&self) -> Option<OwnedSemaphorePermit> {
        self.in_flight.clone().try_acquire_owned().ok()
    }

    /// The same with room for `most` requests.
    #[cfg(test)]
    pub(crate) fn bounded(self, most: usize) -> Self {
        Self {
            in_flight: Arc::new(Semaphore::new(most)),
            ..self
        }
    }

    /// How long a screen is waited for, for a test's clock.
    #[cfg(test)]
    pub(crate) fn screening(&self) -> Duration {
        self.screening
    }

    /// How many more there is room for.
    #[cfg(test)]
    pub(crate) fn room_left(&self) -> usize {
        self.in_flight.available_permits()
    }

    /// When the request is no longer worked on towards an admission: the classifier's worst case and the statements'
    /// budget, capped so that what follows a stop still ends within [CAP].
    fn flow(&self) -> Duration {
        (self.screening + STATEMENTS).min(CAP - RELEASE - SIDE_EFFECTS)
    }

    /// Whether a test's screen was asked.
    #[cfg(test)]
    pub(crate) fn asked(&self) -> Option<&std::sync::atomic::AtomicBool> {
        match &self.screener {
            Screener::Scripted(script) => Some(&script.asked),
            Screener::Client(_) => None,
        }
    }

    /// Whether this server answers the send: its classifier input is provably TypeScript's, and its sender is not under the
    /// built-in domain (isBuiltinHost: a subdomain, never the domain itself), whose sends begin with other statements.
    pub(crate) fn owns(&self, send: &Send) -> bool {
        let builtin = self.settings.builtin_domain.as_ref().is_some_and(|domain| {
            send.sender_host()
                .strip_suffix(domain.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
        });
        !builtin && Screenable::new(send.screened_mail()).is_some()
    }

    /// The whole request, for a send [owns] says is this server's.
    pub(crate) async fn send(
        &self,
        db: &Database,
        owned: &config::Owned,
        key_hash: &str,
        send: &Send,
        request_id: &RequestId,
    ) -> Answer {
        let started = Instant::now();
        let statements = db.within(STATEMENTS, started + self.flow());
        let mut steps = Steps::default();
        let ended = |steps: Steps, workspace, result| Answer {
            workspace,
            steps: steps.0,
            result,
            wake: None,
        };
        let gate = send.idempotency_key().map(|key| (PATH, key));
        let credential = steps
            .time(
                "budget-db",
                statements.hosted_credential(owned.rate_limit, key_hash, gate),
            )
            .await;
        let credential = match credential {
            Ok(credential) => credential,
            Err(failure) => return ended(steps, None, Err(failure)),
        };
        let (key_id, row) = match credential {
            Some(credential) => (credential.id, Some(credential.key)),
            None => (String::new(), None),
        };
        // The budget, then the key's end (auth/keys.ts chargeCredential, bearerActor). A key the idempotency gate left
        // uncharged goes on: its claim says the key is held.
        let key = match auth::working_key(row) {
            Ok(key) => key,
            Err(failure) => return ended(steps, None, Err(failure)),
        };
        if let Some(grant) = &key.grant_id {
            let approval = statements.hosted_grant(owned, &key.workspace_id, grant);
            match approval.await {
                Ok(Some(approval)) if manages(&approval, &key.workspace_id) => {}
                Ok(_) => return ended(steps, None, Err(auth::approval_ended())),
                Err(failure) => return ended(steps, None, Err(failure)),
            }
        }
        let workspace = key.workspace_id.clone();
        if let Err(failure) = auth::may_send(&key) {
            return ended(steps, Some(workspace), Err(failure));
        }
        let Some(mail) = Screenable::new(send.screened_mail()) else {
            return ended(steps, Some(workspace), Err(Failure::internal()));
        };
        let millis = u64::try_from(clock::unix_ms()).unwrap_or_default();
        let request = Request {
            hosted: self,
            db: &statements,
            send,
            mail,
            email: send::email_id(millis, uuid::Uuid::new_v4().into_bytes()),
            key,
            key_id,
        };
        if let Some(scope) = request.scope() {
            let hash = send.hash();
            match steps
                .time("claim-db", statements.hosted_claim(scope, &hash))
                .await
            {
                // Not released: whether it was made is not known, or it is another request's.
                Err(failure) => return ended(steps, Some(workspace), Err(failure)),
                Ok(Some(state)) => {
                    return ended(steps, Some(workspace), replay(&state, send, &hash));
                }
                Ok(None) => {}
            }
        }
        // A panic frees the claim as an error does, and goes on: the route answers it (500). What it was doing is dropped
        // first, so an open transaction's connection is already given up.
        let admitted = match caught(request.admitted(&mut steps)).await {
            Ok(admitted) => admitted,
            Err(panic) => {
                request.release(db).await;
                resume_unwind(panic);
            }
        };
        match admitted {
            Ok(queued) => Answer {
                workspace: Some(workspace),
                steps: steps.0,
                result: Ok(queued.answer),
                wake: queued.wake,
            },
            Err(stopped) => {
                // idempotent's catch: whatever ended the request after its claim frees it, if it has no result.
                if request.scope().is_some() {
                    steps.time("release-db", request.release(db)).await;
                }
                if let Some((code, refusal)) = stopped.note {
                    let mut fields = vec![
                        ("requestId", request_id.to_string().into()),
                        ("code", code.into()),
                    ];
                    fields.extend(refusal.map(|refusal| ("refusal", refusal.into())));
                    log::write("error", fields);
                }
                if stopped.daily_limit {
                    self.limit_reached(db, &workspace).await;
                }
                ended(steps, Some(workspace), Err(stopped.failure))
            }
        }
    }

    /// app.ts onError for a send refused at the daily limit, before the answer is written and never its failure:
    /// limitReached (the workspace's notice), then dailyLimitAlert (the operators' card, only with their webhook set).
    async fn limit_reached(&self, db: &Database, workspace: &str) {
        let db = db.within(SIDE_EFFECTS, Instant::now() + SIDE_EFFECTS);
        if db.hosted_limit_notice(workspace).await.is_err() {
            unqueued("NOTICE_NOT_QUEUED", "limit_reached", workspace);
        }
        if self.settings.operator_card {
            let Settings {
                first_week,
                headroom,
                ..
            } = self.settings;
            let queued = db.hosted_limit_operator_card(workspace, first_week, headroom);
            if queued.await.is_err() {
                unqueued("OPERATOR_ALERT_NOT_QUEUED", "daily_limit", workspace);
            }
        }
    }
}

/// The work's result, or its panic, once it has been dropped.
async fn caught<T>(work: impl Future<Output = T>) -> std::thread::Result<T> {
    let mut work = pin!(work);
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(done)) => Poll::Ready(Ok(done)),
            Err(panic) => Poll::Ready(Err(panic)),
        },
    )
    .await
}

/// notices.ts queueNotice and alerts.ts queue: what could not be queued is written down.
fn unqueued(code: &str, kind: &str, workspace: &str) {
    let fields = vec![
        ("code", code.into()),
        ("workspaceId", workspace.into()),
        ("kind", kind.into()),
    ];
    log::write("warn", fields);
}

/// auth/keys.ts bearerActor of a key an approval made: the approval acts in the key's workspace, and its permissions, cut
/// to its person's role (oidc-resource.ts: an owner's or admin's are all, a member's never manage), include manage. What
/// the key itself may do is its own (auth.rs may_send).
fn manages(approval: &Approval, workspace: &str) -> bool {
    approval.workspace == workspace
        && matches!(approval.role.as_str(), "owner" | "admin")
        && approval.permissions.iter().any(|held| held == "manage")
}

/// core/idempotency.ts replay, then routes.ts's SingleReceipt of the stored receipt with fresh warnings.
fn replay(state: &Value, send: &Send, hash: &str) -> Result<String, Failure> {
    let state = state.as_object().ok_or_else(Failure::internal)?;
    admit::stored(state, &hash.into(), clock::unix_ms())?
        .and_then(|stored| send.replayed_hosted(stored))
        .ok_or_else(Failure::internal)
}

/// What the screen's outcome makes of an admitted mail, and nothing else does: its row, its receipt, its 202, and whether
/// the dispatcher is woken.
struct Judged {
    rows: Value,
    counted: bool,
    receipt: Option<Value>,
    answer: String,
    wakes: bool,
}

/// The screen read once ([Judged]), or its refusal (too large, or CONTENT_REJECTED_SPAM), or that there was none.
fn screened_row(screened: &Screened, send: &Send, id: &str) -> Result<Judged, Stop> {
    let Ok(persist) = screened.persist() else {
        return Err(unjudged("HOSTED_SCREEN_AT_BOUND"));
    };
    if let Some(refusal) = persist.refusal {
        return Err(refusal.into());
    }
    let outcome = match &screened.result {
        Ok(outcome) => outcome,
        Err(Unjudged::Refused(failure)) => return Err(failure.clone().into()),
        Err(Unjudged::Busy) => return Err(unjudged("HOSTED_SCREEN_AT_BOUND")),
    };
    let flags = persist.row_flags.ok_or_else(Failure::internal)?;
    let verdict = persist.screen_verdict;
    let rows = send.judged_rows(
        id,
        flags.screened(),
        flags.count_screened(),
        verdict.as_deref(),
    );
    let parsed = |text: &str| serde_json::from_str(text).map_err(|_| Failure::internal());
    let keyed = send.idempotency_key().is_some();
    let receipt = outcome.receipt(id, keyed);
    if keyed && receipt.is_none() {
        return Err(Failure::internal().into());
    }
    Ok(Judged {
        rows: parsed(&rows)?,
        counted: flags.count_screened(),
        receipt: receipt.as_deref().map(parsed).transpose()?,
        answer: outcome.answer(send, id)?,
        wakes: persist.wakes,
    })
}

impl Request<'_> {
    /// The claim this request made, with an Idempotency-Key.
    fn scope(&self) -> Option<Scope<'_>> {
        self.send.idempotency_key().map(|key| Scope {
            workspace: &self.key.workspace_id,
            actor: &self.key_id,
            path: PATH,
            key,
        })
    }

    /// Frees this request's claim, if it has one without a result (core/idempotency.ts release). Its own wait, kept back
    /// from the flow's: a claim that cannot be freed within it stays pending, as when TypeScript's release fails
    /// (idempotency.ts:131).
    async fn release(&self, db: &Database) {
        if let Some(scope) = self.scope() {
            let statements = db.within(RELEASE, Instant::now() + RELEASE);
            statements.hosted_release(scope).await.unwrap_or_default();
        }
    }

    /// The policy parameter (admission.ts policy, charges; front-door.ts admissionMails).
    fn policy(&self, locks: &str, oversize: bool) -> Result<Value, Failure> {
        let mails = self.send.measured_policy_mails(oversize);
        let recipients = self.send.billable();
        let bulk = if self.send.is_bulk() { recipients } else { 0 };
        let mut policy = self.hosted.settings.policy.clone();
        policy.insert("locks".into(), locks.into());
        policy.insert(
            "mails".into(),
            serde_json::from_str(&mails).map_err(|_| Failure::internal())?,
        );
        policy.insert("cost".into(), recipients.into());
        policy.insert("marketing".into(), bulk.into());
        policy.insert("billable".into(), recipients.into());
        Ok(Value::Object(policy))
    }

    /// Everything after the claim: the precheck, the recipients, the screen and the admission.
    async fn admitted(&self, steps: &mut Steps) -> Result<Queued, Stop> {
        let workspace = self.key.workspace_id.as_str();
        // Measured before the precheck, which refuses a mail too large for a shared connection's screen after every other
        // rule (prepareFrontDoor screenRefusal).
        let too_large = self
            .mail
            .measure(self.hosted.settings.limit_bytes)
            .too_large();
        let actor = json!({ "id": self.key_id, "domains": self.key.domains });
        let policy_parameter = self.policy("none", too_large.is_some())?;
        let precheck = steps
            .time(
                "precheck-db",
                self.db
                    .hosted_precheck(workspace, &actor, &policy_parameter),
            )
            .await?;
        let decision = self.decided(precheck.decision, too_large.as_ref())?;
        let route = Route::of(&decision).ok_or_else(|| unreadable("PRECHECK_UNREADABLE"))?;

        let recipients = json!([{
            "ord": 0, "marketing": false, "destinations": self.send.destinations(), "reply_authors": [], "topic": null,
        }]);
        let refused = steps
            .time(
                "eligible-db",
                self.db.hosted_eligibility(&recipients, workspace),
            )
            .await?;
        if !refused.is_empty() {
            return Err(ineligible(&refused));
        }

        let settings = &self.hosted.settings;
        let facts = Facts {
            shared: route.shared,
            pool_tier: route.pool_tier,
            legacy_names: route.legacy_names,
            probation: precheck.probation,
            // Never owned ([Hosted::owns]).
            builtin: false,
            screen: None,
            marketing: false,
            simulated: false,
        };
        let switches = Switches {
            hosted_screen: true,
            trusted_pool: settings.trusted_pool,
        };
        let content = policy(&facts, &switches);
        let screened = steps
            .time("screen", self.screened(&content, route.region))
            .await;
        let Some(screened) = screened else {
            return Err(unjudged("HOSTED_SCREEN_DEADLINE"));
        };
        let judged = screened_row(&screened, self.send, &self.email)?;

        let policy_parameter = self.policy("take", too_large.is_some())?;
        let admitting = Admitting {
            actor: &self.key_id,
            workspace,
            permissions: &self.key.permissions,
            domains: &self.key.domains,
            rows: &judged.rows,
            policy: &policy_parameter,
            counted: judged.counted,
        };
        let admission = async {
            match (self.scope(), &judged.receipt) {
                (Some(scope), Some(receipt)) => {
                    self.admit_claimed(&admitting, scope, receipt, too_large.as_ref())
                        .await
                }
                _ => {
                    let admitted = self.db.hosted_admit(&admitting).await?;
                    self.read_admission(admitted, too_large.as_ref())
                }
            }
        };
        let decision = steps.time("admit-db", admission).await?;
        #[cfg(test)]
        self.hosted.screener.panics("committed");
        Ok(Queued {
            answer: judged.answer,
            wake: judged
                .wakes
                .then(|| admit::wake_keys(&decision).into_iter().next())
                .flatten(),
        })
    }

    /// front-door.ts screenOutgoingAtAccept: the classifier, then on a rejection on a shared connection its count, then
    /// the call records, each best effort. The screen's lines are the client's. None for a screen no longer waited for, which
    /// its own deadlines end sooner: it has neither lines nor records.
    async fn screened(&self, content: &Policy, region: &str) -> Option<Screened> {
        let workspace = self.key.workspace_id.as_str();
        let call = Call {
            workspace,
            email_id: &self.email,
            region,
        };
        let screener = &self.hosted.screener;
        let asked = screener.screen(&self.mail, content, &call);
        let screened = timeout(self.hosted.screening, asked).await.ok()?;
        let rejected = matches!(&screened.result, Ok(outcome) if outcome.refusal().is_some());
        if rejected && content.hosted() {
            let judged = json!([{ "recipients": self.send.recipients_as_sent(), "rejected": 1 }]);
            self.db
                .hosted_rejected(workspace, &judged)
                .await
                .unwrap_or_default();
        }
        // Too large for the screen has none: TypeScript throws it before anything is recorded.
        self.record(&screened.records).await;
        Some(screened)
    }

    /// screening/calls.ts flushScreenCalls: one transaction, never the request's failure.
    async fn record(&self, records: &[CallRecord]) {
        if records.is_empty() {
            return;
        }
        let rows = Value::Array(records.iter().map(call_row).collect());
        let mut fields: Vec<(&'static str, Value)> =
            vec![("code", "CONTENT_SCREEN_CALLS_UNWRITTEN".into())];
        match self.db.hosted_screen_calls(&rows).await {
            Ok(()) => return,
            Err(Unwritten::Late) => fields.push(("reason", "timeout".into())),
            Err(Unwritten::Failed(failure)) => {
                fields.extend(
                    failure
                        .database_code
                        .map(|code| ("databaseCode", code.into())),
                );
            }
        }
        fields.push(("rows", records.len().into()));
        fields.push(("dropped", 0.into()));
        log::write("warn", fields);
    }

    /// The admission and the claim's result in one transaction (idempotency.ts:130): whatever stops it rolls it back.
    async fn admit_claimed(
        &self,
        admitting: &Admitting<'_>,
        scope: Scope<'_>,
        receipt: &Value,
        too_large: Option<&Failure>,
    ) -> Result<Map<String, Value>, Stop> {
        let mut transaction = self.db.hosted_begin().await?;
        let admitted = match transaction.admit(admitting).await {
            Ok(admitted) => self.read_admission(admitted, too_large),
            Err(failure) => Err(failure.into()),
        };
        let decision = match admitted {
            Ok(decision) => decision,
            Err(stopped) => {
                transaction.rollback().await;
                return Err(stopped);
            }
        };
        #[cfg(test)]
        self.hosted.screener.panics("transaction");
        if let Err(failure) = transaction.complete(scope, receipt).await {
            transaction.rollback().await;
            return Err(failure.into());
        }
        transaction.commit().await?;
        Ok(decision)
    }

    /// admitSends after its statement: the decision, or its refusal; then a recipient found ineligible, for which nothing
    /// was written.
    fn read_admission(
        &self,
        admitted: Admitted,
        too_large: Option<&Failure>,
    ) -> Result<Map<String, Value>, Stop> {
        let decision = self.decided(admitted.decision, too_large)?;
        match admitted.ineligible {
            None | Some(Value::Null) => Ok(decision),
            Some(Value::Array(rows)) if rows.is_empty() => Ok(decision),
            Some(Value::Array(rows)) => Err(ineligible(&rows)),
            Some(_) => Err(unreadable("ADMISSION_DECISION_UNREADABLE")),
        }
    }

    /// admission.ts admitted: the decision when it allows, else its refusal.
    fn decided(
        &self,
        decision: Option<Value>,
        too_large: Option<&Failure>,
    ) -> Result<Map<String, Value>, Stop> {
        let Some(Value::Object(decision)) = decision else {
            return Err(unreadable("ADMISSION_DECISION_UNREADABLE"));
        };
        self.shadow_billing(&decision);
        match decision.get("allowed") {
            Some(Value::Bool(true)) => Ok(decision),
            allowed if !truthy(allowed) => {
                let refused =
                    refusal::refusal(&decision, &self.hosted.settings, too_large.cloned());
                Err(Box::new(Stopped {
                    failure: refused.failure,
                    note: refused.note,
                    daily_limit: refused.daily_limit,
                }))
            }
            // Truthy but not true: unreachable (send_admission returns the boolean), and not guessed at.
            _ => Err(unreadable("ADMISSION_DECISION_UNREADABLE")),
        }
    }

    /// admission.ts shadowBilling: a balance that would refuse once enforced is written down, never refused.
    fn shadow_billing(&self, decision: &Map<String, Value>) {
        let Some(Value::Object(billing)) = decision.get("billing") else {
            return;
        };
        let text = |name: &str| billing.get(name).and_then(Value::as_str);
        if billing.contains_key("ok")
            && !truthy(billing.get("ok"))
            && !truthy(billing.get("enforced"))
            && text("mode") == Some("prepaid")
            && text("enforcement") == Some("shadow")
        {
            let amount = |name: &str| billing.get(name).cloned().unwrap_or_default();
            let fields = vec![
                ("code", "BILLING_SHADOW_DENY".into()),
                ("workspaceId", self.key.workspace_id.as_str().into()),
                ("requiredUc", amount("requiredUc")),
                ("availableUc", amount("availableUc")),
            ];
            log::write("info", fields);
        }
    }
}

/// front-door.ts recipientIneligibleError.
fn ineligible(rows: &[Value]) -> Stop {
    match admit::recipient_ineligible(rows, false, 1) {
        Err(failure) => failure.into(),
        Ok(_) => unreadable("ADMISSION_DECISION_UNREADABLE"),
    }
}

/// What the precheck decided for the one mail, as far as the screen reads it.
struct Route<'a> {
    region: &'a str,
    shared: bool,
    pool_tier: Option<&'a str>,
    legacy_names: Option<bool>,
}

impl<'a> Route<'a> {
    /// None when it is not what send_admission writes for a Hosted mail: a region, and a connection of a kind known here.
    /// Then 500, and nothing admitted, deliberately stricter than TypeScript, which reads no kind, or one it does not know,
    /// as not shared (front-door.ts screenOutgoingAtAccept: `conn?.kind === 'shared'`) and admits such a mail unscreened.
    /// No database writes one (send_admission refuses a Hosted mail without a connection, CONNECTION_REQUIRED, and
    /// provider_connections.kind is checked shared or byo). Not a difference to fix toward TypeScript without a decision.
    fn of(decision: &'a Map<String, Value>) -> Option<Self> {
        let mail = decision.get("mails")?.as_array()?.first()?.as_object()?;
        let connection = mail.get("connection")?.as_object()?;
        let shared = match connection.get("kind")?.as_str()? {
            "shared" => true,
            "byo" => false,
            _ => return None,
        };
        Some(Self {
            region: mail.get("region")?.as_str()?,
            shared,
            pool_tier: match connection.get("pool_tier") {
                None | Some(Value::Null) => None,
                Some(tier) => Some(tier.as_str()?),
            },
            legacy_names: match connection.get("legacy_names") {
                None | Some(Value::Null) => None,
                Some(legacy) => Some(legacy.as_bool()?),
            },
        })
    }
}

/// One record as calls.ts keepScreenCall keeps it: its columns, empty texts as null, whole numbers within their columns.
fn call_row(record: &CallRecord) -> Value {
    const INT: u64 = 2_147_483_647;
    const SMALL: u64 = 32_767;
    let text = |text: &str| Some(text.to_owned()).filter(|text| !text.is_empty());
    let within = |n: usize, most: u64| u64::try_from(n).unwrap_or(u64::MAX).min(most);
    json!({
        "at": record.at,
        "workspace_id": text(&record.workspace_id),
        "email_id": text(&record.email_id),
        "campaign_id": null,
        "kind": text(record.kind),
        "required": record.required,
        "region": text(&record.region),
        "shard": null,
        "outcome": text(&record.outcome).unwrap_or_else(|| "unknown".to_owned()),
        "phase": record.phase,
        "http_status": record.http_status.map(|status| u64::from(status).min(SMALL)),
        "headers_ms": record.headers_ms.map(|ms| ms.min(INT)),
        "ms": record.ms.min(INT),
        "request_bytes": within(record.request_bytes, INT),
        "response_bytes": record.response_bytes.map(|bytes| within(bytes, INT)),
        "in_flight": within(record.in_flight, SMALL),
        "ses_in_flight": within(record.ses_in_flight, SMALL),
        "window_index": within(record.window_index, SMALL),
        "windows": within(record.windows, SMALL),
        "request_id": record.request_id.as_deref().and_then(text),
        "sample_rate": record.sample_rate,
    })
}

#[cfg(test)]
pub(crate) mod tests;
