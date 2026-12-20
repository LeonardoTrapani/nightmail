//! Milestone R7 `w2`: offline email preview (1 write, SQL prefix `write_w2g_`; `checkEmail` deferred to R7b).
//!
//! - `previewEmail` (`POST /v1/emails/preview`): `api/src/email-preview/{index,css,support}.ts` over `crate::html`,
//!   for supplied HTML and for a stored email's retained HTML (findEmail's `mailWhere`, redacted like getEmailContent).
//!
//! Read-only: one gated statement authenticates, charges the request budget and reads what the answer needs.
//! Every shape this module does not answer byte for byte is left to TypeScript **before** the key is charged:
//! `prepare` returns `None` (no query at all), or the statement's gate predicate is false (`Read::Unowned`, uncharged).

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use axum::http::StatusCode;
use regex::Regex;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::Owned;
use crate::db::{Database, Statement, column, key_columns};
use crate::emails::{Outcome, Read};
use crate::html::{Attr, Doc, Node, NodeKind, Ns, parse_document};
use crate::reads::not_found;
use crate::respond::{Failure, SENT_MAIL_READ};
use crate::writes::{AuditMeta, EmailPreviewR7Target};

/// Prepared `email_preview_r7` write command. Workers may add variants freely; callers hold it opaquely.
#[derive(Debug)]
pub(crate) enum Command {
    /// `previewEmail` with `{ html, clients, theme, device? }`.
    PreviewHtml {
        html: String,
        options: PreviewOptions,
    },
    /// `previewEmail` with `{ emailId, clients, theme, device? }`.
    PreviewEmail { id: String, options: PreviewOptions },
}

/// `api/src/sending/schemas.ts mailWhere` for `sending_emails e` against `credential` (`reads::mail_where!("e")`).
macro_rules! w2g_mail_where {
    () => {
        r#"(e.workspace_id = credential.workspace_id AND (jsonb_array_length(credential.domains) = 0 OR (EXISTS (SELECT FROM jsonb_array_elements_text(credential.domains) sd(name) WHERE (reverse(lower(split_part(e.from_address, '@', 2))) || '.') COLLATE "C" >= reverse(lower(sd.name)) || '.' AND (reverse(lower(split_part(e.from_address, '@', 2))) || '.') COLLATE "C" < reverse(lower(sd.name)) || '/') AND e.campaign_id IS NULL AND e.snapshot->'testCampaignId' = 'null'::jsonb)) AND ((jsonb_array_length(credential.domains) = 0 AND credential.permissions ? 'manage') OR NOT (e.snapshot @> '{"mailbox":true}'::jsonb OR EXISTS (SELECT FROM mail_messages mm WHERE mm.workspace_id = e.workspace_id AND mm.sending_email_id = e.id))))"#
    };
}

/// `reads::auth_ok!()`: an active, within-budget key that is neither sender-bound nor grant-backed.
macro_rules! w2g_auth_ok {
    () => {
        "NOT credential.ended AND budget.used <= credential.max_requests AND credential.grant_id IS NULL AND credential.sender_id IS NULL"
    };
}

/// previewEmail with supplied HTML reads nothing: authentication and the budget charge only.
static PREVIEW_HTML: Statement = crate::reads::read_statement_gated!(
    "write_w2g_preview_html",
    crate::reads::auth_params!(),
    "true",
    "SELECT true AS gated"
);

/// `$4` the email.
const PREVIEW_EMAIL_PARAMS: &[Type] = crate::reads::auth_params!(Type::TEXT);

/// previewEmail with an email ID: the email (findEmail's mailWhere) and its retained HTML.
///
/// TypeScript's to answer, uncharged, exactly as for `reads::remaining_r5d` getEmailContent (the route calls the same
/// `visibleEmailContent`): a sealed notice (sealCapabilities), a campaign email (its content is rebuilt from its
/// review), a snapshot `EmailContent.parse` would refuse, and a snapshot too large to be worth reading here. No email
/// of that ID for this key passes the gate, and answers 404.
static PREVIEW_EMAIL: Statement = crate::reads::read_statement_gated!(
    "write_w2g_preview_email",
    PREVIEW_EMAIL_PARAMS,
    concat!(
        r#"NOT EXISTS (
    SELECT 1 FROM sending_emails e
    WHERE e.id = $4::text AND "#,
        w2g_mail_where!(),
        r#"
      AND (
        coalesce(octet_length(e.snapshot::text), 0) > 1048576
        OR coalesce(e.snapshot->'sealed', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
        OR coalesce(e.snapshot->'deferredCampaign', 'false'::jsonb) NOT IN ('false'::jsonb, 'null'::jsonb)
        OR coalesce(jsonb_typeof(e.snapshot->'subject'), '') <> 'string'
        OR coalesce(jsonb_typeof(e.snapshot->'html'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'text'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'raw'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'mime'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(e.snapshot->'attachments'), '') <> 'array'
        OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.snapshot->'attachments') = 'array' THEN e.snapshot->'attachments' ELSE '[]'::jsonb END) AS a(item)
          WHERE jsonb_typeof(a.item) <> 'string')
        OR (jsonb_typeof(e.snapshot->'template') = 'object' AND (
          (coalesce(jsonb_typeof(e.snapshot->'template'->'render'), 'null') <> 'null' AND coalesce(e.snapshot->'template'->'render' IN ('"direct"'::jsonb, '"ses"'::jsonb, '"simulated"'::jsonb), false) IS NOT TRUE)
          OR coalesce(jsonb_typeof(e.snapshot->'template'->'name'), 'null') NOT IN ('string', 'null')))
      )
  )"#
    ),
    "SELECT e.id AS email_id, e.snapshot->>'html' AS content_html\nFROM sending_emails e\nWHERE ",
    w2g_auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND ",
    w2g_mail_where!(),
    " AND e.id = $4::text\nLIMIT 1"
);

/// Every static SQL statement owned by `writes::email_preview_r7` (prefix `write_w2g_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![&PREVIEW_HTML, &PREVIEW_EMAIL]
}

/// Validates and parses the request body before authentication or DB access. `None` leaves the request to
/// TypeScript, untouched: every body the origin's schema refuses (it answers the 422), and every valid shape this
/// module does not answer itself.
pub(crate) fn prepare(
    target: EmailPreviewR7Target,
    body: &[u8],
    _settings: &Owned,
) -> Option<Command> {
    let Value::Object(input) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };
    match target {
        EmailPreviewR7Target::PreviewEmail => prepare_preview(&input),
    }
}

/// `EmailPreviewInput`: exactly one of `html` and `emailId`, with strict objects.
fn prepare_preview(input: &serde_json::Map<String, Value>) -> Option<Command> {
    let (mut html, mut email_id, mut clients, mut theme, mut device) =
        (None, None, None, None, None);
    for (key, value) in input {
        match key.as_str() {
            "html" => html = Some(value.as_str()?),
            "emailId" => email_id = Some(value.as_str()?),
            "clients" => clients = Some(value.as_array()?),
            "theme" => theme = Some(value.as_str()?),
            "device" => device = Some(value.as_str()?),
            _ => return None,
        }
    }
    let clients = clients?;
    if clients.is_empty() || clients.len() > CLIENTS.len() {
        return None;
    }
    let mut selected: Vec<usize> = Vec::with_capacity(clients.len());
    for client in clients {
        let index = client_index(client.as_str()?)?;
        if selected.contains(&index) {
            return None;
        }
        selected.push(index);
    }
    let dark = match theme? {
        "light" => false,
        "dark" => true,
        _ => return None,
    };
    let device = match device {
        None => None,
        Some("desktop") => Some(Device::Desktop),
        Some("mobile") => Some(Device::Mobile),
        Some(_) => return None,
    };
    let options = PreviewOptions {
        clients: selected,
        dark,
        device,
    };
    match (html, email_id) {
        (Some(html), None) if !html.is_empty() => Some(Command::PreviewHtml {
            html: html.to_owned(),
            options,
        }),
        // IdParams.shape.id: 1..=120 UTF-16 units. A NUL cannot be a text parameter; the origin answers that itself.
        (None, Some(id)) if !id.is_empty() && u16len(id) <= 120 && !id.contains('\0') => {
            Some(Command::PreviewEmail {
                id: id.to_owned(),
                options,
            })
        }
        _ => None,
    }
}

/// Maximum concurrent `previewEmail` renders on Tokio's blocking pool.
const PREVIEW_CONCURRENCY: usize = 8;
/// Maximum concurrent `previewEmail` renders allowed per workspace (one dashboard page fires
/// desktop and mobile together, so 4 covers two concurrent tabs/teammates without a retry loop).
const PER_WORKSPACE: u8 = 4;
/// Maximum distinct workspaces tracked concurrently in `WorkspaceSlots`.
const MAX_WORKSPACE_SLOTS: usize = 4_096;
/// Maximum time a `previewEmail` request waits for a global render slot.
const PREVIEW_SLOT_WAIT: Duration = Duration::from_millis(200);
/// Cooperative inner wall-clock deadline enforced inside preview loops.
#[cfg(not(test))]
const PREVIEW_INNER_DEADLINE: Duration = Duration::from_millis(500);
#[cfg(test)]
const PREVIEW_INNER_DEADLINE: Duration = Duration::from_millis(2_000);
/// Outer await timeout wrapping the `previewEmail` blocking task.
#[cfg(not(test))]
const PREVIEW_OUTER_TIMEOUT: Duration = Duration::from_millis(750);
#[cfg(test)]
const PREVIEW_OUTER_TIMEOUT: Duration = Duration::from_millis(2_500);
static PREVIEW_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(PREVIEW_CONCURRENCY)));
static WORKSPACE_PREVIEW_SLOTS: LazyLock<WorkspaceSlots> = LazyLock::new(WorkspaceSlots::new);

/// Tracks up to `PER_WORKSPACE` in-flight `previewEmail` renders per workspace.
struct WorkspaceSlots {
    active: Arc<Mutex<HashMap<String, u8>>>,
    per_workspace: u8,
    max_workspaces: usize,
}

/// RAII guard decrementing or removing a workspace's active entry on return, cancellation, or unwind.
struct WorkspaceSlot {
    active: Arc<Mutex<HashMap<String, u8>>>,
    workspace: String,
}

impl WorkspaceSlots {
    fn new() -> Self {
        Self::with_limits(PER_WORKSPACE, MAX_WORKSPACE_SLOTS)
    }

    fn with_limits(per_workspace: u8, max_workspaces: usize) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            per_workspace,
            max_workspaces,
        }
    }

    fn try_acquire(&self, workspace: &str) -> Option<WorkspaceSlot> {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let owned = if let Some(count) = active.get_mut(workspace) {
            if *count >= self.per_workspace {
                return None;
            }
            *count += 1;
            workspace.to_owned()
        } else {
            if self.per_workspace == 0 || active.len() >= self.max_workspaces {
                return None;
            }
            let owned = workspace.to_owned();
            active.insert(owned.clone(), 1);
            owned
        };
        Some(WorkspaceSlot {
            active: Arc::clone(&self.active),
            workspace: owned,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl Drop for WorkspaceSlot {
    fn drop(&mut self) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = active.get_mut(&self.workspace) {
            if *count > 1 {
                *count -= 1;
            } else {
                active.remove(&self.workspace);
            }
        }
        if active.is_empty() && active.capacity() > 256 {
            active.shrink_to(64);
        }
    }
}

/// Signals cooperative cancellation and aborts a queued blocking task if the caller drops or times out.
struct CancelOnDrop<T> {
    cancel: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<T>,
}

impl<T> Drop for CancelOnDrop<T> {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.handle.abort();
    }
}

/// Cooperative deadline and cancellation check threaded through preview HTML/CSS loops.
#[derive(Debug)]
struct RenderBudget {
    deadline: Option<std::time::Instant>,
    cancel: Option<Arc<AtomicBool>>,
    checks: Cell<u32>,
}

impl RenderBudget {
    fn unbounded() -> Self {
        Self {
            deadline: None,
            cancel: None,
            checks: Cell::new(0),
        }
    }

    fn bounded(deadline: std::time::Instant, cancel: Arc<AtomicBool>) -> Self {
        Self {
            deadline: Some(deadline),
            cancel: Some(cancel),
            checks: Cell::new(0),
        }
    }

    #[inline]
    fn is_cancelled(&self) -> bool {
        let current = self.checks.get();
        self.checks.set(current.wrapping_add(1));
        if current & 0xff != 0 {
            return false;
        }
        self.is_cancelled_now()
    }

    #[inline]
    fn is_cancelled_now(&self) -> bool {
        if let Some(cancel) = &self.cancel
            && cancel.load(Ordering::Relaxed)
        {
            return true;
        }
        if self
            .deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return true;
        }
        !crate::html::check_budget_now()
    }

    #[inline]
    fn check(&self) -> Result<(), PreviewErr> {
        if self.is_cancelled() {
            return Err(PreviewErr::Limit(LIMIT_TIMEOUT));
        }
        Ok(())
    }

    #[inline]
    fn check_now(&self) -> Result<(), PreviewErr> {
        if self.is_cancelled_now() {
            return Err(PreviewErr::Limit(LIMIT_TIMEOUT));
        }
        Ok(())
    }

    #[inline]
    fn check_css(&self) -> Result<(), css::CssErr> {
        if self.is_cancelled() {
            return Err(css::CssErr::Timeout);
        }
        Ok(())
    }
}

fn preview_workspace_busy() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "PREVIEW_BUSY",
        "Too many previews are already running for this workspace. Retry shortly.",
    )
    .retry("1")
}

fn preview_pool_busy() -> Failure {
    Failure::known(
        StatusCode::SERVICE_UNAVAILABLE,
        "PREVIEW_BUSY",
        "Preview rendering is temporarily busy. Retry shortly.",
    )
    .retry("1")
}

fn preview_timeout() -> Failure {
    preview_failure(PreviewErr::Limit(LIMIT_TIMEOUT))
}

async fn run_preview_bounded<T, F>(
    workspace_slots: &WorkspaceSlots,
    global: &Arc<Semaphore>,
    workspace: &str,
    slot_wait: Duration,
    inner_deadline: Duration,
    outer_timeout: Duration,
    work: F,
) -> Result<T, Failure>
where
    T: Send + 'static,
    F: FnOnce(&RenderBudget) -> Result<T, Failure> + Send + 'static,
{
    // Claim the per-workspace slot first (non-blocking) so one workspace cannot starve others.
    let Some(workspace_slot) = workspace_slots.try_acquire(workspace) else {
        return Err(preview_workspace_busy());
    };
    let global_permit =
        match tokio::time::timeout(slot_wait, Arc::clone(global).acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => return Err(preview_pool_busy()),
        };
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = Arc::clone(&cancel);
    let handle = tokio::task::spawn_blocking(move || {
        let _workspace_slot = workspace_slot;
        let _global_permit = global_permit;
        let budget =
            RenderBudget::bounded(std::time::Instant::now() + inner_deadline, worker_cancel);
        work(&budget)
    });
    let mut guard = CancelOnDrop { cancel, handle };
    match tokio::time::timeout(outer_timeout, &mut guard.handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(_join_error)) => Err(Failure::internal()),
        Err(_elapsed) => Err(preview_timeout()),
    }
}

async fn render_previews_bounded(
    workspace: &str,
    html: String,
    redact: bool,
    options: PreviewOptions,
) -> Result<String, Failure> {
    if !redact && html.len() > MAX_BYTES {
        return Err(preview_failure(PreviewErr::Limit(LIMIT_SIZE)));
    }
    run_preview_bounded(
        &WORKSPACE_PREVIEW_SLOTS,
        &PREVIEW_SLOTS,
        workspace,
        PREVIEW_SLOT_WAIT,
        PREVIEW_INNER_DEADLINE,
        PREVIEW_OUTER_TIMEOUT,
        move |budget| {
            let html = if redact {
                crate::emails::redact(&html)
            } else {
                html
            };
            render_previews_with_budget(&html, &options, budget)
        },
    )
    .await
}

fn render_previews_with_budget(
    html: &str,
    options: &PreviewOptions,
    budget: &RenderBudget,
) -> Result<String, Failure> {
    emulate_many_with_budget(html, options, budget)
        .map(|previews| previews_json(&previews))
        .map_err(preview_failure)
}

enum Gated<T> {
    Ready {
        workspace: String,
        timing: Duration,
        value: T,
    },
    Done(Read),
}

fn answered(workspace: Option<String>, timing: Duration, result: Result<String, Failure>) -> Read {
    Read::Answered(Box::new(Outcome {
        workspace,
        timing,
        etag: None,
        status: None,
        content_type: None,
        headers: Vec::new(),
        lease: None,
        result,
    }))
}

/// Runs a `read_statement_gated!` query, mirrors `reads::run_gated`'s auth/charge checks, and
/// releases the DB result before any CPU-bound preview work is dispatched to `spawn_blocking`.
async fn load_gated<T, F>(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    statement: &Statement,
    extra: &[&(dyn ToSql + Sync)],
    extract: F,
) -> Gated<T>
where
    F: FnOnce(&KeyRow, &Row) -> Result<T, Failure>,
{
    let clock_iso = clock::now_iso();
    let mut values: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(3 + extra.len());
    values.push(&settings.rate_limit);
    values.push(&key_hash);
    values.push(&clock_iso);
    values.extend_from_slice(extra);
    let started = Instant::now();
    let rows = db.query(statement, &values).await;
    let timing = started.elapsed();
    let rows = match rows {
        Ok(rows) => rows,
        Err(failure) => return Gated::Done(answered(None, timing, Err(failure))),
    };
    if rows.len() > 1 {
        return Gated::Done(answered(None, timing, Err(Failure::internal())));
    }
    let Some(row) = rows.first() else {
        return match auth::working_key(None) {
            Ok(_) => Gated::Done(answered(None, timing, Err(Failure::internal()))),
            Err(failure) => Gated::Done(answered(None, timing, Err(failure))),
        };
    };
    let key = match key_columns(row, Ok(None)).and_then(|k| auth::working_key(Some(k))) {
        Ok(key) => key,
        Err(failure) => return Gated::Done(answered(None, timing, Err(failure))),
    };
    let gated_ok = match column::<bool>(row, "_r5c_owned") {
        Ok(ok) => ok,
        Err(failure) => return Gated::Done(answered(None, timing, Err(failure))),
    };
    let unowned = key.sender_id.is_some() || key.grant_id.is_some() || !gated_ok;
    match (unowned, key.used) {
        (true, None) => return Gated::Done(Read::Unowned),
        (false, Some(_)) => {}
        _ => return Gated::Done(answered(None, timing, Err(Failure::internal()))),
    }
    match extract(&key, row) {
        Ok(value) => Gated::Ready {
            workspace: key.workspace_id,
            timing,
            value,
        },
        Err(failure) => Gated::Done(answered(Some(key.workspace_id), timing, Err(failure))),
    }
}

/// Executes a prepared `email_preview_r7` command.
pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    _path: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Read {
    match cmd {
        Command::PreviewHtml { html, options } => {
            let (workspace, timing) =
                match load_gated(db, settings, key_hash, &PREVIEW_HTML, &[], |key, _row| {
                    auth::require_read(key, &SENT_MAIL_READ)?;
                    Ok(())
                })
                .await
                {
                    Gated::Ready {
                        workspace, timing, ..
                    } => (workspace, timing),
                    Gated::Done(read) => return read,
                };
            let result = render_previews_bounded(&workspace, html, false, options).await;
            answered(Some(workspace), timing, result)
        }
        Command::PreviewEmail { id, options } => {
            let (workspace, timing, (html, redact)) = match load_gated(
                db,
                settings,
                key_hash,
                &PREVIEW_EMAIL,
                &[&id],
                |key, row| {
                    auth::require_read(key, &SENT_MAIL_READ)?;
                    if column::<Option<String>>(row, "email_id")?.is_none() {
                        return Err(not_found("Email"));
                    }
                    // materialize.ts visibleParts for a snapshot that is not sealed: capabilities redacted without manage.
                    match column::<Option<String>>(row, "content_html")? {
                        Some(html) if !html.is_empty() => Ok((html, !key.manages())),
                        _ => {
                            let mut failure = Failure::known(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "EMAIL_HTML_UNAVAILABLE",
                                "This email has no retained HTML to preview.",
                            );
                            failure.field = Some("emailId");
                            Err(failure)
                        }
                    }
                },
            )
            .await
            {
                Gated::Ready {
                    workspace,
                    timing,
                    value,
                } => (workspace, timing, value),
                Gated::Done(read) => return read,
            };
            let result = render_previews_bounded(&workspace, html, redact, options).await;
            answered(Some(workspace), timing, result)
        }
    }
}
// ===================================================================================================================
// Shared JavaScript-compatibility helpers
// ===================================================================================================================

/// ECMAScript `WhiteSpace` + `LineTerminator`: what `\s` and `String.prototype.trim` strip.
fn jsws(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}
fn js_trim(s: &str) -> &str {
    s.trim_matches(jsws)
}
/// `String.prototype.length`: UTF-16 code units.
fn u16len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}
/// `Math.round`: half toward positive infinity.
fn js_round(v: f64) -> f64 {
    let floor = v.floor();
    if v - floor >= 0.5 { floor + 1.0 } else { floor }
}
/// `value.split(/\s+/)`: unlike `split_whitespace`, a leading or trailing run yields an empty first or last piece.
fn js_split_ws(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut chars = value.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if !jsws(c) {
            continue;
        }
        parts.push(value.get(start..at).unwrap_or_default());
        let mut end = at + c.len_utf8();
        while let Some(&(next, d)) = chars.peek() {
            if !jsws(d) {
                break;
            }
            end = next + d.len_utf8();
            chars.next();
        }
        start = end;
    }
    parts.push(value.get(start..).unwrap_or_default());
    parts
}
/// `JSON.stringify` of a string.
fn json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

// ===================================================================================================================
// caniemail support matrix (api/src/email-preview/support.ts)
// ===================================================================================================================

/// `api/src/email-preview/vendor/caniemail/matrix.ts clients`, in order: the columns of the matrix.
const CLIENTS: [&str; 14] = [
    "gmail-web",
    "gmail-ios",
    "gmail-android",
    "gmail-ios-non-google",
    "gmail-android-non-google",
    "apple-mail-macos",
    "apple-mail-ios",
    "outlook-web",
    "outlook-new-windows",
    "outlook-mac",
    "outlook-classic-windows",
    "yahoo-web",
    "aol-web",
    "samsung-email",
];
const OUTLOOK_WEB: usize = 7;
const OUTLOOK_NEW_WINDOWS: usize = 8;
const OUTLOOK_CLASSIC: usize = 10;

pub(crate) fn client_name(client: usize) -> &'static str {
    CLIENTS.get(client).copied().unwrap_or("")
}
fn client_index(name: &str) -> Option<usize> {
    CLIENTS.iter().position(|c| *c == name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sup {
    Yes,
    No,
    Partial,
    Unknown,
}

/// Feature key to one status byte per `CLIENTS` column.
static MATRIX: LazyLock<HashMap<String, [u8; 14]>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    let Ok(Value::Object(root)) =
        serde_json::from_str::<Value>(include_str!("caniemail/matrix.json"))
    else {
        return map;
    };
    let columns: Vec<Option<usize>> = root
        .get("clients")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|c| c.as_str().and_then(client_index))
                .collect()
        })
        .unwrap_or_default();
    let Some(Value::Object(rows)) = root.get("matrix") else {
        return map;
    };
    for (feature, row) in rows {
        let Some(row) = row.as_str() else {
            continue;
        };
        let mut cells = [b'u'; 14];
        for (at, byte) in row.bytes().enumerate() {
            if let Some(Some(column)) = columns.get(at)
                && let Some(cell) = cells.get_mut(*column)
            {
                *cell = byte;
            }
        }
        map.insert(feature.clone(), cells);
    }
    map
});

fn support(feature: &str, client: usize) -> Sup {
    match MATRIX.get(feature).and_then(|row| row.get(client)) {
        Some(b'y') => Sup::Yes,
        Some(b'n') => Sup::No,
        Some(b'a') => Sup::Partial,
        _ => Sup::Unknown,
    }
}

// ===================================================================================================================
// Offline preview (api/src/email-preview/index.ts)
// ===================================================================================================================

const CLIP_BYTES: usize = 102_400;
const MAX_BYTES: usize = 256 * 1024;
const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;
const LIMIT_SIZE: &str = "HTML exceeds 256 KiB.";
const LIMIT_TREE: &str = "HTML exceeds the preview complexity budget.";
const LIMIT_RESULT: &str = "Rendered HTML exceeds 4 MiB. Request fewer clients.";
const LIMIT_TIMEOUT: &str = "HTML preview exceeded the processing time budget.";

/// index.ts `PreviewLimitError` (its message), or the origin's uncaught `TypeError` (500).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PreviewErr {
    Limit(&'static str),
    Crash,
}
impl From<css::CssErr> for PreviewErr {
    fn from(error: css::CssErr) -> Self {
        match error {
            css::CssErr::Timeout => Self::Limit(LIMIT_TIMEOUT),
            css::CssErr::Limit | css::CssErr::MediaDrop | css::CssErr::Crash => Self::Crash,
        }
    }
}

fn in_words(list: &str, word: &str) -> bool {
    !word.is_empty() && list.split(' ').any(|w| w == word)
}
const SEMANTIC: &str =
    "article aside details figcaption figure footer header main mark nav section summary time";
const LISTS: &str = "ol ul li dl dt dd";
const ATTR_FEATURES: &str = "align aria-describedby aria-hidden aria-label aria-labelledby aria-live background cellpadding cellspacing dir height hidden lang popover required role srcset target valign width";
const LAYOUT_TAGS: &str = "a abbr acronym address article aside b bdi bdo big blockquote br button caption center cite code col colgroup dd del details dfn div dl dt em fieldset figcaption figure font footer form h1 h2 h3 h4 h5 h6 header hr i img input ins kbd label legend li main mark meter nav ol optgroup option p picture pre progress q rp rt ruby s samp section select small span strike strong sub summary sup table tbody td textarea tfoot th thead time tr tt u ul var wbr";
const VOID_TAGS: &str = "br col hr img input wbr";
const OMIT_SUBTREE: &str = "base embed frame frameset head iframe link meta noembed noframes noscript object plaintext script style template title xmp";
const PLAIN_ATTRS: &str = "abbr align alt aria-describedby aria-hidden aria-label aria-labelledby aria-live bgcolor border cellpadding cellspacing char charoff checked class clear color cols colspan compact dir disabled face for frame headers height hidden hspace id label lang multiple nowrap open placeholder reversed role rows rowspan rules scope selected size span start style summary title valign value vspace width";

fn escape_text(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}
fn attr_text(name: &str, v: &str) -> String {
    format!(" {name}=\"{}\"", escape_text(v).replace('"', "&quot;"))
}

/// An element of a parsed document: the fields the walkers read.
#[derive(Clone, Copy)]
struct El<'a> {
    name: &'a str,
    html: bool,
    attrs: &'a [Attr],
    children: &'a [usize],
}

fn element(doc: &Doc, id: usize) -> Option<El<'_>> {
    let node = doc.get(id)?;
    match &node.kind {
        NodeKind::Element {
            name, ns, attrs, ..
        } => Some(El {
            name: name.as_str(),
            html: *ns == Ns::Html,
            attrs: attrs.as_slice(),
            children: node.children.as_slice(),
        }),
        _ => None,
    }
}
fn children(doc: &Doc, id: usize) -> &[usize] {
    doc.get(id).map_or(&[], |node| node.children.as_slice())
}
fn attr_value<'a>(el: &El<'a>, name: &str) -> &'a str {
    el.attrs
        .iter()
        .find(|a| a.name == name)
        .map_or("", |a| a.value.as_str())
}
/// index.ts `text`: the element's direct text children, joined.
fn el_text(doc: &Doc, el: &El<'_>) -> String {
    let mut out = String::new();
    for &child in el.children {
        if let Some(Node {
            kind: NodeKind::Text(value),
            ..
        }) = doc.get(child)
        {
            out.push_str(value);
        }
    }
    out
}
fn is_meta_scheme(el: &El<'_>) -> bool {
    if el.name != "meta" {
        return false;
    }
    let name = attr_value(el, "name");
    name.eq_ignore_ascii_case("color-scheme") || name.eq_ignore_ascii_case("supported-color-scheme")
}
fn is_heading(tag: &str) -> bool {
    matches!(tag, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}
fn tag_feature(el: &El<'_>) -> String {
    let tag = el.name;
    if in_words(SEMANTIC, tag) {
        return "html-semantics".to_owned();
    }
    if in_words(LISTS, tag) {
        return "html-lists".to_owned();
    }
    if is_heading(tag) {
        return "html-h1-h6".to_owned();
    }
    if tag == "map" || tag == "area" {
        return "html-image-maps".to_owned();
    }
    if tag == "input" || tag == "button" {
        let kind = attr_value(el, "type").to_lowercase();
        let kind = if kind.is_empty() {
            if tag == "input" { "text" } else { "submit" }
        } else {
            kind.as_str()
        };
        return format!("html-{tag}-{kind}");
    }
    if is_meta_scheme(el) {
        return "html-meta-color-scheme".to_owned();
    }
    format!("html-{tag}")
}

fn parse(html: &str, budget: &RenderBudget) -> Result<Doc, PreviewErr> {
    budget.check_now()?;
    let doc = crate::html::with_budget(budget.deadline, budget.cancel.clone(), || {
        parse_document(html, false)
    })
    .ok_or(PreviewErr::Limit(LIMIT_TREE))?;
    budget.check_now()?;
    Ok(doc)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| s.get(prefix.len()..))
        .flatten()
}

/// `/^\s*\[if\s+(?:(?:gte?|lte?)\s+)?mso(?:\s+\d+)?\s*\]>([\s\S]*)<!\[endif\]\s*$/i`: its capture.
fn mso_conditional(data: &str) -> Option<&str> {
    fn skip_ws(s: &str) -> (&str, bool) {
        let rest = s.trim_start_matches(jsws);
        (rest, rest.len() < s.len())
    }
    let (rest, _) = skip_ws(data);
    let rest = strip_prefix_ci(rest, "[if")?;
    let (mut rest, spaced) = skip_ws(rest);
    if !spaced {
        return None;
    }
    for comparison in ["gte", "lte", "gt", "lt"] {
        if let Some(after) = strip_prefix_ci(rest, comparison) {
            let (after, spaced) = skip_ws(after);
            if spaced {
                rest = after;
                break;
            }
        }
    }
    let rest = strip_prefix_ci(rest, "mso")?;
    let (after, spaced) = skip_ws(rest);
    let digits = after.len() - after.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let rest = if spaced && digits > 0 {
        skip_ws(after.get(digits..)?).0
    } else {
        after
    };
    let rest = rest.strip_prefix("]>")?;
    let body = rest.trim_end_matches(jsws);
    let cut = body.len().checked_sub("<![endif]".len())?;
    let (inner, tail) = body.split_at_checked(cut)?;
    tail.eq_ignore_ascii_case("<![endif]").then_some(inner)
}

/// `/\.([a-z\d]+)(?:[?#].*)?$/i`: its capture.
fn dotted_extension(value: &str) -> Option<&str> {
    // Pre-locate the last line terminator so checking `tail` stays O(1) instead of rescanning.
    let last_break = value.rfind(['\n', '\r', '\u{2028}', '\u{2029}']);
    for (at, _) in value.match_indices('.') {
        let rest = value.get(at + 1..).unwrap_or_default();
        let len = rest.len()
            - rest
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric())
                .len();
        if len == 0 {
            continue;
        }
        let (ext, tail) = rest.split_at_checked(len)?;
        let tail_start = at + 1 + len;
        if tail.is_empty()
            || ((tail.starts_with('?') || tail.starts_with('#'))
                && last_break.is_none_or(|nl| tail_start > nl))
        {
            return Some(ext);
        }
    }
    None
}

fn inspect(
    doc: &Doc,
    mut conditional: Option<&mut Vec<String>>,
    budget: &RenderBudget,
) -> Result<Vec<String>, PreviewErr> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    // A worklist in document order (children pushed in reverse), so conditional comments keep their order.
    let mut pending: Vec<usize> = children(doc, doc.root).iter().rev().copied().collect();
    while let Some(id) = pending.pop() {
        budget.check()?;
        let Some(node) = doc.get(id) else {
            continue;
        };
        match &node.kind {
            NodeKind::Comment(data) => {
                found.insert("html-comments".to_owned());
                // Only positive Word conditions: other clients see an ordinary comment.
                if let Some(inner) = mso_conditional(data)
                    && let Some(list) = conditional.as_deref_mut()
                {
                    list.push(inner.to_owned());
                }
                continue;
            }
            NodeKind::Doctype => {
                found.insert("html-doctype".to_owned());
                continue;
            }
            NodeKind::Element { .. } => {}
            _ => continue,
        }
        let Some(el) = element(doc, id) else {
            continue;
        };
        let tag = el.name;
        // An implicit body is supplied even to fragments. Don't diagnose it on every snippet.
        if tag != "body" || !el.attrs.is_empty() {
            found.insert(tag_feature(&el));
        }
        if tag == "style" {
            css::collect_css(&el_text(doc, &el), false, &mut found, budget)?;
        }
        for a in el.attrs {
            budget.check()?;
            let (name, value) = (a.name.as_str(), a.value.as_str());
            if in_words(ATTR_FEATURES, name) {
                found.insert(format!("html-{name}"));
            }
            if name == "style" {
                css::collect_css(value, true, &mut found, budget)?;
            }
            if name == "inert" {
                found.insert("css-inert-attribute".to_owned());
            }
            if name == "loading" || name == "command" {
                found.insert(format!("html-{name}-attribute"));
            }
            if tag == "a" && name == "href" {
                let trimmed = js_trim(value);
                if trimmed.starts_with('#') {
                    found.insert("html-anchor-links".to_owned());
                }
                if strip_prefix_ci(trimmed, "mailto:").is_some() {
                    found.insert("html-mailto-links".to_owned());
                }
            }
            if (tag == "img" && name == "src") || name == "background" {
                // `/^data:image\/([^;,]+)/i`
                let image = strip_prefix_ci(value, "data:image/").and_then(|rest| {
                    let end = rest.find([';', ',']).unwrap_or(rest.len());
                    rest.get(..end).filter(|kind| !kind.is_empty())
                });
                // `/^data:[^,]*;base64,/i`
                let base64 = strip_prefix_ci(value, "data:")
                    .and_then(|rest| rest.split_once(','))
                    .is_some_and(|(before, _)| {
                        before
                            .len()
                            .checked_sub(";base64".len())
                            .and_then(|at| before.get(at..))
                            .is_some_and(|tail| tail.eq_ignore_ascii_case(";base64"))
                    });
                if image.is_some() && base64 {
                    found.insert("image-base64".to_owned());
                }
                if let Some(format) = image.or_else(|| dotted_extension(value)) {
                    let lowered = format.to_lowercase();
                    let lowered = match lowered.as_str() {
                        "jpeg" => "jpg",
                        "svg+xml" => "svg",
                        other => other,
                    };
                    found.insert(format!("image-{lowered}"));
                }
            }
        }
        pending.extend(el.children.iter().rev().copied());
    }
    Ok(found
        .into_iter()
        .filter(|key| MATRIX.contains_key(key))
        .collect())
}

struct Analysis {
    keys: Vec<String>,
    classic_keys: Vec<String>,
}

fn analyze(doc: &Doc, classic: bool, budget: &RenderBudget) -> Result<Analysis, PreviewErr> {
    let mut mso: Vec<String> = Vec::new();
    let keys = inspect(doc, classic.then_some(&mut mso), budget)?;
    let classic_keys = if mso.is_empty() {
        keys.clone()
    } else {
        let extra = inspect(&parse(&mso.join("\n"), budget)?, None, budget)?;
        let merged: BTreeSet<String> = keys.iter().cloned().chain(extra).collect();
        merged.into_iter().collect()
    };
    Ok(Analysis { keys, classic_keys })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Issue {
    pub(crate) feature: String,
    pub(crate) clients: Vec<usize>,
    pub(crate) error: bool,
}

fn findings<'a>(keys: impl Iterator<Item = &'a String>, targets: &[usize]) -> Vec<Issue> {
    let mut issues = Vec::new();
    for feature in keys {
        let (mut error, mut warning) = (Vec::new(), Vec::new());
        for &client in targets {
            // Unknown is not affirmative support (notably new Outlook for Windows). Warnings are advisory.
            match support(feature, client) {
                Sup::No => error.push(client),
                Sup::Yes => {}
                _ => warning.push(client),
            }
        }
        if !error.is_empty() {
            issues.push(Issue {
                feature: feature.clone(),
                clients: error,
                error: true,
            });
        }
        if !warning.is_empty() {
            issues.push(Issue {
                feature: feature.clone(),
                clients: warning,
                error: false,
            });
        }
    }
    issues
}

/// Gmail's auto-link shape: `/^([("']*)((?:https?:\/\/)?(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,24}(?:[/?#][^\s<>"']*)?)([),.!?:;'"\]]*)$/i`
/// over one whitespace-free word (so `[^\s<>"']` is `[^<>"']`), with the ASCII-only case folding of a non-Unicode
/// JavaScript pattern written out.
static GMAIL_LINK: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"^([("']*)((?:[hH][tT][tT][pP][sS]?://)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?:[/?#][^<>"']*)?)([),.!?:;'"\]]*)$"#,
    )
    .ok()
});

#[cfg(test)]
fn gmail_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    let _unused = gmail_text_into(value, &mut out, &RenderBudget::unbounded());
    out
}

/// Gmail web makes visible URLs and bare domains look like links. Never emits a destination.
fn gmail_text_into(value: &str, out: &mut String, budget: &RenderBudget) -> Result<(), PreviewErr> {
    out.reserve(value.len().min(MAX_RESULT_BYTES));
    let mut rest = value;
    while !rest.is_empty() {
        budget.check()?;
        let word_at = rest.find(|c: char| !jsws(c)).unwrap_or(rest.len());
        let (space, tail) = rest.split_at_checked(word_at).unwrap_or((rest, ""));
        out.push_str(space);
        let word_end = tail.find(jsws).unwrap_or(tail.len());
        let (word, after) = tail.split_at_checked(word_end).unwrap_or((tail, ""));
        rest = after;
        if word.is_empty() {
            continue;
        }
        let parts = if u16len(word) > 2048 || !word.contains('.') {
            None
        } else {
            GMAIL_LINK
                .as_ref()
                .and_then(|pattern| pattern.captures(word))
        };
        let Some(parts) = parts else {
            out.push_str(&escape_text(word));
            continue;
        };
        let group = |n: usize| parts.get(n).map_or("", |m| m.as_str());
        let (before, url, trailing) = (group(1), group(2), group(3));
        // Observed soft wrap points follow separators near 30 characters in long auto-linked URLs.
        let (mut col, mut label) = (0usize, String::new());
        for segment in url.split_inclusive(['/', '?', '&']) {
            let len = u16len(segment);
            if col > 0 && col + len > 30 {
                label.push_str("<wbr>");
                col = 0;
            }
            label.push_str(&escape_text(segment));
            col += len;
        }
        out.push_str(&escape_text(before));
        out.push_str("<a role=\"link\">");
        out.push_str(&label);
        out.push_str("</a>");
        out.push_str(&escape_text(trailing));
    }
    Ok(())
}

/// `/(?:^|;)\s*(color|background-color)\s*:\s*(#[\da-f]{3,8}|[a-z]+|rgba?\([\d.,%\s]+\))\s*(?:!important\s*)?(?=;|$)/gi`
/// with `matchAll`, collected as the origin's `Map`: property (lower case) to its last original value, in first-seen order.
#[cfg(test)]
fn style_originals(value: &str) -> Vec<(&'static str, String)> {
    style_originals_with_budget(value, &RenderBudget::unbounded()).unwrap_or_default()
}

fn style_originals_with_budget(
    value: &str,
    budget: &RenderBudget,
) -> Result<Vec<(&'static str, String)>, PreviewErr> {
    budget.check()?;
    let s: Vec<char> = value.chars().collect();
    let at = |j: usize| s.get(j).copied();
    let skip_ws = |mut j: usize| {
        while at(j).is_some_and(jsws) {
            j += 1;
        }
        j
    };
    let word = |j: usize, text: &str| -> bool {
        text.chars()
            .enumerate()
            .all(|(n, c)| at(j + n).is_some_and(|d| d.eq_ignore_ascii_case(&c)))
    };
    let tail = |e: usize| -> Option<usize> {
        let e = skip_ws(e);
        if word(e, "!important") {
            let after = skip_ws(e + "!important".len());
            if after == s.len() || at(after) == Some(';') {
                return Some(after);
            }
        }
        (e == s.len() || at(e) == Some(';')).then_some(e)
    };
    // One attempt after the `(?:^|;)` anchor: (property, value start, value end, match end).
    let attempt = |j: usize| -> Option<(&'static str, usize, usize, usize)> {
        let j = skip_ws(j);
        let (property, j) = if word(j, "color") {
            ("color", j + "color".len())
        } else if word(j, "background-color") {
            ("background-color", j + "background-color".len())
        } else {
            return None;
        };
        let j = skip_ws(j);
        if at(j) != Some(':') {
            return None;
        }
        let start = skip_ws(j + 1);
        if at(start) == Some('#') {
            let mut end = start + 1;
            while at(end).is_some_and(|c| c.is_ascii_hexdigit()) {
                end += 1;
            }
            let digits = end - start - 1;
            return if (3..=8).contains(&digits) {
                tail(end).map(|e| (property, start, end, e))
            } else {
                None
            };
        }
        let mut end = start;
        while at(end).is_some_and(|c| c.is_ascii_alphabetic()) {
            end += 1;
        }
        if end > start
            && let Some(e) = tail(end)
        {
            return Some((property, start, end, e));
        }
        if !word(start, "rgb") {
            return None;
        }
        let mut k = start + 3;
        if at(k).is_some_and(|c| c.eq_ignore_ascii_case(&'a')) {
            k += 1;
        }
        if at(k) != Some('(') {
            return None;
        }
        let inner = k + 1;
        let mut end = inner;
        while at(end).is_some_and(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | '%') || jsws(c))
        {
            end += 1;
        }
        if end == inner || at(end) != Some(')') {
            return None;
        }
        tail(end + 1).map(|e| (property, start, end + 1, e))
    };
    let mut found: Vec<(&'static str, String)> = Vec::new();
    let mut pos = 0;
    'search: while pos <= s.len() {
        budget.check()?;
        let start_pos = pos;
        for i in start_pos..=s.len() {
            budget.check()?;
            let mut hit = if i == 0 { attempt(0) } else { None };
            if hit.is_none() && at(i) == Some(';') {
                hit = attempt(i + 1);
            }
            if let Some((property, start, end, next)) = hit {
                let original: String = s.get(start..end).unwrap_or_default().iter().collect();
                match found.iter_mut().find(|(name, _)| *name == property) {
                    Some(entry) => entry.1 = original,
                    None => found.push((property, original)),
                }
                // A match consumes at least the property name, so the search always advances.
                pos = next.max(i + 1);
                continue 'search;
            }
        }
        break;
    }
    Ok(found)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Device {
    Desktop,
    Mobile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreviewOptions {
    clients: Vec<usize>,
    dark: bool,
    device: Option<Device>,
}

struct Renderer<'a> {
    doc: &'a Doc,
    client: usize,
    name: &'static str,
    gmail: bool,
    outlook: bool,
    yahoo: bool,
    webmail: bool,
    ctx: css::Ctx,
    prefix: &'static str,
    styles: Vec<String>,
    style_bytes: usize,
    max_out: usize,
}

impl Renderer<'_> {
    fn no(&self, feature: &str) -> bool {
        support(feature, self.client) == Sup::No
    }

    fn attrs(
        &mut self,
        el: &El<'_>,
        body_class: &str,
        budget: &RenderBudget,
    ) -> Result<String, PreviewErr> {
        let mut result = String::new();
        let mut class_name = body_class.to_owned();
        let linked = el.name == "a" && el.attrs.iter().any(|a| a.name == "href");
        let dark_outlook = self.outlook && self.ctx.dark;
        for a in el.attrs {
            budget.check()?;
            let (name, value) = (a.name.as_str(), a.value.as_str());
            if a.has_ns || (in_words(ATTR_FEATURES, name) && self.no(&format!("html-{name}"))) {
                continue;
            }
            if name == "class" {
                let names: Vec<String> = js_split_ws(value)
                    .into_iter()
                    .filter(|v| !v.is_empty())
                    .map(|v| format!("{}{v}", self.prefix))
                    .collect();
                class_name.push(' ');
                class_name.push_str(&names.join(" "));
            } else if name == "id" {
                result.push_str(&attr_text(name, &format!("{}{value}", self.prefix)));
            } else if name == "style" {
                let inline = css::declarations_with_budget(value, &self.ctx, budget)?;
                if !inline.is_empty() {
                    result.push_str(&attr_text("style", &inline));
                }
                // Outlook exposes the original colors on recolored nodes.
                if dark_outlook {
                    for (property, original) in style_originals_with_budget(value, budget)? {
                        if css::color(&original, property, &self.ctx)? != original {
                            let marker = if property == "color" {
                                "data-ogsc"
                            } else {
                                "data-ogsb"
                            };
                            result.push_str(&attr_text(marker, &original));
                        }
                    }
                }
            } else if linked && name == "role" {
                continue;
            } else if name == "src" && el.name == "img" {
                if !self.no("image-base64") && is_inline_image(value) {
                    result.push_str(&attr_text(name, value));
                }
            } else if el.name == "input" && name == "type" {
                let lowered = value.to_ascii_lowercase();
                if matches!(
                    lowered.as_str(),
                    "text" | "checkbox" | "radio" | "submit" | "reset" | "hidden" | "button"
                ) {
                    result.push_str(&attr_text(name, value));
                }
            } else if name == "bgcolor" || name == "color" {
                let property = if name == "bgcolor" {
                    "background-color"
                } else {
                    "color"
                };
                let mapped = css::color(value, property, &self.ctx)?;
                result.push_str(&attr_text(name, &mapped));
                if dark_outlook && mapped != value {
                    let marker = if name == "bgcolor" {
                        "data-ogab"
                    } else {
                        "data-ogac"
                    };
                    result.push_str(&attr_text(marker, value));
                }
            } else if in_words(PLAIN_ATTRS, name) || (!self.webmail && is_data_attr(name)) {
                if matches!(
                    name,
                    "aria-labelledby" | "aria-describedby" | "headers" | "for"
                ) {
                    let ids: Vec<String> = js_split_ws(value)
                        .into_iter()
                        .map(|v| format!("{}{v}", self.prefix))
                        .collect();
                    result.push_str(&attr_text(name, &ids.join(" ")));
                } else {
                    result.push_str(&attr_text(name, value));
                }
            }
        }
        // A fragment-only destination in srcdoc can resolve against the embedding page. Style as a link, never navigate.
        if linked {
            result.push_str(" role=\"link\"");
        }
        let class_name = js_trim(&class_name);
        if !class_name.is_empty() {
            result.push_str(&attr_text("class", class_name));
        }
        Ok(result)
    }

    fn style(
        &mut self,
        el: &El<'_>,
        in_head: bool,
        budget: &RenderBudget,
    ) -> Result<(), PreviewErr> {
        budget.check()?;
        if (self.gmail && !in_head) || self.no("html-style") || self.name.ends_with("-non-google") {
            return Ok(());
        }
        let mut sheet = el_text(self.doc, el);
        if self.gmail && sheet.len() > 16_384 {
            return Ok(()); // caniemail html-style #6
        }
        let media = attr_value(el, "media");
        if !media.is_empty() {
            // `/^[\w\s():.,/-]+$/`
            let plain = |c: char| {
                c.is_ascii_alphanumeric()
                    || jsws(c)
                    || matches!(c, '_' | '(' | ')' | ':' | '.' | ',' | '/' | '-')
            };
            if !media.chars().all(plain) {
                return Ok(());
            }
            sheet = format!("@media {media}{{{sheet}}}");
        }
        let filtered = css::stylesheet_with_budget(&sheet, &self.ctx, budget)?;
        if !filtered.is_empty() {
            let escaped = filtered.replace('<', "\\3c ");
            let sep = usize::from(!self.styles.is_empty());
            self.style_bytes = self.style_bytes.saturating_add(escaped.len() + sep);
            if self.style_bytes > self.max_out {
                return Err(PreviewErr::Limit(LIMIT_RESULT));
            }
            self.styles.push(escaped);
        }
        Ok(())
    }

    /// Streams rendered markup directly into `out` to avoid O(depth * size) buffer copying on
    /// deeply nested trees, enforcing `max_out` and cooperative cancellation throughout.
    fn node(
        &mut self,
        id: usize,
        can_link: bool,
        out: &mut String,
        budget: &RenderBudget,
    ) -> Result<(), PreviewErr> {
        budget.check()?;
        let Some(node) = self.doc.get(id) else {
            return Ok(());
        };
        if let NodeKind::Text(value) = &node.kind {
            if can_link {
                gmail_text_into(value, out, budget)?;
            } else {
                out.push_str(&escape_text(value));
            }
            if out.len().saturating_add(self.style_bytes) > self.max_out {
                return Err(PreviewErr::Limit(LIMIT_RESULT));
            }
            return Ok(());
        }
        let Some(el) = element(self.doc, id).filter(|el| el.html) else {
            return Ok(());
        };
        let tag = el.name;
        if tag == "style" {
            return self.style(&el, false, budget);
        }
        if in_words(OMIT_SUBTREE, tag) {
            return Ok(());
        }
        let inner_link = can_link && tag != "a" && tag != "textarea" && tag != "option";
        let (open, close) = if !in_words(LAYOUT_TAGS, tag) {
            (None, None)
        } else if self.gmail && matches!(tag, "details" | "main" | "nav" | "summary" | "picture") {
            (Some("<u></u>".to_owned()), Some("<u></u>"))
        } else if (self.outlook && in_words(SEMANTIC, tag) && tag != "time")
            || self.no(&tag_feature(&el))
        {
            (None, None)
        } else if (self.gmail || self.yahoo)
            && js_split_ws(attr_value(&el, "class")).contains(&if self.gmail {
                "gmail_quote"
            } else {
                "yahoo_quoted"
            })
        {
            let summary = if self.gmail {
                "Show trimmed content"
            } else {
                "Show original message"
            };
            (
                Some(format!("<details><summary>{summary}</summary>")),
                Some("</details>"),
            )
        } else {
            let a = self.attrs(&el, "", budget)?;
            if in_words(VOID_TAGS, tag) {
                out.push('<');
                out.push_str(tag);
                out.push_str(&a);
                out.push('>');
                if out.len().saturating_add(self.style_bytes) > self.max_out {
                    return Err(PreviewErr::Limit(LIMIT_RESULT));
                }
                return Ok(());
            }
            // No navigable form exists. Keep layout and controls, not an action.
            let rendered = if tag == "form" { "div" } else { tag };
            out.push('<');
            out.push_str(rendered);
            out.push_str(&a);
            out.push('>');
            if out.len().saturating_add(self.style_bytes) > self.max_out {
                return Err(PreviewErr::Limit(LIMIT_RESULT));
            }
            for &child in el.children {
                self.node(child, inner_link, out, budget)?;
            }
            out.push_str("</");
            out.push_str(rendered);
            out.push('>');
            if out.len().saturating_add(self.style_bytes) > self.max_out {
                return Err(PreviewErr::Limit(LIMIT_RESULT));
            }
            return Ok(());
        };
        if let Some(prefix) = &open {
            out.push_str(prefix);
            if out.len().saturating_add(self.style_bytes) > self.max_out {
                return Err(PreviewErr::Limit(LIMIT_RESULT));
            }
        }
        for &child in el.children {
            self.node(child, inner_link, out, budget)?;
        }
        if let Some(suffix) = close {
            out.push_str(suffix);
            if out.len().saturating_add(self.style_bytes) > self.max_out {
                return Err(PreviewErr::Limit(LIMIT_RESULT));
            }
        }
        Ok(())
    }
}

/// `/^data:image\/(?:png|jpe?g|gif|webp|avif);base64,[\da-z+/=\s]+$/i`
fn is_inline_image(value: &str) -> bool {
    let Some(rest) = strip_prefix_ci(value, "data:image/") else {
        return false;
    };
    let Some((kind, payload)) = rest.split_once(';') else {
        return false;
    };
    if !["png", "jpeg", "jpg", "gif", "webp", "avif"]
        .iter()
        .any(|k| kind.eq_ignore_ascii_case(k))
    {
        return false;
    }
    let Some(payload) = strip_prefix_ci(payload, "base64,") else {
        return false;
    };
    !payload.is_empty()
        && payload
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') || jsws(c))
}
/// `/^data-[a-z][\w-]*$/`
fn is_data_attr(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("data-") else {
        return false;
    };
    let mut chars = rest.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn child_element<'a>(doc: &'a Doc, parent: usize, tag: &str) -> Option<El<'a>> {
    children(doc, parent)
        .iter()
        .filter_map(|&id| element(doc, id))
        .find(|el| el.name == tag)
}
fn child_element_id(doc: &Doc, parent: usize, tag: &str) -> Option<usize> {
    children(doc, parent)
        .iter()
        .copied()
        .find(|&id| element(doc, id).is_some_and(|el| el.name == tag))
}

// Fixed first meta, before any sender-controlled markup.
const CSP: &str = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; form-action 'none'; base-uri 'none'; connect-src 'none'\">";

fn render(
    doc: &Doc,
    client: usize,
    options: &PreviewOptions,
    clipped: bool,
    max_out: usize,
    budget: &RenderBudget,
) -> Result<String, PreviewErr> {
    let client = if client == OUTLOOK_NEW_WINDOWS {
        OUTLOOK_WEB
    } else {
        client
    };
    let name = client_name(client);
    let (gmail, outlook) = (name.starts_with("gmail-"), name.starts_with("outlook-"));
    let yahoo = name == "yahoo-web" || name == "aol-web";
    let webmail = gmail || outlook || yahoo;
    // The parser always supplies html and head; the origin asserts both.
    let html_id = child_element_id(doc, doc.root, "html").ok_or(PreviewErr::Crash)?;
    let html = element(doc, html_id).ok_or(PreviewErr::Crash)?;
    let head = child_element(doc, html_id, "head").ok_or(PreviewErr::Crash)?;
    let body_id = child_element_id(doc, html_id, "body");
    let body = body_id.and_then(|id| element(doc, id));
    let schemes: Vec<String> = head
        .children
        .iter()
        .filter_map(|&id| element(doc, id))
        .filter(is_meta_scheme)
        .map(|meta| js_trim(&attr_value(&meta, "content").to_lowercase()).to_owned())
        .collect();
    let mobile_client =
        name.contains("ios") || name.contains("android") || name.contains("samsung");
    let device = options.device.unwrap_or(if mobile_client {
        Device::Mobile
    } else {
        Device::Desktop
    });
    let viewport: u32 = if device == Device::Mobile { 375 } else { 800 };
    let mut width = viewport;
    if name == "samsung-email"
        && device == Device::Mobile
        && let Some(body_id) = body_id
    {
        // Samsung's default auto-fit follows HTML width attributes, not CSS widths.
        let mut pending = vec![body_id];
        while let Some(id) = pending.pop() {
            budget.check()?;
            let Some(el) = element(doc, id) else {
                continue;
            };
            let declared = js_trim(attr_value(&el, "width"));
            if (1..=4).contains(&declared.len())
                && declared.bytes().all(|b| b.is_ascii_digit())
                && in_words(LAYOUT_TAGS, el.name)
                && let Ok(value) = declared.parse::<u32>()
            {
                width = width.max(value.min(4096));
            }
            pending.extend(el.children.iter().copied());
        }
    }
    let ctx = css::Ctx {
        client,
        dark: options.dark,
        light_only: schemes
            .iter()
            .any(|s| s == "light only" || s == "only light"),
        apple_color_scheme: schemes.iter().any(|s| js_split_ws(s).contains(&"dark")),
        width: f64::from(width),
    };
    let wrapper = css::wrapper_class(client);
    let mut renderer = Renderer {
        doc,
        client,
        name,
        gmail,
        outlook,
        yahoo,
        webmail,
        ctx,
        prefix: css::name_prefix(client),
        styles: Vec::new(),
        style_bytes: 0,
        max_out,
    };
    for &id in head.children {
        budget.check()?;
        if let Some(el) = element(doc, id).filter(|el| el.name == "style") {
            renderer.style(&el, true, budget)?;
        }
    }
    let mut content = String::new();
    if let Some(body) = &body {
        let can_link = name == "gmail-web";
        for &child in body.children {
            budget.check()?;
            renderer.node(child, can_link, &mut content, budget)?;
        }
    }
    let after = if clipped {
        "<div>[Message clipped] &nbsp; View entire message</div>"
    } else {
        ""
    };
    // Measured in a desktop Gmail message body, not the fonts of the surrounding inbox UI.
    let inherited = if name == "gmail-web" {
        "font:13px/1.5 Arial,Helvetica,sans-serif;"
    } else if gmail {
        "font:14px Arial,Helvetica,sans-serif;"
    } else if name == "outlook-web" {
        "font:15px \"Segoe UI\",\"Segoe UI Web (West European)\",-apple-system,system-ui,Roboto,\"Helvetica Neue\",sans-serif;"
    } else if outlook {
        "font:15px \"Segoe UI\",Arial,sans-serif;"
    } else if yahoo {
        "font:16px Arial,sans-serif;"
    } else {
        ""
    };
    let light_outlook_web = name == "outlook-web" && !ctx.dark;
    let ink = if name == "gmail-web" {
        "#222222"
    } else if light_outlook_web {
        "#242424"
    } else {
        "#000000"
    };
    let canvas = format!(
        "background-color:{};color:{};",
        css::color("#ffffff", "background-color", &ctx)?,
        css::color(ink, "color", &ctx)?
    );
    let fit = if width > viewport {
        format!(
            "html{{width:{width}px;zoom:{}}}",
            f64::from(viewport) / f64::from(width)
        )
    } else {
        String::new()
    };
    let wrap = if name.starts_with("apple-mail") || name == "samsung-email" {
        "overflow-wrap:break-word;"
    } else {
        ""
    };
    let pane = if name == "gmail-web" {
        format!(".{wrapper}{{position:relative;overflow:auto hidden}}")
    } else {
        String::new()
    };
    let link_color = if light_outlook_web {
        "#0000ee"
    } else {
        "#1155cc"
    };
    let margin = if webmail { "0" } else { "8px" };
    let defaults = format!(
        "{fit}body{{margin:{margin};{wrap}{inherited}{canvas}}}{pane}:where(a[role=link]){{color:{link_color};text-decoration:underline}}"
    );
    let has_doctype = children(doc, doc.root).iter().any(|&id| {
        doc.get(id)
            .is_some_and(|n| matches!(n.kind, NodeKind::Doctype))
    });
    let inner = if webmail {
        let marker = if gmail && has_doctype { "<u></u>" } else { "" };
        let body_attrs = match &body {
            Some(body) if name != "outlook-mac" => {
                renderer.attrs(body, "bane-mail-body", budget)?
            }
            _ => " class=\"bane-mail-body\"".to_owned(),
        };
        format!(
            "<div{}>{marker}<div{body_attrs}>{content}</div>{after}</div>",
            attr_text("class", &wrapper)
        )
    } else {
        format!("{content}{after}")
    };
    let html_attrs = if webmail {
        String::new()
    } else {
        renderer.attrs(&html, &wrapper, budget)?
    };
    let outer_body = match &body {
        Some(body) if !webmail => renderer.attrs(body, "", budget)?,
        _ => String::new(),
    };
    Ok(format!(
        "<!doctype html><html{html_attrs}><head>{CSP}<meta name=\"referrer\" content=\"no-referrer\"><meta name=\"viewport\" content=\"width={viewport},initial-scale=1\"><style>{defaults}\n{}</style></head><body{outer_body}>{inner}</body></html>",
        renderer.styles.join("\n")
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Preview {
    client: usize,
    html: String,
    issues: Vec<Issue>,
}

/// `api/src/email-preview/index.ts lint`: parses `html` (recording `html5ever` parse errors when
/// `track_errors` is true) and returns compatibility issues across all 14 clients plus classic-only
/// issues from positive MSO conditional comments, together with the parsed document.
pub(crate) fn lint_html(html: &str, track_errors: bool) -> Result<(Vec<Issue>, Doc), PreviewErr> {
    if html.len() > MAX_BYTES {
        return Err(PreviewErr::Limit(LIMIT_SIZE));
    }
    let doc = parse_document(html, track_errors).ok_or(PreviewErr::Limit(LIMIT_TREE))?;
    let analysis = analyze(&doc, true, &RenderBudget::unbounded())?;
    let common: BTreeSet<&str> = analysis.keys.iter().map(String::as_str).collect();
    let all: [usize; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
    let mut issues = findings(analysis.keys.iter(), &all);
    issues.extend(findings(
        analysis
            .classic_keys
            .iter()
            .filter(|key| !common.contains(key.as_str())),
        &[OUTLOOK_CLASSIC],
    ));
    Ok((issues, doc))
}

/// index.ts `emulateMany`: parse and lint once for all requested profiles. Classic Word is lint only.
#[cfg(test)]
fn emulate_many(html: &str, options: &PreviewOptions) -> Result<Vec<Preview>, PreviewErr> {
    emulate_many_with_budget(html, options, &RenderBudget::unbounded())
}

fn emulate_many_with_budget(
    html: &str,
    options: &PreviewOptions,
    budget: &RenderBudget,
) -> Result<Vec<Preview>, PreviewErr> {
    budget.check_now()?;
    if html.len() > MAX_BYTES {
        return Err(PreviewErr::Limit(LIMIT_SIZE));
    }
    let doc = parse(html, budget)?;
    let analysis = analyze(&doc, options.clients.contains(&OUTLOOK_CLASSIC), budget)?;
    let mut truncated: Option<Doc> = None;
    let mut total = 0usize;
    let mut previews = Vec::with_capacity(options.clients.len());
    for &client in &options.clients {
        budget.check_now()?;
        let remaining = MAX_RESULT_BYTES.saturating_sub(total);
        let classic = client == OUTLOOK_CLASSIC;
        let clipped = client_name(client).starts_with("gmail-") && html.len() > CLIP_BYTES;
        let result = if classic {
            String::new()
        } else if clipped {
            // `TextDecoder` in stream mode holds back a sequence the cut splits.
            if truncated.is_none() {
                let cut = html.floor_char_boundary(CLIP_BYTES);
                truncated = Some(parse(html.get(..cut).unwrap_or_default(), budget)?);
            }
            match &truncated {
                Some(short) => render(short, client, options, true, remaining, budget)?,
                None => return Err(PreviewErr::Crash),
            }
        } else {
            render(&doc, client, options, false, remaining, budget)?
        };
        total += result.len();
        if total > MAX_RESULT_BYTES {
            return Err(PreviewErr::Limit(LIMIT_RESULT));
        }
        let keys = if classic {
            &analysis.classic_keys
        } else {
            &analysis.keys
        };
        previews.push(Preview {
            client,
            html: result,
            issues: findings(keys.iter(), &[client]),
        });
    }
    Ok(previews)
}

fn issues_json(out: &mut String, issues: &[Issue]) {
    out.push('[');
    for (at, issue) in issues.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str("{\"feature\":");
        json_string(out, &issue.feature);
        out.push_str(",\"clients\":[");
        for (n, client) in issue.clients.iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            json_string(out, client_name(*client));
        }
        out.push_str("],\"severity\":");
        json_string(out, if issue.error { "error" } else { "warning" });
        out.push('}');
    }
    out.push(']');
}

/// The `EmailPreviews` body.
fn previews_json(previews: &[Preview]) -> String {
    let mut out = String::from("{\"previews\":[");
    for (at, preview) in previews.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str("{\"client\":");
        json_string(&mut out, client_name(preview.client));
        out.push_str(",\"html\":");
        json_string(&mut out, &preview.html);
        out.push_str(",\"issues\":");
        issues_json(&mut out, &preview.issues);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn preview_failure(error: PreviewErr) -> Failure {
    match error {
        PreviewErr::Limit(message) => Failure::known(
            StatusCode::PAYLOAD_TOO_LARGE,
            "EMAIL_PREVIEW_LIMIT_EXCEEDED",
            message,
        ),
        PreviewErr::Crash => Failure::internal(),
    }
} // ===================================================================================================================
// Client CSS emulation (api/src/email-preview/css.ts): a bounded CSS Syntax 3 tokenizer and parser feeding per-client
// rewriting. Output is re-serialized from tokens, never copied text.
// ===================================================================================================================
mod css {
    use super::{RenderBudget, Sup, js_round, js_trim, jsws, support, u16len};
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::sync::LazyLock;

    const MAX_SHEET: usize = 256 * 1024;
    const MAX_INLINE: usize = 32 * 1024;
    const MAX_TOKENS: usize = 150_000;
    const MAX_DEPTH: usize = 24;
    const MAX_OUTPUT: usize = 512 * 1024;
    const MAX_DATA_URL: usize = 256 * 1024;
    const MAX_SELECTORS: usize = 64;

    /// css.ts `Limit` / `MediaDrop`, plus `Crash` for the inputs on which the TypeScript throws a `TypeError`
    /// (an `hsl()` hue that is not a finite angle makes `fromHsl` destructure `undefined`): the origin answers 500.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum CssErr {
        Limit,
        MediaDrop,
        Crash,
        Timeout,
    }
    type R<T> = Result<T, CssErr>;

    /// css.ts `CssContext`. `client` indexes `super::CLIENTS`.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Ctx {
        pub(super) client: usize,
        pub(super) dark: bool,
        pub(super) light_only: bool,
        pub(super) apple_color_scheme: bool,
        pub(super) width: f64,
    }

    // ----- Tokens -----

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum K {
        Ident,
        Function,
        At,
        Hash,
        Str,
        Url,
        Delim,
        Number,
        Percentage,
        Dimension,
        Ws,
        Colon,
        Semi,
        Comma,
        LBrack,
        RBrack,
        LParen,
        RParen,
        LBrace,
        RBrace,
        Cdo,
        Cdc,
        Bad,
        Block,
        Fn,
    }

    #[derive(Clone, Debug)]
    struct Tok {
        kind: K,
        value: String,
        unit: String,
        num: f64,
        escaped: bool,
        id: bool,
        at: usize,
    }

    #[derive(Clone, Debug)]
    enum N {
        T(Tok),
        Block { open: K, items: Vec<N> },
        Fn { name: String, items: Vec<N> },
    }

    impl N {
        fn k(&self) -> K {
            match self {
                N::T(t) => t.kind,
                N::Block { .. } => K::Block,
                N::Fn { .. } => K::Fn,
            }
        }
        fn tok(&self) -> Option<&Tok> {
            match self {
                N::T(t) => Some(t),
                _ => None,
            }
        }
        /// The token's value when it is of `kind`.
        fn val(&self, kind: K) -> Option<&str> {
            match self {
                N::T(t) if t.kind == kind => Some(t.value.as_str()),
                _ => None,
            }
        }
        fn is_delim(&self, d: &str) -> bool {
            self.val(K::Delim) == Some(d)
        }
        /// `n.kind === 'delim' && set.includes(n.value)`.
        fn delim_in(&self, set: &str) -> bool {
            self.val(K::Delim).is_some_and(|v| set.contains(v))
        }
        fn open_block(&self, open: K) -> Option<&[N]> {
            match self {
                N::Block { open: o, items } if *o == open => Some(items.as_slice()),
                _ => None,
            }
        }
        fn items(&self) -> Option<&[N]> {
            match self {
                N::Block { items, .. } | N::Fn { items, .. } => Some(items.as_slice()),
                N::T(_) => None,
            }
        }
    }

    fn is_ws(c: Option<char>) -> bool {
        matches!(c, Some(' ' | '\t' | '\n'))
    }
    fn is_digit(c: Option<char>) -> bool {
        matches!(c, Some('0'..='9'))
    }
    fn is_name_start(c: Option<char>) -> bool {
        matches!(c, Some(c) if c.is_ascii_alphabetic() || c == '_' || (c as u32) >= 0x80)
    }
    fn is_name(c: Option<char>) -> bool {
        is_name_start(c) || is_digit(c) || c == Some('-')
    }

    struct Lexer {
        s: Vec<char>,
        i: usize,
        out: Vec<Tok>,
    }

    impl Lexer {
        fn at(&self, j: usize) -> Option<char> {
            self.s.get(j).copied()
        }
        fn push(&mut self, kind: K, at: usize, value: String) -> R<&mut Tok> {
            if self.out.len() >= MAX_TOKENS {
                return Err(CssErr::Limit);
            }
            self.out.push(Tok {
                kind,
                value,
                unit: String::new(),
                num: 0.0,
                escaped: false,
                id: false,
                at,
            });
            self.out.last_mut().ok_or(CssErr::Limit)
        }
        fn valid_escape(&self, j: usize) -> bool {
            self.at(j) == Some('\\') && matches!(self.at(j + 1), Some(c) if c != '\n')
        }
        fn starts_ident(&self, j: usize) -> bool {
            if self.at(j) == Some('-') {
                is_name_start(self.at(j + 1))
                    || self.at(j + 1) == Some('-')
                    || self.valid_escape(j + 1)
            } else {
                is_name_start(self.at(j)) || self.valid_escape(j)
            }
        }
        fn starts_number(&self, j: usize) -> bool {
            match self.at(j) {
                Some('+' | '-') => {
                    is_digit(self.at(j + 1))
                        || (self.at(j + 1) == Some('.') && is_digit(self.at(j + 2)))
                }
                Some('.') => is_digit(self.at(j + 1)),
                c => is_digit(c),
            }
        }
        fn escape(&mut self) -> char {
            self.i += 1;
            let mut hex = String::new();
            while hex.len() < 6 {
                match self.at(self.i + hex.len()) {
                    Some(c) if c.is_ascii_hexdigit() => hex.push(c),
                    _ => break,
                }
            }
            if !hex.is_empty() {
                self.i += hex.len();
                if is_ws(self.at(self.i)) {
                    self.i += 1;
                }
                let cp = u32::from_str_radix(&hex, 16).unwrap_or(0);
                if cp == 0 {
                    return '\u{fffd}';
                }
                return char::from_u32(cp).unwrap_or('\u{fffd}');
            }
            match self.at(self.i) {
                None => '\u{fffd}',
                Some(c) => {
                    self.i += 1;
                    c
                }
            }
        }
        fn name(&mut self) -> (String, bool) {
            let (mut v, mut esc) = (String::new(), false);
            loop {
                if is_name(self.at(self.i)) {
                    if let Some(c) = self.at(self.i) {
                        v.push(c);
                    }
                    self.i += 1;
                } else if self.valid_escape(self.i) {
                    v.push(self.escape());
                    esc = true;
                } else {
                    return (v, esc);
                }
            }
        }
        fn remnants(&mut self) {
            while self.i < self.s.len() {
                if self.at(self.i) == Some(')') {
                    self.i += 1;
                    return;
                }
                if self.valid_escape(self.i) {
                    self.escape();
                } else {
                    self.i += 1;
                }
            }
        }
        /// `/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?/` over `s.slice(i, i + 64)`.
        fn number_len(&self) -> usize {
            let end = (self.i + 64).min(self.s.len());
            let at = |j: usize| if j < end { self.at(j) } else { None };
            let digits = |mut j: usize| {
                while is_digit(at(j)) {
                    j += 1;
                }
                j
            };
            let mut j = self.i;
            if matches!(at(j), Some('+' | '-')) {
                j += 1;
            }
            let whole = digits(j);
            if whole > j {
                j = whole;
                if at(j) == Some('.') && is_digit(at(j + 1)) {
                    j = digits(j + 1);
                }
            } else if at(j) == Some('.') && is_digit(at(j + 1)) {
                j = digits(j + 1);
            } else {
                return 0;
            }
            if matches!(at(j), Some('e' | 'E')) {
                let mut k = j + 1;
                if matches!(at(k), Some('+' | '-')) {
                    k += 1;
                }
                if is_digit(at(k)) {
                    j = digits(k);
                }
            }
            j - self.i
        }
        fn starts_with(&self, j: usize, text: &str) -> bool {
            text.chars()
                .enumerate()
                .all(|(n, c)| self.at(j + n) == Some(c))
        }
    }

    fn tokenize(input: &str, comments: Option<&mut bool>, budget: &RenderBudget) -> R<Vec<Tok>> {
        let mut s: Vec<char> = Vec::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            budget.check_css()?;
            match c {
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    s.push('\n');
                }
                '\u{c}' => s.push('\n'),
                '\0' => s.push('\u{fffd}'),
                c => s.push(c),
            }
        }
        let mut lx = Lexer {
            s,
            i: 0,
            out: Vec::new(),
        };
        let mut found_comment = false;
        while lx.i < lx.s.len() {
            budget.check_css()?;
            let Some(c) = lx.at(lx.i) else { break };
            let start = lx.i;
            if c == '/' && lx.at(lx.i + 1) == Some('*') {
                let mut j = lx.i + 2;
                let mut end = None;
                while j + 1 < lx.s.len() {
                    if lx.at(j) == Some('*') && lx.at(j + 1) == Some('/') {
                        end = Some(j);
                        break;
                    }
                    j += 1;
                }
                lx.i = match end {
                    Some(e) => e + 2,
                    None => lx.s.len(),
                };
                found_comment = true;
                continue;
            }
            if is_ws(Some(c)) {
                while is_ws(lx.at(lx.i)) {
                    lx.i += 1;
                }
                lx.push(K::Ws, start, String::new())?;
                continue;
            }
            if c == '"' || c == '\'' {
                lx.i += 1;
                let (mut v, mut bad, mut esc) = (String::new(), false, false);
                while let Some(d) = lx.at(lx.i) {
                    if d == c {
                        lx.i += 1;
                        break;
                    }
                    if d == '\n' {
                        bad = true;
                        break;
                    }
                    if d == '\\' {
                        match lx.at(lx.i + 1) {
                            None => {
                                lx.i += 1;
                                continue;
                            }
                            Some('\n') => {
                                lx.i += 2;
                                continue;
                            }
                            Some(_) => {
                                v.push(lx.escape());
                                esc = true;
                                continue;
                            }
                        }
                    }
                    v.push(d);
                    lx.i += 1;
                }
                let t = lx.push(if bad { K::Bad } else { K::Str }, start, v)?;
                t.escaped = esc;
                continue;
            }
            if c == '#' {
                if is_name(lx.at(lx.i + 1)) || lx.valid_escape(lx.i + 1) {
                    lx.i += 1;
                    let id = lx.starts_ident(lx.i);
                    let (v, esc) = lx.name();
                    let t = lx.push(K::Hash, start, v)?;
                    t.escaped = esc;
                    t.id = id;
                } else {
                    lx.i += 1;
                    lx.push(K::Delim, start, "#".to_owned())?;
                }
                continue;
            }
            let punct = match c {
                '(' => Some(K::LParen),
                ')' => Some(K::RParen),
                ',' => Some(K::Comma),
                ':' => Some(K::Colon),
                ';' => Some(K::Semi),
                '[' => Some(K::LBrack),
                ']' => Some(K::RBrack),
                '{' => Some(K::LBrace),
                '}' => Some(K::RBrace),
                _ => None,
            };
            if let Some(kind) = punct {
                lx.i += 1;
                lx.push(kind, start, String::new())?;
                continue;
            }
            if lx.starts_number(lx.i) {
                let len = lx.number_len();
                let text: String =
                    lx.s.get(lx.i..lx.i + len)
                        .unwrap_or_default()
                        .iter()
                        .collect();
                lx.i += len;
                let num = text.parse::<f64>().unwrap_or(0.0);
                if lx.starts_ident(lx.i) {
                    let (unit, esc) = lx.name();
                    let t = lx.push(K::Dimension, start, text)?;
                    t.num = num;
                    t.unit = unit.to_lowercase();
                    t.escaped = esc;
                } else if lx.at(lx.i) == Some('%') {
                    lx.i += 1;
                    lx.push(K::Percentage, start, text)?.num = num;
                } else {
                    lx.push(K::Number, start, text)?.num = num;
                }
                continue;
            }
            if c == '-' && lx.starts_with(lx.i, "-->") {
                lx.i += 3;
                lx.push(K::Cdc, start, String::new())?;
                continue;
            }
            if lx.starts_ident(lx.i) {
                let (v, esc) = lx.name();
                if lx.at(lx.i) != Some('(') {
                    lx.push(K::Ident, start, v)?.escaped = esc;
                    continue;
                }
                lx.i += 1;
                let lowered = v.to_lowercase();
                if lowered != "url" {
                    lx.push(K::Function, start, lowered)?.escaped = esc;
                    continue;
                }
                let mut j = lx.i;
                while is_ws(lx.at(j)) {
                    j += 1;
                }
                if matches!(lx.at(j), Some('"' | '\'')) {
                    lx.push(K::Function, start, "url".to_owned())?.escaped = esc;
                    continue;
                }
                lx.i = j;
                let (mut v, mut bad) = (String::new(), false);
                while let Some(d) = lx.at(lx.i) {
                    if d == ')' {
                        lx.i += 1;
                        break;
                    }
                    if is_ws(Some(d)) {
                        while is_ws(lx.at(lx.i)) {
                            lx.i += 1;
                        }
                        if lx.at(lx.i) == Some(')') {
                            lx.i += 1;
                            break;
                        }
                        if lx.at(lx.i).is_none() {
                            break;
                        }
                        bad = true;
                        lx.remnants();
                        break;
                    }
                    if d == '"'
                        || d == '\''
                        || d == '('
                        || ((d as u32) < 0x20 && d != '\t')
                        || d == '\u{7f}'
                    {
                        bad = true;
                        lx.remnants();
                        break;
                    }
                    if d == '\\' {
                        if lx.valid_escape(lx.i) {
                            v.push(lx.escape());
                            continue;
                        }
                        bad = true;
                        lx.remnants();
                        break;
                    }
                    v.push(d);
                    lx.i += 1;
                }
                lx.push(if bad { K::Bad } else { K::Url }, start, v)?;
                continue;
            }
            if c == '<' && lx.starts_with(lx.i, "<!--") {
                lx.i += 4;
                lx.push(K::Cdo, start, String::new())?;
                continue;
            }
            if c == '@' && lx.starts_ident(lx.i + 1) {
                lx.i += 1;
                let (v, esc) = lx.name();
                lx.push(K::At, start, v)?.escaped = esc;
                continue;
            }
            lx.i += 1;
            lx.push(K::Delim, start, c.to_string())?;
        }
        if found_comment && let Some(flag) = comments {
            *flag = true;
        }
        Ok(lx.out)
    }

    /// Component values: blocks and functions nested, depth-bounded. Unclosed blocks end at the end of input.
    fn components(tokens: Vec<Tok>, budget: &RenderBudget) -> R<Vec<N>> {
        fn list(
            it: &mut std::vec::IntoIter<Tok>,
            end: Option<K>,
            depth: usize,
            budget: &RenderBudget,
        ) -> R<Vec<N>> {
            if depth > MAX_DEPTH {
                return Err(CssErr::Limit);
            }
            let mut items = Vec::new();
            while let Some(t) = it.next() {
                budget.check_css()?;
                if end == Some(t.kind) {
                    return Ok(items);
                }
                match t.kind {
                    K::LBrace => items.push(N::Block {
                        open: K::LBrace,
                        items: list(it, Some(K::RBrace), depth + 1, budget)?,
                    }),
                    K::LBrack => items.push(N::Block {
                        open: K::LBrack,
                        items: list(it, Some(K::RBrack), depth + 1, budget)?,
                    }),
                    K::LParen => items.push(N::Block {
                        open: K::LParen,
                        items: list(it, Some(K::RParen), depth + 1, budget)?,
                    }),
                    K::Function => items.push(N::Fn {
                        name: t.value,
                        items: list(it, Some(K::RParen), depth + 1, budget)?,
                    }),
                    _ => items.push(N::T(t)),
                }
            }
            Ok(items)
        }
        let mut it = tokens.into_iter();
        list(&mut it, None, 0, budget)
    }

    // ----- Rules and declarations -----

    #[derive(Clone, Debug)]
    enum Rule {
        Style {
            prelude: Vec<N>,
            block: Vec<N>,
        },
        At {
            name: String,
            prelude: Vec<N>,
            block: Option<Vec<N>>,
        },
    }

    #[derive(Clone, Debug)]
    struct Decl {
        name: String,
        value: Vec<N>,
        important: bool,
        bang: String,
        spaced: bool,
        escaped: bool,
    }

    struct Contents {
        decls: Vec<Decl>,
        rules: Vec<Rule>,
        malformed: bool,
    }

    fn at_rule(nodes: &[N], at: usize, name: &str) -> (Rule, usize) {
        let mut prelude = Vec::new();
        let mut block = None;
        let mut i = at + 1;
        while let Some(m) = nodes.get(i) {
            if m.k() == K::Semi {
                i += 1;
                break;
            }
            if let Some(items) = m.open_block(K::LBrace) {
                block = Some(items.to_vec());
                i += 1;
                break;
            }
            prelude.push(m.clone());
            i += 1;
        }
        (
            Rule::At {
                name: name.to_lowercase(),
                prelude,
                block,
            },
            i,
        )
    }

    /// A list of rules. A qualified rule without a block (end of input) is dropped.
    fn rules(nodes: &[N], top: bool, budget: &RenderBudget) -> R<Vec<Rule>> {
        let mut out = Vec::new();
        let mut prelude: Vec<N> = Vec::new();
        let mut i = 0;
        while let Some(n) = nodes.get(i) {
            budget.check_css()?;
            let kind = n.k();
            if prelude.is_empty() && (kind == K::Ws || (top && (kind == K::Cdo || kind == K::Cdc)))
            {
                i += 1;
                continue;
            }
            if prelude.is_empty()
                && let Some(name) = n.val(K::At)
            {
                let (rule, next) = at_rule(nodes, i, name);
                out.push(rule);
                i = next;
                continue;
            }
            if let Some(items) = n.open_block(K::LBrace) {
                out.push(Rule::Style {
                    prelude: std::mem::take(&mut prelude),
                    block: items.to_vec(),
                });
            } else {
                prelude.push(n.clone());
            }
            i += 1;
        }
        Ok(out)
    }

    fn kind_at(part: &[N], i: usize) -> Option<K> {
        part.get(i).map(N::k)
    }

    fn declaration(part: &[N]) -> Option<Decl> {
        let mut i = 0;
        while kind_at(part, i) == Some(K::Ws) {
            i += 1;
        }
        let head = part.get(i)?.tok().filter(|t| t.kind == K::Ident)?;
        i += 1;
        while kind_at(part, i) == Some(K::Ws) {
            i += 1;
        }
        if kind_at(part, i) != Some(K::Colon) {
            return None;
        }
        let value = part.get(i + 1..).unwrap_or_default();
        let (mut end, mut start) = (value.len(), 0);
        let (mut important, mut bang, mut spaced) = (false, String::new(), true);
        while end > 0 && kind_at(value, end - 1) == Some(K::Ws) {
            end -= 1;
        }
        if end > 0
            && let Some(last) = value.get(end - 1).and_then(|n| n.val(K::Ident))
            && last.to_lowercase() == "important"
            && end >= 2
        {
            // `j` is one past the candidate `!`, so it never goes below zero.
            let mut j = end - 1;
            while j > 0 && kind_at(value, j - 1) == Some(K::Ws) {
                j -= 1;
            }
            if j > 0 && value.get(j - 1).is_some_and(|b| b.is_delim("!")) {
                let b = j - 1;
                important = true;
                bang = last.to_owned();
                spaced = b > 0 && kind_at(value, b - 1) == Some(K::Ws);
                end = b;
                while end > 0 && kind_at(value, end - 1) == Some(K::Ws) {
                    end -= 1;
                }
            }
        }
        while start < end && kind_at(value, start) == Some(K::Ws) {
            start += 1;
        }
        let name = if head.value.starts_with("--") {
            head.value.clone()
        } else {
            head.value.to_lowercase()
        };
        Some(Decl {
            name,
            value: value.get(start..end).unwrap_or_default().to_vec(),
            important,
            bang,
            spaced,
            escaped: head.escaped,
        })
    }

    /// A style block: declarations, plus nested rules (CSS Nesting) and at-rules.
    fn contents(nodes: &[N], budget: &RenderBudget) -> R<Contents> {
        let (mut decls, mut nested, mut malformed) = (Vec::new(), Vec::new(), false);
        let mut i = 0;
        while let Some(n) = nodes.get(i) {
            budget.check_css()?;
            if matches!(n.k(), K::Ws | K::Semi) {
                i += 1;
                continue;
            }
            if let Some(name) = n.val(K::At) {
                let (rule, next) = at_rule(nodes, i, name);
                nested.push(rule);
                i = next;
                continue;
            }
            let custom = n.val(K::Ident).is_some_and(|v| v.starts_with("--"));
            let mut part: Vec<N> = Vec::new();
            let mut block: Option<&[N]> = None;
            while let Some(m) = nodes.get(i) {
                if m.k() == K::Semi {
                    i += 1;
                    break;
                }
                if !custom && let Some(items) = m.open_block(K::LBrace) {
                    block = Some(items);
                    i += 1;
                    break;
                }
                part.push(m.clone());
                i += 1;
            }
            if let Some(items) = block {
                nested.push(Rule::Style {
                    prelude: part,
                    block: items.to_vec(),
                });
                continue;
            }
            match declaration(&part) {
                Some(d) => decls.push(d),
                None => malformed = true,
            }
        }
        Ok(Contents {
            decls,
            rules: nested,
            malformed,
        })
    }

    fn split_comma(nodes: &[N]) -> Vec<Vec<N>> {
        let mut parts: Vec<Vec<N>> = vec![Vec::new()];
        for n in nodes {
            if n.k() == K::Comma {
                parts.push(Vec::new());
            } else if let Some(last) = parts.last_mut() {
                last.push(n.clone());
            }
        }
        parts
    }
    fn solid(nodes: &[N]) -> Vec<&N> {
        nodes.iter().filter(|n| n.k() != K::Ws).collect()
    }
    fn solid_owned(nodes: &[N]) -> Vec<N> {
        nodes.iter().filter(|n| n.k() != K::Ws).cloned().collect()
    }
    fn lower(n: Option<&N>) -> String {
        n.and_then(|n| n.val(K::Ident))
            .map(str::to_lowercase)
            .unwrap_or_default()
    }

    // ----- Serialization -----

    fn hex_escape(c: u32) -> String {
        format!("\\{c:x} ")
    }
    /// CSSOM "serialize an identifier", escaping every non-name ASCII character as hex so no `<` or `\` survives.
    fn ident(s: &str) -> String {
        let chars: Vec<char> = s.chars().collect();
        let mut out = String::with_capacity(s.len());
        for (i, &ch) in chars.iter().enumerate() {
            let c = ch as u32;
            if c == 0 {
                out.push('\u{fffd}');
            } else if c <= 0x1f
                || c == 0x7f
                || (i == 0 && ch.is_ascii_digit())
                || (i == 1 && ch.is_ascii_digit() && chars.first() == Some(&'-'))
                || (ch == '-' && i == 0 && chars.len() == 1)
            {
                out.push_str(&hex_escape(c));
            } else if c >= 0x80 || ch == '-' || ch == '_' || ch.is_ascii_alphanumeric() {
                out.push(ch);
            } else {
                out.push_str(&hex_escape(c));
            }
        }
        out
    }
    fn name_text(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            if is_name(Some(ch)) {
                out.push(ch);
            } else {
                out.push_str(&hex_escape(ch as u32));
            }
        }
        out
    }
    fn string(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            let c = ch as u32;
            if c == 0 {
                out.push('\u{fffd}');
            } else if c <= 0x1f || c == 0x7f || matches!(ch, '"' | '\\' | '<' | '>' | '&' | '\'') {
                out.push_str(&hex_escape(c));
            } else {
                out.push(ch);
            }
        }
        out.push('"');
        out
    }
    fn unit_text(u: &str) -> String {
        let mut chars = u.chars();
        match chars.next() {
            Some(first @ ('e' | 'E')) => hex_escape(first as u32) + &name_text(chars.as_str()),
            _ => ident(u),
        }
    }
    fn number(n: &Tok) -> String {
        match n.kind {
            K::Percentage => format!("{}%", n.value),
            K::Dimension => format!("{}{}", n.value, unit_text(&n.unit)),
            _ => n.value.clone(),
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Piece {
        Word,
        Fn,
        Paren,
        Minus,
        Slash,
        Star,
        Other,
        None,
    }

    /// Joins serialized tokens, adding a space wherever two neighbours would otherwise re-tokenize as one.
    struct Out {
        text: String,
        last: Piece,
        space: bool,
    }

    impl Out {
        fn new() -> Self {
            Self {
                text: String::new(),
                last: Piece::None,
                space: false,
            }
        }
        fn ws(&mut self) {
            if self.last != Piece::None {
                self.space = true;
            }
        }
        fn push(&mut self, t: &str, kind: Piece) {
            let (a, b) = (self.last, kind);
            if self.space
                || (a == Piece::Word
                    && matches!(b, Piece::Word | Piece::Fn | Piece::Paren | Piece::Minus))
                || (a == Piece::Minus && matches!(b, Piece::Word | Piece::Fn | Piece::Minus))
                || (a == Piece::Slash && b == Piece::Star)
                || (a == Piece::Star && b == Piece::Slash)
            {
                self.text.push(' ');
            }
            self.space = false;
            self.text.push_str(t);
            self.last = kind;
        }
    }

    /// Preludes (media, supports, nth arguments): plain tokens and parentheses only.
    fn raw_text(nodes: &[N], delims: &str) -> Option<String> {
        let mut out = Out::new();
        for n in nodes {
            match n {
                N::T(t) => match t.kind {
                    K::Ws => out.ws(),
                    K::Ident => out.push(&ident(&t.value), Piece::Word),
                    K::Number | K::Percentage | K::Dimension => out.push(&number(t), Piece::Word),
                    K::Str => out.push(&string(&t.value), Piece::Other),
                    K::Colon => out.push(":", Piece::Other),
                    K::Comma => out.push(",", Piece::Other),
                    K::Delim => {
                        if !delims.contains(t.value.as_str()) {
                            return None;
                        }
                        let piece = match t.value.as_str() {
                            "-" | "+" => Piece::Minus,
                            "/" => Piece::Slash,
                            _ => Piece::Other,
                        };
                        out.push(&t.value, piece);
                    }
                    _ => return None,
                },
                N::Block { open, items } => {
                    if *open != K::LParen {
                        return None;
                    }
                    let t = raw_text(items, delims)?;
                    out.push(&format!("({t})"), Piece::Paren);
                }
                N::Fn { .. } => return None,
            }
        }
        Some(out.text)
    }
    // ----- Clients -----

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fam {
        Gmail,
        Apple,
        Outlook,
        Yahoo,
        Samsung,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Dark {
        None,
        Chromium,
        Invert,
        Outlook,
        Apple,
        Yahoo,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Nesting {
        Keep,
        Flatten,
        Drop,
    }

    #[derive(Clone, Debug)]
    struct Scope {
        ctx: Ctx,
        client: usize,
        fam: Fam,
        ganga: bool,
        webmail: bool,
        prefix: &'static str,
        wrapper: String,
        dark: Dark,
        nesting: Nesting,
        inline: bool,
        desktop: bool,
    }

    fn family_of(client: usize) -> Fam {
        let name = super::client_name(client);
        if name.starts_with("gmail-") {
            Fam::Gmail
        } else if name.starts_with("apple-") {
            Fam::Apple
        } else if name.starts_with("outlook-") {
            Fam::Outlook
        } else if name == "samsung-email" {
            Fam::Samsung
        } else {
            Fam::Yahoo
        }
    }
    fn is_desktop(client: usize) -> bool {
        matches!(
            super::client_name(client),
            "gmail-web"
                | "apple-mail-macos"
                | "outlook-web"
                | "outlook-new-windows"
                | "outlook-mac"
                | "outlook-classic-windows"
                | "yahoo-web"
                | "aol-web"
        )
    }
    /// caniemail has no new-Outlook-for-Windows column; it runs the Outlook.com renderer.
    fn status(client: usize, key: &str) -> Sup {
        let client = if client == super::OUTLOOK_NEW_WINDOWS {
            super::OUTLOOK_WEB
        } else {
            client
        };
        support(key, client)
    }
    fn no(s: &Scope, key: &str) -> bool {
        status(s.client, key) == Sup::No
    }

    /// The prefix a client adds to every class and id, in the HTML and in its CSS. Empty when it keeps names.
    pub(super) fn name_prefix(client: usize) -> &'static str {
        match family_of(client) {
            Fam::Gmail => "m_4142466614215349360",
            Fam::Outlook => "x_",
            Fam::Yahoo => "yiv2642609066",
            Fam::Apple | Fam::Samsung => "",
        }
    }
    /// The class on the element every rule is scoped under: the webmail container, or `<html>` for native clients.
    pub(super) fn wrapper_class(client: usize) -> String {
        match family_of(client) {
            Fam::Gmail => "msg4142466614215349360".to_owned(),
            Fam::Outlook => "rps_ca92".to_owned(),
            Fam::Yahoo => "yiv2642609066".to_owned(),
            Fam::Apple | Fam::Samsung => format!("bane-{}", super::client_name(client)),
        }
    }

    fn dark_mode(ctx: &Ctx) -> Dark {
        if !ctx.dark {
            return Dark::None;
        }
        match super::client_name(ctx.client) {
            "gmail-web" => Dark::None,
            "gmail-ios" | "gmail-ios-non-google" => {
                if ctx.light_only {
                    Dark::None
                } else {
                    Dark::Invert
                }
            }
            "gmail-android" | "gmail-android-non-google" => {
                if ctx.light_only {
                    Dark::None
                } else {
                    Dark::Chromium
                }
            }
            "samsung-email" => Dark::Chromium,
            "apple-mail-macos" | "apple-mail-ios" => {
                if ctx.apple_color_scheme && !ctx.light_only {
                    Dark::Apple
                } else {
                    Dark::None
                }
            }
            "outlook-classic-windows" => Dark::Invert,
            "yahoo-web" | "aol-web" => Dark::Yahoo,
            _ => Dark::Outlook,
        }
    }

    fn scope(ctx: &Ctx, inline: bool) -> Scope {
        let client = ctx.client;
        let fam = family_of(client);
        let nesting = if fam == Fam::Yahoo {
            Nesting::Flatten
        } else if (fam == Fam::Apple || fam == Fam::Samsung)
            && status(client, "css-nesting") != Sup::No
        {
            Nesting::Keep
        } else {
            Nesting::Drop
        };
        Scope {
            ctx: *ctx,
            client,
            fam,
            ganga: super::client_name(client).ends_with("-non-google"),
            webmail: matches!(fam, Fam::Gmail | Fam::Outlook | Fam::Yahoo),
            prefix: name_prefix(client),
            wrapper: wrapper_class(client),
            dark: dark_mode(ctx),
            nesting,
            inline,
            desktop: is_desktop(client),
        }
    }

    /// Whether `prefers-color-scheme: dark` and `light-dark()` resolve dark.
    fn prefers_dark(s: &Scope) -> bool {
        if s.fam == Fam::Apple {
            s.dark == Dark::Apple
        } else {
            (s.fam == Fam::Outlook || s.fam == Fam::Samsung) && s.ctx.dark
        }
    }

    // ----- Colors -----

    type Rgba = [f64; 4];
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Role {
        Background,
        Text,
        Border,
        Other,
    }

    const NAMED_TEXT: &str = "aliceblue f0f8ff antiquewhite faebd7 aqua 00ffff aquamarine 7fffd4 azure f0ffff beige f5f5dc bisque ffe4c4 black 000000 \
blanchedalmond ffebcd blue 0000ff blueviolet 8a2be2 brown a52a2a burlywood deb887 cadetblue 5f9ea0 chartreuse 7fff00 chocolate d2691e coral ff7f50 \
cornflowerblue 6495ed cornsilk fff8dc crimson dc143c cyan 00ffff darkblue 00008b darkcyan 008b8b darkgoldenrod b8860b darkgray a9a9a9 darkgreen 006400 \
darkgrey a9a9a9 darkkhaki bdb76b darkmagenta 8b008b darkolivegreen 556b2f darkorange ff8c00 darkorchid 9932cc darkred 8b0000 darksalmon e9967a \
darkseagreen 8fbc8f darkslateblue 483d8b darkslategray 2f4f4f darkslategrey 2f4f4f darkturquoise 00ced1 darkviolet 9400d3 deeppink ff1493 \
deepskyblue 00bfff dimgray 696969 dimgrey 696969 dodgerblue 1e90ff firebrick b22222 floralwhite fffaf0 forestgreen 228b22 fuchsia ff00ff \
gainsboro dcdcdc ghostwhite f8f8ff gold ffd700 goldenrod daa520 gray 808080 green 008000 greenyellow adff2f grey 808080 honeydew f0fff0 \
hotpink ff69b4 indianred cd5c5c indigo 4b0082 ivory fffff0 khaki f0e68c lavender e6e6fa lavenderblush fff0f5 lawngreen 7cfc00 lemonchiffon fffacd \
lightblue add8e6 lightcoral f08080 lightcyan e0ffff lightgoldenrodyellow fafad2 lightgray d3d3d3 lightgreen 90ee90 lightgrey d3d3d3 lightpink ffb6c1 \
lightsalmon ffa07a lightseagreen 20b2aa lightskyblue 87cefa lightslategray 778899 lightslategrey 778899 lightsteelblue b0c4de lightyellow ffffe0 \
lime 00ff00 limegreen 32cd32 linen faf0e6 magenta ff00ff maroon 800000 mediumaquamarine 66cdaa mediumblue 0000cd mediumorchid ba55d3 \
mediumpurple 9370db mediumseagreen 3cb371 mediumslateblue 7b68ee mediumspringgreen 00fa9a mediumturquoise 48d1cc mediumvioletred c71585 \
midnightblue 191970 mintcream f5fffa mistyrose ffe4e1 moccasin ffe4b5 navajowhite ffdead navy 000080 oldlace fdf5e6 olive 808000 olivedrab 6b8e23 \
orange ffa500 orangered ff4500 orchid da70d6 palegoldenrod eee8aa palegreen 98fb98 paleturquoise afeeee palevioletred db7093 papayawhip ffefd5 \
peachpuff ffdab9 peru cd853f pink ffc0cb plum dda0dd powderblue b0e0e6 purple 800080 rebeccapurple 663399 red ff0000 rosybrown bc8f8f \
royalblue 4169e1 saddlebrown 8b4513 salmon fa8072 sandybrown f4a460 seagreen 2e8b57 seashell fff5ee sienna a0522d silver c0c0c0 skyblue 87ceeb \
slateblue 6a5acd slategray 708090 slategrey 708090 snow fffafa springgreen 00ff7f steelblue 4682b4 tan d2b48c teal 008080 thistle d8bfd8 \
tomato ff6347 turquoise 40e0d0 violet ee82ee wheat f5deb3 white ffffff whitesmoke f5f5f5 yellow ffff00 yellowgreen 9acd32";

    static NAMED: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
        let words: Vec<&'static str> = NAMED_TEXT.split(' ').collect();
        words
            .chunks(2)
            .filter_map(|pair| Some((*pair.first()?, *pair.get(1)?)))
            .collect()
    });

    fn is_color_fn(name: &str) -> bool {
        matches!(name, "rgb" | "rgba" | "hsl" | "hsla")
    }
    /// `Math.min(hi, Math.max(lo, v))`, which keeps NaN.
    fn clamp(v: f64, lo: f64, hi: f64) -> f64 {
        if v.is_nan() { v } else { v.max(lo).min(hi) }
    }

    fn hex_color(h: &str) -> Option<Rgba> {
        if h.is_empty()
            || !h.bytes().all(|b| b.is_ascii_hexdigit())
            || !matches!(h.len(), 3 | 4 | 6 | 8)
        {
            return None;
        }
        let long: String = if h.len() <= 4 {
            h.chars().flat_map(|c| [c, c]).collect()
        } else {
            h.to_owned()
        };
        let at = |i: usize| -> Option<f64> {
            Some(f64::from(u8::from_str_radix(long.get(i..i + 2)?, 16).ok()?))
        };
        let alpha = if long.len() == 8 { at(6)? / 255.0 } else { 1.0 };
        Some([at(0)?, at(2)?, at(4)?, alpha])
    }

    fn is_space_syntax(name: &str, items: &[N]) -> bool {
        (name == "rgb" || name == "rgba")
            && !items.iter().any(|m| m.k() == K::Comma)
            && solid(items).len() > 1
    }

    fn fn_color(name: &str, items: &[N]) -> R<Option<Rgba>> {
        let t = solid(items);
        let parts: Vec<&N>;
        let mut alpha: Option<&N> = None;
        if t.iter().any(|m| m.k() == K::Comma) {
            if t.iter()
                .enumerate()
                .any(|(i, m)| (i % 2 == 1) != (m.k() == K::Comma))
            {
                return Ok(None);
            }
            let mut even: Vec<&N> = t.iter().step_by(2).copied().collect();
            if even.len() == 4 {
                alpha = even.pop();
            }
            parts = even;
        } else {
            let slash = t.iter().position(|m| m.is_delim("/"));
            match slash {
                Some(at) => {
                    if at + 2 != t.len() {
                        return Ok(None);
                    }
                    parts = t.get(..at).unwrap_or_default().to_vec();
                    alpha = t.get(at + 1).copied();
                }
                None => parts = t.clone(),
            }
        }
        let numeric = |p: &&N| matches!(p.k(), K::Number | K::Percentage | K::Dimension);
        if parts.len() != 3 || !parts.iter().all(numeric) {
            return Ok(None);
        }
        let (Some(p0), Some(p1), Some(p2)) = (
            parts.first().and_then(|n| n.tok()),
            parts.get(1).and_then(|n| n.tok()),
            parts.get(2).and_then(|n| n.tok()),
        ) else {
            return Ok(None);
        };
        let mut a = 1.0;
        if let Some(alpha) = alpha {
            match alpha.tok() {
                Some(t) if t.kind == K::Number => a = t.num,
                Some(t) if t.kind == K::Percentage => a = t.num / 100.0,
                _ => return Ok(None),
            }
        }
        a = clamp(a, 0.0, 1.0);
        if name.starts_with("rgb") {
            let ch = |p: &Tok| match p.kind {
                K::Number => p.num,
                K::Percentage => p.num * 2.55,
                _ => f64::NAN,
            };
            let rgb = [ch(p0), ch(p1), ch(p2)].map(|v| clamp(v, 0.0, 255.0));
            if rgb.iter().any(|v| v.is_nan()) {
                return Ok(None);
            }
            return Ok(Some([rgb[0], rgb[1], rgb[2], a]));
        }
        let turns = |unit: &str| match unit {
            "deg" => Some(1.0 / 360.0),
            "grad" => Some(1.0 / 400.0),
            "rad" => Some(1.0 / (2.0 * std::f64::consts::PI)),
            "turn" => Some(1.0),
            _ => None,
        };
        let h = match p0.kind {
            K::Number => p0.num / 360.0,
            K::Dimension => turns(&p0.unit).map_or(f64::NAN, |turn| p0.num * turn),
            _ => f64::NAN,
        };
        let pct = |p: &Tok| {
            if matches!(p.kind, K::Percentage | K::Number) {
                clamp(p.num, 0.0, 100.0) / 100.0
            } else {
                f64::NAN
            }
        };
        let hue = ((h % 1.0) + 1.0) % 1.0;
        // `fromHsl` indexes its sector table with `Math.floor(h * 6) % 6`: NaN there is a TypeError in the origin.
        if hue.is_nan() {
            return Err(CssErr::Crash);
        }
        let [r, g, b] = from_hsl(hue, pct(p1), pct(p2));
        if r.is_nan() || g.is_nan() || b.is_nan() {
            return Ok(None);
        }
        Ok(Some([r, g, b, a]))
    }

    fn parse_color(n: &N) -> R<Option<Rgba>> {
        Ok(match n {
            N::T(t) if t.kind == K::Ident => NAMED
                .get(t.value.to_lowercase().as_str())
                .and_then(|hex| hex_color(hex)),
            N::T(t) if t.kind == K::Hash => hex_color(&t.value),
            N::Fn { name, items } if is_color_fn(name) => fn_color(name, items)?,
            _ => None,
        })
    }

    fn hex2(v: f64) -> String {
        let rounded = js_round(clamp(v, 0.0, 255.0));
        if rounded.is_nan() {
            return "NaN".to_owned();
        }
        // Clamped to 0..=255 above, so the cast is exact.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let byte = rounded as u8;
        format!("{byte:02x}")
    }
    fn js_int(v: f64) -> String {
        let rounded = js_round(v);
        if rounded.is_nan() {
            return "NaN".to_owned();
        }
        if rounded == 0.0 {
            return "0".to_owned();
        }
        format!("{rounded}")
    }
    /// `+a.toFixed(3)` for `0 <= a < 1`: exact decimal rounding with ties away from zero (ties are odd sixteenths).
    fn alpha_text(a: f64) -> String {
        let sixteenths = a * 16.0;
        let rounded: f64 = if sixteenths.fract() == 0.0 && sixteenths % 2.0 == 1.0 {
            (a * 1000.0 + 0.5).floor() / 1000.0
        } else {
            format!("{a:.3}").parse().unwrap_or(a)
        };
        if rounded == 0.0 {
            "0".to_owned()
        } else {
            format!("{rounded}")
        }
    }
    fn format_color([r, g, b, a]: Rgba) -> String {
        if a >= 1.0 {
            format!("#{}{}{}", hex2(r), hex2(g), hex2(b))
        } else {
            format!(
                "rgba({},{},{},{})",
                js_int(r),
                js_int(g),
                js_int(b),
                alpha_text(a)
            )
        }
    }

    fn to_hsl(r: f64, g: f64, b: f64) -> [f64; 3] {
        let (r, g, b) = (r / 255.0, g / 255.0, b / 255.0);
        let (max, min) = (r.max(g).max(b), r.min(g).min(b));
        let (l, d) = ((max + min) / 2.0, max - min);
        if d == 0.0 {
            return [0.0, 0.0, l];
        }
        let s = d / (1.0 - (2.0 * l - 1.0).abs());
        let h = if max == r {
            ((g - b) / d + 6.0) % 6.0
        } else if max == g {
            (b - r) / d + 2.0
        } else {
            (r - g) / d + 4.0
        };
        [h / 6.0, s, l]
    }
    /// `h` is finite and in `0..1` (callers reject NaN first).
    fn from_hsl(h: f64, s: f64, l: f64) -> [f64; 3] {
        let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
        let x = c * (1.0 - (((h * 6.0) % 2.0) - 1.0).abs());
        let m = l - c / 2.0;
        let k = (h * 6.0).floor() % 6.0;
        let (r, g, b) = if k < 1.0 {
            (c, x, 0.0)
        } else if k < 2.0 {
            (x, c, 0.0)
        } else if k < 3.0 {
            (0.0, c, x)
        } else if k < 4.0 {
            (0.0, x, c)
        } else if k < 5.0 {
            (x, 0.0, c)
        } else {
            (c, 0.0, x)
        };
        [(r + m) * 255.0, (g + m) * 255.0, (b + m) * 255.0]
    }

    fn linear(c: f64) -> f64 {
        let c = c / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    fn gamma(c: f64) -> f64 {
        let c = clamp(c, 0.0, 1.0);
        255.0
            * if c <= 0.003_130_8 {
                12.92 * c
            } else {
                1.055 * c.powf(1.0 / 2.4) - 0.055
            }
    }
    const KAPPA: f64 = 24389.0 / 27.0;
    const EPSILON: f64 = 216.0 / 24389.0;
    const WHITE: [f64; 3] = [0.95047, 1.0, 1.08883];
    fn to_lab(c: [f64; 3]) -> [f64; 3] {
        let (r, g, b) = (linear(c[0]), linear(c[1]), linear(c[2]));
        let xyz = [
            0.412_456_4 * r + 0.357_576_1 * g + 0.180_437_5 * b,
            0.212_672_9 * r + 0.715_152_2 * g + 0.072_175 * b,
            0.019_333_9 * r + 0.119_192 * g + 0.950_304_1 * b,
        ];
        let f = |v: f64, white: f64| {
            let t = v / white;
            if t > EPSILON {
                t.cbrt()
            } else {
                (KAPPA * t + 16.0) / 116.0
            }
        };
        let (fx, fy, fz) = (
            f(xyz[0], WHITE[0]),
            f(xyz[1], WHITE[1]),
            f(xyz[2], WHITE[2]),
        );
        [116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)]
    }
    fn from_lab(l: f64, a: f64, b: f64) -> [f64; 3] {
        let fy = (l + 16.0) / 116.0;
        let (fx, fz) = (fy + a / 500.0, fy - b / 200.0);
        let inv = |t: f64| {
            let cube = t.powi(3);
            if cube > EPSILON {
                cube
            } else {
                (116.0 * t - 16.0) / KAPPA
            }
        };
        let x = WHITE[0] * inv(fx);
        let y = if l > KAPPA * EPSILON {
            fy.powi(3)
        } else {
            l / KAPPA
        };
        let z = WHITE[2] * inv(fz);
        [
            gamma(3.240_454_2 * x - 1.537_138_5 * y - 0.498_531_4 * z),
            gamma(-0.969_266 * x + 1.876_010_8 * y + 0.041_556 * z),
            gamma(0.055_643_4 * x - 0.204_025_9 * y + 1.057_225_2 * z),
        ]
    }
    fn rgb(c: Rgba) -> [f64; 3] {
        [c[0], c[1], c[2]]
    }
    fn luminance(c: [f64; 3]) -> f64 {
        0.2126 * linear(c[0]) + 0.7152 * linear(c[1]) + 0.0722 * linear(c[2])
    }
    fn contrast(a: [f64; 3], b: [f64; 3]) -> f64 {
        let (x, y) = (luminance(a), luminance(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Chromium auto dark mode: LAB lightness inversion `min(110 - L, 100)`, dark grays between 18 and 32 snapped to 18.
    fn invert(c: Rgba) -> Rgba {
        let [l, a, b] = to_lab(rgb(c));
        let [r, g, bl] = from_lab((110.0 - l).min(100.0), a, b);
        let gray = (r - g).abs() < 0.5 && (r - bl).abs() < 0.5 && r < 32.0 && r > 18.0;
        if gray {
            [18.0, 18.0, 18.0, c[3]]
        } else {
            [r, g, bl, c[3]]
        }
    }
    fn brightness(c: Rgba) -> f64 {
        ((js_round(c[0]) * 299.0 + js_round(c[1]) * 587.0 + js_round(c[2]) * 114.0) / 1000.0)
            .trunc()
    }

    const OUTLOOK_BASE: [f64; 3] = [51.0, 51.0, 51.0];
    fn fix_contrast(color: Rgba, comparison: [f64; 3]) -> Rgba {
        let base_l = to_lab(OUTLOOK_BASE)[0];
        let [l, a, b] = to_lab(rgb(color));
        let comp_l = to_lab(comparison)[0];
        let (ceiling_dark, floor_light) = (50.0, 50.0 + base_l);
        let mid = (floor_light + ceiling_dark) / 2.0;
        let mut n = l * ((100.0 - base_l) / 100.0) + base_l;
        if comp_l > mid {
            n = n.min(2.0 * mid - n);
            n = ((n - base_l) * (ceiling_dark - base_l)) / (mid - base_l) + base_l;
        } else {
            n = n.max(2.0 * mid - n);
            n = 100.0 - ((100.0 - n) * (100.0 - floor_light)) / (100.0 - mid);
        }
        let [r, g, bl] = from_lab(n, a, b);
        [r, g, bl, color[3]]
    }
    static OUTLOOK_TEXT: LazyLock<[f64; 3]> =
        LazyLock::new(|| rgb(fix_contrast([0.0, 0.0, 0.0, 1.0], OUTLOOK_BASE)));

    fn transform(c: Rgba, role: Role, s: &Scope) -> Rgba {
        if c[3] == 0.0 {
            return c;
        }
        match s.dark {
            Dark::Invert => invert(c),
            Dark::Chromium => {
                let flip = if role == Role::Background {
                    brightness(c) > 205.0
                } else {
                    brightness(c) < 150.0
                };
                if flip { invert(c) } else { c }
            }
            Dark::Outlook => {
                let against = if role == Role::Background {
                    *OUTLOOK_TEXT
                } else {
                    OUTLOOK_BASE
                };
                if contrast(rgb(c), against) < 4.5 {
                    fix_contrast(c, against)
                } else {
                    c
                }
            }
            Dark::Apple => {
                let (r, g, b) = (js_round(c[0]), js_round(c[1]), js_round(c[2]));
                if role == Role::Background && r == 255.0 && g == 255.0 && b == 255.0 {
                    return if super::client_name(s.client) == "apple-mail-ios" {
                        [0.0, 0.0, 0.0, c[3]]
                    } else {
                        [30.0, 30.0, 30.0, c[3]]
                    };
                }
                if role == Role::Text && r == 0.0 && g == 0.0 && b == 0.0 {
                    return [255.0, 255.0, 255.0, c[3]];
                }
                c
            }
            Dark::Yahoo => {
                let [h, sat, l] = to_hsl(c[0], c[1], c[2]);
                if role == Role::Background && l > 0.7 {
                    let [r, g, b] = from_hsl(h, sat, l - 0.7);
                    return [r, g, b, c[3]];
                }
                if role == Role::Text && l < 0.3 {
                    let [r, g, b] = from_hsl(h, sat, l + 0.7);
                    return [r, g, b, c[3]];
                }
                c
            }
            Dark::None => c,
        }
    }

    fn role_of(name: &str) -> Option<Role> {
        match name {
            "background" | "background-color" | "bgcolor" => return Some(Role::Background),
            "color" | "-webkit-text-fill-color" => return Some(Role::Text),
            "border" | "outline" | "column-rule" | "border-color" | "outline-color"
            | "column-rule-color" => {
                return Some(Role::Border);
            }
            "text-decoration"
            | "text-decoration-color"
            | "text-emphasis-color"
            | "caret-color"
            | "accent-color"
            | "box-shadow"
            | "text-shadow"
            | "fill"
            | "stroke"
            | "-webkit-text-stroke-color" => return Some(Role::Other),
            _ => {}
        }
        let side = name.strip_prefix("border-")?;
        let side = side.strip_suffix("-color").unwrap_or(side);
        matches!(
            side,
            "top"
                | "right"
                | "bottom"
                | "left"
                | "inline"
                | "block"
                | "inline-start"
                | "inline-end"
                | "block-start"
                | "block-end"
        )
        .then_some(Role::Border)
    }
    fn applies(mode: Dark, role: Role) -> bool {
        match mode {
            Dark::Chromium | Dark::Invert => true,
            Dark::Outlook => role != Role::Other,
            _ => role == Role::Background || role == Role::Text,
        }
    }

    fn recolor(n: &N, s: &Scope, role: Role) -> R<Option<(String, Piece)>> {
        if s.dark == Dark::None || !applies(s.dark, role) {
            return Ok(None);
        }
        let Some(c) = parse_color(n)? else {
            return Ok(None);
        };
        let d = transform(c, role, s);
        let same = d
            .iter()
            .zip(c.iter())
            .enumerate()
            .all(|(i, (v, o))| (v - o).abs() < 0.5 / if i == 3 { 255.0 } else { 1.0 });
        if same {
            return Ok(None);
        }
        let t = format_color(d);
        let piece = if t.starts_with('#') {
            Piece::Word
        } else {
            Piece::Fn
        };
        Ok(Some((t, piece)))
    }

    /// A color for the given property (or `bgcolor`/`color` attribute) as the client shows it in the context's theme.
    pub(super) fn color(value: &str, property: &str, ctx: &Ctx) -> R<String> {
        let s = scope(ctx, true);
        let Some(role) = role_of(&property.to_lowercase()) else {
            return Ok(value.to_owned());
        };
        if s.dark == Dark::None || !applies(s.dark, role) || u16len(value) > 256 {
            return Ok(value.to_owned());
        }
        let v = js_trim(value);
        let legacy = if v.len() == 6 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
            format!("#{v}")
        } else {
            v.to_owned()
        };
        let unbounded = RenderBudget::unbounded();
        let nodes = match tokenize(&legacy, None, &unbounded)
            .and_then(|tokens| components(tokens, &unbounded))
        {
            Ok(nodes) => nodes,
            Err(CssErr::Limit) => return Ok(value.to_owned()),
            Err(other) => return Err(other),
        };
        let nodes = solid(&nodes);
        let c = match nodes.as_slice() {
            [only] => parse_color(only)?,
            _ => None,
        };
        Ok(match c {
            Some(c) => format_color(transform(c, role, &s)),
            None => value.to_owned(),
        })
    }
    // ----- caniemail keys -----

    static PROPERTY_KEYS: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
        const SIDES: [&str; 4] = ["top", "right", "bottom", "left"];
        let sides =
            |template: &str| -> String { SIDES.map(|side| template.replace('*', side)).join(" ") };
        let logical: Vec<String> = ["inline-start", "inline-end", "block-start", "block-end"]
            .iter()
            .flat_map(|e| {
                [
                    format!("border-{e}"),
                    format!("border-{e}-width"),
                    format!("border-{e}-style"),
                    format!("border-{e}-color"),
                ]
            })
            .collect();
        let border = format!(
            "border border-width border-style border-color {} {} {} {}",
            sides("border-*"),
            sides("border-*-width"),
            sides("border-*-style"),
            sides("border-*-color")
        );
        let margin = format!("margin {}", sides("margin-*"));
        let padding = format!("padding {}", sides("padding-*"));
        let logical = logical.join(" ");
        let groups: Vec<(&str, &str)> = vec![
            ("accent-color", "accent-color"),
            ("align-items", "align-items"),
            ("aspect-ratio", "aspect-ratio"),
            ("backdrop-filter", "backdrop-filter"),
            (
                "animation",
                "animation animation-name animation-duration animation-timing-function animation-delay animation-iteration-count animation-direction animation-fill-mode animation-play-state animation-composition",
            ),
            ("background-blend-mode", "background-blend-mode"),
            ("background-clip", "background-clip"),
            ("background-color", "background-color"),
            ("background-image", "background-image"),
            ("background-origin", "background-origin"),
            (
                "background-position",
                "background-position background-position-x background-position-y",
            ),
            ("background-repeat", "background-repeat"),
            ("background-size", "background-size"),
            ("background", "background"),
            ("block-inline-size", "block-size inline-size"),
            ("border-collapse", "border-collapse"),
            (
                "border-image",
                "border-image border-image-source border-image-slice border-image-width border-image-outset border-image-repeat",
            ),
            ("border-inline-block", "border-inline border-block"),
            ("border-inline-block-individual", logical.as_str()),
            (
                "border-inline-block-longhand",
                "border-inline-width border-inline-style border-inline-color border-block-width border-block-style border-block-color",
            ),
            (
                "border-radius-logical",
                "border-start-start-radius border-start-end-radius border-end-start-radius border-end-end-radius",
            ),
            (
                "border-radius",
                "border-radius border-top-left-radius border-top-right-radius border-bottom-left-radius border-bottom-right-radius",
            ),
            ("border-spacing", "border-spacing"),
            ("border", border.as_str()),
            ("box-shadow", "box-shadow"),
            ("box-sizing", "box-sizing"),
            ("caption-side", "caption-side"),
            ("clear", "clear"),
            ("clip-path", "clip-path"),
            ("color-scheme", "color-scheme"),
            ("column-count", "column-count"),
            (
                "column-layout-properties",
                "columns column-width column-rule column-rule-width column-rule-style column-rule-color column-span column-fill",
            ),
            ("cursor", "cursor"),
            ("direction", "direction"),
            ("display", "display"),
            ("empty-cells", "empty-cells"),
            ("filter", "filter"),
            ("flex-direction", "flex-direction"),
            ("flex-wrap", "flex-wrap"),
            ("float", "float"),
            ("font-kerning", "font-kerning"),
            ("font-size-adjust", "font-size-adjust"),
            ("font-size", "font-size"),
            ("font-stretch", "font-stretch font-width"),
            ("font-weight", "font-weight"),
            ("font", "font"),
            (
                "gap",
                "gap row-gap column-gap grid-gap grid-row-gap grid-column-gap",
            ),
            (
                "grid-template",
                "grid-template grid-template-areas grid-template-columns grid-template-rows",
            ),
            ("height", "height"),
            ("hyphenate-character", "hyphenate-character"),
            ("hyphenate-limit-chars", "hyphenate-limit-chars"),
            ("hyphens", "hyphens"),
            (
                "inset",
                "inset inset-inline inset-block inset-inline-start inset-inline-end inset-block-start inset-block-end",
            ),
            ("justify-content", "justify-content"),
            ("left-right-top-bottom", "left right top bottom"),
            ("letter-spacing", "letter-spacing"),
            ("line-height", "line-height"),
            ("list-style-image", "list-style-image"),
            ("list-style-position", "list-style-position"),
            ("list-style-type", "list-style-type"),
            ("list-style", "list-style"),
            (
                "margin-block-start-end",
                "margin-block-start margin-block-end",
            ),
            ("margin-inline-block", "margin-inline margin-block"),
            (
                "margin-inline-start-end",
                "margin-inline-start margin-inline-end",
            ),
            ("margin", margin.as_str()),
            ("mask-image", "mask-image"),
            ("max-block-size", "max-block-size"),
            ("max-height", "max-height"),
            ("max-inline-size", "max-inline-size"),
            ("max-width", "max-width"),
            ("min-block-size", "min-block-size"),
            ("min-height", "min-height"),
            ("min-inline-size", "min-inline-size"),
            ("min-width", "min-width"),
            ("mix-blend-mode", "mix-blend-mode"),
            ("object-fit", "object-fit"),
            ("object-position", "object-position"),
            ("opacity", "opacity"),
            ("orphans", "orphans"),
            ("outline-offset", "outline-offset"),
            (
                "outline",
                "outline outline-width outline-style outline-color",
            ),
            ("overflow-wrap", "overflow-wrap"),
            (
                "overflow",
                "overflow overflow-x overflow-y overflow-block overflow-inline",
            ),
            (
                "padding-block-start-end",
                "padding-block-start padding-block-end",
            ),
            ("padding-inline-block", "padding-inline padding-block"),
            (
                "padding-inline-start-end",
                "padding-inline-start padding-inline-end",
            ),
            ("padding", padding.as_str()),
            ("position", "position"),
            ("resize", "resize"),
            (
                "scroll-snap",
                "scroll-snap-type scroll-snap-align scroll-snap-stop scroll-padding scroll-margin",
            ),
            ("shape-margin", "shape-margin"),
            ("shape-outside", "shape-outside"),
            ("tab-size", "tab-size"),
            ("table-layout", "table-layout"),
            ("text-align-last", "text-align-last"),
            ("text-align", "text-align"),
            ("text-decoration-color", "text-decoration-color"),
            ("text-decoration-line", "text-decoration-line"),
            ("text-decoration-skip-ink", "text-decoration-skip-ink"),
            ("text-decoration-style", "text-decoration-style"),
            ("text-decoration-thickness", "text-decoration-thickness"),
            ("text-decoration", "text-decoration"),
            ("text-emphasis-position", "text-emphasis-position"),
            (
                "text-emphasis",
                "text-emphasis text-emphasis-style text-emphasis-color",
            ),
            ("text-indent", "text-indent"),
            ("text-justify", "text-justify"),
            ("text-orientation", "text-orientation"),
            ("text-overflow", "text-overflow"),
            ("text-shadow", "text-shadow"),
            ("text-transform", "text-transform"),
            ("text-underline-offset", "text-underline-offset"),
            ("text-underline-position", "text-underline-position"),
            ("text-wrap", "text-wrap text-wrap-mode text-wrap-style"),
            (
                "transform",
                "transform transform-origin transform-style transform-box translate rotate scale perspective perspective-origin backface-visibility",
            ),
            (
                "transition",
                "transition transition-property transition-duration transition-timing-function transition-delay transition-behavior",
            ),
            ("user-select", "user-select"),
            ("vertical-align", "vertical-align"),
            ("visibility", "visibility"),
            ("white-space-collapse", "white-space-collapse"),
            ("white-space", "white-space"),
            ("widows", "widows"),
            ("width", "width"),
            ("word-break", "word-break"),
            ("word-spacing", "word-spacing"),
            ("word-wrap", "word-wrap"),
            ("writing-mode", "writing-mode"),
            ("z-index", "z-index"),
        ];
        let mut map = HashMap::new();
        for (key, names) in groups {
            for name in names.split(' ') {
                map.insert(name.to_owned(), format!("css-{key}"));
            }
        }
        map
    });

    fn is_unit(unit: &str) -> bool {
        matches!(
            unit,
            "ch" | "cm"
                | "em"
                | "ex"
                | "in"
                | "mm"
                | "pc"
                | "pt"
                | "px"
                | "rem"
                | "vh"
                | "vmax"
                | "vmin"
                | "vw"
        )
    }
    fn gradient_kind(name: &str) -> Option<&'static str> {
        let rest = name.strip_prefix("-webkit-").unwrap_or(name);
        let rest = rest.strip_prefix("repeating-").unwrap_or(rest);
        match rest {
            "linear-gradient" => Some("css-linear-gradient"),
            "radial-gradient" => Some("css-radial-gradient"),
            "conic-gradient" => Some("css-conic-gradient"),
            _ => None,
        }
    }
    fn fn_key(name: &str) -> Option<&'static str> {
        match name {
            "calc" | "-webkit-calc" => Some("css-unit-calc"),
            "min" => Some("css-function-min"),
            "max" => Some("css-function-max"),
            "clamp" => Some("css-function-clamp"),
            "var" => Some("css-variables"),
            "light-dark" => Some("css-function-light-dark"),
            "rgb" => Some("css-rgb"),
            "rgba" => Some("css-rgba"),
            "lab" | "lch" | "oklab" | "oklch" => Some("css-modern-color"),
            _ => gradient_kind(name),
        }
    }
    fn is_system_font(v: &str) -> bool {
        matches!(
            v,
            "system-ui" | "ui-serif" | "ui-sans-serif" | "ui-rounded" | "ui-monospace"
        )
    }
    fn is_intrinsic(v: &str) -> bool {
        matches!(v, "fit-content" | "min-content" | "max-content")
    }
    fn is_size(prop: &str) -> bool {
        matches!(
            prop,
            "width"
                | "height"
                | "min-width"
                | "max-width"
                | "min-height"
                | "max-height"
                | "block-size"
                | "inline-size"
                | "min-block-size"
                | "max-block-size"
                | "min-inline-size"
                | "max-inline-size"
                | "flex-basis"
        )
    }

    /// `/\.(png|gif|jpe?g|webp|avif|svg|bmp|ico|tiff?|heic|heif|apng)(?:[?#][^]*)?$/i`: the extension it captures.
    fn url_extension(url: &str) -> Option<String> {
        const EXTENSIONS: [&str; 14] = [
            "png", "gif", "jpeg", "jpg", "webp", "avif", "svg", "bmp", "ico", "tiff", "tif",
            "heic", "heif", "apng",
        ];
        for (at, _) in url.match_indices('.') {
            let rest = url.get(at + 1..).unwrap_or_default();
            for ext in EXTENSIONS {
                let Some(head) = rest.get(..ext.len()) else {
                    continue;
                };
                if !head.eq_ignore_ascii_case(ext) {
                    continue;
                }
                let tail = rest.get(ext.len()..).unwrap_or_default();
                if tail.is_empty() || tail.starts_with('?') || tail.starts_with('#') {
                    return Some(head.to_owned());
                }
            }
        }
        None
    }

    fn image_keys(url: &str, keys: &mut BTreeSet<String>) {
        // `/^\s*data:image\/([a-z0-9+.-]+)[;,]/i`
        let data: Option<&str> = (|| {
            let rest = url.trim_start_matches(jsws);
            let head = rest.get(.."data:image/".len())?;
            if !head.eq_ignore_ascii_case("data:image/") {
                return None;
            }
            let rest = rest.get("data:image/".len()..)?;
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
                .unwrap_or(rest.len());
            let (kind, after) = rest.split_at_checked(end)?;
            (!kind.is_empty() && (after.starts_with(';') || after.starts_with(','))).then_some(kind)
        })();
        let format: Option<String> = match data {
            Some(kind) => Some(kind.to_owned()),
            None => url_extension(url).map(|ext| {
                if ext.eq_ignore_ascii_case("tif") {
                    "tiff".to_owned()
                } else if ext.eq_ignore_ascii_case("heic") {
                    "heif".to_owned()
                } else {
                    ext
                }
            }),
        };
        if data.is_some() {
            // `/^[^,]*;base64,/i` on the trimmed URL.
            let trimmed = js_trim(url);
            if let Some((before, _)) = trimmed.split_once(',') {
                let tail_at = before.len().saturating_sub(";base64".len());
                if before
                    .get(tail_at..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(";base64"))
                {
                    keys.insert("image-base64".to_owned());
                }
            }
        }
        if let Some(format) = format {
            let lowered = format.to_lowercase();
            let lowered = match lowered.as_str() {
                "jpeg" => "jpg",
                "svg+xml" => "svg",
                other => other,
            };
            keys.insert(format!("image-{lowered}"));
        }
    }

    fn value_keys(items: &[N], prop: &str, keys: &mut BTreeSet<String>) {
        for n in items {
            match n {
                N::T(t) => match t.kind {
                    K::Ident => {
                        let v = t.value.to_lowercase();
                        if v == "initial" {
                            keys.insert("css-unit-initial".to_owned());
                        }
                        if (prop == "font" || prop == "font-family") && is_system_font(&v) {
                            keys.insert("css-sytem-ui".to_owned());
                        }
                        if prop == "display" {
                            let key = match v.as_str() {
                                "flex" | "inline-flex" => "css-display-flex",
                                "grid" | "inline-grid" => "css-display-grid",
                                "none" => "css-display-none",
                                _ => "css-display",
                            };
                            keys.insert(key.to_owned());
                        }
                        if is_size(prop) && is_intrinsic(&v) {
                            keys.insert("css-intrinsic-size".to_owned());
                        }
                    }
                    K::Dimension if is_unit(&t.unit) => {
                        keys.insert(format!("css-unit-{}", t.unit));
                    }
                    K::Percentage => {
                        keys.insert("css-unit-percent".to_owned());
                    }
                    K::Url => image_keys(&t.value, keys),
                    _ => {}
                },
                N::Fn { name, items } => {
                    if let Some(key) = fn_key(name) {
                        keys.insert(key.to_owned());
                    }
                    if name == "fit-content" && is_size(prop) {
                        keys.insert("css-intrinsic-size".to_owned());
                    }
                    if name == "url"
                        && let Some(arg) = solid(items).first().and_then(|n| n.val(K::Str))
                    {
                        image_keys(arg, keys);
                    }
                    value_keys(items, prop, keys);
                }
                N::Block { items, .. } => value_keys(items, prop, keys),
            }
        }
    }

    fn unprefixed(name: &str) -> &str {
        for prefix in ["-webkit-", "-moz-", "-ms-", "-o-"] {
            if let Some(rest) = name.strip_prefix(prefix) {
                return rest;
            }
        }
        name
    }

    fn decl_keys(name: &str, items: &[N], important: bool) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        if important {
            keys.insert("css-important".to_owned());
        }
        if name.starts_with("--") {
            keys.insert("css-variables".to_owned());
            value_keys(items, name, &mut keys);
            return keys;
        }
        let base = unprefixed(name);
        if let Some(key) = PROPERTY_KEYS.get(name).or_else(|| PROPERTY_KEYS.get(base)) {
            keys.insert(key.clone());
        }
        if base == "flex-flow" {
            keys.insert("css-flex-direction".to_owned());
            keys.insert("css-flex-wrap".to_owned());
        }
        value_keys(items, base, &mut keys);
        keys
    }

    // ----- Declarations -----

    /// Google's published allowlist for Gmail with Google accounts.
    static GMAIL_PROPERTIES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
        "azimuth background background-blend-mode background-clip background-color background-image background-origin background-position \
background-repeat background-size border border-bottom border-bottom-color border-bottom-left-radius border-bottom-right-radius border-bottom-style \
border-bottom-width border-collapse border-color border-left border-left-color border-left-style border-left-width border-radius border-right \
border-right-color border-right-style border-right-width border-spacing border-style border-top border-top-color border-top-left-radius \
border-top-right-radius border-top-style border-top-width border-width box-sizing break-after break-before break-inside caption-side clear color \
column-count column-fill column-gap column-rule column-rule-color column-rule-style column-rule-width column-span column-width columns direction \
display elevation empty-cells float font font-family font-feature-settings font-kerning font-size font-size-adjust font-stretch font-style \
font-synthesis font-variant font-variant-alternates font-variant-caps font-variant-east-asian font-variant-ligatures font-variant-numeric font-weight \
height image-orientation image-resolution ime-mode isolation layout-flow layout-grid layout-grid-char layout-grid-char-spacing layout-grid-line \
layout-grid-mode layout-grid-type letter-spacing line-break line-height list-style list-style-position list-style-type margin margin-bottom \
margin-left margin-right margin-top marker-offset max-height max-width min-height min-width mix-blend-mode object-fit object-position opacity \
outline outline-color outline-style outline-width overflow overflow-x overflow-y padding padding-bottom padding-left padding-right padding-top \
page-break-after page-break-before page-break-inside pause pause-after pause-before pitch pitch-range quotes richness speak speak-header \
speak-numeral speak-punctuation speech-rate stress table-layout text-align text-align-last text-autospace text-combine-upright text-decoration \
text-decoration-color text-decoration-line text-decoration-skip text-decoration-style text-emphasis text-emphasis-color text-emphasis-style \
text-indent text-justify text-kashida-space text-orientation text-overflow text-transform text-underline-position unicode-bidi vertical-align \
voice-family white-space width word-break word-spacing word-wrap writing-mode zoom"
            .split(' ')
            .collect()
    });

    /// `/^(?:-ms-)?behavior$|^-moz-binding$|^src$|^mso-/`
    fn denied(name: &str) -> bool {
        matches!(name, "behavior" | "-ms-behavior" | "-moz-binding" | "src")
            || name.starts_with("mso-")
    }
    fn is_math(name: &str) -> bool {
        matches!(name, "calc" | "-webkit-calc" | "min" | "max" | "clamp")
    }
    fn fn_allowed(name: &str) -> bool {
        matches!(
            name,
            "rgb"
                | "rgba"
                | "hsl"
                | "hsla"
                | "hwb"
                | "lab"
                | "lch"
                | "oklab"
                | "oklch"
                | "color"
                | "color-mix"
                | "calc"
                | "-webkit-calc"
                | "min"
                | "max"
                | "clamp"
                | "translate"
                | "translatex"
                | "translatey"
                | "translatez"
                | "translate3d"
                | "rotate"
                | "rotatex"
                | "rotatey"
                | "rotatez"
                | "rotate3d"
                | "scale"
                | "scalex"
                | "scaley"
                | "scalez"
                | "scale3d"
                | "skew"
                | "skewx"
                | "skewy"
                | "matrix"
                | "matrix3d"
                | "perspective"
                | "cubic-bezier"
                | "steps"
                | "linear"
                | "blur"
                | "brightness"
                | "contrast"
                | "drop-shadow"
                | "grayscale"
                | "hue-rotate"
                | "invert"
                | "opacity"
                | "saturate"
                | "sepia"
                | "rect"
                | "inset"
                | "circle"
                | "ellipse"
                | "polygon"
                | "repeat"
                | "minmax"
                | "fit-content"
                | "counter"
                | "counters"
        ) || gradient_kind(name).is_some()
    }
    fn positions(fam: Fam) -> &'static [&'static str] {
        match fam {
            Fam::Gmail => &[],
            Fam::Outlook => &["static", "sticky"],
            Fam::Yahoo => &["static", "relative"],
            Fam::Apple | Fam::Samsung => &["static", "relative", "absolute"],
        }
    }

    /// A data: raster image the preview CSP allows and the client shows; every other URL is dropped.
    /// `/^\s*data:image\/(png|gif|jpe?g|webp|avif);base64,([a-z0-9+/=\s]*)$/i`
    fn data_url(v: &str, s: &Scope) -> Option<String> {
        if u16len(v) > MAX_DATA_URL {
            return None;
        }
        let rest = v.trim_start_matches(jsws);
        let head = rest.get(.."data:image/".len())?;
        if !head.eq_ignore_ascii_case("data:image/") {
            return None;
        }
        let rest = rest.get("data:image/".len()..)?;
        let (kind, payload) = rest.split_once(';')?;
        let kind = kind.to_ascii_lowercase();
        if !matches!(
            kind.as_str(),
            "png" | "gif" | "jpeg" | "jpg" | "webp" | "avif"
        ) {
            return None;
        }
        let marker = payload.get(.."base64,".len())?;
        if !marker.eq_ignore_ascii_case("base64,") {
            return None;
        }
        let payload = payload.get("base64,".len()..)?;
        if !payload
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') || jsws(c))
        {
            return None;
        }
        let key = if kind == "jpeg" { "jpg" } else { kind.as_str() };
        if no(s, "image-base64") || no(s, &format!("image-{key}")) {
            return None;
        }
        let compact: String = payload.chars().filter(|c| !jsws(*c)).collect();
        Some(format!("url(\"data:image/{kind};base64,{compact}\")"))
    }

    fn fn_value(
        whole: &N,
        s: &Scope,
        prop: &str,
        role: Option<Role>,
        math: bool,
        top: bool,
    ) -> R<Option<(String, Piece)>> {
        let N::Fn { name, items } = whole else {
            return Ok(None);
        };
        let name = name.as_str();
        if name == "url" {
            let arg = solid(items);
            let u = match arg.as_slice() {
                [only] => only.val(K::Str).and_then(|v| data_url(v, s)),
                _ => None,
            };
            return Ok(u.map(|u| (u, Piece::Fn)));
        }
        if name == "light-dark" {
            let args = split_comma(items);
            let [light, dark] = args.as_slice() else {
                return Ok(None);
            };
            let pick = if prefers_dark(s) { dark } else { light };
            return Ok(value(pick, s, prop, role, math, top)?.map(|v| (v, Piece::Word)));
        }
        if top
            && let Some(role) = role
            && is_color_fn(name)
            && let Some(c) = recolor(whole, s, role)?
        {
            return Ok(Some(c));
        }
        if name == "var" {
            let comma = items.iter().position(|m| m.k() == K::Comma);
            let before = match comma {
                Some(at) => items.get(..at).unwrap_or_default(),
                None => items,
            };
            let head = solid(before);
            let [only] = head.as_slice() else {
                return Ok(None);
            };
            let Some(variable) = only.val(K::Ident).filter(|v| v.starts_with("--")) else {
                return Ok(None);
            };
            let fallback = match comma {
                None => String::new(),
                Some(at) => {
                    match value(
                        items.get(at + 1..).unwrap_or_default(),
                        s,
                        prop,
                        role,
                        math,
                        false,
                    )? {
                        Some(text) => text,
                        None => return Ok(None),
                    }
                }
            };
            let tail = if fallback.is_empty() {
                String::new()
            } else {
                format!(",{fallback}")
            };
            return Ok(Some((format!("var({}{tail})", ident(variable)), Piece::Fn)));
        }
        if !fn_allowed(name) {
            return Ok(None);
        }
        // An empty argument list serializes to `null` in the origin (`out.text || null`).
        Ok(value(items, s, prop, None, math || is_math(name), false)?
            .map(|inner| (format!("{}({inner})", ident(name)), Piece::Fn)))
    }

    /// A declaration value re-serialized token by token, or `None` when anything in it is unsafe or unparsed.
    fn value(
        items: &[N],
        s: &Scope,
        prop: &str,
        role: Option<Role>,
        math: bool,
        top: bool,
    ) -> R<Option<String>> {
        let mut out = Out::new();
        for n in items {
            match n {
                N::T(t) => match t.kind {
                    K::Ws => out.ws(),
                    K::Comma => out.push(",", Piece::Other),
                    K::Delim => {
                        if t.value == "/" {
                            out.push("/", Piece::Slash);
                        } else if math && t.value == "*" {
                            out.push("*", Piece::Star);
                        } else if math && (t.value == "+" || t.value == "-") {
                            out.push(&t.value, Piece::Minus);
                        } else {
                            return Ok(None);
                        }
                    }
                    K::Ident | K::Hash => {
                        let recolored = match role {
                            Some(role) if top => recolor(n, s, role)?,
                            _ => None,
                        };
                        if let Some((text, piece)) = recolored {
                            out.push(&text, piece);
                        } else if t.kind == K::Ident {
                            out.push(&ident(&t.value), Piece::Word);
                        } else {
                            out.push(&format!("#{}", name_text(&t.value)), Piece::Word);
                        }
                    }
                    K::Str => out.push(&string(&t.value), Piece::Other),
                    K::Number | K::Percentage | K::Dimension => {
                        // caniemail css-unit-vh: iOS Mail resolves vh to zero.
                        if super::client_name(s.client) == "apple-mail-ios"
                            && t.kind == K::Dimension
                            && t.unit == "vh"
                        {
                            out.push("0px", Piece::Word);
                        } else {
                            out.push(&number(t), Piece::Word);
                        }
                    }
                    K::Url => match data_url(&t.value, s) {
                        Some(u) => out.push(&u, Piece::Fn),
                        None => return Ok(None),
                    },
                    _ => return Ok(None),
                },
                N::Fn { .. } => match fn_value(n, s, prop, role, math, top)? {
                    Some((text, piece)) => out.push(&text, piece),
                    None => return Ok(None),
                },
                N::Block { open, items } => {
                    if *open == K::LParen && math {
                        match value(items, s, prop, None, true, false)? {
                            Some(text) => out.push(&format!("({text})"), Piece::Paren),
                            None => return Ok(None),
                        }
                    } else if *open == K::LBrack
                        && prop.starts_with("grid")
                        && items.iter().all(|m| matches!(m.k(), K::Ident | K::Ws))
                    {
                        let names: Vec<String> = items
                            .iter()
                            .filter_map(|m| m.val(K::Ident))
                            .map(ident)
                            .collect();
                        out.push(&format!("[{}]", names.join(" ")), Piece::Other);
                    } else {
                        return Ok(None);
                    }
                }
            }
        }
        Ok((!out.text.is_empty()).then_some(out.text))
    }
    fn top_words(items: &[N]) -> Vec<String> {
        items
            .iter()
            .filter_map(|n| n.val(K::Ident))
            .map(str::to_lowercase)
            .collect()
    }
    fn has_delim(items: &[N], d: &str) -> bool {
        items.iter().any(|n| n.is_delim(d))
    }
    fn negative(items: &[N]) -> bool {
        items.iter().any(|n| {
            n.tok().is_some_and(|t| {
                matches!(t.kind, K::Dimension | K::Number | K::Percentage) && t.num < 0.0
            })
        })
    }
    fn is_image(n: &N) -> bool {
        match n {
            N::T(t) => t.kind == K::Url,
            N::Fn { name, .. } => name == "url" || name.contains("gradient"),
            N::Block { .. } => false,
        }
    }
    fn some_fn(items: &[N], test: &dyn Fn(&str, &[N]) -> bool) -> bool {
        items.iter().any(|n| match n {
            N::Fn { name, items } => test(name, items) || some_fn(items, test),
            N::Block { items, .. } => some_fn(items, test),
            N::T(_) => false,
        })
    }

    /// Value rules the support matrix records only as notes.
    fn value_allowed(name: &str, items: &[N], s: &Scope) -> bool {
        let fam = s.fam;
        let words = top_words(items);
        let any_word = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
        let client = super::client_name(s.client);
        match name {
            "position" => {
                return words.len() == 1
                    && items.len() == 1
                    && words
                        .first()
                        .is_some_and(|w| positions(fam).contains(&w.as_str()));
            }
            "display" => {
                if s.ganga
                    && any_word(&[
                        "flex",
                        "grid",
                        "flow-root",
                        "contents",
                        "inline-flex",
                        "inline-grid",
                        "initial",
                        "revert",
                        "unset",
                    ])
                {
                    return false;
                }
                if s.ganga && words.len() > 1 {
                    return false;
                }
                return fam != Fam::Yahoo
                    || !(any_word(&[
                        "flow-root",
                        "inline-flex",
                        "inline-grid",
                        "contents",
                        "revert",
                    ]) || words.len() > 1);
            }
            "margin" | "margin-top" | "margin-right" | "margin-bottom" | "margin-left" => {
                return !(matches!(fam, Fam::Gmail | Fam::Yahoo | Fam::Outlook) && negative(items));
            }
            "text-indent" => return !(matches!(fam, Fam::Gmail | Fam::Yahoo) && negative(items)),
            "font-weight" => {
                return fam != Fam::Yahoo
                    || !items.iter().any(|n| {
                        n.tok().is_some_and(|t| {
                            t.kind == K::Number
                                && (t.num % 100.0 != 0.0 || t.num < 100.0 || t.num > 900.0)
                        })
                    });
            }
            "float" | "clear" => {
                return !((client != "gmail-web" && fam == Fam::Gmail) || fam == Fam::Yahoo)
                    || !any_word(&["inline-start", "inline-end"]);
            }
            "list-style" => return fam != Fam::Gmail || !items.iter().any(is_image),
            "background-image" => {
                // email-bugs#135: Gmail Android mangles inline gradients into an invalid url().
                if s.inline
                    && (client == "gmail-android" || client == "gmail-android-non-google")
                    && some_fn(items, &|name, _| name.contains("gradient"))
                {
                    return false;
                }
                return fam != Fam::Yahoo || !items.iter().any(|n| n.k() == K::Comma);
            }
            "background" => {
                return fam != Fam::Yahoo
                    || !(items.iter().any(|n| n.k() == K::Comma) || has_delim(items, "/"));
            }
            "transition" => return fam != Fam::Yahoo || !any_word(&["all"]),
            _ => {}
        }
        if fam == Fam::Yahoo && name.starts_with("transition-") {
            return false;
        }
        if fam == Fam::Yahoo && name.contains("radius") && has_delim(items, "/") {
            return false;
        }
        // rgb()/rgba() whitespace syntax: unsupported on Yahoo and AOL.
        if fam == Fam::Yahoo && some_fn(items, &is_space_syntax) {
            return false;
        }
        true
    }

    fn filter_decl(d: &Decl, s: &Scope) -> R<Option<String>> {
        if d.escaped || d.value.is_empty() {
            return Ok(None);
        }
        let bang = if d.important { "!important" } else { "" };
        if d.name.starts_with("--") {
            if no(s, "css-variables") {
                return Ok(None);
            }
            return Ok(value(&d.value, s, &d.name, None, false, true)?
                .map(|v| format!("{}:{v}{bang}", ident(&d.name))));
        }
        if denied(&d.name)
            || (s.fam == Fam::Gmail && !s.ganga && !GMAIL_PROPERTIES.contains(d.name.as_str()))
        {
            return Ok(None);
        }
        let mut name = d.name.as_str();
        let mut important = d.important;
        let mut keys = decl_keys(name, &d.value, important);
        // caniemail css-height #1 and email-bugs#9: Yahoo and AOL rewrite height to min-height.
        if s.fam == Fam::Yahoo && name == "height" {
            name = "min-height";
            keys.remove("css-height");
            keys.insert("css-min-height".to_owned());
        }
        // caniemail css-list-style #3: the image part goes, the rest stays.
        let filtered: Vec<N>;
        let mut items: &[N] = &d.value;
        if name == "list-style" && s.fam != Fam::Gmail && no(s, "css-list-style-image") {
            filtered = d.value.iter().filter(|n| !is_image(n)).cloned().collect();
            items = &filtered;
        }
        if !value_allowed(name, items, s) {
            return Ok(None);
        }
        if keys.iter().any(|key| no(s, key)) {
            return Ok(None);
        }
        // email-bugs#16: Yahoo removes `!important` written without a space before it on background-image.
        if s.fam == Fam::Yahoo && important && !d.spaced && name == "background-image" {
            important = false;
        }
        let bang = if important { "!important" } else { "" };
        Ok(value(items, s, name, role_of(name), false, true)?
            .map(|v| format!("{}:{v}{bang}", ident(name))))
    }

    /// Gmail removes a whole `<style>` or `style` attribute on one invalid token.
    fn gmail_fatal(d: &Decl) -> bool {
        fn bad(items: &[N], math: bool) -> bool {
            items.iter().any(|n| match n {
                N::T(t) => match t.kind {
                    K::Bad
                    | K::At
                    | K::Cdo
                    | K::Cdc
                    | K::Colon
                    | K::Semi
                    | K::LBrack
                    | K::RBrack
                    | K::LParen
                    | K::RParen
                    | K::LBrace
                    | K::RBrace => true,
                    K::Delim => !(t.value == "/" || (math && "*+-".contains(t.value.as_str()))),
                    K::Ident | K::Str | K::Hash | K::Dimension => t.escaped,
                    _ => false,
                },
                N::Block { open, items } => *open != K::LParen || !math || bad(items, true),
                N::Fn { name, items } => {
                    is_space_syntax(name, items) || bad(items, math || is_math(name))
                }
            })
        }
        d.escaped || (d.important && d.bang != "important") || bad(&d.value, false)
    }

    // ----- Selectors -----

    #[derive(Clone, Debug)]
    enum Part {
        Type(String),
        Class(String),
        Id(String),
        Nest,
        Attr {
            name: String,
            op: String,
            value: Option<String>,
            flag: String,
        },
        Pseudo {
            name: String,
            args: Option<Vec<N>>,
            sub: Option<Vec<Complex>>,
        },
        Element(String),
    }
    #[derive(Clone, Debug)]
    struct Complex {
        compounds: Vec<Vec<Part>>,
        combinators: Vec<String>,
        lead: String,
    }

    fn is_pseudo_class(name: &str) -> bool {
        matches!(
            name,
            "active"
                | "any-link"
                | "checked"
                | "default"
                | "disabled"
                | "empty"
                | "enabled"
                | "first-child"
                | "first-of-type"
                | "focus"
                | "focus-visible"
                | "focus-within"
                | "hover"
                | "in-range"
                | "indeterminate"
                | "invalid"
                | "last-child"
                | "last-of-type"
                | "link"
                | "only-child"
                | "only-of-type"
                | "optional"
                | "out-of-range"
                | "placeholder-shown"
                | "read-only"
                | "read-write"
                | "required"
                | "root"
                | "target"
                | "valid"
                | "visited"
        )
    }
    fn is_pseudo_element(name: &str) -> bool {
        matches!(
            name,
            "after"
                | "before"
                | "first-letter"
                | "first-line"
                | "marker"
                | "placeholder"
                | "selection"
        )
    }
    fn is_legacy_element(name: &str) -> bool {
        matches!(name, "after" | "before" | "first-letter" | "first-line")
    }
    fn combinator_key(comb: &str) -> Option<&'static str> {
        match comb {
            " " => Some("css-selector-descendant"),
            ">" => Some("css-selector-child"),
            "+" => Some("css-selector-adjacent-sibling"),
            "~" => Some("css-selector-general-sibling"),
            _ => None,
        }
    }

    fn attribute(items: &[N]) -> Option<Part> {
        let t = solid(items);
        let name = t.first()?.val(K::Ident)?.to_lowercase();
        if t.len() == 1 {
            return Some(Part::Attr {
                name,
                op: String::new(),
                value: None,
                flag: String::new(),
            });
        }
        let (a, b) = (t.get(1), t.get(2));
        let (op, j) = if let Some(a) = a
            && a.delim_in("~|^$*")
            && b.is_some_and(|b| b.is_delim("="))
        {
            (format!("{}=", a.val(K::Delim).unwrap_or_default()), 3)
        } else if a.is_some_and(|a| a.is_delim("=")) {
            ("=".to_owned(), 2)
        } else {
            return None;
        };
        let v = t
            .get(j)?
            .tok()
            .filter(|v| matches!(v.kind, K::Ident | K::Str))?;
        let flag = t
            .get(j + 1)
            .and_then(|f| f.val(K::Ident))
            .filter(|f| f.eq_ignore_ascii_case("i") || f.eq_ignore_ascii_case("s"))
            .map(str::to_lowercase)
            .unwrap_or_default();
        (j + 1 + usize::from(!flag.is_empty()) == t.len()).then(|| Part::Attr {
            name,
            op,
            value: Some(v.value.clone()),
            flag,
        })
    }

    /// `/^(?:odd|even|-?n(?:-\d+)?|-?n-)$/i`
    fn nth_word(v: &str) -> bool {
        let v = v.to_ascii_lowercase();
        if v == "odd" || v == "even" {
            return true;
        }
        let rest = v.strip_prefix('-').unwrap_or(&v);
        let Some(rest) = rest.strip_prefix('n') else {
            return false;
        };
        if rest.is_empty() || rest == "-" {
            return true;
        }
        rest.strip_prefix('-')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    }

    fn pseudo_function(name: &str, items: &[N]) -> Option<Part> {
        if matches!(name, "not" | "is" | "where" | "has") {
            let sub = parse_list(items, name == "has")?;
            return Some(Part::Pseudo {
                name: name.to_owned(),
                args: Some(items.to_vec()),
                sub: Some(sub),
            });
        }
        let plain = |ok: bool| {
            ok.then(|| Part::Pseudo {
                name: name.to_owned(),
                args: Some(items.to_vec()),
                sub: None,
            })
        };
        if matches!(
            name,
            "nth-child" | "nth-of-type" | "nth-last-child" | "nth-last-of-type"
        ) {
            return plain(items.iter().all(|n| {
                matches!(n.k(), K::Ws | K::Number | K::Dimension)
                    || n.delim_in("+-")
                    || n.val(K::Ident).is_some_and(nth_word)
            }));
        }
        if name == "lang" || name == "dir" {
            return plain(
                items
                    .iter()
                    .all(|n| matches!(n.k(), K::Ws | K::Ident | K::Str | K::Comma)),
            );
        }
        None
    }

    fn parse_complex(nodes: &[N], relative: bool) -> Option<Complex> {
        let mut compounds: Vec<Vec<Part>> = Vec::new();
        let mut combinators: Vec<String> = Vec::new();
        let mut parts: Vec<Part> = Vec::new();
        let (mut pending, mut lead) = (String::new(), String::new());
        // css.ts `flush`: false when a leading combinator is not allowed.
        fn flush(
            parts: &mut Vec<Part>,
            compounds: &mut Vec<Vec<Part>>,
            combinators: &mut Vec<String>,
            pending: &mut String,
            lead: &mut String,
            relative: bool,
        ) -> bool {
            if parts.is_empty() {
                return true;
            }
            if !compounds.is_empty() {
                combinators.push(if pending.is_empty() {
                    " ".to_owned()
                } else {
                    pending.clone()
                });
            } else if !pending.trim().is_empty() {
                if !relative {
                    return false;
                }
                lead.clone_from(pending);
            }
            compounds.push(std::mem::take(parts));
            pending.clear();
            true
        }
        let mut i = 0;
        while let Some(n) = nodes.get(i) {
            let next = nodes.get(i + 1);
            i += 1;
            if n.k() == K::Ws {
                if !parts.is_empty() {
                    if !flush(
                        &mut parts,
                        &mut compounds,
                        &mut combinators,
                        &mut pending,
                        &mut lead,
                        relative,
                    ) {
                        return None;
                    }
                    pending = " ".to_owned();
                } else if !compounds.is_empty() && pending.is_empty() {
                    pending = " ".to_owned();
                }
                continue;
            }
            if n.delim_in(">+~") {
                if !flush(
                    &mut parts,
                    &mut compounds,
                    &mut combinators,
                    &mut pending,
                    &mut lead,
                    relative,
                ) || !pending.trim().is_empty()
                {
                    return None;
                }
                pending = n.val(K::Delim).unwrap_or_default().to_owned();
                continue;
            }
            if let Some(v) = n.val(K::Ident) {
                if !parts.is_empty() {
                    return None;
                }
                parts.push(Part::Type(v.to_lowercase()));
                continue;
            }
            if n.is_delim("*") {
                if !parts.is_empty() || next.is_some_and(|m| m.is_delim("|")) {
                    return None;
                }
                parts.push(Part::Type("*".to_owned()));
                continue;
            }
            if n.is_delim(".") {
                let name = next.and_then(|m| m.val(K::Ident))?;
                parts.push(Part::Class(name.to_owned()));
                i += 1;
                continue;
            }
            if n.is_delim("&") {
                parts.push(Part::Nest);
                continue;
            }
            if let Some(t) = n.tok().filter(|t| t.kind == K::Hash) {
                if !t.id {
                    return None;
                }
                parts.push(Part::Id(t.value.clone()));
                continue;
            }
            if let Some(items) = n.open_block(K::LBrack) {
                parts.push(attribute(items)?);
                continue;
            }
            if n.k() == K::Colon {
                let (mut m, mut element) = (next, false);
                if m.is_some_and(|m| m.k() == K::Colon) {
                    element = true;
                    i += 1;
                    m = nodes.get(i);
                }
                let m = m?;
                i += 1;
                if let Some(v) = m.val(K::Ident) {
                    let name = v.to_lowercase();
                    if element || is_legacy_element(&name) {
                        if !is_pseudo_element(&name) {
                            return None;
                        }
                        parts.push(Part::Element(name));
                    } else {
                        if !is_pseudo_class(&name) {
                            return None;
                        }
                        parts.push(Part::Pseudo {
                            name,
                            args: None,
                            sub: None,
                        });
                    }
                    continue;
                }
                if let N::Fn { name, items } = m
                    && !element
                {
                    parts.push(pseudo_function(name, items)?);
                    continue;
                }
                return None;
            }
            return None;
        }
        if !flush(
            &mut parts,
            &mut compounds,
            &mut combinators,
            &mut pending,
            &mut lead,
            relative,
        ) || !pending.trim().is_empty()
            || compounds.is_empty()
        {
            return None;
        }
        Some(Complex {
            compounds,
            combinators,
            lead,
        })
    }

    fn parse_list(nodes: &[N], relative: bool) -> Option<Vec<Complex>> {
        let mut list = Vec::new();
        for part in split_comma(nodes) {
            let c = parse_complex(&part, relative)?;
            if list.len() >= MAX_SELECTORS {
                return None;
            }
            list.push(c);
        }
        Some(list)
    }

    fn selector_keys(list: &[Complex], keys: &mut BTreeSet<String>) {
        if list.len() > 1 {
            keys.insert("css-selector-grouping".to_owned());
        }
        for c in list {
            for comb in std::iter::once(&c.lead).chain(c.combinators.iter()) {
                if let Some(key) = combinator_key(comb) {
                    keys.insert(key.to_owned());
                }
            }
            for parts in &c.compounds {
                let mut named = 0;
                for p in parts {
                    match p {
                        Part::Type(name) => {
                            let key = if name == "*" {
                                "css-selector-universal"
                            } else {
                                "css-selector-type"
                            };
                            keys.insert(key.to_owned());
                        }
                        Part::Class(_) => {
                            keys.insert("css-selector-class".to_owned());
                            named += 1;
                        }
                        Part::Id(_) => {
                            keys.insert("css-selector-id".to_owned());
                            named += 1;
                        }
                        Part::Attr { .. } => {
                            keys.insert("css-selector-attribute".to_owned());
                        }
                        Part::Pseudo { name, sub, .. } => {
                            keys.insert(format!("css-pseudo-class-{name}"));
                            if let Some(sub) = sub {
                                selector_keys(sub, keys);
                            }
                        }
                        Part::Element(name) => {
                            keys.insert(format!("css-pseudo-element-{name}"));
                        }
                        Part::Nest => {}
                    }
                }
                if named >= 2 {
                    keys.insert("css-selector-chaining".to_owned());
                }
            }
        }
    }

    fn webmail_pseudo(name: &str) -> bool {
        matches!(
            name,
            "first-child"
                | "first-of-type"
                | "last-child"
                | "last-of-type"
                | "only-child"
                | "only-of-type"
                | "hover"
                | "active"
                | "focus"
                | "focus-visible"
                | "focus-within"
                | "visited"
                | "link"
                | "checked"
                | "default"
                | "target"
                | "not"
                | "has"
                | "lang"
                | "after"
                | "before"
                | "first-letter"
                | "first-line"
                | "marker"
                | "placeholder"
        ) || name.starts_with("nth-")
    }

    /// One compound as the client rewrites it, or `None` when the client drops the rule.
    fn compound_text(parts: &[Part], s: &Scope) -> Option<String> {
        let fam = s.fam;
        let named = parts
            .iter()
            .any(|p| matches!(p, Part::Class(_) | Part::Id(_)));
        let has_class = parts.iter().any(|p| matches!(p, Part::Class(_)));
        let has_attr = parts.iter().any(|p| matches!(p, Part::Attr { .. }));
        for p in parts {
            match p {
                Part::Nest if s.webmail => return None,
                Part::Attr { name, op, .. } => {
                    if fam == Fam::Gmail && !(name == "class" && op == "~=") {
                        return None;
                    }
                    if fam == Fam::Outlook
                        && (!matches!(op.as_str(), "" | "=" | "~=" | "|=") || has_class)
                    {
                        return None;
                    }
                    if fam == Fam::Yahoo && op != "=" {
                        return None;
                    }
                }
                Part::Pseudo { name, .. } | Part::Element(name) => {
                    if fam == Fam::Gmail && name != "hover" {
                        return None;
                    }
                    if fam == Fam::Outlook && (named || has_attr) {
                        return None;
                    }
                    if (fam == Fam::Outlook || fam == Fam::Yahoo) && !webmail_pseudo(name) {
                        return None;
                    }
                    // Yahoo strips the argument, which invalidates the selector.
                    if fam == Fam::Yahoo && matches!(p, Part::Pseudo { args: Some(_), .. }) {
                        return None;
                    }
                }
                Part::Class(name)
                    if fam == Fam::Yahoo && (name.starts_with('-') || name.starts_with('_')) =>
                {
                    return None;
                }
                _ => {}
            }
        }
        // Outlook.com prefixes only the first class of a chain, so the rule never matches.
        let chain = !(fam == Fam::Outlook && no(s, "css-selector-chaining"));
        let (mut first, mut out) = (true, String::new());
        for p in parts {
            match p {
                Part::Type(name) => {
                    if name == "*" {
                        out.push('*');
                    } else if fam == Fam::Outlook && name == "body" {
                        out.push_str(".bane-mail-body");
                    } else {
                        out.push_str(&ident(name));
                    }
                }
                Part::Class(name) => {
                    // email-bugs#22: one trailing underscore lost.
                    let name: &str = if fam == Fam::Yahoo && name.ends_with("__") {
                        name.get(..name.len() - 1).unwrap_or(name)
                    } else {
                        name
                    };
                    let prefix = if first || chain { s.prefix } else { "" };
                    out.push('.');
                    out.push_str(&ident(&format!("{prefix}{name}")));
                    first = false;
                }
                Part::Id(name) => {
                    out.push('#');
                    out.push_str(&ident(&format!("{}{name}", s.prefix)));
                }
                Part::Nest => out.push('&'),
                Part::Attr {
                    name,
                    op,
                    value,
                    flag,
                } => {
                    let v = match value {
                        None => String::new(),
                        Some(v) if fam == Fam::Gmail => string(&format!("{}{v}", s.prefix)),
                        Some(v) => string(v),
                    };
                    let flag = if flag.is_empty() {
                        String::new()
                    } else {
                        format!(" {flag}")
                    };
                    out.push_str(&format!("[{}{op}{v}{flag}]", ident(name)));
                }
                Part::Element(name) => {
                    out.push_str("::");
                    out.push_str(name);
                }
                Part::Pseudo { name, args, sub } => {
                    let mut text = String::new();
                    if let Some(sub) = sub {
                        let mut texts = Vec::with_capacity(sub.len());
                        for c in sub {
                            texts.push(complex_text(c, s, true)?);
                        }
                        text = format!("({})", texts.join(","));
                    } else if let Some(args) = args {
                        text = format!("({})", raw_text(args, "+-")?);
                    }
                    out.push(':');
                    out.push_str(name);
                    out.push_str(&text);
                }
            }
        }
        Some(out)
    }

    fn complex_text(c: &Complex, s: &Scope, nested: bool) -> Option<String> {
        let mut out = if c.lead.is_empty() {
            String::new()
        } else {
            format!("{} ", c.lead)
        };
        for (i, compound) in c.compounds.iter().enumerate() {
            let t = compound_text(compound, s)?;
            if i > 0 {
                out.push_str(c.combinators.get(i - 1).map_or("", String::as_str));
            }
            out.push_str(&t);
        }
        Some(if !nested && s.webmail {
            format!(".{} {out}", ident(&s.wrapper))
        } else {
            out
        })
    }

    /// A selector list scoped and renamed for the client, or `None` when the client drops the rule.
    fn selectors(prelude: &[N], s: &Scope, nested: bool) -> Option<String> {
        let list = parse_list(prelude, nested)?;
        let mut keys = BTreeSet::new();
        selector_keys(&list, &mut keys);
        if keys
            .iter()
            .any(|key| no(s, key) && !(key == "css-selector-chaining" && s.fam == Fam::Outlook))
        {
            return None;
        }
        let mut texts = Vec::with_capacity(list.len());
        for c in &list {
            texts.push(complex_text(c, s, nested)?);
        }
        Some(texts.join(","))
    }
    // ----- Media queries -----

    /// False (0), true (1), or unknown (2) with the residual condition the browser evaluates.
    #[derive(Clone, Debug)]
    struct Tri {
        v: u8,
        t: String,
    }
    fn tri(b: bool) -> Tri {
        Tri {
            v: u8::from(b),
            t: String::new(),
        }
    }
    fn unknown(t: String) -> Tri {
        Tri { v: 2, t }
    }
    fn residual(parts: &[Tri], joiner: &str) -> String {
        let texts: Vec<&str> = parts
            .iter()
            .filter(|p| p.v == 2)
            .map(|p| p.t.as_str())
            .collect();
        texts.join(joiner)
    }
    fn and(parts: &[Tri]) -> Tri {
        if parts.iter().any(|p| p.v == 0) {
            tri(false)
        } else if parts.iter().any(|p| p.v == 2) {
            unknown(residual(parts, " and "))
        } else {
            tri(true)
        }
    }
    fn or(parts: &[Tri]) -> Tri {
        if parts.iter().any(|p| p.v == 1) {
            tri(true)
        } else if parts.iter().any(|p| p.v == 2) {
            unknown(residual(parts, " or "))
        } else {
            tri(false)
        }
    }
    fn not(r: Tri) -> Tri {
        if r.v == 2 {
            unknown(format!("not {}", r.t))
        } else {
            tri(r.v == 0)
        }
    }

    fn strip_min_max(name: &str) -> &str {
        name.strip_prefix("min-")
            .or_else(|| name.strip_prefix("max-"))
            .unwrap_or(name)
    }
    fn is_gmail_media(name: &str) -> bool {
        matches!(
            name,
            "min-width"
                | "max-width"
                | "min-device-width"
                | "max-device-width"
                | "orientation"
                | "min-resolution"
                | "max-resolution"
        )
    }
    fn is_yahoo_media(name: &str) -> bool {
        matches!(
            name,
            "min-width" | "max-width" | "min-height" | "max-height"
        )
    }
    fn is_browser_media(name: &str) -> bool {
        let bare = strip_min_max(name);
        let device = bare.strip_prefix("device-").unwrap_or(bare);
        let webkit = strip_min_max(name.strip_prefix("-webkit-").unwrap_or(name));
        matches!(device, "height" | "aspect-ratio")
            || bare == "resolution"
            || webkit == "device-pixel-ratio"
            || matches!(bare, "color" | "color-index" | "monochrome")
            || matches!(
                name,
                "orientation"
                    | "color-gamut"
                    | "dynamic-range"
                    | "grid"
                    | "scan"
                    | "update"
                    | "overflow-block"
                    | "overflow-inline"
                    | "scripting"
                    | "display-mode"
            )
    }
    fn media_key(name: &str) -> &'static str {
        match name {
            "prefers-color-scheme" => "css-at-media-prefers-color-scheme",
            "prefers-reduced-motion" => "css-at-media-prefers-reduced-motion",
            "orientation" => "css-at-media-orientation",
            "hover" | "any-hover" => "css-at-media-hover",
            _ if name.ends_with("device-pixel-ratio") => "css-at-media-device-pixel-ratio",
            _ => "",
        }
    }

    /// Gmail removes queries outside Google's list; Yahoo and AOL keep only screen and min/max width and height.
    fn gate(name: &str, val: Option<&[&N]>, s: &Scope) -> R<bool> {
        let key = media_key(name);
        let blocked = !key.is_empty() && no(s, key);
        if s.fam == Fam::Gmail {
            if !is_gmail_media(name) || blocked {
                return Err(CssErr::MediaDrop);
            }
            return Ok(true);
        }
        if s.fam == Fam::Yahoo {
            return Ok(is_yahoo_media(name));
        }
        if blocked {
            return Ok(false);
        }
        Ok(!(super::client_name(s.client) == "apple-mail-ios"
            && name == "orientation"
            && val.is_some_and(|val| val.iter().any(|n| lower(Some(*n)) == "portrait"))))
    }

    /// `None` is the origin's `null`; an `Object.prototype` name as the unit multiplies into NaN there.
    fn length(val: &[&N]) -> Option<f64> {
        let [n] = val else {
            return None;
        };
        let t = n.tok()?;
        if t.kind == K::Number && t.num == 0.0 {
            return Some(0.0);
        }
        if t.kind != K::Dimension {
            return None;
        }
        let scale = match t.unit.as_str() {
            "px" => 1.0,
            "em" | "rem" | "pc" => 16.0,
            "pt" => 4.0 / 3.0,
            "in" => 96.0,
            "cm" => 96.0 / 2.54,
            "mm" => 96.0 / 25.4,
            "constructor" | "__proto__" => f64::NAN,
            _ => return None,
        };
        Some(t.num * scale)
    }

    fn feature_value(name: &str, val: Option<&[&N]>, s: &Scope) -> u8 {
        let word = match val {
            Some([only]) => lower(Some(*only)),
            _ => String::new(),
        };
        let bare = strip_min_max(name);
        if bare.strip_prefix("device-").unwrap_or(bare) == "width" {
            let Some(val) = val else {
                return 1;
            };
            let w = s.ctx.width;
            return match length(val) {
                None => 2,
                Some(px) => u8::from(if name.starts_with("min-") {
                    w >= px
                } else if name.starts_with("max-") {
                    w <= px
                } else {
                    w == px
                }),
            };
        }
        match name {
            "prefers-color-scheme" => {
                return match (val.is_some(), word.as_str()) {
                    (false, _) => 1,
                    (true, "dark") => u8::from(prefers_dark(s)),
                    (true, "light") => u8::from(!prefers_dark(s)),
                    _ => 0,
                };
            }
            "prefers-reduced-motion"
            | "prefers-reduced-transparency"
            | "prefers-reduced-data"
            | "prefers-contrast" => return u8::from(word == "no-preference"),
            "forced-colors" | "inverted-colors" => return u8::from(word == "none"),
            "hover" | "any-hover" => {
                return u8::from(if val.is_none() || word == "hover" {
                    s.desktop
                } else {
                    word == "none" && !s.desktop
                });
            }
            "pointer" | "any-pointer" => {
                return u8::from(
                    val.is_none()
                        || if word == "fine" {
                            s.desktop
                        } else {
                            word == "coarse" && !s.desktop
                        },
                );
            }
            _ => {}
        }
        if is_browser_media(name) { 2 } else { 0 }
    }

    fn flip(o: &str) -> String {
        match o.strip_prefix('<') {
            Some(rest) => format!(">{rest}"),
            None => match o.strip_prefix('>') {
                Some(rest) => format!("<{rest}"),
                None => o.to_owned(),
            },
        }
    }

    fn feature(raw: &[N], s: &Scope) -> R<Tri> {
        let t = solid(raw);
        if let Some(head) = t.first().and_then(|n| n.val(K::Ident))
            && (t.len() == 1 || t.get(1).is_some_and(|n| n.k() == K::Colon))
        {
            let name = head.to_lowercase();
            let val: Option<&[&N]> = if t.len() == 1 { None } else { t.get(2..) };
            if val.is_some_and(<[&N]>::is_empty) || !gate(&name, val, s)? {
                return Ok(tri(false));
            }
            let v = feature_value(&name, val, s);
            if v != 2 {
                return Ok(tri(v != 0));
            }
            return Ok(match raw_text(raw, "/") {
                None => tri(false),
                Some(text) => unknown(format!("({text})")),
            });
        }
        // Range syntax. Residual comparisons are written with `>` so no `<` reaches the output.
        if s.fam == Fam::Gmail {
            return Err(CssErr::MediaDrop);
        }
        let Some(at) = t.iter().position(|n| n.k() == K::Ident) else {
            return Ok(tri(false));
        };
        if s.fam == Fam::Yahoo {
            return Ok(tri(false));
        }
        let name = lower(t.get(at).copied());
        let bare = name.strip_prefix("device-").unwrap_or(&name);
        if !(matches!(bare, "width" | "height" | "aspect-ratio") || name == "resolution") {
            return Ok(tri(false));
        }
        let op = |a: Option<&&N>, b: Option<&&N>| -> String {
            match a.and_then(|a| a.val(K::Delim)) {
                Some(v) if "<>=".contains(v) => {
                    if b.is_some_and(|b| b.is_delim("=")) && v != "=" {
                        format!("{v}=")
                    } else {
                        v.to_owned()
                    }
                }
                _ => String::new(),
            }
        };
        let mut comparisons: Vec<(String, &[&N])> = Vec::new();
        if at + 1 < t.len() {
            let o = op(t.get(at + 1), t.get(at + 2));
            if o.is_empty() {
                return Ok(tri(false));
            }
            let rest = t.get(at + 1 + o.len()..).unwrap_or_default();
            comparisons.push((o, rest));
        }
        if at > 0 {
            let two = at >= 2
                && t.get(at - 1).is_some_and(|n| n.is_delim("="))
                && t.get(at - 2).is_some_and(|n| n.delim_in("<>"));
            let o = if two {
                op(t.get(at - 2), t.get(at - 1))
            } else {
                op(t.get(at - 1), None)
            };
            if o.is_empty() {
                return Ok(tri(false));
            }
            let rest = t.get(..at.saturating_sub(o.len())).unwrap_or_default();
            comparisons.push((flip(&o), rest));
        }
        let parts: Vec<Tri> = comparisons
            .iter()
            .map(|(o, val)| {
                if val.is_empty() {
                    return tri(false);
                }
                if name.ends_with("width") {
                    let Some(px) = length(val) else {
                        return tri(false);
                    };
                    let w = s.ctx.width;
                    return tri(match o.as_str() {
                        "<" => w < px,
                        "<=" => w <= px,
                        ">" => w > px,
                        ">=" => w >= px,
                        _ => w == px,
                    });
                }
                let owned: Vec<N> = val.iter().map(|n| (*n).clone()).collect();
                match raw_text(&owned, "/") {
                    None => tri(false),
                    Some(v) if o.starts_with('<') => unknown(format!("({v} {} {name})", flip(o))),
                    Some(v) => unknown(format!("({name} {o} {v})")),
                }
            })
            .collect();
        Ok(and(&parts))
    }

    fn in_parens(n: Option<&N>, s: &Scope) -> R<Tri> {
        let Some(items) = n.and_then(|n| n.open_block(K::LParen)) else {
            return Ok(tri(false));
        };
        let t = solid_owned(items);
        if t.first().is_some_and(|n| n.k() == K::Block)
            || (lower(t.first()) == "not" && t.len() == 2)
        {
            let r = condition(&t, s, true)?;
            return Ok(if r.v == 2 {
                unknown(format!("({})", r.t))
            } else {
                r
            });
        }
        feature(items, s)
    }

    fn condition(t: &[N], s: &Scope, allow_or: bool) -> R<Tri> {
        if t.is_empty() {
            return Ok(tri(false));
        }
        if lower(t.first()) == "not" {
            if s.fam == Fam::Gmail {
                return Err(CssErr::MediaDrop);
            }
            return Ok(if t.len() == 2 {
                not(in_parens(t.get(1), s)?)
            } else {
                tri(false)
            });
        }
        let mut parts = vec![in_parens(t.first(), s)?];
        let mut op = String::new();
        let mut i = 1;
        while i < t.len() {
            let w = lower(t.get(i));
            if (w != "and" && w != "or")
                || (!op.is_empty() && w != op)
                || (w == "or" && !allow_or)
                || i + 1 >= t.len()
            {
                return Ok(tri(false));
            }
            if w == "or" && s.fam == Fam::Gmail {
                return Err(CssErr::MediaDrop);
            }
            op = w;
            parts.push(in_parens(t.get(i + 1), s)?);
            i += 2;
        }
        Ok(if op == "or" { or(&parts) } else { and(&parts) })
    }

    fn media_query(t: &[N], s: &Scope) -> R<Tri> {
        if t.is_empty() {
            return Ok(tri(false));
        }
        let w0 = lower(t.first());
        if w0.is_empty() || (w0 == "not" && t.get(1).is_some_and(|n| n.k() == K::Block)) {
            return condition(t, s, true);
        }
        let (mut i, mut negate, mut kind) = (1, false, w0.clone());
        if w0 == "not" || w0 == "only" {
            if t.get(1).is_none_or(|n| n.k() != K::Ident) {
                return Ok(tri(false));
            }
            negate = w0 == "not";
            kind = lower(t.get(1));
            i = 2;
        }
        if s.fam == Fam::Gmail && (negate || (kind != "all" && kind != "screen")) {
            return Err(CssErr::MediaDrop);
        }
        let mut cond = tri(true);
        if i < t.len() {
            if lower(t.get(i)) != "and" {
                return Ok(tri(false));
            }
            cond = condition(t.get(i + 1..).unwrap_or_default(), s, false)?;
        }
        let matches_type = if s.fam == Fam::Yahoo {
            kind == "screen"
        } else {
            kind == "all" || kind == "screen"
        };
        let r = if matches_type { cond } else { tri(false) };
        Ok(if !negate {
            r
        } else if r.v == 2 {
            unknown(format!("not {} and {}", ident(&kind), r.t))
        } else {
            tri(r.v == 0)
        })
    }

    /// A media query list evaluated for the emulated device and theme: `(keep, residual condition)`.
    fn media(prelude: &[N], s: &Scope, budget: &RenderBudget) -> R<(bool, Option<String>)> {
        if solid(prelude).is_empty() {
            return Ok((true, None));
        }
        // Every query is evaluated first: one Gmail rejects removes the whole rule even when another matches.
        let mut results = Vec::new();
        for q in split_comma(prelude) {
            budget.check_css()?;
            match media_query(&solid_owned(&q), s) {
                Ok(r) => results.push(r),
                Err(CssErr::Timeout) => return Err(CssErr::Timeout),
                Err(_) => return Ok((false, None)),
            }
        }
        if results.iter().any(|r| r.v == 1) {
            return Ok((true, None));
        }
        let residual: Vec<&str> = results
            .iter()
            .filter(|r| r.v == 2)
            .map(|r| r.t.as_str())
            .collect();
        if residual.is_empty() {
            Ok((false, None))
        } else {
            Ok((true, Some(residual.join(","))))
        }
    }

    // ----- Style sheets -----

    fn emit_block(nodes: &[N], s: &Scope, depth: usize, budget: &RenderBudget) -> R<String> {
        if depth > MAX_DEPTH {
            return Err(CssErr::Limit);
        }
        let c = contents(nodes, budget)?;
        let mut parts: Vec<String> = Vec::new();
        for d in &c.decls {
            budget.check_css()?;
            if let Some(t) = filter_decl(d, s)? {
                parts.push(t);
            }
        }
        let mut nested = String::new();
        for r in &c.rules {
            budget.check_css()?;
            // Yahoo and AOL remove nested selectors and apply their declarations to the parent.
            if s.nesting == Nesting::Flatten {
                if let Rule::Style { block, .. } = r {
                    let inner = emit_block(block, s, depth + 1, budget)?;
                    if !inner.is_empty() {
                        parts.push(inner);
                    }
                }
                continue;
            }
            if s.nesting != Nesting::Keep {
                continue;
            }
            match r {
                Rule::Style { prelude, block } => {
                    if let Some(sel) = selectors(prelude, s, true) {
                        let inner = emit_block(block, s, depth + 1, budget)?;
                        if !inner.is_empty() {
                            nested.push_str(&format!("{sel}{{{inner}}}"));
                        }
                    }
                }
                Rule::At {
                    name,
                    prelude,
                    block: Some(block),
                } if name == "media" && !no(s, "css-at-media") => {
                    let (keep, cond) = media(prelude, s, budget)?;
                    let inner = if keep {
                        emit_block(block, s, depth + 1, budget)?
                    } else {
                        String::new()
                    };
                    if !inner.is_empty() {
                        match cond {
                            None => nested.push_str(&format!("&{{{inner}}}")),
                            Some(cond) => nested.push_str(&format!("@media {cond}{{{inner}}}")),
                        }
                    }
                }
                Rule::At { .. } => {}
            }
        }
        let separator = if !nested.is_empty() && !parts.is_empty() {
            ";"
        } else {
            ""
        };
        Ok(format!("{}{separator}{nested}", parts.join(";")))
    }

    fn keyframes(
        prelude: &[N],
        block: Option<&[N]>,
        s: &Scope,
        depth: usize,
        budget: &RenderBudget,
    ) -> R<String> {
        let Some(block) = block else {
            return Ok(String::new());
        };
        if no(s, "css-at-keyframes") {
            return Ok(String::new());
        }
        let head = solid(prelude);
        let [only] = head.as_slice() else {
            return Ok(String::new());
        };
        let name = match only.tok() {
            Some(t) if t.kind == K::Ident => ident(&t.value),
            Some(t) if t.kind == K::Str => string(&t.value),
            _ => return Ok(String::new()),
        };
        let mut frames = s.clone();
        frames.nesting = Nesting::Drop;
        let mut out = String::new();
        for f in rules(block, false, budget)? {
            budget.check_css()?;
            let Rule::Style { prelude, block } = f else {
                continue;
            };
            let mut stops: Vec<String> = Vec::new();
            for part in split_comma(&prelude) {
                let p = solid(&part);
                let stop = match p.as_slice() {
                    [n] => match n.tok() {
                        Some(t) if t.kind == K::Percentage && t.num >= 0.0 && t.num <= 100.0 => {
                            Some(number(t))
                        }
                        _ => {
                            let word = lower(Some(*n));
                            (word == "from" || word == "to").then_some(word)
                        }
                    },
                    _ => None,
                };
                match stop {
                    Some(stop) => stops.push(stop),
                    None => {
                        stops.clear();
                        break;
                    }
                }
            }
            let body = if stops.is_empty() {
                String::new()
            } else {
                emit_block(&block, &frames, depth + 1, budget)?
            };
            if !body.is_empty() {
                out.push_str(&format!("{}{{{body}}}", stops.join(",")));
            }
        }
        Ok(if out.is_empty() {
            String::new()
        } else {
            format!("@keyframes {name}{{{out}}}")
        })
    }

    fn emit_rules(
        list: &[Rule],
        s: &Scope,
        depth: usize,
        in_media: bool,
        budget: &RenderBudget,
    ) -> R<String> {
        if depth > MAX_DEPTH {
            return Err(CssErr::Limit);
        }
        let mut out = String::new();
        let mut units = 0usize;
        for r in list {
            budget.check_css()?;
            let piece = match r {
                Rule::Style { prelude, block } => match selectors(prelude, s, false) {
                    None => String::new(),
                    Some(sel) => {
                        let body = emit_block(block, s, depth + 1, budget)?;
                        if body.is_empty() {
                            String::new()
                        } else {
                            format!("{sel}{{{body}}}")
                        }
                    }
                },
                Rule::At {
                    name,
                    prelude,
                    block: Some(block),
                } if name == "media" => {
                    // caniemail css-at-media #10: Outlook removes nested media queries.
                    if no(s, "css-at-media") || (in_media && s.fam == Fam::Outlook) {
                        continue;
                    }
                    let (keep, cond) = media(prelude, s, budget)?;
                    let inner = if keep {
                        emit_rules(&rules(block, false, budget)?, s, depth + 1, true, budget)?
                    } else {
                        String::new()
                    };
                    match cond {
                        _ if inner.is_empty() => String::new(),
                        None => inner,
                        Some(cond) => format!("@media {cond}{{{inner}}}"),
                    }
                }
                Rule::At {
                    name,
                    prelude,
                    block: Some(block),
                } if name == "supports" => {
                    let cond = if no(s, "css-at-supports") {
                        None
                    } else {
                        raw_text(prelude, "")
                    };
                    match cond.filter(|cond| !cond.is_empty()) {
                        None => String::new(),
                        Some(cond) => {
                            let inner = emit_rules(
                                &rules(block, false, budget)?,
                                s,
                                depth + 1,
                                in_media,
                                budget,
                            )?;
                            if inner.is_empty() {
                                String::new()
                            } else {
                                format!("@supports {cond}{{{inner}}}")
                            }
                        }
                    }
                }
                Rule::At {
                    name,
                    prelude,
                    block,
                } if name == "keyframes" || name == "-webkit-keyframes" => {
                    keyframes(prelude, block.as_deref(), s, depth, budget)?
                }
                // @font-face, @import and every other at-rule would load or declare outside resources: omitted.
                Rule::At { .. } => String::new(),
            };
            units += u16len(&piece);
            out.push_str(&piece);
            if units > MAX_OUTPUT {
                return Err(CssErr::Limit);
            }
        }
        Ok(out)
    }

    fn has_at(nodes: &[N]) -> bool {
        nodes
            .iter()
            .any(|n| n.k() == K::At || n.items().is_some_and(has_at))
    }

    fn gmail_rejects(list: &[Rule], budget: &RenderBudget) -> R<bool> {
        fn rejects(r: &Rule, budget: &RenderBudget) -> R<bool> {
            budget.check_css()?;
            match r {
                Rule::At { name, block, .. } => {
                    let Some(block) = block.as_ref() else {
                        return Ok(false);
                    };
                    if has_at(block) {
                        return Ok(true);
                    }
                    if name == "media" {
                        for inner in rules(block, false, budget)? {
                            if rejects(&inner, budget)? {
                                return Ok(true);
                            }
                        }
                    }
                    Ok(false)
                }
                Rule::Style { prelude, block } => {
                    if prelude.iter().any(|n| {
                        matches!(n.k(), K::RBrace | K::RBrack | K::RParen | K::Bad)
                            || n.open_block(K::LParen).is_some()
                    }) {
                        return Ok(true);
                    }
                    // Nesting: an at-rule or block inside a rule.
                    if block.iter().any(|n| n.open_block(K::LBrace).is_some()) || has_at(block) {
                        return Ok(true);
                    }
                    let c = contents(block, budget)?;
                    Ok(c.malformed || c.decls.iter().any(gmail_fatal))
                }
            }
        }
        for r in list {
            if rejects(r, budget)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Outlook.com drops every style after two adjacent closing braces.
    fn truncate_at_double_brace(mut tokens: Vec<Tok>) -> Vec<Tok> {
        let cut = (1..tokens.len()).find(|&i| match (tokens.get(i - 1), tokens.get(i)) {
            (Some(a), Some(b)) => a.kind == K::RBrace && b.kind == K::RBrace && b.at == a.at + 1,
            _ => false,
        });
        if let Some(i) = cut {
            tokens.truncate(i + 1);
        }
        tokens
    }

    /// `Limit` empties the result, as the origin's catch does; `Crash` and `Timeout` escape.
    fn settle(result: R<String>) -> R<String> {
        match result {
            Err(error @ (CssErr::Crash | CssErr::Timeout)) => Err(error),
            Err(_) => Ok(String::new()),
            Ok(text) => Ok(text),
        }
    }

    #[cfg(test)]
    pub(super) fn stylesheet(css: &str, ctx: &Ctx) -> R<String> {
        stylesheet_with_budget(css, ctx, &RenderBudget::unbounded())
    }

    /// A `<style>` sheet as the client applies it, scoped and renamed for the emulated container.
    pub(super) fn stylesheet_with_budget(css: &str, ctx: &Ctx, budget: &RenderBudget) -> R<String> {
        let s = scope(ctx, false);
        // caniemail html-style: no <style> with non-Google accounts in the Gmail apps.
        if s.ganga || no(&s, "html-style") || u16len(css) > MAX_SHEET {
            return Ok(String::new());
        }
        let run = || -> R<String> {
            let mut tokens = tokenize(css, None, budget)?;
            if matches!(
                super::client_name(s.client),
                "outlook-web" | "outlook-new-windows"
            ) {
                tokens = truncate_at_double_brace(tokens);
            }
            let list = rules(&components(tokens, budget)?, true, budget)?;
            if s.fam == Fam::Gmail && gmail_rejects(&list, budget)? {
                return Ok(String::new());
            }
            emit_rules(&list, &s, 0, false, budget)
        };
        settle(run())
    }

    #[cfg(test)]
    pub(super) fn declarations(css: &str, ctx: &Ctx) -> R<String> {
        declarations_with_budget(css, ctx, &RenderBudget::unbounded())
    }

    /// A `style` attribute as the client applies it; empty when it keeps nothing.
    pub(super) fn declarations_with_budget(
        css: &str,
        ctx: &Ctx,
        budget: &RenderBudget,
    ) -> R<String> {
        if u16len(css) > MAX_INLINE {
            return Ok(String::new());
        }
        let s = scope(ctx, true);
        let run = || -> R<String> {
            let tokens = tokenize(css, None, budget)?;
            let c = contents(&components(tokens, budget)?, budget)?;
            if s.fam == Fam::Gmail
                && (c.malformed || !c.rules.is_empty() || c.decls.iter().any(gmail_fatal))
            {
                return Ok(String::new());
            }
            let mut kept = Vec::new();
            for d in &c.decls {
                budget.check_css()?;
                if let Some(t) = filter_decl(d, &s)? {
                    kept.push(t);
                }
            }
            Ok(kept.join(";"))
        };
        settle(run())
    }

    // ----- Feature collection -----

    fn collect_block(
        nodes: &[N],
        found: &mut BTreeSet<String>,
        depth: usize,
        budget: &RenderBudget,
    ) -> R<()> {
        let c = contents(nodes, budget)?;
        for d in &c.decls {
            budget.check_css()?;
            found.extend(decl_keys(&d.name, &d.value, d.important));
        }
        if !c.rules.is_empty() && depth > 0 {
            found.insert("css-nesting".to_owned());
        }
        collect_rules(&c.rules, found, depth, true, budget)
    }

    /// `in_style`: the rules are nested in a style rule, so group rules hold declarations as well as rules.
    fn collect_rules(
        list: &[Rule],
        found: &mut BTreeSet<String>,
        depth: usize,
        in_style: bool,
        budget: &RenderBudget,
    ) -> R<()> {
        fn walk(nodes: &[N], found: &mut BTreeSet<String>, budget: &RenderBudget) -> R<()> {
            for n in nodes {
                budget.check_css()?;
                if let Some(v) = n.val(K::Ident) {
                    let key = media_key(&v.to_lowercase());
                    if !key.is_empty() {
                        found.insert(key.to_owned());
                    }
                } else if let N::Block { items, .. } = n {
                    walk(items, found, budget)?;
                }
            }
            Ok(())
        }
        if depth > MAX_DEPTH {
            return Err(CssErr::Limit);
        }
        for r in list {
            budget.check_css()?;
            let (name, prelude, block) = match r {
                Rule::Style { prelude, block } => {
                    if let Some(sel) = parse_list(prelude, in_style) {
                        selector_keys(&sel, found);
                    }
                    collect_block(block, found, depth + 1, budget)?;
                    continue;
                }
                Rule::At {
                    name,
                    prelude,
                    block,
                } => (name.as_str(), prelude, block.as_deref()),
            };
            match name {
                "media" => {
                    found.insert("css-at-media".to_owned());
                    walk(prelude, found, budget)?;
                }
                "font-face" => {
                    found.insert("css-at-font-face".to_owned());
                }
                "import" => {
                    found.insert("css-at-import".to_owned());
                    continue;
                }
                "supports" => {
                    found.insert("css-at-supports".to_owned());
                }
                "keyframes" | "-webkit-keyframes" => {
                    found.insert("css-at-keyframes".to_owned());
                    if let Some(block) = block {
                        for f in rules(block, false, budget)? {
                            budget.check_css()?;
                            if let Rule::Style { block, .. } = f {
                                collect_block(&block, found, depth + 1, budget)?;
                            }
                        }
                    }
                    continue;
                }
                _ => {}
            }
            let Some(block) = block else {
                continue;
            };
            if name == "font-face" || in_style {
                collect_block(block, found, depth + 1, budget)?;
            } else {
                collect_rules(
                    &rules(block, false, budget)?,
                    found,
                    depth + 1,
                    false,
                    budget,
                )?;
            }
        }
        Ok(())
    }

    /// Adds the caniemail feature keys a sheet (or `style` attribute) uses, from parsed syntax.
    pub(super) fn collect_css(
        css: &str,
        inline: bool,
        found: &mut BTreeSet<String>,
        budget: &RenderBudget,
    ) -> R<()> {
        if u16len(css) > if inline { MAX_INLINE } else { MAX_SHEET } {
            return Ok(());
        }
        let mut comments = false;
        let nodes = match tokenize(css, Some(&mut comments), budget)
            .and_then(|tokens| components(tokens, budget))
        {
            Ok(nodes) => nodes,
            Err(CssErr::Timeout) => return Err(CssErr::Timeout),
            Err(_) => return Ok(()),
        };
        if comments {
            found.insert("css-comments".to_owned());
        }
        // A `Limit` part-way leaves the keys found so far, as the origin's catch does.
        let outcome = if inline {
            collect_block(&nodes, found, 0, budget)
        } else {
            let list = match rules(&nodes, true, budget) {
                Ok(list) => list,
                Err(CssErr::Timeout) => return Err(CssErr::Timeout),
                Err(_) => return Ok(()),
            };
            collect_rules(&list, found, 0, false, budget)
        };
        match outcome {
            Err(CssErr::Timeout) => Err(CssErr::Timeout),
            _ => Ok(()),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const CSP_META: &str = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; form-action 'none'; base-uri 'none'; connect-src 'none'\"><meta name=\"referrer\" content=\"no-referrer\">";

    fn options(clients: &[&str], dark: bool, device: Option<Device>) -> PreviewOptions {
        PreviewOptions {
            clients: clients.iter().filter_map(|c| client_index(c)).collect(),
            dark,
            device,
        }
    }

    #[test]
    fn statements_use_every_parameter() {
        for statement in statements() {
            assert!(
                statement.name.starts_with("write_w2g_"),
                "{}",
                statement.name
            );
            for n in 1..=statement.params.len() {
                assert!(
                    statement.sql.contains(&format!("${n}")),
                    "{} misses ${n}",
                    statement.name
                );
            }
        }
    }

    #[test]
    fn the_matrix_loads_every_client_column() {
        assert_eq!(
            support("html-p", client_index("outlook-new-windows").unwrap_or(99)),
            Sup::Unknown
        );
        assert_eq!(support("css-display-flex", OUTLOOK_CLASSIC), Sup::No);
        assert_eq!(support("amp", 0), Sup::Yes);
        assert_eq!(support("no-such-feature", 0), Sup::Unknown);
        assert!(MATRIX.len() > 200);
    }

    #[test]
    fn golden_prev1_gmail_web_and_classic_outlook() {
        let previews = emulate_many(
            "<p style=\"display:flex;color:#111\">Hello https://example.com</p>",
            &options(&["gmail-web", "outlook-classic-windows"], false, None),
        )
        .unwrap_or_default();
        let expected = format!(
            "{{\"previews\":[{{\"client\":\"gmail-web\",\"html\":{},\"issues\":[]}},{{\"client\":\"outlook-classic-windows\",\"html\":\"\",\"issues\":[{{\"feature\":\"css-display\",\"clients\":[\"outlook-classic-windows\"],\"severity\":\"warning\"}},{{\"feature\":\"css-display-flex\",\"clients\":[\"outlook-classic-windows\"],\"severity\":\"error\"}}]}}]}}",
            serde_json::to_string(&format!(
                "<!doctype html><html><head>{CSP_META}<meta name=\"viewport\" content=\"width=800,initial-scale=1\"><style>body{{margin:0;font:13px/1.5 Arial,Helvetica,sans-serif;background-color:#ffffff;color:#222222;}}.msg4142466614215349360{{position:relative;overflow:auto hidden}}:where(a[role=link]){{color:#1155cc;text-decoration:underline}}\n</style></head><body><div class=\"msg4142466614215349360\"><div class=\"bane-mail-body\"><p style=\"display:flex;color:#111\">Hello <a role=\"link\">https://example.com</a></p></div></div></body></html>"
            ))
            .unwrap_or_default()
        );
        assert_eq!(previews_json(&previews), expected);
    }

    #[test]
    fn golden_prev2_outlook_web_dark_mobile() {
        let previews = emulate_many(
            "<!doctype html><html><head><style>.btn{background-color:#ffffff;color:#000000;border-radius:4px}</style></head><body><a class=\"btn\" href=\"https://example.com\">Go</a></body></html>",
            &options(&["outlook-web"], true, Some(Device::Mobile)),
        )
        .unwrap_or_default();
        assert_eq!(previews.len(), 1);
        let html = previews.first().map(|p| p.html.clone()).unwrap_or_default();
        assert_eq!(
            html,
            format!(
                "<!doctype html><html><head>{CSP_META}<meta name=\"viewport\" content=\"width=375,initial-scale=1\"><style>body{{margin:0;font:15px \"Segoe UI\",\"Segoe UI Web (West European)\",-apple-system,system-ui,Roboto,\"Helvetica Neue\",sans-serif;background-color:#333333;color:#ffffff;}}:where(a[role=link]){{color:#1155cc;text-decoration:underline}}\n.rps_ca92 .x_btn{{background-color:#333333;color:#ffffff;border-radius:4px}}</style></head><body><div class=\"rps_ca92\"><div class=\"bane-mail-body\"><a role=\"link\" class=\"x_btn\">Go</a></div></div></body></html>"
            )
        );
        assert!(previews.first().is_some_and(|p| p.issues.is_empty()));
    }

    #[test]
    fn golden_prev3_apple_mail_ios() {
        let previews = emulate_many(
            "<p>Plain &amp; safe</p>",
            &options(&["apple-mail-ios"], false, None),
        )
        .unwrap_or_default();
        let html = previews.first().map(|p| p.html.clone()).unwrap_or_default();
        assert_eq!(
            html,
            format!(
                "<!doctype html><html class=\"bane-apple-mail-ios\"><head>{CSP_META}<meta name=\"viewport\" content=\"width=375,initial-scale=1\"><style>body{{margin:8px;overflow-wrap:break-word;background-color:#ffffff;color:#000000;}}:where(a[role=link]){{color:#1155cc;text-decoration:underline}}\n</style></head><body><p>Plain &amp; safe</p></body></html>"
            )
        );
    }

    #[test]
    fn preview_limits_are_the_origins() {
        let big = "a".repeat(MAX_BYTES + 1);
        assert_eq!(
            emulate_many(&big, &options(&["gmail-web"], false, None)),
            Err(PreviewErr::Limit(LIMIT_SIZE))
        );
        let deep = "<div>".repeat(400);
        assert_eq!(
            emulate_many(&deep, &options(&["gmail-web"], false, None)),
            Err(PreviewErr::Limit(LIMIT_TREE))
        );
    }

    #[test]
    fn prepare_preview_is_strict() {
        let parse = |body: &str| match serde_json::from_str::<Value>(body) {
            Ok(Value::Object(input)) => prepare_preview(&input),
            _ => None,
        };
        assert!(matches!(
            parse(r#"{"html":"<p>x</p>","clients":["gmail-web"],"theme":"light"}"#),
            Some(Command::PreviewHtml { .. })
        ));
        assert!(matches!(
            parse(
                r#"{"emailId":"em_1","clients":["gmail-web","aol-web"],"theme":"dark","device":"mobile"}"#
            ),
            Some(Command::PreviewEmail { .. })
        ));
        for refused in [
            r#"{"html":"","clients":["gmail-web"],"theme":"light"}"#,
            r#"{"html":"x","emailId":"em_1","clients":["gmail-web"],"theme":"light"}"#,
            r#"{"html":"x","clients":[],"theme":"light"}"#,
            r#"{"html":"x","clients":["gmail-web","gmail-web"],"theme":"light"}"#,
            r#"{"html":"x","clients":["thunderbird"],"theme":"light"}"#,
            r#"{"html":"x","clients":["gmail-web"],"theme":"sepia"}"#,
            r#"{"html":"x","clients":["gmail-web"],"theme":"light","device":null}"#,
            r#"{"html":"x","clients":["gmail-web"],"theme":"light","extra":1}"#,
            r#"{"html":"x","clients":["gmail-web"]}"#,
            r#"{"clients":["gmail-web"],"theme":"light"}"#,
        ] {
            assert!(parse(refused).is_none(), "{refused}");
        }
    }

    #[test]
    fn css_serialization_and_colors() {
        let ctx = css::Ctx {
            client: client_index("yahoo-web").unwrap_or(99),
            dark: false,
            light_only: false,
            apple_color_scheme: false,
            width: 800.0,
        };
        // Yahoo rewrites height to min-height and keeps only screen and width queries.
        assert_eq!(
            css::declarations("HEIGHT: 10px; color: red", &ctx),
            Ok("min-height:10px;color:red".to_owned())
        );
        assert_eq!(
            css::stylesheet(
                "@media screen and (max-width:900px){.a{color:red}} @media print{.b{color:blue}}",
                &ctx
            ),
            Ok(".yiv2642609066 .yiv2642609066a{color:red}".to_owned())
        );
        let dark = css::Ctx {
            client: OUTLOOK_WEB,
            dark: true,
            ..ctx
        };
        assert_eq!(
            css::color("#ffffff", "background-color", &dark),
            Ok("#333333".to_owned())
        );
        assert_eq!(
            css::color("ffffff", "bgcolor", &dark),
            Ok("#333333".to_owned())
        );
        assert_eq!(
            css::color("#000000", "color", &dark),
            Ok("#ffffff".to_owned())
        );
        // An hsl() hue that is not a finite angle is the origin's TypeError.
        assert_eq!(
            css::color("hsl(10%,10%,10%)", "color", &dark),
            Err(css::CssErr::Crash)
        );
    }

    #[test]
    fn gmail_autolinks_never_carry_a_destination() {
        // Matches api/src/email-preview/index.ts:34: greedy `[^\s<>"']*` keeps `),` inside a path/query,
        // while a bare domain leaves trailing punctuation outside the link.
        assert_eq!(
            gmail_text("see (example.com/a?b=1&c=2), ok <b>"),
            "see (<a role=\"link\">example.com/a?b=1&amp;c=2),</a> ok &lt;b&gt;"
        );
        assert_eq!(
            gmail_text("see (example.com), ok"),
            "see (<a role=\"link\">example.com</a>), ok"
        );
        assert_eq!(gmail_text("plain words"), "plain words");
    }

    #[test]
    fn outlook_originals_follow_the_origin_pattern() {
        assert_eq!(
            style_originals("color:#fff;background-color: rgb(1, 2, 3) !important; color: RED"),
            vec![
                ("color", "RED".to_owned()),
                ("background-color", "rgb(1, 2, 3)".to_owned())
            ]
        );
        assert!(style_originals("border-color:red").is_empty());
    }

    #[test]
    fn conditional_comments_are_read_for_classic_outlook() {
        assert_eq!(
            mso_conditional("[if gte mso 9]><table></table><![endif]"),
            Some("<table></table>")
        );
        assert_eq!(mso_conditional("[if !mso]><p>x</p><![endif]"), None);
        assert_eq!(mso_conditional(" [IF MSO]>x<![ENDIF] "), Some("x"));
    }

    #[test]
    fn lint_html_and_unbounded_render_budget_respect_active_html_budget() {
        let doc = parse_document("<style>p{color:red}</style><p>hi</p>", true).expect("parse");
        let cancelled = Arc::new(AtomicBool::new(true));
        let res = crate::html::with_budget(None, Some(cancelled), || {
            analyze(&doc, true, &RenderBudget::unbounded())
        });
        assert!(matches!(res, Err(PreviewErr::Limit(_))));
        assert!(analyze(&doc, true, &RenderBudget::unbounded()).is_ok());
    }

    #[test]
    fn workspace_slots_reject_same_workspace_allow_others_and_clean_up_on_panic() {
        let slots = WorkspaceSlots::with_limits(2, MAX_WORKSPACE_SLOTS);
        assert_eq!(slots.len(), 0);
        let ws1_a = slots.try_acquire("ws_1").unwrap();
        let ws1_b = slots.try_acquire("ws_1").unwrap();
        assert_eq!(slots.len(), 1);
        assert!(slots.try_acquire("ws_1").is_none());
        let ws2 = slots.try_acquire("ws_2").unwrap();
        assert_eq!(slots.len(), 2);
        drop(ws1_a);
        assert_eq!(slots.len(), 2);
        let ws1_c = slots.try_acquire("ws_1").unwrap();
        assert!(slots.try_acquire("ws_1").is_none());
        drop(ws2);
        assert_eq!(slots.len(), 1);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = ws1_b;
            panic!("boom");
        }));
        assert!(panicked.is_err());
        assert_eq!(slots.len(), 1);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = ws1_c;
            panic!("boom");
        }));
        assert!(panicked.is_err());
        assert_eq!(slots.len(), 0);
        assert!(slots.try_acquire("ws_1").is_some());

        // Map cap rejects new workspaces once full while keeping existing workspaces usable.
        let capped = WorkspaceSlots::with_limits(2, 2);
        let a1 = capped.try_acquire("ws_a").unwrap();
        let b1 = capped.try_acquire("ws_b").unwrap();
        assert!(capped.try_acquire("ws_c").is_none());
        let a2 = capped.try_acquire("ws_a").unwrap();
        assert!(capped.try_acquire("ws_a").is_none());
        drop(b1);
        assert_eq!(capped.len(), 1);
        let c1 = capped.try_acquire("ws_c").unwrap();
        drop((a1, a2, c1));
        assert_eq!(capped.len(), 0);
    }

    #[tokio::test]
    async fn run_preview_bounded_enforces_slots_deadline_and_cancel_on_drop() {
        let slots = WorkspaceSlots::with_limits(2, MAX_WORKSPACE_SLOTS);
        let global = Arc::new(Semaphore::new(1));
        assert_eq!(PER_WORKSPACE, 4);
        assert_eq!(PREVIEW_CONCURRENCY, 8);

        // Up to two per workspace succeed on this configured pool; the third fails with 503 PREVIEW_BUSY.
        let held_ws_1 = slots.try_acquire("ws_1").unwrap();
        assert_eq!(
            run_preview_bounded(
                &slots,
                &global,
                "ws_1",
                Duration::from_millis(50),
                Duration::from_millis(50),
                Duration::from_millis(200),
                |_| Ok(7),
            )
            .await
            .unwrap(),
            7
        );
        let held_ws_2 = slots.try_acquire("ws_1").unwrap();
        let same_err = run_preview_bounded::<(), _>(
            &slots,
            &global,
            "ws_1",
            Duration::from_millis(50),
            Duration::from_millis(50),
            Duration::from_millis(200),
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        assert_eq!(same_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(same_err.code, "PREVIEW_BUSY");
        assert_eq!(same_err.retry_after, Some("1"));
        assert_eq!(
            run_preview_bounded(
                &slots,
                &global,
                "ws_2",
                Duration::from_millis(50),
                Duration::from_millis(50),
                Duration::from_millis(200),
                |_| Ok(42),
            )
            .await
            .unwrap(),
            42
        );
        drop((held_ws_1, held_ws_2));
        assert_eq!(slots.len(), 0);

        // New workspace rejected with 503 PREVIEW_BUSY when the workspace map cap is reached.
        let capped = WorkspaceSlots::with_limits(PER_WORKSPACE, 1);
        let _held_cap = capped.try_acquire("ws_1").unwrap();
        let cap_err = run_preview_bounded::<(), _>(
            &capped,
            &global,
            "ws_2",
            Duration::from_millis(50),
            Duration::from_millis(50),
            Duration::from_millis(200),
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        assert_eq!(cap_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(cap_err.code, "PREVIEW_BUSY");
        assert_eq!(cap_err.retry_after, Some("1"));

        // Inner deadline returns 413 EMAIL_PREVIEW_LIMIT_EXCEEDED.
        let err = run_preview_bounded::<(), _>(
            &slots,
            &global,
            "ws_a",
            Duration::from_millis(50),
            Duration::from_millis(10),
            Duration::from_millis(500),
            |budget| loop {
                budget.check().map_err(preview_failure)?;
                std::hint::spin_loop();
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code, "EMAIL_PREVIEW_LIMIT_EXCEEDED");
        assert_eq!(slots.len(), 0);

        // Dropping the caller future trips CancelOnDrop and wakes the blocking thread.
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let observed = Arc::new(AtomicBool::new(false));
        let observed_clone = Arc::clone(&observed);
        let worker_slots = Arc::new(WorkspaceSlots::new());
        let worker_slots_clone = Arc::clone(&worker_slots);
        let worker_global = Arc::clone(&global);
        let handle = tokio::spawn(async move {
            run_preview_bounded::<(), _>(
                &worker_slots_clone,
                &worker_global,
                "ws_b",
                Duration::from_millis(50),
                Duration::from_secs(5),
                Duration::from_secs(5),
                move |budget| {
                    started_tx.send(()).unwrap();
                    while !budget.is_cancelled_now() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    observed_clone.store(true, Ordering::Relaxed);
                    done_tx.send(()).unwrap();
                    Err(preview_timeout())
                },
            )
            .await
        });
        started_rx.await.unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(observed.load(Ordering::Relaxed));

        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while worker_slots.len() > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(worker_slots.len(), 0);

        // Global semaphore contention returns 503 Retry-After: 1 and cleans up the workspace slot.
        let _permit = Arc::clone(&global).acquire_owned().await.unwrap();
        let busy = run_preview_bounded::<(), _>(
            &slots,
            &global,
            "ws_c",
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_millis(200),
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.code, "PREVIEW_BUSY");
        assert_eq!(busy.retry_after, Some("1"));
        assert_eq!(slots.len(), 0);
    }

    #[test]
    fn preview_handles_64kb_paragraph_stress_and_dotted_extension_and_cancellation() {
        // Repeated .a? followed by a line break stays linear and matches JS trailing-line semantics.
        assert_eq!(dotted_extension("photo.png?v=1"), Some("png"));
        assert_eq!(dotted_extension("photo.png?v=1\n"), None);
        assert_eq!(dotted_extension("photo.png\nnext.webp#top"), Some("webp"));
        let repeated = format!("{}\n", ".a?".repeat(20_000));
        let started = std::time::Instant::now();
        assert_eq!(dotted_extension(&repeated), None);
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "dotted_extension took {:?}",
            started.elapsed()
        );

        // Pre-cancelled budget stops inspect/render/css immediately with LIMIT_TIMEOUT.
        let cancelled = RenderBudget::bounded(
            std::time::Instant::now() + Duration::from_secs(10),
            Arc::new(AtomicBool::new(true)),
        );
        assert_eq!(
            emulate_many_with_budget(
                "<style>.a{color:red}</style><p>hi</p>",
                &options(&["gmail-web"], false, None),
                &cancelled,
            ),
            Err(PreviewErr::Limit(LIMIT_TIMEOUT))
        );
        assert_eq!(
            css::stylesheet_with_budget(
                ".a{color:red}",
                &css::Ctx {
                    client: OUTLOOK_WEB,
                    dark: false,
                    light_only: false,
                    apple_color_scheme: false,
                    width: 800.0,
                },
                &cancelled,
            ),
            Err(css::CssErr::Timeout)
        );

        // 64 KiB repeated <p> input exceeding MAX_NODES returns LIMIT_TREE cleanly without panicking.
        let budget_p = "<p>".repeat(21_846);
        assert!(budget_p.len() > 64 * 1024);
        assert_eq!(
            emulate_many(&budget_p, &options(&["gmail-web"], false, None)),
            Err(PreviewErr::Limit(LIMIT_TREE))
        );
    }
}
