//! Shared mailbox send helpers (`api/src/mailbox/send.ts:192-430`,
//! `api/src/sending/front-door.ts:738-796`, `api/src/sending/scope.ts:39-46`).
//!
//! Classifier screening runs strictly outside database transactions via [`prescreen_mailbox_send`].
//! [`send_from_mailbox`] runs inside the caller's `WriteTx` and never issues a live classifier HTTP
//! call under locks (holding unscreened mail for `screenHeldMail` on any prescreen miss).
//! SQL statement prefix: `send_r8b_mbx_`.
//!
//! Both passes build each message the same way (`queueMailboxEmail`): the header and field checks,
//! the bulk evidence, the screen's size measure, `send_admission`, recipient eligibility and the
//! content policy. The pass before the locks then asks the classifier and keeps its verdicts by
//! verdict key; the pass under the locks only looks a verdict up by that key.
//!
//! HTML bodies must be validated and screened strictly outside transactions (via
//! [`prescreen_mailbox_send`] or [`precompute_html_only`]): [`Pass::Locked`] never parses HTML and
//! returns [`MailboxSendError::HtmlCacheMiss`] on any miss so the caller can roll back, precompute
//! outside the transaction, and retry. Attachments, built-in domain senders and RFC 2047 encoded
//! display names are refused here fail-closed.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::clock;
use crate::config::{HostedSendConfig, Owned, ScreenMode};
use crate::db::{self, Database, DbError, Statement, WriteTx, column};
use crate::emails::Outcome;
use crate::html_screen::{self, HtmlScreenError, ReadHtmlError, ValidateHtmlError};
use crate::log;
use crate::reads::SharedState;
use crate::respond::{Failure, RequestId};
use crate::writes;

use super::hosted_direct::{self, RenderedRefusal};
use super::jevf::{
    self, ScreenCallContext, ScreenError, ScreenOptions, ScreenRefusal, ScreenRequest,
    ScreenResult, ScreenScope, ScreenSnapshot,
};
use super::overrides::{
    self, CachedOverride, ClassifierMode, ContentRules, ContentRulesMode, OverrideExec,
    PolicyConfig, PolicyInput, ScreenPolicyOverrides,
};
use super::screen_pool::{self, SendScreenBudget};

/// What `sealCapabilities` writes in place of a single-use capability.
const WITHHELD: &str = "[link withheld: only the recipient can use it]";
/// `DEFAULT_SEND_LIMITS.perRecipientPerHour` (`api/src/mailbox/send.ts:37`).
const DEFAULT_PER_RECIPIENT_PER_HOUR: i64 = 20;
/// `DEFAULT_SEND_LIMITS.perThreadPer10Minutes` (`api/src/mailbox/send.ts:37`).
const DEFAULT_PER_THREAD_PER_10_MINUTES: i64 = 10;
/// SES takes 50 recipients a message (`api/src/mailbox/send.ts:255 envelopeParts`).
const MAX_RECIPIENTS: usize = 50;
/// `api/src/sending/mime.ts:89 sesHeaders`.
const MAX_HEADERS: usize = 15;
/// `api/src/sending/schemas.ts:38 MAX_BODY`, in UTF-16 code units.
const MAX_BODY_CHARS: usize = 512 * 1024;
/// Why a message with no verdict under the send locks is held (`front-door.ts:397`).
const NO_VERDICT: &str = "No verdict for this content was asked before the send locks.";

/// `mailboxes.kind` (`api/src/db/mailbox.ts:72`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MailboxKind {
    Address,
    Inbox,
}

/// `mailboxes.retention_mode` (`api/src/db/mailbox.ts:74`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetentionMode {
    Default,
    Forever,
    Ephemeral,
}

/// `mailboxes.send_limits` (`api/src/db/mailbox.ts:36`, `api/src/mailbox/send.ts:37`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SendLimits {
    pub(crate) per_hour: Option<i32>,
    pub(crate) per_day: Option<i32>,
    pub(crate) per_recipient_per_hour: Option<i32>,
    pub(crate) per_thread_per_10_minutes: Option<i32>,
}

/// Projection of `mailboxes` (`api/src/db/mailbox.ts:65-76`) used by mailbox send paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MailboxRow {
    pub(crate) id: String,
    pub(crate) workspace_id: String,
    pub(crate) domain_id: String,
    pub(crate) address: String,
    pub(crate) display_name: Option<String>,
    pub(crate) kind: MailboxKind,
    pub(crate) retention_mode: RetentionMode,
    pub(crate) send_limits: SendLimits,
    pub(crate) expires_at: Option<String>,
    pub(crate) delete_after: Option<String>,
}

/// Caller identity passed into `prescreen_mailbox_send` and `send_from_mailbox`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MailboxActor {
    pub(crate) workspace_id: String,
    pub(crate) key_id: String,
    #[allow(dead_code)] // Read by the route handlers that authorize the caller.
    pub(crate) permissions: Vec<String>,
    pub(crate) domains: Vec<String>,
    pub(crate) sender_id: Option<String>,
}

/// `MailHeader` (`api/src/db/mailbox.ts:18`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MailHeader {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// `MailAddress` (`api/src/db/mailbox.ts:17`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MailAddress {
    pub(crate) name: Option<String>,
    pub(crate) address: String,
}

/// RFC 3834 `Auto-Submitted` value (`api/src/mailbox/send.ts:201`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutoSubmitted {
    AutoGenerated,
    AutoReplied,
}

impl AutoSubmitted {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::AutoGenerated => "auto-generated",
            Self::AutoReplied => "auto-replied",
        }
    }
}

/// Thread-reply provenance for `builtinReplyException` (`api/src/sending/front-door.ts:740`).
#[allow(dead_code)] // Built-in domain senders are answered by the TypeScript origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuiltinReply {
    pub(crate) message_id: String,
    pub(crate) mailbox_id: String,
}

/// Resolved attachment metadata (`api/src/mailbox/send.ts:45,51`).
#[allow(dead_code)] // Messages with attachments are answered by the TypeScript origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedAttachment {
    pub(crate) id: String,
    pub(crate) filename: String,
    pub(crate) content_type: String,
    pub(crate) size_bytes: i32,
    pub(crate) content_id: Option<String>,
    pub(crate) disposition: String,
    pub(crate) sha256: String,
}

/// Classifier verdicts collected prior to acquiring mailbox and send locks
/// (`api/src/sending/front-door.ts:303`).
/// Pre-computed HTML validation, reading, and `hostedCopy` results cached outside a transaction,
/// keyed by `(sha256_hex(html), html.len())`.
#[derive(Clone, Debug, Default)]
pub(crate) struct PreparedHtml {
    pub(crate) validation: Option<Result<(), ValidateHtmlError>>,
    pub(crate) read: Option<Result<(String, Vec<String>), ReadHtmlError>>,
    pub(crate) standard: Option<Result<(), HtmlScreenError>>,
    pub(crate) probation: Option<Result<String, HtmlScreenError>>,
}

impl PreparedHtml {
    pub(crate) fn has_timeout(&self) -> bool {
        matches!(self.validation, Some(Err(ValidateHtmlError::TimedOut)))
            || matches!(self.read, Some(Err(ReadHtmlError::TimedOut)))
            || matches!(self.standard, Some(Err(HtmlScreenError::TimedOut)))
            || matches!(self.probation, Some(Err(HtmlScreenError::TimedOut)))
    }
}

pub(crate) type HtmlCache = HashMap<(String, usize), PreparedHtml>;

#[derive(Clone, Debug, Default)]
pub(crate) struct Prescreen {
    pub(crate) verdicts: HashMap<String, ScreenResult>,
    pub(crate) html_cache: HtmlCache,
    #[allow(dead_code)] // Always false on a finished pass; the pass under the locks never asks.
    pub(crate) collect: bool,
}

fn html_cache_key(html: &str) -> (String, usize) {
    (auth::digest(html), html.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HtmlCacheMiss;

fn cached_html<'a>(
    cache: Option<&'a HtmlCache>,
    html: &str,
) -> Result<&'a PreparedHtml, HtmlCacheMiss> {
    cache
        .and_then(|c| c.get(&html_cache_key(html)))
        .ok_or(HtmlCacheMiss)
}

/// Evaluates HTML URL validation, `readHtml`, and both `hostedCopy` modes strictly outside any
/// Postgres transaction and returns a `Prescreen` with empty classifier verdicts (so the locked
/// pass reuses the cached HTML checks without invoking JevF).
pub(crate) fn precompute_html_only(html: &str) -> Prescreen {
    let mut entry = PreparedHtml {
        validation: Some(html_screen::validate_html_urls(html)),
        ..PreparedHtml::default()
    };
    if entry.validation == Some(Ok(())) {
        let read = if !crate::html::check_budget_now() {
            Err(ReadHtmlError::TimedOut)
        } else {
            html_screen::read_html_signals(html).map(|r| {
                let mut signals = r.mismatches;
                signals.extend(r.hosts);
                (r.text, signals)
            })
        };
        let timed_out = matches!(read, Err(ReadHtmlError::TimedOut));
        entry.read = Some(read);
        let standard = if timed_out || !crate::html::check_budget_now() {
            Err(HtmlScreenError::TimedOut)
        } else {
            html_screen::assert_kept_images(html)
        };
        let timed_out = timed_out || matches!(standard, Err(HtmlScreenError::TimedOut));
        entry.standard = Some(standard);
        entry.probation = Some(if timed_out || !crate::html::check_budget_now() {
            Err(HtmlScreenError::TimedOut)
        } else {
            html_screen::screened_html(html, None)
        });
    }
    let mut html_cache = HashMap::new();
    html_cache.insert(html_cache_key(html), entry);
    Prescreen {
        verdicts: HashMap::new(),
        html_cache,
        collect: false,
    }
}

/// Runs [`precompute_html_only`] on the shared send-screening blocking pool under `budget`,
/// turning any cooperative timeout into `503 SCREENING_TIMEOUT`.
async fn precompute_html_only_bounded(
    budget: &SendScreenBudget,
    html: String,
) -> Result<Prescreen, Failure> {
    if html.is_empty() {
        return Ok(precompute_html_only(&html));
    }
    budget
        .run(move || {
            let pre = precompute_html_only(&html);
            if pre.html_cache.values().any(PreparedHtml::has_timeout) {
                Err(html_screen::timeout_failure())
            } else {
                Ok(pre)
            }
        })
        .await
}

/// Input to [`prescreen_mailbox_send`] and [`send_from_mailbox`]
/// (`api/src/mailbox/send.ts:192-221 OutgoingMessage`).
#[derive(Clone, Debug)]
pub(crate) struct OutgoingMailboxMessage {
    pub(crate) mailbox: MailboxRow,
    pub(crate) actor: MailboxActor,
    pub(crate) from: String,
    pub(crate) from_name: Option<String>,
    pub(crate) to: Vec<String>,
    pub(crate) cc: Vec<String>,
    pub(crate) bcc: Vec<String>,
    pub(crate) reply_to: Vec<String>,
    pub(crate) region: Option<String>,
    pub(crate) subject: String,
    pub(crate) text: Option<String>,
    pub(crate) html: Option<String>,
    pub(crate) attachments: Vec<ResolvedAttachment>,
    pub(crate) tracking: Option<bool>,
    pub(crate) screen: Option<bool>,
    pub(crate) thread_id: Option<String>,
    pub(crate) in_reply_to: Option<String>,
    pub(crate) references: Vec<String>,
    pub(crate) auto_submitted: Option<AutoSubmitted>,
    pub(crate) headers: Vec<MailHeader>,
    /// True only when the workspace itself is sending (owner/admin, unrestricted manage key, or
    /// forwarding confirmation), never a delegated or inbox-scoped credential.
    pub(crate) as_workspace: bool,
    /// When true, stored workspace-visible copies redact single-use capability tokens.
    pub(crate) sealed: bool,
    /// Received message ID answered by `replyToInboundThread` (for built-in reply exception).
    #[allow(dead_code)] // Built-in domain senders are answered by the TypeScript origin.
    pub(crate) answering: Option<String>,
    /// True when `send_from_mailbox` resolves `sender_id` from `from` (`send.ts:388`).
    pub(crate) resolve_sender: bool,
    /// Verdicts gathered outside the transaction via [`prescreen_mailbox_send`].
    pub(crate) prescreen: Option<Prescreen>,
}

/// Stored `mail_messages` row returned by [`send_from_mailbox`] (`api/src/db/mailbox.ts:88-105`).
/// `received_at` is the instant written, as ISO 8601 UTC with milliseconds.
#[derive(Clone, Debug)]
pub(crate) struct StoredMessage {
    pub(crate) id: String,
    pub(crate) thread_id: String,
    pub(crate) sending_email_id: Option<String>,
    pub(crate) direction: String,
    pub(crate) status: String,
    pub(crate) from: MailAddress,
    pub(crate) to: Vec<MailAddress>,
    pub(crate) cc: Vec<MailAddress>,
    pub(crate) reply_to: Vec<MailAddress>,
    pub(crate) subject: String,
    pub(crate) snippet: String,
    pub(crate) text: Option<String>,
    pub(crate) received_at: String,
    pub(crate) body_truncated: bool,
    pub(crate) attachment_count: i32,
    pub(crate) error_code: Option<String>,
    pub(crate) suppression_reason: Option<String>,
    pub(crate) message_id: Option<String>,
    pub(crate) in_reply_to: Option<String>,
    pub(crate) references: Vec<String>,
    pub(crate) simulated: bool,
}

/// Dispatcher wake hints produced by an admitted non-held mailbox send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DispatchWake {
    pub(crate) wake_keys: Vec<String>,
    pub(crate) wake_header: Option<String>,
}

/// Result returned by [`send_from_mailbox`] on success.
#[derive(Clone, Debug)]
pub(crate) struct MailboxSendResult {
    pub(crate) message: StoredMessage,
    #[allow(dead_code)] // Frozen contract field for callers tracking the primary queued email ID.
    pub(crate) email_id: String,
    pub(crate) runnable: u32,
    pub(crate) wake: DispatchWake,
    pub(crate) archive_needed: bool,
}

/// Refusal or error returned by [`send_from_mailbox`]. A `Refusal`'s outcome names the workspace
/// and has no timing of its own: `into_outcome` gives it the caller's key statement's.
#[derive(Debug)]
pub(crate) enum MailboxSendError {
    Failure(Failure),
    Refusal(Box<RenderedRefusal>),
    /// `Pass::Locked` encountered HTML not precomputed in `Prescreen::html_cache`. The caller
    /// must roll back, precompute outside the transaction, and retry (or return 503 conflict).
    HtmlCacheMiss,
}

impl MailboxSendError {
    pub(crate) fn into_outcome(self, workspace: Option<String>, timing: Duration) -> Box<Outcome> {
        match self {
            Self::Failure(failure) => Box::new(Outcome {
                workspace,
                timing,
                etag: None,
                status: None,
                content_type: None,
                headers: Vec::new(),
                lease: None,
                result: Err(failure),
            }),
            Self::HtmlCacheMiss => Self::Failure(
                Failure::known(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "DATABASE_CONFLICT",
                    "The request conflicted with a concurrent change and was rolled back. Retry it.",
                )
                .retry("1"),
            )
            .into_outcome(workspace, timing),
            Self::Refusal(rendered) => {
                let mut outcome = rendered.outcome;
                outcome.timing = timing;
                if workspace.is_some() {
                    outcome.workspace = workspace;
                }
                outcome
            }
        }
    }
}

impl From<Failure> for MailboxSendError {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

/// `api/src/mailbox/store.ts:96 permanentMailbox`.
pub(crate) fn is_permanent_mailbox(mailbox: &MailboxRow) -> bool {
    mailbox.expires_at.is_none() && mailbox.delete_after.is_none()
}

/// `api/src/mailbox/store.ts:102 replyOnlyInbox`.
pub(crate) fn is_reply_only_inbox(mailbox: &MailboxRow, as_workspace: bool) -> bool {
    mailbox.kind == MailboxKind::Inbox
        && !(as_workspace
            && is_permanent_mailbox(mailbox)
            && mailbox.retention_mode == RetentionMode::Forever)
}

/// Redacts single-use capability tokens from workspace-visible copies of sealed mail
/// (`api/src/mailbox/send.ts:224 sealCapabilities`): a forward confirmation's `fwd_` token anywhere,
/// and a sign-in link's token only after `link=` (`api/src/core/capabilities.ts capabilityPattern`).
/// One left-to-right pass over the bytes, so the cost is linear in the input.
pub(crate) fn seal_capabilities(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let (mut copied, mut at) = (0, 0);
    while at < bytes.len() {
        match capability_at(bytes, at) {
            Some(length) => {
                // A match starts and ends on ASCII bytes, so both cuts are character boundaries.
                out.push_str(value.get(copied..at).unwrap_or_default());
                out.push_str(WITHHELD);
                at += length;
                copied = at;
            }
            None => at += 1,
        }
    }
    out.push_str(value.get(copied..).unwrap_or_default());
    out
}

/// The length of the capability that starts at `at`, if one does.
fn capability_at(bytes: &[u8], at: usize) -> Option<usize> {
    let token = |b: &u8| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-');
    let rest = bytes.get(at..)?;
    // FORWARD_CONFIRM_TOKEN: /fwd_[0-9a-f]{64}/.
    if let Some(hex) = rest.strip_prefix(b"fwd_").and_then(|rest| rest.get(..64))
        && hex
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Some(68);
    }
    // SIGNIN_LINK_TOKEN after `\blink=`: /(?<=\blink=)[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{43}/.
    let before = bytes.get(..at)?;
    if !before.ends_with(b"link=") {
        return None;
    }
    let word_before = at
        .checked_sub(6)
        .and_then(|index| bytes.get(index))
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if word_before {
        return None;
    }
    let (id, dot, mac) = (rest.get(..24)?, rest.get(24)?, rest.get(25..68)?);
    (id.iter().all(token) && *dot == b'.' && mac.iter().all(token)).then_some(68)
}

// ----- statements ---------------------------------------------------------------------------------

/// `$1` mailbox id, `$2` workspace id, `$3` thread id or NULL, `$4` the recipients, lower-cased.
const MAILBOX_PARAMS: &[Type] = &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT_ARRAY];

/// `mailboxForSend` (`api/src/mailbox/send.ts:290`): the mailbox row a send goes from, and the
/// authors in its thread among the recipients (a reply's exemption). `expires_ms` is the expiry as
/// `Date.parse` reads it.
macro_rules! mailbox_for_send {
    ($lock:literal) => {
        concat!(
            "SELECT b.id, b.workspace_id, b.domain_id, b.address, b.display_name, b.kind, b.retention_mode, b.send_limits,
  b.expires_at::text AS expires_at, b.delete_after::text AS delete_after,
  floor(extract(epoch FROM b.expires_at) * 1000)::bigint AS expires_ms,
  CASE WHEN $3::text IS NULL THEN NULL ELSE to_jsonb(ARRAY(
    SELECT DISTINCT m.from_address FROM mailbox_messages l JOIN mail_messages m ON m.id = l.message_id AND m.workspace_id = l.workspace_id
    WHERE l.workspace_id = $2 AND l.mailbox_id = b.id AND l.thread_id = $3
      AND l.direction = 'inbound' AND (b.kind <> 'inbox' OR l.reply_author_verified) AND l.held_reason IS NULL AND NOT m.spam AND NOT ('unverified' = ANY(l.labels))
      AND m.from_address = ANY($4::text[]))) END AS reply_authors
FROM mailboxes b WHERE b.id = $1 AND b.workspace_id = $2",
            $lock
        )
    };
}

/// Read without a lock by the pass before the transaction.
static MAILBOX_READ: Statement = Statement::read(
    "send_r8b_mbx_mailbox",
    MAILBOX_PARAMS,
    mailbox_for_send!(""),
);
/// Read under the mailbox row lock by the send (`.for('no key update')`).
static MAILBOX_LOCK: Statement = Statement::write(
    "send_r8b_mbx_mailbox_lock",
    MAILBOX_PARAMS,
    mailbox_for_send!(" FOR NO KEY UPDATE OF b"),
);

/// `enforceLimits` (`api/src/mailbox/send.ts:239`): what the mailbox sent in this thread in ten
/// minutes, and to each of these recipients in an hour, forwarded copies aside.
/// `$1` mailbox id, `$2` thread id or NULL, `$3` the distinct recipients, lower-cased.
static LIMITS: Statement = Statement::read(
    "send_r8b_mbx_limits",
    &[Type::TEXT, Type::TEXT, Type::TEXT_ARRAY],
    r#"SELECT
  (SELECT count(*)::int FROM mail_messages m WHERE m.direction='outbound' AND m.sender_mailbox_id=$1 AND m.thread_id=$2 AND m.created_at>now()-interval '10 minutes'
    AND NOT EXISTS (SELECT 1 FROM mail_forward_once f WHERE f.email_id=m.sending_email_id AND f.workspace_id=m.workspace_id)) AS thread,
  (SELECT coalesce(jsonb_object_agg(address,sent),'{}') FROM (SELECT r.address,count(*)::int AS sent FROM mail_messages m
    CROSS JOIN LATERAL (SELECT DISTINCT lower(e->>'address') AS address FROM jsonb_array_elements(m."to"||m.cc||m.bcc) e) r
    WHERE m.sender_mailbox_id=$1 AND m.direction='outbound' AND m.created_at>now()-interval '1 hour'
      AND NOT EXISTS (SELECT 1 FROM mail_forward_once f WHERE f.email_id=m.sending_email_id AND f.workspace_id=m.workspace_id)
      AND r.address=ANY($3::text[]) GROUP BY r.address) s) AS recent"#,
);

/// `lockSendScope` (`api/src/sending/scope.ts:28`): the workspace's admission row, locked without
/// writing a tuple. Taken only after the mailbox row lock.
static LOCK_SCOPE: Statement = Statement::write(
    "send_r8b_mbx_lock_scope",
    &[Type::TEXT],
    "INSERT INTO job_schedule (workspace_id) SELECT $1::text
  ON CONFLICT (workspace_id) DO UPDATE SET turn = job_schedule.turn WHERE false",
);

/// `mailboxRequests` with `pinnedMailboxPlacement` (`api/src/mailbox/send.ts:262,299`), hosted: the
/// mailbox domain's region, the region it sends in and the bucket its sent mail is archived to.
/// `$1` mailbox domain id, `$2` workspace id, `$3` the bound mail bucket (`r2:<name>`) or NULL,
/// `$4` the installation's own inbound region or NULL.
static DOMAIN: Statement = Statement::read(
    "send_r8b_mbx_domain",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "SELECT d.id, d.region, coalesce(pin.region, d.region) AS send_region,
  CASE WHEN pin.name IS NULL THEN (SELECT CASE c.kind WHEN 'shared' THEN coalesce($3::text, p.inbound_bucket) ELSE r.bucket END FROM provider_connections c
      LEFT JOIN provider_pool_regions p ON p.region=c.region AND p.aws_account_id=c.aws_account_id
      LEFT JOIN mailbox_regions r ON r.region=c.region AND r.workspace_id=c.workspace_id AND r.account_id=c.aws_account_id
      WHERE c.workspace_id=d.workspace_id AND c.region=d.region AND c.state='ready')
    WHEN pin.inbound_bucket IS NOT NULL THEN coalesce($3::text, pin.inbound_bucket) END AS bucket
FROM mailbox_domains d LEFT JOIN LATERAL (
  SELECT dc.name,b.connection_id,b.region,p.inbound_bucket FROM operation_domains o
    JOIN domain_claims dc USING(workspace_id,name)
    LEFT JOIN domain_sending_bindings b ON b.workspace_id=o.workspace_id AND b.domain_id=o.id AND b.connection_id=dc.connection_id AND b.region=o.region
    LEFT JOIN regional_connections pc ON pc.id=b.connection_id AND pc.workspace_id=b.workspace_id AND pc.region=b.region AND pc.kind='shared' AND pc.state='ready'
    LEFT JOIN provider_pool_regions p ON p.aws_account_id=pc.aws_account_id AND p.region=d.region AND p.receiving_state='ready'
      AND p.region=$4::text
    WHERE o.id=d.domain_id AND o.workspace_id=$2 AND dc.mx_host IS NOT NULL AND dc.claim_scope<>'account') pin ON true
WHERE d.id=$1 AND d.workspace_id=$2",
);

/// `resolveDomainSender` (`api/src/senders/gate.ts:72`): the child sender the From address's most
/// specific domain claim is assigned to. `$1` workspace id, `$2` the host and its parents.
static SENDER: Statement = Statement::read(
    "send_r8b_mbx_sender",
    &[Type::TEXT, Type::TEXT_ARRAY],
    "SELECT dc.sender_id FROM domain_claims dc WHERE dc.workspace_id = $1
  AND dc.name = ANY($2::text[]) ORDER BY length(dc.name) DESC LIMIT 1",
);

/// `$1` workspace id, `$2` the actor, `$3` the policy, `$4` workspace id again (the probation reason).
const ADMISSION_PARAMS: &[Type] = &[Type::TEXT, Type::JSONB, Type::JSONB, Type::TEXT];

/// `send_admission` without the send locks, for the pass before the transaction.
static PRECHECK: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "send_r8b_mbx_precheck",
        ADMISSION_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/precheck.sql"
        )),
    )
});
/// `send_admission` under the send locks the transaction holds (`locks: "held"`), which charges.
static ADMISSION: LazyLock<Statement> = LazyLock::new(|| {
    Statement::send_write(
        "send_r8b_mbx_admission",
        ADMISSION_PARAMS,
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/precheck.sql"
        )),
    )
});
/// `checkRecipientsEligible` (`api/src/sending/front-door.ts:276`).
static ELIGIBILITY: LazyLock<Statement> = LazyLock::new(|| {
    Statement::read(
        "send_r8b_mbx_eligibility",
        &[Type::JSONB, Type::TEXT],
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/eligibility.sql"
        )),
    )
});

/// `$1` email id, `$2` workspace id, `$3` key id, `$4` region, `$5` from, `$6` to, `$7` cc, `$8` bcc,
/// `$9` subject, `$10` snapshot, `$11` screened, `$12` the child sender or NULL (the root).
const QUEUE_PARAMS: &[Type] = &[
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::JSONB,
    Type::JSONB,
    Type::JSONB,
    Type::TEXT,
    Type::JSONB,
    Type::BOOL,
    Type::TEXT,
];

/// `queueEmail` (`api/src/sending/front-door.ts:131`): the email row, which is the dispatch queue
/// entry. Live mail (`simulated` false) without attachments, so there are no links to write.
macro_rules! queue_email {
    ($counted:literal) => {
        concat!(
            "WITH inserted AS (INSERT INTO sending_emails(id,workspace_id,actor_key_id,region,from_address,to_addresses,cc_addresses,bcc_addresses,subject,snapshot,simulated,screened,sender_id)
      VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10::jsonb,false,$11,$12::text) RETURNING id, workspace_id, to_addresses||cc_addresses||bcc_addresses AS recipients)",
            $counted,
            "
    SELECT id FROM inserted"
        )
    };
}

static QUEUE: Statement =
    Statement::send_write("send_r8b_mbx_queue", QUEUE_PARAMS, queue_email!(""));
/// With `countScreened` (`api/src/core/states.ts:29`): a verdict on mail judged on the shared
/// connection counts toward the workspace's hour.
static QUEUE_COUNTED: Statement = Statement::send_write(
    "send_r8b_mbx_queue_counted",
    QUEUE_PARAMS,
    queue_email!(
        ", screen_counted AS (INSERT INTO hosted_screen_hourly AS s(workspace_id,epoch,hour,screened,rejected)
  SELECT v.workspace_id,coalesce(pc.resumed_at,'-infinity'),date_trunc('hour',clock_timestamp(),'UTC'),count(*),sum(v.rejected) FROM (SELECT workspace_id, 0 AS rejected FROM inserted WHERE hosted_real_cost(recipients) > 0) v
  JOIN provider_connections pc ON pc.workspace_id=v.workspace_id AND pc.kind='shared' GROUP BY 1,2,3 ORDER BY 1,2,3
  ON CONFLICT(workspace_id,epoch,hour) DO UPDATE SET screened=s.screened+excluded.screened,rejected=s.rejected+excluded.rejected)"
    ),
);

/// A new conversation. `$1` thread id, `$2` workspace id, `$3` subject, `$4` now.
static THREAD_INSERT: Statement = Statement::write(
    "send_r8b_mbx_thread_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO mail_threads(id,workspace_id,subject,message_count,last_message_at) VALUES($1,$2,$3,0,$4::timestamptz)",
);
/// One more message in the conversation. `$1` thread id, `$2` now, `$3` workspace id.
static THREAD_BUMP: Statement = Statement::write(
    "send_r8b_mbx_thread_bump",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "UPDATE mail_threads SET message_count=message_count+1,last_message_at=greatest(last_message_at,$2::timestamptz) WHERE id=$1 AND workspace_id=$3",
);

/// The stored message (`api/src/mailbox/send.ts:414`). `$1` lifecycle, `$2` raw bucket, `$3` id,
/// `$4` workspace, `$5` thread, `$6` region, `$7` mailbox domain, `$8` email, `$9` mailbox,
/// `$10` In-Reply-To, `$11` references, `$12` subject, `$13` from, `$14` sender name, `$15` to,
/// `$16` cc, `$17` bcc, `$18` reply-to, `$19` envelope recipients, `$20` now, `$21` text,
/// `$22` html, `$23` snippet, `$24` headers, `$25` automated.
static MESSAGE_INSERT: Statement = Statement::write(
    "send_r8b_mbx_message_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::JSONB,
        Type::JSONB,
        Type::JSONB,
        Type::JSONB,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::BOOL,
    ],
    r#"INSERT INTO mail_messages(lifecycle,raw_bucket,id,workspace_id,direction,thread_id,region,domain_id,sending_email_id,sender_mailbox_id,
    in_reply_to,"references",subject,from_address,from_name,"to",cc,bcc,reply_to,envelope_from,envelope_to,sent_at,received_at,
    text,html,snippet,headers,attachment_count,status,automated)
  VALUES($1,$2,$3,$4,'outbound',$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15::jsonb,$16::jsonb,$17::jsonb,$18::jsonb,$13,$19::jsonb,$20::timestamptz,$20::timestamptz,
    $21,$22,$23,$24::jsonb,0,'queued',$25)"#,
);

/// `attachToMailboxes` for a sent message (`api/src/mailbox/store.ts:133`): filed in the sender
/// mailbox as read, its conversation there counted. `$1` workspace, `$2` mailbox, `$3` message,
/// `$4` thread, `$5` now.
static ATTACH: Statement = Statement::write(
    "send_r8b_mbx_attach",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "WITH states AS MATERIALIZED (SELECT inbox_id FROM inbox_state WHERE workspace_id=$1 AND inbox_id=$2 ORDER BY inbox_id FOR UPDATE), added AS (
    INSERT INTO mailbox_messages(mailbox_id,message_id,workspace_id,thread_id,direction,read,received_at)
    SELECT $2::text,$3,$1,$4,'outbound',true,$5::timestamptz WHERE (SELECT count(*) FROM states)>=0 ON CONFLICT DO NOTHING RETURNING *
  ) INSERT INTO mailbox_threads AS t(mailbox_id,thread_id,workspace_id,message_count,unread_count,last_message_at,last_inbound_at,spam,labels)
    SELECT mailbox_id,thread_id,workspace_id,1,0,received_at,NULL::timestamptz,false,ARRAY[]::text[] FROM added ORDER BY mailbox_id
    ON CONFLICT(mailbox_id,thread_id) DO UPDATE SET message_count=t.message_count+1,unread_count=t.unread_count+excluded.unread_count,last_message_at=greatest(t.last_message_at,excluded.last_message_at),last_inbound_at=greatest(t.last_inbound_at,excluded.last_inbound_at),archived=CASE WHEN excluded.last_inbound_at IS NOT NULL THEN false ELSE t.archived END RETURNING mailbox_id",
);

/// The durable archive of a kept or expiring mailbox's sent message (`api/src/mailbox/send.ts:427`).
/// `$1` job id, `$2` workspace, `$3` message id.
static ARCHIVE_JOB: Statement = Statement::write(
    "send_r8b_mbx_archive_job",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id,type,workspace_id,payload) VALUES($1,'mail.archiveSent',$2,jsonb_build_object('messageId',$3::text))",
);

/// `recordEvents` with `mailboxEventCtes` (`api/src/mailbox/events.ts:22,68`): the events, a
/// delivery for each webhook subscribed to them, and how many delivery jobs were queued.
/// `$1` workspace, `$2` the events.
static EVENTS: Statement = Statement::write(
    "send_r8b_mbx_events",
    &[Type::TEXT, Type::JSONB],
    r#"WITH items AS MATERIALIZED (SELECT $1::text AS workspace_id,j->>'type' AS type,j->>'mailboxId' AS mailbox_id,j->>'threadId' AS thread_id,j->>'messageId' AS message_id,coalesce(j->'data','{}') AS data,ord FROM jsonb_array_elements($2::jsonb) WITH ORDINALITY t(j,ord)), lanes AS (
    INSERT INTO mailbox_write_lanes(workspace_id,lane) SELECT DISTINCT workspace_id,'events' FROM items ORDER BY workspace_id
    ON CONFLICT(workspace_id,lane) DO UPDATE SET lane=excluded.lane RETURNING workspace_id
  ), events AS (INSERT INTO mailbox_events(workspace_id,type,mailbox_id,thread_id,message_id,data)
    SELECT workspace_id,type,mailbox_id,thread_id,message_id,data FROM items JOIN lanes USING(workspace_id) ORDER BY workspace_id,ord RETURNING *
  ), deliveries AS (INSERT INTO mailbox_webhook_deliveries(id,workspace_id,webhook_id,event_seq,payload)
    SELECT public.row_id('mwd'),e.workspace_id,h.id,e.seq,jsonb_build_object('id','mev_'||e.seq,'cursor',e.seq::text,'type',e.type,'createdAt',to_char(e.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),'addressId',e.mailbox_id,'threadId',e.thread_id,'messageId',e.message_id,'data',e.data)
    FROM events e CROSS JOIN LATERAL (SELECT h.id FROM mailbox_webhooks h WHERE h.workspace_id=e.workspace_id
      AND (h.mailbox_ids IS NULL OR (e.type<>'message.stored' AND h.mailbox_ids ? e.mailbox_id))
      AND h.event_types ? e.type ORDER BY h.paused,h.id LIMIT 64) h RETURNING id,workspace_id
  ), queued AS (INSERT INTO jobs(id,type,workspace_id,payload) SELECT public.row_id('job'),'mailbox.webhook',workspace_id,jsonb_build_object('deliveryId',id) FROM deliveries RETURNING 1)
  SELECT count(*)::int AS n FROM queued"#,
);

/// Whether a sent message still waits for its archive (`archiveSentMessage` and
/// `archiveMailboxFiles`, `api/src/mailbox/send.ts:114,138`). `$1` message id, `$2` workspace.
static ARCHIVE_PENDING: Statement = Statement::read(
    "send_r8b_mbx_archive_pending",
    &[Type::TEXT, Type::TEXT],
    "SELECT 1 FROM mail_messages m WHERE m.id=$1 AND m.workspace_id=$2 AND m.direction='outbound'
  AND ((m.raw_bucket IS NOT NULL AND m.sender_mailbox_id IS NOT NULL AND m.region IS NOT NULL AND m.raw_key IS NULL AND m.lifecycle<>'default')
    OR EXISTS (SELECT 1 FROM mail_attachments a WHERE a.workspace_id=m.workspace_id AND a.message_id=m.id AND a.source_attachment_id IS NOT NULL))",
);

/// A classifier rejection counted toward the workspace's hour (`countScreenedApart`,
/// `api/src/sending/front-door.ts:434`). `$1` workspace, `$2` the judged mails.
static SCREEN_REJECTED: LazyLock<Statement> = LazyLock::new(|| {
    Statement::write(
        "send_r8b_mbx_screen_rejected",
        &[Type::TEXT, Type::JSONB],
        db::hosted_fixture_sql(include_str!(
            "../../fixtures/hosted/statements/screen-rejected.sql"
        )),
    )
});

/// SQL statements registered by `sends::mailbox_core` (prefix `send_r8b_mbx_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &MAILBOX_READ,
        &MAILBOX_LOCK,
        &LIMITS,
        &LOCK_SCOPE,
        &DOMAIN,
        &SENDER,
        LazyLock::force(&PRECHECK),
        LazyLock::force(&ADMISSION),
        LazyLock::force(&ELIGIBILITY),
        &QUEUE,
        &QUEUE_COUNTED,
        &THREAD_INSERT,
        &THREAD_BUMP,
        &MESSAGE_INSERT,
        &ATTACH,
        &ARCHIVE_JOB,
        &EVENTS,
        &ARCHIVE_PENDING,
        LazyLock::force(&SCREEN_REJECTED),
    ]
}

// ----- settings ------------------------------------------------------------------------------------

/// What both passes read of the installation. Nothing when it does not send Hosted mail from this
/// server, or when a setting the mail's placement depends on could not be verified.
struct Site<'a> {
    settings: &'a Owned,
    hs: &'a HostedSendConfig,
    shared: &'a SharedState,
    /// The installation's side of the `send_admission` policy.
    policy: Map<String, Value>,
}

impl<'a> Site<'a> {
    fn of(settings: &'a Owned, shared: &'a SharedState) -> Option<Self> {
        if settings.r6_config_ambiguous || settings.r6_mx_config_ambiguous {
            return None;
        }
        Some(Self {
            settings,
            hs: settings.hosted_send.as_ref()?,
            shared,
            policy: hosted_direct::admission_policy_base(settings)?,
        })
    }

    /// `regionalSending` (`api/src/domains/claims.ts:211`).
    fn regional(&self) -> bool {
        self.settings.multi_tenant && self.settings.regional_sending == Some(true)
    }
}

/// `hostedMailBucket` (`api/src/mailbox/objects.ts:53`): the bucket column value of the bound R2
/// mail bucket, for kept and expiring mail always and for other mail when the store is R2.
fn hosted_sent_bucket(mail_bucket: Option<&str>, store_r2: bool, archived: bool) -> Option<String> {
    mail_bucket
        .filter(|_| store_r2 || archived)
        .map(|name| format!("r2:{name}"))
}

/// Why a message is not one this module sends, when it is not: the TypeScript origin answers such
/// a request, and one that reaches here is the caller's mistake.
fn unsupported(settings: &Owned, message: &OutgoingMailboxMessage) -> Option<&'static str> {
    if message.mailbox.workspace_id != message.actor.workspace_id {
        return Some("workspace");
    }
    if !message.attachments.is_empty() {
        return Some("attachments");
    }
    if overrides::is_builtin_host(settings.builtin_domain.as_deref(), host_of(&message.from)) {
        return Some("builtin_domain");
    }
    None
}

/// A request this module does not reproduce: on the record, and answered as a server failure.
fn unreproduced(workspace: &str, reason: &'static str) -> Failure {
    log::write(
        "error",
        vec![
            ("code", "MAILBOX_SEND_UNREPRODUCED".into()),
            ("workspaceId", workspace.into()),
            ("reason", reason.into()),
        ],
    );
    Failure::internal()
}

// ----- JavaScript's strings ------------------------------------------------------------------------

/// A character JavaScript's `\s` matches.
fn js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// A character JavaScript's `.` does not match.
fn js_line_end(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// `value.slice(0, units)`: the whole characters within the first `units` UTF-16 code units.
fn js_prefix(value: &str, units: usize) -> &str {
    let mut used = 0;
    for (at, c) in value.char_indices() {
        used += c.len_utf16();
        if used > units {
            return value.get(..at).unwrap_or_default();
        }
    }
    value
}

/// `from.split('@')[1]`.
fn host_of(from: &str) -> &str {
    from.split('@').nth(1).unwrap_or_default()
}

/// JavaScript's truthiness of a JSON value.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_) | Value::Object(_)) => true,
    }
}

// ----- the conversation's text ---------------------------------------------------------------------

/// `api/src/mailbox/store.ts:38 normalizeSubject`: the subject without its reply and forward
/// prefixes, at most ten of them.
fn normalize_subject(value: &str) -> &str {
    let mut subject = writes::js_trim(value);
    for _ in 0..10 {
        let Some(rest) = strip_reply_prefix(subject) else {
            break;
        };
        subject = writes::js_trim(rest);
    }
    subject
}

/// What follows `/^(?:re|fwd?|aw|wg|sv|vs|antw|rif|tr)(?:\[\d+\])?\s*:\s*/i`, when the subject
/// starts with it.
fn strip_reply_prefix(subject: &str) -> Option<&str> {
    const PREFIXES: [&str; 10] = [
        "re", "fwd", "fw", "aw", "wg", "sv", "vs", "antw", "rif", "tr",
    ];
    PREFIXES.iter().find_map(|prefix| {
        let head = subject.get(..prefix.len())?;
        if !head.eq_ignore_ascii_case(prefix) {
            return None;
        }
        let mut rest = subject.get(prefix.len()..)?;
        if let Some(counted) = rest.strip_prefix('[') {
            let digits = counted.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            rest = counted.get(digits..)?.strip_prefix(']')?;
        }
        let rest = rest.trim_start_matches(js_space).strip_prefix(':')?;
        Some(rest.trim_start_matches(js_space))
    })
}

/// What follows `/^\s*On\s/i`, when the line starts with it.
fn after_on(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(js_space);
    if !rest.get(..2)?.eq_ignore_ascii_case("on") {
        return None;
    }
    let mut chars = rest.get(2..)?.chars();
    chars.next().filter(|c| js_space(*c))?;
    Some(chars.as_str())
}

/// What precedes `/\swrote:\s*$/i`, when the line ends with it.
fn before_wrote(line: &str) -> Option<&str> {
    let line = line.trim_end_matches(js_space);
    let cut = line.len().checked_sub("wrote:".len())?;
    if !line.get(cut..)?.eq_ignore_ascii_case("wrote:") {
        return None;
    }
    let mut chars = line.get(..cut)?.chars();
    chars.next_back().filter(|c| js_space(*c))?;
    Some(chars.as_str())
}

/// `/^\s*On\s.{0,300}\swrote:\s*$/i`: a reply's attribution line.
fn attribution(line: &str) -> bool {
    after_on(line)
        .and_then(before_wrote)
        .is_some_and(|between| !between.contains(js_line_end) && writes::js_len(between) <= 300)
}

/// The first line of a quoted message's own header block: `-- Original Message --`, a rule of
/// underscores, or `From:` over `Sent:` or `Date:`.
fn quoted_header(line: &str, next: &str) -> bool {
    // /^-{2,}\s*(?:Original Message|Forwarded message)\s*-{2,}/i
    let titled = line.trim_start_matches('-');
    if line.len() - titled.len() >= 2 {
        let title = titled.trim_start_matches(js_space);
        let closing = ["original message", "forwarded message"]
            .iter()
            .find_map(|phrase| {
                let head = title.get(..phrase.len())?;
                if head.eq_ignore_ascii_case(phrase) {
                    title.get(phrase.len()..)
                } else {
                    None
                }
            });
        if closing.is_some_and(|rest| rest.trim_start_matches(js_space).starts_with("--")) {
            return true;
        }
    }
    // /^_{10,}\s*$/
    let ruled = line.trim_start_matches('_');
    if line.len() - ruled.len() >= 10 && ruled.chars().all(js_space) {
        return true;
    }
    // /^From:\s.+/ over /^(?:Sent|Date):\s/
    let from = line.strip_prefix("From:").is_some_and(|rest| {
        let mut chars = rest.chars();
        chars.next().is_some_and(js_space) && chars.next().is_some_and(|c| !js_line_end(c))
    });
    from && ["Sent:", "Date:"].iter().any(|name| {
        next.strip_prefix(*name)
            .and_then(|rest| rest.chars().next())
            .is_some_and(js_space)
    })
}

/// `api/src/mailbox/store.ts replyText`: plain text without quoted history. Quoted lines are
/// dropped, and everything from a reply's attribution line or a quoted header block on.
fn reply_text(text: &str) -> String {
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    let mut kept: Vec<&str> = Vec::new();
    for (at, &line) in lines.iter().enumerate() {
        let next = lines.get(at + 1).copied().unwrap_or_default();
        let attributed =
            attribution(line) || (after_on(line).is_some() && before_wrote(next).is_some());
        if attributed || quoted_header(line, next) {
            break;
        }
        if line.trim_start_matches(js_space).starts_with('>') {
            continue;
        }
        kept.push(line);
    }
    // .replace(/\n{3,}/g, '\n\n')
    let mut out = String::with_capacity(text.len());
    let mut breaks = 0_usize;
    for c in kept.join("\n").chars() {
        breaks = if c == '\n' { breaks + 1 } else { 0 };
        if breaks <= 2 {
            out.push(c);
        }
    }
    writes::js_trim(&out).to_owned()
}

/// `api/src/mailbox/store.ts:59 htmlToPlain`: linear single-pass text projection (not a sanitizer).
pub(crate) fn html_to_plain(html: &str) -> String {
    let slice = js_prefix(html, 512 * 1024);
    let bytes = slice.as_bytes();
    let mut hidden: Option<&'static str> = None;
    let mut parts = String::with_capacity(slice.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            if hidden.is_none() {
                parts.push_str(&slice[start..i]);
            }
            continue;
        }
        let start = i;
        i += 1;
        while i < bytes.len() && bytes[i] != b'<' && bytes[i] != b'>' {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'>' {
            i += 1;
        }
        let token = &slice[start..i];
        let inner = &token[1..];
        let (closing, rest) = match inner.strip_prefix('/') {
            Some(r) => (true, r),
            None => (false, inner),
        };
        let name_len = if rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
            rest.bytes().take_while(u8::is_ascii_alphanumeric).count()
        } else {
            0
        };
        let boundary = name_len > 0
            && !rest
                .as_bytes()
                .get(name_len)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        let name = boundary.then(|| rest[..name_len].to_ascii_lowercase());
        if let Some(h) = hidden {
            if closing && name.as_deref() == Some(h) {
                hidden = None;
            }
            continue;
        }
        if !closing && let Some(n) = name.as_deref() {
            match n {
                "script" => hidden = Some("script"),
                "style" => hidden = Some("style"),
                "head" => hidden = Some("head"),
                _ => {}
            }
        }
        let is_break = name.as_deref() == Some("br")
            || (closing
                && name.as_deref().is_some_and(|n| {
                    matches!(n, "p" | "div" | "li" | "tr")
                        || (n.len() == 2
                            && n.as_bytes()[0] == b'h'
                            && n.as_bytes()[1].is_ascii_digit())
                }));
        parts.push(if is_break { '\n' } else { ' ' });
    }
    let decoded = parts
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    let mut out = String::with_capacity(decoded.len());
    let mut in_ws = false;
    let mut has_nl = false;
    for c in decoded.chars() {
        if js_space(c) {
            in_ws = true;
            if c == '\n' {
                has_nl = true;
            }
        } else {
            if in_ws {
                out.push(if has_nl { '\n' } else { ' ' });
                in_ws = false;
                has_nl = false;
            }
            out.push(c);
        }
    }
    if in_ws {
        out.push(if has_nl { '\n' } else { ' ' });
    }
    writes::js_trim(&out).to_owned()
}

/// `api/src/mailbox/store.ts:73 snippetOf`: the first 200 UTF-16 code units of the message's own
/// text (or `htmlToPlain(html)` when text is empty/absent), on one line.
fn snippet_of(text: Option<&str>, html: Option<&str>) -> String {
    let raw = match text.map(|t| js_prefix(t, 16_384)).filter(|t| !t.is_empty()) {
        Some(t) => std::borrow::Cow::Borrowed(t),
        None => match html.filter(|h| !h.is_empty()) {
            Some(h) => std::borrow::Cow::Owned(html_to_plain(js_prefix(h, 16_384))),
            None => std::borrow::Cow::Borrowed(""),
        },
    };
    let source = reply_text(&raw);
    let mut line = String::with_capacity(source.len().min(256));
    for word in source.split(js_space).filter(|word| !word.is_empty()) {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    js_prefix(&line, 200).to_owned()
}

/// `api/src/mailbox/send.ts:179 referencesHeader`: the message IDs that fit a header line, each
/// once. When they do not all fit on the line SES takes, the root and the parent stay, with the
/// newest ancestors there is room for between them.
fn references_header(ids: &[String]) -> String {
    const NAME: usize = "References".len();
    const MAX: usize = 996 - NAME;
    let mut unique: Vec<String> = Vec::new();
    for id in ids {
        // wireId: /^[\x21-\x3b\x3d\x3f-\x7e]+$/ within the line.
        let wire = !id.is_empty()
            && id
                .bytes()
                .all(|b| matches!(b, 0x21..=0x3b | 0x3d | 0x3f..=0x7e))
            && id.len() + 2 + NAME <= 996;
        let value = format!("<{id}>");
        if wire && !unique.contains(&value) {
            unique.push(value);
        }
    }
    let joined = unique.join(" ");
    if joined.len() <= MAX {
        return joined;
    }
    let (Some(root), Some(parent)) = (unique.first(), unique.last()) else {
        return joined;
    };
    if root.len() + 1 + parent.len() > MAX {
        return parent.clone();
    }
    let mut length = root.len() + 1 + parent.len();
    let mut kept: Vec<&str> = vec![parent.as_str()];
    let ancestors = unique.get(1..unique.len() - 1).unwrap_or_default();
    for ancestor in ancestors.iter().rev() {
        if length + 1 + ancestor.len() <= MAX {
            kept.insert(0, ancestor.as_str());
            length += 1 + ancestor.len();
        }
    }
    let mut out = root.clone();
    for id in kept {
        out.push(' ');
        out.push_str(id);
    }
    out
}

/// The headers a mailbox send adds (`mailboxRequests`, `api/src/mailbox/send.ts:313`): threading,
/// `Auto-Submitted`, then the caller's.
fn request_headers(message: &OutgoingMailboxMessage) -> Vec<MailHeader> {
    let mut headers = Vec::new();
    let mut add = |name: &str, value: String| {
        headers.push(MailHeader {
            name: name.to_owned(),
            value,
        });
    };
    if let Some(id) = message.in_reply_to.as_deref().filter(|id| !id.is_empty()) {
        add("In-Reply-To", format!("<{id}>"));
    }
    let references = references_header(&message.references);
    if !references.is_empty() {
        add("References", references);
    }
    if let Some(auto) = message.auto_submitted {
        add("Auto-Submitted", auto.as_str().to_owned());
    }
    headers.extend(message.headers.iter().cloned());
    headers
}

// ----- the mailbox ---------------------------------------------------------------------------------

/// The mailbox row as `mailboxForSend` reads it.
struct Current {
    row: MailboxRow,
    /// `Date.parse(expiresAt)`.
    expires_ms: Option<i64>,
    /// The thread's inbound authors among the recipients; nothing outside a thread.
    reply_authors: Option<Vec<String>>,
}

/// A stored limit as the whole number that compares with a count as the stored number does. No
/// API writes anything but a whole number; one that is not is never read as 0 (off).
fn limit_number(value: &Value) -> Option<i32> {
    if let Some(whole) = value.as_i64() {
        let capped = if whole < 0 { i32::MIN } else { i32::MAX };
        return Some(i32::try_from(whole).unwrap_or(capped));
    }
    let number = value.as_f64()?;
    #[allow(clippy::cast_possible_truncation)] // `as` saturates, which is the cap wanted here.
    let limit = number.ceil() as i32;
    Some(if limit == 0 { -1 } else { limit })
}

fn read_limits(stored: &Value) -> SendLimits {
    let of = |name: &str| stored.get(name).and_then(limit_number);
    SendLimits {
        per_hour: of("perHour"),
        per_day: of("perDay"),
        per_recipient_per_hour: of("perRecipientPerHour"),
        per_thread_per_10_minutes: of("perThreadPer10Minutes"),
    }
}

fn read_mailbox(row: &Row) -> Result<Current, Failure> {
    let kind = match column::<&str>(row, "kind")? {
        "inbox" => MailboxKind::Inbox,
        _ => MailboxKind::Address,
    };
    let retention_mode = match column::<&str>(row, "retention_mode")? {
        "forever" => RetentionMode::Forever,
        "ephemeral" => RetentionMode::Ephemeral,
        _ => RetentionMode::Default,
    };
    let reply_authors = match column::<Option<Value>>(row, "reply_authors")? {
        None => None,
        Some(Value::Array(authors)) => Some(
            authors
                .iter()
                .map(|author| author.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(Failure::internal)?,
        ),
        Some(_) => return Err(Failure::internal()),
    };
    Ok(Current {
        row: MailboxRow {
            id: column(row, "id")?,
            workspace_id: column(row, "workspace_id")?,
            domain_id: column(row, "domain_id")?,
            address: column(row, "address")?,
            display_name: column(row, "display_name")?,
            kind,
            retention_mode,
            send_limits: read_limits(&column::<Value>(row, "send_limits")?),
            expires_at: column(row, "expires_at")?,
            delete_after: column(row, "delete_after")?,
        },
        expires_ms: column(row, "expires_ms")?,
        reply_authors,
    })
}

/// `sentLifecycle` (`api/src/mailbox/send.ts:326`): what becomes of the mail a mailbox sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifecycle {
    /// An expiring inbox's.
    Ephemeral,
    /// A persistent inbox's, or an address's that keeps its mail forever.
    Kept,
    Default,
}

impl Lifecycle {
    fn of(mailbox: &MailboxRow) -> Self {
        match mailbox.kind {
            MailboxKind::Inbox if mailbox.expires_at.is_some() => Self::Ephemeral,
            MailboxKind::Inbox => Self::Kept,
            MailboxKind::Address
                if mailbox.retention_mode == RetentionMode::Forever
                    && is_permanent_mailbox(mailbox) =>
            {
                Self::Kept
            }
            MailboxKind::Address => Self::Default,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::Kept => "kept",
            Self::Default => "default",
        }
    }
}

/// The mailbox domain's placement (`mailboxRequests`).
struct Domain {
    id: String,
    region: Option<String>,
    /// The region its mail is sent in: a pinned shared domain's binding, else its own.
    send_region: Option<String>,
    /// Where its sent mail is archived; nothing while it has no receiving setup.
    bucket: Option<String>,
}

fn read_domain(row: &Row) -> Result<Domain, Failure> {
    Ok(Domain {
        id: column(row, "id")?,
        region: column(row, "region")?,
        send_region: column(row, "send_region")?,
        bucket: column(row, "bucket")?,
    })
}

/// `replyOnlyRefusal` (`api/src/mailbox/send.ts:287`).
fn reply_only_refusal(mailbox: &MailboxRow) -> Failure {
    Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "EPHEMERAL_REPLY_ONLY",
        if is_permanent_mailbox(mailbox) {
            "This credential can only reply from this inbox. A workspace owner or admin, or an unrestricted manage key, can start a thread from it."
        } else {
            "An ephemeral inbox cannot start a thread."
        },
    )
}

/// The checks `sendFromMailbox` makes of the mailbox row it locked (`api/src/mailbox/send.ts:370`):
/// its expiry, and an inbox's reply rules.
fn check_mailbox(
    current: &Current,
    message: &OutgoingMailboxMessage,
    in_thread: bool,
    recipients: &[String],
    now_ms: i64,
) -> Result<(), Failure> {
    let mailbox = &current.row;
    if current.expires_ms.is_some_and(|expires| expires <= now_ms) {
        return Err(Failure::known(
            StatusCode::CONFLICT,
            "MAILBOX_EXPIRED",
            "This temporary mailbox is no longer accepting new sends.",
        ));
    }
    if mailbox.kind != MailboxKind::Inbox {
        return Ok(());
    }
    let reply_only = is_reply_only_inbox(mailbox, message.as_workspace);
    if reply_only && !in_thread {
        return Err(reply_only_refusal(mailbox));
    }
    if mailbox.send_limits.per_day.is_none_or(|limit| limit == 0) {
        return Err(Failure::known(
            StatusCode::FORBIDDEN,
            "EPHEMERAL_SEND_DISABLED",
            "Replies are off for this inbox: it was created without send: {\"enabled\": true}, and sandbox inboxes never send. Reply from an address or inbox that sends, or create one with send enabled.",
        ));
    }
    let authors = current.reply_authors.as_deref().unwrap_or_default();
    if reply_only && !recipients.iter().all(|to| authors.contains(to)) {
        return Err(Failure::known(
            StatusCode::FORBIDDEN,
            "RECIPIENT_NOT_ALLOWED",
            "Replies may go only to authors in this inbox and thread.",
        ));
    }
    Ok(())
}

/// `enforceLimits`' refusal of an address whose deprecated cap turns its sending off.
fn check_sending_on(limits: SendLimits) -> Result<(), Failure> {
    if limits.per_hour == Some(0) || limits.per_day == Some(0) {
        return Err(Failure::known(
            StatusCode::FORBIDDEN,
            "MAILBOX_SEND_DISABLED",
            "Sending is off for this address: its sendLimits.perHour or perDay is 0. Set it to any other number to turn sending on.",
        ));
    }
    Ok(())
}

/// `enforceLimits`' loop guards over what the mailbox sent lately: `recent` to each recipient in
/// an hour, `in_thread` in this conversation in ten minutes (nothing outside a conversation).
fn check_loops(
    limits: SendLimits,
    recipients: &[&str],
    recent: &Value,
    in_thread: Option<i32>,
) -> Result<(), Failure> {
    let per_recipient = limits
        .per_recipient_per_hour
        .map_or(DEFAULT_PER_RECIPIENT_PER_HOUR, i64::from);
    for recipient in recipients {
        let sent = recent
            .get(recipient.to_lowercase())
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if sent >= per_recipient {
            let mut failure = Failure::known(
                StatusCode::TOO_MANY_REQUESTS,
                "RECIPIENT_SEND_LIMIT",
                format!(
                    "This mailbox already sent {sent} messages to {recipient} in the last hour. This guards against reply loops."
                ),
            );
            failure.retryable = true;
            return Err(failure);
        }
    }
    let per_thread = limits
        .per_thread_per_10_minutes
        .map_or(DEFAULT_PER_THREAD_PER_10_MINUTES, i64::from);
    if let Some(sent) = in_thread
        && i64::from(sent) >= per_thread
    {
        let mut failure = Failure::known(
            StatusCode::TOO_MANY_REQUESTS,
            "THREAD_LOOP_SUSPECTED",
            format!(
                "This mailbox sent {sent} messages in this conversation in the last 10 minutes. Wait before replying again."
            ),
        );
        failure.retryable = true;
        return Err(failure);
    }
    Ok(())
}

// ----- one message ---------------------------------------------------------------------------------

/// One SES-sized part of the envelope.
struct Part<'a> {
    to: Vec<&'a str>,
    cc: Vec<&'a str>,
    bcc: Vec<&'a str>,
}

impl<'a> Part<'a> {
    fn recipients(&self) -> impl Iterator<Item = &'a str> {
        self.to.iter().chain(&self.cc).chain(&self.bcc).copied()
    }
}

/// `envelopeParts` (`api/src/mailbox/send.ts:255`): the recipients in parts of 50, To first, then
/// Cc, then Bcc.
fn envelope_parts<'a>(to: &'a [String], cc: &'a [String], bcc: &'a [String]) -> Vec<Part<'a>> {
    let mut all: Vec<(u8, &'a str)> = Vec::with_capacity(to.len() + cc.len() + bcc.len());
    for (kind, list) in [(0_u8, to), (1, cc), (2, bcc)] {
        all.extend(list.iter().map(|address| (kind, address.as_str())));
    }
    all.chunks(MAX_RECIPIENTS)
        .map(|part| {
            let of = |kind: u8| -> Vec<&'a str> {
                part.iter()
                    .filter(|(of, _)| *of == kind)
                    .map(|(_, address)| *address)
                    .collect()
            };
            Part {
                to: of(0),
                cc: of(1),
                bcc: of(2),
            }
        })
        .collect()
}

/// What `queueMailboxEmail` is given for one part.
struct Request<'a> {
    message: &'a OutgoingMailboxMessage,
    part: &'a Part<'a>,
    /// The sender name, when there is one to send.
    from_name: Option<&'a str>,
    region: Option<&'a str>,
    headers: &'a [MailHeader],
    reply_authors: Option<&'a [String]>,
    /// The child sender the mail is sent as; nothing for the root.
    sender: Option<&'a str>,
}

/// `/^[!-9;-~]{1,126}$/` for the name, `/^[ -~]{1,995}$/` for the value, 996 in all.
fn valid_header(header: &MailHeader) -> bool {
    let (name, value) = (header.name.as_bytes(), header.value.as_bytes());
    (1..=126).contains(&name.len())
        && name.iter().all(|b| matches!(b, b'!'..=b'9' | b';'..=b'~'))
        && (1..=995).contains(&value.len())
        && value.iter().all(|b| matches!(b, b' '..=b'~'))
        && name.len() + value.len() <= 996
}

fn invalid(message: impl Into<String>, field: Option<&'static str>) -> Failure {
    let mut failure = Failure::known(
        StatusCode::UNPROCESSABLE_ENTITY,
        "VALIDATION_FAILED",
        message,
    );
    failure.field = field;
    failure
}

fn too_big(most: usize) -> String {
    format!("Too big: expected string to have <={most} characters")
}

/// `SendInput` (`api/src/sending/schemas.ts:110`) over what a mailbox send gives it, in the order
/// its issues are found: the first is the message, as `queueMailboxEmail` answers it. The callers
/// checked the request's own fields against their schemas, so what remains is the mailbox's part:
/// its address and its display name.
fn check_fields(request: &Request<'_>) -> Result<(), Failure> {
    let message = request.message;
    let workspace = message.actor.workspace_id.as_str();
    let from = message.from.as_str();
    if writes::js_len(from) > 460 {
        return Err(invalid(too_big(460), Some("from")));
    }
    if !writes::is_valid_mail_address(from) {
        return Err(invalid(
            "Use an email address or \"Name <address>\", or set fromName separately.",
            Some("from"),
        ));
    }
    if let Some(name) = request.from_name {
        if writes::js_len(name) > 200 {
            return Err(invalid(too_big(200), Some("fromName")));
        }
        // An RFC 2047 encoded word is judged as it decodes, which only TypeScript does.
        if name.contains("=?") {
            return Err(unreproduced(workspace, "encoded_sender_name"));
        }
        // formatted_sender writes the bare address for a name displayNameAllowed refuses.
        if jevf::formatted_sender(from, Some(name)) == from {
            return Err(invalid(
                "Sender name cannot contain an address, angle brackets, or control characters.",
                Some("fromName"),
            ));
        }
    }
    let part = request.part;
    let addresses = |list: &[&str]| list.iter().all(|to| writes::is_valid_mail_address(to));
    if part.to.is_empty() || !addresses(&part.to) {
        let field = if part.cc.len() > 49 {
            "to, cc"
        } else if part.bcc.len() > 49 {
            "to, bcc"
        } else {
            "to"
        };
        return Err(invalid("Invalid input", Some(field)));
    }
    // Their issues name an item (cc.3), which the callers' own schemas refuse first.
    let reply_to: Vec<&str> = message.reply_to.iter().map(String::as_str).collect();
    if part.cc.len() > 49 || part.bcc.len() > 49 || !addresses(&part.cc) || !addresses(&part.bcc) {
        return Err(unreproduced(workspace, "recipients"));
    }
    if reply_to.len() > 10 || !addresses(&reply_to) {
        return Err(unreproduced(workspace, "reply_to"));
    }
    let subject = message.subject.as_str();
    if subject.is_empty() {
        return Err(invalid(
            "Too small: expected string to have >=1 characters",
            Some("subject"),
        ));
    }
    if writes::js_len(subject) > 998 {
        return Err(invalid(too_big(998), Some("subject")));
    }
    if subject.contains(['\r', '\n']) {
        return Err(invalid(
            "Subject cannot contain line breaks.",
            Some("subject"),
        ));
    }
    let html = message.html.as_deref().filter(|h| !h.is_empty());
    let text = message.text.as_deref().filter(|t| !t.is_empty());
    if let Some(h) = html
        && writes::js_len(h) > MAX_BODY_CHARS
    {
        return Err(invalid(too_big(MAX_BODY_CHARS), Some("html")));
    }
    if let Some(t) = text
        && writes::js_len(t) > MAX_BODY_CHARS
    {
        return Err(invalid(too_big(MAX_BODY_CHARS), Some("text")));
    }
    if html.is_none() && text.is_none() {
        return Err(invalid(
            "Provide subject and html/text, or template, but not both.",
            None,
        ));
    }
    Ok(())
}

/// `mayScreenAtAccept` (`api/src/sending/front-door.ts:232`) for live mail: `explicit` is the
/// message's own `screen: true`.
fn may_screen_at_accept(hosted_screen: bool, mode: Option<ClassifierMode>, explicit: bool) -> bool {
    match mode.unwrap_or_default() {
        ClassifierMode::BypassAll => false,
        ClassifierMode::BypassHosted => explicit,
        ClassifierMode::Enforce | ClassifierMode::Flag => hosted_screen || explicit,
    }
}

/// `mayRunAcceptPolicy` (`api/src/sending/front-door.ts:240`): whether the accept still has a
/// verdict to ask for, local content rules to apply or an audited bypass to record.
fn may_run_accept_policy(
    multi_tenant: bool,
    hosted_screen: bool,
    ovr: &ScreenPolicyOverrides,
    explicit: bool,
) -> bool {
    let bypassed = matches!(
        ovr.classifier_mode,
        Some(ClassifierMode::BypassHosted | ClassifierMode::BypassAll)
    );
    may_screen_at_accept(hosted_screen, ovr.classifier_mode, explicit)
        || (bypassed && may_screen_at_accept(hosted_screen, None, explicit))
        || (multi_tenant
            && matches!(
                ovr.content_rules,
                Some(ContentRulesMode::Enforce | ContentRulesMode::StandardOnly)
            ))
}

/// Why a message is not queued.
enum Stop {
    Failure(Failure),
    /// `send_admission` refused: its decision, and the screen's size refusal it may name.
    Refused(Box<(Map<String, Value>, Option<ScreenRefusal>)>),
    /// `checkRecipientsEligible`'s rows.
    Ineligible(Vec<Value>),
    /// `Pass::Locked` refused to parse/screen HTML missing from `Prescreen::html_cache`.
    HtmlCacheMiss,
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

impl From<HtmlCacheMiss> for Stop {
    fn from(_: HtmlCacheMiss) -> Self {
        Self::HtmlCacheMiss
    }
}

/// The two passes over a message. Each runs every statement on what it holds: the pool before the
/// transaction, the transaction under its locks.
enum Pass<'a, 'b> {
    /// Before the locks: asks the classifier and keeps what it answered, and writes nothing.
    Collect {
        db: &'a Database,
        verdicts: &'a mut HashMap<String, ScreenResult>,
        html_cache: &'a mut HtmlCache,
        budget: Option<&'a SendScreenBudget>,
    },
    /// Under the locks: takes a verdict asked before them, never the classifier's, and queues.
    Locked {
        tx: &'a mut WriteTx<'b>,
        overrides_failed: &'a mut bool,
        verdicts: Option<&'a HashMap<String, ScreenResult>>,
        html_cache: Option<&'a HtmlCache>,
    },
}

impl Pass<'_, '_> {
    fn collecting(&self) -> bool {
        matches!(self, Self::Collect { .. })
    }

    /// The policy's `locks`, and the statement that asks `send_admission` under them.
    fn admission(&self) -> (&'static str, &'static Statement) {
        if self.collecting() {
            ("none", LazyLock::force(&PRECHECK))
        } else {
            ("held", LazyLock::force(&ADMISSION))
        }
    }

    async fn query(
        &mut self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, Failure> {
        match self {
            Self::Collect { db, .. } => db.query(statement, values).await,
            Self::Locked { tx, .. } => tx
                .query(statement, values)
                .await
                .map_err(DbError::into_failure),
        }
    }

    /// The runtime overrides, read on this pass's own connection.
    async fn overrides(&mut self, site: &Site<'_>) -> Vec<CachedOverride> {
        let (cache, multi_tenant) = (&site.shared.overrides, site.settings.multi_tenant);
        match self {
            Self::Collect { db, .. } => cache.load(OverrideExec::Pool(db), multi_tenant).await,
            Self::Locked {
                tx,
                overrides_failed,
                ..
            } => {
                let exec = OverrideExec::Tx(tx, overrides_failed);
                cache.load(exec, multi_tenant).await
            }
        }
    }

    /// The classifier's verdict on what a message would be asked about: asked for and kept by its
    /// key before the locks, only looked up by that key under them. Nothing when there is none.
    async fn verdict(
        &mut self,
        site: &Site<'_>,
        workspace: &str,
        asked: &ScreenSnapshot<'_>,
        required: bool,
        region: &str,
    ) -> Result<Option<ScreenResult>, ScreenError> {
        match self {
            Self::Collect {
                verdicts,
                html_cache,
                budget,
                ..
            } => {
                let precomputed = asked
                    .html
                    .filter(|h| !h.is_empty())
                    .and_then(|h| html_cache.get(&html_cache_key(h)))
                    .and_then(|entry| entry.read.as_ref())
                    .map(|read| match read {
                        Ok((rendered, signals)) => Ok(jevf::measure_screen_parts(
                            rendered,
                            signals.clone(),
                            asked.text,
                            asked.raw,
                        )),
                        Err(err) => Err(*err),
                    });
                let request = ScreenRequest {
                    cfg: &site.hs.screen,
                    limits: &site.hs.screen_limits,
                    overrides: site.shared.overrides.as_ref(),
                    multi_tenant: site.settings.multi_tenant,
                    workspace_id: workspace,
                    snapshot: asked,
                    required,
                    // This pass queues nothing, so its call names no email.
                    call: Some(ScreenCallContext {
                        email_id: None,
                        workspace_id: Some(workspace),
                        campaign_id: None,
                        region: Some(region),
                        shard: None,
                        kind: Some("transactional"),
                        required: Some(required),
                    }),
                    options: ScreenOptions::default(),
                    precomputed_measure: precomputed.as_ref(),
                    screen_budget: *budget,
                };
                match site.shared.jevf.screen_snapshot(request).await {
                    Ok(result) => {
                        if let Some(digest) = &result.digest {
                            verdicts.insert(digest.clone(), result.clone());
                        }
                        Ok(Some(result))
                    }
                    Err(ScreenError::Unavailable { .. }) => Ok(None),
                    Err(error) => Err(error),
                }
            }
            Self::Locked { verdicts, .. } => {
                let key = jevf::screen_key(workspace, Some(&site.hs.screen), asked, required);
                Ok(verdicts.and_then(|kept| kept.get(&key)).cloned())
            }
        }
    }

    async fn run_html<T, F>(
        budget: Option<&SendScreenBudget>,
        workspace: &str,
        work: F,
    ) -> Result<T, Stop>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        match budget {
            Some(budget) => budget.run(move || Ok(work())).await,
            None => {
                SendScreenBudget::single(workspace)
                    .run(move || Ok(work()))
                    .await
            }
        }
        .map_err(Stop::Failure)
    }

    async fn validate_html(
        &mut self,
        workspace: &str,
        html: &str,
    ) -> Result<Result<(), ValidateHtmlError>, Stop> {
        match self {
            Self::Collect {
                html_cache, budget, ..
            } => {
                let key = html_cache_key(html);
                if let Some(res) = html_cache.get(&key).and_then(|e| e.validation) {
                    return Ok(res);
                }
                let res = if html.is_empty() {
                    Ok(())
                } else {
                    let owned = html.to_owned();
                    Self::run_html(*budget, workspace, move || {
                        html_screen::validate_html_urls(&owned)
                    })
                    .await?
                };
                if matches!(res, Err(ValidateHtmlError::TimedOut)) {
                    return Err(html_screen::timeout_failure().into());
                }
                html_cache.entry(key).or_default().validation = Some(res);
                Ok(res)
            }
            Self::Locked { html_cache, .. } => Ok(cached_html(*html_cache, html)?
                .validation
                .ok_or(HtmlCacheMiss)?),
        }
    }

    async fn measure_screen(
        &mut self,
        workspace: &str,
        html: Option<&str>,
        text: Option<&str>,
    ) -> Result<Result<jevf::ScreenMeasure, ReadHtmlError>, Stop> {
        let Some(html) = html.filter(|h| !h.is_empty()) else {
            return Ok(Ok(jevf::measure_plain_screen(text, None)));
        };
        let read = match self {
            Self::Collect {
                html_cache, budget, ..
            } => {
                let key = html_cache_key(html);
                if let Some(res) = html_cache.get(&key).and_then(|e| e.read.as_ref()) {
                    res.clone()
                } else {
                    let owned = html.to_owned();
                    let res = Self::run_html(*budget, workspace, move || {
                        html_screen::read_html_signals(&owned).map(|r| {
                            let mut signals = r.mismatches;
                            signals.extend(r.hosts);
                            (r.text, signals)
                        })
                    })
                    .await?;
                    if matches!(res, Err(ReadHtmlError::TimedOut)) {
                        return Err(html_screen::timeout_failure().into());
                    }
                    html_cache.entry(key).or_default().read = Some(res.clone());
                    res
                }
            }
            Self::Locked { html_cache, .. } => cached_html(*html_cache, html)?
                .read
                .as_ref()
                .cloned()
                .ok_or(HtmlCacheMiss)?,
        };
        let (rendered, signals) = match read {
            Ok(pair) => pair,
            Err(err) => return Ok(Err(err)),
        };
        Ok(Ok(jevf::measure_screen_parts(
            &rendered, signals, text, None,
        )))
    }

    async fn screened_html(
        &mut self,
        workspace: &str,
        html: &str,
    ) -> Result<Result<String, HtmlScreenError>, Stop> {
        match self {
            Self::Collect {
                html_cache, budget, ..
            } => {
                let key = html_cache_key(html);
                if let Some(res) = html_cache.get(&key).and_then(|e| e.probation.as_ref()) {
                    return Ok(res.clone());
                }
                let owned = html.to_owned();
                let res = Self::run_html(*budget, workspace, move || {
                    html_screen::screened_html(&owned, None)
                })
                .await?;
                if matches!(res, Err(HtmlScreenError::TimedOut)) {
                    return Err(html_screen::timeout_failure().into());
                }
                html_cache.entry(key).or_default().probation = Some(res.clone());
                Ok(res)
            }
            Self::Locked { html_cache, .. } => Ok(cached_html(*html_cache, html)?
                .probation
                .as_ref()
                .cloned()
                .ok_or(HtmlCacheMiss)?),
        }
    }

    async fn assert_kept_images(
        &mut self,
        workspace: &str,
        html: &str,
    ) -> Result<Result<(), HtmlScreenError>, Stop> {
        match self {
            Self::Collect {
                html_cache, budget, ..
            } => {
                let key = html_cache_key(html);
                if let Some(res) = html_cache.get(&key).and_then(|e| e.standard.as_ref()) {
                    return Ok(res.clone());
                }
                let owned = html.to_owned();
                let res = Self::run_html(*budget, workspace, move || {
                    html_screen::assert_kept_images(&owned)
                })
                .await?;
                if matches!(res, Err(HtmlScreenError::TimedOut)) {
                    return Err(html_screen::timeout_failure().into());
                }
                html_cache.entry(key).or_default().standard = Some(res.clone());
                Ok(res)
            }
            Self::Locked { html_cache, .. } => Ok(cached_html(*html_cache, html)?
                .standard
                .as_ref()
                .cloned()
                .ok_or(HtmlCacheMiss)?),
        }
    }
}

/// The probation copy (`screened-html.ts probationCopy`).
struct Cleaned {
    subject: String,
    text: Option<String>,
    html: Option<String>,
    from_name: Option<String>,
}

/// One queued email, or under [`Pass::Collect`] what it would be.
struct Queued {
    email_id: String,
    /// Queued unscreened for `screenHeldMail`, which the dispatcher is never woken for.
    held: bool,
    decision: Map<String, Value>,
}

/// `queueMailboxEmail` (`api/src/sending/front-door.ts:745`): one transactional email from a
/// mailbox through the send admission, recipient eligibility and the content policy, then (under
/// the locks) into `sending_emails`.
async fn queue_mailbox_email(
    pass: &mut Pass<'_, '_>,
    site: &Site<'_>,
    request: &Request<'_>,
) -> Result<Queued, Stop> {
    let message = request.message;
    let workspace = message.actor.workspace_id.as_str();
    let hs = site.hs;
    if request.headers.len() > MAX_HEADERS {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "TOO_MANY_HEADERS",
            "SES accepts at most 15 message headers including unsubscribe and threading headers.",
        );
        failure.field = Some("headers");
        return Err(failure.into());
    }
    check_fields(request)?;
    if let Some(header) = request.headers.iter().find(|header| !valid_header(header)) {
        return Err(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_MIME_HEADER",
            format!(
                "Header {} is not a valid single-line ASCII header.",
                header.name
            ),
        )
        .into());
    }
    let text = message.text.as_deref().filter(|t| !t.is_empty());
    let html = message.html.as_deref().filter(|h| !h.is_empty());
    if let Some(raw_html) = html
        && let Err(err) = pass.validate_html(workspace, raw_html).await?
    {
        return Err(err.into_failure(None).into());
    }
    let recipients: Vec<&str> = request.part.recipients().collect();
    // The same bulk evidence as a direct send, over the whole envelope and every header.
    let pairs: Vec<(&str, &str)> = request
        .headers
        .iter()
        .map(|header| (header.name.as_str(), header.value.as_str()))
        .collect();
    let bulk = hosted_direct::is_bulk_envelope(&recipients, &pairs);

    // Read once: every policy of this message is resolved from this one snapshot.
    let active = pass.overrides(site).await;
    let source = overrides::screen_source_of(Some(&message.actor.key_id), false);
    let ovr = overrides::screen_policy_overrides_from(&active, Some(workspace), Some(source));
    let bypassed = matches!(
        ovr.classifier_mode,
        Some(ClassifierMode::BypassHosted | ClassifierMode::BypassAll)
    );
    let oversize = if hs.hosted_screen && !bypassed {
        let limit = hs.screen_limits.message_bytes;
        match pass.measure_screen(workspace, html, text).await? {
            Ok(measure) => {
                jevf::assert_screenable(&measure, limit, ScreenScope::Message, None).err()
            }
            Err(ReadHtmlError::OverLimit) => Some(ScreenRefusal::Unreadable { index: None }),
            Err(ReadHtmlError::TimedOut) => return Err(html_screen::timeout_failure().into()),
        }
    } else {
        None
    };

    // The send admission decision: outside the locks a check, under them the charge.
    let (locks, statement) = pass.admission();
    let mut mail = Map::new();
    mail.insert("host".into(), host_of(&message.from).to_lowercase().into());
    if let Some(region) = request.region.filter(|region| !region.is_empty()) {
        mail.insert("region".into(), region.into());
    }
    mail.insert("kind".into(), "transactional".into());
    mail.insert("attachments".into(), Value::Array(Vec::new()));
    // contentBytes: the UTF-8 bytes of html, text and subject.
    mail.insert(
        "bodyBytes".into(),
        (html.map_or(0, str::len) + text.map_or(0, str::len) + message.subject.len()).into(),
    );
    mail.insert("duplicate".into(), false.into());
    mail.insert("invalid".into(), false.into());
    mail.insert("oversize".into(), oversize.is_some().into());
    let mut terms = site.policy.clone();
    terms.insert("stage".into(), "send".into());
    terms.insert("locks".into(), locks.into());
    terms.insert("mails".into(), Value::Array(vec![Value::Object(mail)]));
    // Every recipient is charged and billable; a bulk mail's count as marketing.
    terms.insert("cost".into(), recipients.len().into());
    terms.insert(
        "marketing".into(),
        (if bulk { recipients.len() } else { 0 }).into(),
    );
    terms.insert("billable".into(), recipients.len().into());
    let terms = Value::Object(terms);
    let mut actor = json!({ "id": message.actor.key_id, "domains": message.actor.domains });
    if let (Some(sender), Some(actor)) = (request.sender, actor.as_object_mut()) {
        actor.insert("sender".into(), sender.into());
    }
    let values: [&(dyn ToSql + Sync); 4] = [&workspace, &actor, &terms, &workspace];
    let rows = pass.query(statement, &values).await?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let decision: Option<Value> = column(row, "s")?;
    let probation: Option<String> = column(row, "probation")?;
    drop(rows);
    let Some(Value::Object(decision)) = decision else {
        return Err(Failure::internal().into());
    };
    let allowed = decision.get("allowed");
    let admitted = allowed == Some(&Value::Bool(true));
    // Truthy but not boolean true: the function admits only for JSON true, and this is not guessed at.
    let unreadable = !admitted && truthy(allowed);
    if unreadable {
        log::write(
            "error",
            vec![
                ("code", "ADMISSION_DECISION_UNREADABLE".into()),
                ("workspaceId", workspace.into()),
            ],
        );
        return Err(Failure::internal().into());
    }
    if !admitted {
        return Err(Stop::Refused(Box::new((decision, oversize))));
    }

    // The route the decision chose: its region, binding and connection.
    let route = decision
        .get("mails")
        .and_then(Value::as_array)
        .and_then(|mails| mails.first())
        .ok_or_else(Failure::internal)?;
    let region = route
        .get("region")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?
        .to_owned();
    let connection = route.get("connection").filter(|c| truthy(Some(*c)));
    let of = |name: &str| connection.and_then(|connection| connection.get(name));
    let shared_connection = of("kind").is_some_and(|kind| kind == "shared");
    let pool_tier = of("pool_tier").and_then(Value::as_str).map(str::to_owned);
    let legacy_names = of("legacy_names").and_then(Value::as_bool);
    let binding = route.get("binding").filter(|b| truthy(Some(*b))).cloned();

    let explicit = message.screen == Some(true);
    let threaded = request
        .headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("in-reply-to"));
    let headers: Vec<Value> = request
        .headers
        .iter()
        .map(|header| json!({ "Name": header.name, "Value": header.value }))
        .collect();
    let mut snapshot = Map::new();
    snapshot.insert("testCampaignId".into(), Value::Null);
    snapshot.insert(
        "untrustedContent".into(),
        (request.reply_authors.is_some() || threaded).into(),
    );
    snapshot.insert("from".into(), message.from.as_str().into());
    if let Some(name) = request.from_name {
        snapshot.insert("fromName".into(), name.into());
    }
    snapshot.insert("to".into(), request.part.to.as_slice().into());
    snapshot.insert("cc".into(), request.part.cc.as_slice().into());
    snapshot.insert("bcc".into(), request.part.bcc.as_slice().into());
    snapshot.insert("replyTo".into(), message.reply_to.as_slice().into());
    snapshot.insert("region".into(), region.as_str().into());
    snapshot.insert("kind".into(), "transactional".into());
    snapshot.insert("subject".into(), message.subject.as_str().into());
    if let Some(raw_html) = html {
        snapshot.insert("html".into(), raw_html.into());
    }
    if let Some(raw_text) = text {
        snapshot.insert("text".into(), raw_text.into());
    }
    snapshot.insert("attachments".into(), Value::Array(Vec::new()));
    snapshot.insert("tracking".into(), message.tracking.unwrap_or(false).into());
    snapshot.insert("headers".into(), Value::Array(headers));
    if explicit {
        snapshot.insert("screen".into(), true.into());
    }
    if let Some(binding) = binding {
        snapshot.insert("binding".into(), binding);
    }
    if bulk {
        snapshot.insert("bulk".into(), true.into());
    }
    if let Some(authors) = request.reply_authors {
        snapshot.insert("replyAuthors".into(), authors.into());
    }
    if message.sealed {
        snapshot.insert("sealed".into(), true.into());
    }
    snapshot.insert("mailbox".into(), true.into());

    // checkRecipientsEligible: every ineligible recipient, or none. A reply's authors are exempt
    // from a suppression that only email validation made.
    let destinations: Vec<String> = recipients.iter().map(|to| to.to_lowercase()).collect();
    let input = json!([{
        "ord": 0,
        "marketing": false,
        "destinations": destinations,
        "reply_authors": request.reply_authors.unwrap_or_default(),
        "topic": null,
    }]);
    let values: [&(dyn ToSql + Sync); 2] = [&input, &workspace];
    let rows = pass.query(LazyLock::force(&ELIGIBILITY), &values).await?;
    if !rows.is_empty() {
        let found = rows
            .iter()
            .map(|row| {
                Ok(json!({
                    "ord": column::<i32>(row, "ord")?,
                    "email": column::<String>(row, "email")?,
                    "reason": column::<String>(row, "reason")?,
                }))
            })
            .collect::<Result<Vec<Value>, Failure>>()?;
        return Err(Stop::Ineligible(found));
    }
    drop(rows);

    // screenOutgoingAtAccept: the content policy, and the classifier's verdict where it applies.
    let email_id = if pass.collecting() {
        String::new()
    } else {
        writes::row_id("email")
    };
    let (mut held, mut count_screened) = (false, false);
    let mut verdict: Option<Value> = None;
    let mut copy: Option<Cleaned> = None;
    if may_run_accept_policy(site.settings.multi_tenant, hs.hosted_screen, &ovr, explicit) {
        let cfg = PolicyConfig {
            hosted_screen: hs.hosted_screen,
            trusted_pool: hs.trusted_pool,
            builtin_domain: site.settings.builtin_domain.as_deref(),
        };
        let input = PolicyInput {
            shared: shared_connection,
            pool_tier: pool_tier.as_deref(),
            legacy_names,
            from: &message.from,
            probation: probation.is_some(),
            simulated: false,
            kind: "transactional",
            screen: explicit,
        };
        let policy = overrides::resolve_hosted_content_policy(&cfg, &input, &ovr);
        if let Some(failure) = overrides::shared_format_refusal(false, false, &policy) {
            return Err(failure.into());
        }
        // Hosted content rules: probation rewrites HTML and strips bidi; standard checks images and SVG CSS.
        let cleaned = match policy.rules {
            Some(ContentRules::Probation) => {
                let screened_html = match html {
                    Some(raw_html) => Some(
                        pass.screened_html(workspace, raw_html)
                            .await?
                            .map_err(|err| err.into_failure(None))?,
                    ),
                    None => None,
                };
                Some(Cleaned {
                    subject: jevf::probation_text(&message.subject),
                    text: text.map(jevf::probation_text),
                    html: screened_html,
                    from_name: request.from_name.map(jevf::probation_text),
                })
            }
            Some(ContentRules::Standard) => {
                if let Some(raw_html) = html {
                    pass.assert_kept_images(workspace, raw_html)
                        .await?
                        .map_err(|err| err.into_failure(None))?;
                }
                None
            }
            None => None,
        };
        let rules = policy.rules.map(ContentRules::as_str);
        if policy.screened {
            let (subject, body_text, body_html, from_name) = match &cleaned {
                Some(copy) => (
                    copy.subject.as_str(),
                    copy.text.as_deref(),
                    copy.html.as_deref(),
                    copy.from_name.as_deref(),
                ),
                None => (message.subject.as_str(), text, html, request.from_name),
            };
            let asked = ScreenSnapshot {
                from: &message.from,
                from_name,
                kind: "transactional",
                subject,
                text: body_text,
                html: body_html,
                raw: None,
                recipients: recipients.len(),
            };
            let answered = pass
                .verdict(site, workspace, &asked, policy.required, &region)
                .await;
            let found = match answered {
                Ok(found) => found,
                Err(ScreenError::Refused(refusal)) => {
                    return Err(jevf::screen_refusal_to_failure(&refusal).into());
                }
                Err(ScreenError::TimedOut) => return Err(html_screen::timeout_failure().into()),
                Err(ScreenError::Busy) => return Err(screen_pool::pool_busy_failure().into()),
                Err(ScreenError::Unavailable { .. }) => return Err(Failure::internal().into()),
            };
            match found {
                // Recorded for the pass under the locks to decide, refusals included.
                _ if pass.collecting() => {}
                None => {
                    // No verdict for exactly this content: accepted and held (screened = false)
                    // for screenHeldMail, as an outage holds it. Never sent unscreened.
                    held = true;
                    log::write(
                        "warn",
                        vec![
                            ("code", "CONTENT_SCREEN_HELD".into()),
                            ("workspaceId", workspace.into()),
                            ("emailId", email_id.as_str().into()),
                            ("region", region.as_str().into()),
                            ("kind", "transactional".into()),
                            ("required", policy.required.into()),
                            ("message", NO_VERDICT.into()),
                        ],
                    );
                }
                Some(result) => {
                    let flagged = result.spam >= result.threshold;
                    let flag_only = ovr.classifier_mode == Some(ClassifierMode::Flag);
                    let enforced = policy.required || hs.screen.mode == ScreenMode::Reject;
                    if flagged && !flag_only && enforced {
                        log::write(
                            "warn",
                            vec![
                                ("code", "CONTENT_REJECTED_SPAM".into()),
                                ("workspaceId", workspace.into()),
                                ("emailId", email_id.as_str().into()),
                                ("spam", result.spam.into()),
                                ("model", result.model.as_str().into()),
                                ("threshold", result.threshold.into()),
                            ],
                        );
                        return Err(Failure::known(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "CONTENT_REJECTED_SPAM",
                            "The content classifier judged this message to be deceptive or harmful.",
                        )
                        .into());
                    }
                    if flagged {
                        log::write(
                            "warn",
                            vec![
                                ("code", "CONTENT_SPAM_SUSPECTED".into()),
                                ("workspaceId", workspace.into()),
                                ("emailId", email_id.as_str().into()),
                                ("spam", result.spam.into()),
                                ("model", result.model.as_str().into()),
                            ],
                        );
                    }
                    let mut passed = Map::new();
                    passed.insert("status".into(), "passed".into());
                    passed.insert("spam".into(), result.spam.into());
                    passed.insert("model".into(), result.model.into());
                    if let Some(digest) = result.digest {
                        passed.insert("digest".into(), digest.into());
                    }
                    passed.insert("rules".into(), rules.into());
                    verdict = Some(Value::Object(passed));
                    count_screened = policy.hosted;
                    copy = cleaned;
                }
            }
        } else if !pass.collecting()
            && let Some(by) = &ovr.classifier_override_id
            && overrides::resolve_hosted_content_policy(
                &cfg,
                &input,
                &ScreenPolicyOverrides::default(),
            )
            .screened
        {
            // Unscreened only because an operator's override says so: the bypass is on the record.
            verdict = Some(json!({
                "status": "skipped",
                "reason": format!("override:{by}"),
                "rules": rules,
            }));
            copy = cleaned;
        }
    }
    if pass.collecting() {
        return Ok(Queued {
            email_id,
            held,
            decision,
        });
    }

    let mut subject = message.subject.clone();
    if let Some(copy) = copy {
        snapshot.insert("subject".into(), copy.subject.as_str().into());
        if let Some(copy_text) = copy.text {
            snapshot.insert("text".into(), copy_text.into());
        }
        if let Some(copy_html) = copy.html {
            snapshot.insert("html".into(), copy_html.into());
        }
        if let Some(name) = copy.from_name {
            snapshot.insert("fromName".into(), name.into());
        }
        subject = copy.subject;
    }
    if let Some(verdict) = verdict {
        snapshot.insert("screenVerdict".into(), verdict);
    }
    // queueEmail: the email row, which is the dispatch queue entry.
    let to = Value::from(request.part.to.as_slice());
    let cc = Value::from(request.part.cc.as_slice());
    let bcc = Value::from(request.part.bcc.as_slice());
    let snapshot = Value::Object(snapshot);
    let screened = !held;
    let statement = if count_screened {
        &QUEUE_COUNTED
    } else {
        &QUEUE
    };
    let values: [&(dyn ToSql + Sync); 12] = [
        &email_id,
        &workspace,
        &message.actor.key_id,
        &region,
        &message.from,
        &to,
        &cc,
        &bcc,
        &subject,
        &snapshot,
        &screened,
        &request.sender,
    ];
    pass.query(statement, &values).await?;
    Ok(Queued {
        email_id,
        held,
        decision,
    })
}

/// `resolveDomainSender` (`api/src/senders/gate.ts:70`): the child sender a workspace-level
/// actor's mail goes out as. A credential bound to a sender keeps its own.
async fn resolve_sender(
    pass: &mut Pass<'_, '_>,
    site: &Site<'_>,
    message: &OutgoingMailboxMessage,
) -> Result<Option<String>, Failure> {
    let actor = &message.actor;
    if !message.resolve_sender || !site.settings.senders || actor.sender_id.is_some() {
        return Ok(actor.sender_id.clone());
    }
    let host = message.from.rsplit('@').next().unwrap_or_default();
    let host = writes::js_trim(host).to_lowercase();
    if host.is_empty() {
        return Ok(None);
    }
    let labels: Vec<&str> = host.split('.').collect();
    let names: Vec<String> = (0..labels.len())
        .map(|from| labels.get(from..).unwrap_or_default().join("."))
        .filter(|name| !name.is_empty())
        .collect();
    let values: [&(dyn ToSql + Sync); 2] = [&actor.workspace_id, &names];
    let rows = pass.query(&SENDER, &values).await?;
    match rows.first() {
        Some(row) => column(row, "sender_id"),
        None => Ok(None),
    }
}

/// What `mailboxRequests` reads and builds for a message, and what `queueMailboxEmail` made of
/// each part of its envelope.
struct Requests {
    domain: Option<Domain>,
    headers: Vec<MailHeader>,
    from_name: Option<String>,
    emails: Vec<Queued>,
}

/// `mailboxRequests` (`api/src/mailbox/send.ts:299`), the sender, and one `queueMailboxEmail` for
/// each part of the envelope: what both passes do alike, from the mailbox row each read.
async fn queue_requests(
    pass: &mut Pass<'_, '_>,
    site: &Site<'_>,
    message: &OutgoingMailboxMessage,
    current: &Current,
    lifecycle: Lifecycle,
) -> Result<Requests, Stop> {
    let workspace = message.actor.workspace_id.as_str();
    let archived = lifecycle != Lifecycle::Default;
    let mail_bucket = site.settings.mail_bucket.as_deref();
    let bound = hosted_sent_bucket(mail_bucket, site.settings.mail_store_r2, archived);
    let values: [&(dyn ToSql + Sync); 4] = [
        &current.row.domain_id,
        &workspace,
        &bound,
        &site.settings.mx_inbound_region,
    ];
    let rows = pass.query(&DOMAIN, &values).await?;
    let domain = rows.first().map(read_domain).transpose()?;
    drop(rows);
    let headers = request_headers(message);
    let from_name = message
        .from_name
        .clone()
        .or_else(|| current.row.display_name.clone());
    let sender = resolve_sender(pass, site, message).await?;
    let region = if site.regional() {
        message.region.as_deref()
    } else {
        domain
            .as_ref()
            .and_then(|domain| domain.send_region.as_deref())
    };
    let mut emails = Vec::new();
    for part in envelope_parts(&message.to, &message.cc, &message.bcc) {
        let request = Request {
            message,
            part: &part,
            from_name: from_name.as_deref().filter(|name| !name.is_empty()),
            region,
            headers: &headers,
            reply_authors: current.reply_authors.as_deref(),
            sender: sender.as_deref(),
        };
        emails.push(queue_mailbox_email(pass, site, &request).await?);
    }
    Ok(Requests {
        domain,
        headers,
        from_name,
        emails,
    })
}

/// The recipients as `mailboxForSend` and `enforceLimits` compare them.
fn lowered(message: &OutgoingMailboxMessage) -> Vec<String> {
    let all = message.to.iter().chain(&message.cc).chain(&message.bcc);
    all.map(|recipient| recipient.to_lowercase()).collect()
}

/// The conversation a message continues: an empty ID is none, as in TypeScript.
fn thread_of(message: &OutgoingMailboxMessage) -> Option<&str> {
    message.thread_id.as_deref().filter(|id| !id.is_empty())
}

// ----- the entry points ----------------------------------------------------------------------------

/// Evaluates the classifier outside any transaction (`api/src/mailbox/send.ts:342`): builds each
/// email as [`send_from_mailbox`] will, from the mailbox as it reads now and without a lock, and
/// asks the classifier what that pass would. Writes nothing but the classifier's call records.
/// Returns `None` when nothing would be screened or when pre-screening fails: the send then holds
/// what needs a verdict unscreened for `screenHeldMail`.
pub(crate) async fn prescreen_mailbox_send(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    message: &OutgoingMailboxMessage,
    precomputed_html: Option<HtmlCache>,
    screen_budget: &mut Option<SendScreenBudget>,
) -> Result<Option<Prescreen>, Failure> {
    let Some(site) = Site::of(settings, shared) else {
        return Ok(None);
    };
    if unsupported(settings, message).is_some() {
        return Ok(None);
    }
    // screensMailboxSend: queueMailboxEmail's own test, under the overrides that apply to all mail.
    let active = shared
        .overrides
        .load(OverrideExec::Pool(db), settings.multi_tenant)
        .await;
    let mode = overrides::screen_policy_overrides_from(&active, None, None).classifier_mode;
    let mut html_cache = precomputed_html.unwrap_or_default();
    if let Some(raw_html) = message.html.as_deref().filter(|h| !h.is_empty())
        && !html_cache.contains_key(&html_cache_key(raw_html))
    {
        let budget = screen_budget
            .get_or_insert_with(|| SendScreenBudget::single(&message.actor.workspace_id));
        html_cache.extend(
            precompute_html_only_bounded(budget, raw_html.to_owned())
                .await?
                .html_cache,
        );
    }
    if !may_screen_at_accept(site.hs.hosted_screen, mode, message.screen == Some(true)) {
        return Ok((!html_cache.is_empty()).then_some(Prescreen {
            verdicts: HashMap::new(),
            html_cache,
            collect: false,
        }));
    }
    let (thread, recipients) = (thread_of(message), lowered(message));
    let values: [&(dyn ToSql + Sync); 4] = [
        &message.mailbox.id,
        &message.actor.workspace_id,
        &thread,
        &recipients,
    ];
    let rows = match db.query(&MAILBOX_READ, &values).await {
        Ok(rows) => rows,
        Err(_) => {
            return Ok((!html_cache.is_empty()).then_some(Prescreen {
                verdicts: HashMap::new(),
                html_cache,
                collect: false,
            }));
        }
    };
    let Some(first) = rows.first() else {
        return Ok((!html_cache.is_empty()).then_some(Prescreen {
            verdicts: HashMap::new(),
            html_cache,
            collect: false,
        }));
    };
    let Ok(current) = read_mailbox(first) else {
        return Ok((!html_cache.is_empty()).then_some(Prescreen {
            verdicts: HashMap::new(),
            html_cache,
            collect: false,
        }));
    };
    drop(rows);
    let mut verdicts = HashMap::new();
    let mut pass = Pass::Collect {
        db,
        verdicts: &mut verdicts,
        html_cache: &mut html_cache,
        budget: screen_budget.as_ref(),
    };
    let lifecycle = Lifecycle::of(&current.row);
    let asked = queue_requests(&mut pass, &site, message, &current, lifecycle).await;
    shared.jevf.flush_calls(db).await;
    match asked {
        Ok(_) => {}
        Err(Stop::Failure(failure)) if screen_pool::is_screening_overload(&failure) => {
            return Err(failure);
        }
        // Keep any already-computed `html_cache` (and whatever verdicts were collected before an
        // error) so `Pass::Locked` does not miss on HTML; missing verdict keys hold unscreened.
        Err(_) if html_cache.is_empty() => return Ok(None),
        Err(_) => {}
    }
    Ok(Some(Prescreen {
        verdicts,
        html_cache,
        collect: false,
    }))
}

/// A stopped send as the caller answers it.
fn stopped(
    stop: Stop,
    settings: &Owned,
    workspace: &str,
    request_id: &RequestId,
) -> MailboxSendError {
    let workspace = Some(workspace.to_owned());
    match stop {
        Stop::Failure(failure) => MailboxSendError::Failure(failure),
        Stop::Refused(refused) => {
            let (decision, oversize) = *refused;
            MailboxSendError::Refusal(Box::new(hosted_direct::render_admission_refusal(
                settings,
                &decision,
                false,
                1,
                &[oversize],
                workspace,
                Duration::ZERO,
                request_id,
            )))
        }
        Stop::HtmlCacheMiss => MailboxSendError::HtmlCacheMiss,
        Stop::Ineligible(rows) => MailboxSendError::Refusal(Box::new(RenderedRefusal {
            outcome: hosted_direct::render_ineligible_refusal(
                &rows,
                false,
                1,
                workspace,
                Duration::ZERO,
                request_id,
            ),
            limit_reached: false,
            status: 422,
            code: "RECIPIENT_INELIGIBLE",
        })),
    }
}

/// Queues a mailbox send inside the caller's `WriteTx` (`api/src/mailbox/send.ts:360`) and stores
/// it in its conversation. Never calls the classifier under the locks: it takes a verdict from
/// `message.prescreen` only for exactly the content it queues, and holds what has none unscreened
/// for `screenHeldMail`. Nothing it wrote survives a refusal: the caller rolls the transaction
/// back, and commits with `commit_send` otherwise.
pub(crate) async fn send_from_mailbox(
    tx: &mut WriteTx<'_>,
    settings: &Owned,
    shared: &SharedState,
    overrides_failed: &mut bool,
    message: &OutgoingMailboxMessage,
    request_id: &RequestId,
) -> Result<MailboxSendResult, MailboxSendError> {
    let workspace = message.actor.workspace_id.as_str();
    let Some(site) = Site::of(settings, shared) else {
        return Err(unreproduced(workspace, "settings").into());
    };
    if let Some(reason) = unsupported(settings, message) {
        return Err(unreproduced(workspace, reason).into());
    }
    let recipients: Vec<&str> = message
        .to
        .iter()
        .chain(&message.cc)
        .chain(&message.bcc)
        .map(String::as_str)
        .collect();
    if recipients.is_empty() {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "RECIPIENT_REQUIRED",
            "Add at least one recipient.",
        );
        failure.field = Some("to");
        return Err(failure.into());
    }
    if recipients.len() > MAX_RECIPIENTS {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "TOO_MANY_RECIPIENTS",
            "At most 50 recipients across to, cc and bcc.",
        );
        failure.field = Some("to");
        return Err(failure.into());
    }
    let mut pass = Pass::Locked {
        tx,
        overrides_failed,
        verdicts: message.prescreen.as_ref().map(|asked| &asked.verdicts),
        html_cache: message.prescreen.as_ref().map(|asked| &asked.html_cache),
    };

    // The mailbox row, locked: every rule below is decided on it, never on the caller's read.
    let thread = thread_of(message);
    let folded = lowered(message);
    let values: [&(dyn ToSql + Sync); 4] = [&message.mailbox.id, &workspace, &thread, &folded];
    let rows = pass.query(&MAILBOX_LOCK, &values).await?;
    let Some(row) = rows.first() else {
        return Err(
            Failure::known(StatusCode::NOT_FOUND, "NOT_FOUND", "Mailbox was not found.").into(),
        );
    };
    let current = read_mailbox(row)?;
    drop(rows);
    check_mailbox(
        &current,
        message,
        thread.is_some(),
        &folded,
        clock::unix_ms(),
    )?;

    // enforceLimits: the loop guards. The workspace's own limits are the send admission's.
    let limits = current.row.send_limits;
    check_sending_on(limits)?;
    let mut distinct: Vec<&str> = Vec::with_capacity(folded.len());
    for recipient in &folded {
        if !distinct.contains(&recipient.as_str()) {
            distinct.push(recipient.as_str());
        }
    }
    let values: [&(dyn ToSql + Sync); 3] = [&message.mailbox.id, &thread, &distinct];
    let rows = pass.query(&LIMITS, &values).await?;
    let row = rows.first().ok_or_else(Failure::internal)?;
    let in_thread: i32 = column(row, "thread")?;
    let recent: Value = column(row, "recent")?;
    drop(rows);
    check_loops(limits, &recipients, &recent, thread.map(|_| in_thread))?;

    // The workspace's send scope, only after the mailbox row. The send admission decision comes
    // first under it: a refused sender is answered before the mailbox domain's own setup.
    let lifecycle = Lifecycle::of(&current.row);
    let archived = lifecycle != Lifecycle::Default;
    let values: [&(dyn ToSql + Sync); 1] = [&workspace];
    pass.query(&LOCK_SCOPE, &values).await?;
    let message_id = writes::new_id("msg");
    let requests = queue_requests(&mut pass, &site, message, &current, lifecycle)
        .await
        .map_err(|stop| stopped(stop, settings, workspace, request_id))?;
    let Some(email_id) = requests.emails.first().map(|email| email.email_id.clone()) else {
        return Err(Failure::internal().into());
    };
    // The dispatcher is woken for what was queued screened. An envelope is one email here: SES
    // takes the 50 recipients a mailbox send may have in one message.
    let mut wake = DispatchWake::default();
    for email in &requests.emails {
        let (keys, header) = hosted_direct::dispatch_wake(&email.decision, &[email.held]);
        for key in keys {
            if !wake.wake_keys.contains(&key) {
                wake.wake_keys.push(key);
            }
        }
        wake.wake_header = match (wake.wake_header.take(), header) {
            (Some(woken), Some(header)) => Some(format!("{woken},{header}")),
            (woken, header) => woken.or(header),
        };
    }

    let placed = requests.domain.as_ref().and_then(|domain| {
        let bucket = domain.bucket.as_deref().filter(|name| !name.is_empty())?;
        Some((domain, bucket))
    });
    let Some((domain, bucket)) = placed else {
        return Err(Failure::known(
            StatusCode::CONFLICT,
            "MAILBOX_DOMAIN_NOT_READY",
            "The mailbox domain has no receiving setup; enable it again.",
        )
        .into());
    };
    if !site.regional()
        && let Some(region) = message.region.as_deref().filter(|name| !name.is_empty())
        && domain.send_region.as_deref() != Some(region)
    {
        let mut failure = Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "MAILBOX_REGION_MISMATCH",
            "Tracked mail must use the mailbox region.",
        );
        failure.field = Some("region");
        return Err(failure.into());
    }

    // The conversation: a new one for a message that continues none, and one more message in it.
    let now = clock::now_iso();
    let thread_id = match thread {
        Some(thread) => thread.to_owned(),
        None => {
            let thread_id = writes::row_id("thr");
            let subject = js_prefix(normalize_subject(&message.subject), 998);
            let values: [&(dyn ToSql + Sync); 4] = [&thread_id, &workspace, &subject, &now];
            pass.query(&THREAD_INSERT, &values).await?;
            thread_id
        }
    };
    let values: [&(dyn ToSql + Sync); 3] = [&thread_id, &now, &workspace];
    pass.query(&THREAD_BUMP, &values).await?;

    // The message, as the workspace reads it: a sealed message's capabilities are withheld.
    let seal = |value: &str| {
        if message.sealed {
            seal_capabilities(value)
        } else {
            value.to_owned()
        }
    };
    let text = match (
        message.text.as_deref(),
        message.html.as_deref().filter(|h| !h.is_empty()),
    ) {
        (Some(t), _) => Some(seal(t)),
        (None, Some(h)) => Some(seal(&html_to_plain(h))),
        (None, None) => None,
    };
    let html_stored = message.html.as_deref().filter(|h| !h.is_empty()).map(seal);
    let snippet = seal(&snippet_of(
        message.text.as_deref(),
        message.html.as_deref(),
    ));
    let addresses = |list: &[String]| -> Value {
        list.iter()
            .map(|address| json!({ "name": null, "address": address }))
            .collect()
    };
    let (to, cc, bcc) = (
        addresses(&message.to),
        addresses(&message.cc),
        addresses(&message.bcc),
    );
    let reply_to = addresses(&message.reply_to);
    let references = Value::from(message.references.as_slice());
    let envelope_to = Value::from(recipients.as_slice());
    let headers: Value = requests
        .headers
        .iter()
        .map(|header| json!({ "name": header.name, "value": header.value }))
        .collect();
    let raw_bucket = archived.then_some(bucket);
    let automated = message.auto_submitted.is_some();
    let lifecycle = lifecycle.as_str();
    let values: [&(dyn ToSql + Sync); 25] = [
        &lifecycle,
        &raw_bucket,
        &message_id,
        &workspace,
        &thread_id,
        &domain.region,
        &domain.id,
        &email_id,
        &message.mailbox.id,
        &message.in_reply_to,
        &references,
        &message.subject,
        &message.from,
        &requests.from_name,
        &to,
        &cc,
        &bcc,
        &reply_to,
        &envelope_to,
        &now,
        &text,
        &html_stored,
        &snippet,
        &headers,
        &automated,
    ];
    pass.query(&MESSAGE_INSERT, &values).await?;
    let values: [&(dyn ToSql + Sync); 5] = [
        &workspace,
        &message.mailbox.id,
        &message_id,
        &thread_id,
        &now,
    ];
    pass.query(&ATTACH, &values).await?;
    if archived {
        let job = format!("archive:{message_id}");
        let values: [&(dyn ToSql + Sync); 3] = [&job, &workspace, &message_id];
        pass.query(&ARCHIVE_JOB, &values).await?;
    }
    let events = json!([{
        "type": "message.queued",
        "mailboxId": message.mailbox.id,
        "threadId": thread_id,
        "messageId": message_id,
        "data": { "to": message.to, "subject": message.subject, "emailId": email_id },
    }]);
    let values: [&(dyn ToSql + Sync); 2] = [&workspace, &events];
    let rows = pass.query(&EVENTS, &values).await?;
    let queued: i32 = column(rows.first().ok_or_else(Failure::internal)?, "n")?;
    drop(rows);

    let address = |address: &String| MailAddress {
        name: None,
        address: address.clone(),
    };
    Ok(MailboxSendResult {
        message: StoredMessage {
            id: message_id,
            thread_id,
            sending_email_id: Some(email_id.clone()),
            direction: "outbound".to_owned(),
            status: "queued".to_owned(),
            from: MailAddress {
                name: requests.from_name,
                address: message.from.clone(),
            },
            to: message.to.iter().map(address).collect(),
            cc: message.cc.iter().map(address).collect(),
            reply_to: message.reply_to.iter().map(address).collect(),
            subject: message.subject.clone(),
            snippet,
            text,
            received_at: now,
            body_truncated: false,
            attachment_count: 0,
            error_code: None,
            suppression_reason: None,
            message_id: None,
            in_reply_to: message.in_reply_to.clone(),
            references: message.references.clone(),
            simulated: false,
        },
        email_id,
        runnable: u32::try_from(queued).unwrap_or_default(),
        wake,
        archive_needed: archived,
    })
}

/// After the commit of a sent message that is archived (`api/src/mailbox/send.ts:132`). The
/// archive is the durable `mail.archiveSent` job's, queued with the message: Hosted archives are
/// written to the bound R2 bucket, which this server does not write. This only puts on the record
/// that the message waits for it.
pub(crate) async fn finish_mailbox_archive(
    db: &Database,
    _settings: &Owned,
    workspace_id: &str,
    message_id: &str,
) {
    let values: [&(dyn ToSql + Sync); 2] = [&message_id, &workspace_id];
    let pending = match db.query(&ARCHIVE_PENDING, &values).await {
        Ok(rows) => !rows.is_empty(),
        Err(_) => true,
    };
    if pending {
        log::write(
            "info",
            vec![
                ("code", "MAILBOX_ARCHIVE_DEFERRED".into()),
                ("workspaceId", workspace_id.into()),
                ("messageId", message_id.into()),
            ],
        );
    }
}

/// `countScreenedApart` (`api/src/sending/front-door.ts:434`): a classifier rejection of mail
/// judged on the shared connection counts toward the workspace's hour though nothing is queued.
/// For the caller to run once it rolled a send refused with `CONTENT_REJECTED_SPAM` back: a
/// statement of its own outside any transaction, its failure swallowed.
pub(crate) async fn count_screen_rejection(
    db: &Database,
    settings: &Owned,
    message: &OutgoingMailboxMessage,
) {
    let hosted = settings
        .hosted_send
        .as_ref()
        .is_some_and(|hs| hs.hosted_screen);
    if !hosted {
        return;
    }
    let recipients: Vec<&str> = message
        .to
        .iter()
        .chain(&message.cc)
        .chain(&message.bcc)
        .map(String::as_str)
        .collect();
    let judged = json!([{ "recipients": recipients, "rejected": 1 }]);
    let values: [&(dyn ToSql + Sync); 2] = [&message.actor.workspace_id, &judged];
    drop(db.query(LazyLock::force(&SCREEN_REJECTED), &values).await);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox(kind: MailboxKind) -> MailboxRow {
        MailboxRow {
            id: "mbx_1".to_owned(),
            workspace_id: "ws_1".to_owned(),
            domain_id: "mdom_1".to_owned(),
            address: "support@example.com".to_owned(),
            display_name: None,
            kind,
            retention_mode: RetentionMode::Default,
            send_limits: SendLimits::default(),
            expires_at: None,
            delete_after: None,
        }
    }

    fn message() -> OutgoingMailboxMessage {
        OutgoingMailboxMessage {
            mailbox: mailbox(MailboxKind::Address),
            actor: MailboxActor {
                workspace_id: "ws_1".to_owned(),
                key_id: "key_1".to_owned(),
                permissions: vec!["manage".to_owned()],
                domains: Vec::new(),
                sender_id: None,
            },
            from: "support@example.com".to_owned(),
            from_name: None,
            to: vec!["ana@example.org".to_owned()],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            region: None,
            subject: "Hello".to_owned(),
            text: Some("Hi Ana".to_owned()),
            html: None,
            attachments: Vec::new(),
            tracking: None,
            screen: None,
            thread_id: None,
            in_reply_to: None,
            references: Vec::new(),
            auto_submitted: None,
            headers: Vec::new(),
            as_workspace: false,
            sealed: false,
            answering: None,
            resolve_sender: true,
            prescreen: None,
        }
    }

    /// `check_fields` over the whole envelope of `message`, with the sender name given.
    fn checked(message: &OutgoingMailboxMessage, from_name: Option<&str>) -> Result<(), Failure> {
        let parts = envelope_parts(&message.to, &message.cc, &message.bcc);
        let empty = Part {
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
        };
        check_fields(&Request {
            message,
            part: parts.first().unwrap_or(&empty),
            from_name,
            region: None,
            headers: &[],
            reply_authors: None,
            sender: None,
        })
    }

    fn refused(result: Result<(), Failure>) -> (u16, &'static str, String, Option<&'static str>) {
        let failure = result.expect_err("refused");
        (
            failure.status.as_u16(),
            failure.code,
            failure.message,
            failure.field,
        )
    }

    fn sign_in_token() -> String {
        format!("{}.{}", "A1_-".repeat(6), "b".repeat(43))
    }

    #[test]
    fn seals_a_forward_confirmation_token_anywhere() {
        let token = format!("fwd_{}", "0a".repeat(32));
        assert_eq!(
            seal_capabilities(&format!("Confirm: https://x.test/c/{token} today")),
            format!("Confirm: https://x.test/c/{WITHHELD} today")
        );
        // The 64 digits are the token; what follows them stays.
        assert_eq!(
            seal_capabilities(&format!("{token}ff {token}")),
            format!("{WITHHELD}ff {WITHHELD}")
        );
        for kept in [
            format!("fwd_{}", "a".repeat(63)),
            format!("fwd_{}", "A".repeat(64)),
            format!("fwd-{}", "a".repeat(64)),
        ] {
            assert_eq!(seal_capabilities(&kept), kept);
        }
    }

    #[test]
    fn seals_a_sign_in_token_only_after_link() {
        let token = sign_in_token();
        assert_eq!(
            seal_capabilities(&format!("https://x.test/in?link={token}&next=1")),
            format!("https://x.test/in?link={WITHHELD}&next=1")
        );
        assert_eq!(
            seal_capabilities(&format!("link={token}")),
            format!("link={WITHHELD}")
        );
        // `\b` counts ASCII word characters only.
        assert_eq!(
            seal_capabilities(&format!("é link={token} é")),
            format!("é link={WITHHELD} é")
        );
        assert_eq!(
            seal_capabilities(&format!("élink={token}")),
            format!("élink={WITHHELD}")
        );
        for kept in [
            token.clone(),
            format!("uplink={token}"),
            format!("_link={token}"),
            format!("Link={token}"),
            format!("link={}", token.get(1..).unwrap_or_default()),
        ] {
            assert_eq!(seal_capabilities(&kept), kept);
        }
    }

    #[test]
    fn sealing_leaves_other_text_as_written() {
        for text in ["", "plain", "héllo — 日本語 😀", "link=", "fwd_"] {
            assert_eq!(seal_capabilities(text), text);
        }
    }

    #[test]
    fn an_inbox_replies_only_unless_the_workspace_sends_from_a_kept_one() {
        let address = mailbox(MailboxKind::Address);
        assert!(!is_reply_only_inbox(&address, false));
        let mut inbox = mailbox(MailboxKind::Inbox);
        assert!(is_reply_only_inbox(&inbox, true));
        inbox.retention_mode = RetentionMode::Forever;
        assert!(is_reply_only_inbox(&inbox, false));
        assert!(!is_reply_only_inbox(&inbox, true));
        inbox.delete_after = Some("2026-12-31 00:00:00+00".to_owned());
        assert!(!is_permanent_mailbox(&inbox));
        assert!(is_reply_only_inbox(&inbox, true));
    }

    #[test]
    fn sent_mail_follows_the_mailbox_lifecycle() {
        let mut inbox = mailbox(MailboxKind::Inbox);
        assert_eq!(Lifecycle::of(&inbox), Lifecycle::Kept);
        inbox.expires_at = Some("2026-12-31 00:00:00+00".to_owned());
        assert_eq!(Lifecycle::of(&inbox), Lifecycle::Ephemeral);
        let mut address = mailbox(MailboxKind::Address);
        assert_eq!(Lifecycle::of(&address), Lifecycle::Default);
        address.retention_mode = RetentionMode::Forever;
        assert_eq!(Lifecycle::of(&address), Lifecycle::Kept);
        address.delete_after = Some("2026-12-31 00:00:00+00".to_owned());
        assert_eq!(Lifecycle::of(&address), Lifecycle::Default);
        assert_eq!(Lifecycle::Ephemeral.as_str(), "ephemeral");
        assert_eq!(Lifecycle::Kept.as_str(), "kept");
        assert_eq!(Lifecycle::Default.as_str(), "default");
    }

    #[test]
    fn the_inbox_rules_are_decided_on_the_locked_row() {
        let recipients = vec!["ana@example.org".to_owned()];
        let mut current = Current {
            row: mailbox(MailboxKind::Inbox),
            expires_ms: Some(1_000),
            reply_authors: None,
        };
        let message = message();
        let check = |current: &Current, in_thread: bool, now: i64| {
            check_mailbox(current, &message, in_thread, &recipients, now)
        };
        let (status, code, ..) = refused(check(&current, true, 1_000));
        assert_eq!((status, code), (409, "MAILBOX_EXPIRED"));
        let (status, code, text, _) = refused(check(&current, false, 999));
        assert_eq!((status, code), (422, "EPHEMERAL_REPLY_ONLY"));
        assert_eq!(
            text,
            "This credential can only reply from this inbox. A workspace owner or admin, or an unrestricted manage key, can start a thread from it."
        );
        current.row.expires_at = Some("2026-12-31 00:00:00+00".to_owned());
        let (.., text, _) = refused(check(&current, false, 999));
        assert_eq!(text, "An ephemeral inbox cannot start a thread.");
        // Created without send enabled: no perDay, or 0.
        let (status, code, ..) = refused(check(&current, true, 999));
        assert_eq!((status, code), (403, "EPHEMERAL_SEND_DISABLED"));
        current.row.send_limits.per_day = Some(0);
        let (_, code, ..) = refused(check(&current, true, 999));
        assert_eq!(code, "EPHEMERAL_SEND_DISABLED");
        current.row.send_limits.per_day = Some(50);
        let (status, code, ..) = refused(check(&current, true, 999));
        assert_eq!((status, code), (403, "RECIPIENT_NOT_ALLOWED"));
        current.reply_authors = Some(recipients.clone());
        assert_eq!(check(&current, true, 999), Ok(()));
        // An address has no reply rules.
        current.row = mailbox(MailboxKind::Address);
        current.reply_authors = None;
        assert_eq!(check(&current, false, 999), Ok(()));
    }

    #[test]
    fn a_zero_cap_turns_an_address_off_and_the_loop_guards_count() {
        let mut limits = SendLimits::default();
        assert_eq!(check_sending_on(limits), Ok(()));
        limits.per_day = Some(0);
        let (status, code, ..) = refused(check_sending_on(limits));
        assert_eq!((status, code), (403, "MAILBOX_SEND_DISABLED"));
        limits = SendLimits {
            per_hour: Some(0),
            ..SendLimits::default()
        };
        assert_eq!(refused(check_sending_on(limits)).1, "MAILBOX_SEND_DISABLED");

        let limits = SendLimits::default();
        let recent = json!({ "ana@example.org": 19, "bo@example.org": 20 });
        assert_eq!(
            check_loops(limits, &["Ana@Example.org"], &recent, Some(9)),
            Ok(())
        );
        let stopped = check_loops(limits, &["Bo@Example.org"], &recent, None).expect_err("loop");
        assert_eq!(
            (stopped.status.as_u16(), stopped.code, stopped.retryable),
            (429, "RECIPIENT_SEND_LIMIT", true)
        );
        assert_eq!(
            stopped.message,
            "This mailbox already sent 20 messages to Bo@Example.org in the last hour. This guards against reply loops."
        );
        let stopped =
            check_loops(limits, &["ana@example.org"], &recent, Some(10)).expect_err("loop");
        assert_eq!(
            (stopped.status.as_u16(), stopped.code, stopped.retryable),
            (429, "THREAD_LOOP_SUSPECTED", true)
        );
        assert_eq!(
            stopped.message,
            "This mailbox sent 10 messages in this conversation in the last 10 minutes. Wait before replying again."
        );
        // Outside a conversation there is nothing to count, and a stored limit replaces the default.
        let raised = SendLimits {
            per_recipient_per_hour: Some(21),
            per_thread_per_10_minutes: Some(11),
            ..limits
        };
        assert_eq!(
            check_loops(raised, &["bo@example.org"], &recent, Some(10)),
            Ok(())
        );
    }

    #[test]
    fn stored_limits_read_as_whole_numbers() {
        let limits = read_limits(&json!({
            "perHour": 0,
            "perDay": 1000,
            "perRecipientPerHour": 2.5,
            "perThreadPer10Minutes": null,
        }));
        assert_eq!(
            limits,
            SendLimits {
                per_hour: Some(0),
                per_day: Some(1000),
                per_recipient_per_hour: Some(3),
                per_thread_per_10_minutes: None,
            }
        );
        assert_eq!(read_limits(&json!({})), SendLimits::default());
        assert_eq!(limit_number(&json!(0.5)), Some(1));
        assert_eq!(limit_number(&json!(-0.5)), Some(-1));
        assert_eq!(limit_number(&json!(1e12)), Some(i32::MAX));
        assert_eq!(limit_number(&json!(9_000_000_000_i64)), Some(i32::MAX));
        assert_eq!(limit_number(&json!(-9_000_000_000_i64)), Some(i32::MIN));
        assert_eq!(limit_number(&json!("5")), None);
    }

    #[test]
    fn a_subject_loses_its_reply_prefixes() {
        for (subject, expected) in [
            ("Re: Fwd: AW: hello", "hello"),
            ("RE[2]: x", "x"),
            ("  re :  x ", "x"),
            ("Fw:x", "x"),
            ("antw: rif: tr: sv: vs: wg: x", "x"),
            ("Reply: x", "Reply: x"),
            ("Re [2]: x", "Re [2]: x"),
            ("Re[]: x", "Re[]: x"),
            ("Re[2: x", "Re[2: x"),
            ("Rémi: x", "Rémi: x"),
            ("re", "re"),
            ("", ""),
        ] {
            assert_eq!(normalize_subject(subject), expected, "{subject}");
        }
        // Ten prefixes at most.
        assert_eq!(
            normalize_subject(&format!("{}x", "re: ".repeat(11))),
            "re: x"
        );
    }

    #[test]
    fn reply_text_drops_quoted_history() {
        for (text, expected) in [
            ("Thanks!\n\nOn Tue, Ana <a@b.c> wrote:\n> old", "Thanks!"),
            ("Hi\n> quoted\n  > too\nmore", "Hi\nmore"),
            ("a\n\n\n\nb", "a\n\nb"),
            ("One\r\n-----Original Message-----\r\nFrom: x", "One"),
            ("One\n-- forwarded MESSAGE --\nx", "One"),
            ("One\nFrom: Ana <a@b.c>\nSent: Monday", "One"),
            ("One\nFrom: Ana <a@b.c>\nDate: Monday", "One"),
            (
                "From: me to you\nnot a header",
                "From: me to you\nnot a header",
            ),
            ("On the way\nhome", "On the way\nhome"),
            ("On Tue, Ana\n<a@b.c> wrote:\n> x", ""),
            ("Only wrote:\nthis", "Only wrote:\nthis"),
            ("On wrote:\nthis", "On wrote:\nthis"),
            ("On  wrote:\nthis", ""),
            ("Sign here\n__________\nold", "Sign here"),
            ("Sign here\n_________\nkept", "Sign here\n_________\nkept"),
            ("", ""),
        ] {
            assert_eq!(reply_text(text), expected, "{text:?}");
        }
        // The attribution's middle is at most 300 UTF-16 code units.
        let long = format!("On {} wrote:", "x".repeat(301));
        assert_eq!(reply_text(&long), long);
        let fits = format!("On {} wrote:", "x".repeat(300));
        assert_eq!(reply_text(&fits), "");
    }

    #[test]
    fn a_snippet_is_one_line_of_the_messages_own_text() {
        assert_eq!(snippet_of(None, None), "");
        assert_eq!(snippet_of(Some("a  b\n\tc\u{a0}d"), None), "a b c d");
        assert_eq!(snippet_of(Some("Hi\n> quoted"), None), "Hi");
        assert_eq!(snippet_of(Some(&"ab ".repeat(200)), None).len(), 200);
        assert_eq!(
            snippet_of(
                None,
                Some("<style>p{color:red}</style><p>Hello <b>world</b>&nbsp;!</p>")
            ),
            "Hello world !"
        );
        assert_eq!(snippet_of(Some(""), Some("<p>Fallback</p>")), "Fallback");
        // Cut by UTF-16 code units, never through a character.
        assert_eq!(snippet_of(Some(&"😀".repeat(150)), None), "😀".repeat(100));
        assert_eq!(js_prefix("a😀b", 2), "a");
        assert_eq!(js_prefix("a😀b", 3), "a😀");
        assert_eq!(js_prefix("ab", 5), "ab");
    }

    #[test]
    fn references_keep_the_root_and_the_newest_that_fit() {
        let ids =
            |list: &[&str]| -> Vec<String> { list.iter().map(|id| (*id).to_owned()).collect() };
        assert_eq!(references_header(&[]), "");
        assert_eq!(
            references_header(&ids(&["a@x", "a@x", "b y", "<c@x>", "", "d@x"])),
            "<a@x> <d@x>"
        );
        let long: Vec<String> = (0..12)
            .map(|n| format!("{n:02}{}", "i".repeat(96)))
            .collect();
        let kept: Vec<String> = [0, 4, 5, 6, 7, 8, 9, 10, 11]
            .iter()
            .map(|n: &usize| format!("<{}>", long.get(*n).map_or("", String::as_str)))
            .collect();
        let header = references_header(&long);
        assert_eq!(header, kept.join(" "));
        assert!(header.len() <= 986);
        // An ID that cannot fit a header line is no reference.
        assert_eq!(references_header(&ids(&["i".repeat(985).as_str()])), "");
        assert_eq!(
            references_header(&ids(&["i".repeat(984).as_str()])).len(),
            986
        );
    }

    #[test]
    fn the_request_headers_are_threading_then_the_callers() {
        let mut message = message();
        assert!(request_headers(&message).is_empty());
        message.in_reply_to = Some("parent@x".to_owned());
        message.references = vec!["root@x".to_owned(), "parent@x".to_owned()];
        message.auto_submitted = Some(AutoSubmitted::AutoReplied);
        message.headers = vec![MailHeader {
            name: "X-Ticket".to_owned(),
            value: "42".to_owned(),
        }];
        let headers: Vec<(String, String)> = request_headers(&message)
            .into_iter()
            .map(|header| (header.name, header.value))
            .collect();
        let expected = [
            ("In-Reply-To", "<parent@x>"),
            ("References", "<root@x> <parent@x>"),
            ("Auto-Submitted", "auto-replied"),
            ("X-Ticket", "42"),
        ];
        assert_eq!(headers.len(), expected.len());
        for ((name, value), (expected_name, expected_value)) in headers.iter().zip(expected) {
            assert_eq!(
                (name.as_str(), value.as_str()),
                (expected_name, expected_value)
            );
        }
        assert_eq!(AutoSubmitted::AutoGenerated.as_str(), "auto-generated");
    }

    #[test]
    fn an_envelope_goes_in_parts_of_fifty() {
        let list = |prefix: &str, count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("{prefix}{n}@example.org"))
                .collect()
        };
        let (to, cc, bcc) = (list("to", 30), list("cc", 30), list("bcc", 5));
        let parts = envelope_parts(&to, &cc, &bcc);
        let sizes: Vec<(usize, usize, usize)> = parts
            .iter()
            .map(|part| (part.to.len(), part.cc.len(), part.bcc.len()))
            .collect();
        assert_eq!(sizes, [(30, 20, 0), (0, 10, 5)]);
        let all: Vec<&str> = parts.iter().flat_map(Part::recipients).collect();
        let sent: Vec<&str> = to
            .iter()
            .chain(&cc)
            .chain(&bcc)
            .map(String::as_str)
            .collect();
        assert_eq!(all, sent);
        assert!(envelope_parts(&[], &[], &[]).is_empty());
    }

    #[test]
    fn a_header_is_one_line_of_printable_ascii() {
        let header = |name: &str, value: &str| MailHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        };
        assert!(valid_header(&header("X-Ticket", "42 is the answer")));
        assert!(valid_header(&header(&"n".repeat(126), "v")));
        assert!(valid_header(&header("X", &"v".repeat(995))));
        for (name, value) in [
            ("", "v"),
            ("X", ""),
            ("X:Y", "v"),
            ("X Y", "v"),
            ("X", "a\r\nb"),
            ("X", "é"),
            ("Xé", "v"),
        ] {
            assert!(!valid_header(&header(name, value)), "{name:?}: {value:?}");
        }
        assert!(!valid_header(&header(&"n".repeat(127), "v")));
        assert!(!valid_header(&header("X", &"v".repeat(996))));
        assert!(!valid_header(&header("XY", &"v".repeat(995))));
    }

    #[test]
    fn the_message_fields_are_checked_as_the_send_schema_does() {
        let mut sent = message();
        assert_eq!(checked(&sent, None), Ok(()));
        assert_eq!(checked(&sent, Some("José Support")), Ok(()));
        assert_eq!(
            refused(checked(&sent, Some("Ana <ana@example.org>"))),
            (
                422,
                "VALIDATION_FAILED",
                "Sender name cannot contain an address, angle brackets, or control characters."
                    .to_owned(),
                Some("fromName")
            )
        );
        assert_eq!(
            refused(checked(&sent, Some(&"n".repeat(201)))).2,
            "Too big: expected string to have <=200 characters"
        );
        // An encoded word is TypeScript's to judge.
        assert_eq!(refused(checked(&sent, Some("=?UTF-8?B?QW5h?="))).0, 500);

        sent.cc = sent.to.clone();
        sent.to = Vec::new();
        assert_eq!(
            refused(checked(&sent, None)),
            (
                422,
                "VALIDATION_FAILED",
                "Invalid input".to_owned(),
                Some("to")
            )
        );
        sent.to = vec!["not an address".to_owned()];
        assert_eq!(refused(checked(&sent, None)).3, Some("to"));

        let mut sent = message();
        sent.subject = String::new();
        assert_eq!(
            refused(checked(&sent, None)).2,
            "Too small: expected string to have >=1 characters"
        );
        sent.subject = "a\nb".to_owned();
        assert_eq!(
            refused(checked(&sent, None)).2,
            "Subject cannot contain line breaks."
        );
        sent.subject = "s".repeat(999);
        assert_eq!(refused(checked(&sent, None)).3, Some("subject"));

        let mut sent = message();
        sent.text = None;
        assert_eq!(
            refused(checked(&sent, None)),
            (
                422,
                "VALIDATION_FAILED",
                "Provide subject and html/text, or template, but not both.".to_owned(),
                None
            )
        );
        sent.text = Some("t".repeat(MAX_BODY_CHARS + 1));
        assert_eq!(
            refused(checked(&sent, None)).2,
            "Too big: expected string to have <=524288 characters"
        );
        sent.text = Some("Hi".to_owned());
        sent.from = "Support <support@example.com>".to_owned();
        assert_eq!(refused(checked(&sent, None)).3, Some("from"));
    }

    #[test]
    fn the_accept_screens_hosted_mail_and_what_asks_for_it() {
        use ClassifierMode::{BypassAll, BypassHosted, Enforce, Flag};
        for (hosted, mode, explicit, expected) in [
            (true, None, false, true),
            (true, Some(Enforce), false, true),
            (true, Some(Flag), false, true),
            (false, None, false, false),
            (false, None, true, true),
            (true, Some(BypassHosted), false, false),
            (true, Some(BypassHosted), true, true),
            (true, Some(BypassAll), true, false),
        ] {
            assert_eq!(
                may_screen_at_accept(hosted, mode, explicit),
                expected,
                "{hosted} {mode:?} {explicit}"
            );
        }
        let with =
            |mode: Option<ClassifierMode>, rules: Option<ContentRulesMode>| ScreenPolicyOverrides {
                classifier_mode: mode,
                content_rules: rules,
                classifier_override_id: None,
            };
        // A bypass of mail that would be screened still enters the accept, to record it.
        assert!(may_run_accept_policy(
            true,
            true,
            &with(Some(BypassAll), None),
            false
        ));
        assert!(may_run_accept_policy(
            true,
            true,
            &with(Some(BypassHosted), None),
            false
        ));
        assert!(!may_run_accept_policy(
            true,
            false,
            &with(Some(BypassAll), None),
            false
        ));
        assert!(!may_run_accept_policy(
            true,
            false,
            &with(None, None),
            false
        ));
        // Local content rules an override turns on run without the classifier.
        let enforce = with(None, Some(ContentRulesMode::Enforce));
        assert!(may_run_accept_policy(true, false, &enforce, false));
        assert!(!may_run_accept_policy(false, false, &enforce, false));
        let off = with(None, Some(ContentRulesMode::Off));
        assert!(!may_run_accept_policy(true, false, &off, false));
    }

    #[test]
    fn kept_and_expiring_mail_is_archived_in_the_bound_bucket() {
        assert_eq!(hosted_sent_bucket(None, true, true), None);
        assert_eq!(hosted_sent_bucket(Some("mail"), false, false), None);
        assert_eq!(
            hosted_sent_bucket(Some("mail"), false, true).as_deref(),
            Some("r2:mail")
        );
        assert_eq!(
            hosted_sent_bucket(Some("mail"), true, false).as_deref(),
            Some("r2:mail")
        );
    }

    #[test]
    fn what_the_origin_sends_is_refused_here() {
        let settings_domain = Some("mail.example.net");
        assert!(overrides::is_builtin_host(
            settings_domain,
            host_of("a@Team.Mail.Example.net")
        ));
        assert_eq!(host_of("support@example.com"), "example.com");
        assert_eq!(host_of("no-host"), "");
        assert!(truthy(Some(&json!({}))));
        assert!(truthy(Some(&json!("x"))));
        for falsy in [json!(null), json!(false), json!(0), json!("")] {
            assert!(!truthy(Some(&falsy)));
        }
        assert!(!truthy(None));
    }

    #[test]
    fn every_statement_is_named_for_this_module_and_binds_what_it_declares() {
        let all = statements();
        assert_eq!(all.len(), 19);
        let mut names: Vec<&str> = all.iter().map(|statement| statement.name).collect();
        assert!(names.iter().all(|name| name.starts_with("send_r8b_mbx_")));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
        for statement in all {
            // The highest `$n` the SQL names is its last declared parameter.
            let mut highest = 0;
            let mut rest = statement.sql;
            while let Some((_, after)) = rest.split_once('$') {
                let digits = after.bytes().take_while(u8::is_ascii_digit).count();
                let number: usize = after
                    .get(..digits)
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
                highest = highest.max(number);
                rest = after;
            }
            assert_eq!(highest, statement.params.len(), "{}", statement.name);
        }
    }

    #[test]
    fn the_locked_read_differs_from_the_plain_one_only_by_its_lock() {
        assert_eq!(
            MAILBOX_LOCK.sql,
            format!("{} FOR NO KEY UPDATE OF b", MAILBOX_READ.sql)
        );
        assert_eq!(PRECHECK.sql, ADMISSION.sql);
        assert!(QUEUE_COUNTED.sql.contains("hosted_screen_hourly"));
        assert!(!QUEUE.sql.contains("hosted_screen_hourly"));
    }

    #[test]
    fn html_precompute_and_plain_projection_match_contract() {
        assert_eq!(MESSAGE_INSERT.params.len(), 25);
        assert!(
            MESSAGE_INSERT
                .sql
                .contains("$21,$22,$23,$24::jsonb,0,'queued',$25")
        );

        // `precompute_html_only` populates all fields for valid HTML and short-circuits on unsafe URLs.
        let ok = precompute_html_only(
            "<!doctype html><p>Hello <a href=\"https://a.example\">world</a></p>",
        );
        let entry = ok.html_cache.values().next().unwrap();
        assert_eq!(entry.validation, Some(Ok(())));
        assert_eq!(entry.standard, Some(Ok(())));
        assert!(entry.probation.as_ref().is_some_and(Result::is_ok));
        assert!(entry.read.as_ref().is_some_and(Result::is_ok));

        let bad = precompute_html_only("<!doctype html><a href=\"javascript:alert(1)\">x</a>");
        let bad_entry = bad.html_cache.values().next().unwrap();
        assert_eq!(
            bad_entry.validation,
            Some(Err(ValidateHtmlError::UnsafeProtocol))
        );

        let past = std::time::Instant::now().checked_sub(Duration::from_millis(1));
        crate::html::with_budget(past, None, || {
            let timed = precompute_html_only("<!doctype html><p>Hello</p>");
            let entry = timed.html_cache.values().next().unwrap();
            assert_eq!(entry.validation, Some(Err(ValidateHtmlError::TimedOut)));
            let failure = entry.validation.unwrap().unwrap_err().into_failure(None);
            assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(failure.code, "SCREENING_TIMEOUT");
            assert!(failure.retryable);
            assert_eq!(failure.retry_after, Some("1"));
        });
        assert!(
            bad_entry.read.is_none()
                && bad_entry.standard.is_none()
                && bad_entry.probation.is_none()
        );

        // `Pass::Locked` lookup misses fail closed with `HtmlCacheMiss` (never parsing HTML).
        assert!(cached_html(None, "<p>Hi</p>").is_err());
        assert!(cached_html(Some(&ok.html_cache), "<p>Different</p>").is_err());
        assert!(
            cached_html(
                Some(&ok.html_cache),
                "<!doctype html><p>Hello <a href=\"https://a.example\">world</a></p>"
            )
            .is_ok()
        );
        let vars = [
            ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:9"),
            ("DATABASE_URL", "postgres://localhost/db"),
        ];
        let owned = crate::config::Config::load(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| std::ffi::OsString::from(v))
        })
        .unwrap()
        .owned
        .unwrap();
        let miss = stopped(
            Stop::HtmlCacheMiss,
            &owned,
            "ws_1",
            &RequestId::from_u128(1),
        );
        assert!(matches!(miss, MailboxSendError::HtmlCacheMiss));
        let outcome = miss.into_outcome(Some("ws_1".to_owned()), Duration::ZERO);
        let failure = outcome.result.unwrap_err();
        assert_eq!(failure.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure.code, "DATABASE_CONFLICT");
        assert!(failure.retryable);
        assert_eq!(failure.retry_after, Some("1"));

        // `html_to_plain` hides script/style/head and decodes HTML entities in TypeScript's order.
        assert_eq!(
            html_to_plain(
                "<head><title>T</title></head><style>p{color:red}</style><script>var x=1;</script><div>Body&nbsp;&amp;&lt;&gt;&quot;&#39;&amp;lt;</div>"
            ),
            "Body &<>\"'<"
        );
        assert_eq!(
            html_to_plain("<p>Hello <b>world</b></p><p>Next<br>line</p>"),
            "Hello world\nNext\nline"
        );
        assert_eq!(html_to_plain("<script>unclosed script"), "");
        assert_eq!(
            snippet_of(None, Some("<p>Top</p><p>On Mon, Ada wrote:</p><p>old</p>")),
            "Top"
        );

        // `check_fields` accepts HTML-only, text-only, and both; rejects missing both.
        let mut msg = message();
        msg.text = None;
        msg.html = Some("<p>Hi</p>".to_owned());
        let part = envelope_parts(&msg.to, &msg.cc, &msg.bcc).remove(0);
        let req = Request {
            message: &msg,
            part: &part,
            from_name: None,
            region: None,
            headers: &[],
            reply_authors: None,
            sender: None,
        };
        assert!(check_fields(&req).is_ok());
        msg.html = None;
        let req_empty = Request {
            message: &msg,
            part: &part,
            from_name: None,
            region: None,
            headers: &[],
            reply_authors: None,
            sender: None,
        };
        assert_eq!(
            check_fields(&req_empty).unwrap_err().message,
            "Provide subject and html/text, or template, but not both."
        );
    }
}
