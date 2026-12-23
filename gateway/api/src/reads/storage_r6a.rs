//! R6a `w4`: S3/R2 attachment & template-asset operations (8 operations).
//!
//! Reads:
//! - `getAttachmentContent` (`GET /v1/attachments/{id}/content`, `api/src/sending/routes.ts`)
//! - `getTemplateAssetContent` (`GET /v1/template-assets/{id}/content`, `api/src/sending/templates.ts`)
//! - `getInboundAttachment` (`GET /v1/inbound/messages/{messageId}/attachments/{attachmentId}`) and
//!   `downloadInboundAttachment` (`.../parts/{attachmentId}`), `api/src/mailbox/inbound/threads.ts attachmentLink`
//! - `getInboxAttachment` (`GET /v1/inboxes/{id}/messages/{messageId}/attachments/{attachmentId}`,
//!   `api/src/mailbox/inboxes/routes.ts`)
//!
//! Writes:
//! - `uploadAttachment` (`POST /v1/attachments`, `api/src/sending/mime.ts saveAttachment`)
//! - `uploadTemplateAsset` (`POST /v1/template-assets`) and `importTemplateImage`
//!   (`POST /v1/template-assets/import`), `api/src/sending/templates.ts saveAsset`
//!
//! No database connection is held during object storage or HTTP I/O: a read's statement finishes before its
//! object is fetched, and an upload reserves its bytes in one transaction, writes the object, then turns the
//! reservation into its row in another (`api/src/core/upload-reservation.ts`). What this server cannot answer
//! as TypeScript does (a file in the R2 binding that must be read, a customer's own AWS connection, a legacy
//! object key, a file whose archive is pending) is handed back before the key is charged.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderValue, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth::{self, KeyRow};
use crate::clock;
use crate::config::{Owned, S3Config};
use crate::db::{Database, Statement, WriteTx, column};
use crate::emails::Read;
use crate::outbound::{self, HttpRequest, HttpResponse, OutboundError, ParsedUrl, Trust};
use crate::reads::display_text::display_text;
use crate::reads::webhook_crypto::base64_encode;
use crate::reads::{base64url_encode, encode_uri_component, not_found, row_key_id, run, run_gated};
use crate::respond::{
    AUDIENCE_READ, AUDIENCE_WRITE, AUDIENCE_WRITE_WORKSPACE, Details, Failure, SEND_EMAIL_ON,
    SENT_MAIL_READ,
};
use crate::writes::{
    AuditMeta, AuthResult, AuthenticatedKey, ClaimOutcome, IdempotencyScope, StorageWriteTarget,
    WriteOk, authenticate, begin_tx, charge_budget, claim_idempotency, complete_create_idempotency,
    complete_direct_idempotency, create_middleware_hash, finish_write, js_len, js_trim,
    map_db_error, new_id, request_hash, row_id, unwrap_create_replay,
};

use super::remaining_pg::inbox_visible;

const MIB: usize = 1024 * 1024;
/// api/src/sending/attachment-limits.ts ATTACHMENT_CAPS.attachmentBytes: one email's files together, decoded, so
/// also the largest object `Storage.get` reads (adapters/storage.ts MAX_OBJECT_BYTES).
const MAX_ATTACHMENT_BYTES: usize = 25 * MIB;
/// ATTACHMENT_CAPS.jsonAttachmentBytes: one file sent as base64 inside JSON, and one template asset.
const MAX_JSON_ATTACHMENT_BYTES: usize = 8 * MIB;
/// api/src/sending/outbound-content.ts MAX_ATTACHMENT_BASE64, in UTF-16 code units.
const MAX_ATTACHMENT_BASE64: usize = 12 * MIB;
/// ATTACHMENT_CAPS.storedAttachmentBytes: the uploaded bytes one workspace keeps at once.
const STORED_ATTACHMENT_BYTES: i64 = 100 * 1024 * 1024 * 1024;
/// api/src/sending/attachment-limits.ts ATTACHMENT_LIMITS_TEXT.
const ATTACHMENT_LIMITS_TEXT: &str = "One file is at most 8 MiB decoded when sent as base64 in JSON (POST /v1/attachments), or 25 MiB as raw bytes (POST /v1/attachments/upload, with the name URI-encoded in X-Nightmail-Filename and the type in Content-Type). One email carries at most 100 files and 25 MiB of them together, decoded. A workspace keeps at most 100 GiB of uploaded files. For anything larger, link to the file from the email.";
/// ATTACHMENT_FIELD_RULES.contentId.
const CONTENT_ID_RULE: &str =
    "1 to 78 letters, digits, _ . @ or -, for an inline image the HTML shows as cid:<contentId>";
/// AttachmentContentType's default.
const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";
/// adapters/storage.ts s3Storage: one request is given 15 seconds.
const S3_GET_TIMEOUT: Duration = Duration::from_secs(15);
/// s3Storage's put: two attempts of 15 seconds each (its request handler ends an attempt before
/// upload-reservation.ts UPLOAD_PUT_MS would).
const S3_PUT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a download link works (threads.ts signedUrl, object-route.ts mailObjectUrl).
const LINK_SECONDS: u32 = 300;
/// getInboxAttachment: plain text up to 1 MiB and an image up to 5 MiB come back in the answer.
const INLINE_TEXT_BYTES: i32 = 1_048_576;
const INLINE_IMAGE_BYTES: i32 = 5_242_880;
/// core/http.ts chargeRenderBudget: image previews and imports a workspace may make each minute.
const RENDER_LIMIT: i32 = 30;
/// adapters/public-image.ts: the reserved names an image may not be imported from, beyond `outbound`'s own.
const IMAGE_BLOCKED_SUFFIXES: &[&str] = &["example", "onion"];
/// api/src/sending/outbound-content.ts BANNED_EXTENSIONS: what Amazon SES refuses to deliver.
const BANNED_EXTENSIONS: &[&str] = &[
    "ade", "adp", "app", "asp", "bas", "bat", "cer", "chm", "cmd", "com", "cpl", "crt", "csh",
    "der", "exe", "fxp", "gadget", "hlp", "hta", "inf", "ins", "isp", "its", "js", "jse", "ksh",
    "lib", "lnk", "mad", "maf", "mag", "mam", "maq", "mar", "mas", "mat", "mau", "mav", "maw",
    "mda", "mdb", "mde", "mdt", "mdw", "mdz", "msc", "msh", "msh1", "msh2", "mshxml", "msh1xml",
    "msh2xml", "msi", "msp", "mst", "ops", "pcd", "pif", "plg", "prf", "prg", "reg", "scf", "scr",
    "sct", "shb", "shs", "sys", "ps1", "ps1xml", "ps2", "ps2xml", "psc1", "psc2", "tmp", "url",
    "vb", "vbe", "vbs", "vps", "vsmacros", "vss", "vst", "vsw", "vxd", "ws", "wsc", "wsf", "wsh",
    "xnk",
];

// ---------- statements ----------

/// `$4` the file's ID.
const FILE_PARAMS: &[Type] = auth_params!(Type::TEXT);

/// getAttachmentContent: `reads::emails` getAttachment's row (mime.ts attachmentRows, schemas.ts scopedAttachment),
/// with where its object is stored and what it must hash to.
static ATTACHMENT_CONTENT: Statement = read_statement!(
    "read_r6a_attachment_content",
    FILE_PARAMS,
    r#"SELECT jsonb_build_object('id', a.id, 'filename', a.filename, 'contentType', a.content_type, 'size', a.size,
    'disposition', a.disposition, 'contentId', a.content_id, 'createdAt', a.created_at::text,
    'storageKey', a.storage_key, 'checksum', a.checksum) AS item
FROM sending_attachments a
WHERE "#,
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND a.workspace_id = credential.workspace_id AND a.id = $4::text\n  AND ",
    scoped_attachment!("a"),
    "\nLIMIT 1"
);

/// getTemplateAssetContent: the workspace's asset of that ID (templates.ts), with its object's key and checksum.
static TEMPLATE_ASSET_CONTENT: Statement = read_statement!(
    "read_r6a_template_asset_content",
    FILE_PARAMS,
    r#"SELECT jsonb_build_object('id', ta.id, 'filename', ta.filename, 'contentType', ta.content_type, 'size', ta.size,
    'disposition', ta.disposition, 'contentId', ta.content_id, 'createdAt', ta.created_at::text,
    'storageKey', ta.storage_key, 'checksum', ta.checksum) AS item
FROM template_assets ta
WHERE "#,
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND ta.workspace_id = credential.workspace_id AND ta.id = $4::text\nLIMIT 1"
);

/// Only a file that passed the virus scan is opened; mail sent from an address was never scanned.
macro_rules! virus_passed {
    () => {
        "coalesce(m.verdicts->>'virus', CASE WHEN m.direction = 'outbound' THEN 'PASS' END) = 'PASS'"
    };
}

/// thread-view.ts visibleLinks for a key on every address, over `mailbox_messages l`: `$5` addressId.
macro_rules! message_links {
    () => {
        concat!(
            live_box!("l.mailbox_id"),
            " AND l.held_reason IS NULL AND l.workspace_id = credential.workspace_id AND ($5::text IS NULL OR l.mailbox_id = $5::text)"
        )
    };
}

/// thread-view.ts accessibleMessages for a key on every address, over `mail_messages m`: without an addressId any
/// retained message (db/mailbox.ts retainedMail), with one a message delivered to that address.
macro_rules! message_accessible {
    () => {
        concat!(
            "(($5::text IS NULL AND (m.lifecycle = 'default' OR EXISTS (SELECT FROM mailbox_messages l JOIN mailboxes b ON b.id = l.mailbox_id
        WHERE l.message_id = m.id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp()))))
      OR ($5::text IS NOT NULL AND EXISTS (SELECT 1 FROM mailbox_messages l WHERE ",
            message_links!(),
            " AND l.message_id = m.id)))"
        )
    };
}

/// One field of api/src/mailbox/ingest/input.ts storageBinding for the bucket of `mail_attachments a` in the
/// region of `mail_messages m`: the platform's pool, or the workspace's own ready connection. As there, two
/// matches fail the statement.
macro_rules! storage_binding {
    ($field:literal) => {
        concat!(
            "(SELECT matched.",
            $field,
            " FROM (
      SELECT 'shared'::text AS kind, p.aws_account_id::text AS aws_account_id FROM provider_pool_regions p
      WHERE p.region = m.region AND p.inbound_bucket = a.bucket
      UNION ALL SELECT c.kind::text, c.aws_account_id::text FROM provider_connections c JOIN mailbox_regions mr
        ON mr.workspace_id = c.workspace_id AND mr.region = c.region AND mr.account_id = c.aws_account_id
      WHERE c.workspace_id = credential.workspace_id AND c.region = m.region AND c.kind = 'byo'
        AND c.template_version <> 'v5' AND c.state = 'ready' AND mr.bucket = a.bucket) matched)"
        )
    };
}

/// A file TypeScript signs or reads, whatever the route: one whose archive is pending (archiveMailboxFiles), one in
/// the runtime's local storage, one in R2 when this server has no part of the Hosted R2 configuration (`$7`), and
/// one in S3 without the platform's AWS credentials (`$8`), under a key that is not the workspace's attachment
/// prefix (setup.ts readableMailboxKey copies a legacy object first) or, on Hosted (`$9`), behind a customer's own
/// connection (its role is assumed).
macro_rules! typescript_file {
    () => {
        concat!(
            "(a.source_attachment_id IS NOT NULL OR a.bucket LIKE 'local:%' OR (a.bucket LIKE 'r2:%' AND NOT $7::bool)
        OR (position(':' in a.bucket) = 0 AND (NOT $8::bool
          OR left(a.storage_key, length('workspaces/' || credential.workspace_id || '/att/')) <> ('workspaces/' || credential.workspace_id || '/att/')
          OR ($9::bool AND coalesce(",
            storage_binding!("kind"),
            " <> 'shared', false)))))"
        )
    };
}

/// What signs a file's link: where it is, and on Hosted (`$9`) the connection that holds its bucket.
macro_rules! file_columns {
    () => {
        concat!(
            "SELECT m.region AS att_region, a.bucket AS att_bucket, a.storage_key AS att_key, a.filename AS att_filename,
    a.content_type AS att_content_type, a.size_bytes AS att_size,
    CASE WHEN $9::bool THEN ",
            storage_binding!("kind"),
            " END AS att_binding_kind,
    CASE WHEN $9::bool THEN ",
            storage_binding!("aws_account_id"),
            " END AS att_binding_account"
        )
    };
}

/// `$4` the message, `$5` addressId, `$6` the attachment, `$7` whether Hosted R2 links can be signed here, `$8`
/// whether the platform's AWS credentials are here, `$9` Hosted.
const INBOUND_ATTACHMENT_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL
);

/// getInboundAttachment and downloadInboundAttachment (threads.ts attachmentLink): the scanned file of a message
/// the key reads, and where it is stored.
///
/// TypeScript's to answer, uncharged: a key limited to sender domains (it reads the messages addressed to its
/// domains) and a file only TypeScript signs (`typescript_file!`). A message without a region answers 404 there
/// whatever its file, as no such file does, so both are answered here.
static INBOUND_ATTACHMENT: Statement = read_statement_gated!(
    "read_r6a_inbound_attachment",
    INBOUND_ATTACHMENT_PARAMS,
    concat!(
        "jsonb_array_length(credential.domains) = 0 AND (NOT credential.permissions ? 'manage' OR NOT EXISTS (
    SELECT 1 FROM mail_messages m JOIN mail_attachments a ON a.message_id = m.id AND a.workspace_id = m.workspace_id
    WHERE m.workspace_id = credential.workspace_id AND m.id = $4::text AND a.id = $6::text AND ",
        virus_passed!(),
        " AND ",
        message_accessible!(),
        "
      AND m.region IS NOT NULL AND m.region <> '' AND ",
        typescript_file!(),
        "))"
    ),
    file_columns!(),
    "
FROM mail_messages m JOIN mail_attachments a ON a.message_id = m.id AND a.workspace_id = m.workspace_id
WHERE ",
    mailbox_admin_ok!(),
    " AND m.workspace_id = credential.workspace_id AND m.id = $4::text AND a.id = $6::text AND ",
    virus_passed!(),
    " AND ",
    message_accessible!(),
    "
LIMIT 1"
);

/// `$4` the inbox, `$5` the message, `$6` the attachment, `$7`–`$9` as `INBOUND_ATTACHMENT_PARAMS`.
const INBOX_ATTACHMENT_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::BOOL,
    Type::BOOL,
    Type::BOOL
);

/// getInboxAttachment: the scanned file of a message in a live inbox, and where it is stored.
///
/// TypeScript's to answer, uncharged: a key limited to sender domains, a file only TypeScript signs
/// (`typescript_file!`), a file in S3 whose message has no region, and a file in R2 that comes back in the answer
/// (plain text up to 1 MiB, an image up to 5 MiB): only the R2 binding reads it.
static INBOX_ATTACHMENT: Statement = read_statement_gated!(
    "read_r6a_inbox_attachment",
    INBOX_ATTACHMENT_PARAMS,
    concat!(
        "jsonb_array_length(credential.domains) = 0 AND (NOT credential.permissions ? 'manage' OR NOT EXISTS (
    SELECT 1 FROM mailboxes b JOIN mailbox_messages l ON l.mailbox_id = b.id
      JOIN mail_messages m ON m.id = l.message_id AND m.workspace_id = b.workspace_id
      JOIN mail_attachments a ON a.message_id = m.id AND a.workspace_id = b.workspace_id
    WHERE ",
        inbox_visible!(),
        " AND b.id = $4::text AND m.id = $5::text AND a.id = $6::text AND ",
        virus_passed!(),
        "
      AND (",
        typescript_file!(),
        "
        OR (position(':' in a.bucket) = 0 AND (m.region IS NULL OR m.region = ''))
        OR (a.bucket LIKE 'r2:%' AND ((a.content_type = 'text/plain' AND a.size_bytes <= 1048576)
          OR (a.content_type IN ('image/png', 'image/jpeg', 'image/gif', 'image/webp') AND a.size_bytes <= 5242880))))))"
    ),
    file_columns!(),
    "
FROM mailboxes b JOIN mailbox_messages l ON l.mailbox_id = b.id
  JOIN mail_messages m ON m.id = l.message_id AND m.workspace_id = b.workspace_id
  JOIN mail_attachments a ON a.message_id = m.id AND a.workspace_id = b.workspace_id
WHERE ",
    mailbox_admin_ok!(),
    " AND ",
    inbox_visible!(),
    " AND b.id = $4::text AND m.id = $5::text AND a.id = $6::text AND ",
    virus_passed!(),
    "
LIMIT 1"
);

/// api/src/sending/scope.ts lockSendScope: the workspace's admission row, locked without changing it.
static SEND_SCOPE_LOCK: Statement = Statement::write(
    "read_r6a_send_scope_lock",
    &[Type::TEXT],
    "INSERT INTO job_schedule (workspace_id) SELECT $1::text \
     ON CONFLICT (workspace_id) DO UPDATE SET turn = job_schedule.turn WHERE false",
);

/// The uploaded bytes the workspace keeps: attachments, template assets and reservations.
static ASSET_USAGE: Statement = Statement::write(
    "read_r6a_asset_usage",
    &[Type::TEXT],
    "SELECT bytes::bigint AS bytes FROM sending_asset_usage WHERE workspace_id = $1",
);

/// uploadReservation.put: `$1` the file's ID, `$2` the workspace, `$3` its object's key, `$4` its bytes.
static RESERVATION_INSERT: Statement = Statement::write(
    "read_r6a_reservation_insert",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8],
    "INSERT INTO sending_upload_reservations(id, workspace_id, storage_key, size) VALUES ($1, $2, $3, $4)",
);

/// uploadReservation's `take`: the reservation, if the sweeper has not taken it.
static RESERVATION_TAKE: Statement = Statement::write(
    "read_r6a_reservation_take",
    &[Type::TEXT, Type::TEXT],
    "DELETE FROM sending_upload_reservations WHERE workspace_id = $1 AND id = $2 RETURNING 1 AS taken",
);

/// mime.ts attachmentUpload.finish: the attachment's row.
static ATTACHMENT_INSERT: Statement = Statement::write(
    "read_r6a_attachment_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO sending_attachments(id, workspace_id, uploaded_by, filename, content_type, size, disposition, \
       content_id, storage_key, checksum) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING created_at::text AS created_at",
);

/// templates.ts saveAsset: the asset's row.
static TEMPLATE_ASSET_INSERT: Statement = Statement::write(
    "read_r6a_template_asset_insert",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    "INSERT INTO template_assets(id, workspace_id, filename, content_type, size, disposition, content_id, \
       storage_key, checksum) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING created_at::text AS created_at",
);

/// `enqueue` of a maintenance.deleteAttachment job: `$2` the job, `$3` the stored object's key.
static STORED_FILE_JOB: Statement = Statement::write(
    "read_r6a_stored_file_job",
    &[Type::TEXT, Type::TEXT, Type::TEXT],
    "INSERT INTO jobs(id, workspace_id, type, payload) \
     VALUES ($2, $1, 'maintenance.deleteAttachment', jsonb_build_object('key', $3::text))",
);

/// api/src/core/idempotency.ts release: frees a claim that has no result.
static IDEMPOTENCY_RELEASE: Statement = Statement::write(
    "read_r6a_idempotency_release",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL",
);

/// `release` under the fence: only a claim that is still this request's, by its hash (`$5`).
static IDEMPOTENCY_RELEASE_HELD: Statement = Statement::write(
    "read_r6a_idempotency_release_held",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL AND request_hash = $5",
);

/// idempotency.ts completeHeld: stores the result (`$5`) only while the claim is pending and this request's (`$6`).
static IDEMPOTENCY_COMPLETE_HELD: Statement = Statement::write(
    "read_r6a_idempotency_complete_held",
    &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::JSONB,
        Type::TEXT,
    ],
    "UPDATE sending_idempotency SET result = $5::jsonb WHERE workspace_id = $1 AND actor_key_id = $2 \
     AND path = $3 AND request_key = $4 AND result IS NULL AND request_hash = $6 RETURNING 1 AS held",
);

/// idempotency.ts freeCrashedKey: frees this request's claim left pending over ten minutes, by the database's clock.
static IDEMPOTENCY_FREE_CRASHED: Statement = Statement::write(
    "read_r6a_idempotency_free_crashed",
    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    "DELETE FROM sending_idempotency WHERE workspace_id = $1 AND actor_key_id = $2 AND path = $3 \
     AND request_key = $4 AND result IS NULL AND request_hash = $5 \
     AND created_at < clock_timestamp() - make_interval(secs => 600) RETURNING 1 AS freed",
);

/// All statements for both reads and writes in `storage_r6a` (registered once via `reads::statements`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &ATTACHMENT_CONTENT,
        &TEMPLATE_ASSET_CONTENT,
        &INBOUND_ATTACHMENT,
        &INBOX_ATTACHMENT,
        &SEND_SCOPE_LOCK,
        &ASSET_USAGE,
        &RESERVATION_INSERT,
        &RESERVATION_TAKE,
        &ATTACHMENT_INSERT,
        &TEMPLATE_ASSET_INSERT,
        &STORED_FILE_JOB,
        &IDEMPOTENCY_RELEASE,
        &IDEMPOTENCY_RELEASE_HELD,
        &IDEMPOTENCY_COMPLETE_HELD,
        &IDEMPOTENCY_FREE_CRASHED,
    ]
}

// ---------- refusals ----------

/// An ApiError TypeScript throws on purpose, about `field` when it names one.
fn refusal(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Failure {
    let mut failure = Failure::known(status, code, message);
    failure.field = field;
    failure
}

/// `retryable: true` without a Retry-After: app.ts onError adds that header only to a failure with its own time.
fn retryable(mut failure: Failure) -> Failure {
    failure.retryable = true;
    failure
}

fn attachment_storage_unavailable() -> Failure {
    retryable(refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "ATTACHMENT_STORAGE_UNAVAILABLE",
        "An immutable attachment is missing or changed.",
        None,
    ))
}

fn template_asset_storage_unavailable() -> Failure {
    retryable(refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "TEMPLATE_ASSET_STORAGE_UNAVAILABLE",
        "A template asset is missing or changed.",
        None,
    ))
}

/// adapters/storage.ts s3Storage.get for an object past the largest one it reads.
fn stored_too_large() -> Failure {
    refusal(
        StatusCode::PAYLOAD_TOO_LARGE,
        "ATTACHMENT_TOO_LARGE",
        "Stored attachment exceeds the supported size limit.",
        None,
    )
}

/// mime.ts attachmentProblems and attachmentRefusal for a file that is not there, or not this key's to read.
fn attachment_not_found(id: &str) -> Failure {
    let line = format!(
        "attachments.0: {id} was not found in this workspace: upload the file (POST /v1/attachments, or /v1/attachments/upload for raw bytes) and list the id it returns"
    );
    let mut failure = Failure::new(
        StatusCode::NOT_FOUND,
        "ATTACHMENT_NOT_FOUND",
        format!("{line}."),
    );
    failure.field = Some("attachments.0");
    failure.details = Some(Box::new(Details::Json(json!([{
        "attachment": 0,
        "id": id,
        "code": "ATTACHMENT_NOT_FOUND",
        "message": line,
    }]))));
    failure
}

/// mime.ts attachmentProblems and attachmentRefusal for a file larger than one email carries. Nothing if its name
/// cannot be written.
fn attachment_too_large(filename: &str, bytes: i64) -> Option<Failure> {
    let size = size_text(bytes);
    let name = if filename.is_empty() {
        String::new()
    } else {
        format!(" {}", quoted(filename)?)
    };
    let line = format!(
        "attachments: the files are {size} together, decoded (attachments.0{name} {size}), and one email carries at most 25 MiB: send fewer or smaller files, split them across emails, or link to large files from the email"
    );
    let mut failure = Failure::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "ATTACHMENT_LIMIT_EXCEEDED",
        format!("{line}. {ATTACHMENT_LIMITS_TEXT}"),
    );
    failure.field = Some("attachments");
    failure.details = Some(Box::new(Details::Json(json!([{
        "code": "ATTACHMENT_LIMIT_EXCEEDED",
        "message": line,
    }]))));
    Some(failure)
}

/// api/src/mailbox/objects.ts `missing`.
fn mail_object_missing() -> Failure {
    refusal(
        StatusCode::NOT_FOUND,
        "MAILBOX_OBJECT_NOT_FOUND",
        "The mail object was not found.",
        None,
    )
}

/// `absent()` of api/src/mailbox/inboxes/routes.ts.
fn absent() -> Failure {
    refusal(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "No such inbox or message for this credential.",
        None,
    )
}

/// api/src/core/idempotency.ts inProgress.
fn idempotency_in_progress() -> Failure {
    Failure::known(
        StatusCode::CONFLICT,
        "IDEMPOTENCY_IN_PROGRESS",
        "Another request with this Idempotency-Key is still running. Retry with the same key after Retry-After; do not repeat the request with a new key.",
    )
    .retry("1")
}

/// api/src/sending/outbound-content.ts sizeText. `(bytes / unit).toFixed(1)` rounds a half up, where `{:.1}` rounds
/// it to even: the tenths are counted in whole numbers.
fn size_text(bytes: i64) -> String {
    const KIB: i128 = 1024;
    const MIB: i128 = 1024 * 1024;
    let wide = i128::from(bytes);
    if wide < KIB {
        let plural = if bytes == 1 { "" } else { "s" };
        return format!("{bytes} byte{plural}");
    }
    let (unit, name) = if wide < MIB {
        (KIB, "KiB")
    } else {
        (MIB, "MiB")
    };
    let tenths = (wide * 20 + unit) / (unit * 2);
    let (whole, tenth) = (tenths / 10, tenths % 10);
    format!("{whole}.{tenth} {name} ({} bytes)", grouped(bytes))
}

/// `toLocaleString('en-US')` of a whole number: its digits in groups of three.
fn grouped(number: i64) -> String {
    let digits = number.unsigned_abs().to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if number < 0 {
        text.push('-');
    }
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// api/src/sending/outbound-content.ts quoted: JSON.stringify of the text, cut to its first 77 UTF-16 code units and
/// an ellipsis when it has more than 80. A pair the cut divides leaves its first half, which JSON.stringify escapes.
fn quoted(text: &str) -> Option<String> {
    if text.encode_utf16().count() <= 80 {
        return serde_json::to_string(text).ok();
    }
    let mut kept = String::new();
    let mut units = 0;
    let mut divided = None;
    for character in text.chars() {
        let width = character.len_utf16();
        if units + width > 77 {
            if units < 77 {
                divided = character.encode_utf16(&mut [0; 2]).first().copied();
            }
            break;
        }
        kept.push(character);
        units += width;
    }
    let mut quoted = serde_json::to_string(&kept).ok()?;
    quoted.pop();
    if let Some(half) = divided {
        quoted.push_str(&format!("\\u{half:04x}"));
    }
    quoted.push_str("…\"");
    Some(quoted)
}

fn json_text(text: &str) -> Result<String, Failure> {
    serde_json::to_string(text).map_err(|_| Failure::internal())
}

// ---------- stored files (attachments and template assets) ----------

/// A `sending_attachments` or `template_assets` row as its statement builds it, the time as Postgres wrote it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredFile {
    id: String,
    filename: String,
    content_type: String,
    size: i64,
    disposition: String,
    content_id: Option<String>,
    created_at: String,
    storage_key: String,
    checksum: String,
}

/// api/src/sending/schemas.ts AttachmentInfo and templates.ts Asset, written in the schema's order.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileView {
    id: String,
    filename: String,
    content_type: String,
    size: i64,
    disposition: String,
    content_id: Option<String>,
    created_at: String,
}

impl StoredFile {
    fn view(&self) -> FileView {
        FileView {
            id: self.id.clone(),
            filename: self.filename.clone(),
            content_type: self.content_type.clone(),
            size: self.size,
            disposition: self.disposition.clone(),
            content_id: self.content_id.clone(),
            created_at: self.created_at.clone(),
        }
    }
}

fn stored_file(row: &Row) -> Result<Option<StoredFile>, Failure> {
    let found = column::<Option<Json<StoredFile>>>(row, "item")?;
    Ok(found.map(|Json(file)| file))
}

/// `JSON.stringify({ ...view, content: '' })` with the file's canonical base64 as its content.
fn content_body(view: &FileView, bytes: &[u8]) -> Result<String, Failure> {
    let mut body = serde_json::to_string(view).map_err(|_| Failure::internal())?;
    if body.pop() != Some('}') {
        return Err(Failure::internal());
    }
    body.reserve(bytes.len().div_ceil(3) * 4 + 16);
    body.push_str(r#","content":""#);
    body.push_str(&base64_encode(bytes));
    body.push_str("\"}");
    Ok(body)
}

/// The row's object, whole and unchanged (its length and SHA-256), as the content answer. `missing` is the route's
/// refusal for an object that is gone or differs.
async fn stored_content(
    s3: &S3Config,
    file: &StoredFile,
    missing: fn() -> Failure,
) -> Result<String, Failure> {
    let object = match outbound::s3_get(
        s3,
        &file.storage_key,
        None,
        S3_GET_TIMEOUT,
        MAX_ATTACHMENT_BYTES,
    )
    .await
    {
        Ok(object) => object,
        Err(OutboundError::ResponseTooLarge) => return Err(stored_too_large()),
        // Any other storage failure is an error TypeScript does not name.
        Err(_) => return Err(Failure::internal()),
    };
    let Some(object) = object else {
        return Err(missing());
    };
    if usize::try_from(file.size).ok() != Some(object.body.len())
        || outbound::sha256_hex(&object.body) != file.checksum
    {
        return Err(missing());
    }
    content_body(&file.view(), &object.body)
}

/// Replaces an accepted read's placeholder answer with the stored object's content.
async fn with_content(
    read: Read,
    s3: &S3Config,
    file: Option<StoredFile>,
    missing: fn() -> Failure,
) -> Read {
    let Read::Answered(mut outcome) = read else {
        return Read::Unowned;
    };
    if outcome.result.is_ok() {
        outcome.result = match file {
            Some(file) => stored_content(s3, &file, missing).await,
            None => Err(Failure::internal()),
        };
    }
    Read::Answered(outcome)
}

pub(crate) async fn get_attachment_content(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    // The content is the store's: without it this is TypeScript's. Nothing was charged or read yet.
    let Some(s3) = settings.s3.as_ref() else {
        return Read::Unowned;
    };
    let mut file = None;
    let extra: [&(dyn ToSql + Sync); 1] = [&id];
    let read = run(
        db,
        settings,
        key_hash,
        &ATTACHMENT_CONTENT,
        &extra,
        |key, row| {
            auth::require_read(key, &SENT_MAIL_READ)?;
            let Some(found) = stored_file(row)? else {
                return Err(attachment_not_found(id));
            };
            if !usize::try_from(found.size).is_ok_and(|size| size <= MAX_ATTACHMENT_BYTES) {
                return Err(attachment_too_large(&found.filename, found.size)
                    .unwrap_or_else(Failure::internal));
            }
            file = Some(found);
            Ok(String::new())
        },
    )
    .await;
    with_content(read, s3, file, attachment_storage_unavailable).await
}

pub(crate) async fn get_template_asset_content(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    // The content is the store's: without it this is TypeScript's. Nothing was charged or read yet.
    let Some(s3) = settings.s3.as_ref() else {
        return Read::Unowned;
    };
    let mut file = None;
    let extra: [&(dyn ToSql + Sync); 1] = [&id];
    let read = run(
        db,
        settings,
        key_hash,
        &TEMPLATE_ASSET_CONTENT,
        &extra,
        |key, row| {
            auth::require_read(key, &AUDIENCE_READ)?;
            let Some(found) = stored_file(row)? else {
                return Err(not_found("Template asset"));
            };
            file = Some(found);
            Ok(String::new())
        },
    )
    .await;
    with_content(read, s3, file, template_asset_storage_unavailable).await
}

// ---------- received mail's files ----------

/// A `mail_attachments` row with its message's region and, on Hosted, the connection behind its bucket.
#[derive(Debug)]
struct MailFile {
    region: Option<String>,
    bucket: String,
    key: String,
    filename: String,
    content_type: String,
    size: i32,
    binding_kind: Option<String>,
    binding_account: Option<String>,
}

fn mail_file(row: &Row) -> Result<Option<MailFile>, Failure> {
    let Some(bucket) = column::<Option<String>>(row, "att_bucket")? else {
        return Ok(None);
    };
    Ok(Some(MailFile {
        region: column::<Option<String>>(row, "att_region")?.filter(|region| !region.is_empty()),
        bucket,
        key: column::<Option<String>>(row, "att_key")?.ok_or_else(Failure::internal)?,
        filename: column::<Option<String>>(row, "att_filename")?.ok_or_else(Failure::internal)?,
        content_type: column::<Option<String>>(row, "att_content_type")?
            .ok_or_else(Failure::internal)?,
        size: column::<Option<i32>>(row, "att_size")?.ok_or_else(Failure::internal)?,
        binding_kind: column(row, "att_binding_kind")?,
        binding_account: column(row, "att_binding_account")?,
    }))
}

/// A download link and when it stops working.
#[derive(Debug)]
struct Link {
    url: String,
    expires_at: String,
}

/// Whether this server signs Nightmail's own links to the Hosted R2 mail bucket (object-route.ts mailObjectUrl).
fn r2_links(settings: &Owned) -> bool {
    settings.multi_tenant
        && settings.mail_bucket.is_some()
        && settings.public_url.is_some()
        && settings
            .webhook_keys
            .as_ref()
            .is_some_and(|keys| keys.has_mail_object())
}

/// api/src/mailbox/objects.ts assertMailKey: an R2 mail key of this workspace.
fn assert_mail_key(workspace: &str, key: &str) -> Result<(), Failure> {
    let parts: Vec<&str> = key.split('/').collect();
    let class = parts.first().copied().unwrap_or("");
    let fits = matches!(class, "d" | "a" | "e" | "k")
        && parts.get(1).copied() == Some(workspace)
        && parts.len() >= 3
        && !parts.iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || part.chars().any(|c| c == '\\' || c <= '\u{1f}')
        });
    if fits {
        Ok(())
    } else {
        Err(mail_object_missing())
    }
}

/// api/src/mailbox/setup.ts assertMailboxKey for an attachment: an S3 key under the workspace's prefix.
fn assert_mailbox_key(workspace: &str, key: &str) -> Result<(), Failure> {
    let prefix = format!("workspaces/{workspace}/att/");
    if key.starts_with(&prefix)
        && !key
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Ok(());
    }
    Err(refusal(
        StatusCode::NOT_FOUND,
        "MAILBOX_OBJECT_NOT_FOUND",
        "The object is not in this workspace.",
        None,
    ))
}

/// object-route.ts mailObjectUrl's signed data: `JSON.stringify({ w, k, f, t, e, inbox })` in base64url.
fn object_data(
    workspace: &str,
    key: &str,
    filename: &str,
    expires: i64,
    inbox: Option<&str>,
) -> Result<String, Failure> {
    let mut data = format!(
        r#"{{"w":{},"k":{},"f":{},"t":"application/octet-stream","e":{expires}"#,
        json_text(workspace)?,
        json_text(key)?,
        json_text(filename)?
    );
    if let Some(inbox) = inbox {
        data.push_str(r#","inbox":"#);
        data.push_str(&json_text(inbox)?);
    }
    data.push('}');
    Ok(base64url_encode(data.as_bytes()))
}

/// threads.ts signedUrl for an attachment whose archive is not pending: Nightmail's own link to a file in the
/// bound R2 bucket, or S3's presigned link to one in a bucket the platform's credentials read. `inbox` binds an
/// R2 link to the inbox it was read through.
fn signed_link(
    settings: &Owned,
    workspace: &str,
    file: &MailFile,
    inbox: Option<&str>,
) -> Result<Link, Failure> {
    if file.bucket.contains(':') {
        let bound = settings
            .mail_bucket
            .as_deref()
            .filter(|_| r2_links(settings))
            .map(|name| format!("r2:{name}"));
        if bound.as_deref() != Some(file.bucket.as_str()) {
            return Err(mail_object_missing());
        }
        assert_mail_key(workspace, &file.key)?;
        let origin = settings
            .public_url
            .as_deref()
            .ok_or_else(Failure::internal)?;
        let keys = settings
            .webhook_keys
            .as_ref()
            .ok_or_else(Failure::internal)?;
        let expires = clock::unix_ms().div_euclid(1000) + i64::from(LINK_SECONDS);
        let data = object_data(workspace, &file.key, &file.filename, expires, inbox)?;
        let tag = keys.mail_object_tag(&data)?;
        return Ok(Link {
            url: format!("{origin}/v1/objects/{data}.{tag}"),
            expires_at: clock::iso(expires * 1000).ok_or_else(Failure::internal)?,
        });
    }
    // The statement hands a file in S3 back when the platform's credentials are not here.
    let credentials = settings
        .aws_credentials
        .as_ref()
        .ok_or_else(Failure::internal)?;
    if settings.multi_tenant {
        // setup.ts mailboxS3, then byo/credentials.ts workspaceCredentials for the platform's pool.
        match file.binding_kind.as_deref() {
            None => {
                return Err(refusal(
                    StatusCode::NOT_FOUND,
                    "MAILBOX_OBJECT_NOT_FOUND",
                    "The mailbox storage connection is unavailable.",
                    None,
                ));
            }
            Some("shared") => {
                // core/ses.ts assertSharedAccount.
                if let (Some(platform), Some(account)) = (
                    settings.platform_aws_account.as_deref(),
                    file.binding_account.as_deref(),
                ) && platform != account
                {
                    return Err(retryable(refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "AWS_ACCOUNT_MISMATCH",
                        "This Hosted binding belongs to a different platform account.",
                        None,
                    )));
                }
            }
            // The statement hands a customer's own connection back.
            Some(_) => return Err(Failure::internal()),
        }
    }
    let region = file.region.as_deref().ok_or_else(Failure::internal)?;
    assert_mailbox_key(workspace, &file.key)?;
    let disposition = (!file.filename.is_empty()).then(|| {
        format!(
            "attachment; filename*=UTF-8''{}",
            encode_uri_component(&file.filename)
        )
    });
    // The mailbox's S3 client ignores configured endpoints (setup.ts awsConfig): never S3_ENDPOINT's.
    let url = outbound::s3_presign_get(
        credentials,
        region,
        &file.bucket,
        None,
        &file.key,
        disposition.as_deref(),
        LINK_SECONDS,
    )
    .map_err(|_| Failure::internal())?;
    let expires_at = clock::iso(clock::unix_ms() + i64::from(LINK_SECONDS) * 1000)
        .ok_or_else(Failure::internal)?;
    Ok(Link { url, expires_at })
}

/// mailboxAuth for a workspace API key that reads received mail: the statement hands a key limited to sender
/// domains back before it is charged, so only the workspace's administrator passes.
fn mail_reader(key: &KeyRow, row: &Row, origin: &str) -> Result<(), Failure> {
    let key_id = row_key_id(row)?;
    if auth::require_domain_mail_read(key, &key_id, origin)? {
        Ok(())
    } else {
        Err(Failure::internal())
    }
}

/// threads.ts attachmentLink: the link of a scanned file on a message the key reads.
async fn inbound_link(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    message_id: &str,
    attachment_id: &str,
    address_id: Option<&str>,
    link: &mut Option<Link>,
) -> Read {
    // receivedMailRefusal links the docs on this origin. Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    // `v.admin && !f.addressId`: an empty addressId is none.
    let address = address_id.filter(|address| !address.is_empty());
    let (r2, aws, hosted) = (
        r2_links(settings),
        settings.aws_credentials.is_some(),
        settings.multi_tenant,
    );
    let extra: [&(dyn ToSql + Sync); 6] =
        [&message_id, &address, &attachment_id, &r2, &aws, &hosted];
    run_gated(
        db,
        settings,
        key_hash,
        &INBOUND_ATTACHMENT,
        &extra,
        |key, row| {
            mail_reader(key, row, origin)?;
            let file = mail_file(row)?.filter(|file| file.region.is_some());
            let Some(file) = file else {
                return Err(not_found("Attachment"));
            };
            let signed = signed_link(settings, &key.workspace_id, &file, None)?;
            let body = format!(
                r#"{{"url":{},"expiresAt":{}}}"#,
                json_text(&signed.url)?,
                json_text(&signed.expires_at)?
            );
            *link = Some(signed);
            Ok(body)
        },
    )
    .await
}

pub(crate) async fn get_inbound_attachment(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    message_id: &str,
    attachment_id: &str,
    address_id: Option<&str>,
) -> Read {
    let mut link = None;
    inbound_link(
        db,
        settings,
        key_hash,
        message_id,
        attachment_id,
        address_id,
        &mut link,
    )
    .await
}

pub(crate) async fn download_inbound_attachment(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    message_id: &str,
    attachment_id: &str,
    address_id: Option<&str>,
) -> Read {
    let mut link = None;
    let read = inbound_link(
        db,
        settings,
        key_hash,
        message_id,
        attachment_id,
        address_id,
        &mut link,
    )
    .await;
    let Read::Answered(mut outcome) = read else {
        return Read::Unowned;
    };
    if outcome.result.is_ok() {
        // `c.header('Location', link.url)`, then `c.json(link, 307)`.
        match link.and_then(|link| HeaderValue::from_str(&link.url).ok()) {
            Some(location) => {
                outcome.status = Some((StatusCode::TEMPORARY_REDIRECT, None));
                outcome.headers.push((LOCATION, location));
            }
            None => outcome.result = Err(Failure::internal()),
        }
    }
    Read::Answered(outcome)
}

/// What getInboxAttachment reads into its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inline {
    Text,
    Image,
}

impl Inline {
    fn of(content_type: &str, size: i32) -> Option<Self> {
        if content_type == "text/plain" && size <= INLINE_TEXT_BYTES {
            return Some(Self::Text);
        }
        let image = matches!(
            content_type,
            "image/png" | "image/jpeg" | "image/gif" | "image/webp"
        );
        (image && size <= INLINE_IMAGE_BYTES).then_some(Self::Image)
    }

    fn limit(self) -> i32 {
        match self {
            Self::Text => INLINE_TEXT_BYTES,
            Self::Image => INLINE_IMAGE_BYTES,
        }
    }
}

/// A file in S3 that getInboxAttachment still has to read, and its answer so far (without its closing brace).
struct InlineRead {
    head: String,
    kind: Inline,
    region: String,
    bucket: String,
    key: String,
    size: i32,
}

/// getInboxAttachment's answer once the file's bytes are read: plain text as text (`new TextDecoder().decode`: a
/// leading byte order mark is dropped, bad bytes are replaced), an image as base64.
fn inline_body(mut body: String, kind: Inline, bytes: &[u8]) -> Result<String, Failure> {
    match kind {
        Inline::Text => {
            let text = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
            body.push_str(r#","text":"#);
            body.push_str(&json_text(&String::from_utf8_lossy(text))?);
        }
        Inline::Image => {
            body.push_str(r#","image":""#);
            body.push_str(&base64_encode(bytes));
            body.push('"');
        }
    }
    body.push('}');
    Ok(body)
}

/// `objects.get(key, { offset: 0, length: max(1, size) })` and readMailBytes: the whole object, of exactly the
/// stored size. Missing answers `absent()`; any other difference is an error TypeScript does not name.
async fn inline_answer(settings: &Owned, pending: InlineRead) -> Result<String, Failure> {
    let credentials = settings
        .aws_credentials
        .as_ref()
        .ok_or_else(Failure::internal)?;
    let size = u64::try_from(pending.size).map_err(|_| Failure::internal())?;
    let limit = usize::try_from(pending.kind.limit()).map_err(|_| Failure::internal())?;
    let object = outbound::s3_get_bucket(
        credentials,
        &pending.region,
        &pending.bucket,
        None,
        &pending.key,
        Some((0, size.max(1) - 1)),
        S3_GET_TIMEOUT,
        limit,
    )
    .await
    .map_err(|_| Failure::internal())?;
    let Some(object) = object else {
        return Err(absent());
    };
    if u64::try_from(object.body.len()).ok() != Some(size) {
        return Err(Failure::internal());
    }
    inline_body(pending.head, pending.kind, &object.body)
}

pub(crate) async fn get_inbox_attachment(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    inbox_id: &str,
    message_id: &str,
    attachment_id: &str,
) -> Read {
    // receivedMailRefusal links the docs on this origin. Nothing was charged or read yet.
    let Some(origin) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let (r2, aws, hosted) = (
        r2_links(settings),
        settings.aws_credentials.is_some(),
        settings.multi_tenant,
    );
    let mut pending = None;
    let extra: [&(dyn ToSql + Sync); 6] =
        [&inbox_id, &message_id, &attachment_id, &r2, &aws, &hosted];
    let read = run_gated(
        db,
        settings,
        key_hash,
        &INBOX_ATTACHMENT,
        &extra,
        |key, row| {
            mail_reader(key, row, origin)?;
            let Some(file) = mail_file(row)? else {
                return Err(absent());
            };
            let link = signed_link(settings, &key.workspace_id, &file, Some(inbox_id))?;
            let mut head = format!(
                r#"{{"filename":{},"contentType":{},"url":{},"expiresAt":{}"#,
                json_text(&display_text(&file.filename))?,
                json_text(&file.content_type)?,
                json_text(&link.url)?,
                json_text(&link.expires_at)?
            );
            let Some(kind) = Inline::of(&file.content_type, file.size) else {
                head.push('}');
                return Ok(head);
            };
            // The statement hands a file in R2 that is read into the answer back before the key is charged.
            if file.bucket.contains(':') {
                return Err(Failure::internal());
            }
            pending = Some(InlineRead {
                head,
                kind,
                region: file.region.ok_or_else(Failure::internal)?,
                bucket: file.bucket,
                key: file.key,
                size: file.size,
            });
            Ok(String::new())
        },
    )
    .await;
    let Some(pending) = pending else {
        return read;
    };
    let Read::Answered(mut outcome) = read else {
        return Read::Unowned;
    };
    if outcome.result.is_ok() {
        outcome.result = inline_answer(settings, pending).await;
    }
    Read::Answered(outcome)
}

// ---------- uploads: what a request carries ----------

/// outbound-content.ts AttachmentMetadata, parsed: the defaults filled in.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Metadata {
    filename: String,
    content_type: String,
    inline: bool,
    content_id: Option<String>,
}

impl Metadata {
    fn disposition(&self) -> &'static str {
        if self.inline { "inline" } else { "attachment" }
    }
}

/// What importTemplateImage's `url` comes to under adapters/public-image.ts publicImageUrl.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ImageUrl {
    /// Not a public HTTPS DNS name without credentials, a fragment, an IP literal or a custom port.
    Invalid,
    /// The URL to download, as `fetch` requests it.
    Fetch(String),
}

#[derive(Debug)]
pub(crate) enum Command {
    UploadAttachment {
        file: Metadata,
        content: String,
        idempotency_key: Option<String>,
    },
    UploadTemplateAsset {
        file: Metadata,
        /// The JSON as sent: what `idempotentCreates` hashes, and where `content` is read from.
        body: Value,
        idempotency_key: Option<String>,
    },
    ImportTemplateImage {
        url: ImageUrl,
        filename: Option<String>,
        content_id: Option<String>,
        /// The JSON as sent: what `idempotentCreates` hashes.
        body: Value,
        idempotency_key: Option<String>,
    },
}

/// AttachmentFilename: 1 to 200 UTF-16 code units without control characters, `/` or `\`.
fn filename_of(value: &Value) -> Option<String> {
    let name = value.as_str()?;
    let fits = (1..=200).contains(&js_len(name))
        && !name
            .chars()
            .any(|c| c <= '\u{1f}' || c == '\u{7f}' || c == '/' || c == '\\');
    fits.then(|| name.to_owned())
}

/// AttachmentContentType's pattern: `type/subtype`, then nothing or spaces, `;` and printable ASCII.
fn valid_content_type(text: &str) -> bool {
    let token = |byte: &u8| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(byte);
    let Some((kind, rest)) = text.split_once('/') else {
        return false;
    };
    if text.len() > 78 || kind.is_empty() || !kind.as_bytes().iter().all(token) {
        return false;
    }
    let rest = rest.as_bytes();
    let subtype = rest.iter().take_while(|byte| token(byte)).count();
    if subtype == 0 {
        return false;
    }
    let tail = rest.get(subtype..).unwrap_or(&[]);
    if tail.is_empty() {
        return true;
    }
    let spaces = tail.iter().take_while(|byte| **byte == b' ').count();
    tail.get(spaces) == Some(&b';')
        && tail
            .get(spaces + 1..)
            .unwrap_or(&[])
            .iter()
            .all(|byte| (b' '..=b'~').contains(byte))
}

/// AttachmentContentId: 1 to 78 letters, digits, `_`, `.`, `@` or `-`.
fn content_id_of(value: &Value) -> Option<String> {
    let id = value.as_str()?;
    let fits = (1..=78).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte));
    fits.then(|| id.to_owned())
}

/// AttachmentUpload and templates.ts AssetInput (the same strict object): the metadata, once `content` is a string
/// of 4 to 12 MiB code units. Nothing for a body the schema refuses: TypeScript names what is wrong with it.
fn upload_fields(body: &Value) -> Option<Metadata> {
    let members = body.as_object()?;
    let known = |name: &String| {
        matches!(
            name.as_str(),
            "filename" | "contentType" | "disposition" | "contentId" | "content"
        )
    };
    if !members.keys().all(known) {
        return None;
    }
    let filename = filename_of(members.get("filename")?)?;
    let content_type = match members.get("contentType") {
        None => DEFAULT_CONTENT_TYPE.to_owned(),
        Some(value) => {
            let text = value.as_str()?;
            if !valid_content_type(text) {
                return None;
            }
            text.to_owned()
        }
    };
    let inline = match members.get("disposition").map(Value::as_str) {
        None | Some(Some("attachment")) => false,
        Some(Some("inline")) => true,
        Some(_) => return None,
    };
    let content_id = match members.get("contentId") {
        None => None,
        Some(value) => Some(content_id_of(value)?),
    };
    let content = members.get("content")?.as_str()?;
    if !(4..=MAX_ATTACHMENT_BASE64).contains(&js_len(content)) {
        return None;
    }
    Some(Metadata {
        filename,
        content_type,
        inline,
        content_id,
    })
}

/// `main` without `prefix`, compared without case. Both are ASCII where this is called.
fn strip_scheme<'a>(main: &'a str, prefix: &str) -> Option<&'a str> {
    let head = main.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        main.get(prefix.len()..)
    } else {
        None
    }
}

/// Whether the path names `.` or `..`, plainly or percent-encoded: `new URL` folds such segments away.
fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|segment| {
        let plain = segment.to_ascii_lowercase().replace("%2e", ".");
        plain == "." || plain == ".."
    })
}

/// importTemplateImage's `url` as templates.ts and public-image.ts publicImageUrl read it, for the URLs `new URL`
/// reads as they are written. Nothing for one TypeScript must read: text `new URL` would rewrite or refuse
/// (other characters, dot segments, a name in capitals or punycode, a number where a name ends, a trailing
/// dot), and a `/v1/objects/<token>` link, which object-route.ts readOwnMailObject reads in process when it is
/// this installation's own.
fn image_url(raw: &str) -> Option<ImageUrl> {
    let plain =
        |byte: u8| byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,;=%".contains(&byte);
    if raw.len() > 2048 || !raw.bytes().all(plain) {
        return None;
    }
    let (main, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let (https, rest) = match strip_scheme(main, "https://") {
        Some(rest) => (true, rest),
        None => (false, strip_scheme(main, "http://")?),
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at_checked(end)?;
    let (credentials, host_port) = match authority.rsplit_once('@') {
        // `@` or `:@` alone names no user to `new URL`, which drops it; anything else is credentials.
        Some((user, _)) if user.is_empty() || user == ":" => return None,
        Some((_, host_port)) => (true, host_port),
        None => (false, authority),
    };
    if host_port.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    // The text `outbound` requests, so what is fetched is what was read here.
    let scheme = if https { "https" } else { "http" };
    let url = format!("{scheme}://{host_port}{tail}");
    let parsed = ParsedUrl::parse(&url).ok()?;
    if has_dot_segment(&parsed.path) || parsed.path.starts_with("/v1/objects/") {
        return None;
    }
    let host = parsed.host.as_str();
    if host.parse::<Ipv6Addr>().is_ok() {
        return Some(ImageUrl::Invalid);
    }
    let named = host.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
    });
    let name = host.strip_suffix('.').unwrap_or(host);
    if !named
        || name.is_empty()
        || name
            .split('.')
            .any(|label| label.is_empty() || label.starts_with("xn--"))
    {
        return None;
    }
    // `new URL` reads a host whose last label is a number as an IPv4 address, in any of its spellings.
    let last = name.rsplit('.').next().unwrap_or(name);
    let numeric = last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if numeric {
        return name.parse::<Ipv4Addr>().ok().map(|_| ImageUrl::Invalid);
    }
    if !https
        || credentials
        || !fragment.is_empty()
        || parsed.port != 443
        || outbound::is_blocked_hostname(name, IMAGE_BLOCKED_SUFFIXES)
    {
        return Some(ImageUrl::Invalid);
    }
    // `fetch` asks for the name with its dot; `outbound` refuses one.
    if name.len() != host.len() {
        return None;
    }
    Some(ImageUrl::Fetch(url))
}

/// The body as `JSON.parse` reads it, when it is an object.
fn json_body(body: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value.is_object().then_some(value)
}

pub(crate) fn prepare(
    target: StorageWriteTarget,
    body: &[u8],
    idempotency_key: Option<&str>,
    settings: &Owned,
) -> Option<Command> {
    // Every one of these writes an object: without the store they are TypeScript's.
    settings.s3.as_ref()?;
    let mut body = json_body(body)?;
    let idempotency_key = idempotency_key.map(str::to_owned);
    match target {
        StorageWriteTarget::UploadAttachment => {
            let file = upload_fields(&body)?;
            let Some(Value::String(content)) = body.get_mut("content").map(Value::take) else {
                return None;
            };
            Some(Command::UploadAttachment {
                file,
                content,
                idempotency_key,
            })
        }
        StorageWriteTarget::UploadTemplateAsset => {
            let file = upload_fields(&body)?;
            Some(Command::UploadTemplateAsset {
                file,
                body,
                idempotency_key,
            })
        }
        StorageWriteTarget::ImportTemplateImage => {
            if !settings.public_image_import {
                return None;
            }
            let members = body.as_object()?;
            let known = |name: &String| matches!(name.as_str(), "url" | "filename" | "contentId");
            if !members.keys().all(known) {
                return None;
            }
            let url = image_url(members.get("url")?.as_str()?)?;
            let filename = match members.get("filename") {
                None => None,
                Some(value) => Some(filename_of(value)?),
            };
            let content_id = match members.get("contentId") {
                None => None,
                Some(value) => Some(content_id_of(value)?),
            };
            Some(Command::ImportTemplateImage {
                url,
                filename,
                content_id,
                body,
                idempotency_key,
            })
        }
    }
}

// ---------- uploads: the file ----------

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

/// outbound-content.ts decodeBase64's `invalid()`: why the content isn't base64, from its shape alone.
fn invalid_base64(content: &str) -> Failure {
    let compact: String = content
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\t' | ' '))
        .collect();
    let unpadded = compact.trim_end_matches('=');
    let padding = compact.len() - unpadded.len();
    let data_url = compact
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("data:"))
        && compact.get(5..).is_some_and(|rest| rest.contains(','));
    let mut units = 0;
    let mut wrong = None;
    for character in unpadded.chars() {
        if !u8::try_from(character).is_ok_and(is_base64_byte) {
            wrong = Some((units, character));
            break;
        }
        units += character.len_utf16();
    }
    let why = if data_url {
        "it starts with a data: URL prefix: send only the base64 after the comma".to_owned()
    } else if let Some((at, character)) = wrong {
        // `JSON.stringify(unpadded[at])`: one UTF-16 code unit, so the first half of a pair, escaped.
        let shown = if character.len_utf16() == 1 {
            serde_json::to_string(&character.to_string()).unwrap_or_default()
        } else {
            let half = character
                .encode_utf16(&mut [0; 2])
                .first()
                .copied()
                .unwrap_or_default();
            format!("\"\\u{half:04x}\"")
        };
        format!(
            "character {} (spaces and line breaks removed) is {shown}, which is not in the base64 alphabet (A-Z, a-z, 0-9, + and /, or - and _)",
            at + 1
        )
    } else if padding > 2 {
        format!("it ends in {padding} = padding characters, and base64 has at most 2")
    } else {
        format!(
            "its {} characters without padding can't be base64 (one character past a multiple of 4)",
            grouped(i64::try_from(js_len(unpadded)).unwrap_or(i64::MAX))
        )
    };
    refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "INVALID_BASE64",
        format!(
            "Attachment content must be base64 of the file's bytes (standard or URL-safe alphabet; spaces and line breaks are ignored), but {why}."
        ),
        Some("content"),
    )
}

/// outbound-content.ts decodeBase64: base64 as SDKs emit it, in the standard or URL-safe alphabet, with or
/// without padding, line breaks and spaces ignored. As `Buffer.from(text, 'base64')`, the bits a last group leaves
/// over are dropped.
fn decode_base64(content: &str) -> Result<Vec<u8>, Failure> {
    let mut compact: Vec<u8> = Vec::with_capacity(content.len());
    compact.extend(
        content
            .bytes()
            .filter(|byte| !matches!(byte, b'\r' | b'\n' | b'\t' | b' ')),
    );
    let padding = compact
        .iter()
        .rev()
        .take_while(|byte| **byte == b'=')
        .count();
    let unpadded = compact.get(..compact.len() - padding).unwrap_or(&[]);
    if padding > 2 || unpadded.len() % 4 == 1 || !unpadded.iter().copied().all(is_base64_byte) {
        return Err(invalid_base64(content));
    }
    let mut bytes = Vec::with_capacity(unpadded.len() / 4 * 3 + 2);
    let (mut bits, mut held) = (0_u32, 0_u32);
    for byte in unpadded {
        let sextet = match *byte {
            b'A'..=b'Z' => *byte - b'A',
            b'a'..=b'z' => *byte - b'a' + 26,
            b'0'..=b'9' => *byte - b'0' + 52,
            b'+' | b'-' => 62,
            _ => 63,
        };
        bits = ((bits << 6) | u32::from(sextet)) & 0xffff;
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from((bits >> held) & 0xff).unwrap_or_default());
        }
    }
    Ok(bytes)
}

/// outbound-content.ts blockedExtension: the extension Amazon SES refuses, as Windows reads the name (trailing dots
/// and spaces ignored).
pub(crate) fn blocked_extension(filename: &str) -> Option<&'static str> {
    let name = filename.trim_end_matches(['.', ' ']);
    let dot = name.rfind('.').filter(|at| *at > 0)?;
    let extension = js_trim(name.get(dot + 1..)?).to_lowercase();
    BANNED_EXTENSIONS
        .iter()
        .copied()
        .find(|banned| *banned == extension)
}

/// outbound-content.ts fileTooLarge for a file sent as base64 in JSON: empty, or past 8 MiB decoded.
fn file_too_large(filename: &str, bytes: usize) -> Failure {
    let Some(name) = quoted(filename) else {
        return Failure::internal();
    };
    let (what, instead) = if bytes == 0 {
        ("is empty".to_owned(), "Upload the file's bytes.")
    } else {
        (
            format!(
                "is {} decoded",
                size_text(i64::try_from(bytes).unwrap_or(i64::MAX))
            ),
            "That route takes at most 8 MiB: upload files up to 25 MiB as raw bytes to POST /v1/attachments/upload instead.",
        )
    };
    let mut failure = refusal(
        StatusCode::PAYLOAD_TOO_LARGE,
        "ATTACHMENT_LIMIT_EXCEEDED",
        format!("Attachment {name} {what}. {instead} {ATTACHMENT_LIMITS_TEXT}"),
        None,
    );
    failure.details = Some(Box::new(Details::Json(json!([{
        "limit": "jsonFile",
        "maxBytes": MAX_JSON_ATTACHMENT_BYTES,
        "bytes": bytes,
    }]))));
    failure
}

/// outbound-content.ts validateAttachment with the JSON route's 8 MiB: the size, the extension, and a content ID
/// for an inline file.
fn validate_attachment(file: &Metadata, bytes: usize) -> Result<(), Failure> {
    if bytes == 0 || bytes > MAX_JSON_ATTACHMENT_BYTES {
        return Err(file_too_large(&file.filename, bytes));
    }
    if let Some(extension) = blocked_extension(&file.filename) {
        let name = quoted(&file.filename).ok_or_else(Failure::internal)?;
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "UNSUPPORTED_ATTACHMENT_TYPE",
            format!(
                "Amazon SES does not deliver .{extension} attachments ({name}): it refuses executable and script types (.exe, .bat, .js, .vbs and others). Zip the file, or link to it."
            ),
            Some("filename"),
        ));
    }
    if file.inline && file.content_id.is_none() {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "INLINE_ATTACHMENT_INVALID",
            format!(
                "An inline attachment needs a contentId: {CONTENT_ID_RULE}. Without one, use disposition attachment."
            ),
            Some("contentId"),
        ));
    }
    Ok(())
}

// ---------- uploads: reservation, object, row ----------

/// Runs `$work` in one write transaction: committed when it succeeds, rolled back when it refuses. The
/// connection returns to the pool only after a clean commit or rollback.
macro_rules! in_tx {
    ($db:expr, |$tx:ident| $work:expr) => {{
        let (mut conn, deadline) = begin_tx($db).await?;
        let mut $tx = conn.transaction(deadline).await?;
        let ran: Result<_, Failure> = $work.await;
        match ran {
            Ok(done) => {
                $tx.commit().await?;
                conn.recycle();
                Ok(done)
            }
            Err(failure) => {
                if $tx.rollback().await {
                    conn.recycle();
                }
                Err(failure)
            }
        }
    }};
}

/// Whose row an upload becomes.
#[derive(Clone, Copy)]
enum Owner<'a> {
    /// `sending_attachments`, uploaded by this key.
    Attachment { uploaded_by: &'a str },
    /// `template_assets`.
    Asset,
}

/// One uploaded file on its way to a row (core/upload-reservation.ts uploadReservation).
struct Upload<'a> {
    workspace: &'a str,
    id: &'a str,
    storage_key: &'a str,
    size: i64,
    checksum: &'a str,
    file: &'a Metadata,
    owner: Owner<'a>,
}

/// uploadReservation's `reserved` and `published`.
#[derive(Default)]
struct UploadState {
    /// The reservation committed: its object may exist.
    reserved: bool,
    /// The reservation became the row's: from here the row may have committed, so the object is kept.
    published: bool,
}

/// A direct `idempotent()` claim this request committed before its upload.
struct Held<'a> {
    scope: &'a IdempotencyScope<'a>,
    hash: &'a str,
    /// Config.claimFence: complete and release only while the claim is still this request's.
    fence: bool,
}

fn stored_limit(kept: i64, bytes: i64) -> Failure {
    refusal(
        StatusCode::PAYLOAD_TOO_LARGE,
        "STORED_ATTACHMENT_LIMIT_EXCEEDED",
        format!(
            "This workspace keeps {} of uploaded files (attachments and template assets) and this one is {}: together they pass the 100 GiB a workspace may keep. Delete attachments no draft or queued email uses (DELETE /v1/attachments/{{id}}), or template assets no template uses (DELETE /v1/template-assets/{{id}}).",
            size_text(kept),
            size_text(bytes)
        ),
        None,
    )
}

/// uploadReservation.put's transaction: the bytes are reserved against the workspace's cap before the object is
/// written.
async fn reserve(tx: &mut WriteTx<'_>, upload: &Upload<'_>) -> Result<(), Failure> {
    tx.query(&SEND_SCOPE_LOCK, &[&upload.workspace])
        .await
        .map_err(map_db_error)?;
    let rows = tx
        .query(&ASSET_USAGE, &[&upload.workspace])
        .await
        .map_err(map_db_error)?;
    let kept = match rows.first() {
        Some(row) => column::<Option<i64>>(row, "bytes")?.unwrap_or(0),
        None => 0,
    };
    if kept.saturating_add(upload.size) > STORED_ATTACHMENT_BYTES {
        return Err(stored_limit(kept, upload.size));
    }
    tx.query(
        &RESERVATION_INSERT,
        &[
            &upload.id,
            &upload.workspace,
            &upload.storage_key,
            &upload.size,
        ],
    )
    .await
    .map_err(map_db_error)?;
    Ok(())
}

/// api/src/core/idempotency.ts complete, or completeHeld under the fence, for a direct `idempotent()` result.
async fn complete_held(
    tx: &mut WriteTx<'_>,
    held: &Held<'_>,
    view: &FileView,
) -> Result<(), Failure> {
    let result = serde_json::to_value(view).map_err(|_| Failure::internal())?;
    if !held.fence {
        return complete_direct_idempotency(tx, held.scope, &result).await;
    }
    let scope = held.scope;
    let rows = tx
        .query(
            &IDEMPOTENCY_COMPLETE_HELD,
            &[
                &scope.workspace_id,
                &scope.actor_key_id,
                &scope.path,
                &scope.key,
                &Json(&result),
                &held.hash,
            ],
        )
        .await
        .map_err(map_db_error)?;
    if rows.len() == 1 {
        return Ok(());
    }
    Err(retryable(refusal(
        StatusCode::INTERNAL_SERVER_ERROR,
        "IDEMPOTENCY_CLAIM_LOST",
        "This request lost its Idempotency-Key before it finished, so it wrote nothing. Retry with the same key.",
        None,
    )))
}

/// uploadReservation.claim and the row's insert, in the transaction that stores a held key's result.
async fn publish(
    tx: &mut WriteTx<'_>,
    upload: &Upload<'_>,
    held: Option<&Held<'_>>,
    state: &mut UploadState,
) -> Result<FileView, Failure> {
    let taken = tx
        .query(&RESERVATION_TAKE, &[&upload.workspace, &upload.id])
        .await
        .map_err(map_db_error)?;
    if taken.is_empty() {
        return Err(retryable(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "UPLOAD_EXPIRED",
            "Upload reservation expired; retry the upload.",
            None,
        )));
    }
    state.published = true;
    let file = upload.file;
    let size = i32::try_from(upload.size).map_err(|_| Failure::internal())?;
    let disposition = file.disposition();
    let inserted = match upload.owner {
        Owner::Attachment { uploaded_by } => {
            tx.query(
                &ATTACHMENT_INSERT,
                &[
                    &upload.id,
                    &upload.workspace,
                    &uploaded_by,
                    &file.filename,
                    &file.content_type,
                    &size,
                    &disposition,
                    &file.content_id,
                    &upload.storage_key,
                    &upload.checksum,
                ],
            )
            .await
        }
        Owner::Asset => {
            tx.query(
                &TEMPLATE_ASSET_INSERT,
                &[
                    &upload.id,
                    &upload.workspace,
                    &file.filename,
                    &file.content_type,
                    &size,
                    &disposition,
                    &file.content_id,
                    &upload.storage_key,
                    &upload.checksum,
                ],
            )
            .await
        }
    };
    let rows = inserted.map_err(map_db_error)?;
    let created_at: String = column(rows.first().ok_or_else(Failure::internal)?, "created_at")?;
    let view = FileView {
        id: upload.id.to_owned(),
        filename: file.filename.clone(),
        content_type: file.content_type.clone(),
        size: upload.size,
        disposition: disposition.to_owned(),
        content_id: file.content_id.clone(),
        created_at,
    };
    if let Some(held) = held {
        complete_held(tx, held, &view).await?;
    }
    Ok(view)
}

/// uploadReservation.put, then the caller's transaction around `claim`: no connection is held while the object
/// is written.
async fn store(
    db: &Database,
    s3: &S3Config,
    upload: &Upload<'_>,
    bytes: Vec<u8>,
    held: Option<&Held<'_>>,
    state: &mut UploadState,
) -> Result<FileView, Failure> {
    let reserved: Result<(), Failure> = in_tx!(db, |tx| reserve(&mut tx, upload));
    reserved?;
    state.reserved = true;
    let put = outbound::s3_put(
        s3,
        upload.storage_key,
        bytes,
        &upload.file.content_type,
        S3_PUT_TIMEOUT,
    )
    .await;
    if put.is_err() {
        // A storage failure is an error TypeScript does not name.
        return Err(Failure::internal());
    }
    in_tx!(db, |tx| publish(&mut tx, upload, held, state))
}

/// uploadReservation.refund's transaction: a reservation that never became a row is ended, and its object's
/// deletion queued unless the row may have committed.
async fn end_reservation(
    tx: &mut WriteTx<'_>,
    upload: &Upload<'_>,
    published: bool,
) -> Result<(), Failure> {
    let taken = tx
        .query(&RESERVATION_TAKE, &[&upload.workspace, &upload.id])
        .await
        .map_err(map_db_error)?;
    if !taken.is_empty() || !published {
        let job = row_id("job");
        tx.query(
            &STORED_FILE_JOB,
            &[&upload.workspace, &job, &upload.storage_key],
        )
        .await
        .map_err(map_db_error)?;
    }
    Ok(())
}

async fn refund_rows(db: &Database, upload: &Upload<'_>, published: bool) -> Result<(), Failure> {
    in_tx!(db, |tx| end_reservation(&mut tx, upload, published))
}

/// uploadReservation.refund after an upload failed. Best effort: if it cannot run, the reservation's tombstone
/// queues the deletion a day later.
async fn refund(db: &Database, upload: &Upload<'_>, state: &UploadState) {
    if !state.reserved {
        return;
    }
    if refund_rows(db, upload, state.published).await.is_err() {
        tracing::warn!(code = "UPLOAD_RESERVATION_CLEANUP_DEFERRED");
    }
}

// ---------- uploads: Idempotency-Key ----------

/// One claim in a transaction of its own, so a duplicate sees it in flight while the object is written.
async fn claim_once(
    db: &Database,
    scope: &IdempotencyScope<'_>,
    hash: &str,
) -> Result<ClaimOutcome, Failure> {
    in_tx!(db, |tx| claim_idempotency(&mut tx, scope, hash))
}

/// idempotency.ts `crashed`: `claim_idempotency`'s answer for this request's own claim, pending over ten minutes.
fn crashed(failure: &Failure) -> bool {
    failure.code == "IDEMPOTENCY_OUTCOME_UNKNOWN"
        && failure.message.starts_with("No result was recorded")
}

/// `idempotent()` with `prepare`: the claim commits before the upload. Under the fence a claim of this request
/// left pending over ten minutes wrote nothing, so it is freed and claimed again.
async fn claim_upload(
    db: &Database,
    scope: &IdempotencyScope<'_>,
    hash: &str,
    fence: bool,
) -> Result<ClaimOutcome, Failure> {
    match claim_once(db, scope, hash).await {
        Err(failure) if fence && crashed(&failure) => {
            db.query(
                &IDEMPOTENCY_FREE_CRASHED,
                &[
                    &scope.workspace_id,
                    &scope.actor_key_id,
                    &scope.path,
                    &scope.key,
                    &hash,
                ],
            )
            .await?;
            match claim_once(db, scope, hash).await {
                // Still pending: younger by the database's clock, or another retry's new claim.
                Err(failure) if crashed(&failure) => Err(idempotency_in_progress()),
                claimed => claimed,
            }
        }
        claimed => claimed,
    }
}

/// idempotency.ts release: `hash` frees only a claim that is still this request's.
async fn release_claim(
    db: &Database,
    scope: &IdempotencyScope<'_>,
    hash: Option<&str>,
) -> Result<(), Failure> {
    match hash {
        Some(hash) => {
            db.query(
                &IDEMPOTENCY_RELEASE_HELD,
                &[
                    &scope.workspace_id,
                    &scope.actor_key_id,
                    &scope.path,
                    &scope.key,
                    &hash,
                ],
            )
            .await?;
        }
        None => {
            db.query(
                &IDEMPOTENCY_RELEASE,
                &[
                    &scope.workspace_id,
                    &scope.actor_key_id,
                    &scope.path,
                    &scope.key,
                ],
            )
            .await?;
        }
    }
    Ok(())
}

/// What a create under `idempotentCreates` does about its Idempotency-Key.
enum Create<'a> {
    /// No key, or this request now owns it: the scope to settle once the handler is done.
    Run(Option<IdempotencyScope<'a>>),
    /// A finished request's stored 201.
    Replayed(WriteOk),
}

/// `idempotentCreates` for an ordinary API key: the claim commits before the handler runs.
async fn claim_create<'a>(
    db: &Database,
    key: &'a AuthenticatedKey,
    route: &'a str,
    body: &Value,
    request_key: Option<&'a str>,
) -> Result<Create<'a>, Failure> {
    let Some(request_key) = request_key else {
        return Ok(Create::Run(None));
    };
    let scope = IdempotencyScope {
        workspace_id: &key.row.workspace_id,
        actor_key_id: &key.id,
        path: route,
        key: request_key,
    };
    let hash = create_middleware_hash(body, &key.row).ok_or_else(Failure::internal)?;
    match claim_once(db, &scope, &hash).await? {
        ClaimOutcome::Owned => Ok(Create::Run(Some(scope))),
        ClaimOutcome::Replayed(stored) => {
            unwrap_create_replay(stored, route, StatusCode::CREATED).map(Create::Replayed)
        }
    }
}

fn created(body: String) -> WriteOk {
    WriteOk::json(body).with_status(StatusCode::CREATED)
}

async fn store_receipt(
    db: &Database,
    scope: &IdempotencyScope<'_>,
    body: &str,
) -> Result<(), Failure> {
    in_tx!(db, |tx| complete_create_idempotency(
        &mut tx,
        scope,
        StatusCode::CREATED,
        body
    ))
}

async fn store_unknown(
    db: &Database,
    scope: &IdempotencyScope<'_>,
    status: StatusCode,
) -> Result<(), Failure> {
    let receipt = json!({ "status": status.as_u16(), "unknown": true });
    in_tx!(db, |tx| complete_direct_idempotency(
        &mut tx, scope, &receipt
    ))
}

/// `idempotentCreates` once the handler is done: a 201 is stored for replay; a refusal, or a failure before the
/// handler attempted any write (`wrote`), releases the key; a 5xx after a write attempt may follow a commit, so
/// the key keeps an unknown outcome.
async fn settle_create(
    db: &Database,
    scope: Option<&IdempotencyScope<'_>>,
    wrote: bool,
    ran: Result<String, Failure>,
) -> Result<WriteOk, Failure> {
    let Some(scope) = scope else {
        return ran.map(created);
    };
    match ran {
        Ok(body) => {
            store_receipt(db, scope, &body).await?;
            Ok(created(body))
        }
        Err(failure) => {
            if failure.status.as_u16() < 500 || !wrote {
                release_claim(db, scope, None).await?;
            } else {
                store_unknown(db, scope, failure.status).await?;
            }
            Err(failure)
        }
    }
}

// ---------- POST /v1/attachments ----------

/// What saveAttachment's key covers: `{ ...input, size, checksum }`.
fn upload_identity(file: &Metadata, size: i64, checksum: &str) -> Value {
    let mut identity = json!({
        "filename": file.filename,
        "contentType": file.content_type,
        "disposition": file.disposition(),
        "size": size,
        "checksum": checksum,
    });
    if let (Some(content_id), Some(members)) = (&file.content_id, identity.as_object_mut()) {
        members.insert("contentId".to_owned(), Value::String(content_id.clone()));
    }
    identity
}

fn file_answer(view: &FileView) -> Result<WriteOk, Failure> {
    serde_json::to_string(view)
        .map(created)
        .map_err(|_| Failure::internal())
}

/// uploadAttachment: routes.ts and mime.ts saveAttachment. The AttachmentUpload schema already holds the content
/// ID and MIME type to what Amazon SES takes, so sesAttachment finds nothing.
async fn upload_attachment(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    file: &Metadata,
    content: String,
    idempotency_key: Option<&str>,
) -> Result<WriteOk, Failure> {
    auth::require_send(&key.row, &SEND_EMAIL_ON)?;
    let s3 = settings.s3.as_ref().ok_or_else(Failure::internal)?;
    let bytes = decode_base64(&content)?;
    drop(content);
    validate_attachment(file, bytes.len())?;
    let checksum = outbound::sha256_hex(&bytes);
    let size = i64::try_from(bytes.len()).map_err(|_| Failure::internal())?;
    let workspace = key.row.workspace_id.as_str();
    let id = new_id("attachment");
    let storage_key = format!("uploads/{workspace}/{id}");
    let upload = Upload {
        workspace,
        id: &id,
        storage_key: &storage_key,
        size,
        checksum: &checksum,
        file,
        owner: Owner::Attachment {
            uploaded_by: &key.id,
        },
    };
    let mut state = UploadState::default();
    let Some(request_key) = idempotency_key else {
        let ran = store(db, s3, &upload, bytes, None, &mut state).await;
        if ran.is_err() {
            refund(db, &upload, &state).await;
        }
        return file_answer(&ran?);
    };
    let scope = IdempotencyScope {
        workspace_id: workspace,
        actor_key_id: &key.id,
        path,
        key: request_key,
    };
    let hash =
        request_hash(&upload_identity(file, size, &checksum)).ok_or_else(Failure::internal)?;
    let fence = settings.claim_fence;
    if let ClaimOutcome::Replayed(stored) = claim_upload(db, &scope, &hash, fence).await? {
        // The stored AttachmentInfo itself, parsed again: no Idempotent-Replayed header on this route.
        let view: FileView = serde_json::from_value(stored).map_err(|_| Failure::internal())?;
        return file_answer(&view);
    }
    let held = Held {
        scope: &scope,
        hash: &hash,
        fence,
    };
    let ran = store(db, s3, &upload, bytes, Some(&held), &mut state).await;
    if ran.is_err() {
        // A failure left no result, so it frees the key (`.catch(() => {})`); then the reservation is refunded.
        drop(release_claim(db, &scope, fence.then_some(hash.as_str())).await);
        refund(db, &upload, &state).await;
    }
    file_answer(&ran?)
}

// ---------- POST /v1/template-assets and /v1/template-assets/import ----------

/// `manageTemplates`: `actor(c, 'editContent')` (manage, for an API key), then no sender-domain limit.
fn manage_templates(key: &AuthenticatedKey) -> Result<(), Failure> {
    auth::require_manage(&key.row, &AUDIENCE_WRITE)?;
    auth::require_unrestricted(&key.row, "Templates need", &AUDIENCE_WRITE_WORKSPACE)
}

/// templates.ts saveAsset. `wrote` is set as its first transaction is attempted (idempotency.ts attemptedWrites).
async fn save_asset(
    db: &Database,
    s3: &S3Config,
    key: &AuthenticatedKey,
    file: &Metadata,
    bytes: Vec<u8>,
    wrote: &mut bool,
) -> Result<FileView, Failure> {
    validate_attachment(file, bytes.len())?;
    let workspace = key.row.workspace_id.as_str();
    let id = new_id("tasset");
    let storage_key = format!("{workspace}/templates/assets/{id}");
    let checksum = outbound::sha256_hex(&bytes);
    let upload = Upload {
        workspace,
        id: &id,
        storage_key: &storage_key,
        size: i64::try_from(bytes.len()).map_err(|_| Failure::internal())?,
        checksum: &checksum,
        file,
        owner: Owner::Asset,
    };
    *wrote = true;
    let mut state = UploadState::default();
    let ran = store(db, s3, &upload, bytes, None, &mut state).await;
    if ran.is_err() {
        refund(db, &upload, &state).await;
    }
    ran
}

/// uploadTemplateAsset's handler.
async fn asset_upload(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    file: &Metadata,
    body: &Value,
    wrote: &mut bool,
) -> Result<String, Failure> {
    manage_templates(key)?;
    let s3 = settings.s3.as_ref().ok_or_else(Failure::internal)?;
    let content = body
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(Failure::internal)?;
    let bytes = decode_base64(content)?;
    let view = save_asset(db, s3, key, file, bytes, wrote).await?;
    serde_json::to_string(&view).map_err(|_| Failure::internal())
}

fn image_url_invalid() -> Failure {
    refusal(
        StatusCode::UNPROCESSABLE_ENTITY,
        "PUBLIC_IMAGE_URL_INVALID",
        "Image imports require a public HTTPS DNS name without credentials, fragments, IP literals or custom ports.",
        Some("url"),
    )
}

fn image_too_large() -> Failure {
    refusal(
        StatusCode::PAYLOAD_TOO_LARGE,
        "PUBLIC_IMAGE_TOO_LARGE",
        "Imported images must be at most 8 MiB.",
        None,
    )
}

/// public-image.ts readPublicImage for a response whose type comes from its Content-Type header: the status, the
/// type, then the bytes.
fn public_image(response: HttpResponse) -> Result<(Vec<u8>, &'static str), Failure> {
    let status = response.status;
    if (300..400).contains(&status) {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "PUBLIC_IMAGE_REDIRECT_NOT_ALLOWED",
            "Use the image’s final HTTPS URL; redirects are not followed.",
            Some("url"),
        ));
    }
    if !(200..300).contains(&status) {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "PUBLIC_IMAGE_FETCH_FAILED",
            format!("The public image returned HTTP {status}."),
            Some("url"),
        ));
    }
    let declared = response
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|value| js_trim(value).to_ascii_lowercase());
    let content_type = match declared.as_deref() {
        Some("image/png") => "image/png",
        Some("image/jpeg") => "image/jpeg",
        Some("image/gif") => "image/gif",
        Some("image/webp") => "image/webp",
        _ => {
            return Err(refusal(
                StatusCode::UNPROCESSABLE_ENTITY,
                "PUBLIC_IMAGE_TYPE_UNSUPPORTED",
                "The URL must return PNG, JPEG, GIF or WebP image bytes.",
                Some("url"),
            ));
        }
    };
    if response.body.len() > MAX_JSON_ATTACHMENT_BYTES {
        return Err(image_too_large());
    }
    if response.body.is_empty() {
        return Err(refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "PUBLIC_IMAGE_EMPTY",
            "The public image response was empty.",
            Some("url"),
        ));
    }
    Ok((response.body, content_type))
}

/// public-image.ts publicImageImporter: one request to the public name, redirects not followed, at most 8 MiB.
/// Every address the name resolves to must be public; one that is not reads as a URL that names no public host.
async fn fetch_image(url: &str) -> Result<(Vec<u8>, &'static str), Failure> {
    let sent = outbound::send(HttpRequest {
        method: Method::GET,
        url,
        headers: vec![(
            "accept".to_owned(),
            "image/png,image/jpeg,image/gif,image/webp".to_owned(),
        )],
        body: Vec::new(),
        trust: Trust::PublicHttps {
            allow_custom_port: false,
            extra_blocked_suffixes: IMAGE_BLOCKED_SUFFIXES,
            own_hosts: &[],
        },
        connect_timeout: outbound::DEFAULT_CONNECT_TIMEOUT,
        timeout: Duration::from_secs(15),
        max_response_bytes: MAX_JSON_ATTACHMENT_BYTES,
    })
    .await;
    match sent {
        Ok(response) => public_image(response),
        Err(OutboundError::ResponseTooLarge) => Err(image_too_large()),
        Err(OutboundError::AddressBlocked | OutboundError::InvalidUrl(_)) => {
            Err(image_url_invalid())
        }
        Err(_) => Err(retryable(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "PUBLIC_IMAGE_FETCH_FAILED",
            "The public image could not be downloaded.",
            None,
        ))),
    }
}

/// importTemplateImage's handler: the render budget is charged before the image is fetched.
async fn image_import(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    url: &ImageUrl,
    filename: Option<String>,
    content_id: Option<String>,
    wrote: &mut bool,
) -> Result<String, Failure> {
    manage_templates(key)?;
    let s3 = settings.s3.as_ref().ok_or_else(Failure::internal)?;
    *wrote = true;
    if !charge_budget(db, &key.row.workspace_id, "render:images", RENDER_LIMIT).await? {
        return Err(refusal(
            StatusCode::TOO_MANY_REQUESTS,
            "RENDER_RATE_LIMITED",
            format!(
                "This workspace allows {RENDER_LIMIT} image previews and imports per minute. Retry after the window resets."
            ),
            None,
        )
        .retry_seconds(60));
    }
    let ImageUrl::Fetch(url) = url else {
        return Err(image_url_invalid());
    };
    let (data, content_type) = fetch_image(url).await?;
    let hash = outbound::sha256_hex(&data);
    let extension = match content_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        _ => "webp",
    };
    let content_id = match content_id {
        Some(content_id) => content_id,
        None => format!("image-{}", hash.get(..16).ok_or_else(Failure::internal)?),
    };
    let filename = match filename {
        Some(filename) => filename,
        None => format!(
            "image-{}.{extension}",
            hash.get(..12).ok_or_else(Failure::internal)?
        ),
    };
    let src = json_text(&format!("cid:{content_id}"))?;
    let file = Metadata {
        filename,
        content_type: content_type.to_owned(),
        inline: true,
        content_id: Some(content_id),
    };
    let view = save_asset(db, s3, key, &file, data, wrote).await?;
    let asset = serde_json::to_string(&view).map_err(|_| Failure::internal())?;
    Ok(format!(r#"{{"asset":{asset},"src":{src}}}"#))
}

async fn run_command(
    db: &Database,
    settings: &Owned,
    key: &AuthenticatedKey,
    path: &str,
    cmd: Command,
) -> Result<WriteOk, Failure> {
    match cmd {
        Command::UploadAttachment {
            file,
            content,
            idempotency_key,
        } => {
            upload_attachment(
                db,
                settings,
                key,
                path,
                &file,
                content,
                idempotency_key.as_deref(),
            )
            .await
        }
        Command::UploadTemplateAsset {
            file,
            body,
            idempotency_key,
        } => {
            // With a key, idempotentCreates claims it before the handler's manageTemplates.
            let request_key = idempotency_key.as_deref();
            let scope = match claim_create(db, key, path, &body, request_key).await? {
                Create::Run(scope) => scope,
                Create::Replayed(replayed) => return Ok(replayed),
            };
            let mut wrote = false;
            let ran = asset_upload(db, settings, key, &file, &body, &mut wrote).await;
            settle_create(db, scope.as_ref(), wrote, ran).await
        }
        Command::ImportTemplateImage {
            url,
            filename,
            content_id,
            body,
            idempotency_key,
        } => {
            let request_key = idempotency_key.as_deref();
            let scope = match claim_create(db, key, path, &body, request_key).await? {
                Create::Run(scope) => scope,
                Create::Replayed(replayed) => return Ok(replayed),
            };
            let mut wrote = false;
            let ran = image_import(db, settings, key, &url, filename, content_id, &mut wrote).await;
            settle_create(db, scope.as_ref(), wrote, ran).await
        }
    }
}

pub(crate) async fn execute(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    path: &str,
    cmd: Command,
    _audit: &AuditMeta,
) -> Read {
    let started = Instant::now();
    let key = match authenticate(db, settings, key_hash).await {
        AuthResult::Ok(key) => key,
        AuthResult::Unowned => return Read::Unowned,
        AuthResult::Refused(failure) => {
            return finish_write(None, started, Err((failure, Vec::new())));
        }
    };
    let ran = run_command(db, settings, &key, path, cmd).await;
    finish_write(
        Some(key.row.workspace_id.clone()),
        started,
        ran.map_err(|failure| (failure, Vec::new())),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use axum::http::HeaderMap;

    use super::*;

    fn file(filename: &str, inline: bool, content_id: Option<&str>) -> Metadata {
        Metadata {
            filename: filename.to_owned(),
            content_type: "text/plain".to_owned(),
            inline,
            content_id: content_id.map(str::to_owned),
        }
    }

    fn uses(sql: &str, number: usize) -> bool {
        let marker = format!("${number}");
        sql.match_indices(&marker).any(|(at, _)| {
            !sql.as_bytes()
                .get(at + marker.len())
                .is_some_and(u8::is_ascii_digit)
        })
    }

    #[test]
    fn statements_are_named_for_r6a_and_use_exactly_their_parameters() {
        let mut names = HashSet::new();
        for statement in statements() {
            assert!(
                statement.name.starts_with("read_r6a_"),
                "{}",
                statement.name
            );
            assert_ne!(statement.name, "read_r6a_hosted_domain_by_id");
            assert!(names.insert(statement.name), "{} repeats", statement.name);
            let count = statement.params.len();
            for number in 1..=count {
                assert!(
                    uses(statement.sql, number),
                    "{} never uses ${number}",
                    statement.name
                );
            }
            assert!(
                !uses(statement.sql, count + 1),
                "{} uses ${}",
                statement.name,
                count + 1
            );
        }
        assert_eq!(names.len(), 15);
    }

    #[test]
    fn base64_decodes_as_sdks_emit_it() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVs\r\n bG8=\t").unwrap(), b"hello");
        assert_eq!(decode_base64("+/+/").unwrap(), [0xfb, 0xff, 0xbf]);
        assert_eq!(decode_base64("-_-_").unwrap(), [0xfb, 0xff, 0xbf]);
        assert_eq!(decode_base64("-/+_").unwrap(), [0xfb, 0xff, 0xbf]);
        // The bits a last group leaves over are dropped.
        assert_eq!(decode_base64("aGk").unwrap(), b"hi");
        assert_eq!(decode_base64("aGl=").unwrap(), b"hi");
        assert_eq!(decode_base64("====").unwrap_err().code, "INVALID_BASE64");
    }

    #[test]
    fn base64_refusals_say_why() {
        let why = |content: &str| {
            let failure = decode_base64(content).unwrap_err();
            assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(failure.code, "INVALID_BASE64");
            assert_eq!(failure.field, Some("content"));
            let message = failure.message;
            let start = "Attachment content must be base64 of the file's bytes (standard or URL-safe alphabet; spaces and line breaks are ignored), but ";
            assert!(message.starts_with(start), "{message}");
            message[start.len()..].to_owned()
        };
        assert_eq!(
            why("data:image/png;base64,AAAA"),
            "it starts with a data: URL prefix: send only the base64 after the comma."
        );
        assert_eq!(
            why("ab $d"),
            "character 3 (spaces and line breaks removed) is \"$\", which is not in the base64 alphabet (A-Z, a-z, 0-9, + and /, or - and _)."
        );
        assert_eq!(
            why("ab\u{1f600}d"),
            "character 3 (spaces and line breaks removed) is \"\\ud83d\", which is not in the base64 alphabet (A-Z, a-z, 0-9, + and /, or - and _)."
        );
        assert_eq!(
            why("ab==="),
            "it ends in 3 = padding characters, and base64 has at most 2."
        );
        assert_eq!(
            why("aaaaa"),
            "its 5 characters without padding can't be base64 (one character past a multiple of 4)."
        );
    }

    #[test]
    fn blocked_extensions_are_read_as_windows_reads_names() {
        assert_eq!(BANNED_EXTENSIONS.len(), 90);
        assert_eq!(blocked_extension("run.exe"), Some("exe"));
        assert_eq!(blocked_extension("run.EXE. "), Some("exe"));
        assert_eq!(blocked_extension("a. js"), Some("js"));
        assert_eq!(blocked_extension("x.tar.ps1"), Some("ps1"));
        assert_eq!(blocked_extension(".js"), None);
        assert_eq!(blocked_extension("notes.txt"), None);
        assert_eq!(blocked_extension("exe"), None);
    }

    #[test]
    fn attachments_are_validated_as_the_json_route_does() {
        assert!(validate_attachment(&file("a.txt", false, None), 1).is_ok());
        assert!(
            validate_attachment(
                &file("a.png", true, Some("logo")),
                MAX_JSON_ATTACHMENT_BYTES
            )
            .is_ok()
        );

        let empty = validate_attachment(&file("a.txt", false, None), 0).unwrap_err();
        assert_eq!(empty.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(empty.code, "ATTACHMENT_LIMIT_EXCEEDED");
        assert!(empty.message.starts_with(
            "Attachment \"a.txt\" is empty. Upload the file's bytes. One file is at most 8 MiB"
        ));

        let large = validate_attachment(&file("a.txt", false, None), MAX_JSON_ATTACHMENT_BYTES + 1)
            .unwrap_err();
        assert!(large.message.starts_with(
            "Attachment \"a.txt\" is 8.0 MiB (8,388,609 bytes) decoded. That route takes at most 8 MiB: upload files up to 25 MiB as raw bytes to POST /v1/attachments/upload instead. One file"
        ));

        let script = validate_attachment(&file("run.vbs", false, None), 4).unwrap_err();
        assert_eq!(script.code, "UNSUPPORTED_ATTACHMENT_TYPE");
        assert_eq!(script.field, Some("filename"));
        assert!(
            script
                .message
                .starts_with("Amazon SES does not deliver .vbs attachments (\"run.vbs\"): ")
        );

        let inline = validate_attachment(&file("a.png", true, None), 4).unwrap_err();
        assert_eq!(inline.code, "INLINE_ATTACHMENT_INVALID");
        assert_eq!(inline.field, Some("contentId"));
    }

    #[test]
    fn sizes_and_names_read_as_typescript_writes_them() {
        assert_eq!(size_text(1), "1 byte");
        assert_eq!(size_text(1023), "1023 bytes");
        assert_eq!(size_text(1024), "1.0 KiB (1,024 bytes)");
        assert_eq!(size_text(1_048_576 + 52_429), "1.1 MiB (1,101,005 bytes)");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(quoted("a \"b\"").as_deref(), Some("\"a \\\"b\\\"\""));
        let long = "x".repeat(81);
        assert_eq!(quoted(&long), Some(format!("\"{}…\"", "x".repeat(77))));
    }

    #[test]
    fn content_types_follow_the_schemas_pattern() {
        for valid in [
            "text/plain",
            "text/plain; charset=utf-8",
            "text/plain  ;x",
            "application/vnd.api+json",
            "image/png;",
        ] {
            assert!(valid_content_type(valid), "{valid}");
        }
        let long = format!("text/{}", "a".repeat(74));
        for invalid in [
            "text",
            "text/",
            "/plain",
            "text/plain x",
            "text/plain; caf\u{e9}",
            "te xt/plain",
            "text/plain\n",
            long.as_str(),
        ] {
            assert!(!valid_content_type(invalid), "{invalid}");
        }
    }

    #[test]
    fn upload_bodies_are_the_strict_schema() {
        let plain = upload_fields(&json!({ "filename": "a.txt", "content": "aGk=" })).unwrap();
        assert_eq!(
            plain,
            Metadata {
                filename: "a.txt".to_owned(),
                content_type: DEFAULT_CONTENT_TYPE.to_owned(),
                inline: false,
                content_id: None,
            }
        );
        let inline = upload_fields(&json!({
            "filename": "a.png", "contentType": "image/png", "disposition": "inline",
            "contentId": "logo@x", "content": "aGk="
        }))
        .unwrap();
        assert!(inline.inline);
        assert_eq!(inline.disposition(), "inline");
        assert_eq!(inline.content_id.as_deref(), Some("logo@x"));
        for refused in [
            json!({ "filename": "a.txt", "content": "aGk=", "extra": 1 }),
            json!({ "filename": "a.txt", "content": "aGk" }),
            json!({ "filename": "a/b.txt", "content": "aGk=" }),
            json!({ "filename": "", "content": "aGk=" }),
            json!({ "filename": "a.txt", "content": "aGk=", "disposition": "hidden" }),
            json!({ "filename": "a.txt", "content": "aGk=", "contentId": "a b" }),
            json!({ "filename": "a.txt", "content": "aGk=", "contentId": null }),
            json!({ "filename": "a.txt", "content": "aGk=", "contentType": "text" }),
            json!({ "filename": "a.txt" }),
            json!(["a.txt"]),
        ] {
            assert_eq!(upload_fields(&refused), None, "{refused}");
        }
    }

    #[test]
    fn upload_identity_is_what_the_key_covers() {
        let plain = upload_identity(&file("a.txt", false, None), 2, "abc");
        assert_eq!(
            plain,
            json!({ "filename": "a.txt", "contentType": "text/plain", "disposition": "attachment", "size": 2, "checksum": "abc" })
        );
        let inline = upload_identity(&file("a.png", true, Some("logo")), 2, "abc");
        assert_eq!(inline.get("contentId"), Some(&json!("logo")));
        assert_eq!(inline.get("disposition"), Some(&json!("inline")));
    }

    #[test]
    fn image_urls_are_fetched_refused_or_left_to_typescript() {
        let fetch = |url: &str| Some(ImageUrl::Fetch(url.to_owned()));
        assert_eq!(
            image_url("https://cdn.acme.com/a.png"),
            fetch("https://cdn.acme.com/a.png")
        );
        assert_eq!(
            image_url("HTTPS://cdn.acme.com/a.png"),
            fetch("https://cdn.acme.com/a.png")
        );
        assert_eq!(
            image_url("https://cdn.acme.com/a.png#"),
            fetch("https://cdn.acme.com/a.png")
        );
        assert_eq!(
            image_url("https://cdn.acme.com:443/a%20b.png?w=1&h=2"),
            fetch("https://cdn.acme.com:443/a%20b.png?w=1&h=2")
        );
        assert_eq!(
            image_url("https://cdn.acme.com"),
            fetch("https://cdn.acme.com")
        );

        for invalid in [
            "https://cdn.acme.com/a.png#top",
            "http://cdn.acme.com/a.png",
            "https://user:pw@cdn.acme.com/a.png",
            "https://user@cdn.acme.com/a.png",
            "https://cdn.acme.com:8443/a.png",
            "https://93.184.216.34/a.png",
            "https://93.184.216.34./a.png",
            "https://[2606:2800:220:1::1]/a.png",
            "https://localhost/a.png",
            "https://localhost./a.png",
            "https://img.example/a.png",
            "https://shop.onion/a.png",
            "https://files.internal/a.png",
            "https://metadata.google.internal/a.png",
        ] {
            assert_eq!(image_url(invalid), Some(ImageUrl::Invalid), "{invalid}");
        }

        let long = format!("https://cdn.acme.com/{}", "a".repeat(2048));
        for typescript in [
            "https://CDN.acme.com/a.png",
            "https://xn--bcher-kva.de/a.png",
            "https://b\u{fc}cher.de/a.png",
            "https://cdn.acme.com/a/../b.png",
            "https://cdn.acme.com/%2E%2e/b.png",
            "https://cdn.acme.com/./b.png",
            "https://cdn.acme.com/a b.png",
            "https://cdn.acme.com/a.png?q='x'",
            "https://cdn.acme.com\\a.png",
            "https://cdn.acme.com./a.png",
            "https://cdn.acme.com../a.png",
            "https://.acme.com/a.png",
            "https://cdn.acme.com:/a.png",
            "https://cdn.acme.com:99999/a.png",
            "https://@cdn.acme.com/a.png",
            "https://:@cdn.acme.com/a.png",
            "https://1.2.3/a.png",
            "https://0x7f.1/a.png",
            "https://cdn.acme.0x10/a.png",
            "https://01.2.3.4/a.png",
            "https://cdn_1.acme.com/a.png",
            "https://mail.acme.com/v1/objects/abc.def",
            "https:///a.png",
            "https://",
            "ftp://cdn.acme.com/a.png",
            "cdn.acme.com/a.png",
            "",
            long.as_str(),
        ] {
            assert_eq!(image_url(typescript), None, "{typescript}");
        }
    }

    #[test]
    fn public_images_are_read_by_status_type_and_size() {
        let response = |status: u16, content_type: Option<&str>, body: &[u8]| {
            let mut headers = HeaderMap::new();
            if let Some(content_type) = content_type {
                headers.insert(CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
            }
            public_image(HttpResponse {
                status,
                headers,
                body: body.to_vec(),
            })
        };
        assert_eq!(
            response(200, Some("Image/PNG; charset=binary"), b"png").unwrap(),
            (b"png".to_vec(), "image/png")
        );
        assert_eq!(
            response(204, Some("image/webp"), b"w").unwrap().1,
            "image/webp"
        );
        let code = |status: u16, content_type: Option<&str>, body: &[u8]| {
            let failure = response(status, content_type, body).unwrap_err();
            (failure.status.as_u16(), failure.code, failure.field)
        };
        assert_eq!(
            code(302, Some("image/png"), b"x"),
            (422, "PUBLIC_IMAGE_REDIRECT_NOT_ALLOWED", Some("url"))
        );
        assert_eq!(
            code(404, Some("image/png"), b"x"),
            (422, "PUBLIC_IMAGE_FETCH_FAILED", Some("url"))
        );
        assert_eq!(
            response(404, None, b"").unwrap_err().message,
            "The public image returned HTTP 404."
        );
        assert_eq!(
            code(200, Some("text/html"), b"x"),
            (422, "PUBLIC_IMAGE_TYPE_UNSUPPORTED", Some("url"))
        );
        assert_eq!(
            code(200, None, b"x"),
            (422, "PUBLIC_IMAGE_TYPE_UNSUPPORTED", Some("url"))
        );
        assert_eq!(
            code(200, Some("image/gif"), b""),
            (422, "PUBLIC_IMAGE_EMPTY", Some("url"))
        );
        let large = vec![0_u8; MAX_JSON_ATTACHMENT_BYTES + 1];
        assert_eq!(
            code(200, Some("image/jpeg"), &large),
            (413, "PUBLIC_IMAGE_TOO_LARGE", None)
        );
    }

    #[test]
    fn mail_keys_stay_in_their_workspace() {
        assert!(assert_mail_key("ws_1", "a/ws_1/msg_1/file").is_ok());
        for key in [
            "a/ws_2/msg_1/file",
            "x/ws_1/file",
            "a/ws_1",
            "a/ws_1//file",
            "a/ws_1/../file",
            "a/ws_1/./file",
            "a/ws_1/fi\\le",
            "a/ws_1/fi\u{1}le",
            "",
        ] {
            let failure = assert_mail_key("ws_1", key).unwrap_err();
            assert_eq!(failure.code, "MAILBOX_OBJECT_NOT_FOUND", "{key}");
            assert_eq!(failure.message, "The mail object was not found.");
        }
        assert!(assert_mailbox_key("ws_1", "workspaces/ws_1/att/msg_1/1").is_ok());
        for key in [
            "workspaces/ws_2/att/msg_1/1",
            "workspaces/ws_1/raw/msg_1",
            "workspaces/ws_1/att/",
            "workspaces/ws_1/att/a/../../../ws_2/att/b",
            "workspaces/ws_1/att/a//b",
        ] {
            let failure = assert_mailbox_key("ws_1", key).unwrap_err();
            assert_eq!(failure.status, StatusCode::NOT_FOUND, "{key}");
            assert_eq!(failure.message, "The object is not in this workspace.");
        }
    }

    #[test]
    fn object_links_sign_typescripts_json() {
        let with_inbox = object_data(
            "ws_1",
            "a/ws_1/f",
            "a \"b\".txt",
            1_700_000_300,
            Some("mbx_1"),
        );
        assert_eq!(
            with_inbox.unwrap(),
            base64url_encode(
                br#"{"w":"ws_1","k":"a/ws_1/f","f":"a \"b\".txt","t":"application/octet-stream","e":1700000300,"inbox":"mbx_1"}"#
            )
        );
        let without = object_data("ws_1", "a/ws_1/f", "", 1_700_000_300, None);
        assert_eq!(
            without.unwrap(),
            base64url_encode(
                br#"{"w":"ws_1","k":"a/ws_1/f","f":"","t":"application/octet-stream","e":1700000300}"#
            )
        );
    }

    #[test]
    fn inbox_files_come_back_inline_only_when_small() {
        assert_eq!(Inline::of("text/plain", 1_048_576), Some(Inline::Text));
        assert_eq!(Inline::of("text/plain", 1_048_577), None);
        assert_eq!(Inline::of("text/html", 10), None);
        assert_eq!(Inline::of("image/webp", 5_242_880), Some(Inline::Image));
        assert_eq!(Inline::of("image/png", 5_242_881), None);
        assert_eq!(Inline::of("image/svg+xml", 10), None);

        let head = r#"{"filename":"a.txt""#.to_owned();
        assert_eq!(
            inline_body(head.clone(), Inline::Text, b"\xef\xbb\xbfhi \"x\"\xff").unwrap(),
            "{\"filename\":\"a.txt\",\"text\":\"hi \\\"x\\\"\u{fffd}\"}"
        );
        assert_eq!(
            inline_body(head, Inline::Image, b"hi").unwrap(),
            r#"{"filename":"a.txt","image":"aGk="}"#
        );
    }

    #[test]
    fn content_answers_keep_the_schemas_order() {
        let view = FileView {
            id: "attachment_1".to_owned(),
            filename: "a.txt".to_owned(),
            content_type: "text/plain".to_owned(),
            size: 2,
            disposition: "attachment".to_owned(),
            content_id: None,
            created_at: "2026-12-19 10:00:00+00".to_owned(),
        };
        assert_eq!(
            content_body(&view, b"hi").unwrap(),
            r#"{"id":"attachment_1","filename":"a.txt","contentType":"text/plain","size":2,"disposition":"attachment","contentId":null,"createdAt":"2026-12-19 10:00:00+00","content":"aGk="}"#
        );
        let replayed: FileView =
            serde_json::from_value(serde_json::to_value(&view).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_string(&replayed).unwrap(),
            serde_json::to_string(&view).unwrap()
        );
    }

    #[test]
    fn only_a_claim_without_a_result_reads_as_crashed() {
        let unknown = |message: &str| {
            Failure::new(StatusCode::CONFLICT, "IDEMPOTENCY_OUTCOME_UNKNOWN", message)
        };
        assert!(crashed(&unknown("No result was recorded for this key.")));
        assert!(!crashed(&unknown("The first request may have committed.")));
        assert!(!crashed(&idempotency_in_progress()));
        assert_eq!(idempotency_in_progress().retry_after, Some("1"));
    }
}
