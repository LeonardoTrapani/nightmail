//! Milestone R7 `w3`: the visual preview-image reads (both `reads_slot_eligible() == false`).
//!
//! - `renderCampaignPreviewImage` (`GET /v1/campaigns/{id}/preview-image`, `api/src/campaigns/routes.ts:153`)
//! - `renderCampaignTemplatePreviewImage` (`GET /v1/templates/{id}/preview-image`, `api/src/sending/templates.ts:118`)
//!
//! Each starts with one `read_statement_gated!`: the key, its charge, what decides whether the request is this
//! server's and everything the answer reads (the draft, its footer and its files' rows) come from one snapshot. What
//! follows holds no transaction: the workspace's render budget, the block rendering of `previews_r6b`, the inline
//! images read from storage, the offline renderer (`cdp.rs`), the stored JSON and its five-minute link
//! (`api/src/sending/preview-images.ts renderPreview`, `previewLink`), which TypeScript's
//! `GET /v1/preview-images/:token` serves.
//!
//! TypeScript's to answer, before the key is charged: content `previews_r6b` hands back (its `content_refused!`,
//! `draft_refused!` and footer conditions), HTML referencing an external resource URL (`external_resource_refused!`,
//! anything other than `cid:`, `data:` or `#`, since TypeScript's isolated renderer loads remote HTTPS images while
//! `cdp.rs` blocks all network requests), a draft whose `attachments` is not a list of IDs, and a campaign whose
//! files `mime.ts attachmentRows` would refuse (one listed twice, one this key does not reach, two sharing a content
//! ID, more than an email carries), whose refusal names every problem.

use std::collections::HashSet;
use std::time::Duration;

use axum::http::header::LOCATION;
use axum::http::{HeaderValue, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use tokio_postgres::types::{Json, ToSql, Type};

use crate::auth;
use crate::cdp::{CdpError, RenderPermit, Renderer};
use crate::clock;
use crate::config::{BrowserCdpUrl, Owned, S3Config};
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::outbound::{self, OutboundError};
use crate::reads::previews_r6b::{self, campaign_footer, content_refused, draft_refused};
use crate::reads::webhook_crypto::WebhookKeys;
use crate::reads::{SharedState, base64url_encode, not_found, run_gated};
use crate::respond::{AUDIENCE_WRITE, Failure};
use crate::writes::{charge_budget, js_trim, new_id};

const MIB: u128 = 1024 * 1024;
/// api/src/core/http.ts chargeRenderBudget: image previews and imports a workspace makes in a minute.
const RENDER_LIMIT: i32 = 30;
/// preview-images.ts PREVIEW_INLINE_LIMIT: one preview's page as TypeScript counts it held.
const PREVIEW_INLINE_LIMIT: u128 = 8 * MIB;
/// preview-images.ts LINK_SECONDS.
const LINK_SECONDS: i64 = 300;
/// templates.ts MAX_ASSET_BYTES: a template's assets together.
const MAX_ASSET_BYTES: i64 = 8 * 1024 * 1024;
/// adapters/storage.ts MAX_OBJECT_BYTES: the largest object `Storage.get` reads.
const MAX_OBJECT_BYTES: usize = 25 * 1024 * 1024;
/// adapters/storage.ts: the S3 client's request timeout.
const S3_GET_TIMEOUT: Duration = Duration::from_secs(15);
const S3_PUT_TIMEOUT: Duration = Duration::from_secs(30);

/// Every static SQL statement owned by `reads::preview_images_r7` (prefix `read_r7_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![&TEMPLATE_PREVIEW_IMAGE, &CAMPAIGN_PREVIEW_IMAGE]
}

// ---------- statements ----------

/// `$files` (a jsonb expression) where it is an array, else an empty one: `jsonb_array_elements` raises on any other.
macro_rules! file_list {
    ($files:literal) => {
        concat!(
            "(CASE WHEN jsonb_typeof(",
            $files,
            ") = 'array' THEN ",
            $files,
            " ELSE '[]'::jsonb END)"
        )
    };
}

/// Whether the draft's `attachments` in `$files` is anything but a list of strings, which is all a saved draft
/// holds and all `assetRows` and `attachmentRows` read as IDs.
macro_rules! files_refused {
    ($files:literal) => {
        concat!(
            "(coalesce(jsonb_typeof(",
            $files,
            "), 'null') <> 'array' OR EXISTS (SELECT 1 FROM jsonb_array_elements(",
            file_list!($files),
            ") e(v) WHERE jsonb_typeof(e.v) <> 'string'))"
        )
    };
}

/// Whether `api/src/sending/mime.ts attachmentRows` refuses the campaign's files in `$files` for this key: an ID
/// listed twice (DUPLICATE_ATTACHMENT), a file that is not this workspace's or not this key's to use
/// (ATTACHMENT_NOT_FOUND, schemas.ts scopedAttachment), two files sharing a content ID (DUPLICATE_CONTENT_ID), or
/// more than 25 MiB together (ATTACHMENT_LIMIT_EXCEEDED).
macro_rules! campaign_files_refused {
    ($files:literal) => {
        concat!(
            "((SELECT count(*) <> count(DISTINCT i.id) FROM jsonb_array_elements_text(",
            file_list!($files),
            ") i(id))\n          OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(",
            file_list!($files),
            ") i(id) WHERE NOT EXISTS (SELECT 1 FROM sending_attachments a WHERE a.workspace_id = credential.workspace_id AND a.id = i.id AND ",
            scoped_attachment!("a"),
            "))\n          OR (SELECT coalesce(sum(a.size), 0) > 26214400\n              OR count(*) FILTER (WHERE coalesce(a.content_id, '') <> '') <> count(DISTINCT a.content_id) FILTER (WHERE coalesce(a.content_id, '') <> '')\n            FROM sending_attachments a WHERE a.workspace_id = credential.workspace_id AND a.id IN (SELECT jsonb_array_elements_text(",
            file_list!($files),
            ")) AND ",
            scoped_attachment!("a"),
            "))"
        )
    };
}

/// Whether the block HTML in `$html` references an external resource URL (anything other than `cid:`, `data:`
/// or an inline fragment `#`). Drafts that match pass through to TypeScript uncharged so the offline renderer
/// never produces broken images where Browser Run loads remote HTTPS images.
///
/// Matches:
/// - a `src` attribute (preceded by HTML5 attribute-start whitespace or `/"'`, so query parameters such as
///   `?src=1` do not match) whose value does not start with `cid:`, `data:` or `#`;
/// - any `srcset` or `background` attribute;
/// - any `url(` (written `\u0028` so literal parentheses stay balanced in the SQL string) whose target does
///   not start with `cid:`, `data:` or `#`.
///
/// ASCII case is written explicitly instead of `~*` because `~*` folds by the database's locale.
macro_rules! external_resource_refused {
    ($html:literal) => {
        concat!(
            "(",
            $html,
            r#" ~ '[ \t\n\r\f"''/][sS][rR][cC][ \t\n\r\f]*=[ \t\n\r\f]*(?:"[ \t\n\r\f]*(?![ \t\n\r\f]|cid:|data:|#)|''[ \t\n\r\f]*(?![ \t\n\r\f]|cid:|data:|#)|(?![ \t\n\r\f"'']|cid:|data:|#))' OR "#,
            $html,
            r#" ~ '[ \t\n\r\f"''/](?:[sS][rR][cC][sS][eE][tT]|[bB][aA][cC][kK][gG][rR][oO][uU][nN][dD])[ \t\n\r\f]*=' OR "#,
            $html,
            r#" ~ '(?:^|[^A-Za-z0-9_-])[uU][rR][lL]\u0028[ \t\n\r\f]*(?:"[ \t\n\r\f]*(?![ \t\n\r\f]|cid:|data:|#)|''[ \t\n\r\f]*(?![ \t\n\r\f]|cid:|data:|#)|(?![ \t\n\r\f"'']|cid:|data:|#))')"#,
        )
    };
}

/// $4 the template's ID, $5 whether its published revision is the one rendered.
const TEMPLATE_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL);

/// renderCampaignTemplatePreviewImage: `findTemplate`'s row with the revision asked for, its `attachments` and the
/// workspace's assets among them, in the order the draft lists them (templates.ts assetRows).
///
/// TypeScript's to answer, uncharged: a revision that is not an object, content `content_refused!` names, and
/// `attachments` that is not a list of strings. No template of that ID for this workspace passes (404), as does one
/// with no published revision (404).
static TEMPLATE_PREVIEW_IMAGE: Statement = read_statement_gated!(
    "read_r7_template_preview_image",
    TEMPLATE_PARAMS,
    concat!(
        r#"NOT EXISTS (
    SELECT 1 FROM campaign_templates t
    CROSS JOIN LATERAL (SELECT CASE WHEN $5::bool THEN t.published ELSE t.draft END AS doc) d
    CROSS JOIN LATERAL (SELECT d.doc->>'html' AS html, d.doc->'attachments' AS files) b
    WHERE t.workspace_id = credential.workspace_id AND t.id = $4::text
      AND d.doc IS NOT NULL AND jsonb_typeof(d.doc) <> 'null'
      AND (jsonb_typeof(d.doc) <> 'object'
        OR "#,
        draft_refused!("d.doc"),
        "\n        OR ",
        files_refused!("b.files"),
        "\n        OR (b.html IS NOT NULL AND (",
        content_refused!("b.html"),
        " OR ",
        external_resource_refused!("b.html"),
        ")))\n  )"
    ),
    r#"SELECT t.id AS template_id, (d.doc IS NULL OR jsonb_typeof(d.doc) = 'null') AS missing,
  d.doc->>'html' AS html, d.doc->>'subject' AS subject,
  (CASE WHEN $5::bool THEN t.published_revision ELSE t.revision END)::int8 AS revision,
  l.files AS asset_ids,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('contentType', ta.content_type, 'size', ta.size, 'disposition', ta.disposition,
      'contentId', ta.content_id, 'storageKey', ta.storage_key, 'checksum', ta.checksum) ORDER BY i.ord), '[]'::jsonb)
    FROM jsonb_array_elements_text(l.files) WITH ORDINALITY i(id, ord)
    JOIN template_assets ta ON ta.workspace_id = credential.workspace_id AND ta.id = i.id) AS assets
FROM campaign_templates t
CROSS JOIN LATERAL (SELECT CASE WHEN $5::bool THEN t.published ELSE t.draft END AS doc) d
CROSS JOIN LATERAL (SELECT "#,
    file_list!("d.doc->'attachments'"),
    " AS files) l\nWHERE ",
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'send')\n  AND t.workspace_id = credential.workspace_id AND t.id = $4::text\nLIMIT 1"
);

/// $4 the campaign's ID, $5 MULTI_TENANT, $6 whether NIGHTMAIL_LINK_HOST is set.
const CAMPAIGN_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL, Type::BOOL);

/// renderCampaignPreviewImage: `campaignWithFooter`'s row and footer, and the inline files with a content ID among
/// the draft's `attachments` that this key reaches, in the order `attachmentRows` reads them.
///
/// TypeScript's to answer, uncharged: all that `previews_r6b`'s previewCampaign hands back (a draft whose `html`,
/// `subject`, `unsubscribePageUrl` or `requiredNotice` it would not read as their types, content `content_refused!`
/// names, a campaign with no link origin of its own where NIGHTMAIL_LINK_HOST is set, an unsubscribe page
/// `new URL` would rewrite, a footer past any a workspace saves), `attachments` that is not a list of strings, and
/// files `campaign_files_refused!` names. No campaign of that ID for this key passes, and answers 404.
static CAMPAIGN_PREVIEW_IMAGE: Statement = read_statement_gated!(
    "read_r7_campaign_preview_image",
    CAMPAIGN_PARAMS,
    concat!(
        "NOT EXISTS (\n    SELECT 1 FROM ",
        campaign_footer!(),
        r#"
    CROSS JOIN LATERAL (SELECT c.draft->>'html' AS html, c.draft->>'unsubscribePageUrl' AS page, c.draft->'attachments' AS files) b
    WHERE "#,
        campaign_where!("c"),
        r#" AND c.id = $4::text
      AND (jsonb_typeof(c.draft) <> 'object'
        OR "#,
        draft_refused!("c.draft"),
        r#"
        OR coalesce(jsonb_typeof(c.draft->'unsubscribePageUrl'), 'null') NOT IN ('string', 'null')
        OR coalesce(jsonb_typeof(c.draft->'requiredNotice'), 'null') NOT IN ('boolean', 'null')
        OR coalesce(octet_length(x.postal_address), 0) > 8192
        OR coalesce(octet_length(x.found_link), 0) > 2048
        OR ($6::bool AND x.found_link IS NULL AND NOT f.notice)
        OR (NOT f.notice AND coalesce(b.page, '') <> '' AND (octet_length(b.page) > 2048
          OR b.page !~ '^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)*[.][a-z][a-z0-9-]*[a-z0-9](/[A-Za-z0-9/_~!$&()*+,;=:@%.-]*)?$'
          OR b.page ~ '/[.]' OR b.page ~* '%2e' OR b.page ~ '(//|[.])xn--'))
        OR "#,
        files_refused!("b.files"),
        "\n        OR ",
        campaign_files_refused!("b.files"),
        "\n        OR (b.html IS NOT NULL AND (",
        content_refused!("b.html"),
        " OR ",
        external_resource_refused!("b.html"),
        ")))\n  )"
    ),
    r#"SELECT c.id AS campaign_id, c.draft->>'html' AS html, c.draft->>'subject' AS subject,
  c.draft->>'unsubscribePageUrl' AS page, f.notice AS required_notice, x.postal_address, x.found_link,
  (SELECT coalesce(jsonb_agg(jsonb_build_object('contentType', a.content_type, 'size', a.size, 'disposition', a.disposition,
      'contentId', a.content_id, 'storageKey', a.storage_key, 'checksum', a.checksum) ORDER BY a.id), '[]'::jsonb)
    FROM sending_attachments a
    WHERE a.workspace_id = credential.workspace_id
      AND a.id IN (SELECT jsonb_array_elements_text("#,
    file_list!("c.draft->'attachments'"),
    "))\n      AND a.disposition = 'inline' AND coalesce(a.content_id, '') <> ''\n      AND ",
    scoped_attachment!("a"),
    ") AS assets\nFROM ",
    campaign_footer!(),
    "\nWHERE ",
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'send')\n  AND ",
    campaign_where!("c"),
    " AND c.id = $4::text\nLIMIT 1"
);

// ---------- refusals ----------

/// Which route answers: its refusals name a campaign or a template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Campaign,
    Template,
}

impl Kind {
    /// An inline image whose object is gone, or is not the bytes its row recorded.
    fn asset_unavailable(self) -> Failure {
        let (code, message) = match self {
            Self::Campaign => (
                "ATTACHMENT_STORAGE_UNAVAILABLE",
                "An inline campaign image is missing or changed.",
            ),
            Self::Template => (
                "TEMPLATE_ASSET_STORAGE_UNAVAILABLE",
                "An inline template image is missing or changed.",
            ),
        };
        retryable(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            code,
            message,
        ))
    }

    /// Any failure of the renderer that is not its own refusal.
    fn rendering_failed(self) -> Failure {
        let message = match self {
            Self::Campaign => "The visual campaign preview could not be rendered. Try again.",
            Self::Template => "The visual template preview could not be rendered. Try again.",
        };
        retryable(Failure::known(
            StatusCode::SERVICE_UNAVAILABLE,
            "PREVIEW_RENDERING_FAILED",
            message,
        ))
    }
}

/// `retryable: true` without a Retry-After: app.ts onError adds that header only to a failure with its own time.
fn retryable(mut failure: Failure) -> Failure {
    failure.retryable = true;
    failure
}

/// Nothing to render is the caller's to fix, answered before the render budget is charged.
fn incomplete(code: &'static str, message: &'static str) -> Failure {
    let mut failure = Failure::known(StatusCode::UNPROCESSABLE_ENTITY, code, message);
    failure.field = Some("html");
    failure
}

/// api/src/core/http.ts chargeRenderBudget.
fn render_rate_limited() -> Failure {
    Failure::known(
        StatusCode::TOO_MANY_REQUESTS,
        "RENDER_RATE_LIMITED",
        format!(
            "This workspace allows {RENDER_LIMIT} image previews and imports per minute. Retry after the window resets."
        ),
    )
    .retry_seconds(60)
}

/// preview-images.ts busy: the renderer has no free slot. TypeScript also names the time in `error.resetAt`.
fn preview_busy() -> Failure {
    Failure::known(
        StatusCode::TOO_MANY_REQUESTS,
        "PREVIEW_BUSY",
        "This server is rendering other previews. Retry in a few seconds.",
    )
    .retry_seconds(5)
}

/// preview-images.ts renderPreview for a page past PREVIEW_INLINE_LIMIT. `(page / MiB).toFixed(1)` rounds a half
/// up, where `{:.1}` rounds it to even: the tenths are counted in whole numbers.
fn preview_too_large(page: u128) -> Failure {
    let tenths = (page.saturating_mul(20).saturating_add(MIB)) / (2 * MIB);
    let (whole, tenth) = (tenths / 10, tenths % 10);
    let limit = PREVIEW_INLINE_LIMIT / MIB;
    Failure::known(
        StatusCode::PAYLOAD_TOO_LARGE,
        "PREVIEW_TOO_LARGE",
        format!(
            "Previewing these inline images needs {whole}.{tenth} MiB; the limit is {limit} MiB. Use smaller images or reference each one once."
        ),
    )
}

/// adapters/storage.ts s3Storage.get for an object past the largest one it reads.
fn stored_too_large() -> Failure {
    Failure::known(
        StatusCode::PAYLOAD_TOO_LARGE,
        "ATTACHMENT_TOO_LARGE",
        "Stored attachment exceeds the supported size limit.",
    )
}

// ---------- what the statement read ----------

/// A `sending_attachments` or `template_assets` row as its statement builds it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asset {
    content_type: String,
    size: i64,
    disposition: String,
    content_id: Option<String>,
    storage_key: String,
    checksum: String,
}

impl Asset {
    /// `item.disposition === 'inline' && item.contentId`.
    fn inline(&self) -> bool {
        self.disposition == "inline" && self.content_id.as_deref().is_some_and(|id| !id.is_empty())
    }
}

/// The draft a key was accepted and charged for, with all the render reads.
struct Pending {
    workspace_id: String,
    /// The draft's block HTML, which is not blank.
    html: String,
    subject: String,
    source: Source,
}

enum Source {
    Template {
        /// The draft's `attachments`.
        ids: Vec<String>,
        /// The workspace's assets among them, in their order.
        assets: Vec<Asset>,
        revision: Option<i64>,
        published: bool,
    },
    Campaign {
        page: Option<String>,
        postal_address: Option<String>,
        required_notice: bool,
        found_link: Option<String>,
        /// The draft's inline files that have a content ID.
        inline: Vec<Asset>,
    },
}

/// What a render needs of this installation. `Target::supported_by` asks for each: without one nothing is read,
/// and nothing charged.
struct Setup<'a> {
    cdp: &'a BrowserCdpUrl,
    s3: &'a S3Config,
    public_url: &'a str,
    keys: &'a WebhookKeys,
}

impl<'a> Setup<'a> {
    fn of(settings: &'a Owned) -> Option<Self> {
        Some(Self {
            cdp: settings.browser_cdp_url.as_ref()?,
            s3: settings.s3.as_ref()?,
            public_url: settings.public_url.as_deref()?,
            keys: settings
                .webhook_keys
                .as_ref()
                .filter(|keys| keys.has_preview_image())?,
        })
    }
}

// ---------- GET /v1/campaigns/{id}/preview-image ----------

/// `GET /v1/campaigns/{id}/preview-image` (`api/src/campaigns/routes.ts:153`).
pub(crate) async fn render_campaign_preview_image(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    id: &str,
) -> Read {
    let Some(setup) = Setup::of(settings) else {
        return Read::Unowned;
    };
    let link_host = settings.link_host.is_some();
    let extra: [&(dyn ToSql + Sync); 3] = [&id, &settings.multi_tenant, &link_host];
    let statement = &CAMPAIGN_PREVIEW_IMAGE;
    let mut pending = None;
    let read = run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_send(key, &AUDIENCE_WRITE)?;
        if column::<Option<String>>(row, "campaign_id")?.is_none() {
            return Err(not_found("Campaign"));
        }
        // `!row.draft.html?.trim()`.
        let html = column::<Option<String>>(row, "html")?
            .filter(|html| !previews_r6b::is_blank_html(html));
        let Some(html) = html else {
            return Err(incomplete(
                "CAMPAIGN_INCOMPLETE",
                "This campaign has no content to render yet. Add content to its draft, then preview it.",
            ));
        };
        let Json(inline) =
            column::<Option<Json<Vec<Asset>>>>(row, "assets")?.ok_or_else(Failure::internal)?;
        pending = Some(Pending {
            workspace_id: key.workspace_id.clone(),
            html,
            subject: column::<Option<String>>(row, "subject")?.unwrap_or_default(),
            source: Source::Campaign {
                page: column(row, "page")?,
                postal_address: column(row, "postal_address")?,
                required_notice: column::<Option<bool>>(row, "required_notice")?.unwrap_or(false),
                found_link: column(row, "found_link")?,
                inline,
            },
        });
        Ok(String::new())
    })
    .await;
    answer(read, db, shared, &setup, pending).await
}

// ---------- GET /v1/templates/{id}/preview-image ----------

/// `GET /v1/templates/{id}/preview-image` (`api/src/sending/templates.ts:118`).
pub(crate) async fn render_campaign_template_preview_image(
    db: &Database,
    settings: &Owned,
    shared: &SharedState,
    key_hash: &str,
    id: &str,
    published: bool,
) -> Read {
    let Some(setup) = Setup::of(settings) else {
        return Read::Unowned;
    };
    let extra: [&(dyn ToSql + Sync); 2] = [&id, &published];
    let statement = &TEMPLATE_PREVIEW_IMAGE;
    let mut pending = None;
    let read = run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_send(key, &AUDIENCE_WRITE)?;
        if column::<Option<String>>(row, "template_id")?.is_none() {
            return Err(not_found("Template"));
        }
        if column::<Option<bool>>(row, "missing")?.ok_or_else(Failure::internal)? {
            return Err(Failure::new(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "This template has no published revision.",
            ));
        }
        // `!draft.html?.trim()`.
        let html = column::<Option<String>>(row, "html")?
            .filter(|html| !previews_r6b::is_blank_html(html));
        let Some(html) = html else {
            return Err(incomplete(
                "TEMPLATE_INCOMPLETE",
                if published {
                    "This template’s published revision has no content to render. Add content to its draft and publish it, then preview it."
                } else {
                    "This template has no content to render yet. Add content to its draft, then preview it."
                },
            ));
        };
        let Json(ids) =
            column::<Option<Json<Vec<String>>>>(row, "asset_ids")?.ok_or_else(Failure::internal)?;
        let Json(assets) =
            column::<Option<Json<Vec<Asset>>>>(row, "assets")?.ok_or_else(Failure::internal)?;
        pending = Some(Pending {
            workspace_id: key.workspace_id.clone(),
            html,
            subject: column::<Option<String>>(row, "subject")?.unwrap_or_default(),
            source: Source::Template {
                ids,
                assets,
                revision: column(row, "revision")?,
                published,
            },
        });
        Ok(String::new())
    })
    .await;
    answer(read, db, shared, &setup, pending).await
}

// ---------- the render ----------

/// PreviewImageLink, as `c.json({ ...link, mimeType: 'image/png' }, 303)` writes it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Link {
    url: String,
    expires_at: String,
    mime_type: &'static str,
}

/// Replaces an accepted read's placeholder answer with the render's: 303 to the stored preview, its link as the
/// Location and in the body.
async fn answer(
    read: Read,
    db: &Database,
    shared: &SharedState,
    setup: &Setup<'_>,
    pending: Option<Pending>,
) -> Read {
    let Read::Answered(mut outcome) = read else {
        return Read::Unowned;
    };
    if outcome.result.is_ok() {
        let rendered = match pending {
            Some(pending) => render(db, shared, setup, pending).await,
            None => Err(Failure::internal()),
        };
        let answered = rendered.and_then(|link| {
            let location = HeaderValue::from_str(&link.url).map_err(|_| Failure::internal())?;
            let body = serde_json::to_string(&link).map_err(|_| Failure::internal())?;
            Ok((location, body))
        });
        match answered {
            Ok((location, body)) => {
                outcome.status = Some((StatusCode::SEE_OTHER, None));
                outcome.headers.push((LOCATION, location));
                outcome.result = Ok(body);
            }
            Err(failure) => outcome.result = Err(failure),
        }
    }
    Read::Answered(outcome)
}

/// What the stored JSON says beside the image.
#[derive(Clone, Copy, Debug)]
enum Fields {
    Campaign,
    Template {
        revision: Option<i64>,
        published: bool,
    },
}

/// The handlers from `chargeRenderBudget` on, in their order. No transaction is open here.
async fn render(
    db: &Database,
    shared: &SharedState,
    setup: &Setup<'_>,
    pending: Pending,
) -> Result<Link, Failure> {
    let Pending {
        workspace_id,
        html,
        subject,
        source,
    } = pending;
    if !charge_budget(db, &workspace_id, "render:images", RENDER_LIMIT).await? {
        return Err(render_rate_limited());
    }
    let (kind, fields, page, inline) = match source {
        Source::Template {
            ids,
            assets,
            revision,
            published,
        } => {
            // assertContent, then assetRows, then renderBlockHtml: the content's refusal comes first.
            let (page, _text) =
                previews_r6b::render_block_html(&html, &subject, "TEMPLATE_CONTENT_INVALID")?;
            let inline = template_inline(&ids, assets)?;
            let fields = Fields::Template {
                revision,
                published,
            };
            (Kind::Template, fields, page, inline)
        }
        Source::Campaign {
            page,
            postal_address,
            required_notice,
            found_link,
            inline,
        } => {
            // views.ts previewParts: the link origin the campaign has, else this installation's own.
            let origin = found_link
                .as_deref()
                .filter(|origin| !required_notice && !origin.is_empty())
                .unwrap_or(setup.public_url);
            let page = previews_r6b::render_campaign_html(
                &html,
                &subject,
                page.as_deref(),
                postal_address.as_deref(),
                required_notice,
                origin,
            )?;
            (Kind::Campaign, Fields::Campaign, page, inline)
        }
    };
    drop(html);
    // Match preview-images.ts renderPreview: enforce the 8 MiB page plan first (413), then acquire the
    // render slot (429 PREVIEW_BUSY) before the first S3 read and hold it until the S3 PUT completes.
    let (refs, planned, permit) = prepare_embed(shared.cdp(), &page, &inline)?;
    let page = embed(setup.s3, page, &refs, &inline, &planned, kind).await?;
    let rendered = shared
        .cdp()
        .render_email_table(&permit, setup.cdp, &page)
        .await;
    // The page is gone before the stored JSON is built.
    drop(page);
    let png = match rendered {
        Ok(png) => png,
        Err(CdpError::Busy) => return Err(preview_busy()),
        Err(_) => return Err(kind.rendering_failed()),
    };
    let object = stored_json(&png, fields);
    drop(png);
    let key = format!("previews/{workspace_id}/{}.json", new_id("preview"));
    // `runtime.storage.put` is not the renderer: its failure is an error TypeScript does not name.
    outbound::s3_put(setup.s3, &key, object, "application/json", S3_PUT_TIMEOUT)
        .await
        .map_err(|_| Failure::internal())?;
    drop(permit);
    preview_link(
        setup.public_url,
        setup.keys,
        &workspace_id,
        &key,
        clock::unix_ms(),
    )
}

/// templates.ts assetRows over the draft's `attachments`, then the handler's filter: the inline assets that have a
/// content ID, in the draft's order.
fn template_inline(ids: &[String], assets: Vec<Asset>) -> Result<Vec<Asset>, Failure> {
    let mut seen = HashSet::with_capacity(ids.len());
    if !ids.iter().all(|id| seen.insert(id.as_str())) {
        return Err(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "DUPLICATE_TEMPLATE_ASSET",
            "Template asset IDs must be unique.",
        ));
    }
    if assets.len() != ids.len() {
        return Err(Failure::known(
            StatusCode::UNPROCESSABLE_ENTITY,
            "TEMPLATE_ASSET_NOT_FOUND",
            "A template asset was not found.",
        ));
    }
    let total = assets
        .iter()
        .fold(0_i64, |sum, asset| sum.saturating_add(asset.size));
    if total > MAX_ASSET_BYTES {
        return Err(Failure::known(
            StatusCode::PAYLOAD_TOO_LARGE,
            "TEMPLATE_ASSETS_TOO_LARGE",
            "Template assets may total at most 8 MiB.",
        ));
    }
    Ok(assets.into_iter().filter(Asset::inline).collect())
}

// ---------- inline images ----------

/// preview-images.ts dataUriType: the image's bare type/subtype, without the parameters stored with it. Anything
/// else is octet-stream.
fn data_uri_type(content_type: &str) -> String {
    let bare = js_trim(content_type.split(';').next().unwrap_or_default()).to_lowercase();
    let token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$&^_.+-".contains(&byte)
            })
    };
    match bare.split_once('/') {
        Some((kind, subtype)) if token(kind) && token(subtype) => bare,
        _ => "application/octet-stream".to_owned(),
    }
}

/// One `cid:<contentId>` the page may name, and the first item that has that content ID.
#[derive(Debug)]
struct Reference {
    token: String,
    item: usize,
    /// The start of its data URI: `data:<type>;base64,`.
    prefix: String,
}

/// preview-images.ts byReference, longest reference first: `cid:logo` never replaces the start of `cid:logo2`.
fn references(items: &[Asset]) -> Vec<Reference> {
    let mut all: Vec<Reference> = Vec::new();
    for (item, asset) in items.iter().enumerate() {
        let Some(content_id) = asset.content_id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        let token = format!("cid:{content_id}");
        if all.iter().all(|known| known.token != token) {
            let prefix = format!("data:{};base64,", data_uri_type(&asset.content_type));
            all.push(Reference {
                token,
                item,
                prefix,
            });
        }
    }
    all.sort_by_key(|reference| std::cmp::Reverse(reference.token.len()));
    all
}

/// The page's matches of the references' pattern, left to right and never overlapping: `found(reference, start,
/// end)` for each. Every reference starts `cid:`, and no `cid:` starts inside another.
fn scan(html: &str, references: &[Reference], mut found: impl FnMut(usize, usize, usize)) {
    const MARK: &str = "cid:";
    if references.is_empty() {
        return;
    }
    let bytes = html.as_bytes();
    let mut at = 0;
    while let Some(offset) = html.get(at..).and_then(|rest| rest.find(MARK)) {
        let start = at + offset;
        let rest = bytes.get(start..).unwrap_or_default();
        let matched = references
            .iter()
            .enumerate()
            .find(|(_, reference)| rest.starts_with(reference.token.as_bytes()));
        at = match matched {
            Some((index, reference)) => {
                let end = start + reference.token.len();
                found(index, start, end);
                end
            }
            None => start + MARK.len(),
        };
    }
}

/// Which references the page names, in the order it first names them, and how often.
#[derive(Debug)]
struct Plan {
    order: Vec<usize>,
    counts: Vec<usize>,
}

fn wide(count: usize) -> u128 {
    u128::try_from(count).unwrap_or(u128::MAX)
}

/// preview-images.ts renderPreview before any image is read: the references counted, and the page refused when
/// TypeScript would count more than PREVIEW_INLINE_LIMIT held for it (the largest raw image, then three copies of
/// the page with its data URIs, two bytes a character when any is beyond Latin-1).
fn plan(html: &str, references: &[Reference], items: &[Asset]) -> Result<Plan, Failure> {
    let mut counts = vec![0_usize; references.len()];
    let mut order = Vec::new();
    scan(html, references, |index, _, _| {
        if let Some(count) = counts.get_mut(index) {
            if *count == 0 {
                order.push(index);
            }
            *count += 1;
        }
    });
    let (mut encoded, mut largest) = (0_u128, 0_u128);
    for &index in &order {
        let reference = references.get(index).ok_or_else(Failure::internal)?;
        let item = items.get(reference.item).ok_or_else(Failure::internal)?;
        let size = u128::try_from(item.size).map_err(|_| Failure::internal())?;
        let count = wide(counts.get(index).copied().unwrap_or(0));
        let uri = wide(reference.prefix.len()).saturating_add(size.div_ceil(3).saturating_mul(4));
        encoded = encoded.saturating_add(count.saturating_mul(uri));
        largest = largest.max(size);
    }
    let width: u128 = if html.chars().any(|c| u32::from(c) > 0xff) {
        2
    } else {
        1
    };
    let units = wide(html.encode_utf16().count());
    let page = largest.saturating_add(units.saturating_add(encoded).saturating_mul(3 * width));
    if page > PREVIEW_INLINE_LIMIT {
        return Err(preview_too_large(page));
    }
    Ok(Plan { order, counts })
}

/// The row's object, whole and unchanged (its length and SHA-256).
async fn read_asset(s3: &S3Config, item: &Asset, kind: Kind) -> Result<Vec<u8>, Failure> {
    let object = match outbound::s3_get(
        s3,
        &item.storage_key,
        None,
        S3_GET_TIMEOUT,
        MAX_OBJECT_BYTES,
    )
    .await
    {
        Ok(object) => object,
        Err(OutboundError::ResponseTooLarge) => return Err(stored_too_large()),
        // Any other storage failure is an error TypeScript does not name.
        Err(_) => return Err(Failure::internal()),
    };
    let Some(object) = object else {
        return Err(kind.asset_unavailable());
    };
    if usize::try_from(item.size).ok() != Some(object.body.len())
        || outbound::sha256_hex(&object.body) != item.checksum
    {
        return Err(kind.asset_unavailable());
    }
    Ok(object.body)
}

/// Plans inline `cid:` substitution (413 `PREVIEW_TOO_LARGE` above `PREVIEW_INLINE_LIMIT`) and then
/// reserves one render slot (429 `PREVIEW_BUSY`) before any S3 object is fetched.
fn prepare_embed(
    renderer: &Renderer,
    page: &str,
    items: &[Asset],
) -> Result<(Vec<Reference>, Plan, RenderPermit), Failure> {
    let refs = references(items);
    let planned = plan(page, &refs, items)?;
    let permit = renderer.reserve().map_err(|_| preview_busy())?;
    Ok((refs, planned, permit))
}

/// The page with every `cid:` reference to an inline image replaced by that image's data URI: each image read once,
/// in the order the page first names it, and the page scanned once, so an embedded URI is never scanned again.
async fn embed(
    s3: &S3Config,
    page: String,
    references: &[Reference],
    items: &[Asset],
    plan: &Plan,
    kind: Kind,
) -> Result<String, Failure> {
    if plan.order.is_empty() {
        return Ok(page);
    }
    let mut uris: Vec<Option<String>> = references.iter().map(|_| None).collect();
    let mut capacity = page.len();
    for &index in &plan.order {
        let reference = references.get(index).ok_or_else(Failure::internal)?;
        let item = items.get(reference.item).ok_or_else(Failure::internal)?;
        let body = read_asset(s3, item, kind).await?;
        let mut uri = String::with_capacity(reference.prefix.len() + body.len().div_ceil(3) * 4);
        uri.push_str(&reference.prefix);
        STANDARD.encode_string(&body, &mut uri);
        drop(body);
        let count = plan.counts.get(index).copied().unwrap_or(0);
        capacity = capacity.saturating_add(count.saturating_mul(uri.len()));
        if let Some(slot) = uris.get_mut(index) {
            *slot = Some(uri);
        }
    }
    substitute(&page, references, &uris, capacity)
}

/// `html.replace(pattern, reference => uris.get(reference))`.
fn substitute(
    html: &str,
    references: &[Reference],
    uris: &[Option<String>],
    capacity: usize,
) -> Result<String, Failure> {
    let mut out = String::with_capacity(capacity);
    let mut last = 0;
    let mut sound = true;
    scan(html, references, |index, start, end| {
        match (
            html.get(last..start),
            uris.get(index).and_then(Option::as_deref),
        ) {
            (Some(text), Some(uri)) => {
                out.push_str(text);
                out.push_str(uri);
            }
            _ => sound = false,
        }
        last = end;
    });
    match html.get(last..) {
        Some(tail) if sound => {
            out.push_str(tail);
            Ok(out)
        }
        _ => Err(Failure::internal()),
    }
}

// ---------- the stored preview and its link ----------

/// `{ data, mimeType, ...fields }` as renderPreview writes it: the PNG's canonical base64 first.
fn stored_json(png: &[u8], fields: Fields) -> Vec<u8> {
    const HEAD: &str = r#"{"data":""#;
    let tail = match fields {
        Fields::Campaign => r#"","mimeType":"image/png"}"#.to_owned(),
        Fields::Template {
            revision,
            published,
        } => {
            let revision =
                revision.map_or_else(|| "null".to_owned(), |revision| revision.to_string());
            format!(r#"","mimeType":"image/png","revision":{revision},"published":{published}}}"#)
        }
    };
    let mut json = String::with_capacity(HEAD.len() + png.len().div_ceil(3) * 4 + tail.len());
    json.push_str(HEAD);
    STANDARD.encode_string(png, &mut json);
    json.push_str(&tail);
    json.into_bytes()
}

/// The link's claims, in the order `JSON.stringify({ w, k, e })` writes them.
#[derive(Serialize)]
struct Claims<'a> {
    w: &'a str,
    k: &'a str,
    e: i64,
}

/// preview-images.ts previewLink: a link to the stored preview that works without a credential for five minutes,
/// for that workspace's object only.
fn preview_link(
    public_url: &str,
    keys: &WebhookKeys,
    workspace_id: &str,
    key: &str,
    now_ms: i64,
) -> Result<Link, Failure> {
    let expires = now_ms.div_euclid(1000) + LINK_SECONDS;
    let claims = serde_json::to_string(&Claims {
        w: workspace_id,
        k: key,
        e: expires,
    })
    .map_err(|_| Failure::internal())?;
    let data = base64url_encode(claims.as_bytes());
    let tag = keys.preview_image_tag(&data)?;
    let origin = public_url.strip_suffix('/').unwrap_or(public_url);
    Ok(Link {
        url: format!("{origin}/v1/preview-images/{data}.{tag}"),
        expires_at: clock::iso(expires.saturating_mul(1000)).ok_or_else(Failure::internal)?,
        mime_type: "image/png",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::webhook_crypto::derive_preview_image_key;

    /// Whether `$n` stands in the SQL as a parameter of its own (`$1` is not found in `$10`).
    fn binds(sql: &str, n: usize) -> bool {
        let marker = format!("${n}");
        sql.match_indices(&marker).any(|(at, found)| {
            !sql[at + found.len()..]
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_digit())
        })
    }

    fn asset(content_id: Option<&str>, content_type: &str, size: i64) -> Asset {
        Asset {
            content_type: content_type.to_owned(),
            size,
            disposition: "inline".to_owned(),
            content_id: content_id.map(str::to_owned),
            storage_key: "attachments/ws_1/a".to_owned(),
            checksum: String::new(),
        }
    }

    #[test]
    fn statements_bind_every_parameter() {
        let all = statements();
        assert_eq!(all.len(), 2);
        for statement in all {
            assert!(statement.name.starts_with("read_r7_"), "{}", statement.name);
            for n in 1..=statement.params.len() {
                assert!(binds(statement.sql, n), "{} lacks ${n}", statement.name);
            }
            assert!(
                !binds(statement.sql, statement.params.len() + 1),
                "{} binds a parameter it does not declare",
                statement.name
            );
            // The gate and the answer both read the caller's workspace alone.
            assert!(
                statement.sql.contains("credential.workspace_id"),
                "{}",
                statement.name
            );
            // The answer is a sending key's.
            assert!(
                statement.sql.contains(
                    "credential.permissions ? 'manage' OR credential.permissions ? 'send'"
                ),
                "{}",
                statement.name
            );
            let (open, close) = statement
                .sql
                .chars()
                .fold((0, 0), |(open, close), c| match c {
                    '(' => (open + 1, close),
                    ')' => (open, close + 1),
                    _ => (open, close),
                });
            assert_eq!(open, close, "{}", statement.name);
        }
        assert_eq!(TEMPLATE_PREVIEW_IMAGE.params.len(), 5);
        assert_eq!(CAMPAIGN_PREVIEW_IMAGE.params.len(), 6);
    }

    #[test]
    fn statements_scope_files_and_never_expand_a_non_array() {
        let template = TEMPLATE_PREVIEW_IMAGE.sql;
        assert!(template.contains(
            "JOIN template_assets ta ON ta.workspace_id = credential.workspace_id AND ta.id = i.id"
        ));
        assert!(template.contains("t.workspace_id = credential.workspace_id AND t.id = $4::text"));
        let campaign = CAMPAIGN_PREVIEW_IMAGE.sql;
        assert_eq!(campaign.matches(campaign_where!("c")).count(), 2);
        // The gate's two readings of the files and the answer's one are each the key's own.
        assert_eq!(campaign.matches(scoped_attachment!("a")).count(), 3);
        assert_eq!(
            campaign
                .matches(
                    "FROM sending_attachments a WHERE a.workspace_id = credential.workspace_id"
                )
                .count(),
            2
        );
        assert!(campaign.contains(
            "FROM sending_attachments a\n    WHERE a.workspace_id = credential.workspace_id"
        ));
        for sql in [template, campaign] {
            // Every expansion of the draft's `attachments` is of an array.
            let expansions = sql.matches("jsonb_array_elements").count();
            let guarded = sql.matches("jsonb_array_elements((CASE WHEN").count()
                + sql.matches("jsonb_array_elements_text((CASE WHEN").count()
                + sql.matches("jsonb_array_elements_text(l.files)").count()
                // The key's own domains (campaign_where!, scoped_attachment!), which a key row holds as a list.
                + sql
                    .matches("jsonb_array_elements_text(credential.domains)")
                    .count();
            assert_eq!(expansions, guarded);
        }
        assert!(template.contains(
            "(SELECT (CASE WHEN jsonb_typeof(d.doc->'attachments') = 'array' THEN d.doc->'attachments' ELSE '[]'::jsonb END) AS files) l"
        ));
        for sql in [template, campaign] {
            assert!(sql.contains(external_resource_refused!("b.html")));
        }
    }

    #[test]
    fn prepare_embed_checks_size_before_reserving_slot() {
        let renderer = Renderer::new(2, Duration::from_secs(5));
        let p1 = renderer.reserve().unwrap();
        let p2 = renderer.reserve().unwrap();
        // Oversized page returns 413 PREVIEW_TOO_LARGE even while all render slots are full (matches TS).
        let huge = [asset(Some("logo"), "image/png", 6 * 1024 * 1024)];
        let too_large = prepare_embed(&renderer, "<img src=\"cid:logo\">", &huge).unwrap_err();
        assert_eq!(
            (too_large.status, too_large.code),
            (StatusCode::PAYLOAD_TOO_LARGE, "PREVIEW_TOO_LARGE")
        );
        // A fitting page returns 429 PREVIEW_BUSY before embed() can issue any S3 GET.
        let small = [asset(Some("logo"), "image/png", 64)];
        let busy = prepare_embed(&renderer, "<img src=\"cid:logo\">", &small).unwrap_err();
        assert_eq!(
            (busy.status, busy.code, busy.retryable, busy.retry_after),
            (
                StatusCode::TOO_MANY_REQUESTS,
                "PREVIEW_BUSY",
                true,
                Some("5")
            )
        );
        // Releasing one slot allows prepare_embed to acquire it and hold it until dropped.
        drop(p1);
        let (refs, planned, held) =
            prepare_embed(&renderer, "<img src=\"cid:logo\">", &small).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(planned.order, [0]);
        assert_eq!(renderer.reserve().unwrap_err(), CdpError::Busy);
        drop(held);
        drop(p2);
        assert!(renderer.reserve().is_ok());
    }

    #[test]
    fn data_uri_types_are_bare() {
        assert_eq!(data_uri_type("image/png"), "image/png");
        assert_eq!(data_uri_type(" IMAGE/PNG ; charset=x"), "image/png");
        assert_eq!(
            data_uri_type("image/png;x=\"><iframe src=https://example.org/></iframe><i y=\""),
            "image/png"
        );
        assert_eq!(data_uri_type("image/svg+xml"), "image/svg+xml");
        assert_eq!(data_uri_type("image/png; x=\"cid:part0\""), "image/png");
        assert_eq!(data_uri_type("image"), "application/octet-stream");
        assert_eq!(data_uri_type("image/"), "application/octet-stream");
        assert_eq!(data_uri_type("image/a/b"), "application/octet-stream");
        assert_eq!(data_uri_type("image/p ng"), "application/octet-stream");
        assert_eq!(data_uri_type("imagé/png"), "application/octet-stream");
        assert_eq!(data_uri_type(""), "application/octet-stream");
    }

    #[test]
    fn references_take_the_first_item_and_the_longest_first() {
        let items = [
            asset(Some("logo"), "image/png", 3),
            asset(None, "image/png", 3),
            asset(Some(""), "image/png", 3),
            asset(Some("logo2"), "image/gif; a=b", 3),
            asset(Some("logo"), "image/jpeg", 9),
        ];
        let all = references(&items);
        let seen: Vec<(&str, usize, &str)> = all
            .iter()
            .map(|r| (r.token.as_str(), r.item, r.prefix.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                ("cid:logo2", 3, "data:image/gif;base64,"),
                ("cid:logo", 0, "data:image/png;base64,"),
            ]
        );
    }

    #[test]
    fn pages_are_planned_and_substituted_in_one_pass() {
        let items = [
            asset(Some("logo"), "image/png", 3),
            asset(Some("logo2"), "image/png", 3),
            asset(Some("unused"), "image/png", 3),
        ];
        let all = references(&items);
        let html = "é cid:logo2 b cid:logo c cid:logox cid: cid:lo → end";
        let planned = plan(html, &all, &items).unwrap();
        // References are indexed longest first: unused, logo2, logo.
        assert_eq!(planned.order, [1, 2]);
        assert_eq!(planned.counts, [0, 1, 2]);
        let uris = [
            None,
            Some("data:image/png;base64,cid:logo".to_owned()),
            Some("L".to_owned()),
        ];
        let out = substitute(html, &all, &uris, 0).unwrap();
        assert_eq!(
            out,
            "é data:image/png;base64,cid:logo b L c Lx cid: cid:lo → end"
        );
        // A reference the plan did not read is never substituted as nothing.
        assert!(substitute(html, &all, &[None, None, None], 0).is_err());
        // No reference, no scan.
        assert_eq!(substitute(html, &[], &[], 0).unwrap(), html);
        assert!(plan(html, &[], &items).unwrap().order.is_empty());
    }

    #[test]
    fn the_page_is_counted_as_typescript_holds_it() {
        let html = "<img src=\"cid:logo\">";
        assert_eq!(html.len(), 20);
        // 6 MiB once: 6 MiB + 3 * (20 + 22 + 8 MiB) is 30.0 MiB.
        let items = [asset(Some("logo"), "image/png", 6 * 1024 * 1024)];
        let all = references(&items);
        let failure = plan(html, &all, &items).unwrap_err();
        assert_eq!(failure.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(failure.code, "PREVIEW_TOO_LARGE");
        assert!(!failure.retryable);
        assert_eq!(
            failure.message,
            "Previewing these inline images needs 30.0 MiB; the limit is 8 MiB. Use smaller images or reference each one once."
        );
        // 1 MiB once fits: 1 MiB + 3 * (20 + 22 + 1398104) is about 5 MiB.
        let items = [asset(Some("logo"), "image/png", 1024 * 1024)];
        assert!(plan(html, &references(&items), &items).is_ok());
        // The same page with a character beyond Latin-1 is two bytes a character: about 9 MiB.
        let beyond = "<img src=\"cid:logo\">→";
        assert!(plan(beyond, &references(&items), &items).is_err());
        // Latin-1 itself is not.
        let latin = "<img src=\"cid:logo\">é";
        assert!(plan(latin, &references(&items), &items).is_ok());
        // Thousands of references to a 64-byte image: each is 22 + 88 characters.
        let dot = [asset(Some("dot"), "image/png", 64)];
        let many = "<img src=\"cid:dot\">".repeat(30_000);
        assert!(plan(&many, &references(&dot), &dot).is_err());
        // An image the page never names is not counted.
        let hero = [asset(Some("hero"), "image/png", 7 * 1024 * 1024)];
        assert!(plan("<p>x</p>", &references(&hero), &hero).is_ok());
        // A size no row has is not read as zero.
        let odd = [asset(Some("logo"), "image/png", -1)];
        assert_eq!(
            plan(html, &references(&odd), &odd).unwrap_err().status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn a_half_tenth_rounds_up_as_to_fixed_does() {
        let page = 8 * MIB + MIB / 4;
        assert!(
            preview_too_large(page)
                .message
                .starts_with("Previewing these inline images needs 8.3 MiB;")
        );
        assert!(
            preview_too_large(8 * MIB + 1)
                .message
                .starts_with("Previewing these inline images needs 8.0 MiB;")
        );
    }

    #[test]
    fn template_assets_are_checked_as_asset_rows_checks_them() {
        let ids = |list: &[&str]| list.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        let failure = template_inline(&ids(&["a", "a"]), Vec::new()).unwrap_err();
        assert_eq!(
            (failure.status, failure.code, failure.message.as_str()),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "DUPLICATE_TEMPLATE_ASSET",
                "Template asset IDs must be unique."
            )
        );
        let failure =
            template_inline(&ids(&["a", "b"]), vec![asset(Some("x"), "image/png", 1)]).unwrap_err();
        assert_eq!(
            (failure.status, failure.code, failure.message.as_str()),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "TEMPLATE_ASSET_NOT_FOUND",
                "A template asset was not found."
            )
        );
        let big = vec![
            asset(Some("x"), "image/png", 5 * 1024 * 1024),
            asset(Some("y"), "image/png", 3 * 1024 * 1024 + 1),
        ];
        let failure = template_inline(&ids(&["a", "b"]), big).unwrap_err();
        assert_eq!(
            (failure.status, failure.code, failure.message.as_str()),
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "TEMPLATE_ASSETS_TOO_LARGE",
                "Template assets may total at most 8 MiB."
            )
        );
        let mut attached = asset(Some("file"), "application/pdf", 1);
        attached.disposition = "attachment".to_owned();
        let kept = template_inline(
            &ids(&["a", "b", "c", "d"]),
            vec![
                asset(Some("x"), "image/png", 1),
                attached,
                asset(None, "image/png", 1),
                asset(Some(""), "image/png", 1),
            ],
        )
        .unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].content_id.as_deref(), Some("x"));
        assert!(template_inline(&[], Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn rows_are_read_as_the_statements_build_them() {
        let rows: Vec<Asset> = serde_json::from_str(
            r#"[{"contentType":"image/png","size":64,"disposition":"inline","contentId":"dot","storageKey":"k","checksum":"c"},
                {"contentType":"application/pdf","size":1,"disposition":"attachment","contentId":null,"storageKey":"k2","checksum":"c2"}]"#,
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].inline());
        assert!(!rows[1].inline());
        assert_eq!(
            (
                rows[0].size,
                rows[0].storage_key.as_str(),
                rows[0].checksum.as_str()
            ),
            (64, "k", "c")
        );
    }

    #[test]
    fn stored_previews_are_the_json_typescript_serves() {
        assert_eq!(
            stored_json(&[1], Fields::Campaign),
            br#"{"data":"AQ==","mimeType":"image/png"}"#
        );
        assert_eq!(
            stored_json(
                b"png",
                Fields::Template {
                    revision: Some(4),
                    published: true
                }
            ),
            br#"{"data":"cG5n","mimeType":"image/png","revision":4,"published":true}"#
        );
        assert_eq!(
            stored_json(
                &[],
                Fields::Template {
                    revision: None,
                    published: false
                }
            ),
            br#"{"data":"","mimeType":"image/png","revision":null,"published":false}"#
        );
    }

    #[test]
    fn links_are_signed_as_preview_link_signs_them() {
        let keys = WebhookKeys::from_raw([7; 32], None)
            .unwrap()
            .with_preview_image(
                derive_preview_image_key(b"test-root-secret-0123456789abcdef").unwrap(),
            );
        let key = "previews/ws_1/preview_0123456789abcdef0123456789abcdef.json";
        // Math.floor(now / 1000) + 300 is 4102444800.
        let now_ms = (4_102_444_800 - 300) * 1000 + 999;
        let link = preview_link("https://mail.example/", &keys, "ws_1", key, now_ms).unwrap();
        assert_eq!(
            link.url,
            "https://mail.example/v1/preview-images/eyJ3Ijoid3NfMSIsImsiOiJwcmV2aWV3cy93c18xL3ByZXZpZXdfMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYuanNvbiIsImUiOjQxMDI0NDQ4MDB9.0xiDIE3fbBfVH10e9dyp5HT1fnAHQlRR2kMtQavZWr8"
        );
        assert_eq!(link.expires_at, "2100-01-01T00:00:00.000Z");
        assert_eq!(
            serde_json::to_string(&link).unwrap(),
            format!(
                r#"{{"url":"{}","expiresAt":"2100-01-01T00:00:00.000Z","mimeType":"image/png"}}"#,
                link.url
            )
        );
        assert!(HeaderValue::from_str(&link.url).is_ok());
        // Without the preview key nothing is signed.
        let bare = WebhookKeys::from_raw([7; 32], None).unwrap();
        assert!(preview_link("https://mail.example", &bare, "ws_1", key, now_ms).is_err());
    }

    #[test]
    fn stored_keys_are_the_ones_the_link_route_reads() {
        let key = format!("previews/{}/{}.json", "ws_1", new_id("preview"));
        let name = key
            .strip_prefix("previews/ws_1/preview_")
            .and_then(|rest| rest.strip_suffix(".json"))
            .unwrap();
        assert_eq!(name.len(), 32);
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn refusals_are_typescripts() {
        let limited = render_rate_limited();
        assert_eq!(
            (
                limited.status,
                limited.code,
                limited.retryable,
                limited.retry_after
            ),
            (
                StatusCode::TOO_MANY_REQUESTS,
                "RENDER_RATE_LIMITED",
                true,
                Some("60")
            )
        );
        assert_eq!(
            limited.message,
            "This workspace allows 30 image previews and imports per minute. Retry after the window resets."
        );
        let busy = preview_busy();
        assert_eq!(
            (busy.status, busy.code, busy.retryable, busy.retry_after),
            (
                StatusCode::TOO_MANY_REQUESTS,
                "PREVIEW_BUSY",
                true,
                Some("5")
            )
        );
        for (kind, code, message, failed) in [
            (
                Kind::Campaign,
                "ATTACHMENT_STORAGE_UNAVAILABLE",
                "An inline campaign image is missing or changed.",
                "The visual campaign preview could not be rendered. Try again.",
            ),
            (
                Kind::Template,
                "TEMPLATE_ASSET_STORAGE_UNAVAILABLE",
                "An inline template image is missing or changed.",
                "The visual template preview could not be rendered. Try again.",
            ),
        ] {
            let gone = kind.asset_unavailable();
            assert_eq!(
                (
                    gone.status,
                    gone.code,
                    gone.message.as_str(),
                    gone.retryable,
                    gone.retry_after
                ),
                (StatusCode::SERVICE_UNAVAILABLE, code, message, true, None)
            );
            let render = kind.rendering_failed();
            assert_eq!(
                (
                    render.status,
                    render.code,
                    render.message.as_str(),
                    render.retryable,
                    render.retry_after
                ),
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "PREVIEW_RENDERING_FAILED",
                    failed,
                    true,
                    None
                )
            );
        }
        let empty = incomplete("CAMPAIGN_INCOMPLETE", "x");
        assert_eq!(
            (empty.status, empty.field, empty.retryable),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("html"), false)
        );
    }
}
