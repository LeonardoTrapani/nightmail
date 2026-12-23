//! Milestone R6b `w1`: the block-HTML preview reads (all `reads_slot_eligible() == false`).
//!
//! - `previewCampaignTemplate` (`GET /v1/templates/{id}/preview`, `api/src/sending/templates.ts:117`)
//! - `previewCampaign` (`GET /v1/campaigns/{id}/preview`, `api/src/campaigns/routes.ts:123`)
//!
//! Each is one `read_statement_gated!`: the key, its charge, what decides whether the request is this server's and
//! everything the answer reads come from one snapshot. The rendering is `blocks` below: TypeScript's validator and
//! renderers over the tree parse5 builds, for content in the block vocabulary. What that parser does not read as
//! parse5 does (a tag outside the vocabulary, a character reference other than `&amp;`, `&lt;`, `&gt;` and
//! `&quot;`, a markup declaration, a control character) is handed back to TypeScript before the key is charged, as
//! is content whose rendering has no small bound and an unsubscribe page whose URL the WHATWG parser would rewrite.

use axum::http::StatusCode;
use serde::Serialize;
use tokio_postgres::types::{ToSql, Type};

use crate::auth;
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::{not_found, run_gated};
use crate::respond::{AUDIENCE_READ, Failure};

/// Every statement owned by `reads::previews_r6b` (prefix `read_r6b_`).
pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![&PREVIEW_CAMPAIGN_TEMPLATE, &PREVIEW_CAMPAIGN]
}

/// Whether the block HTML in `$html` (a text expression, not NULL) is TypeScript's to render. True for:
/// - more than 256 KiB, or more than 4096 `<` (with the list bound below, what keeps the rendering within a few
///   megabytes: every element renders as a fixed style plus its own content);
/// - a control character other than tab, line feed and carriage return;
/// - `<!` or `<?` (comments, doctypes, CDATA, processing instructions);
/// - `&` before a letter, a digit or `#` that does not start `&amp;`, `&lt;`, `&gt;` or `&quot;` (any other
///   `&` is itself to parse5);
/// - `<` or `</` and a letter that does not start a tag of the vocabulary, ended as the tokenizer ends a tag name;
/// - a `<ul` or `<ol` tag of more than 255 characters (a list's style is repeated on each of its items);
/// - `xmlns`.
///
/// Tag names are matched in both cases by hand: `~*` folds by the database's locale.
macro_rules! content_refused {
    ($html:literal) => {
        concat!(
            "(octet_length(",
            $html,
            ") > 262144 OR length(",
            $html,
            ") - length(replace(",
            $html,
            ", '<', '')) > 4096 OR ",
            $html,
            r" ~ '[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]' OR ",
            $html,
            r" ~ '<[!?]' OR ",
            $html,
            r" ~ '&(?!amp;|lt;|gt;|quot;|[^A-Za-z0-9#]|$)' OR ",
            $html,
            r" ~ '</?(?=[A-Za-z])(?!(?:[pP]|[hH][123]|[uU][lL]|[oO][lL]|[lL][iI]|[bB][lL][oO][cC][kK][qQ][uU][oO][tT][eE]|[pP][rR][eE]|[cC][oO][dD][eE]|[hH][rR]|[iI][mM][gG]|[aA]|[dD][iI][vV]|[sS][eE][cC][tT][iI][oO][nN]|[sS][tT][rR][oO][nN][gG]|[bB]|[eE][mM]|[iI]|[uU]|[sS]|[sS][uU][pP]|[bB][rR]|[sS][pP][aA][nN])(?:[ \t\n\r/>]|$))' OR ",
            $html,
            " ~ '<[uUoO][lL][^>]{255}' OR ",
            $html,
            " ~* 'xmlns')"
        )
    };
}

/// Whether the draft in `$doc` (a jsonb object) holds an `html` or a `subject` that TypeScript does not read as
/// a string or as none, or a subject past any a draft is saved with.
macro_rules! draft_refused {
    ($doc:literal) => {
        concat!(
            "(coalesce(jsonb_typeof(",
            $doc,
            "->'html'), 'null') NOT IN ('string', 'null') OR coalesce(jsonb_typeof(",
            $doc,
            "->'subject'), 'null') NOT IN ('string', 'null') OR coalesce(octet_length(",
            $doc,
            "->>'subject'), 0) > 8192)"
        )
    };
}

// ---------- GET /v1/templates/{id}/preview ----------

/// $4 the template's ID, $5 whether its published revision is the one read.
const TEMPLATE_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL);

/// previewCampaignTemplate: `findTemplate`'s row with the revision asked for.
///
/// TypeScript's to answer, uncharged: a revision that is not an object, and content `content_refused!` names. No
/// template of that ID for this workspace passes (404), as does one with no published revision (404).
static PREVIEW_CAMPAIGN_TEMPLATE: Statement = read_statement_gated!(
    "read_r6b_preview_campaign_template",
    TEMPLATE_PARAMS,
    concat!(
        r#"NOT EXISTS (
    SELECT 1 FROM campaign_templates t
    CROSS JOIN LATERAL (SELECT CASE WHEN $5::bool THEN t.published ELSE t.draft END AS doc) d
    CROSS JOIN LATERAL (SELECT d.doc->>'html' AS html) b
    WHERE t.workspace_id = credential.workspace_id AND t.id = $4::text
      AND d.doc IS NOT NULL AND jsonb_typeof(d.doc) <> 'null'
      AND (jsonb_typeof(d.doc) <> 'object'
        OR "#,
        draft_refused!("d.doc"),
        "\n        OR (b.html IS NOT NULL AND ",
        content_refused!("b.html"),
        "))\n  )"
    ),
    r#"SELECT t.id AS template_id, (d.doc IS NULL OR jsonb_typeof(d.doc) = 'null') AS missing,
  d.doc->>'html' AS html, d.doc->>'subject' AS subject,
  (CASE WHEN $5::bool THEN t.published_revision ELSE t.revision END)::int8 AS revision
FROM campaign_templates t
CROSS JOIN LATERAL (SELECT CASE WHEN $5::bool THEN t.published ELSE t.draft END AS doc) d
WHERE "#,
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND t.workspace_id = credential.workspace_id AND t.id = $4::text\nLIMIT 1"
);

/// TemplatePreview, in the order the handler writes it.
#[derive(Serialize)]
struct TemplatePreview<'a> {
    html: &'a str,
    text: &'a str,
    revision: Option<i64>,
    published: bool,
}

/// `GET /v1/templates/{id}/preview` (`api/src/sending/templates.ts:117`).
pub(crate) async fn preview_campaign_template(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    published: bool,
) -> Read {
    let extra: [&(dyn ToSql + Sync); 2] = [&id, &published];
    let statement = &PREVIEW_CAMPAIGN_TEMPLATE;
    run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_read(key, &AUDIENCE_READ)?;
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
        let html: Option<String> = column(row, "html")?;
        let subject: Option<String> = column(row, "subject")?;
        let revision: Option<i64> = column(row, "revision")?;
        // `if (draft.html)`: content that is only whitespace is still validated and rendered.
        let rendered = match html.as_deref().filter(|html| !html.is_empty()) {
            Some(html) => rendering(
                html,
                subject.as_deref().unwrap_or(""),
                "TEMPLATE_CONTENT_INVALID",
            )?,
            None => blocks::Rendered {
                html: String::new(),
                text: String::new(),
            },
        };
        json(&TemplatePreview {
            html: &rendered.html,
            text: &rendered.text,
            revision,
            published,
        })
    })
    .await
}

// ---------- GET /v1/campaigns/{id}/preview ----------

/// `api/src/campaigns/views.ts campaignWithFooter` for `sending_campaigns c` against `credential`: whether its
/// launch froze its footer (`f.frozen`), whether it is a required notice (`f.notice`), and the postal address and
/// link origin its copies show (`x.postal_address`, `x.found_link`). `$5` is MULTI_TENANT (`postalAddressOf`).
macro_rules! campaign_footer {
    () => {
        r#"sending_campaigns c
    CROSS JOIN LATERAL (SELECT c.review_id IS NOT NULL AND NOT (c.state = 'draft' OR (c.state = 'failed' AND c.expanded = 0)) AS frozen,
      lower(split_part(c.draft->>'from', '@', 2)) AS sender,
      coalesce(c.draft->'requiredNotice' = 'true'::jsonb, false) AS notice) f
    CROSS JOIN LATERAL (SELECT
      CASE WHEN f.frozen THEN (SELECT r.draft->>'postalAddress' FROM sending_campaign_reviews r WHERE r.workspace_id = credential.workspace_id AND r.id = c.review_id)
        WHEN $5::bool THEN (SELECT w.postal_address FROM workspaces w WHERE w.id = credential.workspace_id)
        ELSE (SELECT o.postal_address FROM operation_settings o WHERE o.workspace_id = credential.workspace_id) END AS postal_address,
      coalesce(CASE WHEN f.frozen THEN (SELECT r.draft->>'linkOrigin' FROM sending_campaign_reviews r WHERE r.workspace_id = credential.workspace_id AND r.id = c.review_id) END,
        (SELECT 'https://' || h.hostname FROM link_hosts h WHERE h.workspace_id = credential.workspace_id AND h.status = 'active'
          AND (h.domain = f.sender OR right(f.sender, length(h.domain) + 1) = '.' || h.domain) ORDER BY length(h.domain) DESC LIMIT 1)) AS found_link) x"#
    };
}

pub(crate) use {campaign_footer, content_refused, draft_refused};

/// $4 the campaign's ID, $5 MULTI_TENANT, $6 whether NIGHTMAIL_LINK_HOST is set.
const CAMPAIGN_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::BOOL, Type::BOOL);

/// previewCampaign: `campaignWithFooter`'s row and footer.
///
/// TypeScript's to answer, uncharged: a draft whose `html`, `subject`, `unsubscribePageUrl` or `requiredNotice` it
/// would not read as their types; content `content_refused!` names; a campaign with no link origin of its own where
/// NIGHTMAIL_LINK_HOST is set (`linkChoice` picks one); an unsubscribe page that is not a lowercase `https://` host
/// name with a plain path (`blocks::unsubscribe_page_link` reads no other as `new URL` does); and a footer past any
/// a workspace saves. No campaign of that ID for this key passes, and answers 404.
static PREVIEW_CAMPAIGN: Statement = read_statement_gated!(
    "read_r6b_preview_campaign",
    CAMPAIGN_PARAMS,
    concat!(
        "NOT EXISTS (\n    SELECT 1 FROM ",
        campaign_footer!(),
        r#"
    CROSS JOIN LATERAL (SELECT c.draft->>'html' AS html, c.draft->>'unsubscribePageUrl' AS page) b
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
        OR (b.html IS NOT NULL AND "#,
        content_refused!("b.html"),
        "))\n  )"
    ),
    "SELECT c.id AS campaign_id, c.draft->>'html' AS html, c.draft->>'subject' AS subject,\n  c.draft->>'unsubscribePageUrl' AS page, f.notice AS required_notice, x.postal_address, x.found_link\nFROM ",
    campaign_footer!(),
    "\nWHERE ",
    auth_ok!(),
    "\n  AND (credential.permissions ? 'manage' OR credential.permissions ? 'read')\n  AND ",
    campaign_where!("c"),
    " AND c.id = $4::text\nLIMIT 1"
);

/// CampaignPreview.
#[derive(Serialize)]
struct CampaignPreview<'a> {
    html: &'a str,
    text: &'a str,
}

/// `GET /v1/campaigns/{id}/preview` (`api/src/campaigns/routes.ts:123`).
pub(crate) async fn preview_campaign(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    // `supported_by` asks for PUBLIC_URL: without it nothing is read, and nothing charged.
    let Some(public_url) = settings.public_url.as_deref() else {
        return Read::Unowned;
    };
    let link_host = settings.link_host.is_some();
    let extra: [&(dyn ToSql + Sync); 3] = [&id, &settings.multi_tenant, &link_host];
    let statement = &PREVIEW_CAMPAIGN;
    run_gated(db, settings, key_hash, statement, &extra, |key, row| {
        auth::require_read(key, &AUDIENCE_READ)?;
        if column::<Option<String>>(row, "campaign_id")?.is_none() {
            return Err(not_found("Campaign"));
        }
        let html: Option<String> = column(row, "html")?;
        let subject: Option<String> = column(row, "subject")?;
        let page: Option<String> = column(row, "page")?;
        let required_notice = column::<Option<bool>>(row, "required_notice")?.unwrap_or(false);
        let postal_address: Option<String> = column(row, "postal_address")?;
        let found_link: Option<String> = column(row, "found_link")?;
        // views.ts renderCampaignContent: `!draft.html?.trim()` renders nothing, and previewParts adds no footer.
        let Some(html) = html
            .as_deref()
            .filter(|html| !blocks::js_trim(html).is_empty())
        else {
            return json(&CampaignPreview { html: "", text: "" });
        };
        let mut rendered = rendering(
            html,
            subject.as_deref().unwrap_or(""),
            "CAMPAIGN_CONTENT_INVALID",
        )?;
        // views.ts previewParts: the link origin the campaign has (link-domains.ts foundLinkOrigin), else this
        // installation's own, which is also what every refusal there falls back to.
        let origin = found_link
            .as_deref()
            .filter(|origin| !required_notice && !origin.is_empty())
            .unwrap_or(public_url);
        // schemas.ts unsubscribePlaceholder.
        let url = format!(
            "{}/unsubscribe/u_{}",
            origin.strip_suffix('/').unwrap_or(origin),
            "0".repeat(64)
        );
        let footer = blocks::Footer {
            unsubscribe_page_url: page.as_deref(),
            postal_address: postal_address.as_deref(),
            required_notice,
        };
        blocks::add_footer(&mut rendered, &url, &footer).map_err(|_| Failure::internal())?;
        json(&CampaignPreview {
            html: &rendered.html,
            text: &rendered.text,
        })
    })
    .await
}

/// validateBlockHtml then the two renderings, with BlockContentError as the route's 422 on `html`
/// (templates.ts assertContent, views.ts assertBlockContent).
fn rendering(html: &str, title: &str, code: &'static str) -> Result<blocks::Rendered, Failure> {
    match blocks::render(html, title) {
        Ok(rendered) => Ok(rendered),
        Err(blocks::Refusal::Content(message)) => {
            let mut failure = Failure::known(StatusCode::UNPROCESSABLE_ENTITY, code, message);
            failure.field = Some("html");
            Err(failure)
        }
        // The statement's gate keeps such content with TypeScript: none arrives here.
        Err(blocks::Refusal::Unsupported) => Err(Failure::internal()),
    }
}

/// True when `html` contains only JavaScript whitespace (`!html.trim()`).
pub(crate) fn is_blank_html(html: &str) -> bool {
    blocks::js_trim(html).is_empty()
}

/// Validates and renders block HTML into `(html, text)` (reused by preview and email checks).
pub(crate) fn render_block_html(
    html: &str,
    title: &str,
    code: &'static str,
) -> Result<(String, String), Failure> {
    let rendered = rendering(html, title, code)?;
    Ok((rendered.html, rendered.text))
}

/// Validates (including rejecting `href="#"` link placeholders, `complete: true`) and renders block
/// HTML into `(html, text)`.
pub(crate) fn render_block_html_complete(
    html: &str,
    title: &str,
    code: &'static str,
) -> Result<(String, String), Failure> {
    let rendered = match blocks::render_checked(html, title, true) {
        Ok(rendered) => rendered,
        Err(blocks::Refusal::Content(message)) => {
            let mut failure = Failure::known(StatusCode::UNPROCESSABLE_ENTITY, code, message);
            failure.field = Some("html");
            return Err(failure);
        }
        Err(blocks::Refusal::Unsupported) => return Err(Failure::internal()),
    };
    Ok((rendered.html, rendered.text))
}

/// `mime.ts withPreheader` (renderer version 2) on HTML returned by [`render_block_html_complete`].
pub(crate) fn insert_campaign_preheader(html: &str, preview_text: &str) -> String {
    if html.is_empty() || preview_text.is_empty() {
        return html.to_owned();
    }
    blocks::insert_preheader(html, preview_text)
}

/// `front-door.ts footerParts` applied to rendered HTML and optional plain text.
pub(crate) fn add_campaign_footer(
    html: &mut String,
    text: &mut Option<String>,
    url: &str,
    page: Option<&str>,
    postal_address: Option<&str>,
    required_notice: bool,
) -> Result<(), Failure> {
    let mut rendered = blocks::Rendered {
        html: std::mem::take(html),
        text: text.clone().unwrap_or_default(),
    };
    let before = rendered.text.len();
    let footer = blocks::Footer {
        unsubscribe_page_url: page,
        postal_address,
        required_notice,
    };
    blocks::add_footer(&mut rendered, url, &footer).map_err(|_| Failure::internal())?;
    *html = rendered.html;
    if text.is_some() || rendered.text.len() != before {
        *text = Some(rendered.text);
    }
    Ok(())
}

/// Validates and renders a campaign's block HTML with its placeholder unsubscribe footer (reused by R7 `preview_images_r7`).
pub(crate) fn render_campaign_html(
    html: &str,
    subject: &str,
    page: Option<&str>,
    postal_address: Option<&str>,
    required_notice: bool,
    origin: &str,
) -> Result<String, Failure> {
    let mut rendered = rendering(html, subject, "CAMPAIGN_CONTENT_INVALID")?;
    let url = format!(
        "{}/unsubscribe/u_{}",
        origin.strip_suffix('/').unwrap_or(origin),
        "0".repeat(64)
    );
    let footer = blocks::Footer {
        unsubscribe_page_url: page,
        postal_address,
        required_notice,
    };
    blocks::add_footer(&mut rendered, &url, &footer).map_err(|_| Failure::internal())?;
    Ok(rendered.html)
}

fn json<T: Serialize>(body: &T) -> Result<String, Failure> {
    serde_json::to_string(body).map_err(|_| Failure::internal())
}

/// Block HTML as TypeScript reads it: `api/src/campaigns/blocks.ts` (validateBlockHtml, renderBlockHtml,
/// renderBlockText), `api/src/block-style.ts` and `api/src/sending/front-door.ts footerParts`, over the tree parse5's
/// fragment parser builds under the budgets of `api/src/sending/bounded-html.ts`.
///
/// The parser is parse5's for the block vocabulary alone, which is all the statements' gates let through: the tags
/// below, the four character references and no markup declarations. Anything else stops it (`Refusal::Unsupported`)
/// rather than guessing at a tree. Nothing here reads a clock: bounded-html's 250 ms limit has no counterpart, its
/// node budget bounds the work.
mod blocks {
    use std::sync::Arc;

    /// `fail`'s closing sentence.
    const NOTE: &str = " Email content is block HTML; call getContentGuide in MCP or GET /v1/campaign-content-guide for the vocabulary.";
    const WRAPPERS: &str =
        "Send content blocks only, without <!doctype>, <html>, <head> or <body> wrappers.";
    const COMPLEXITY: &str =
        "Content exceeds the HTML complexity limit. Simplify its nesting, elements or attributes.";

    /// bounded-html.ts: elements and comments made, the fragment's three own included.
    const NODE_BUDGET: u32 = 20_000;
    /// bounded-html.ts: a node's level under its parent's, and the open elements.
    const LEVEL_BUDGET: u32 = 256;
    const OPEN_BUDGET: usize = 256;
    /// bounded-html.ts: attributes read in one tag, duplicates and an end tag's included.
    const ATTRIBUTE_BUDGET: u32 = 256;
    /// bounded-html.ts: the bytes of every element's attribute names and values, copies included.
    const ATTRIBUTE_BYTES: usize = 512 * 1024;
    /// Deeper than any tree the open-element budget lets the parser build: the walks below recurse no further.
    const WALK_DEPTH: usize = 600;

    /// Why block HTML has no rendering.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Refusal {
        /// BlockContentError's message.
        Content(String),
        /// Markup outside what this parser reads as parse5 does. The statements' gates hand it to TypeScript.
        Unsupported,
    }

    /// renderBlockHtml and renderBlockText of one draft.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Rendered {
        pub(super) html: String,
        pub(super) text: String,
    }

    /// The footer a campaign's copies get (front-door.ts Footer), without its link origin.
    pub(super) struct Footer<'a> {
        pub(super) unsubscribe_page_url: Option<&'a str>,
        pub(super) postal_address: Option<&'a str>,
        pub(super) required_notice: bool,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Tag {
        Html,
        P,
        H1,
        H2,
        H3,
        Ul,
        Ol,
        Li,
        Blockquote,
        Pre,
        Code,
        Hr,
        Img,
        A,
        Div,
        Section,
        Strong,
        B,
        Em,
        I,
        U,
        S,
        Sup,
        Br,
        Span,
    }

    impl Tag {
        /// A tag name of the vocabulary, lowercase. `html` is the fragment's root alone.
        fn parse(name: &str) -> Option<Self> {
            Some(match name {
                "p" => Self::P,
                "h1" => Self::H1,
                "h2" => Self::H2,
                "h3" => Self::H3,
                "ul" => Self::Ul,
                "ol" => Self::Ol,
                "li" => Self::Li,
                "blockquote" => Self::Blockquote,
                "pre" => Self::Pre,
                "code" => Self::Code,
                "hr" => Self::Hr,
                "img" => Self::Img,
                "a" => Self::A,
                "div" => Self::Div,
                "section" => Self::Section,
                "strong" => Self::Strong,
                "b" => Self::B,
                "em" => Self::Em,
                "i" => Self::I,
                "u" => Self::U,
                "s" => Self::S,
                "sup" => Self::Sup,
                "br" => Self::Br,
                "span" => Self::Span,
                _ => return None,
            })
        }

        fn name(self) -> &'static str {
            match self {
                Self::Html => "html",
                Self::P => "p",
                Self::H1 => "h1",
                Self::H2 => "h2",
                Self::H3 => "h3",
                Self::Ul => "ul",
                Self::Ol => "ol",
                Self::Li => "li",
                Self::Blockquote => "blockquote",
                Self::Pre => "pre",
                Self::Code => "code",
                Self::Hr => "hr",
                Self::Img => "img",
                Self::A => "a",
                Self::Div => "div",
                Self::Section => "section",
                Self::Strong => "strong",
                Self::B => "b",
                Self::Em => "em",
                Self::I => "i",
                Self::U => "u",
                Self::S => "s",
                Self::Sup => "sup",
                Self::Br => "br",
                Self::Span => "span",
            }
        }

        /// parse5 SPECIAL_ELEMENTS, of this vocabulary.
        fn special(self) -> bool {
            matches!(
                self,
                Self::Html
                    | Self::P
                    | Self::H1
                    | Self::H2
                    | Self::H3
                    | Self::Ul
                    | Self::Ol
                    | Self::Li
                    | Self::Blockquote
                    | Self::Pre
                    | Self::Hr
                    | Self::Img
                    | Self::Div
                    | Self::Section
                    | Self::Br
            )
        }

        fn heading(self) -> bool {
            matches!(self, Self::H1 | Self::H2 | Self::H3)
        }

        fn list(self) -> bool {
            matches!(self, Self::Ul | Self::Ol)
        }
    }

    #[derive(Debug)]
    struct Attr {
        name: String,
        value: String,
    }

    #[derive(Debug)]
    enum Kind {
        /// An element's attributes are its tag token's, shared with every copy the parser makes of it.
        Element(Tag, Arc<Vec<Attr>>),
        Text(String),
        Comment,
    }

    #[derive(Debug)]
    struct Node {
        kind: Kind,
        parent: Option<usize>,
        children: Vec<usize>,
        /// bounded-html.ts `depth`: set when the node is placed under a parent, never for text the parser inserts.
        level: Option<u32>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stop {
        /// TreeBudgetExceeded.
        Budget,
        Unsupported,
    }

    /// An active formatting element. `id` stands for the entry's identity (parse5 compares entry objects).
    struct Entry {
        id: u32,
        element: usize,
    }

    /// parse5's tree construction in the "in template" and "in body" insertion modes, on an arena whose node 0 is
    /// the fragment's root `<html>`.
    struct Parser {
        nodes: Vec<Node>,
        /// The stack of open elements: `open[0]` is the root.
        open: Vec<usize>,
        /// The list of active formatting elements, newest first. This vocabulary inserts no marker.
        formatting: Vec<Entry>,
        entries: u32,
        bookmark: Option<u32>,
        /// False until the first start tag: "in template" ignores end tags.
        in_body: bool,
        skip_newline: bool,
        created: u32,
        attribute_bytes: usize,
    }

    impl Parser {
        fn new() -> Self {
            Self {
                nodes: vec![Node {
                    kind: Kind::Element(Tag::Html, Arc::new(Vec::new())),
                    parent: None,
                    children: Vec::new(),
                    level: Some(1),
                }],
                open: vec![0],
                formatting: Vec::new(),
                entries: 0,
                bookmark: None,
                in_body: false,
                skip_newline: false,
                // getFragmentParser's <template> and documentmock, and the root.
                created: 3,
                attribute_bytes: 0,
            }
        }

        fn tag(&self, id: usize) -> Option<Tag> {
            match self.nodes.get(id)?.kind {
                Kind::Element(tag, _) => Some(tag),
                _ => None,
            }
        }

        fn element(&self, id: usize) -> Option<(Tag, Arc<Vec<Attr>>)> {
            match &self.nodes.get(id)?.kind {
                Kind::Element(tag, attrs) => Some((*tag, Arc::clone(attrs))),
                _ => None,
            }
        }

        fn current(&self) -> Result<usize, Stop> {
            self.open.last().copied().ok_or(Stop::Unsupported)
        }

        fn current_tag(&self) -> Option<Tag> {
            self.open.last().and_then(|&id| self.tag(id))
        }

        fn entry_id(&mut self) -> u32 {
            self.entries += 1;
            self.entries
        }

        fn tick(&mut self) -> Result<(), Stop> {
            self.created += 1;
            if self.created > NODE_BUDGET {
                return Err(Stop::Budget);
            }
            Ok(())
        }

        /// treeAdapter.createElement.
        fn create(&mut self, tag: Tag, attrs: Arc<Vec<Attr>>) -> Result<usize, Stop> {
            self.tick()?;
            for attr in attrs.iter() {
                self.attribute_bytes += attr.name.len() + attr.value.len();
                if self.attribute_bytes > ATTRIBUTE_BYTES {
                    return Err(Stop::Budget);
                }
            }
            self.nodes.push(Node {
                kind: Kind::Element(tag, attrs),
                parent: None,
                children: Vec::new(),
                level: None,
            });
            Ok(self.nodes.len() - 1)
        }

        /// treeAdapter.appendChild: `place`, then the default adapter's, which leaves any old parent alone.
        fn append(&mut self, parent: usize, child: usize) -> Result<(), Stop> {
            let level = self
                .nodes
                .get(parent)
                .and_then(|node| node.level)
                .unwrap_or(0)
                + 1;
            if level > LEVEL_BUDGET {
                return Err(Stop::Budget);
            }
            let node = self.nodes.get_mut(child).ok_or(Stop::Unsupported)?;
            node.level = Some(level);
            node.parent = Some(parent);
            self.nodes
                .get_mut(parent)
                .ok_or(Stop::Unsupported)?
                .children
                .push(child);
            Ok(())
        }

        fn detach(&mut self, id: usize) {
            let Some(parent) = self.nodes.get_mut(id).and_then(|node| node.parent.take()) else {
                return;
            };
            if let Some(node) = self.nodes.get_mut(parent)
                && let Some(at) = node.children.iter().position(|&child| child == id)
            {
                node.children.remove(at);
            }
        }

        /// OpenElementStack.push, and bounded-html.ts onItemPush.
        fn push(&mut self, id: usize) -> Result<(), Stop> {
            self.open.push(id);
            if self.open.len() > OPEN_BUDGET {
                return Err(Stop::Budget);
            }
            Ok(())
        }

        /// _insertElement.
        fn insert(&mut self, tag: Tag, attrs: Arc<Vec<Attr>>) -> Result<usize, Stop> {
            let element = self.create(tag, attrs)?;
            let parent = self.current()?;
            self.append(parent, element)?;
            self.push(element)?;
            Ok(element)
        }

        /// _appendElement: a void element never joins the stack.
        fn insert_void(&mut self, tag: Tag, attrs: Arc<Vec<Attr>>) -> Result<(), Stop> {
            let element = self.create(tag, attrs)?;
            let parent = self.current()?;
            self.append(parent, element)
        }

        /// treeAdapter.insertText: joined to a text node before it, else a node of its own, which `place` never sees.
        fn insert_text(&mut self, text: &str) -> Result<(), Stop> {
            let parent = self.current()?;
            let last = self
                .nodes
                .get(parent)
                .and_then(|node| node.children.last().copied());
            if let Some(last) = last
                && let Some(Node {
                    kind: Kind::Text(value),
                    ..
                }) = self.nodes.get_mut(last)
            {
                value.push_str(text);
                return Ok(());
            }
            self.nodes.push(Node {
                kind: Kind::Text(text.to_owned()),
                parent: Some(parent),
                children: Vec::new(),
                level: None,
            });
            let id = self.nodes.len() - 1;
            self.nodes
                .get_mut(parent)
                .ok_or(Stop::Unsupported)?
                .children
                .push(id);
            Ok(())
        }

        /// hasInScope, hasInButtonScope and (`list`) hasInListItemScope: the root is the one scoping element here.
        fn in_scope(&self, wanted: impl Fn(Tag) -> bool, list: bool) -> bool {
            for &id in self.open.iter().rev() {
                match self.tag(id) {
                    Some(tag) if wanted(tag) => return true,
                    Some(Tag::Html) => return false,
                    Some(tag) if list && tag.list() => return false,
                    _ => {}
                }
            }
            true
        }

        /// generateImpliedEndTags and generateImpliedEndTagsWithExclusion: `<li>` and `<p>` are this vocabulary's.
        fn imply(&mut self, except: Option<Tag>) {
            while let Some(tag) = self.current_tag()
                && matches!(tag, Tag::Li | Tag::P)
                && Some(tag) != except
            {
                self.open.pop();
            }
        }

        /// popUntilTagNamePopped and popUntilNumberedHeaderPopped.
        fn pop_through(&mut self, wanted: impl Fn(Tag) -> bool) {
            let at = self
                .open
                .iter()
                .rposition(|&id| self.tag(id).is_some_and(&wanted))
                .unwrap_or(0);
            self.open.truncate(at);
        }

        /// _closePElement.
        fn close_p(&mut self) {
            self.imply(Some(Tag::P));
            self.pop_through(|tag| tag == Tag::P);
        }

        fn close_open_p(&mut self) {
            if self.in_scope(|tag| tag == Tag::P, false) {
                self.close_p();
            }
        }

        /// getCommonAncestor: the element under this one in the stack.
        fn below(&self, element: usize) -> Option<usize> {
            let at = self.open.iter().rposition(|&id| id == element)?;
            at.checked_sub(1).and_then(|at| self.open.get(at).copied())
        }

        /// OpenElementStack.remove.
        fn unopen(&mut self, element: usize) {
            if let Some(at) = self.open.iter().rposition(|&id| id == element) {
                self.open.remove(at);
            }
        }

        /// FormattingElementList.removeEntry.
        fn forget(&mut self, entry: u32) {
            self.formatting.retain(|held| held.id != entry);
        }

        /// FormattingElementList.pushElement, with its Noah's Ark clause as written: the third entry of the same tag
        /// and attributes leaves, by the position it had when the candidates were listed.
        fn remember(&mut self, element: usize) {
            if self.formatting.len() >= 3
                && let Some((tag, attrs)) = self.element(element)
            {
                let twins: Vec<(usize, Arc<Vec<Attr>>)> = self
                    .formatting
                    .iter()
                    .enumerate()
                    .filter_map(|(at, entry)| {
                        let (other, held) = self.element(entry.element)?;
                        (other == tag && held.len() == attrs.len()).then_some((at, held))
                    })
                    .collect();
                if twins.len() >= 3 {
                    let mut same = 0;
                    for (at, held) in twins {
                        let equal = held.iter().all(|theirs| {
                            attrs
                                .iter()
                                .find(|ours| ours.name == theirs.name)
                                .is_some_and(|ours| ours.value == theirs.value)
                        });
                        if equal {
                            same += 1;
                            if same >= 3 && at < self.formatting.len() {
                                self.formatting.remove(at);
                            }
                        }
                    }
                }
            }
            let id = self.entry_id();
            self.formatting.insert(0, Entry { id, element });
        }

        /// _reconstructActiveFormattingElements.
        fn reconstruct(&mut self) -> Result<(), Stop> {
            let unopened = self
                .formatting
                .iter()
                .position(|entry| self.open.contains(&entry.element))
                .unwrap_or(self.formatting.len());
            for at in (0..unopened).rev() {
                let Some(element) = self.formatting.get(at).map(|entry| entry.element) else {
                    continue;
                };
                let (tag, attrs) = self.element(element).ok_or(Stop::Unsupported)?;
                let copy = self.insert(tag, attrs)?;
                if let Some(entry) = self.formatting.get_mut(at) {
                    entry.element = copy;
                }
            }
            Ok(())
        }

        /// onCharacter and onWhitespaceCharacter in both modes: characterInBody, whitespaceCharacterInBody.
        fn characters(&mut self, text: &str, space: bool) -> Result<(), Stop> {
            let mut text = text;
            if !space {
                self.skip_newline = false;
            } else if self.skip_newline {
                self.skip_newline = false;
                if let Some(rest) = text.strip_prefix('\n') {
                    if rest.is_empty() {
                        return Ok(());
                    }
                    text = rest;
                }
            }
            self.reconstruct()?;
            self.insert_text(text)
        }

        /// onComment: appendComment in both modes.
        fn comment(&mut self) -> Result<(), Stop> {
            self.skip_newline = false;
            self.tick()?;
            self.nodes.push(Node {
                kind: Kind::Comment,
                parent: None,
                children: Vec::new(),
                level: None,
            });
            let id = self.nodes.len() - 1;
            let parent = self.current()?;
            self.append(parent, id)
        }

        /// onStartTag: startTagInTemplate's default (the mode becomes "in body"), then startTagInBody.
        fn start_tag(&mut self, tag: Tag, attrs: Vec<Attr>) -> Result<(), Stop> {
            self.skip_newline = false;
            self.in_body = true;
            let attrs = Arc::new(attrs);
            match tag {
                Tag::B | Tag::I | Tag::S | Tag::U | Tag::Em | Tag::Code | Tag::Strong => {
                    self.reconstruct()?;
                    let element = self.insert(tag, attrs)?;
                    self.remember(element);
                }
                Tag::A => {
                    let listed = self
                        .formatting
                        .iter()
                        .find(|entry| self.tag(entry.element) == Some(Tag::A))
                        .map(|entry| (entry.id, entry.element));
                    if let Some((entry, element)) = listed {
                        self.adopt(Tag::A)?;
                        let element = self
                            .formatting
                            .iter()
                            .find(|held| held.id == entry)
                            .map_or(element, |held| held.element);
                        self.unopen(element);
                        self.forget(entry);
                    }
                    self.reconstruct()?;
                    let element = self.insert(tag, attrs)?;
                    self.remember(element);
                }
                Tag::H1 | Tag::H2 | Tag::H3 => {
                    self.close_open_p();
                    if self.current_tag().is_some_and(Tag::heading) {
                        self.open.pop();
                    }
                    self.insert(tag, attrs)?;
                }
                Tag::P | Tag::Ol | Tag::Ul | Tag::Div | Tag::Section | Tag::Blockquote => {
                    self.close_open_p();
                    self.insert(tag, attrs)?;
                }
                Tag::Li => {
                    for at in (0..self.open.len()).rev() {
                        let Some(open) = self.open.get(at).and_then(|&id| self.tag(id)) else {
                            continue;
                        };
                        if open == Tag::Li {
                            self.imply(Some(Tag::Li));
                            self.pop_through(|tag| tag == Tag::Li);
                            break;
                        }
                        if open != Tag::Div && open != Tag::P && open.special() {
                            break;
                        }
                    }
                    self.close_open_p();
                    self.insert(tag, attrs)?;
                }
                Tag::Br | Tag::Img => {
                    self.reconstruct()?;
                    self.insert_void(tag, attrs)?;
                }
                Tag::Hr => {
                    self.close_open_p();
                    self.insert_void(tag, attrs)?;
                }
                Tag::Pre => {
                    self.close_open_p();
                    self.insert(tag, attrs)?;
                    self.skip_newline = true;
                }
                Tag::Sup | Tag::Span => {
                    self.reconstruct()?;
                    self.insert(tag, attrs)?;
                }
                Tag::Html => return Err(Stop::Unsupported),
            }
            Ok(())
        }

        /// onEndTag: endTagInTemplate ignores every end tag of this vocabulary, then endTagInBody.
        fn end_tag(&mut self, tag: Tag) -> Result<(), Stop> {
            self.skip_newline = false;
            if !self.in_body {
                return Ok(());
            }
            match tag {
                Tag::A | Tag::B | Tag::I | Tag::S | Tag::U | Tag::Em | Tag::Code | Tag::Strong => {
                    self.adopt(tag)?
                }
                Tag::P => {
                    if !self.in_scope(|open| open == Tag::P, false) {
                        self.insert(Tag::P, Arc::new(Vec::new()))?;
                    }
                    self.close_p();
                }
                Tag::Ul | Tag::Ol | Tag::Div | Tag::Pre | Tag::Section | Tag::Blockquote => {
                    if self.in_scope(|open| open == tag, false) {
                        self.imply(None);
                        self.pop_through(|open| open == tag);
                    }
                }
                Tag::Li => {
                    if self.in_scope(|open| open == Tag::Li, true) {
                        self.imply(Some(Tag::Li));
                        self.pop_through(|open| open == Tag::Li);
                    }
                }
                Tag::H1 | Tag::H2 | Tag::H3 => {
                    if self.in_scope(Tag::heading, false) {
                        self.imply(None);
                        self.pop_through(Tag::heading);
                    }
                }
                Tag::Br => {
                    self.reconstruct()?;
                    self.insert(Tag::Br, Arc::new(Vec::new()))?;
                    self.open.pop();
                }
                Tag::Hr | Tag::Img | Tag::Sup | Tag::Span => self.generic_end(tag),
                Tag::Html => return Err(Stop::Unsupported),
            }
            Ok(())
        }

        /// genericEndTagInBody.
        fn generic_end(&mut self, tag: Tag) {
            for at in (1..self.open.len()).rev() {
                let open = self.open.get(at).and_then(|&id| self.tag(id));
                if open == Some(tag) {
                    self.imply(Some(tag));
                    if self.open.len() > at {
                        self.open.truncate(at);
                    }
                    break;
                }
                if open.is_some_and(Tag::special) {
                    break;
                }
            }
        }

        /// callAdoptionAgency, for an end tag and for `<a>` inside an open `<a>`.
        fn adopt(&mut self, tag: Tag) -> Result<(), Stop> {
            for _ in 0..8 {
                // aaObtainFormattingElementEntry
                let Some(at) = self
                    .formatting
                    .iter()
                    .position(|entry| self.tag(entry.element) == Some(tag))
                else {
                    self.generic_end(tag);
                    return Ok(());
                };
                let Some((entry, formatting)) =
                    self.formatting.get(at).map(|held| (held.id, held.element))
                else {
                    return Ok(());
                };
                if !self.open.contains(&formatting) {
                    self.formatting.remove(at);
                    return Ok(());
                }
                if !self.in_scope(|open| open == tag, false) {
                    return Ok(());
                }
                // aaObtainFurthestBlock
                let mut furthest = None;
                let mut under = 0;
                for (at, &element) in self.open.iter().enumerate().rev() {
                    if element == formatting {
                        under = at;
                        break;
                    }
                    if self.tag(element).is_some_and(Tag::special) {
                        furthest = Some(element);
                    }
                }
                let Some(furthest) = furthest else {
                    self.open.truncate(under);
                    self.forget(entry);
                    return Ok(());
                };
                self.bookmark = Some(entry);
                // aaInnerLoop
                let mut last = furthest;
                let mut next = self.below(furthest);
                let mut round = 0;
                while let Some(element) = next
                    && element != formatting
                {
                    next = self.below(element);
                    match self
                        .formatting
                        .iter()
                        .position(|held| held.element == element)
                    {
                        Some(listed) if round < 3 => {
                            // aaRecreateElementFromEntry
                            let (name, attrs) = self.element(element).ok_or(Stop::Unsupported)?;
                            let copy = self.create(name, attrs)?;
                            if let Some(slot) =
                                self.open.iter_mut().rev().find(|slot| **slot == element)
                            {
                                *slot = copy;
                            }
                            let mut marked = None;
                            if let Some(held) = self.formatting.get_mut(listed) {
                                held.element = copy;
                                marked = Some(held.id);
                            }
                            if last == furthest {
                                self.bookmark = marked;
                            }
                            self.detach(last);
                            self.append(copy, last)?;
                            last = copy;
                        }
                        Some(listed) => {
                            self.formatting.remove(listed);
                            self.unopen(element);
                        }
                        None => self.unopen(element),
                    }
                    round += 1;
                }
                // aaInsertLastNodeInCommonAncestor
                let ancestor = self.below(formatting);
                self.detach(last);
                if let Some(ancestor) = ancestor {
                    self.append(ancestor, last)?;
                }
                // aaReplaceFormattingElement
                let (name, attrs) = self.element(formatting).ok_or(Stop::Unsupported)?;
                let copy = self.create(name, attrs)?;
                let moved = self
                    .nodes
                    .get_mut(furthest)
                    .map(|node| std::mem::take(&mut node.children))
                    .unwrap_or_default();
                for &child in &moved {
                    if let Some(node) = self.nodes.get_mut(child) {
                        node.parent = Some(copy);
                        node.level = Some(1);
                    }
                }
                if let Some(node) = self.nodes.get_mut(copy) {
                    node.children = moved;
                }
                self.append(furthest, copy)?;
                // insertElementAfterBookmark: splice(indexOf(bookmark), 0, entry).
                let at = self
                    .formatting
                    .iter()
                    .position(|held| Some(held.id) == self.bookmark)
                    .unwrap_or(self.formatting.len().saturating_sub(1));
                let id = self.entry_id();
                self.formatting.insert(at, Entry { id, element: copy });
                self.forget(entry);
                self.unopen(formatting);
                let at = self
                    .open
                    .iter()
                    .rposition(|&id| id == furthest)
                    .map_or(0, |at| at + 1);
                self.open.insert(at, copy);
                if self.open.len() > OPEN_BUDGET {
                    return Err(Stop::Budget);
                }
            }
            Ok(())
        }
    }

    /// The tokenizer's whitespace.
    fn is_space(byte: u8) -> bool {
        matches!(byte, b' ' | b'\n' | b'\t' | 0x0c)
    }

    /// What the `&` at `at` stands for and its length in the source, where the gates admit it: one of four
    /// character references, or itself where it starts none (no letter, digit or `#` follows it).
    fn reference(bytes: &[u8], at: usize) -> Option<(&'static str, usize)> {
        let rest = bytes.get(at..)?;
        if rest.starts_with(b"&amp;") {
            Some(("&", 5))
        } else if rest.starts_with(b"&lt;") {
            Some(("<", 4))
        } else if rest.starts_with(b"&gt;") {
            Some((">", 4))
        } else if rest.starts_with(b"&quot;") {
            Some(("\"", 6))
        } else if rest
            .get(1)
            .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'#')
        {
            None
        } else {
            Some(("&", 1))
        }
    }

    /// The tokenizer's pending character token: whitespace and other characters reach the parser apart.
    struct Pending {
        text: String,
        space: bool,
    }

    impl Pending {
        fn push(&mut self, parser: &mut Parser, piece: &str, space: bool) -> Result<(), Stop> {
            if !self.text.is_empty() && self.space != space {
                self.flush(parser)?;
            }
            self.space = space;
            self.text.push_str(piece);
            Ok(())
        }

        fn flush(&mut self, parser: &mut Parser) -> Result<(), Stop> {
            if self.text.is_empty() {
                return Ok(());
            }
            let result = parser.characters(&self.text, self.space);
            self.text.clear();
            result
        }
    }

    /// The tokenizer's states inside a tag, after its name.
    #[derive(Clone, Copy)]
    enum State {
        BeforeName,
        Name,
        AfterName,
        BeforeValue,
        Quoted(u8),
        Unquoted,
        AfterQuoted,
        SelfClosing,
    }

    /// A tag from its name at `at` to its `>`: where the tokenizer goes on, the source's end for a tag the source
    /// ends in (eof-in-tag emits no tag).
    fn read_tag(
        source: &str,
        mut at: usize,
        closing: bool,
        parser: &mut Parser,
        pending: &mut Pending,
    ) -> Result<usize, Stop> {
        let bytes = source.as_bytes();
        let end = bytes.len();
        let from = at;
        while let Some(&byte) = bytes.get(at)
            && !is_space(byte)
            && byte != b'/'
            && byte != b'>'
        {
            at += 1;
        }
        if at >= end {
            return Ok(end);
        }
        let name = source
            .get(from..at)
            .ok_or(Stop::Unsupported)?
            .to_ascii_lowercase();
        let tag = Tag::parse(&name).ok_or(Stop::Unsupported)?;
        let mut attrs: Vec<Attr> = Vec::new();
        let mut made = 0_u32;
        // The attribute whose value is being read: none for a duplicate, which the tokenizer reads and drops.
        let mut current: Option<usize> = None;
        let mut name = String::new();
        let mut state = State::BeforeName;
        macro_rules! begin {
            ($first:expr) => {{
                made += 1;
                if made > ATTRIBUTE_BUDGET {
                    return Err(Stop::Budget);
                }
                name.clear();
                name.push_str($first);
            }};
        }
        macro_rules! leave_name {
            () => {{
                if attrs.iter().any(|attr| attr.name == name) {
                    current = None;
                } else {
                    attrs.push(Attr {
                        name: std::mem::take(&mut name),
                        value: String::new(),
                    });
                    current = Some(attrs.len() - 1);
                }
            }};
        }
        macro_rules! value {
            ($piece:expr) => {{
                if let Some(index) = current
                    && let Some(attr) = attrs.get_mut(index)
                {
                    attr.value.push_str($piece);
                }
            }};
        }
        loop {
            let byte = bytes.get(at).copied();
            match state {
                State::BeforeName => match byte {
                    Some(byte) if is_space(byte) => at += 1,
                    Some(b'/' | b'>') | None => state = State::AfterName,
                    Some(b'=') => {
                        begin!("=");
                        at += 1;
                        state = State::Name;
                    }
                    Some(_) => {
                        begin!("");
                        state = State::Name;
                    }
                },
                State::Name => match byte {
                    Some(b'=') => {
                        leave_name!();
                        at += 1;
                        state = State::BeforeValue;
                    }
                    Some(byte) if !is_space(byte) && byte != b'/' && byte != b'>' => {
                        let from = at;
                        while let Some(&byte) = bytes.get(at)
                            && !is_space(byte)
                            && !matches!(byte, b'/' | b'>' | b'=')
                        {
                            at += 1;
                        }
                        name.push_str(
                            &source
                                .get(from..at)
                                .ok_or(Stop::Unsupported)?
                                .to_ascii_lowercase(),
                        );
                    }
                    _ => {
                        leave_name!();
                        state = State::AfterName;
                    }
                },
                State::AfterName => match byte {
                    Some(byte) if is_space(byte) => at += 1,
                    Some(b'/') => {
                        at += 1;
                        state = State::SelfClosing;
                    }
                    Some(b'=') => {
                        at += 1;
                        state = State::BeforeValue;
                    }
                    Some(b'>') => {
                        at += 1;
                        break;
                    }
                    None => return Ok(end),
                    Some(_) => {
                        begin!("");
                        state = State::Name;
                    }
                },
                State::BeforeValue => match byte {
                    Some(byte) if is_space(byte) => at += 1,
                    Some(quote @ (b'"' | b'\'')) => {
                        at += 1;
                        state = State::Quoted(quote);
                    }
                    Some(b'>') => {
                        at += 1;
                        break;
                    }
                    _ => state = State::Unquoted,
                },
                State::Quoted(quote) => match byte {
                    Some(byte) if byte == quote => {
                        at += 1;
                        state = State::AfterQuoted;
                    }
                    Some(b'&') => {
                        let (decoded, length) = reference(bytes, at).ok_or(Stop::Unsupported)?;
                        value!(decoded);
                        at += length;
                    }
                    Some(_) => {
                        let from = at;
                        while let Some(&byte) = bytes.get(at)
                            && byte != quote
                            && byte != b'&'
                        {
                            at += 1;
                        }
                        value!(source.get(from..at).ok_or(Stop::Unsupported)?);
                    }
                    None => return Ok(end),
                },
                State::Unquoted => match byte {
                    Some(byte) if is_space(byte) => {
                        at += 1;
                        state = State::BeforeName;
                    }
                    Some(b'&') => {
                        let (decoded, length) = reference(bytes, at).ok_or(Stop::Unsupported)?;
                        value!(decoded);
                        at += length;
                    }
                    Some(b'>') => {
                        at += 1;
                        break;
                    }
                    Some(_) => {
                        let from = at;
                        while let Some(&byte) = bytes.get(at)
                            && !is_space(byte)
                            && byte != b'&'
                            && byte != b'>'
                        {
                            at += 1;
                        }
                        value!(source.get(from..at).ok_or(Stop::Unsupported)?);
                    }
                    None => return Ok(end),
                },
                State::AfterQuoted => match byte {
                    Some(byte) if is_space(byte) => {
                        at += 1;
                        state = State::BeforeName;
                    }
                    Some(b'/') => {
                        at += 1;
                        state = State::SelfClosing;
                    }
                    Some(b'>') => {
                        at += 1;
                        break;
                    }
                    None => return Ok(end),
                    Some(_) => state = State::BeforeName,
                },
                State::SelfClosing => match byte {
                    // A trailing solidus changes nothing for an HTML element.
                    Some(b'>') => {
                        at += 1;
                        break;
                    }
                    None => return Ok(end),
                    Some(_) => state = State::BeforeName,
                },
            }
        }
        pending.flush(parser)?;
        if closing {
            parser.end_tag(tag)?;
        } else {
            parser.start_tag(tag, attrs)?;
        }
        Ok(at)
    }

    /// boundedHtmlFragment(html) of a source whose line breaks are already `\n` (parse5's preprocessor).
    fn parse(source: &str) -> Result<Doc, Stop> {
        let bytes = source.as_bytes();
        let mut parser = Parser::new();
        let mut pending = Pending {
            text: String::new(),
            space: false,
        };
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            match byte {
                b'<' => match bytes.get(at + 1).copied() {
                    Some(next) if next.is_ascii_alphabetic() => {
                        at = read_tag(source, at + 1, false, &mut parser, &mut pending)?;
                    }
                    Some(b'/') => match bytes.get(at + 2).copied() {
                        Some(next) if next.is_ascii_alphabetic() => {
                            at = read_tag(source, at + 2, true, &mut parser, &mut pending)?;
                        }
                        // missing-end-tag-name: nothing is emitted.
                        Some(b'>') => at += 3,
                        // A bogus comment, to the next `>` or the end.
                        Some(_) => {
                            pending.flush(&mut parser)?;
                            parser.comment()?;
                            at = bytes
                                .get(at + 2..)
                                .and_then(|rest| rest.iter().position(|&byte| byte == b'>'))
                                .map_or(bytes.len(), |found| at + 2 + found + 1);
                        }
                        None => {
                            pending.push(&mut parser, "</", false)?;
                            at += 2;
                        }
                    },
                    // A markup declaration or a processing instruction: the gates keep both out.
                    Some(b'!' | b'?') => return Err(Stop::Unsupported),
                    _ => {
                        pending.push(&mut parser, "<", false)?;
                        at += 1;
                    }
                },
                b'&' => {
                    let (decoded, length) = reference(bytes, at).ok_or(Stop::Unsupported)?;
                    pending.push(&mut parser, decoded, false)?;
                    at += length;
                }
                _ => {
                    let space = is_space(byte);
                    let from = at;
                    while let Some(&byte) = bytes.get(at)
                        && byte != b'<'
                        && byte != b'&'
                        && is_space(byte) == space
                    {
                        at += 1;
                    }
                    let piece = source.get(from..at).ok_or(Stop::Unsupported)?;
                    pending.push(&mut parser, piece, space)?;
                }
            }
        }
        pending.flush(&mut parser)?;
        Ok(Doc {
            nodes: parser.nodes,
        })
    }

    /// The parsed fragment: node 0's children are its top level.
    struct Doc {
        nodes: Vec<Node>,
    }

    impl Doc {
        fn kind(&self, id: usize) -> Option<&Kind> {
            self.nodes.get(id).map(|node| &node.kind)
        }

        fn element(&self, id: usize) -> Option<Tag> {
            match self.kind(id)? {
                Kind::Element(tag, _) => Some(*tag),
                _ => None,
            }
        }

        fn is(&self, id: usize, tag: Tag) -> bool {
            self.element(id) == Some(tag)
        }

        fn is_list(&self, id: usize) -> bool {
            self.element(id).is_some_and(Tag::list)
        }

        fn text(&self, id: usize) -> Option<&str> {
            match self.kind(id)? {
                Kind::Text(value) => Some(value),
                _ => None,
            }
        }

        /// `isText(node) && !node.value.trim()`.
        fn blank(&self, id: usize) -> bool {
            self.text(id).is_some_and(|value| js_trim(value).is_empty())
        }

        fn children(&self, id: usize) -> &[usize] {
            self.nodes
                .get(id)
                .map_or(&[][..], |node| node.children.as_slice())
        }

        /// The children that are not whitespace text.
        fn content(&self, id: usize) -> Vec<usize> {
            self.children(id)
                .iter()
                .copied()
                .filter(|&child| !self.blank(child))
                .collect()
        }

        fn attrs(&self, id: usize) -> &[Attr] {
            match self.kind(id) {
                Some(Kind::Element(_, attrs)) => attrs.as_slice(),
                _ => &[],
            }
        }

        /// `attribute(element, name)`.
        fn attr(&self, id: usize, name: &str) -> Option<&str> {
            self.attrs(id)
                .iter()
                .find(|attr| attr.name == name)
                .map(|attr| attr.value.as_str())
        }

        /// `attribute(element, name)` where JavaScript asks whether it is truthy.
        fn filled(&self, id: usize, name: &str) -> Option<&str> {
            self.attr(id, name).filter(|value| !value.is_empty())
        }

        /// `describe(element)`'s tag name.
        fn name(&self, id: usize) -> &'static str {
            self.element(id).map_or("", Tag::name)
        }

        /// `customStyle(element)`.
        fn custom_style(&self, id: usize) -> String {
            sanitize_style(self.attr(id, "style")).unwrap_or_default()
        }

        fn too_deep(&self) -> bool {
            let mut walk: Vec<(usize, usize)> = vec![(0, 0)];
            while let Some((id, depth)) = walk.pop() {
                if depth > WALK_DEPTH {
                    return true;
                }
                walk.extend(self.children(id).iter().map(|&child| (child, depth + 1)));
            }
            false
        }
    }

    // ----- JavaScript's strings and the regular expressions of blocks.ts and block-style.ts -----

    /// What `\s` matches and `String.prototype.trim` removes.
    fn is_js_space(c: char) -> bool {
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

    pub(super) fn js_trim(text: &str) -> &str {
        text.trim_matches(is_js_space)
    }

    fn skip_space(text: &str) -> &str {
        text.trim_start_matches(is_js_space)
    }

    /// `text` after an ASCII `prefix` matched as `/i` matches it.
    fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
        let head = text.as_bytes().get(..prefix.len())?;
        if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
            return None;
        }
        text.get(prefix.len()..)
    }

    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
    }

    /// `/<\s*(?:!doctype|\/?(?:html|head|body)\b)/i`.
    fn has_wrapper(html: &str) -> bool {
        html.match_indices('<').any(|(at, _)| {
            let Some(rest) = html.get(at + 1..) else {
                return false;
            };
            let rest = skip_space(rest);
            if strip_prefix_ignore_case(rest, "!doctype").is_some() {
                return true;
            }
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            ["html", "head", "body"].iter().any(|name| {
                strip_prefix_ignore_case(rest, name).is_some_and(|after| {
                    !after
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                })
            })
        })
    }

    /// `HREF.test(value.trim())`.
    fn href_ok(value: &str) -> bool {
        let value = js_trim(value);
        if ["http://", "https://", "mailto:", "tel:"]
            .iter()
            .any(|scheme| strip_prefix_ignore_case(value, scheme).is_some())
            || value == "#"
        {
            return true;
        }
        let Some(rest) = value.strip_prefix("{{") else {
            return false;
        };
        let rest = skip_space(rest);
        let length = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        if length == 0 || rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return false;
        }
        rest.get(length..)
            .is_some_and(|rest| skip_space(rest).starts_with("}}"))
    }

    /// `IMAGE_SRC.test(value.trim())`.
    fn image_src_ok(value: &str) -> bool {
        let value = js_trim(value);
        if let Some(rest) = value.strip_prefix("https://") {
            return !rest.is_empty()
                && !rest
                    .chars()
                    .any(|c| is_js_space(c) || matches!(c, '"' | '\'' | '<' | '>'));
        }
        value.strip_prefix("cid:").is_some_and(|id| {
            (1..=120).contains(&id.len())
                && id.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'@' | b'-')
                })
        })
    }

    /// `DIMENSION.test(value.trim())`.
    fn dimension_ok(value: &str) -> bool {
        let value = js_trim(value);
        let (number, percent) = match value.strip_suffix('%') {
            Some(number) => (number, true),
            None => (value, false),
        };
        let plain = digits(number) && !number.starts_with('0');
        if percent {
            (plain && number.len() <= 2) || number == "100"
        } else {
            plain && number.len() <= 4
        }
    }

    /// `/^\s*text-transform\s*:\s*uppercase\s*;?\s*$/i`.
    fn uppercase_only(value: &str) -> bool {
        let Some(rest) = strip_prefix_ignore_case(skip_space(value), "text-transform") else {
            return false;
        };
        let Some(rest) = skip_space(rest).strip_prefix(':') else {
            return false;
        };
        let Some(rest) = strip_prefix_ignore_case(skip_space(rest), "uppercase") else {
            return false;
        };
        let rest = skip_space(rest);
        skip_space(rest.strip_prefix(';').unwrap_or(rest)).is_empty()
    }

    /// `/text-transform\s*:\s*uppercase/i`.
    fn mentions_uppercase(style: &str) -> bool {
        let lower = style.to_ascii_lowercase();
        lower.match_indices("text-transform").any(|(at, found)| {
            lower
                .get(at + found.len()..)
                .and_then(|rest| skip_space(rest).strip_prefix(':'))
                .is_some_and(|rest| skip_space(rest).starts_with("uppercase"))
        })
    }

    /// block-style.ts `PX(...)`: `0`, or a decimal with `px`; what `parseFloat` makes of it.
    fn px(value: &str, negative: bool) -> Option<f64> {
        if value == "0" {
            return Some(0.0);
        }
        let number = value.strip_suffix("px")?;
        let unsigned = if negative {
            number.strip_prefix('-').unwrap_or(number)
        } else {
            number
        };
        let (whole, fraction) = match unsigned.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (unsigned, None),
        };
        if !digits(whole) || (whole.len() > 1 && whole.starts_with('0')) {
            return None;
        }
        if fraction.is_some_and(|fraction| !digits(fraction)) {
            return None;
        }
        number.parse::<f64>().ok()
    }

    /// `rgb(r, g, b)`'s channels as written; with `alpha`, `rgba(` and a fourth value pass too (block-style.ts color).
    fn rgb_channels(value: &str, alpha: bool) -> Option<[&str; 3]> {
        let rest = value.strip_prefix("rgb")?;
        let rest = if alpha {
            rest.strip_prefix('a').unwrap_or(rest)
        } else {
            rest
        };
        let mut rest = rest.strip_prefix('(')?;
        let mut channels = [""; 3];
        for (index, channel) in channels.iter_mut().enumerate() {
            rest = skip_space(rest);
            let length = rest.bytes().take_while(u8::is_ascii_digit).count();
            if length == 0 {
                return None;
            }
            *channel = rest.get(..length)?;
            rest = skip_space(rest.get(length..)?);
            if index < 2 {
                rest = rest.strip_prefix(',')?;
            }
        }
        if rest == ")" {
            return Some(channels);
        }
        if !alpha {
            return None;
        }
        let opacity = skip_space(rest.strip_prefix(',')?)
            .strip_suffix(')')?
            .trim_end_matches(is_js_space);
        let fraction = opacity
            .strip_prefix('0')
            .unwrap_or(opacity)
            .strip_prefix('.')
            .is_some_and(digits);
        (opacity == "0" || opacity == "1" || fraction).then_some(channels)
    }

    fn hex_color(value: &str) -> bool {
        value.strip_prefix('#').is_some_and(|hex| {
            (3..=8).contains(&hex.len()) && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    }

    /// block-style.ts `color`.
    fn color(value: &str) -> bool {
        hex_color(value)
            || rgb_channels(value, true).is_some_and(|channels| {
                channels.iter().all(|channel| {
                    channel.len() <= 3 && channel.parse::<u16>().is_ok_and(|level| level <= 255)
                })
            })
    }

    /// block-style.ts `spacing`.
    fn spacing(value: &str, exact: Option<usize>) -> bool {
        let parts: Vec<&str> = value
            .split(is_js_space)
            .filter(|part| !part.is_empty())
            .collect();
        let counted = match exact {
            Some(count) => parts.len() == count,
            None => (1..=4).contains(&parts.len()),
        };
        counted
            && parts
                .iter()
                .all(|part| px(part, false).is_some_and(|size| size.abs() <= 64.0))
    }

    fn at_most(value: &str, limit: f64) -> bool {
        px(value, false).is_some_and(|size| size <= limit)
    }

    /// block-style.ts `properties`: whether a lowercase property takes a lowercase value. No such property is false.
    fn style_value_ok(property: &str, value: &str) -> bool {
        match property {
            "color"
            | "border-color"
            | "border-top-color"
            | "border-right-color"
            | "border-bottom-color"
            | "border-left-color" => color(value),
            "background-color" => color(value) || value == "transparent",
            "font-size" => px(value, false).is_some_and(|size| (12.0..=48.0).contains(&size)),
            "font-weight" => matches!(value, "400" | "500" | "600" | "700" | "bold" | "normal"),
            "line-height" => {
                let unitless = match value.split_once('.') {
                    None => value == "1" || value == "2",
                    Some(("1", fraction)) => fraction.len() <= 2 && digits(fraction),
                    Some(("2", fraction)) => fraction == "0" || fraction == "00",
                    Some(_) => false,
                };
                let percent = value.strip_suffix('%').is_some_and(|number| {
                    number == "200"
                        || (number.len() == 3 && number.starts_with('1') && digits(number))
                });
                unitless
                    || percent
                    || px(value, false).is_some_and(|size| (12.0..=72.0).contains(&size))
            }
            "letter-spacing" => px(value, true).is_some_and(|size| (-2.0..=8.0).contains(&size)),
            "text-decoration" => matches!(value, "none" | "underline" | "line-through"),
            "padding" => spacing(value, None),
            "padding-top" | "padding-right" | "padding-bottom" | "padding-left" => {
                spacing(value, Some(1))
            }
            "border-radius"
            | "border-top-left-radius"
            | "border-top-right-radius"
            | "border-bottom-left-radius"
            | "border-bottom-right-radius" => at_most(value, 24.0),
            "border-width"
            | "border-top-width"
            | "border-right-width"
            | "border-bottom-width"
            | "border-left-width" => at_most(value, 4.0),
            "border-style"
            | "border-top-style"
            | "border-right-style"
            | "border-bottom-style"
            | "border-left-style" => matches!(value, "none" | "solid" | "dashed" | "dotted"),
            "width" | "height" => {
                value == "auto"
                    || value == "100%"
                    || value.strip_suffix('%').is_some_and(|number| {
                        digits(number) && !number.starts_with('0') && number.len() <= 2
                    })
                    || value.strip_suffix("px").is_some_and(|number| {
                        digits(number) && !number.starts_with('0') && number.len() <= 4
                    })
            }
            _ => false,
        }
    }

    /// block-style.ts `sanitizeBlockStyle`.
    fn sanitize_style(value: Option<&str>) -> Option<String> {
        let value = value?;
        let mut accepted = String::new();
        for declaration in value.split(';').map(js_trim) {
            if declaration.is_empty() {
                continue;
            }
            let separator = declaration.find(':').filter(|&at| at >= 1)?;
            let property = js_trim(declaration.get(..separator)?).to_lowercase();
            let candidate = js_trim(declaration.get(separator + 1..)?).to_lowercase();
            let forbidden = ["url", "var", "calc", "expression", "!important"]
                .iter()
                .any(|word| candidate.contains(word))
                || candidate.contains(['{', '}', '\\', '"', '\'', '<', '>']);
            if !style_value_ok(&property, &candidate) || forbidden {
                return None;
            }
            accepted.push_str(&property);
            accepted.push(':');
            accepted.push_str(&candidate);
            accepted.push(';');
        }
        (!accepted.is_empty()).then_some(accepted)
    }

    // ----- validateBlockHtml -----

    /// One of `allowAttributes`' tables: whether a value passes, or none for an attribute it does not hold.
    type Allowed = fn(&str, &str) -> Option<bool>;

    fn fail<T>(message: &str) -> Result<T, String> {
        Err(format!("{message}{NOTE}"))
    }

    fn alignment(value: &str) -> bool {
        matches!(value, "left" | "center" | "right")
    }

    fn safe_style(value: &str) -> bool {
        sanitize_style(Some(value)).is_some()
    }

    fn no_attributes(_name: &str, _value: &str) -> Option<bool> {
        None
    }

    fn style_attributes(name: &str, value: &str) -> Option<bool> {
        (name == "style").then(|| safe_style(value))
    }

    fn aligned_attributes(name: &str, value: &str) -> Option<bool> {
        match name {
            "align" => Some(alignment(value)),
            "style" => Some(safe_style(value)),
            _ => None,
        }
    }

    fn link_attributes(name: &str, value: &str) -> Option<bool> {
        match name {
            "href" => Some(href_ok(value)),
            "target" => Some(value == "_blank" || value == "_self"),
            "rel" => Some(true),
            "style" => Some(safe_style(value)),
            _ => None,
        }
    }

    fn span_attributes(name: &str, value: &str) -> Option<bool> {
        (name == "style").then(|| uppercase_only(value) || safe_style(value))
    }

    fn image_attributes(name: &str, value: &str) -> Option<bool> {
        match name {
            "src" => Some(image_src_ok(value)),
            "alt" => Some(true),
            "width" | "height" => Some(dimension_ok(value)),
            "align" => Some(alignment(value)),
            "style" => Some(safe_style(value)),
            _ => None,
        }
    }

    fn ordered_attributes(name: &str, value: &str) -> Option<bool> {
        match name {
            "start" => Some(value.len() <= 6 && digits(value)),
            "style" => Some(safe_style(value)),
            _ => None,
        }
    }

    fn button_attributes(name: &str, value: &str) -> Option<bool> {
        match name {
            "data-button" => Some(true),
            "href" => Some(href_ok(value)),
            "align" => Some(alignment(value)),
            "style" => Some(safe_style(value)),
            _ => None,
        }
    }

    fn columns_attributes(name: &str, value: &str) -> Option<bool> {
        (name == "data-columns").then_some(matches!(value, "2" | "3" | "4"))
    }

    fn column_attributes(name: &str, value: &str) -> Option<bool> {
        match name {
            "data-column" => Some(true),
            "style" => Some(safe_style(value)),
            _ => None,
        }
    }

    fn allow(doc: &Doc, id: usize, allowed: Allowed) -> Result<(), String> {
        for attr in doc.attrs(id) {
            match allowed(&attr.name, &attr.value) {
                None => {
                    return fail(&format!(
                        "Unsupported attribute {} on <{}>.",
                        attr.name,
                        doc.name(id)
                    ));
                }
                Some(false) => {
                    return fail(&format!(
                        "Invalid {} value on <{}>.",
                        attr.name,
                        doc.name(id)
                    ));
                }
                Some(true) => {}
            }
        }
        Ok(())
    }

    fn check_inline(doc: &Doc, parent: usize, node: usize, in_button: bool) -> Result<(), String> {
        if doc.text(node).is_some() {
            return Ok(());
        }
        let Some(tag) = doc.element(node) else {
            return fail(&format!(
                "Unsupported content inside <{}>.",
                doc.name(parent)
            ));
        };
        match tag {
            Tag::A => {
                if in_button {
                    return fail("Buttons cannot contain links.");
                }
                allow(doc, node, link_attributes)?;
                if doc.filled(node, "href").is_none() {
                    return fail("Links require an href.");
                }
            }
            Tag::Span => {
                allow(doc, node, span_attributes)?;
                if doc.filled(node, "style").is_none() {
                    return fail(
                        "<span> is only supported with style=\"text-transform:uppercase\".",
                    );
                }
            }
            Tag::Strong
            | Tag::B
            | Tag::Em
            | Tag::I
            | Tag::U
            | Tag::S
            | Tag::Code
            | Tag::Sup
            | Tag::Br => allow(doc, node, no_attributes)?,
            _ => {
                return fail(&format!(
                    "Unsupported <{}> inside <{}>.",
                    tag.name(),
                    doc.name(parent)
                ));
            }
        }
        for &child in doc.children(node) {
            check_inline(doc, node, child, in_button || tag == Tag::A)?;
        }
        Ok(())
    }

    fn check_inline_children(doc: &Doc, element: usize, in_button: bool) -> Result<(), String> {
        for &child in doc.children(element) {
            check_inline(doc, element, child, in_button)?;
        }
        Ok(())
    }

    fn check_image(doc: &Doc, element: usize) -> Result<(), String> {
        allow(doc, element, image_attributes)?;
        if doc.filled(element, "src").is_none() {
            return fail("Images require a src.");
        }
        if !doc.content(element).is_empty() {
            return fail("Images cannot contain content.");
        }
        Ok(())
    }

    fn check_paragraph(doc: &Doc, element: usize) -> Result<(), String> {
        allow(doc, element, aligned_attributes)?;
        check_inline_children(doc, element, false)
    }

    fn check_list(doc: &Doc, element: usize, depth: u32) -> Result<(), String> {
        allow(
            doc,
            element,
            if doc.is(element, Tag::Ol) {
                ordered_attributes
            } else {
                style_attributes
            },
        )?;
        for &child in doc.children(element) {
            if doc.blank(child) {
                continue;
            }
            if !doc.is(child, Tag::Li) {
                return fail(&format!(
                    "<{}> may only contain <li> items.",
                    doc.name(element)
                ));
            }
            allow(doc, child, style_attributes)?;
            for &item in doc.children(child) {
                if doc.is_list(item) {
                    if depth >= 3 {
                        return fail("Lists nest at most three levels.");
                    }
                    check_list(doc, item, depth + 1)?;
                } else if doc.is(item, Tag::P) {
                    check_paragraph(doc, item)?;
                } else {
                    check_inline(doc, child, item, false)?;
                }
            }
        }
        Ok(())
    }

    fn check_block(doc: &Doc, node: usize, in_column: bool) -> Result<(), String> {
        let tag = match doc.kind(node) {
            Some(Kind::Text(value)) => {
                if !js_trim(value).is_empty() {
                    return fail("Text must be inside a block such as <p>.");
                }
                return Ok(());
            }
            Some(Kind::Comment) => return fail("Comments are not supported."),
            Some(Kind::Element(tag, _)) => *tag,
            None => return fail("Unsupported markup in campaign content."),
        };
        match tag {
            Tag::H1 | Tag::H2 | Tag::H3 | Tag::P => check_paragraph(doc, node),
            Tag::Ul | Tag::Ol => check_list(doc, node, 1),
            Tag::Blockquote => {
                allow(doc, node, style_attributes)?;
                for &child in doc.children(node) {
                    if doc.is(child, Tag::P) {
                        check_paragraph(doc, child)?;
                    } else {
                        check_inline(doc, node, child, false)?;
                    }
                }
                Ok(())
            }
            Tag::Pre => {
                allow(doc, node, style_attributes)?;
                let code = match doc.content(node).as_slice() {
                    [only] if doc.is(*only, Tag::Code) => Some(*only),
                    _ => None,
                };
                let Some(code) = code.filter(|&code| {
                    doc.children(code)
                        .iter()
                        .all(|&child| doc.text(child).is_some())
                }) else {
                    return fail("Code blocks are <pre><code> with text only.");
                };
                allow(doc, code, no_attributes)
            }
            Tag::Hr => allow(doc, node, style_attributes),
            Tag::Img => check_image(doc, node),
            Tag::A => {
                if doc.attr(node, "data-button").is_some() {
                    allow(doc, node, button_attributes)?;
                    if doc.filled(node, "href").is_none() {
                        return fail("Buttons require an href.");
                    }
                    return check_inline_children(doc, node, true);
                }
                allow(doc, node, link_attributes)?;
                match doc.content(node).as_slice() {
                    [only] if doc.is(*only, Tag::Img) => check_image(doc, *only),
                    _ => fail(
                        "A top-level <a> must be a button (<a data-button href>) or wrap a single <img>.",
                    ),
                }
            }
            Tag::Div => {
                let Some(count) = doc.attr(node, "data-columns") else {
                    return fail("<div> is only supported as data-columns / data-column layout.");
                };
                if in_column {
                    return fail("Columns cannot be nested.");
                }
                allow(doc, node, columns_attributes)?;
                let columns = doc.content(node);
                let expected = count.parse::<usize>().ok();
                if Some(columns.len()) != expected
                    || columns.iter().any(|&column| {
                        !doc.is(column, Tag::Div) || doc.attr(column, "data-column").is_none()
                    })
                {
                    return fail(&format!(
                        "data-columns=\"{count}\" requires exactly {count} <div data-column> children."
                    ));
                }
                for column in columns {
                    allow(doc, column, column_attributes)?;
                    for &child in doc.children(column) {
                        check_block(doc, child, true)?;
                    }
                }
                Ok(())
            }
            Tag::Section => {
                if in_column {
                    return fail("Styled sections cannot be nested inside columns.");
                }
                allow(doc, node, style_attributes)?;
                for &child in doc.children(node) {
                    if doc.is(child, Tag::Section) {
                        return fail("Styled sections cannot be nested.");
                    }
                    check_block(doc, child, false)?;
                }
                Ok(())
            }
            _ => fail(&format!(
                "Unsupported <{}> in campaign content.",
                tag.name()
            )),
        }
    }

    // ----- renderBlockHtml -----

    macro_rules! base {
        () => {
            "font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;"
        };
    }

    const BUTTON: &str = "#181818";
    const STYLE_P: &str = concat!(base!(), "font-size:16px;line-height:1.6;margin:0 0 16px;");
    const STYLE_H1: &str = concat!(
        base!(),
        "font-size:26px;line-height:1.25;font-weight:600;margin:0 0 20px;"
    );
    const STYLE_H2: &str = concat!(
        base!(),
        "font-size:22px;line-height:1.3;font-weight:600;margin:24px 0 12px;"
    );
    const STYLE_H3: &str = concat!(
        base!(),
        "font-size:18px;line-height:1.4;font-weight:600;margin:20px 0 12px;"
    );
    const STYLE_LI: &str = concat!(base!(), "font-size:16px;line-height:1.6;margin:0 0 6px;");
    const STYLE_LIST: &str = "margin:0 0 16px;padding-left:24px;";
    const STYLE_BLOCKQUOTE: &str = "margin:0 0 16px;padding:12px 16px 4px 19px;background-color:#f4f4f4;border-radius:4px;color:#595959;";
    const STYLE_PRE: &str = "margin:0 0 16px;padding:14px 16px;background:#f4f4f4;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere;color:#181818;";
    const STYLE_CODE: &str = "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:0.92em;background:#f4f4f4;padding:1px 4px;border-radius:3px;";
    const STYLE_HR: &str = "border:0;border-top:1px solid #e2e2e2;margin:24px 0;";
    const STYLE_IMG: &str = "display:block;max-width:100%;height:auto;border:0;margin:0 0 16px;";
    const STYLE_LINK: &str = "color:#3156c7;text-decoration:underline;";
    const STYLE_BUTTON: &str = concat!(
        base!(),
        "display:inline-block;font-size:15px;font-weight:500;line-height:1;background-color:#181818;color:#ffffff;padding:12px 20px;border-radius:4px;text-decoration:none;"
    );
    const DOCUMENT_HEAD: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>";
    const DOCUMENT_BODY: &str = concat!(
        "</title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;",
        base!(),
        "font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n"
    );
    const DOCUMENT_END: &str = "\n</td></tr></table></td></tr></table></body></html>";
    /// The full-width table a button, columns and a styled section each start with.
    const ROW_TABLE: &str = "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;margin:0 0 16px\"><tr>";

    /// blocks.ts `escape`.
    fn escape_into(value: &str, out: &mut String) {
        for c in value.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                other => out.push(other),
            }
        }
    }

    fn escape(value: &str) -> String {
        let mut escaped = String::with_capacity(value.len());
        escape_into(value, &mut escaped);
        escaped
    }

    /// renderInline, written onto `out`.
    fn render_inline(doc: &Doc, node: usize, out: &mut String) {
        if let Some(value) = doc.text(node) {
            escape_into(value, out);
            return;
        }
        let Some(tag) = doc.element(node) else {
            return;
        };
        let close = match tag {
            Tag::Strong | Tag::B => {
                out.push_str("<strong>");
                "</strong>"
            }
            Tag::Em | Tag::I => {
                out.push_str("<em>");
                "</em>"
            }
            Tag::U => {
                out.push_str("<u>");
                "</u>"
            }
            Tag::S => {
                out.push_str("<s>");
                "</s>"
            }
            Tag::Sup => {
                out.push_str("<sup>");
                "</sup>"
            }
            Tag::Code => {
                out.push_str(&format!("<code style=\"{STYLE_CODE}\">"));
                "</code>"
            }
            Tag::Br => {
                out.push_str("<br>");
                return;
            }
            Tag::Span => {
                let style = if mentions_uppercase(doc.attr(node, "style").unwrap_or("")) {
                    "text-transform:uppercase".to_owned()
                } else {
                    escape(&doc.custom_style(node))
                };
                out.push_str(&format!("<span style=\"{style}\">"));
                "</span>"
            }
            Tag::A => {
                let target = doc
                    .filled(node, "target")
                    .map_or_else(String::new, |target| {
                        format!(" target=\"{}\" rel=\"noopener noreferrer\"", escape(target))
                    });
                out.push_str(&format!(
                    "<a href=\"{}\"{target} style=\"{STYLE_LINK}{}\">",
                    escape(doc.attr(node, "href").unwrap_or("")),
                    escape(&doc.custom_style(node))
                ));
                "</a>"
            }
            _ => "",
        };
        inline_children(doc, node, out);
        out.push_str(close);
    }

    fn inline_children(doc: &Doc, element: usize, out: &mut String) {
        for &child in doc.children(element) {
            render_inline(doc, child, out);
        }
    }

    fn align_style(doc: &Doc, element: usize) -> String {
        match doc.filled(element, "align") {
            Some(value) if value != "left" => format!("text-align:{value};"),
            _ => String::new(),
        }
    }

    /// blocks.ts `legacyColor`.
    fn legacy_color(value: &str) -> String {
        if let Some(channels) = rgb_channels(value, false) {
            let levels: Option<Vec<u32>> = channels
                .iter()
                .map(|channel| channel.parse::<u32>().ok())
                .collect();
            if let Some(levels) = levels {
                return levels
                    .iter()
                    .fold("#".to_owned(), |hex, level| format!("{hex}{level:02x}"));
            }
        }
        if hex_color(value) {
            value.to_owned()
        } else {
            BUTTON.to_owned()
        }
    }

    fn render_image(doc: &Doc, element: usize, link: Option<usize>, out: &mut String) {
        let width = doc
            .attr(element, "width")
            .map(js_trim)
            .filter(|width| !width.is_empty());
        let height = doc
            .attr(element, "height")
            .map(js_trim)
            .filter(|height| !height.is_empty());
        let size = width.map_or_else(String::new, |width| {
            if width.ends_with('%') {
                format!("width:{width};")
            } else {
                format!("width:{width}px;")
            }
        });
        let margin = match doc.attr(element, "align") {
            Some("center") => "margin:0 auto 16px;",
            Some("right") => "margin:0 0 16px auto;",
            _ => "",
        };
        let pixels = |name: &str, value: Option<&str>| {
            value
                .filter(|value| !value.ends_with('%'))
                .map_or_else(String::new, |value| format!(" {name}=\"{value}\""))
        };
        if let Some(link) = link {
            out.push_str(&format!(
                "<a href=\"{}\" style=\"display:block;text-decoration:none\">",
                escape(doc.attr(link, "href").unwrap_or(""))
            ));
        }
        out.push_str(&format!(
            "<img src=\"{}\" alt=\"{}\"{}{} style=\"{STYLE_IMG}{size}{margin}{}\">",
            escape(doc.attr(element, "src").unwrap_or("")),
            escape(doc.attr(element, "alt").unwrap_or("")),
            pixels("width", width),
            pixels("height", height),
            escape(&doc.custom_style(element))
        ));
        if link.is_some() {
            out.push_str("</a>");
        }
    }

    /// blocks.ts `inheritedListStyle`.
    fn inherited_list_style(style: &str) -> String {
        style
            .split(';')
            .filter(|declaration| {
                declaration
                    .find(':')
                    .filter(|&at| at > 0)
                    .is_some_and(|at| {
                        declaration.get(..at).is_some_and(|property| {
                            matches!(
                                js_trim(property).to_lowercase().as_str(),
                                "color"
                                    | "font-size"
                                    | "font-weight"
                                    | "line-height"
                                    | "letter-spacing"
                                    | "text-decoration"
                            )
                        })
                    })
            })
            .map(|declaration| format!("{declaration};"))
            .collect()
    }

    fn render_list(doc: &Doc, element: usize, inherited: &str, out: &mut String) {
        let own = doc.custom_style(element);
        let item_inherited = format!("{inherited}{}", inherited_list_style(&own));
        let start = doc
            .filled(element, "start")
            .map_or_else(String::new, |start| format!(" start=\"{}\"", escape(start)));
        let name = doc.name(element);
        out.push_str(&format!(
            "<{name}{start} style=\"{STYLE_LIST}{}\">",
            escape(&own)
        ));
        for &item in doc.children(element) {
            if !doc.is(item, Tag::Li) {
                continue;
            }
            out.push_str(&format!(
                "<li style=\"{STYLE_LI}{}{}\">",
                escape(&item_inherited),
                escape(&doc.custom_style(item))
            ));
            for &child in doc.children(item) {
                if doc.is_list(child) {
                    render_list(doc, child, &item_inherited, out);
                } else if doc.is(child, Tag::P) {
                    inline_children(doc, child, out);
                } else {
                    render_inline(doc, child, out);
                }
            }
            out.push_str("</li>");
        }
        out.push_str(&format!("</{name}>"));
    }

    /// The value of a declaration in a sanitized style: `/(?:^|;)property:([^;]+)/`.
    fn declared<'a>(style: &'a str, property: &str) -> Option<&'a str> {
        style.split(';').find_map(|declaration| {
            declaration
                .strip_prefix(property)
                .and_then(|rest| rest.strip_prefix(':'))
                .filter(|value| !value.is_empty())
        })
    }

    /// `${(100 - 4 * (columns - 1)) / columns}%` for the column counts validateBlockHtml lets through.
    fn column_width(columns: usize) -> &'static str {
        match columns {
            2 => "48%",
            3 => "30.666666666666668%",
            _ => "22%",
        }
    }

    fn render_blocks(doc: &Doc, element: usize, out: &mut String) {
        for &child in doc.children(element) {
            render_block(doc, child, out);
        }
    }

    /// renderBlock, written onto `out`.
    fn render_block(doc: &Doc, node: usize, out: &mut String) {
        let Some(tag) = doc.element(node) else {
            return;
        };
        let name = tag.name();
        let custom = doc.custom_style(node);
        match tag {
            Tag::H1 | Tag::H2 | Tag::H3 | Tag::P => {
                let style = match tag {
                    Tag::H1 => STYLE_H1,
                    Tag::H2 => STYLE_H2,
                    Tag::H3 => STYLE_H3,
                    _ => STYLE_P,
                };
                out.push_str(&format!(
                    "<{name} style=\"{style}{}{}\">",
                    align_style(doc, node),
                    escape(&custom)
                ));
                let before = out.len();
                inline_children(doc, node, out);
                if out.len() == before {
                    out.push_str("<br>");
                }
                out.push_str(&format!("</{name}>"));
            }
            Tag::Ul | Tag::Ol => render_list(doc, node, "", out),
            Tag::Blockquote => {
                out.push_str(&format!(
                    "<blockquote style=\"{STYLE_BLOCKQUOTE}{}\">",
                    escape(&custom)
                ));
                for &child in doc.children(node) {
                    if doc.is(child, Tag::P) {
                        out.push_str(&format!(
                            "<p style=\"{STYLE_P}margin:0 0 8px;color:inherit;{}{}\">",
                            align_style(doc, child),
                            escape(&doc.custom_style(child))
                        ));
                        inline_children(doc, child, out);
                        out.push_str("</p>");
                    } else {
                        render_inline(doc, child, out);
                    }
                }
                out.push_str("</blockquote>");
            }
            Tag::Pre => {
                out.push_str(&format!("<pre style=\"{STYLE_PRE}{}\">", escape(&custom)));
                if let Some(code) = doc
                    .children(node)
                    .iter()
                    .copied()
                    .find(|&child| doc.is(child, Tag::Code))
                {
                    inline_children(doc, code, out);
                }
                out.push_str("</pre>");
            }
            Tag::Hr => out.push_str(&format!("<hr style=\"{STYLE_HR}{}\">", escape(&custom))),
            Tag::Img => render_image(doc, node, None, out),
            Tag::A => {
                if doc.attr(node, "data-button").is_some() {
                    let align = doc.attr(node, "align").unwrap_or("left");
                    let background = declared(&custom, "background-color").unwrap_or(BUTTON);
                    let radius = declared(&custom, "border-radius").unwrap_or("4px");
                    let position = match align {
                        "left" => String::new(),
                        "center" => format!(" align=\"{align}\" style=\"margin:0 auto\""),
                        _ => format!(" align=\"{align}\" style=\"margin:0 0 0 auto\""),
                    };
                    out.push_str(&format!(
                        "{ROW_TABLE}<td align=\"{align}\" style=\"text-align:{align}\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"{position}><tr><td bgcolor=\"{}\" style=\"border-radius:{};background-color:{}\"><a href=\"{}\" style=\"{STYLE_BUTTON}{}\">",
                        escape(&legacy_color(background)),
                        escape(radius),
                        escape(background),
                        escape(doc.attr(node, "href").unwrap_or("")),
                        escape(&custom)
                    ));
                    inline_children(doc, node, out);
                    out.push_str("</a></td></tr></table></td></tr></table>");
                } else if let Some(image) = doc
                    .children(node)
                    .iter()
                    .copied()
                    .find(|&child| doc.is(child, Tag::Img))
                {
                    render_image(doc, image, Some(node), out);
                }
            }
            Tag::Div => {
                let columns: Vec<usize> = doc
                    .children(node)
                    .iter()
                    .copied()
                    .filter(|&child| doc.is(child, Tag::Div))
                    .collect();
                let width = column_width(columns.len());
                out.push_str(ROW_TABLE);
                for (index, &column) in columns.iter().enumerate() {
                    if index > 0 {
                        out.push_str(
                            "<td width=\"4%\" style=\"width:4%;font-size:0;line-height:0\">&nbsp;</td>",
                        );
                    }
                    out.push_str(&format!(
                        "<td width=\"{width}\" valign=\"top\" style=\"width:{width};vertical-align:top;{}\">",
                        escape(&doc.custom_style(column))
                    ));
                    render_blocks(doc, column, out);
                    out.push_str("</td>");
                }
                out.push_str("</tr></table>");
            }
            Tag::Section => {
                out.push_str(&format!("{ROW_TABLE}<td style=\"{}\">", escape(&custom)));
                render_blocks(doc, node, out);
                out.push_str("</td></tr></table>");
            }
            _ => {}
        }
    }
    // ----- renderBlockText -----

    /// `value.replace(/\s+/g, ' ')`.
    fn collapse_space(value: &str) -> String {
        let mut collapsed = String::with_capacity(value.len());
        let mut spaced = false;
        for c in value.chars() {
            if is_js_space(c) {
                if !spaced {
                    collapsed.push(' ');
                }
                spaced = true;
            } else {
                collapsed.push(c);
                spaced = false;
            }
        }
        collapsed
    }

    fn text_inline(doc: &Doc, node: usize) -> String {
        if let Some(value) = doc.text(node) {
            return collapse_space(value);
        }
        let Some(tag) = doc.element(node) else {
            return String::new();
        };
        let inner = text_inline_children(doc, node);
        match tag {
            Tag::Br => "\n".to_owned(),
            Tag::A => {
                let url = doc.attr(node, "href").unwrap_or("");
                let label = js_trim(&inner);
                if !label.is_empty() && label != url {
                    format!("{inner} ({url})")
                } else {
                    url.to_owned()
                }
            }
            _ => inner,
        }
    }

    fn text_inline_children(doc: &Doc, element: usize) -> String {
        doc.children(element)
            .iter()
            .map(|&child| text_inline(doc, child))
            .collect()
    }

    fn text_blocks(doc: &Doc, element: usize, indent: &str) -> String {
        doc.children(element)
            .iter()
            .map(|&child| text_block(doc, child, indent))
            .collect()
    }

    fn text_block(doc: &Doc, node: usize, indent: &str) -> String {
        let Some(tag) = doc.element(node) else {
            return String::new();
        };
        match tag {
            Tag::H1 | Tag::H2 | Tag::H3 | Tag::P => {
                format!("{indent}{}\n\n", js_trim(&text_inline(doc, node)))
            }
            Tag::Ul | Tag::Ol => {
                // `Number(start ?? '1') || 1`.
                let mut index = doc
                    .attr(node, "start")
                    .map_or(Some(1), |start| start.parse::<u64>().ok())
                    .filter(|&start| start != 0)
                    .unwrap_or(1);
                let nested_indent = format!("{indent}  ");
                let mut list = String::new();
                for &item in doc.children(node) {
                    if !doc.is(item, Tag::Li) {
                        continue;
                    }
                    let marker = if tag == Tag::Ol {
                        index += 1;
                        format!("{}. ", index - 1)
                    } else {
                        "- ".to_owned()
                    };
                    let own: String = doc
                        .children(item)
                        .iter()
                        .filter(|&&child| !doc.is_list(child))
                        .map(|&child| text_inline(doc, child))
                        .collect();
                    let nested: String = doc
                        .children(item)
                        .iter()
                        .filter(|&&child| doc.is_list(child))
                        .map(|&child| text_block(doc, child, &nested_indent))
                        .collect();
                    list.push_str(&format!("{indent}{marker}{}\n{nested}", js_trim(&own)));
                }
                if indent.is_empty() {
                    list.push('\n');
                }
                list
            }
            Tag::Blockquote => {
                let mut quote: String = doc
                    .children(node)
                    .iter()
                    .map(|&child| format!("{indent}> {}\n", js_trim(&text_inline(doc, child))))
                    .collect();
                quote.push('\n');
                quote
            }
            Tag::Pre => {
                let mut code = String::new();
                for &child in doc.children(node) {
                    if doc.element(child).is_some() {
                        for &inner in doc.children(child) {
                            code.push_str(doc.text(inner).unwrap_or(""));
                        }
                    }
                }
                code.push_str("\n\n");
                code
            }
            Tag::Hr => format!("{indent}----------\n\n"),
            Tag::Img => {
                let alt = doc
                    .attr(node, "alt")
                    .map(js_trim)
                    .filter(|alt| !alt.is_empty());
                let src = doc.attr(node, "src").unwrap_or("");
                match (src.starts_with("cid:"), alt) {
                    (true, Some(alt)) => format!("{indent}[{alt}]\n\n"),
                    (true, None) => String::new(),
                    (false, Some(alt)) => format!("{indent}[{alt}] {src}\n\n"),
                    (false, None) => format!("{indent}{src}\n\n"),
                }
            }
            Tag::A => {
                let url = doc.attr(node, "href").unwrap_or("");
                let image = doc
                    .children(node)
                    .iter()
                    .copied()
                    .find(|&child| doc.is(child, Tag::Img));
                match image {
                    Some(image) => {
                        match doc
                            .attr(image, "alt")
                            .map(js_trim)
                            .filter(|alt| !alt.is_empty())
                        {
                            Some(alt) => format!("{indent}[{alt}] {url}\n\n"),
                            None => format!("{indent}{url}\n\n"),
                        }
                    }
                    None => format!(
                        "{indent}{}: {url}\n\n",
                        js_trim(&text_inline_children(doc, node))
                    ),
                }
            }
            Tag::Div => doc
                .children(node)
                .iter()
                .filter(|&&child| doc.is(child, Tag::Div))
                .map(|&column| text_blocks(doc, column, indent))
                .collect(),
            Tag::Section => text_blocks(doc, node, indent),
            _ => String::new(),
        }
    }

    /// `.replace(/\n{3,}/g, '\n\n')`.
    fn collapse_breaks(text: &str) -> String {
        let mut collapsed = String::with_capacity(text.len());
        let mut breaks = 0;
        for c in text.chars() {
            if c == '\n' {
                breaks += 1;
                if breaks <= 2 {
                    collapsed.push(c);
                }
            } else {
                breaks = 0;
                collapsed.push(c);
            }
        }
        collapsed
    }

    /// validateBlockHtml(html), then renderBlockHtml(html, { title }) and renderBlockText(html), on one parse.
    pub(super) fn render(html: &str, title: &str) -> Result<Rendered, Refusal> {
        render_checked(html, title, false)
    }

    pub(super) fn render_checked(
        html: &str,
        title: &str,
        complete: bool,
    ) -> Result<Rendered, Refusal> {
        if has_wrapper(html) {
            return Err(Refusal::Content(format!("{WRAPPERS}{NOTE}")));
        }
        let source = html.replace("\r\n", "\n").replace('\r', "\n");
        let doc = match parse(&source) {
            Ok(doc) => doc,
            Err(Stop::Budget) => return Err(Refusal::Content(format!("{COMPLEXITY}{NOTE}"))),
            Err(Stop::Unsupported) => return Err(Refusal::Unsupported),
        };
        if doc.too_deep() {
            return Err(Refusal::Unsupported);
        }
        for &node in doc.children(0) {
            check_block(&doc, node, false).map_err(Refusal::Content)?;
        }
        if complete {
            let mut pending: Vec<usize> = doc.children(0).to_vec();
            while let Some(node) = pending.pop() {
                if let Some(Kind::Element(tag, _)) = doc.kind(node) {
                    if *tag == Tag::A && doc.attr(node, "href").is_some_and(|v| js_trim(v) == "#") {
                        return Err(Refusal::Content(format!(
                            "A link or button still has the # placeholder; set its URL.{NOTE}"
                        )));
                    }
                    pending.extend_from_slice(doc.children(node));
                }
            }
        }
        let mut html = String::with_capacity(source.len() * 4 + 2048);
        html.push_str(DOCUMENT_HEAD);
        escape_into(title, &mut html);
        html.push_str(DOCUMENT_BODY);
        // `fragment.childNodes.map(renderBlock).join('\n')`: text between blocks renders as nothing, and still joins.
        for (index, &node) in doc.children(0).iter().enumerate() {
            if index > 0 {
                html.push('\n');
            }
            render_block(&doc, node, &mut html);
        }
        html.push_str(DOCUMENT_END);
        let text = text_blocks(&doc, 0, "");
        Ok(Rendered {
            html,
            text: js_trim(&collapse_breaks(&text)).to_owned(),
        })
    }

    /// `mime.ts withPreheader` (renderer version 2) right after the rendered `<body ...>` start tag.
    pub(super) fn insert_preheader(html: &str, preview_text: &str) -> String {
        let preheader = format!(
            "<div data-bane-preview=\"true\" data-skip-in-text=\"true\" style=\"display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all\">{}</div>",
            escaped(preview_text)
        );
        let offset = html
            .find("</head><body")
            .and_then(|at| {
                let body_start = at + "</head>".len();
                html.get(body_start..)
                    .and_then(|rest| rest.find('>'))
                    .map(|end| body_start + end + 1)
            })
            .unwrap_or(0);
        let mut out = String::with_capacity(html.len() + preheader.len());
        out.push_str(&html[..offset]);
        out.push_str(&preheader);
        out.push_str(&html[offset..]);
        out
    }

    // ----- front-door.ts footerParts -----

    /// mime.ts `escaped`.
    fn escaped(value: &str) -> String {
        let mut escaped = String::with_capacity(value.len());
        for c in value.chars() {
            match c {
                '&' => escaped.push_str("&amp;"),
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                '"' => escaped.push_str("&quot;"),
                '\'' => escaped.push_str("&#39;"),
                other => escaped.push(other),
            }
        }
        escaped
    }

    /// outbound-content.ts `unsubscribePageLink` for the pages the campaign statement's gate keeps: a lowercase
    /// `https://` host of plain labels with a path the URL parser leaves as written, and no query or fragment.
    /// `new URL(page).href` is then the page, with `/` for an empty path. None for any other page.
    pub(super) fn unsubscribe_page_link(page: &str, token: &str) -> Option<String> {
        let rest = page.strip_prefix("https://")?;
        let (host, path) = match rest.find('/') {
            Some(at) => (rest.get(..at)?, rest.get(at..)?),
            None => (rest, "/"),
        };
        let labels: Vec<&str> = host.split('.').collect();
        let plain = |label: &&str| {
            let bytes = label.as_bytes();
            let edge = |byte: Option<&u8>| {
                byte.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            };
            edge(bytes.first())
                && edge(bytes.last())
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
                && !label.starts_with("xn--")
        };
        let top = labels.last()?;
        if labels.len() < 2
            || !labels.iter().all(plain)
            || top.len() < 2
            || !top.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        {
            return None;
        }
        let written = path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_~!$&()*+,;=:@%.-".contains(&byte));
        if !written || path.contains("/.") || path.to_ascii_lowercase().contains("%2e") {
            return None;
        }
        Some(format!("https://{host}{path}?unsubscribe_token={token}"))
    }

    /// Where the footer goes: `/<\/td>\s*<\/tr>\s*<\/table>\s*<\/td>\s*<\/tr>\s*<\/table>\s*<\/body>/i`.
    fn footer_slot(html: &str) -> Option<usize> {
        const CLOSING: [&str; 7] = [
            "</td>", "</tr>", "</table>", "</td>", "</tr>", "</table>", "</body>",
        ];
        let lower = html.to_ascii_lowercase();
        lower.match_indices("</td>").map(|(at, _)| at).find(|&at| {
            let mut rest = lower.get(at..).unwrap_or("");
            CLOSING.iter().enumerate().all(|(index, part)| {
                if index > 0 {
                    rest = skip_space(rest);
                }
                match rest.strip_prefix(part) {
                    Some(after) => {
                        rest = after;
                        true
                    }
                    None => false,
                }
            })
        })
    }

    /// footerParts(rendered, url, footer) for a rendering that has HTML. `Unsupported` for an unsubscribe page the
    /// gate hands to TypeScript.
    pub(super) fn add_footer(
        rendered: &mut Rendered,
        url: &str,
        footer: &Footer<'_>,
    ) -> Result<(), Refusal> {
        let link = if footer.required_notice {
            None
        } else {
            match footer.unsubscribe_page_url.filter(|page| !page.is_empty()) {
                Some(page) => {
                    let token = url.rsplit('/').next().unwrap_or(url);
                    Some(unsubscribe_page_link(page, token).ok_or(Refusal::Unsupported)?)
                }
                None => Some(url.to_owned()),
            }
        };
        let lines: Vec<&str> = footer
            .postal_address
            .filter(|address| !address.is_empty())
            .map_or_else(Vec::new, |address| address.split('\n').collect());
        if link.is_none() && lines.is_empty() {
            return Ok(());
        }
        const STYLE: &str = "font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.5;color:#595959";
        let mut html = String::new();
        if let Some(link) = &link {
            html.push_str(&format!(
                "<p style=\"{STYLE};margin:24px 0 0\"><a href=\"{}\" style=\"color:#595959;text-decoration:underline\">Unsubscribe</a></p>",
                escaped(link)
            ));
        }
        if !lines.is_empty() {
            let address: Vec<String> = lines.iter().map(|line| escaped(line)).collect();
            html.push_str(&format!(
                "<p style=\"{STYLE};margin:{}px 0 0\">{}</p>",
                if link.is_some() { 8 } else { 24 },
                address.join("<br>")
            ));
        }
        match footer_slot(&rendered.html) {
            Some(at) if rendered.html.is_char_boundary(at) => rendered.html.insert_str(at, &html),
            _ => rendered.html.push_str(&html),
        }
        let mut text: Vec<String> = Vec::new();
        if let Some(link) = &link {
            text.push(format!("Unsubscribe: {link}"));
        }
        text.extend(lines.iter().map(|line| (*line).to_owned()));
        rendered.text.push_str("\n\n");
        rendered.text.push_str(&text.join("\n"));
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // What api/src/campaigns/blocks.ts renderBlockHtml and renderBlockText return for each source.
        const A_SOURCE: &str = "<h1 align=\"center\">Hi &amp; bye</h1>\n<p>Read <a href=\"https://example.com/a?b=1&amp;c=2\" target=\"_blank\">this</a> <b>now</b><br>ok</p><ul style=\"color:#333\"><li>one<ol start=\"3\"><li>deep</li></ol></li><li><p>two</p></li></ul>";
        const A_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>Sale &amp; &quot;more&quot;</title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n<h1 style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:26px;line-height:1.25;font-weight:600;margin:0 0 20px;text-align:center;\">Hi &amp; bye</h1>\n\n<p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">Read <a href=\"https://example.com/a?b=1&amp;c=2\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"color:#3156c7;text-decoration:underline;\">this</a> <strong>now</strong><br>ok</p>\n<ul style=\"margin:0 0 16px;padding-left:24px;color:#333;\"><li style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 6px;color:#333;\">one<ol start=\"3\" style=\"margin:0 0 16px;padding-left:24px;\"><li style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 6px;color:#333;\">deep</li></ol></li><li style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 6px;color:#333;\">two</li></ul>\n</td></tr></table></td></tr></table></body></html>";
        const A_TEXT: &str = "Hi & bye\n\nRead this (https://example.com/a?b=1&c=2) now\nok\n\n- one\n  3. deep\n- two";
        const B_SOURCE: &str = "<blockquote><p>q</p>tail</blockquote><pre>\n<code>a &lt; b</code></pre><hr><img src=\"cid:logo\" alt=\"Logo\" width=\"50%\" align=\"center\"><a data-button href=\"{{ url }}\" align=\"center\" style=\"background-color:rgb(1, 2, 3);border-radius:8px\">Go</a>";
        const B_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title></title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n<blockquote style=\"margin:0 0 16px;padding:12px 16px 4px 19px;background-color:#f4f4f4;border-radius:4px;color:#595959;\"><p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;margin:0 0 8px;color:inherit;\">q</p>tail</blockquote>\n<pre style=\"margin:0 0 16px;padding:14px 16px;background:#f4f4f4;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere;color:#181818;\">a &lt; b</pre>\n<hr style=\"border:0;border-top:1px solid #e2e2e2;margin:24px 0;\">\n<img src=\"cid:logo\" alt=\"Logo\" style=\"display:block;max-width:100%;height:auto;border:0;margin:0 0 16px;width:50%;margin:0 auto 16px;\">\n<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;margin:0 0 16px\"><tr><td align=\"center\" style=\"text-align:center\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" align=\"center\" style=\"margin:0 auto\"><tr><td bgcolor=\"#010203\" style=\"border-radius:8px;background-color:rgb(1, 2, 3)\"><a href=\"{{ url }}\" style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;display:inline-block;font-size:15px;font-weight:500;line-height:1;background-color:#181818;color:#ffffff;padding:12px 20px;border-radius:4px;text-decoration:none;background-color:rgb(1, 2, 3);border-radius:8px;\">Go</a></td></tr></table></td></tr></table>\n</td></tr></table></td></tr></table></body></html>";
        const B_TEXT: &str = "> q\n> tail\n\na < b\n\n----------\n\n[Logo]\n\nGo: {{ url }}";
        const C_SOURCE: &str = "<div data-columns=\"3\"><div data-column><p>1</p></div><div data-column><p>2</p></div><div data-column style=\"padding:4px\"><p>3</p></div></div><section style=\"padding:8px\"><p><span style=\"text-transform:uppercase\">x</span></p></section>";
        const C_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>T</title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;margin:0 0 16px\"><tr><td width=\"30.666666666666668%\" valign=\"top\" style=\"width:30.666666666666668%;vertical-align:top;\"><p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">1</p></td><td width=\"4%\" style=\"width:4%;font-size:0;line-height:0\">&nbsp;</td><td width=\"30.666666666666668%\" valign=\"top\" style=\"width:30.666666666666668%;vertical-align:top;\"><p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">2</p></td><td width=\"4%\" style=\"width:4%;font-size:0;line-height:0\">&nbsp;</td><td width=\"30.666666666666668%\" valign=\"top\" style=\"width:30.666666666666668%;vertical-align:top;padding:4px;\"><p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">3</p></td></tr></table>\n<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;margin:0 0 16px\"><tr><td style=\"padding:8px;\"><p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\"><span style=\"text-transform:uppercase\">x</span></p></td></tr></table>\n</td></tr></table></td></tr></table></body></html>";
        const C_TEXT: &str = "1\n\n2\n\n3\n\nx";
        const D_SOURCE: &str = "<p><b>bold<i>both</b>italic</i></p><p>one<p>two<a href=\"https://a.example\">x<a href=\"https://b.example\">y</a></p>";
        const D_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>T</title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n<p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\"><strong>bold<em>both</em></strong><em>italic</em></p>\n<p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">one</p>\n<p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">two<a href=\"https://a.example\" style=\"color:#3156c7;text-decoration:underline;\">x</a><a href=\"https://b.example\" style=\"color:#3156c7;text-decoration:underline;\">y</a></p>\n</td></tr></table></td></tr></table></body></html>";
        const D_TEXT: &str =
            "boldbothitalic\n\none\n\ntwox (https://a.example)y (https://b.example)";
        const P_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>T</title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n<p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">Hi</p>\n</td></tr></table></td></tr></table></body></html>";
        const FOOTED_HTML: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light\"><meta name=\"supported-color-schemes\" content=\"light\"><title>T</title><style>@media (prefers-color-scheme: dark){li::marker{color:#c4c4c4}}</style></head><body style=\"margin:0;padding:0;background-color:#ffffff;font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;-webkit-text-size-adjust:100%\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\" style=\"width:100%;background-color:#ffffff\"><tr><td align=\"center\" style=\"padding:0\"><table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"600\" style=\"width:100%;max-width:600px\"><tr><td style=\"padding:24px;text-align:left\">\n<p style=\"font-family:Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;letter-spacing:-0.01em;color:#181818;font-size:16px;line-height:1.6;margin:0 0 16px;\">Hi</p>\n<p style=\"font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.5;color:#595959;margin:24px 0 0\"><a href=\"https://links.example/unsubscribe/u_0000000000000000000000000000000000000000000000000000000000000000\" style=\"color:#595959;text-decoration:underline\">Unsubscribe</a></p><p style=\"font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.5;color:#595959;margin:8px 0 0\">O&#39;Neil &amp; Co &lt;LLC&gt;<br>1 Main St</p></td></tr></table></td></tr></table></body></html>";
        const FOOTED_TEXT: &str = "Hi\n\nUnsubscribe: https://links.example/unsubscribe/u_0000000000000000000000000000000000000000000000000000000000000000\nO'Neil & Co <LLC>\n1 Main St";
        const PAGE_HTML_TAIL: &str = "<p style=\"font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.5;color:#595959;margin:24px 0 0\"><a href=\"https://example.com/prefs?unsubscribe_token=u_0000000000000000000000000000000000000000000000000000000000000000\" style=\"color:#595959;text-decoration:underline\">Unsubscribe</a></p></td></tr></table></td></tr></table></body></html>";
        const PAGE_TEXT: &str = "\n\nUnsubscribe: https://example.com/prefs?unsubscribe_token=u_0000000000000000000000000000000000000000000000000000000000000000";
        const NOTICE_HTML_TAIL: &str = "<p style=\"font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:13px;line-height:1.5;color:#595959;margin:24px 0 0\">Only address</p></td></tr></table></td></tr></table></body></html>";
        const NOTICE_TEXT: &str = "Hi\n\nOnly address";

        const UNSUBSCRIBE: &str = "https://links.example/unsubscribe/u_0000000000000000000000000000000000000000000000000000000000000000";

        fn refused(html: &str) -> String {
            match render(html, "") {
                Err(Refusal::Content(message)) => message,
                other => panic!("{other:?}"),
            }
        }

        fn text(html: &str) -> String {
            render(html, "").unwrap().text
        }

        /// The rendering between the document's opening and closing.
        fn body(html: &str) -> String {
            let rendered = render(html, "").unwrap().html;
            let from =
                rendered.find("text-align:left\">\n").unwrap() + "text-align:left\">\n".len();
            rendered[from..rendered.len() - DOCUMENT_END.len()].to_owned()
        }

        #[test]
        fn renders_what_blocks_ts_renders() {
            for (source, title, html, text) in [
                (A_SOURCE, "Sale & \"more\"", A_HTML, A_TEXT),
                (B_SOURCE, "", B_HTML, B_TEXT),
                (C_SOURCE, "T", C_HTML, C_TEXT),
                (D_SOURCE, "T", D_HTML, D_TEXT),
            ] {
                let rendered = render(source, title).unwrap();
                assert_eq!(rendered.html, html, "{source}");
                assert_eq!(rendered.text, text, "{source}");
            }
        }

        #[test]
        fn refuses_what_blocks_ts_refuses() {
            for (html, message) in [
                (
                    "<div>x</div>",
                    "<div> is only supported as data-columns / data-column layout.",
                ),
                (
                    "<p class=\"x\">y</p>",
                    "Unsupported attribute class on <p>.",
                ),
                ("<html><p>x</p>", WRAPPERS),
                ("< BODY >", WRAPPERS),
                ("loose", "Text must be inside a block such as <p>."),
                ("<p>a</p></ x>", "Comments are not supported."),
                ("<p><a>x</a></p>", "Links require an href."),
                (
                    "<p style=\"color:red\">x</p>",
                    "Invalid style value on <p>.",
                ),
                (
                    "<ul><li>a<ul><li>b<ul><li>c<ul><li>d</li></ul></li></ul></li></ul></li></ul>",
                    "Lists nest at most three levels.",
                ),
                (
                    "<div data-columns=\"2\"><div data-column></div></div>",
                    "data-columns=\"2\" requires exactly 2 <div data-column> children.",
                ),
                (
                    "<pre>x</pre>",
                    "Code blocks are <pre><code> with text only.",
                ),
                (
                    "<a href=\"https://x.example\">text</a>",
                    "A top-level <a> must be a button (<a data-button href>) or wrap a single <img>.",
                ),
                (
                    "<p><span>x</span></p>",
                    "<span> is only supported with style=\"text-transform:uppercase\".",
                ),
                ("<img alt=\"x\">", "Images require a src."),
                // The second <a> closes the button (adoption agency) and stands at the top level.
                (
                    "<a data-button href=\"https://x.example\"><a href=\"https://y.example\">z</a></a>",
                    "A top-level <a> must be a button (<a data-button href>) or wrap a single <img>.",
                ),
                (
                    "<section><section><p>x</p></section></section>",
                    "Styled sections cannot be nested.",
                ),
            ] {
                assert_eq!(refused(html), format!("{message}{NOTE}"), "{html}");
            }
        }

        #[test]
        fn keeps_bounded_html_budgets() {
            let complexity = format!("{COMPLEXITY}{NOTE}");
            // Nodes: the fragment's three and 19,997 more.
            assert!(render(&"<hr>".repeat(19_997), "").is_ok());
            assert_eq!(refused(&"<hr>".repeat(19_998)), complexity);
            // Open elements: the root, <p> and 254 more.
            let spans =
                |count: usize| format!("<p>{}x", "<span style=\"color:#000\">".repeat(count));
            assert_eq!(text(&spans(254)), "x");
            assert_eq!(refused(&spans(255)), complexity);
            assert_eq!(
                refused(&format!("<p>{}</p>", "<b>".repeat(300))),
                complexity
            );
            // Attributes in one tag, duplicates and an end tag's included.
            let attributes =
                |count: usize| format!("<p {}>x</p>", "style=\"color:#000\" ".repeat(count));
            assert_eq!(text(&attributes(256)), "x");
            assert_eq!(refused(&attributes(257)), complexity);
            assert_eq!(
                refused(&format!("<p>x</p {}>", "a=1 ".repeat(257))),
                complexity
            );
            // Attribute bytes: 512 KiB of names and values.
            let style =
                |count: usize| format!("<p style=\"{}\">y</p>", "color:#000;".repeat(count));
            assert_eq!(text(&style(47_662)), "y");
            assert_eq!(refused(&style(47_663)), complexity);
        }

        #[test]
        fn builds_the_tree_parse5_builds() {
            // "in template" ignores end tags before the first start tag.
            assert_eq!(body("</p>"), "");
            assert_eq!(text("<p>one<p>two"), "one\n\ntwo");
            assert_eq!(text("<ul><li>a<li>b</ul>"), "- a\n- b");
            assert_eq!(text("<p>a<br>b</br>c</p>"), "a\nb\nc");
            // A line feed after <pre> is dropped, and line breaks are line feeds.
            assert_eq!(text("<pre>\n<code>a\r\nb\rc</code></pre>"), "a\nb\nc");
            assert_eq!(text("<P ALIGN=center>Hi</P>"), "Hi");
            assert_eq!(text("<p>1 < 2 &amp;&amp; a &lt; b</p>"), "1 < 2 && a < b");
            // An ampersand that starts no character reference is itself.
            assert_eq!(text("<p>Tom & Jerry && co &</p>"), "Tom & Jerry && co &");
            assert!(body("<p><a href=\"https://x.example/?a=1&\">R & D</a></p>").ends_with(
                "<a href=\"https://x.example/?a=1&amp;\" style=\"color:#3156c7;text-decoration:underline;\">R &amp; D</a></p>"
            ));
            // A tag the source ends in is dropped.
            assert_eq!(text("<p>x</p><p"), "x");
            assert_eq!(
                refused("<p>x</p><"),
                format!("Text must be inside a block such as <p>.{NOTE}")
            );
            // Misnested formatting is reopened: <i> continues after </b>.
            assert!(
                body("<p><b>bold<i>both</b>italic</i></p>")
                    .ends_with("<strong>bold<em>both</em></strong><em>italic</em></p>")
            );
            // Duplicate attributes keep the first.
            assert!(body("<p align=center align=right>x</p>").contains("text-align:center;"));
        }

        #[test]
        fn leaves_other_markup_to_typescript() {
            for html in [
                "<script>x</script>",
                "<p>a&nbsp;b</p>",
                "<p>a &amp b</p>",
                "<p>&#38;</p>",
                "<!-- note --><p>x</p>",
                "<p><?x?></p>",
                "<table><tr><td>x</td></tr></table>",
                "<p><a href=\"https://x.example/?a=1&b=2\">x</a></p>",
                "<p\u{a0}>x</p>",
            ] {
                assert_eq!(render(html, ""), Err(Refusal::Unsupported), "{html}");
            }
        }

        #[test]
        fn sanitizes_styles_as_block_style_ts() {
            assert_eq!(
                sanitize_style(Some(" Color : #FFF ;; font-size:14PX;line-height:1.50 "))
                    .as_deref(),
                Some("color:#fff;font-size:14px;line-height:1.50;")
            );
            for style in [
                "color:red",
                "color:#12",
                "color:rgb(256,0,0)",
                "font-size:11px",
                "font-size:1e1px",
                "line-height:2.01",
                "padding:1px 2px 3px 4px 5px",
                "padding:65px",
                "border-radius:24.5px",
                "width:0%",
                "color:#fff !important",
                "background-color:url(x)",
                "position:absolute",
                "color",
                ":red",
            ] {
                assert_eq!(sanitize_style(Some(style)), None, "{style}");
            }
            for style in [
                "color:rgba(1, 2, 3, .5)",
                "background-color:transparent",
                "line-height:200%",
                "letter-spacing:-2px",
                "padding:0 1.5px\t64px",
                "border-top-width:4px;border-left-style:dotted",
                "width:9999px;height:auto",
            ] {
                assert!(sanitize_style(Some(style)).is_some(), "{style}");
            }
            assert_eq!(sanitize_style(Some(" ; ")), None);
            assert_eq!(sanitize_style(None), None);
        }

        #[test]
        fn trims_as_javascript_does() {
            assert_eq!(js_trim("\u{feff}\u{a0}\t x \u{2028}\u{3000}\r\n"), "x");
            assert_eq!(js_trim("\u{85}x\u{85}"), "\u{85}x\u{85}");
            assert_eq!(js_trim("\u{200b}"), "\u{200b}");
        }

        #[test]
        fn adds_the_footer_front_door_ts_adds() {
            let rendered = || render("<p>Hi</p>", "T").unwrap();
            assert_eq!(rendered().html, P_HTML);
            let mut footed = rendered();
            let footer = Footer {
                unsubscribe_page_url: None,
                postal_address: Some("O'Neil & Co <LLC>\n1 Main St"),
                required_notice: false,
            };
            add_footer(&mut footed, UNSUBSCRIBE, &footer).unwrap();
            assert_eq!(footed.html, FOOTED_HTML);
            assert_eq!(footed.text, FOOTED_TEXT);

            // The unsubscribe page takes the link's place, with the token; a rendering without text gets the footer's.
            let mut paged = rendered();
            paged.text.clear();
            let footer = Footer {
                unsubscribe_page_url: Some("https://example.com/prefs"),
                postal_address: None,
                required_notice: false,
            };
            add_footer(&mut paged, UNSUBSCRIBE, &footer).unwrap();
            assert!(paged.html.ends_with(PAGE_HTML_TAIL));
            assert_eq!(paged.text, PAGE_TEXT);

            // A required notice has no link.
            let mut notice = rendered();
            let footer = Footer {
                unsubscribe_page_url: Some("https://example.com/prefs"),
                postal_address: Some("Only address"),
                required_notice: true,
            };
            add_footer(&mut notice, UNSUBSCRIBE, &footer).unwrap();
            assert!(notice.html.ends_with(NOTICE_HTML_TAIL));
            assert_eq!(notice.text, NOTICE_TEXT);

            // Neither a link nor an address: nothing is added.
            let mut bare = rendered();
            let footer = Footer {
                unsubscribe_page_url: None,
                postal_address: Some(""),
                required_notice: true,
            };
            add_footer(&mut bare, UNSUBSCRIBE, &footer).unwrap();
            assert_eq!(bare, rendered());

            // A page the gate leaves to TypeScript.
            let mut other = rendered();
            let footer = Footer {
                unsubscribe_page_url: Some("https://example.com/prefs?lang=en"),
                postal_address: None,
                required_notice: false,
            };
            assert_eq!(
                add_footer(&mut other, UNSUBSCRIBE, &footer),
                Err(Refusal::Unsupported)
            );
        }

        #[test]
        fn finds_the_footer_slot() {
            assert_eq!(
                footer_slot("x</TD>\n </tr>\t</table></td>\u{a0}</tr></table>  </BODY>"),
                Some(1)
            );
            assert_eq!(
                footer_slot("</td></td></tr></table></td></tr></table></body>"),
                Some(5)
            );
            assert_eq!(footer_slot("</td></tr></table></td></tr></table>"), None);
            assert_eq!(
                footer_slot("é</td></tr></table></td></tr></table></body>"),
                Some(2)
            );
        }

        #[test]
        fn links_the_unsubscribe_page_as_new_url_does() {
            for (page, link) in [
                (
                    "https://example.com",
                    "https://example.com/?unsubscribe_token=t",
                ),
                (
                    "https://example.com/",
                    "https://example.com/?unsubscribe_token=t",
                ),
                (
                    "https://sub.example.co.uk/a/b.html",
                    "https://sub.example.co.uk/a/b.html?unsubscribe_token=t",
                ),
                (
                    "https://a--b.x1/a%20b//c;d=e",
                    "https://a--b.x1/a%20b//c;d=e?unsubscribe_token=t",
                ),
            ] {
                assert_eq!(
                    unsubscribe_page_link(page, "t").as_deref(),
                    Some(link),
                    "{page}"
                );
            }
            for page in [
                "http://example.com/x",
                "HTTPS://example.com/x",
                "https://EXAMPLE.com/x",
                "https://example.com:443/x",
                "https://user@example.com/x",
                "https://example.com./x",
                "https://localhost/x",
                "https://1.2.3.4/x",
                "https://example.123/x",
                "https://xn--bcher-kva.example/x",
                "https://example.com/x?a=1",
                "https://example.com/x#top",
                "https://example.com/a/../b",
                "https://example.com/a/./b",
                "https://example.com/.well-known",
                "https://example.com/%2E%2e/x",
                "https://example.com/a b",
                "https://example.com/a'b",
                "https://example.com/é",
                "https://example.com/a\\b",
                "",
            ] {
                assert_eq!(unsubscribe_page_link(page, "t"), None, "{page}");
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn statements_bind_every_parameter() {
        let all = statements();
        assert_eq!(all.len(), 2);
        for statement in all {
            assert!(
                statement.name.starts_with("read_r6b_"),
                "{}",
                statement.name
            );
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
    }

    #[test]
    fn content_errors_are_the_routes_422() {
        let failure = rendering("<div>x</div>", "", "CAMPAIGN_CONTENT_INVALID").unwrap_err();
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "CAMPAIGN_CONTENT_INVALID");
        assert_eq!(failure.field, Some("html"));
        assert_eq!(
            failure.message,
            "<div> is only supported as data-columns / data-column layout. Email content is block HTML; call getContentGuide in MCP or GET /v1/campaign-content-guide for the vocabulary."
        );
        // Content the gate keeps with TypeScript is never answered as the caller's mistake.
        let failure = rendering("<p>&nbsp;</p>", "", "TEMPLATE_CONTENT_INVALID").unwrap_err();
        assert_eq!(failure.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn previews_serialize_in_the_handlers_order() {
        let template = TemplatePreview {
            html: "<p>\u{2028}\"</p>",
            text: "a\nb",
            revision: Some(3),
            published: false,
        };
        assert_eq!(
            json(&template).unwrap(),
            "{\"html\":\"<p>\u{2028}\\\"</p>\",\"text\":\"a\\nb\",\"revision\":3,\"published\":false}"
        );
        let campaign = CampaignPreview { html: "", text: "" };
        assert_eq!(json(&campaign).unwrap(), "{\"html\":\"\",\"text\":\"\"}");
    }
}
