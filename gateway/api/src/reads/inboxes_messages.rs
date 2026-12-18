//! R3 single-round-trip read handlers for agent inboxes and received mail (Worker 2):
//! - `GET /v1/inboxes` (`listInboxes`, api/src/mailbox/inboxes/routes.ts)
//! - `GET /v1/inboxes/{id}` (`getInbox`, api/src/mailbox/inboxes/routes.ts)
//! - `GET /v1/inboxes/{id}/folders` (`listInboxFolders`, api/src/mailbox/inboxes/folders.ts)
//! - `GET /v1/inboxes/{id}/changes` (`getInboxChanges`, api/src/mailbox/inboxes/folders.ts)
//! - `GET /v1/inbound/threads` (`listInboundThreads`, api/src/mailbox/inbound/threads.ts threadPage)
//! - `GET /v1/inbound/messages` (`listInboundMessages`, api/src/mailbox/inbound/threads.ts)
//!
//! The four inbox routes are an unrestricted full-access key's (`mailboxAuth`); the two received-mail lists are also a
//! sender-domain key's with read (`domainMailAccess`), which reads only the mail addressed to its domains on the live
//! receiving addresses there. Every statement gates its data tables on the same checks the handler makes afterwards,
//! so a refused key reads nothing.
//!
//! JSON Postgres built (`inbox_view(b)`, a folder, a changes page) is answered as TypeScript answers it after its
//! driver parsed it: the text of it rewritten token by token (`js_json`), so jsonb's key order and JavaScript's
//! number format both survive. The two mail lists are built from typed rows in the handlers' own key order.

use std::borrow::Cow;

use axum::http::StatusCode;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use crate::auth::{self, KeyRow};
use crate::config::Owned;
use crate::db::{Database, Statement, column};
use crate::emails::Read;
use crate::reads::audience_campaigns::{Object, js_json};
use crate::reads::display_text::display_text;
use crate::reads::{
    InboundMessagesQuery, InboundThreadsQuery, InboxesQuery, PAGE_MAX_BYTES, TemplateCursor,
    build_bounded_page_json, encode_template_cursor, fit_page_by_bytes, iso_any, not_found,
    page_json, row_key_id, run, with_read_limit,
};
use crate::respond::{
    Failure, INBOXES_READ, INBOXES_READ_WORKSPACE, RECEIVED_MAIL_READ,
    RECEIVED_MAIL_READ_WORKSPACE, Required,
};

/// `api/src/core/errors.ts restrictedArea` for `/v1/inboxes*`.
const MAILBOX_AREA: &str = "Received mail and inboxes need";
/// `api/src/mailbox/inboxes/routes.ts INBOX_LIST_READ` (filtered lists only).
const INBOX_LIST_READ_SECONDS: u32 = 5;
/// `api/src/mailbox/inbound/threads.ts INBOUND_READ`.
const INBOUND_READ_SECONDS: u32 = 3;
/// `api/src/mailbox/inboxes/routes.ts absent`.
const NO_INBOX_OR_MESSAGE: &str = "No such inbox or message for this credential.";
/// `api/src/mailbox/inboxes/folders.ts unwrap`.
const NO_INBOX: &str = "No such inbox for this credential.";
/// `fitPageByBytes(mapped, …, PAGE_MAX_BYTES, 256)` in `listInboundMessages`.
const MESSAGE_PAGE_OVERHEAD: usize = 256;

/// `api/src/mailbox/inboxes/folders.ts inboxVisible` for an unrestricted key (`mailboxIds` null) over `mailboxes b`.
macro_rules! inbox_visible {
    () => {
        "b.workspace_id = credential.workspace_id AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())"
    };
}

/// `api/src/mailbox/inbound/threads.ts preciseTime`: Postgres's microseconds survive in the cursor.
macro_rules! precise_time {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            r#" AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"#
        )
    };
}

/// A page's rows come after its cursor: `($at IS NULL OR (at, id) < ($at::timestamptz, $id))`, written as one row
/// comparison so an index ordered by `(at DESC, id DESC)` starts at the cursor instead of filtering every newer row.
/// No stored time is `infinity`, so without a cursor every row passes.
macro_rules! before_cursor {
    ($at:literal, $id:literal, $cursor_at:literal, $cursor_id:literal) => {
        concat!(
            "(",
            $at,
            ", ",
            $id,
            ") < (coalesce(",
            $cursor_at,
            "::timestamptz, 'infinity'::timestamptz), coalesce(",
            $cursor_id,
            "::text, ''))"
        )
    };
}

/// What a key reads of received mail (`api/src/mailbox/routes.ts mailboxAuth` over `core/access.ts
/// workspaceMailAccess`), one row for a key `$gate` lets through and none otherwise:
/// - `is_domain`: a key limited to sender domains (`domainMailAccess`), which reads the live receiving addresses there;
/// - `denied`: `$4` (`addressId`) is not one of them (`thread-view.ts visibleLinks`: Address was not found);
/// - `boxes`: the addresses a link must be on: `$4` alone, else the domain key's addresses, else null (every address).
macro_rules! mail_scope {
    ($gate:expr) => {
        concat!(
            r#"scope AS MATERIALIZED (
  SELECT d.is_domain,
    (d.is_domain AND $4::text IS NOT NULL AND NOT ($4::text = ANY(d.ids))) AS denied,
    CASE WHEN $4::text IS NOT NULL THEN ARRAY[$4::text] ELSE d.ids END AS boxes
  FROM (
    SELECT jsonb_array_length(credential.domains) > 0 AS is_domain,
      CASE WHEN jsonb_array_length(credential.domains) > 0 THEN ARRAY(
        SELECT b.id FROM mailboxes b
        WHERE b.workspace_id = credential.workspace_id
          AND (b.delete_after IS NULL OR b.delete_after > statement_timestamp())
          AND "#,
            host_in_domains!("b.address"),
            r#"
        ORDER BY b.id) END AS ids
    WHERE "#,
            $gate,
            r#"
  ) d
)"#
        )
    };
}

/// `threadPage`'s `viewMatch` for a `mailbox_threads` alias and `$5` (`view`); `all` matches every state.
macro_rules! view_state {
    ($alias:literal) => {
        concat!(
            "CASE $5::text WHEN 'trash' THEN ",
            $alias,
            ".trashed_at IS NOT NULL WHEN 'inbox' THEN (",
            $alias,
            ".trashed_at IS NULL AND NOT ",
            $alias,
            ".archived AND NOT ",
            $alias,
            ".spam) WHEN 'archive' THEN (",
            $alias,
            ".trashed_at IS NULL AND ",
            $alias,
            ".archived) WHEN 'spam' THEN (",
            $alias,
            ".trashed_at IS NULL AND ",
            $alias,
            ".spam) WHEN 'starred' THEN (",
            $alias,
            ".trashed_at IS NULL AND ",
            $alias,
            ".starred) ELSE true END"
        )
    };
}

/// One bounded batch of `threadPage`'s workspace-wide read (its `for (const batch of [want * 8, want * 80])`): the
/// newest `$8 * $rows` thread rows, the first row of each conversation among them, and the conversations no row
/// outside the batch betters. `done$n.ok` is TypeScript's `meta.found >= want || meta.scanned < batch`.
macro_rules! wide_stage {
    ($n:literal, $rows:literal, $gate:expr) => {
        concat!(
            "head",
            $n,
            r#" AS MATERIALIZED (
  SELECT t.thread_id, t.last_message_at, t.mailbox_id, t.message_count
  FROM mailbox_threads t
  WHERE "#,
            $gate,
            r#" AND t.workspace_id = credential.workspace_id
    AND "#,
            live_box!("t.mailbox_id"),
            r#"
    AND "#,
            before_cursor!("t.last_message_at", "t.thread_id", "$6", "$7"),
            r#"
  ORDER BY t.last_message_at DESC, t.thread_id DESC LIMIT ($8::bigint * "#,
            $rows,
            r#")
), firsts"#,
            $n,
            r#" AS MATERIALIZED (
  SELECT DISTINCT ON (h.thread_id) h.thread_id AS id, h.last_message_at AS last_at, h.mailbox_id, h.message_count AS single_count
  FROM head"#,
            $n,
            r#" h ORDER BY h.thread_id, h.last_message_at DESC, h.mailbox_id
), winners"#,
            $n,
            r#" AS MATERIALIZED (
  SELECT f.id, f.last_at, f.single_count FROM firsts"#,
            $n,
            r#" f
  WHERE NOT EXISTS (
      SELECT FROM mailbox_threads n
      WHERE n.workspace_id = credential.workspace_id AND n.thread_id = f.id
        AND "#,
            live_box!("n.mailbox_id"),
            r#"
        AND (n.last_message_at > f.last_at OR (n.last_message_at = f.last_at AND n.mailbox_id < f.mailbox_id)))
    AND ($5::text = 'all' OR EXISTS (
      SELECT FROM mailbox_threads s
      WHERE s.workspace_id = credential.workspace_id AND s.thread_id = f.id
        AND "#,
            live_box!("s.mailbox_id"),
            " AND ",
            view_state!("s"),
            r#"))
  ORDER BY f.last_at DESC, f.id DESC LIMIT $8::bigint
), done"#,
            $n,
            " AS MATERIALIZED (\n  SELECT ((SELECT count(*) FROM winners",
            $n,
            ") >= $8::bigint OR (SELECT count(*) FROM head",
            $n,
            ") < $8::bigint * ",
            $rows,
            ") AS ok\n)"
        )
    };
}

/// `threadPage`'s third branch: an unrestricted key without `addressId`, for the views its bounded batches serve.
macro_rules! wide_fast {
    () => {
        "(SELECT NOT s.is_domain FROM scope s) AND $4::text IS NULL AND $5::text IN ('all', 'inbox')"
    };
}

/// `api/src/mailbox/inbound/thread-view.ts visibleLinks` for a `mailbox_messages` alias in `listInboundMessages`,
/// whose filter is its whole query: `$4` (`addressId`, through `scope.boxes`) and `$7` (`threadId`).
macro_rules! visible_link {
    ($alias:literal) => {
        concat!(
            live_box!(concat!($alias, ".mailbox_id")),
            " AND ",
            $alias,
            ".held_reason IS NULL AND ",
            $alias,
            ".workspace_id = credential.workspace_id AND ((SELECT s.boxes FROM scope s) IS NULL OR ",
            $alias,
            ".mailbox_id = ANY((SELECT s.boxes FROM scope s)::text[])) AND ($7::text IS NULL OR ",
            $alias,
            ".thread_id = $7::text) AND ((SELECT NOT s.is_domain FROM scope s) OR ",
            addressed_to_domains!(concat!($alias, ".message_id")),
            ")"
        )
    };
}

// Each statement's parameter types are a constant of their own, as db.rs has SEND_KEY_PARAMS: a constant's borrow lasts.
const LIST_INBOXES_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8);
const INBOX_PARAMS: &[Type] = auth_params!(Type::TEXT);
const INBOX_CHANGES_PARAMS: &[Type] = auth_params!(Type::TEXT, Type::INT8);
const THREADS_PARAMS: &[Type] =
    auth_params!(Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8);
const MESSAGES_PARAMS: &[Type] = auth_params!(
    Type::TEXT,
    Type::BOOL,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::TEXT,
    Type::INT8
);

/// Parameters: `$4` type, `$5` status, `$6` the last ID of the page before, `$7` limit + 1.
/// TypeScript's candidate/sized statement, its kept rows as two arrays in page order: each inbox's ID and
/// `inbox_view(b)` as text.
static LIST_INBOXES: Statement = read_statement!(
    "read_list_inboxes",
    LIST_INBOXES_PARAMS,
    r#"WITH candidate AS (
  SELECT b.id, inbox_view(b) AS box
  FROM mailboxes b
  WHERE "#,
    mailbox_admin_ok!(),
    " AND ",
    inbox_visible!(),
    r#" AND b.kind = 'inbox'
    AND ($4::text IS NULL OR b.create_request->>'type' = $4::text)
    AND b.id > coalesce($6::text, '')
    AND ($5::text IS NULL OR CASE WHEN b.delete_after <= now() THEN 'deleting' WHEN b.expires_at <= now() THEN 'expired' ELSE 'active' END = $5::text)
  ORDER BY b.id LIMIT $7::bigint
), sized AS (
  SELECT c.id, c.box, row_number() OVER (ORDER BY c.id) AS rn,
    sum(octet_length(c.box::text) + 16) OVER (ORDER BY c.id ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate c
), kept AS (
  SELECT z.id, z.box, z.rn FROM sized z WHERE z.rn = 1 OR z.cum_bytes <= 524288
)
SELECT (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT array_agg(k.id ORDER BY k.rn) FROM kept k), ARRAY[]::text[]) AS ids,
  coalesce((SELECT array_agg(k.box::text ORDER BY k.rn) FROM kept k), ARRAY[]::text[]) AS boxes
WHERE "#,
    mailbox_admin_ok!()
);

/// Parameter: `$4` the inbox. `found` tells an inbox whose view is null from no inbox.
static GET_INBOX: Statement = read_statement!(
    "read_get_inbox",
    INBOX_PARAMS,
    r#"SELECT true AS found, inbox_view(b)::text AS box
FROM mailboxes b
WHERE "#,
    mailbox_admin_ok!(),
    " AND ",
    inbox_visible!(),
    " AND b.kind = 'inbox' AND b.id = $4::text"
);

/// Parameter: `$4` the inbox (an address is one too: no `kind` filter). Each folder is the object TypeScript's
/// statement builds, as text, beside whether its role is one of the original five (`isLegacyRole`).
static LIST_INBOX_FOLDERS: Statement = read_statement!(
    "read_list_inbox_folders",
    INBOX_PARAMS,
    r#"SELECT s.modseq::text AS state,
  (SELECT jsonb_agg(jsonb_build_object(
      'legacy', f.custom_path IS NULL AND f.role IN ('inbox', 'sent', 'junk', 'archive', 'trash'),
      'folder', jsonb_build_object('id', f.role, 'role', CASE WHEN f.custom_path IS NULL THEN f.role END, 'path', inbox_folder_path(f),
        'subscribed', f.subscribed, 'uidValidity', f.uid_validity, 'uidNext', f.uid_next, 'highestModseq', f.highest_modseq::text,
        'total', f.total, 'unseen', f.unseen)::text) ORDER BY f.role)
    FROM inbox_folders f WHERE f.inbox_id = b.id) AS folders
FROM mailboxes b JOIN inbox_state s ON s.inbox_id = b.id
WHERE "#,
    mailbox_admin_ok!(),
    " AND ",
    inbox_visible!(),
    " AND b.id = $4::text"
);

/// Parameters: `$4` the inbox, `$5` the checkpoint (`since`). TypeScript's statement, its `touched` named `stamps`
/// here: the statement around this one has a `touched` of its own (the key's last use).
static GET_INBOX_CHANGES: Statement = read_statement!(
    "read_get_inbox_changes",
    INBOX_CHANGES_PARAMS,
    r#"SELECT (s.modseq < $5::bigint OR s.changes_floor > $5::bigint) AS future, page.r::text AS body
FROM mailboxes b JOIN inbox_state s ON s.inbox_id = b.id CROSS JOIN LATERAL (
  WITH stamps AS (
    SELECT * FROM (SELECT modseq, message_id FROM mailbox_messages WHERE mailbox_id = b.id AND modseq > $5::bigint ORDER BY modseq LIMIT 501) live
    UNION
    SELECT * FROM (SELECT modseq, message_id FROM inbox_vanished WHERE inbox_id = b.id AND modseq > $5::bigint ORDER BY modseq LIMIT 501) gone
  ), page AS (SELECT * FROM stamps ORDER BY modseq LIMIT 500), ids AS (SELECT DISTINCT message_id FROM page)
  SELECT jsonb_build_object(
    'changed', ARRAY(SELECT message_id FROM ids WHERE EXISTS (SELECT FROM mailbox_messages m WHERE m.mailbox_id = b.id AND m.message_id = ids.message_id)),
    'removed', ARRAY(SELECT message_id FROM ids WHERE NOT EXISTS (SELECT FROM mailbox_messages m WHERE m.mailbox_id = b.id AND m.message_id = ids.message_id)),
    'hasMore', (SELECT count(*) > 500 FROM stamps),
    'state', (CASE WHEN (SELECT count(*) > 500 FROM stamps) THEN (SELECT max(modseq) FROM page) ELSE s.modseq END)::text) AS r
) page
WHERE "#,
    mailbox_admin_ok!(),
    " AND ",
    inbox_visible!(),
    " AND b.id = $4::text"
);

/// Parameters: `$4` addressId, `$5` view, `$6`/`$7` the cursor's time and thread, `$8` limit + 1.
///
/// `threadPage`'s branches, each behind a one-time filter so only the one TypeScript would run reads anything:
/// - `visible`/`domain_threads`/`domain_page`: a key limited to sender domains, from the messages it reads;
/// - `single`: an unrestricted key with `addressId`, straight off that address's thread rows;
/// - `head1..done1`, `head2..done2`, `grouped`: an unrestricted key over the workspace. TypeScript asks for a batch
///   of `want * 8` rows, then `want * 80`, then groups every thread; here the second batch runs only when the first
///   could not fill the page, and the grouping only when neither could (or for the views the batches don't serve).
///   All three give the same page.
///
/// `picked` then finds each thread's newest visible message and its count as TypeScript does.
static LIST_INBOUND_THREADS: Statement = read_statement!(
    "read_list_inbound_threads",
    THREADS_PARAMS,
    "WITH ",
    mail_scope!(domain_mail_ok!()),
    r#", visible AS MATERIALIZED (
  SELECT l.thread_id, l.mailbox_id, l.message_id, l.received_at
  FROM mailbox_messages l
  WHERE (SELECT s.is_domain AND NOT s.denied FROM scope s)
    AND "#,
    live_box!("l.mailbox_id"),
    r#" AND l.held_reason IS NULL AND l.workspace_id = credential.workspace_id
    AND l.mailbox_id = ANY((SELECT s.boxes FROM scope s)::text[])
    AND "#,
    addressed_to_domains!("l.message_id"),
    r#"
), domain_threads AS MATERIALIZED (
  SELECT v.thread_id AS id, max(v.received_at) AS last_at, array_agg(DISTINCT v.mailbox_id ORDER BY v.mailbox_id) AS address_ids,
    count(DISTINCT v.message_id)::int AS message_count
  FROM visible v GROUP BY v.thread_id
), domain_page AS MATERIALIZED (
  SELECT th.id, th.last_at, th.address_ids, th.message_count
  FROM domain_threads th
  WHERE "#,
    before_cursor!("th.last_at", "th.id", "$6", "$7"),
    r#"
    AND ($5::text = 'all' OR EXISTS (
      SELECT FROM mailbox_threads s
      WHERE s.workspace_id = credential.workspace_id AND s.thread_id = th.id AND s.mailbox_id = ANY(th.address_ids) AND "#,
    view_state!("s"),
    r#"))
  ORDER BY th.last_at DESC, th.id DESC LIMIT $8::bigint
), single AS MATERIALIZED (
  SELECT t.thread_id AS id, t.last_message_at AS last_at, ARRAY[t.mailbox_id] AS address_ids, t.message_count AS single_count
  FROM mailbox_threads t
  WHERE (SELECT NOT s.is_domain FROM scope s) AND $4::text IS NOT NULL
    AND t.workspace_id = credential.workspace_id AND t.mailbox_id = $4::text
    AND "#,
    live_box!("$4::text"),
    r#"
    AND "#,
    before_cursor!("t.last_message_at", "t.thread_id", "$6", "$7"),
    r#"
    AND "#,
    view_state!("t"),
    r#"
  ORDER BY t.last_message_at DESC, t.thread_id DESC LIMIT $8::bigint
), "#,
    wide_stage!("1", "8", wide_fast!()),
    ", ",
    wide_stage!(
        "2",
        "80",
        concat!(wide_fast!(), " AND NOT (SELECT d.ok FROM done1 d)")
    ),
    r#", wide AS MATERIALIZED (
  SELECT w.id, w.last_at,
    ARRAY(SELECT s.mailbox_id FROM mailbox_threads s
      WHERE s.workspace_id = credential.workspace_id AND s.thread_id = w.id AND "#,
    live_box!("s.mailbox_id"),
    r#"
      ORDER BY s.mailbox_id) AS address_ids,
    w.single_count
  FROM (
    SELECT w1.id, w1.last_at, w1.single_count FROM winners1 w1 WHERE (SELECT d.ok FROM done1 d)
    UNION ALL
    SELECT w2.id, w2.last_at, w2.single_count FROM winners2 w2 WHERE NOT (SELECT d.ok FROM done1 d) AND (SELECT d.ok FROM done2 d)
  ) w
), grouped AS MATERIALIZED (
  SELECT t.thread_id AS id, max(t.last_message_at) AS last_at, array_agg(t.mailbox_id ORDER BY t.mailbox_id) AS address_ids,
    max(t.message_count) AS single_count
  FROM mailbox_threads t
  WHERE (SELECT NOT s.is_domain FROM scope s) AND $4::text IS NULL
    AND ($5::text NOT IN ('all', 'inbox') OR (NOT (SELECT d.ok FROM done1 d) AND NOT (SELECT d.ok FROM done2 d)))
    AND "#,
    live_box!("t.mailbox_id"),
    r#" AND t.workspace_id = credential.workspace_id
  GROUP BY t.thread_id
  HAVING "#,
    before_cursor!("max(t.last_message_at)", "t.thread_id", "$6", "$7"),
    " AND bool_or(",
    view_state!("t"),
    r#")
  ORDER BY last_at DESC, id DESC LIMIT $8::bigint
), account_threads AS (
  SELECT x.id, x.last_at, x.address_ids, x.single_count FROM single x
  UNION ALL
  SELECT x.id, x.last_at, x.address_ids, x.single_count FROM wide x
  UNION ALL
  SELECT x.id, x.last_at, x.address_ids, x.single_count FROM grouped x
), picked AS (
  SELECT p.id, p.last_at, p.address_ids, p.message_count, detail.latest_id
  FROM domain_page p CROSS JOIN LATERAL (
    SELECT v.message_id AS latest_id FROM visible v WHERE v.thread_id = p.id ORDER BY v.received_at DESC, v.message_id DESC LIMIT 1
  ) detail
  UNION ALL
  SELECT th.id, th.last_at, th.address_ids,
    CASE WHEN cardinality(th.address_ids) = 1 THEN th.single_count
      ELSE (SELECT count(DISTINCT mm.message_id)::int FROM mailbox_messages mm
        WHERE mm.workspace_id = credential.workspace_id AND mm.held_reason IS NULL AND mm.thread_id = th.id AND mm.mailbox_id = ANY(th.address_ids)) END AS message_count,
    detail.latest_id
  FROM account_threads th CROSS JOIN LATERAL (
    SELECT mm.message_id AS latest_id FROM mailbox_messages mm
    WHERE mm.workspace_id = credential.workspace_id AND mm.held_reason IS NULL AND mm.thread_id = th.id AND mm.mailbox_id = ANY(th.address_ids)
    ORDER BY mm.received_at DESC, mm.message_id DESC LIMIT 1
  ) detail
)
SELECT s.denied AS address_denied,
  coalesce((SELECT jsonb_agg(jsonb_build_object('id', p.id, 'subject', m.subject, 'snippet', m.snippet, 'from_name', m.from_name,
      'from_address', m.from_address, 'at', "#,
    precise_time!("p.last_at"),
    r#", 'address_ids', to_jsonb(p.address_ids), 'message_count', p.message_count)
      ORDER BY p.last_at DESC, p.id DESC)
    FROM picked p JOIN mail_messages m ON m.id = p.latest_id AND m.workspace_id = credential.workspace_id), '[]'::jsonb) AS items
FROM scope s"#
);

/// Parameters: `$4` addressId, `$5` includeDelivery, `$6` region, `$7` threadId, `$8` direction, `$9`/`$10` the
/// cursor's time and message, `$11` limit + 1.
///
/// TypeScript's candidate/sized statement over `accessibleMessages(v, q, 'perMessage')`: retained mail for an
/// unrestricted key without `addressId`, else the messages with a visible link. The delivery columns are null
/// without `$5`, which only an unrestricted key may set (`messageScope`).
static LIST_INBOUND_MESSAGES: Statement = read_statement!(
    "read_list_inbound_messages",
    MESSAGES_PARAMS,
    "WITH ",
    mail_scope!(concat!(
        domain_mail_ok!(),
        " AND (NOT $5::bool OR jsonb_array_length(credential.domains) = 0)"
    )),
    r#", candidate AS (
  SELECT coalesce((m.verdicts->>'simulated')::boolean, false) AS simulated,
    m.id, m.thread_id, m.direction, m.status, m.suppression_reason, m.subject, m.snippet,
    m.received_at AS sort_at, "#,
    precise_time!("m.received_at"),
    r#" AS at, m.attachment_count, m.from_address, m.from_name,
    ARRAY(SELECT mm.mailbox_id FROM mailbox_messages mm WHERE "#,
    visible_link!("mm"),
    r#" AND mm.message_id = m.id ORDER BY mm.mailbox_id) AS address_ids,
    CASE WHEN $5::bool THEN m.region END AS region,
    CASE WHEN $5::bool THEN m.spam END AS spam,
    CASE WHEN $5::bool THEN ("#,
    slice_jsonb_array!(r#"m."to""#, 20),
    r#") END AS "to",
    CASE WHEN $5::bool THEN "#,
    message_field_count!(r#"m."to""#, "m.verdicts", "toCount"),
    r#" END AS to_count,
    CASE WHEN $5::bool THEN ("#,
    slice_jsonb_array!("m.envelope_to", 20),
    r#") END AS envelope_to,
    CASE WHEN $5::bool THEN jsonb_array_length(m.envelope_to)::int END AS envelope_to_count,
    CASE WHEN $5::bool THEN coalesce((SELECT jsonb_agg(jsonb_build_object('id', a.id, 'address', a.address) ORDER BY a.id)
      FROM mailbox_messages mm JOIN mailboxes a ON a.id = mm.mailbox_id
      WHERE "#,
    visible_link!("mm"),
    r#" AND mm.message_id = m.id), '[]'::jsonb) END AS addresses
  FROM mail_messages m
  WHERE (SELECT NOT s.denied FROM scope s) AND m.workspace_id = credential.workspace_id
    AND CASE WHEN ((SELECT NOT s.is_domain FROM scope s) AND $4::text IS NULL) THEN "#,
    retained_mail_per_message!("m"),
    r#"
      ELSE EXISTS (SELECT 1 FROM mailbox_messages mm WHERE "#,
    visible_link!("mm"),
    r#" AND mm.message_id = m.id) END
    AND m.direction = $8::text
    AND ($6::text IS NULL OR m.region = $6::text)
    AND ($7::text IS NULL OR m.thread_id = $7::text)
    AND "#,
    before_cursor!("m.received_at", "m.id", "$9", "$10"),
    r#"
  ORDER BY m.received_at DESC, m.id DESC LIMIT $11::bigint
), sized AS (
  SELECT c.*,
    row_number() OVER (ORDER BY c.sort_at DESC, c.id DESC) AS rn,
    sum(
      octet_length(c.subject) + octet_length(c.snippet) + octet_length(c.from_address) + coalesce(octet_length(c.from_name), 0) +
      CASE WHEN $5::bool THEN octet_length(c."to"::text) + octet_length(c.envelope_to::text) + octet_length(c.addresses::text) ELSE 0 END + 384
    ) OVER (ORDER BY c.sort_at DESC, c.id DESC ROWS UNBOUNDED PRECEDING) AS cum_bytes
  FROM candidate c
)
SELECT s.denied AS address_denied, (SELECT count(*)::int FROM candidate) AS candidate_count,
  coalesce((SELECT jsonb_agg(jsonb_build_object('simulated', z.simulated, 'id', z.id, 'thread_id', z.thread_id, 'direction', z.direction,
      'status', z.status, 'suppression_reason', z.suppression_reason, 'subject', z.subject, 'snippet', z.snippet, 'at', z.at,
      'attachment_count', z.attachment_count, 'from_address', z.from_address, 'from_name', z.from_name,
      'address_ids', to_jsonb(z.address_ids), 'region', z.region, 'spam', z.spam, 'to', z."to", 'to_count', z.to_count,
      'envelope_to', z.envelope_to, 'envelope_to_count', z.envelope_to_count, 'addresses', z.addresses) ORDER BY z.rn)
    FROM sized z WHERE z.rn = 1 OR z.cum_bytes <= 524288), '[]'::jsonb) AS items
FROM scope s"#
);

pub(crate) fn statements() -> Vec<&'static Statement> {
    vec![
        &LIST_INBOXES,
        &GET_INBOX,
        &LIST_INBOX_FOLDERS,
        &GET_INBOX_CHANGES,
        &LIST_INBOUND_THREADS,
        &LIST_INBOUND_MESSAGES,
    ]
}

pub(crate) async fn list_inboxes(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboxesQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    let read = run(
        db,
        settings,
        key_hash,
        &LIST_INBOXES,
        &[&query.kind_type, &query.status, &query.cursor, &take],
        |key, row| {
            mailbox_admin(key, row, &INBOXES_READ, &INBOXES_READ_WORKSPACE)?;
            let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
            let ids: Vec<String> =
                column::<Option<Vec<String>>>(row, "ids")?.ok_or_else(Failure::internal)?;
            let boxes: Vec<Option<String>> = column::<Option<Vec<Option<String>>>>(row, "boxes")?
                .ok_or_else(Failure::internal)?;
            inboxes_page(&ids, &boxes, candidates, query.limit)
        },
    )
    .await;
    // Only a filtered list is under TypeScript's five-second read limit (`q.q || q.status || q.type`).
    if query.kind_type.is_some() || query.status.is_some() {
        with_read_limit(read, INBOX_LIST_READ_SECONDS)
    } else {
        read
    }
}

pub(crate) async fn get_inbox(db: &Database, settings: &Owned, key_hash: &str, id: &str) -> Read {
    run(db, settings, key_hash, &GET_INBOX, &[&id], |key, row| {
        mailbox_admin(key, row, &INBOXES_READ, &INBOXES_READ_WORKSPACE)?;
        if column::<Option<bool>>(row, "found")? != Some(true) {
            return Err(absent(NO_INBOX_OR_MESSAGE));
        }
        // `c.json(row.box)`: an inbox without its state row has a null view, and TypeScript answers null.
        match column::<Option<String>>(row, "box")? {
            Some(stored) => js_json(&stored).ok_or_else(Failure::internal),
            None => Ok("null".to_owned()),
        }
    })
    .await
}

pub(crate) async fn list_inbox_folders(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &LIST_INBOX_FOLDERS,
        &[&id],
        |key, row| {
            mailbox_admin(key, row, &RECEIVED_MAIL_READ, &RECEIVED_MAIL_READ_WORKSPACE)?;
            let state: Option<String> = column(row, "state")?;
            let state = state.ok_or_else(|| absent(NO_INBOX))?;
            folders_body(&state, column::<Option<Value>>(row, "folders")?)
        },
    )
    .await
}

pub(crate) async fn get_inbox_changes(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    id: &str,
    since: i64,
) -> Read {
    run(
        db,
        settings,
        key_hash,
        &GET_INBOX_CHANGES,
        &[&id, &since],
        |key, row| {
            mailbox_admin(key, row, &RECEIVED_MAIL_READ, &RECEIVED_MAIL_READ_WORKSPACE)?;
            if column::<Option<bool>>(row, "future")? == Some(true) {
                return Err(Failure::new(
                    StatusCode::GONE,
                    "CHANGES_EXPIRED",
                    "Checkpoint is outside the sync window. List folders again.",
                ));
            }
            let body: Option<String> = column(row, "body")?;
            let body = body.ok_or_else(|| absent(NO_INBOX))?;
            js_json(&body).ok_or_else(Failure::internal)
        },
    )
    .await
}

pub(crate) async fn list_inbound_threads(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundThreadsQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    let (cursor_at, cursor_id) = cursor_parts(query.cursor.as_ref());
    let read = run(
        db,
        settings,
        key_hash,
        &LIST_INBOUND_THREADS,
        &[
            &query.address_id,
            &query.view,
            &cursor_at,
            &cursor_id,
            &take,
        ],
        |key, row| {
            domain_mail_read(settings, key, row)?;
            address_allowed(row)?;
            threads_page(column(row, "items")?, query.limit)
        },
    )
    .await;
    with_read_limit(read, INBOUND_READ_SECONDS)
}

pub(crate) async fn list_inbound_messages(
    db: &Database,
    settings: &Owned,
    key_hash: &str,
    query: &InboundMessagesQuery,
) -> Read {
    let take = query.limit.saturating_add(1);
    let (cursor_at, cursor_id) = cursor_parts(query.cursor.as_ref());
    let read = run(
        db,
        settings,
        key_hash,
        &LIST_INBOUND_MESSAGES,
        &[
            &query.address_id,
            &query.include_delivery,
            &query.region,
            &query.thread_id,
            &query.direction,
            &cursor_at,
            &cursor_id,
            &take,
        ],
        |key, row| {
            // messageScope: the key reads received mail at all, then delivery details are an unrestricted key's alone.
            let admin = domain_mail_read(settings, key, row)?;
            if query.include_delivery && !admin {
                return Err(auth::delivery_details_refusal());
            }
            address_allowed(row)?;
            let candidates = column::<Option<i32>>(row, "candidate_count")?.unwrap_or(0);
            messages_page(
                column(row, "items")?,
                candidates,
                query.limit,
                query.include_delivery,
            )
        },
    )
    .await;
    with_read_limit(read, INBOUND_READ_SECONDS)
}

/// `mailboxAuth` for the inbox routes: an unrestricted key with full access, before anything is read or found missing.
fn mailbox_admin(
    key: &KeyRow,
    row: &Row,
    required: &'static Required,
    required_workspace: &'static Required,
) -> Result<(), Failure> {
    let key_id = row_key_id(row)?;
    auth::require_mailbox_admin(key, &key_id, MAILBOX_AREA, required, required_workspace)
}

/// `mailboxAuth` with `domainMailAccess`: whether the key is an unrestricted full-access one (`MailboxAccess.admin`).
fn domain_mail_read(settings: &Owned, key: &KeyRow, row: &Row) -> Result<bool, Failure> {
    let key_id = row_key_id(row)?;
    let origin = settings
        .public_url
        .as_deref()
        .ok_or_else(Failure::internal)?;
    auth::require_domain_mail_read(key, &key_id, origin)
}

/// `visibleLinks`: an `addressId` outside a sender-domain key's receiving addresses is not found.
fn address_allowed(row: &Row) -> Result<(), Failure> {
    match column::<Option<bool>>(row, "address_denied")? {
        Some(false) => Ok(()),
        Some(true) => Err(not_found("Address")),
        // The statement lets through exactly the keys the handler does.
        None => Err(Failure::internal()),
    }
}

fn absent(message: &'static str) -> Failure {
    Failure::new(StatusCode::NOT_FOUND, "NOT_FOUND", message)
}

fn cursor_parts(cursor: Option<&TemplateCursor>) -> (Option<&str>, Option<&str>) {
    match cursor {
        Some(cursor) => (Some(cursor.at.as_str()), Some(cursor.id.as_str())),
        None => (None, None),
    }
}

fn page_size(limit: i64) -> usize {
    usize::try_from(limit).unwrap_or(0)
}

fn row_count(count: i32) -> usize {
    usize::try_from(count).unwrap_or(0)
}

/// `listInboxes` after its statement: the first `limit` kept rows through `buildBoundedPageJson`.
fn inboxes_page(
    ids: &[String],
    boxes: &[Option<String>],
    candidates: i32,
    limit: i64,
) -> Result<String, Failure> {
    if ids.len() != boxes.len() {
        return Err(Failure::internal());
    }
    let mut items: Vec<(String, String)> = Vec::with_capacity(ids.len().min(page_size(limit)));
    for (id, stored) in ids.iter().zip(boxes).take(page_size(limit)) {
        items.push(match stored {
            Some(text) => (id.clone(), js_json(text).ok_or_else(Failure::internal)?),
            // A null view has no ID to continue from: TypeScript fails reading it, and so does the cursor below.
            None => (String::new(), "null".to_owned()),
        });
    }
    let more = row_count(candidates) > items.len();
    build_bounded_page_json(&items, more, PAGE_MAX_BYTES, |last| {
        (!last.is_empty()).then(|| last.to_owned())
    })
    .ok_or_else(Failure::internal)
}

#[derive(Deserialize)]
struct StoredFolder {
    legacy: bool,
    folder: String,
}

/// `listInboxFolders` after its statement: `{state, data, additionalFolders}`, the original five roles in `data` and
/// drafts and custom folders after, each as Postgres built it.
fn folders_body(state: &str, folders: Option<Value>) -> Result<String, Failure> {
    // An inbox with no folder at all has a null `data`, which TypeScript fails on.
    let folders: Vec<StoredFolder> = serde_json::from_value(folders.ok_or_else(Failure::internal)?)
        .map_err(|_| Failure::internal())?;
    let (mut data, mut additional) = (Vec::new(), Vec::new());
    for stored in &folders {
        let json = js_json(&stored.folder).ok_or_else(Failure::internal)?;
        if stored.legacy {
            data.push(json);
        } else {
            additional.push(json);
        }
    }
    let mut body = Object::open();
    body.member("state", state).ok_or_else(Failure::internal)?;
    body.raw("data", &format!("[{}]", data.join(",")));
    body.raw("additionalFolders", &format!("[{}]", additional.join(",")));
    Ok(body.close())
}

/// A sender or recipient as the mail lists show one: its name without invisible characters (`displayText`).
#[derive(Serialize)]
struct Party<'a> {
    name: Option<Cow<'a, str>>,
    address: &'a str,
}

/// `threadPage`'s `PageRow`.
#[derive(Deserialize)]
struct ThreadRow {
    id: String,
    subject: String,
    snippet: String,
    from_name: Option<String>,
    from_address: String,
    at: String,
    address_ids: Vec<String>,
    message_count: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ThreadItem<'a> {
    id: &'a str,
    subject: Cow<'a, str>,
    snippet: Cow<'a, str>,
    from: Party<'a>,
    last_message_at: String,
    address_ids: &'a [String],
    message_count: i64,
}

/// `threadPage` after its statement: the first `limit` rows, and the cursor of the last of them while more follow.
fn threads_page(items: Value, limit: i64) -> Result<String, Failure> {
    let rows: Vec<ThreadRow> = serde_json::from_value(items).map_err(|_| Failure::internal())?;
    let size = page_size(limit);
    let next = if rows.len() > size {
        let last = size
            .checked_sub(1)
            .and_then(|index| rows.get(index))
            .ok_or_else(Failure::internal)?;
        Some(encode_template_cursor(&last.at, &last.id).ok_or_else(Failure::internal)?)
    } else {
        None
    };
    let mut data = Vec::with_capacity(rows.len().min(size));
    for row in rows.iter().take(size) {
        data.push(ThreadItem {
            id: &row.id,
            subject: display_text(&row.subject),
            snippet: display_text(&row.snippet),
            from: Party {
                name: row.from_name.as_deref().map(display_text),
                address: &row.from_address,
            },
            last_message_at: iso_any(&row.at)?,
            address_ids: &row.address_ids,
            message_count: row.message_count,
        });
    }
    page_json(&data, next.as_deref()).ok_or_else(Failure::internal)
}

/// A stored `MailAddress` (`api/src/mailbox/ingest/pipeline.ts flatten`): exactly a name, or null, and an address.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    #[serde(deserialize_with = "nullable")]
    name: Option<String>,
    address: String,
}

/// A member that may be null but not left out.
fn nullable<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

/// `visibleAddresses`: a receiving address a message was delivered to.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LinkedAddress {
    id: String,
    address: String,
}

/// `listInboundMessages`' `ListMsgRow`.
#[derive(Deserialize)]
struct MessageRow {
    simulated: bool,
    id: String,
    thread_id: String,
    direction: String,
    status: String,
    suppression_reason: Option<String>,
    subject: String,
    snippet: String,
    at: String,
    attachment_count: i64,
    from_address: String,
    from_name: Option<String>,
    address_ids: Vec<String>,
    region: Option<String>,
    spam: Option<bool>,
    to: Option<Vec<Recipient>>,
    to_count: Option<i64>,
    envelope_to: Option<Vec<String>>,
    envelope_to_count: Option<i64>,
    addresses: Option<Vec<LinkedAddress>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MessageItem<'a> {
    simulated: bool,
    id: &'a str,
    thread_id: &'a str,
    direction: &'a str,
    status: &'a str,
    suppression_reason: Option<&'a str>,
    subject: Cow<'a, str>,
    snippet: Cow<'a, str>,
    received_at: String,
    attachment_count: i64,
    from: Party<'a>,
    address_ids: &'a [String],
    #[serde(flatten)]
    delivery: Option<Delivery<'a>>,
}

/// What `includeDelivery=true` adds to a message, after its other members.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Delivery<'a> {
    region: Option<&'a str>,
    spam: bool,
    to: Vec<Party<'a>>,
    to_count: i64,
    envelope_to: &'a [String],
    envelope_to_count: i64,
    addresses: &'a [LinkedAddress],
}

fn message_json(row: &MessageRow, delivery: bool) -> Result<String, Failure> {
    let delivery = delivery.then(|| Delivery {
        region: row.region.as_deref(),
        spam: row.spam.unwrap_or(false),
        to: row
            .to
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|recipient| Party {
                name: recipient.name.as_deref().map(display_text),
                address: &recipient.address,
            })
            .collect(),
        to_count: row.to_count.unwrap_or(0),
        envelope_to: row.envelope_to.as_deref().unwrap_or(&[]),
        envelope_to_count: row.envelope_to_count.unwrap_or(0),
        addresses: row.addresses.as_deref().unwrap_or(&[]),
    });
    let item = MessageItem {
        simulated: row.simulated,
        id: &row.id,
        thread_id: &row.thread_id,
        direction: &row.direction,
        status: &row.status,
        suppression_reason: row.suppression_reason.as_deref(),
        subject: display_text(&row.subject),
        snippet: display_text(&row.snippet),
        received_at: iso_any(&row.at)?,
        attachment_count: row.attachment_count,
        from: Party {
            name: row.from_name.as_deref().map(display_text),
            address: &row.from_address,
        },
        address_ids: &row.address_ids,
        delivery,
    };
    serde_json::to_string(&item).map_err(|_| Failure::internal())
}

/// `listInboundMessages` after its statement: the first `limit` kept rows, cut where the page's bytes run out
/// (`fitPageByBytes` over `{ at, item }`), and the cursor of the last one shown while more follow.
fn messages_page(
    items: Value,
    candidates: i32,
    limit: i64,
    delivery: bool,
) -> Result<String, Failure> {
    let rows: Vec<MessageRow> = serde_json::from_value(items).map_err(|_| Failure::internal())?;
    let page: Vec<&MessageRow> = rows.iter().take(page_size(limit)).collect();
    let mut written = Vec::with_capacity(page.len());
    let mut sizes = Vec::with_capacity(page.len());
    for row in &page {
        let json = message_json(row, delivery)?;
        // `{"at":"` + at + `","item":` + item + `}`
        sizes.push(json.len().saturating_add(row.at.len()).saturating_add(17));
        written.push(json);
    }
    let more = row_count(candidates) > page.len();
    let (kept, has_more) = fit_page_by_bytes(&sizes, more, PAGE_MAX_BYTES, MESSAGE_PAGE_OVERHEAD);
    let next = match kept.checked_sub(1).and_then(|index| page.get(index)) {
        Some(last) if has_more => {
            Some(encode_template_cursor(&last.at, &last.id).ok_or_else(Failure::internal)?)
        }
        _ => None,
    };
    let next = serde_json::to_string(&next).map_err(|_| Failure::internal())?;
    let mut body = String::from(r#"{"data":["#);
    for (position, json) in written.iter().take(kept).enumerate() {
        if position > 0 {
            body.push(',');
        }
        body.push_str(json);
    }
    body.push_str(r#"],"nextCursor":"#);
    body.push_str(&next);
    body.push('}');
    Ok(body)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::reads::decode_inbound_cursor;

    fn thread(id: &str, subject: &str, at: &str) -> Value {
        json!({
            "id": id, "subject": subject, "snippet": "Hello", "from_name": null, "from_address": "ada@sender.test",
            "at": at, "address_ids": ["mbx_1", "mbx_2"], "message_count": 3
        })
    }

    fn message(id: &str, subject: &str, at: &str) -> Value {
        json!({
            "simulated": false, "id": id, "thread_id": "thr_1", "direction": "inbound", "status": "received",
            "suppression_reason": null, "subject": subject, "snippet": "Hello", "at": at, "attachment_count": 1,
            "from_address": "ada@sender.test", "from_name": "Ada\u{200b}", "address_ids": ["mbx_1"],
            "region": null, "spam": null, "to": null, "to_count": null, "envelope_to": null,
            "envelope_to_count": null, "addresses": null
        })
    }

    #[test]
    fn every_statement_is_registered_gated_and_uses_its_parameters() {
        let all = statements();
        assert_eq!(all.len(), 6);
        for (position, statement) in all.iter().enumerate() {
            let name = statement.name;
            assert!(name.starts_with("read_"), "{name}");
            assert!(
                all.iter()
                    .skip(position + 1)
                    .all(|other| other.name != name),
                "{name}"
            );
            let (_, lateral) = statement.sql.split_once("LEFT JOIN LATERAL").unwrap();
            assert!(lateral.contains(auth_ok!()), "{name}");
            assert!(
                lateral.contains(".workspace_id = credential.workspace_id"),
                "{name}"
            );
            assert!(lateral.ends_with(") payload ON true"), "{name}");
            for parameter in 4..=statement.params.len() {
                assert!(
                    lateral.contains(&format!("${parameter}::")),
                    "{name} ${parameter}"
                );
            }
            let beyond = format!("${}", statement.params.len() + 1);
            assert!(!statement.sql.contains(&beyond), "{name} {beyond}");
        }
        // The inbox routes are an unrestricted full-access key's in SQL too.
        for statement in &all[..4] {
            let (_, lateral) = statement.sql.split_once("LEFT JOIN LATERAL").unwrap();
            assert!(lateral.contains(mailbox_admin_ok!()), "{}", statement.name);
            assert!(lateral.contains(inbox_visible!()), "{}", statement.name);
        }
        // The mail lists also let a sender-domain key with read through, and answer nothing outside their scope.
        for statement in &all[4..] {
            let (_, lateral) = statement.sql.split_once("LEFT JOIN LATERAL").unwrap();
            assert!(lateral.contains(domain_mail_ok!()), "{}", statement.name);
            assert!(
                lateral.ends_with("FROM scope s\n) payload ON true"),
                "{}",
                statement.name
            );
        }
        // Only agent inboxes are listed and read; folders and changes are any inbox's, addresses included.
        assert!(LIST_INBOXES.sql.contains("b.kind = 'inbox'"));
        assert!(GET_INBOX.sql.contains("b.kind = 'inbox'"));
        assert!(!LIST_INBOX_FOLDERS.sql.contains("b.kind"));
        assert!(!GET_INBOX_CHANGES.sql.contains("b.kind"));
        // The workspace-wide thread read keeps TypeScript's two bounded batches before it groups.
        assert!(LIST_INBOUND_THREADS.sql.contains("LIMIT ($8::bigint * 8)"));
        assert!(LIST_INBOUND_THREADS.sql.contains("LIMIT ($8::bigint * 80)"));
        assert!(
            LIST_INBOUND_THREADS
                .sql
                .contains("AND NOT (SELECT d.ok FROM done1 d)")
        );
        // Delivery details are an unrestricted key's alone.
        assert!(
            LIST_INBOUND_MESSAGES
                .sql
                .contains("AND (NOT $5::bool OR jsonb_array_length(credential.domains) = 0)")
        );
        assert!(LIST_INBOUND_MESSAGES.sql.contains("->>'toCount')::int"));
    }

    #[test]
    fn inboxes_page_by_id_as_postgres_built_them() {
        let ids = vec!["mbx_1".to_owned(), "mbx_2".to_owned(), "mbx_3".to_owned()];
        let boxes: Vec<Option<String>> = ids
            .iter()
            .map(|id| {
                Some(format!(
                    r#"{{"id": "{id}", "kind": "inbox", "usage": {{"bytes": 10, "unread": 0}}}}"#
                ))
            })
            .collect();
        assert_eq!(
            inboxes_page(&ids, &boxes, 3, 2).unwrap(),
            r#"{"data":[{"id":"mbx_1","kind":"inbox","usage":{"bytes":10,"unread":0}},{"id":"mbx_2","kind":"inbox","usage":{"bytes":10,"unread":0}}],"nextCursor":"mbx_2"}"#
        );
        assert_eq!(
            inboxes_page(&ids[..1], &boxes[..1], 1, 2).unwrap(),
            r#"{"data":[{"id":"mbx_1","kind":"inbox","usage":{"bytes":10,"unread":0}}],"nextCursor":null}"#
        );
        assert_eq!(
            inboxes_page(&[], &[], 0, 25).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
        // A null view is answered as null, and cannot continue a page.
        assert_eq!(
            inboxes_page(&ids[..1], &[None], 1, 25).unwrap(),
            r#"{"data":[null],"nextCursor":null}"#
        );
        assert_eq!(
            inboxes_page(&ids[..1], &[None], 2, 1).unwrap_err(),
            Failure::internal()
        );
        assert_eq!(
            inboxes_page(&ids, &boxes[..2], 3, 25).unwrap_err(),
            Failure::internal()
        );
    }

    #[test]
    fn folders_keep_jsonb_order_and_split_by_role() {
        let folder = |id: &str, role: &str, path: &str| {
            format!(
                r#"{{"id": "{id}", "path": "{path}", "role": {role}, "total": 3, "unseen": 1, "uidNext": 4, "subscribed": true, "uidValidity": 42, "highestModseq": "9"}}"#
            )
        };
        let folders = json!([
            { "legacy": true, "folder": folder("archive", "\"archive\"", "Archive") },
            { "legacy": false, "folder": folder("drafts", "\"drafts\"", "Drafts") },
            { "legacy": false, "folder": folder("fld_0123456789abcdef0123456789abcdef", "null", "Projects/2026") },
            { "legacy": true, "folder": folder("inbox", "\"inbox\"", "INBOX") },
        ]);
        assert_eq!(
            folders_body("12", Some(folders)).unwrap(),
            concat!(
                r#"{"state":"12","data":["#,
                r#"{"id":"archive","path":"Archive","role":"archive","total":3,"unseen":1,"uidNext":4,"subscribed":true,"uidValidity":42,"highestModseq":"9"},"#,
                r#"{"id":"inbox","path":"INBOX","role":"inbox","total":3,"unseen":1,"uidNext":4,"subscribed":true,"uidValidity":42,"highestModseq":"9"}"#,
                r#"],"additionalFolders":["#,
                r#"{"id":"drafts","path":"Drafts","role":"drafts","total":3,"unseen":1,"uidNext":4,"subscribed":true,"uidValidity":42,"highestModseq":"9"},"#,
                r#"{"id":"fld_0123456789abcdef0123456789abcdef","path":"Projects/2026","role":null,"total":3,"unseen":1,"uidNext":4,"subscribed":true,"uidValidity":42,"highestModseq":"9"}"#,
                r#"]}"#
            )
        );
        assert_eq!(
            folders_body("1", Some(json!([]))).unwrap(),
            r#"{"state":"1","data":[],"additionalFolders":[]}"#
        );
        assert_eq!(folders_body("1", None).unwrap_err(), Failure::internal());
    }

    #[test]
    fn threads_page_at_the_limit_with_a_microsecond_cursor() {
        let rows = json!([
            thread(
                "thr_2",
                "Re: Hi\u{200b} there",
                "2026-01-02T03:04:05.123456Z"
            ),
            thread("thr_1", "Older", "2026-01-01T00:00:00.000000Z"),
        ]);
        let body = threads_page(rows.clone(), 1).unwrap();
        let cursor = encode_template_cursor("2026-01-02T03:04:05.123456Z", "thr_2").unwrap();
        assert_eq!(
            body,
            format!(
                r#"{{"data":[{{"id":"thr_2","subject":"Re: Hi there","snippet":"Hello","from":{{"name":null,"address":"ada@sender.test"}},"lastMessageAt":"2026-01-02T03:04:05.123Z","addressIds":["mbx_1","mbx_2"],"messageCount":3}}],"nextCursor":"{cursor}"}}"#
            )
        );
        // The cursor is one the route reads back.
        let read = decode_inbound_cursor(&cursor).unwrap();
        assert_eq!(
            (read.at.as_str(), read.id.as_str()),
            ("2026-01-02T03:04:05.123456Z", "thr_2")
        );
        let whole = threads_page(rows, 2).unwrap();
        assert!(
            whole.ends_with(r#""messageCount":3}],"nextCursor":null}"#),
            "{whole}"
        );
        assert_eq!(
            threads_page(json!([]), 25).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
        assert_eq!(
            threads_page(json!([{ "id": "thr_1" }]), 25).unwrap_err(),
            Failure::internal()
        );
    }

    #[test]
    fn messages_are_written_in_typescripts_order() {
        let rows = json!([message(
            "msg_2",
            "Sub\u{200b}ject",
            "2026-01-02T03:04:05.000001Z"
        )]);
        assert_eq!(
            messages_page(rows, 1, 25, false).unwrap(),
            concat!(
                r#"{"data":[{"simulated":false,"id":"msg_2","threadId":"thr_1","direction":"inbound","status":"received","#,
                r#""suppressionReason":null,"subject":"Subject","snippet":"Hello","receivedAt":"2026-01-02T03:04:05.000Z","#,
                r#""attachmentCount":1,"from":{"name":"Ada","address":"ada@sender.test"},"addressIds":["mbx_1"]}],"nextCursor":null}"#
            )
        );

        let mut detailed = message("msg_2", "Subject", "2026-01-02T03:04:05.000001Z");
        detailed["region"] = json!("us-east-1");
        detailed["spam"] = json!(true);
        detailed["to"] = json!([{ "name": "Bo\u{200b}b", "address": "bob@in.test" }, { "name": null, "address": "eve@in.test" }]);
        detailed["to_count"] = json!(31);
        detailed["envelope_to"] = json!(["bob@in.test"]);
        detailed["envelope_to_count"] = json!(1);
        detailed["addresses"] = json!([{ "id": "mbx_1", "address": "bob@in.test" }]);
        assert_eq!(
            messages_page(json!([detailed]), 1, 25, true).unwrap(),
            concat!(
                r#"{"data":[{"simulated":false,"id":"msg_2","threadId":"thr_1","direction":"inbound","status":"received","#,
                r#""suppressionReason":null,"subject":"Subject","snippet":"Hello","receivedAt":"2026-01-02T03:04:05.000Z","#,
                r#""attachmentCount":1,"from":{"name":"Ada","address":"ada@sender.test"},"addressIds":["mbx_1"],"#,
                r#""region":"us-east-1","spam":true,"to":[{"name":"Bob","address":"bob@in.test"},{"name":null,"address":"eve@in.test"}],"#,
                r#""toCount":31,"envelopeTo":["bob@in.test"],"envelopeToCount":1,"addresses":[{"id":"mbx_1","address":"bob@in.test"}]}],"#,
                r#""nextCursor":null}"#
            )
        );

        // Delivery details of a row that has none: TypeScript's `?? null`, `?? false`, `?? []` and `?? 0`.
        let bare = messages_page(
            json!([message("msg_1", "Subject", "2026-01-02T03:04:05.000001Z")]),
            1,
            25,
            true,
        )
        .unwrap();
        assert!(
            bare.ends_with(
                r#""addressIds":["mbx_1"],"region":null,"spam":false,"to":[],"toCount":0,"envelopeTo":[],"envelopeToCount":0,"addresses":[]}],"nextCursor":null}"#
            ),
            "{bare}"
        );

        // A stored recipient is a name, or null, and an address, as TypeScript reads one.
        let mut nameless = message("msg_1", "Subject", "2026-01-02T03:04:05.000001Z");
        nameless["to"] = json!([{ "address": "bob@in.test" }]);
        assert_eq!(
            messages_page(json!([nameless]), 1, 25, true).unwrap_err(),
            Failure::internal()
        );
    }

    #[test]
    fn messages_page_at_the_limit_and_within_its_bytes() {
        let rows = json!([
            message("msg_3", "Three", "2026-01-03T00:00:00.000003Z"),
            message("msg_2", "Two", "2026-01-02T00:00:00.000002Z"),
            message("msg_1", "One", "2026-01-01T00:00:00.000001Z"),
        ]);
        // limit + 1 rows came back: the page ends at the limit and continues from its last row.
        let body = messages_page(rows.clone(), 3, 2, false).unwrap();
        let cursor = encode_template_cursor("2026-01-02T00:00:00.000002Z", "msg_2").unwrap();
        assert!(
            body.ends_with(&format!(r#"],"nextCursor":"{cursor}"}}"#)),
            "{body}"
        );
        assert_eq!(body.matches(r#""threadId""#).count(), 2);
        // Every row came back.
        let body = messages_page(rows, 3, 25, false).unwrap();
        assert!(body.ends_with(r#"],"nextCursor":null}"#), "{body}");
        assert_eq!(body.matches(r#""threadId""#).count(), 3);

        // Two rows that do not fit one page together: the first is kept, and the page continues after it.
        let wide = "a".repeat(300_000);
        let rows = json!([
            message("msg_2", &wide, "2026-01-02T00:00:00.000002Z"),
            message("msg_1", &wide, "2026-01-01T00:00:00.000001Z"),
        ]);
        let body = messages_page(rows, 2, 25, false).unwrap();
        let cursor = encode_template_cursor("2026-01-02T00:00:00.000002Z", "msg_2").unwrap();
        assert!(
            body.ends_with(&format!(r#"],"nextCursor":"{cursor}"}}"#)),
            "{}",
            body.len()
        );
        assert_eq!(body.matches(r#""threadId""#).count(), 1);
        assert!(body.len() < PAGE_MAX_BYTES);

        assert_eq!(
            messages_page(json!([]), 0, 25, false).unwrap(),
            r#"{"data":[],"nextCursor":null}"#
        );
    }
}
