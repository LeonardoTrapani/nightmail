//! Bounded HTML/CSS reading, URL validation, and hosted HTML screening
//! (`api/src/screening/screened-html.ts`, `api/src/screening/classifier.ts`, and
//! `api/src/sending/mime.ts`).
//!
//! Shared between offline email checks and live hosted send routes. All tree, CSS, and selector work
//! runs synchronously on bounded budgets without holding any non-`Send` state across `.await` points.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

use axum::http::StatusCode;
use regex::Regex;
use serde_json::json;
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};
use url::Url;

use crate::html::{
    Attr, Doc, Node, NodeKind, Ns, is_missing_doctype_error, parse_document,
    parse_document_clients, parse_fragment_clients,
};
use crate::respond::{Details, Failure};
use crate::sends::jevf;

/// Maximum incoming HTML UTF-8 bytes accepted by [`inspect_html_supported`].
pub(crate) const HTML_MAX_BYTES: usize = 256 * 1024;
/// Maximum UTF-16 code units processed by `readHtml` and `screenedHtml` (`512 * 1024` in TypeScript).
const HTML_MAX_U16: usize = 512 * 1024;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Insertion-ordered string set matching JavaScript `Set<string>` iteration order.
#[derive(Default)]
struct OrderedSet {
    items: Vec<String>,
    seen: HashSet<String>,
}

impl OrderedSet {
    fn insert(&mut self, value: String) -> bool {
        if self.seen.insert(value.clone()) {
            self.items.push(value);
            true
        } else {
            false
        }
    }

    fn into_vec(self) -> Vec<String> {
        self.items
    }
}

/// Whether raw HTML fits the shared bounded parser without non-doctype diagnostics that could diverge
/// from `parse5`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HtmlSupport {
    Ok,
    OverLimit,
    PassThrough,
}

/// Checks byte size, bounded document tree limits, and non-doctype parse errors (plus control chars
/// and Unicode noncharacters). Callers must run this only after authenticating the request.
pub(crate) fn inspect_html_supported(html: &str) -> HtmlSupport {
    if html.is_empty() {
        return HtmlSupport::Ok;
    }
    if html.len() > HTML_MAX_BYTES {
        return HtmlSupport::OverLimit;
    }
    let Some(doc) = parse_document(html, true) else {
        return HtmlSupport::OverLimit;
    };
    if doc
        .parse_errors
        .iter()
        .any(|e| !is_missing_doctype_error(e))
    {
        return HtmlSupport::PassThrough;
    }
    // Guard against minor `html5ever` vs `parse5` diagnostic differences on control chars,
    // Unicode noncharacters, or self-closing non-void start tags (`<div/>`).
    if html.chars().any(|c| {
        let u = u32::from(c);
        (u <= 0x08 || u == 0x0b || (0x0e..=0x1f).contains(&u) || (0x7f..=0x9f).contains(&u))
            || (0xfdd0..=0xfdef).contains(&u)
            || (u & 0xfffe) == 0xfffe
    }) {
        return HtmlSupport::PassThrough;
    }
    HtmlSupport::Ok
}

// ===================================================================================================================
// `classifier.ts` `readHtml`, `cssReader`, and `screenTextSignals`
// ===================================================================================================================

pub(crate) fn screen_text_signals(visible: &str, text: &str) -> (String, Option<f64>) {
    let project = |s: &str| collapse_js_ws(&jevf::normalize(s));
    let plain = project(text);
    let rendered = project(visible);
    let plain_lower = plain.to_lowercase();
    let rendered_lower = rendered.to_lowercase();
    let a = visible_word_set(&plain_lower);
    let b = visible_word_set(&rendered_lower);
    let overlap = if !a.is_empty() && !b.is_empty() {
        let common = a.iter().filter(|w| b.contains(*w)).count();
        Some((common as f64) / ((a.len() + b.len() - common) as f64))
    } else {
        None
    };
    let content = match (rendered.is_empty(), plain.is_empty()) {
        (true, true) => String::new(),
        (false, true) => rendered,
        (true, false) => plain,
        (false, false) => format!("{rendered}\n{plain}"),
    };
    (content, overlap)
}

fn is_visible_word_char(c: char) -> bool {
    matches!(
        c.general_category_group(),
        GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
    ) && !default_ignorable(c)
}

fn visible_words_count(text: &str) -> usize {
    let mut count = 0usize;
    let mut in_word = false;
    for c in text.chars() {
        if is_visible_word_char(c) {
            if !in_word {
                count += 1;
                in_word = true;
            }
        } else {
            in_word = false;
        }
    }
    count
}

fn visible_word_set(text: &str) -> HashSet<&str> {
    let mut set = HashSet::new();
    let mut start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        if is_visible_word_char(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            set.insert(&text[s..i]);
        }
    }
    if let Some(s) = start {
        set.insert(&text[s..]);
    }
    set
}

#[derive(Debug, Default)]
pub(crate) struct ReadHtml {
    pub(crate) text: String,
    pub(crate) hosts: Vec<String>,
    pub(crate) mismatches: Vec<String>,
    pub(crate) links: Vec<String>,
    pub(crate) images: Vec<bool>,
}

fn url_host(value: &str) -> String {
    let parsed = if value.starts_with("//") {
        Url::parse(&format!("https:{value}"))
    } else {
        Url::parse(value)
    };
    parsed
        .ok()
        .and_then(|u| u.host_str().map(str::to_lowercase))
        .unwrap_or_default()
}

fn is_undisplayed(tag: &str) -> bool {
    matches!(tag, "style" | "script" | "title" | "xml")
}

fn is_inline_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "abbr"
            | "b"
            | "bdi"
            | "bdo"
            | "big"
            | "cite"
            | "code"
            | "data"
            | "del"
            | "dfn"
            | "em"
            | "font"
            | "i"
            | "ins"
            | "kbd"
            | "label"
            | "mark"
            | "q"
            | "s"
            | "samp"
            | "small"
            | "span"
            | "strike"
            | "strong"
            | "sub"
            | "sup"
            | "time"
            | "tt"
            | "u"
            | "var"
            | "wbr"
            | "img"
            | "input"
            | "button"
            | "select"
            | "textarea"
            | "output"
            | "meter"
            | "progress"
            | "picture"
            | "source"
            | "svg"
            | "text"
            | "tspan"
            | "math"
            | "mi"
            | "mo"
            | "mn"
            | "ruby"
            | "rt"
            | "rp"
            | "nobr"
    )
}

static INLINE_DISPLAY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)(?:^|;)\s*display\s*:\s*([a-z-]+)")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

/// `classifier.ts readHtml` without collecting visited tag names (for live hosted screening).
pub(crate) fn read_html_signals(html: &str) -> Result<ReadHtml, ()> {
    read_html_inner(html, None)
}

/// `classifier.ts readHtml` with visited tag collection (for offline email checks).
pub(crate) fn read_html(html: &str, tags: &mut HashSet<String>) -> Result<ReadHtml, ()> {
    read_html_inner(html, Some(tags))
}

fn read_html_inner(html: &str, tags: Option<&mut HashSet<String>>) -> Result<ReadHtml, ()> {
    if html.len() > HTML_MAX_U16 * 3 || u16len(html) > HTML_MAX_U16 {
        return Err(());
    }
    let frag = parse_fragment_clients(html).ok_or(())?;
    let mut sheets: Vec<String> = Vec::new();
    let mut styles: Vec<String> = Vec::new();
    collect_css_sources(&frag, frag.root, &mut sheets, &mut styles);
    let mut hosts = OrderedSet::default();
    let mut css = CssReader::build(&sheets, &styles, &mut hosts)?;

    let mut mismatches = OrderedSet::default();
    let mut links: Vec<String> = Vec::new();
    let mut images: Vec<bool> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut aside: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut line = String::new();

    struct WalkCtx<'a> {
        frag: &'a Doc,
        tags: Option<&'a mut HashSet<String>>,
        css: &'a mut CssReader,
        hosts: &'a mut OrderedSet,
        mismatches: &'a mut OrderedSet,
        links: &'a mut Vec<String>,
        images: &'a mut Vec<bool>,
        lines: &'a mut Vec<String>,
        aside: &'a mut Vec<String>,
        rows: &'a mut Vec<Vec<String>>,
        line: &'a mut String,
    }

    impl WalkCtx<'_> {
        fn flush(&mut self) {
            if !js_trim(self.line).is_empty() {
                self.lines.push(std::mem::take(self.line));
            } else {
                self.line.clear();
            }
        }

        fn walk(&mut self, id: usize, anchor: &str) -> Result<(), ()> {
            let Some(node) = self.frag.get(id) else {
                return Ok(());
            };
            match &node.kind {
                NodeKind::Text(val) => {
                    self.line.push_str(val);
                    if !anchor.is_empty() {
                        let norm = jevf::normalize(val);
                        for word in split_js_ws(&norm) {
                            if !word.contains('.') || u16len(word) > 2048 {
                                continue;
                            }
                            let label = if word.contains("://") {
                                url_host(word)
                            } else {
                                url_host(&format!("https://{word}"))
                            };
                            if !label.is_empty() && label != anchor {
                                self.mismatches.insert(format!("{label} → {anchor}"));
                            }
                        }
                    }
                    Ok(())
                }
                NodeKind::Element { name, attrs, .. } => {
                    let tag = name.as_str();
                    if let Some(tags) = self.tags.as_deref_mut() {
                        tags.insert(name.clone());
                    }
                    if tag == "template"
                        || tag == "head"
                        || (is_undisplayed(tag) && !self.css.shown(tag, attrs)?)
                    {
                        return Ok(());
                    }
                    let mut next_anchor = anchor.to_owned();
                    let mut display = String::new();
                    for a in attrs {
                        if matches!(
                            a.name.as_str(),
                            "href" | "src" | "srcset" | "background" | "action" | "style"
                        ) {
                            let norm = jevf::normalize(&a.value);
                            extract_url_hosts(&norm, self.hosts);
                            if tag == "a" && a.name == "href" {
                                next_anchor = url_host(&norm);
                                self.links.push(norm);
                            }
                        }
                        if a.name == "style"
                            && let Some(re) = INLINE_DISPLAY_RE.as_ref()
                            && let Some(cap) = re.captures(&a.value).and_then(|c| c.get(1))
                        {
                            display = cap.as_str().to_ascii_lowercase();
                        }
                        if matches!(a.name.as_str(), "alt" | "title")
                            && !js_trim(&a.value).is_empty()
                        {
                            self.aside.push(a.value.clone());
                        }
                        if ((matches!(a.name.as_str(), "value" | "placeholder")
                            && matches!(tag, "input" | "textarea"))
                            || (a.name == "label" && matches!(tag, "option" | "optgroup")))
                            && !js_trim(&a.value).is_empty()
                        {
                            self.aside.push(a.value.clone());
                        }
                    }
                    self.aside.extend(self.css.attributes(attrs)?);
                    if tag == "img" {
                        self.images.push(
                            attrs
                                .iter()
                                .any(|a| a.name == "alt" && !js_trim(&a.value).is_empty()),
                        );
                    }
                    let inline = if !display.is_empty() {
                        display.starts_with("inline")
                    } else {
                        is_inline_tag(tag)
                    };
                    if !inline {
                        self.flush();
                    }
                    let start = self.lines.len();
                    if tag == "tr" {
                        self.rows.push(Vec::new());
                    }
                    for &cid in &node.children {
                        self.walk(cid, &next_anchor)?;
                    }
                    if tag == "iframe"
                        && let Some(content_id) = node.content
                        && let Some(cnode) = self.frag.get(content_id)
                    {
                        for &cid in &cnode.children {
                            self.walk(cid, &next_anchor)?;
                        }
                    }
                    if !inline {
                        self.flush();
                    }
                    if matches!(tag, "td" | "th")
                        && let Some(cur) = self.rows.last_mut()
                    {
                        cur.push(self.lines[start..].join(" "));
                    }
                    if tag == "tr"
                        && let Some(cells) = self.rows.pop()
                        && cells.len() > 1
                        && cells.iter().any(|cell| {
                            let t = js_trim(cell);
                            !t.is_empty() && u16len(t) <= 4
                        })
                    {
                        self.aside.push(cells.concat());
                    }
                    Ok(())
                }
                _ => {
                    for &cid in &node.children {
                        self.walk(cid, anchor)?;
                    }
                    Ok(())
                }
            }
        }
    }

    let mut w = WalkCtx {
        frag: &frag,
        tags,
        css: &mut css,
        hosts: &mut hosts,
        mismatches: &mut mismatches,
        links: &mut links,
        images: &mut images,
        lines: &mut lines,
        aside: &mut aside,
        rows: &mut rows,
        line: &mut line,
    };
    if let Some(root) = frag.get(frag.root) {
        for &cid in &root.children {
            w.walk(cid, "")?;
        }
    }
    w.flush();
    let mut joined = lines;
    joined.extend(aside);
    joined.extend(css.texts);
    Ok(ReadHtml {
        text: joined.join("\n"),
        hosts: hosts.into_vec(),
        mismatches: mismatches.into_vec(),
        links,
        images,
    })
}

fn collect_css_sources(doc: &Doc, id: usize, sheets: &mut Vec<String>, styles: &mut Vec<String>) {
    let Some(node) = doc.get(id) else {
        return;
    };
    for &cid in &node.children {
        let Some(child) = doc.get(cid) else {
            continue;
        };
        if let NodeKind::Element { name, attrs, .. } = &child.kind {
            if name == "style" {
                let mut text = String::new();
                for &tid in &child.children {
                    if let Some(Node {
                        kind: NodeKind::Text(t),
                        ..
                    }) = doc.get(tid)
                    {
                        text.push_str(t);
                    }
                }
                sheets.push(text);
            }
            for a in attrs {
                if a.name == "style" {
                    styles.push(a.value.clone());
                }
            }
        }
        if !child.children.is_empty() {
            collect_css_sources(doc, cid, sheets, styles);
        }
    }
}

const CSS_STEPS: usize = 1_000_000;
const CSS_MAX_VARIANT_BYTES: usize = 1024 * 1024;
const CSS_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const VARIANTS: usize = 64;
const VAR_DEPTH: usize = 16;
pub(crate) const MAX_RULES: usize = 4_000;

#[derive(Clone, Debug)]
enum Piece {
    Text(String),
    Ident(String),
    Attr {
        name: String,
        fallback: Option<Vec<Piece>>,
    },
    Var {
        name: String,
        fallback: Option<Vec<Piece>>,
    },
}

#[derive(Clone, Debug)]
struct Drawn {
    list: Rc<[Piece]>,
    idents: bool,
}

struct CssReader {
    texts: Vec<String>,
    properties: HashMap<String, Rc<[usize]>>,
    parsed_raw: Vec<String>,
    parsed_cache: Vec<Option<Rc<[Piece]>>>,
    per_element: Vec<Drawn>,
    attr_names: HashSet<String>,
    subjects: SelectorSubjects<()>,
    steps: usize,
    bytes: usize,
}

fn is_undrawn_prop(name: &str) -> bool {
    matches!(
        name,
        "font"
            | "font-family"
            | "src"
            | "font-feature-settings"
            | "font-variation-settings"
            | "font-language-override"
            | "font-palette"
            | "grid-template-areas"
            | "grid-template"
            | "grid"
            | "will-change"
    )
}

fn is_symbol_prop(name: &str) -> bool {
    matches!(
        name,
        "symbols" | "additive-symbols" | "prefix" | "suffix" | "pad" | "negative"
    )
}

static DISPLAY_NONE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)^none\s*(?:!\s*important)?$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static PSEUDO_EL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)::|:(?:before|after|first-line|first-letter)(?-u:\b)")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static CSS_IDENT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r"^(?:--|-?(?:[_a-zA-Z\u{80}-\u{10ffff}]|\\[0-9a-fA-F]{1,6}(?:\r\n|[ \t\n\r\x0c])?|\\[^\n\r\x0c0-9a-fA-F]))(?:[-_a-zA-Z0-9\u{80}-\u{10ffff}]|\\[0-9a-fA-F]{1,6}(?:\r\n|[ \t\n\r\x0c])?|\\[^\n\r\x0c0-9a-fA-F])*",
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

fn displays(decls: &[(String, String)]) -> bool {
    decls.iter().any(|(name, value)| {
        name == "all"
            || (name == "display"
                && !DISPLAY_NONE_RE
                    .as_ref()
                    .is_some_and(|re| re.is_match(&unescape_css(value))))
    })
}

fn unescape_css(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(&(next_i, next_c)) = chars.peek() else {
            out.push('\\');
            break;
        };
        if next_c.is_ascii_hexdigit() {
            let mut hex_end = next_i;
            let mut count = 0;
            while count < 6 {
                if let Some(&(_, hc)) = chars.peek()
                    && hc.is_ascii_hexdigit()
                {
                    hex_end += 1;
                    count += 1;
                    chars.next();
                } else {
                    break;
                }
            }
            if let Some(&(_, ws)) = chars.peek() {
                if ws == '\r' {
                    chars.next();
                    if chars.peek().is_some_and(|&(_, lf)| lf == '\n') {
                        chars.next();
                    }
                } else if matches!(ws, ' ' | '\t' | '\n' | '\x0c') {
                    chars.next();
                }
            }
            let cp = u32::from_str_radix(&s[next_i..hex_end], 16).unwrap_or(0);
            let ch = if cp == 0 {
                '\u{fffd}'
            } else {
                char::from_u32(cp).unwrap_or('\u{fffd}')
            };
            out.push(ch);
        } else if next_c == '\r' {
            chars.next();
            if chars.peek().is_some_and(|&(_, lf)| lf == '\n') {
                chars.next();
            }
        } else if matches!(next_c, '\n' | '\x0c') {
            chars.next();
        } else {
            chars.next();
            out.push(next_c);
        }
    }
    out
}

fn string_end(css: &str, start: usize) -> usize {
    let quote = css.as_bytes().get(start).copied().unwrap_or(b'"');
    let bytes = css.as_bytes();
    let mut j = start + 1;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'\\' {
            j = skip_escape(css, j);
            continue;
        }
        if b == quote || b == b'\n' {
            return j + 1;
        }
        j += 1;
    }
    bytes.len()
}

struct CssRuleRaw {
    prelude: String,
    decls: Vec<(String, String)>,
}

fn property_name(raw: &str) -> String {
    let name = unescape_css(js_trim(raw));
    if name.starts_with("--") {
        name
    } else {
        name.to_lowercase()
    }
}

fn css_rules(css: &str) -> Vec<CssRuleRaw> {
    let mut rules = vec![CssRuleRaw {
        prelude: String::new(),
        decls: Vec::new(),
    }];
    let mut stack = vec![0usize];
    let mut buffer = String::new();
    let mut parens = 0usize;
    let under = |prelude: &str, parent: &str| -> String {
        if !prelude.starts_with('@') {
            prelude.to_owned()
        } else if !parent.is_empty() && !parent.starts_with('@') {
            parent.to_owned()
        } else {
            let un = unescape_css(prelude);
            let bytes = un.as_bytes();
            let is_scope = bytes.len() >= 6
                && bytes[..6].eq_ignore_ascii_case(b"@scope")
                && bytes
                    .get(6)
                    .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
            if is_scope {
                String::from("*")
            } else {
                prelude.to_owned()
            }
        }
    };
    let flush = |buffer: &mut String, rules: &mut [CssRuleRaw], stack: &[usize]| {
        let text = js_trim(buffer).to_owned();
        buffer.clear();
        if let Some(colon) = text.find(':')
            && colon > 0
            && !text.starts_with('@')
            && let Some(&top) = stack.last()
            && let Some(rule) = rules.get_mut(top)
        {
            rule.decls.push((
                property_name(&text[..colon]),
                js_trim(&text[colon + 1..]).to_owned(),
            ));
        }
    };
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let end = string_end(css, i);
            buffer.push_str(&css[i..end]);
            i = end;
        } else if b == b'\\' {
            let next = css
                .get(i + 1..)
                .and_then(|r| r.chars().next())
                .map_or(i + 1, |c| i + 1 + c.len_utf8());
            buffer.push_str(&css[i..next]);
            i = next;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = css[i + 2..].find("*/").map_or(bytes.len(), |p| i + 4 + p);
            buffer.push(' ');
            i = end;
        } else if b == b'(' {
            parens += 1;
            buffer.push('(');
            i += 1;
        } else if b == b')' && parens > 0 {
            parens -= 1;
            buffer.push(')');
            i += 1;
        } else if parens > 0 {
            let ch = css[i..].chars().next().unwrap_or(' ');
            buffer.push(ch);
            i += ch.len_utf8();
        } else if b == b'{' {
            let parent_prelude = stack
                .last()
                .and_then(|&idx| rules.get(idx))
                .map_or("", |r| r.prelude.as_str())
                .to_owned();
            let prelude = under(js_trim(&buffer), &parent_prelude);
            buffer.clear();
            let idx = rules.len();
            rules.push(CssRuleRaw {
                prelude,
                decls: Vec::new(),
            });
            stack.push(idx);
            i += 1;
        } else if b == b'}' {
            flush(&mut buffer, &mut rules, &stack);
            if stack.len() > 1 {
                stack.pop();
            }
            i += 1;
        } else if b == b';' {
            flush(&mut buffer, &mut rules, &stack);
            i += 1;
        } else {
            let ch = css[i..].chars().next().unwrap_or(' ');
            buffer.push(ch);
            i += ch.len_utf8();
        }
    }
    flush(&mut buffer, &mut rules, &stack);
    rules
}

fn selector_list(prelude: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = prelude.as_bytes();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut bare = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let next = prelude
                .get(i + 1..)
                .and_then(|r| r.chars().next())
                .map_or(i + 1, |c| i + 1 + c.len_utf8());
            if depth == 0 {
                bare.push_str(&prelude[i..next]);
            }
            i = next;
        } else if b == b'"' || b == b'\'' {
            i = string_end(prelude, i);
        } else if b == b'[' || b == b'(' {
            depth += 1;
            i += 1;
        } else if b == b']' || b == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
        } else if depth > 0 {
            let ch = prelude[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
        } else if b == b',' {
            out.push((prelude[start..i].to_owned(), std::mem::take(&mut bare)));
            start = i + 1;
            i += 1;
        } else {
            let ch = prelude[i..].chars().next().unwrap_or(' ');
            bare.push(ch);
            i += ch.len_utf8();
        }
    }
    out.push((prelude[start..].to_owned(), bare));
    out
}

#[derive(Default)]
struct Subject {
    tag: Option<String>,
    classes: Vec<String>,
    ids: Vec<String>,
}

fn subject_of(bare: &str) -> Subject {
    let trimmed = js_trim(bare);
    let last = trimmed
        .rsplit(|c: char| jsws(c) || matches!(c, '>' | '+' | '~'))
        .next()
        .unwrap_or("")
        .to_lowercase();
    if last.contains('\\') || last.contains('|') {
        return Subject::default();
    }
    let bytes = last.as_bytes();
    let tag = if bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        let end = bytes
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-')
            .count();
        Some(last[..end].to_owned())
    } else {
        None
    };
    let mut classes = Vec::new();
    let mut ids = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' || b == b'#' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end > start {
                if b == b'.' {
                    classes.push(last[start..end].to_owned());
                } else {
                    ids.push(last[start..end].to_owned());
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    Subject { tag, classes, ids }
}

struct SelectorSubjects<T> {
    index: HashMap<String, Vec<(Subject, T)>>,
    size: usize,
}

impl<T> Default for SelectorSubjects<T> {
    fn default() -> Self {
        Self {
            index: HashMap::new(),
            size: 0,
        }
    }
}

impl<T> SelectorSubjects<T> {
    fn add(&mut self, bare: &str, value: T) -> bool {
        self.size += 1;
        if self.size > MAX_RULES {
            return false;
        }
        let subject = subject_of(bare);
        let key = if let Some(c) = subject.classes.first() {
            format!(".{c}")
        } else if let Some(id) = subject.ids.first() {
            format!("#{id}")
        } else if let Some(tag) = &subject.tag {
            tag.clone()
        } else {
            String::from("*")
        };
        self.index.entry(key).or_default().push((subject, value));
        true
    }

    fn visit_matching(
        &self,
        tag: &str,
        id: Option<&str>,
        classes: &HashSet<String>,
        steps: &mut usize,
        max_steps: usize,
        mut on_match: impl FnMut(&T) -> bool,
    ) -> Result<(), ()> {
        let mut keys = Vec::with_capacity(2 + usize::from(id.is_some()) + classes.len());
        keys.push(String::from("*"));
        keys.push(tag.to_owned());
        if let Some(id) = id
            && !id.is_empty()
        {
            keys.push(format!("#{id}"));
        }
        for c in classes {
            keys.push(format!(".{c}"));
        }
        for key in keys {
            if let Some(list) = self.index.get(&key) {
                for (subject, value) in list {
                    *steps += 1;
                    if *steps > max_steps {
                        return Err(());
                    }
                    if subject.tag.as_deref().is_none_or(|t| t == tag)
                        && subject.classes.iter().all(|c| classes.contains(c))
                        && subject.ids.iter().all(|sid| id == Some(sid.as_str()))
                        && !on_match(value)
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn matches(
        &self,
        tag: &str,
        id: Option<&str>,
        classes: &HashSet<String>,
        steps: &mut usize,
    ) -> Result<bool, ()> {
        let mut found = false;
        self.visit_matching(tag, id, classes, steps, CSS_STEPS, |_| {
            found = true;
            false
        })?;
        Ok(found)
    }
}

fn arguments_end(value: &str, start: usize) -> usize {
    let bytes = value.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = skip_escape(value, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = string_end(value, i);
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return i;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn top_comma(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = skip_escape(value, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = string_end(value, i);
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        } else if b == b',' && depth == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn leading_ident(value: &str) -> String {
    let trimmed = value.trim_start_matches(jsws);
    CSS_IDENT_RE
        .as_ref()
        .and_then(|re| re.find(trimmed))
        .map(|m| unescape_css(m.as_str()))
        .unwrap_or_default()
}

fn parse_pieces(value: &str, depth: usize) -> Vec<Piece> {
    if depth > 64 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let end = string_end(value, i);
            let inner_end = if end > i + 1 && bytes[end - 1] == b {
                end - 1
            } else {
                end
            };
            out.push(Piece::Text(unescape_css(&value[i + 1..inner_end])));
            i = end;
            continue;
        }
        let Some(m) = CSS_IDENT_RE.as_ref().and_then(|re| re.find(&value[i..])) else {
            let ch = value[i..].chars().next().unwrap_or(' ');
            i += ch.len_utf8();
            continue;
        };
        let name = unescape_css(m.as_str());
        let after = i + m.end();
        if bytes.get(after) != Some(&b'(') {
            out.push(Piece::Ident(name));
            i = after;
            continue;
        }
        let close = arguments_end(value, after + 1);
        let argument = &value[after + 1..close];
        let comma = top_comma(argument);
        let fn_name = name.to_lowercase();
        let fallback = comma.map(|c| parse_pieces(&argument[c + 1..], depth + 1));
        if fn_name == "attr" {
            out.push(Piece::Attr {
                name: leading_ident(argument).to_lowercase(),
                fallback,
            });
        } else if fn_name == "var" {
            out.push(Piece::Var {
                name: leading_ident(argument),
                fallback,
            });
        } else if fn_name != "url" {
            out.extend(parse_pieces(argument, depth + 1));
        }
        i = (close + 1).min(bytes.len());
    }
    out
}

fn collect_attr_names(list: &[Piece], names: &mut HashSet<String>) {
    for piece in list {
        match piece {
            Piece::Attr { name, fallback } => {
                names.insert(name.clone());
                if let Some(fb) = fallback {
                    collect_attr_names(fb, names);
                }
            }
            Piece::Var {
                fallback: Some(fb), ..
            } => {
                collect_attr_names(fb, names);
            }
            _ => {}
        }
    }
}

fn charge_css_bytes(bytes: &mut usize, add: usize) -> Result<(), ()> {
    let next = bytes.checked_add(add).ok_or(())?;
    if next > CSS_MAX_TOTAL_BYTES {
        return Err(());
    }
    *bytes = next;
    Ok(())
}

fn append_variants<S: AsRef<str>>(
    bytes: &mut usize,
    variants: &mut Vec<String>,
    texts: &[S],
) -> Result<(), ()> {
    if texts.is_empty() {
        variants.clear();
        return Ok(());
    }
    if let [single] = texts {
        let t = single.as_ref();
        if t.is_empty() {
            return Ok(());
        }
        for v in variants.iter() {
            if v.len()
                .checked_add(t.len())
                .is_none_or(|n| n > CSS_MAX_VARIANT_BYTES)
            {
                return Err(());
            }
        }
        charge_css_bytes(bytes, variants.len().checked_mul(t.len()).ok_or(())?)?;
        for v in variants.iter_mut() {
            v.push_str(t);
        }
        return Ok(());
    }
    let mut uniq: HashMap<String, usize> = HashMap::new();
    for v in variants.iter() {
        for item in texts {
            let t = item.as_ref();
            let new_len = v.len().checked_add(t.len()).ok_or(())?;
            if new_len > CSS_MAX_VARIANT_BYTES {
                return Err(());
            }
            charge_css_bytes(bytes, new_len.max(1))?;
            let mut combined = String::with_capacity(new_len);
            combined.push_str(v);
            combined.push_str(t);
            let next_idx = uniq.len();
            uniq.entry(combined).or_insert(next_idx);
            if uniq.len() > VARIANTS {
                return Err(());
            }
        }
    }
    let mut ordered: Vec<(String, usize)> = uniq.into_iter().collect();
    ordered.sort_unstable_by_key(|&(_, idx)| idx);
    *variants = ordered.into_iter().map(|(s, _)| s).collect();
    Ok(())
}

impl CssReader {
    fn build(sheets: &[String], styles: &[String], hosts: &mut OrderedSet) -> Result<Self, ()> {
        for sheet in sheets.iter().chain(styles.iter()) {
            let css = strip_block_comments(sheet);
            extract_url_hosts(&jevf::normalize(&css), hosts);
            let unescaped = unescape_css(&css);
            extract_url_hosts(&jevf::normalize(&unescaped), hosts);
        }
        let mut all_rules = Vec::new();
        for sheet in sheets {
            all_rules.extend(css_rules(sheet));
        }
        let mut inline_decls = Vec::new();
        for style in styles {
            if let Some(first) = css_rules(style).into_iter().next() {
                inline_decls.extend(first.decls);
            }
        }
        let mut decls: Vec<(String, String)> = Vec::new();
        for rule in &all_rules {
            decls.extend(rule.decls.iter().cloned());
        }
        decls.extend(inline_decls);

        let mut intern_val: HashMap<String, usize> = HashMap::new();
        let mut parsed_raw: Vec<String> = Vec::new();
        let mut decl_ids: Vec<usize> = Vec::with_capacity(decls.len());
        let mut prop_vecs: HashMap<String, Vec<usize>> = HashMap::new();
        for (name, value) in &decls {
            let id = if let Some(&existing) = intern_val.get(value) {
                existing
            } else {
                let next = parsed_raw.len();
                parsed_raw.push(value.clone());
                intern_val.insert(value.clone(), next);
                next
            };
            decl_ids.push(id);
            if name.starts_with("--") {
                prop_vecs.entry(name.clone()).or_default().push(id);
            }
        }
        let properties: HashMap<String, Rc<[usize]>> = prop_vecs
            .into_iter()
            .map(|(k, v)| (k, Rc::from(v)))
            .collect();
        let parsed_cache = vec![None; parsed_raw.len()];

        let mut reader = Self {
            texts: Vec::new(),
            properties,
            parsed_raw,
            parsed_cache,
            per_element: Vec::new(),
            attr_names: HashSet::new(),
            subjects: SelectorSubjects::default(),
            steps: 0,
            bytes: 0,
        };

        let mut drawn_all: Vec<(Rc<[Piece]>, bool)> = Vec::new();
        for ((name, _), &val_id) in decls.iter().zip(&decl_ids) {
            if is_undrawn_prop(name) {
                continue;
            }
            let list = reader.tokens_by_id(val_id)?;
            let idents = is_symbol_prop(name);
            let mut seen = Vec::new();
            let (draws, has_attr) = reader.refers(&list, idents, &mut seen)?;
            if draws {
                if has_attr {
                    reader.per_element.push(Drawn {
                        list: Rc::clone(&list),
                        idents,
                    });
                }
                drawn_all.push((list, idents));
            }
        }
        for val_id in 0..reader.parsed_raw.len() {
            let list = reader.tokens_by_id(val_id)?;
            collect_attr_names(&list, &mut reader.attr_names);
        }
        let mut text_set: HashSet<String> = HashSet::new();
        for (list, idents) in drawn_all {
            let mut seen = Vec::new();
            for t in reader.evaluate(&list, None, idents, &mut seen)? {
                let trimmed = js_trim(&t);
                if !trimmed.is_empty() && text_set.insert(trimmed.to_owned()) {
                    reader.texts.push(trimmed.to_owned());
                }
            }
        }
        for rule in &all_rules {
            if !rule.prelude.is_empty() && !rule.prelude.starts_with('@') && displays(&rule.decls) {
                for (_, bare) in selector_list(&rule.prelude) {
                    if !PSEUDO_EL_RE.as_ref().is_some_and(|re| re.is_match(&bare))
                        && !reader.subjects.add(&bare, ())
                    {
                        return Err(());
                    }
                }
            }
        }
        Ok(reader)
    }

    fn tokens_by_id(&mut self, id: usize) -> Result<Rc<[Piece]>, ()> {
        if let Some(Some(p)) = self.parsed_cache.get(id) {
            return Ok(Rc::clone(p));
        }
        let value = self.parsed_raw.get(id).ok_or(())?;
        self.steps = self.steps.saturating_add(u16len(value));
        if self.steps > CSS_STEPS {
            return Err(());
        }
        let p: Rc<[Piece]> = Rc::from(parse_pieces(value, 0));
        if let Some(slot) = self.parsed_cache.get_mut(id) {
            *slot = Some(Rc::clone(&p));
        }
        Ok(p)
    }

    fn refers(
        &mut self,
        list: &[Piece],
        idents: bool,
        seen: &mut Vec<String>,
    ) -> Result<(bool, bool), ()> {
        let mut draws = false;
        let mut attrs = false;
        for piece in list {
            self.steps += 1;
            if self.steps > CSS_STEPS {
                return Err(());
            }
            match piece {
                Piece::Text(_) => draws = true,
                Piece::Ident(_) => draws |= idents,
                Piece::Attr { fallback, .. } => {
                    draws = true;
                    attrs = true;
                    if let Some(fb) = fallback {
                        let (d, a) = self.refers(fb, idents, seen)?;
                        draws |= d;
                        attrs |= a;
                    }
                }
                Piece::Var { name, fallback } => {
                    charge_css_bytes(&mut self.bytes, name.len())?;
                    if let Some(values) = self.properties.get(name).cloned() {
                        for &val_id in values.iter() {
                            if seen.contains(name) || seen.len() >= VAR_DEPTH {
                                return Err(());
                            }
                            charge_css_bytes(&mut self.bytes, 1)?;
                            let tok = self.tokens_by_id(val_id)?;
                            seen.push(name.clone());
                            let (d, a) = self.refers(&tok, idents, seen)?;
                            seen.pop();
                            draws |= d;
                            attrs |= a;
                        }
                    }
                    if let Some(fb) = fallback {
                        let (d, a) = self.refers(fb, idents, seen)?;
                        draws |= d;
                        attrs |= a;
                    }
                }
            }
        }
        Ok((draws, attrs))
    }

    fn evaluate(
        &mut self,
        list: &[Piece],
        element: Option<&HashMap<&str, &str>>,
        idents: bool,
        seen: &mut Vec<String>,
    ) -> Result<Vec<String>, ()> {
        let mut variants = vec![String::new()];
        for piece in list {
            self.steps += 1;
            if self.steps > CSS_STEPS {
                return Err(());
            }
            match piece {
                Piece::Text(t) => append_variants(&mut self.bytes, &mut variants, &[t.as_str()])?,
                Piece::Ident(id) => {
                    if idents {
                        append_variants(&mut self.bytes, &mut variants, &[id.as_str()])?;
                        append_variants(&mut self.bytes, &mut variants, &[" "])?;
                    }
                }
                Piece::Attr { name, fallback } => {
                    if let Some(&val) = element.and_then(|e| e.get(name.as_str())) {
                        append_variants(&mut self.bytes, &mut variants, &[val])?;
                    } else if let Some(fb) = fallback {
                        let vals = self.evaluate(fb, element, idents, seen)?;
                        append_variants(&mut self.bytes, &mut variants, &vals)?;
                    }
                }
                Piece::Var { name, fallback } => {
                    charge_css_bytes(&mut self.bytes, name.len())?;
                    if let Some(values) = self.properties.get(name).cloned()
                        && !values.is_empty()
                    {
                        if seen.contains(name) || seen.len() >= VAR_DEPTH {
                            return Err(());
                        }
                        if let [val_id] = values.as_ref() {
                            let tok = self.tokens_by_id(*val_id)?;
                            seen.push(name.clone());
                            let vals = self.evaluate(&tok, element, idents, seen)?;
                            seen.pop();
                            append_variants(&mut self.bytes, &mut variants, &vals)?;
                        } else {
                            let mut all = Vec::new();
                            for &val_id in values.iter() {
                                charge_css_bytes(&mut self.bytes, 1)?;
                                let tok = self.tokens_by_id(val_id)?;
                                seen.push(name.clone());
                                let vals = self.evaluate(&tok, element, idents, seen)?;
                                seen.pop();
                                all.extend(vals);
                            }
                            append_variants(&mut self.bytes, &mut variants, &all)?;
                        }
                    } else if let Some(fb) = fallback {
                        let vals = self.evaluate(fb, element, idents, seen)?;
                        append_variants(&mut self.bytes, &mut variants, &vals)?;
                    }
                }
            }
        }
        Ok(variants)
    }

    fn attributes(&mut self, attrs: &[Attr]) -> Result<Vec<String>, ()> {
        if self.per_element.is_empty() || !attrs.iter().any(|a| self.attr_names.contains(&a.name)) {
            return Ok(Vec::new());
        }
        let mut element: HashMap<&str, &str> = HashMap::with_capacity(attrs.len());
        for a in attrs {
            element.insert(a.name.as_str(), a.value.as_str());
        }
        let mut out = Vec::new();
        for i in 0..self.per_element.len() {
            let list = Rc::clone(&self.per_element[i].list);
            let idents = self.per_element[i].idents;
            let mut seen = Vec::new();
            for t in self.evaluate(&list, Some(&element), idents, &mut seen)? {
                let trimmed = js_trim(&t);
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
        }
        Ok(out)
    }

    fn shown(&mut self, tag: &str, attrs: &[Attr]) -> Result<bool, ()> {
        if let Some(style) = attrs.iter().find(|a| a.name == "style")
            && let Some(first) = css_rules(&style.value).first()
            && displays(&first.decls)
        {
            return Ok(true);
        }
        let class_str = attrs
            .iter()
            .find(|a| a.name == "class")
            .map_or("", |a| a.value.as_str())
            .to_lowercase();
        let classes: HashSet<String> = split_js_ws_all(&class_str)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let id = attrs
            .iter()
            .find(|a| a.name == "id")
            .map(|a| a.value.to_lowercase());
        self.subjects
            .matches(tag, id.as_deref(), &classes, &mut self.steps)
    }
}

// ===================================================================================================================
// `screened-html.ts` `screenedHtmlStats` (`kept = false`)
// ===================================================================================================================

const IMAGE_FREE_PIXELS: f64 = 200.0 * 200.0;
const IMAGE_PIXELS_PER_WORD: f64 = (600.0 * 300.0) / 25.0;
const READABLE: f64 = 1.6;
const MIN_FONT_PX: f64 = 8.0;
pub(crate) const MAX_SHEET_BYTES: usize = 256 * 1024;
const MAX_STEPS: usize = 2_000_000;
const MAX_NEED_CHECKS: usize = 16_000_000;
const MAX_STYLE_DECLS: usize = 2_000_000;
const MAX_STYLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

#[derive(Debug, Default)]
pub(crate) struct HtmlStats {
    pub(crate) words: usize,
    pub(crate) hidden_words: usize,
    pub(crate) recolored_words: usize,
    pub(crate) words_required_by_images: Option<u64>,
    pub(crate) image_rule_passes: bool,
}

type Rgb = [u8; 3];

#[derive(Clone, Copy)]
struct Color {
    rgb: Rgb,
    alpha: f64,
}

static NAMED_COLORS: LazyLock<HashMap<&'static str, Rgb>> = LazyLock::new(|| {
    const TABLE: &str = "aliceblue:f0f8ff antiquewhite:faebd7 aqua:00ffff aquamarine:7fffd4 azure:f0ffff beige:f5f5dc bisque:ffe4c4 black:000000 blanchedalmond:ffebcd blue:0000ff blueviolet:8a2be2 brown:a52a2a burlywood:deb887 cadetblue:5f9ea0 chartreuse:7fff00 chocolate:d2691e coral:ff7f50 cornflowerblue:6495ed cornsilk:fff8dc crimson:dc143c cyan:00ffff darkblue:00008b darkcyan:008b8b darkgoldenrod:b8860b darkgray:a9a9a9 darkgreen:006400 darkgrey:a9a9a9 darkkhaki:bdb76b darkmagenta:8b008b darkolivegreen:556b2f darkorange:ff8c00 darkorchid:9932cc darkred:8b0000 darksalmon:e9967a darkseagreen:8fbc8f darkslateblue:483d8b darkslategray:2f4f4f darkslategrey:2f4f4f darkturquoise:00ced1 darkviolet:9400d3 deeppink:ff1493 deepskyblue:00bfff dimgray:696969 dimgrey:696969 dodgerblue:1e90ff firebrick:b22222 floralwhite:fffaf0 forestgreen:228b22 fuchsia:ff00ff gainsboro:dcdcdc ghostwhite:f8f8ff gold:ffd700 goldenrod:daa520 gray:808080 green:008000 greenyellow:adff2f grey:808080 honeydew:f0fff0 hotpink:ff69b4 indianred:cd5c5c indigo:4b0082 ivory:fffff0 khaki:f0e68c lavender:e6e6fa lavenderblush:fff0f5 lawngreen:7cfc00 lemonchiffon:fffacd lightblue:add8e6 lightcoral:f08080 lightcyan:e0ffff lightgoldenrodyellow:fafad2 lightgray:d3d3d3 lightgreen:90ee90 lightgrey:d3d3d3 lightpink:ffb6c1 lightsalmon:ffa07a lightseagreen:20b2aa lightskyblue:87cefa lightslategray:778899 lightslategrey:778899 lightsteelblue:b0c4de lightyellow:ffffe0 lime:00ff00 limegreen:32cd32 linen:faf0e6 magenta:ff00ff maroon:800000 mediumaquamarine:66cdaa mediumblue:0000cd mediumorchid:ba55d3 mediumpurple:9370db mediumseagreen:3cb371 mediumslateblue:7b68ee mediumspringgreen:00fa9a mediumturquoise:48d1cc mediumvioletred:c71585 midnightblue:191970 mintcream:f5fffa mistyrose:ffe4e1 moccasin:ffe4b5 navajowhite:ffdead navy:000080 oldlace:fdf5e6 olive:808000 olivedrab:6b8e23 orange:ffa500 orangered:ff4500 orchid:da70d6 palegoldenrod:eee8aa palegreen:98fb98 paleturquoise:afeeee palevioletred:db7093 papayawhip:ffefd5 peachpuff:ffdab9 peru:cd853f pink:ffc0cb plum:dda0dd powderblue:b0e0e6 purple:800080 rebeccapurple:663399 red:ff0000 rosybrown:bc8f8f royalblue:4169e1 saddlebrown:8b4513 salmon:fa8072 sandybrown:f4a460 seagreen:2e8b57 seashell:fff5ee sienna:a52a2d silver:c0c0c0 skyblue:87ceeb slateblue:6a5acd slategray:708090 slategrey:708090 snow:fffafa springgreen:00ff7f steelblue:4682b4 tan:d2b48c teal:008080 thistle:d8bfd8 tomato:ff6347 turquoise:40e0d0 violet:ee82ee wheat:f5deb3 white:ffffff whitesmoke:f5f5f5 yellow:ffff00 yellowgreen:9acd32";
    let mut map = HashMap::with_capacity(148);
    for entry in TABLE.split(' ') {
        if let Some((name, hex)) = entry.split_once(':')
            && hex.len() == 6
            && let (Ok(r), Ok(g), Ok(b)) = (
                u8::from_str_radix(&hex[0..2], 16),
                u8::from_str_radix(&hex[2..4], 16),
                u8::from_str_radix(&hex[4..6], 16),
            )
        {
            map.insert(name, [r, g, b]);
        }
    }
    map
});

static RGB_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^rgba?\((\d{1,3}%?),(\d{1,3}%?),(\d{1,3}%?)(?:,(\d*\.?\d+%?))?\)$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static PX_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^(-?\d*\.?\d+)(px|pt|em|rem|%)?$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static HIDES_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r"(?i)(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|max-height\s*:\s*0(?:px)?|font-size\s*:\s*[01](?:\.\d+)?(?:px|pt)?)\s*(?:;|$)",
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static IMPORTANT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)!\s*important\s*$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static AT_STMT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r#"(?i)@(?:import|charset|namespace|layer)(?-u:\b)(?:url\([^)]*\)|"[^"]*"|'[^']*'|[^;{])*;"#,
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static FONT_SHORTHAND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r#"^(?:(?:normal|italic|oblique|small-caps|bold|bolder|lighter|[1-9]00) )*([A-Za-z0-9_.%-]+)(?:/([A-Za-z0-9_.%]+))? ([A-Za-z0-9_\s,'"-]+)$"#,
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

static NTH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^([+-]?\d*)n([+-]\d+)?$|^([+-]?\d+)$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static ATTR_SEL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(
        r#"^\s*([-A-Za-z0-9_]+)\s*(?:([~|^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+)))?\s*$"#,
    )
    .size_limit(REGEX_SIZE_LIMIT)
    .build()
    .ok()
});

fn color_of(token: &str) -> Option<Color> {
    let v = token.to_lowercase();
    if let Some(&rgb) = NAMED_COLORS.get(v.as_str()) {
        return Some(Color { rgb, alpha: 1.0 });
    }
    if let Some(hex) = v.strip_prefix('#')
        && matches!(hex.len(), 3 | 4 | 6 | 8)
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let long = if hex.len() <= 4 {
            let mut s = String::with_capacity(hex.len() * 2);
            for b in hex.bytes() {
                s.push(char::from(b));
                s.push(char::from(b));
            }
            s
        } else {
            hex.to_owned()
        };
        let r = u8::from_str_radix(&long[0..2], 16).ok()?;
        let g = u8::from_str_radix(&long[2..4], 16).ok()?;
        let b = u8::from_str_radix(&long[4..6], 16).ok()?;
        let alpha = if long.len() == 8 {
            f64::from(u8::from_str_radix(&long[6..8], 16).ok()?) / 255.0
        } else {
            1.0
        };
        return Some(Color {
            rgb: [r, g, b],
            alpha,
        });
    }
    let cap = RGB_RE.as_ref()?.captures(&v)?;
    let channel = |s: &str| -> Option<u8> {
        let val = if let Some(p) = s.strip_suffix('%') {
            js_round(p.parse::<f64>().ok()? * 2.55)
        } else {
            s.parse::<f64>().ok()?
        };
        Some(val.clamp(0.0, 255.0) as u8)
    };
    let r = channel(cap.get(1)?.as_str())?;
    let g = channel(cap.get(2)?.as_str())?;
    let b = channel(cap.get(3)?.as_str())?;
    let alpha = match cap.get(4) {
        None => 1.0,
        Some(m) => {
            let s = m.as_str();
            let raw = if let Some(p) = s.strip_suffix('%') {
                p.parse::<f64>().ok()? / 100.0
            } else {
                s.parse::<f64>().ok()?
            };
            raw.clamp(0.0, 1.0)
        }
    };
    Some(Color {
        rgb: [r, g, b],
        alpha,
    })
}

fn blend(over: Rgb, alpha: f64, under: Rgb) -> Rgb {
    let ch = |o: u8, u: u8| -> u8 {
        js_round(f64::from(o) * alpha + f64::from(u) * (1.0 - alpha)).clamp(0.0, 255.0) as u8
    };
    [
        ch(over[0], under[0]),
        ch(over[1], under[1]),
        ch(over[2], under[2]),
    ]
}

fn luminance(c: Rgb) -> f64 {
    let lin = |n: u8| -> f64 {
        let s = f64::from(n) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2])
}

fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (high, low) = if la >= lb { (la, lb) } else { (lb, la) };
    (high + 0.05) / (low + 0.05)
}

fn px(token: &str, em: f64, base: f64) -> Option<f64> {
    let cap = PX_RE.as_ref()?.captures(token)?;
    let n = cap.get(1)?.as_str().parse::<f64>().ok()?;
    match cap.get(2).map(|m| m.as_str()) {
        Some("px") => Some(n),
        Some("pt") => Some(n * 4.0 / 3.0),
        Some("em") => Some(n * em),
        Some("rem") => Some(n * 16.0),
        Some("%") => Some(n * base / 100.0),
        _ => (n == 0.0).then_some(0.0),
    }
}

fn font_px(token: &str, parent: f64) -> Option<f64> {
    match token {
        "xx-small" => Some(9.0),
        "x-small" => Some(10.0),
        "small" => Some(13.0),
        "medium" => Some(16.0),
        "large" => Some(18.0),
        "x-large" => Some(24.0),
        "xx-large" => Some(32.0),
        "xxx-large" => Some(48.0),
        "larger" => Some(parent * 1.2),
        "smaller" => Some(parent / 1.2),
        _ => px(token, parent, parent),
    }
}

fn within(token: &str, max: f64) -> bool {
    px(token, 16.0, 300.0).is_some_and(|n| n >= 0.0 && n <= max)
}

fn is_valid_family(v: &str) -> bool {
    !v.is_empty()
        && v.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | ',' | '\'' | '"' | '-') || jsws(c)
        })
}

fn is_valid_line_height(v: &str) -> bool {
    if v == "normal" {
        return true;
    }
    if !v.is_empty()
        && v.bytes().any(|b| b.is_ascii_digit())
        && v.bytes().filter(|&b| b == b'.').count() <= 1
        && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !v.ends_with('.')
        && v.parse::<f64>().is_ok_and(|n| n >= 0.8)
    {
        return true;
    }
    px(v, 16.0, 16.0).is_some_and(|n| n >= 10.0)
}

fn has_non_rgb_paren(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            let is_rgb = i >= 3 && &bytes[i - 3..i] == b"rgb";
            let is_rgba = i >= 4 && &bytes[i - 4..i] == b"rgba";
            if !is_rgb && !is_rgba {
                return true;
            }
        }
    }
    false
}

fn normalize_style_value(raw: &str) -> String {
    let lower = raw.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let chars: Vec<(usize, char)> = lower.char_indices().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        // Match `\s*\(\s*([^)]*?)\s*\)`
        let mut scan = idx;
        while scan < chars.len() && jsws(chars[scan].1) {
            scan += 1;
        }
        if scan < chars.len() && chars[scan].1 == '(' {
            let mut inner_start = scan + 1;
            while inner_start < chars.len() && jsws(chars[inner_start].1) {
                inner_start += 1;
            }
            let mut close = inner_start;
            while close < chars.len() && chars[close].1 != ')' {
                close += 1;
            }
            if close < chars.len() {
                let mut inner_end = close;
                while inner_end > inner_start && jsws(chars[inner_end - 1].1) {
                    inner_end -= 1;
                }
                let inner = if inner_start < inner_end {
                    let s = chars[inner_start].0;
                    let e = chars[inner_end].0;
                    &lower[s..e]
                } else {
                    ""
                };
                out.push('(');
                let mut parts = inner.split(',');
                let mut first_part = true;
                for part in &mut parts {
                    if !first_part {
                        out.push(',');
                    }
                    first_part = false;
                    let trimmed = js_trim(part);
                    let mut first_ws = true;
                    for tok in split_js_ws(trimmed) {
                        if !first_ws {
                            out.push(',');
                        }
                        first_ws = false;
                        out.push_str(tok);
                    }
                }
                out.push(')');
                idx = close + 1;
                continue;
            }
        }
        out.push(chars[idx].1);
        idx += 1;
    }
    // `.replace(/\s+/g, ' ')`
    let mut collapsed = String::with_capacity(out.len());
    let mut in_ws = false;
    for c in out.chars() {
        if jsws(c) {
            if !in_ws {
                collapsed.push(' ');
                in_ws = true;
            }
        } else {
            collapsed.push(c);
            in_ws = false;
        }
    }
    collapsed
}

fn strip_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut quote: Option<u8> = None;
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let ch = css[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            if b == b'\\' && i < bytes.len() {
                let next = css[i..].chars().next().unwrap_or(' ');
                out.push(next);
                i += next.len_utf8();
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(char::from(b));
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = css[i + 2..].find("*/").map_or(bytes.len(), |p| i + 4 + p);
            out.push(' ');
            i = end;
            continue;
        }
        let ch = css[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug)]
pub(crate) struct Decl {
    property: String,
    value: String,
    important: bool,
    hides: bool,
}

fn parse_decls(body: &str) -> Vec<Decl> {
    let mut out = Vec::new();
    for item in body.split(';') {
        let Some(colon) = item.find(':') else {
            continue;
        };
        if colon < 1 {
            continue;
        }
        let property = js_trim(&item[..colon]).to_lowercase();
        let important = IMPORTANT_RE.as_ref().is_some_and(|re| re.is_match(item));
        let raw_val = &item[colon + 1..];
        let stripped = IMPORTANT_RE.as_ref().map_or(raw_val.to_owned(), |re| {
            re.replace(raw_val, "").into_owned()
        });
        let value = js_trim(&stripped).to_owned();
        if !property.is_empty() && !value.is_empty() {
            let hides = (!property.is_ascii()
                || matches!(
                    property.as_str(),
                    "display" | "visibility" | "opacity" | "max-height" | "font-size"
                ))
                && HIDES_RE
                    .as_ref()
                    .is_some_and(|re| re.is_match(&format!("{property}:{value}")));
            out.push(Decl {
                property,
                value,
                important,
                hides,
            });
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrOp {
    Eq,
    Includes,
    Dash,
    Prefix,
    Suffix,
    Substr,
}

struct AttrSel {
    name: String,
    op: Option<AttrOp>,
    value: Option<String>,
}

struct PseudoSel {
    name: String,
    argument: Option<String>,
}

#[derive(Default)]
struct Compound {
    tag: Option<String>,
    ids: Vec<String>,
    classes: Vec<String>,
    attributes: Vec<AttrSel>,
    pseudo: Vec<PseudoSel>,
    not: Vec<Compound>,
}

struct Selector {
    compounds: Vec<Compound>,
    combinators: Vec<char>,
    specificity: u64,
}

pub(crate) struct StyleRule {
    selector: Selector,
    pub(crate) declarations: Rc<[Decl]>,
    decl_bytes: usize,
    order: u64,
}

struct Facts {
    tag: String,
    attrs: HashMap<String, String>,
    classes: HashSet<String>,
    parent: Option<usize>,
    index: usize,
    type_index: usize,
    siblings: usize,
    type_siblings: usize,
    previous: Option<usize>,
}

fn is_pseudo(name: &str) -> bool {
    matches!(
        name,
        "first-child"
            | "last-child"
            | "only-child"
            | "first-of-type"
            | "last-of-type"
            | "only-of-type"
            | "nth-child"
            | "nth-last-child"
            | "nth-of-type"
            | "nth-last-of-type"
    )
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-') || c >= '\u{a0}'
}

fn parse_compound(text: &str, depth: usize) -> Option<Compound> {
    if depth > 32 {
        return None;
    }
    let mut compound = Compound::default();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let take_ident = |text: &str, i: &mut usize| -> Option<String> {
        let start = *i;
        let rest = text.get(start..)?;
        let len: usize = rest
            .chars()
            .take_while(|&c| is_ident_char(c))
            .map(char::len_utf8)
            .sum();
        if len == 0 {
            return None;
        }
        *i = start + len;
        Some(text[start..*i].to_lowercase())
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'*' {
            i += 1;
        } else if b == b'.' {
            i += 1;
            compound.classes.push(take_ident(text, &mut i)?);
        } else if b == b'#' {
            i += 1;
            compound.ids.push(take_ident(text, &mut i)?);
        } else if b == b'[' {
            let end = i + text[i..].find(']')?;
            let cap = ATTR_SEL_RE.as_ref()?.captures(&text[i + 1..end])?;
            let name = cap.get(1)?.as_str().to_lowercase();
            let op = match cap.get(2).map(|m| m.as_str()) {
                None => None,
                Some("=") => Some(AttrOp::Eq),
                Some("~=") => Some(AttrOp::Includes),
                Some("|=") => Some(AttrOp::Dash),
                Some("^=") => Some(AttrOp::Prefix),
                Some("$=") => Some(AttrOp::Suffix),
                Some("*=") => Some(AttrOp::Substr),
                Some(_) => return None,
            };
            let value = cap
                .get(3)
                .or_else(|| cap.get(4))
                .or_else(|| cap.get(5))
                .map(|m| m.as_str().to_owned());
            compound.attributes.push(AttrSel { name, op, value });
            i = end + 1;
        } else if b == b':' {
            if bytes.get(i + 1) == Some(&b':') {
                return None;
            }
            i += 1;
            let name = take_ident(text, &mut i)?;
            let argument = if bytes.get(i) == Some(&b'(') {
                let end = i + text[i..].find(')')?;
                let arg = text[i + 1..end].to_owned();
                i = end + 1;
                Some(arg)
            } else {
                None
            };
            if name == "not" {
                let arg = argument?;
                let inner = parse_compound(js_trim(&arg), depth + 1)?;
                compound.not.push(inner);
                continue;
            }
            if !is_pseudo(&name) {
                return None;
            }
            compound.pseudo.push(PseudoSel { name, argument });
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
            compound.tag = Some(take_ident(text, &mut i)?);
        } else {
            return None;
        }
    }
    Some(compound)
}

fn compound_weight(c: &Compound) -> u64 {
    (c.ids.len() as u64) * 10_000
        + ((c.classes.len() + c.attributes.len() + c.pseudo.len()) as u64) * 100
        + u64::from(c.tag.is_some())
        + c.not.iter().map(compound_weight).sum::<u64>()
}

fn parse_selector(text: &str) -> Option<Selector> {
    let mut tokens: Vec<&str> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'[' {
            let end = text[i + 1..].find(']').map_or(bytes.len(), |p| i + 2 + p);
            tokens.push(&text[i..end]);
            i = end;
        } else if b == b'(' {
            let end = text[i + 1..].find(')').map_or(bytes.len(), |p| i + 2 + p);
            tokens.push(&text[i..end]);
            i = end;
        } else if matches!(b, b'>' | b'+' | b'~') {
            tokens.push(&text[i..i + 1]);
            i += 1;
        } else if text[i..].chars().next().is_some_and(jsws) {
            let len: usize = text[i..]
                .chars()
                .take_while(|&c| jsws(c))
                .map(char::len_utf8)
                .sum();
            tokens.push(&text[i..i + len]);
            i += len;
        } else {
            let len: usize = text[i..]
                .chars()
                .take_while(|&c| !jsws(c) && !matches!(c, '>' | '+' | '~' | '[' | '('))
                .map(char::len_utf8)
                .sum();
            if len == 0 {
                let ch = text[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
                continue;
            }
            tokens.push(&text[i..i + len]);
            i += len;
        }
    }
    let mut compounds: Vec<Compound> = Vec::new();
    let mut combinators: Vec<char> = Vec::new();
    let mut buffer = String::new();
    let mut pending: Option<char> = None;
    let flush = |buffer: &mut String,
                 compounds: &mut Vec<Compound>,
                 combinators: &mut Vec<char>,
                 pending: &mut Option<char>|
     -> bool {
        if buffer.is_empty() {
            return true;
        }
        let Some(compound) = parse_compound(buffer, 0) else {
            return false;
        };
        buffer.clear();
        if !compounds.is_empty() {
            combinators.push(pending.unwrap_or(' '));
        }
        compounds.push(compound);
        *pending = None;
        true
    };
    for token in tokens {
        if token.chars().all(jsws) {
            if !flush(&mut buffer, &mut compounds, &mut combinators, &mut pending) {
                return None;
            }
            if pending.is_none() && !compounds.is_empty() {
                pending = Some(' ');
            }
        } else if matches!(token, ">" | "+" | "~") {
            if !flush(&mut buffer, &mut compounds, &mut combinators, &mut pending) {
                return None;
            }
            pending = token.chars().next();
        } else {
            buffer.push_str(token);
        }
    }
    if !flush(&mut buffer, &mut compounds, &mut combinators, &mut pending)
        || compounds.is_empty()
        || pending.is_some()
    {
        return None;
    }
    let specificity = compounds.iter().map(compound_weight).sum();
    Some(Selector {
        compounds,
        combinators,
        specificity,
    })
}

pub(crate) fn nth_matches(argument: Option<&str>, position: usize) -> bool {
    let a: String = argument
        .unwrap_or("")
        .chars()
        .filter(|&c| !jsws(c))
        .collect::<String>()
        .to_lowercase();
    if a == "odd" {
        return position % 2 == 1;
    }
    if a == "even" {
        return position.is_multiple_of(2);
    }
    let Some(cap) = NTH_RE.as_ref().and_then(|re| re.captures(&a)) else {
        return false;
    };
    let pos = position as i64;
    if let Some(m) = cap.get(3) {
        return m.as_str().parse::<i64>().ok() == Some(pos);
    }
    let step: i64 = match cap.get(1).map_or("", |m| m.as_str()) {
        "" | "+" => 1,
        "-" => -1,
        s => match s.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return false,
        },
    };
    let offset: i64 = match cap.get(2) {
        None => 0,
        Some(m) => match m.as_str().parse::<i64>() {
            Ok(v) => v,
            Err(_) => return false,
        },
    };
    if step == 0 {
        return pos == offset;
    }
    pos.checked_sub(offset)
        .is_some_and(|diff| diff.checked_rem(step) == Some(0) && diff.checked_div(step) >= Some(0))
}

fn matches_compound(facts: &Facts, compound: &Compound) -> bool {
    if let Some(tag) = &compound.tag
        && tag != &facts.tag
    {
        return false;
    }
    for id in &compound.ids {
        if facts.attrs.get("id").map(|s| s.to_lowercase()).as_deref() != Some(id.as_str()) {
            return false;
        }
    }
    for name in &compound.classes {
        if !facts.classes.contains(name) {
            return false;
        }
    }
    for a in &compound.attributes {
        let Some(actual) = facts.attrs.get(&a.name) else {
            return false;
        };
        let Some(op) = a.op else {
            continue;
        };
        let expected = a.value.as_deref().unwrap_or("");
        let ok = match op {
            AttrOp::Eq => actual == expected,
            AttrOp::Includes => split_js_ws_all(actual).into_iter().any(|w| w == expected),
            AttrOp::Dash => {
                actual == expected
                    || (actual.starts_with(expected)
                        && actual.as_bytes().get(expected.len()) == Some(&b'-'))
            }
            AttrOp::Prefix => actual.starts_with(expected),
            AttrOp::Suffix => actual.ends_with(expected),
            AttrOp::Substr => actual.contains(expected),
        };
        if !ok {
            return false;
        }
    }
    for inner in &compound.not {
        if matches_compound(facts, inner) {
            return false;
        }
    }
    for p in &compound.pseudo {
        let ok = match p.name.as_str() {
            "first-child" => facts.index == 1,
            "last-child" => facts.index == facts.siblings,
            "only-child" => facts.siblings == 1,
            "first-of-type" => facts.type_index == 1,
            "last-of-type" => facts.type_index == facts.type_siblings,
            "only-of-type" => facts.type_siblings == 1,
            "nth-child" => nth_matches(p.argument.as_deref(), facts.index),
            "nth-last-child" => {
                nth_matches(p.argument.as_deref(), facts.siblings - facts.index + 1)
            }
            "nth-of-type" => nth_matches(p.argument.as_deref(), facts.type_index),
            "nth-last-of-type" => nth_matches(
                p.argument.as_deref(),
                facts.type_siblings - facts.type_index + 1,
            ),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

pub(crate) fn parse_stylesheet_rules(sheet: &str, out: &mut Vec<StyleRule>) {
    let css = AT_STMT_RE.as_ref().map_or_else(
        || sheet.to_owned(),
        |re| re.replace_all(sheet, " ").into_owned(),
    );
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_RULES {
        let Some(open_rel) = css[i..].find('{') else {
            break;
        };
        let open = i + open_rel;
        let prelude = js_trim(&css[i..open]);
        let mut level = 1usize;
        let mut j = open + 1;
        while j < bytes.len() && level > 0 {
            if bytes[j] == b'{' {
                level += 1;
            } else if bytes[j] == b'}' {
                level -= 1;
            }
            j += 1;
        }
        let body_end = if level > 0 { bytes.len() } else { j - 1 };
        let body = &css[open + 1..body_end];
        i = j;
        if prelude.is_empty() || prelude.starts_with('@') {
            continue;
        }
        let parsed = parse_decls(body);
        if parsed.is_empty() {
            continue;
        }
        let decl_bytes: usize = parsed.iter().fold(0usize, |acc, d| {
            acc.saturating_add(d.property.len().saturating_add(d.value.len()).max(1))
        });
        let declarations: Rc<[Decl]> = Rc::from(parsed);
        for (text, _) in selector_list(prelude) {
            if out.len() >= MAX_RULES {
                break;
            }
            let normalized = collapse_js_ws(&text);
            if let Some(selector) = parse_selector(&normalized) {
                let order = out.len() as u64;
                out.push(StyleRule {
                    selector,
                    declarations: Rc::clone(&declarations),
                    decl_bytes,
                    order,
                });
            }
        }
    }
}

struct Inliner {
    parsed: Vec<StyleRule>,
    index: HashMap<String, Vec<(usize, Vec<usize>)>>,
    need_classes: HashMap<String, usize>,
    need_ids: HashMap<String, usize>,
    active_needs: Vec<bool>,
    undo_needs: Vec<usize>,
    active_path: Vec<(usize, usize)>,
    tree: HashMap<usize, Facts>,
    steps: usize,
    need_steps: usize,
    style_decls: usize,
    style_bytes: usize,
}

fn offer_decl<'a>(
    winners: &mut HashMap<&'a str, (&'a Decl, u128, u64)>,
    next_seq: &mut u64,
    d: &'a Decl,
    at: u128,
) {
    match winners.get_mut(d.property.as_str()) {
        None => {
            let seq = *next_seq;
            *next_seq += 1;
            winners.insert(d.property.as_str(), (d, at, seq));
        }
        Some(cur) if at >= cur.1 => {
            cur.0 = d;
            cur.1 = at;
        }
        Some(_) => {}
    }
}

fn walk_sel(
    parsed: &[StyleRule],
    tree: &HashMap<usize, Facts>,
    steps: &mut usize,
    rule_idx: usize,
    start_at: usize,
    subject: Option<usize>,
) -> Result<bool, ()> {
    let Some(initial) = subject else {
        return Ok(false);
    };
    // Explicit backtracking stack for `~` (previous sibling) and descendant (` `) combinators:
    // `(target_at, is_sibling, next_candidate)`. `>` and `+` transition without pushing, and each
    // pushed frame strictly decreases `target_at` while moving to an earlier node in the acyclic
    // tree, so stack length is bounded by `min(compounds.len(), tree.len())`.
    let mut stack: Vec<(usize, bool, usize)> = Vec::new();
    let mut at = start_at;
    let mut sub_id = initial;
    loop {
        *steps += 1;
        if *steps > MAX_STEPS {
            return Err(());
        }
        if let Some(facts) = tree.get(&sub_id)
            && let Some(rule) = parsed.get(rule_idx)
            && let Some(compound) = rule.selector.compounds.get(at)
            && matches_compound(facts, compound)
        {
            if at == 0 {
                return Ok(true);
            }
            let (first, backtrack_sibling) = match rule.selector.combinators[at - 1] {
                '>' => (facts.parent, None),
                '+' => (facts.previous, None),
                '~' => (facts.previous, Some(true)),
                _ => (facts.parent, Some(false)),
            };
            if let Some(next) = first {
                let next_at = at - 1;
                if let Some(is_sibling) = backtrack_sibling {
                    let follow = tree
                        .get(&next)
                        .and_then(|f| if is_sibling { f.previous } else { f.parent });
                    if let Some(rest) = follow {
                        stack.push((next_at, is_sibling, rest));
                    }
                }
                at = next_at;
                sub_id = next;
                continue;
            }
        }
        let Some((bt_at, is_sibling, next)) = stack.pop() else {
            return Ok(false);
        };
        let follow = tree
            .get(&next)
            .and_then(|f| if is_sibling { f.previous } else { f.parent });
        if let Some(rest) = follow {
            stack.push((bt_at, is_sibling, rest));
        }
        at = bt_at;
        sub_id = next;
    }
}

impl Inliner {
    fn build(sheets: &[String], doc: &Doc, root_id: usize) -> Self {
        Self::build_checked(sheets, doc, root_id, false).unwrap_or_else(|()| Self::empty())
    }

    fn empty() -> Self {
        Self {
            parsed: Vec::new(),
            index: HashMap::new(),
            need_classes: HashMap::new(),
            need_ids: HashMap::new(),
            active_needs: Vec::new(),
            undo_needs: Vec::new(),
            active_path: Vec::new(),
            tree: HashMap::new(),
            steps: 0,
            need_steps: 0,
            style_decls: 0,
            style_bytes: 0,
        }
    }

    fn build_checked(sheets: &[String], doc: &Doc, root_id: usize, kept: bool) -> Result<Self, ()> {
        let mut parsed = Vec::new();
        let text = sheets.join("\n");
        let text_u16 = u16len(&text);
        if text_u16 <= MAX_SHEET_BYTES {
            parse_stylesheet_rules(&strip_comments(&text), &mut parsed);
        }
        if kept && (text_u16 > MAX_SHEET_BYTES || parsed.len() >= MAX_RULES) {
            return Err(());
        }
        let mut tree = HashMap::new();
        let mut index: HashMap<String, Vec<(usize, Vec<usize>)>> = HashMap::new();
        let mut need_classes: HashMap<String, usize> = HashMap::new();
        let mut need_ids: HashMap<String, usize> = HashMap::new();
        let mut next_need = 0usize;
        if !parsed.is_empty() {
            survey(doc, root_id, None, &mut tree);
            let mut intern = |map: &mut HashMap<String, usize>, name: &str| -> usize {
                if let Some(&id) = map.get(name) {
                    id
                } else {
                    let id = next_need;
                    next_need += 1;
                    map.insert(name.to_owned(), id);
                    id
                }
            };
            for (ri, rule) in parsed.iter().enumerate() {
                if let Some(last) = rule.selector.compounds.last() {
                    let key = if let Some(c) = last.classes.first() {
                        format!(".{c}")
                    } else if let Some(id) = last.ids.first() {
                        format!("#{id}")
                    } else if let Some(tag) = &last.tag {
                        tag.clone()
                    } else {
                        String::from("*")
                    };
                    let mut needs = Vec::new();
                    let mut seen_needs = HashSet::new();
                    for c in &rule.selector.compounds {
                        for cls in &c.classes {
                            let id = intern(&mut need_classes, cls);
                            if seen_needs.insert(id) {
                                needs.push(id);
                            }
                        }
                        for raw_id in &c.ids {
                            let id = intern(&mut need_ids, raw_id);
                            if seen_needs.insert(id) {
                                needs.push(id);
                            }
                        }
                    }
                    index.entry(key).or_default().push((ri, needs));
                }
            }
        }
        Ok(Self {
            parsed,
            index,
            need_classes,
            need_ids,
            active_needs: vec![false; next_need],
            undo_needs: Vec::new(),
            active_path: Vec::new(),
            tree,
            steps: 0,
            need_steps: 0,
            style_decls: 0,
            style_bytes: 0,
        })
    }

    fn enter_node(&mut self, node_id: usize) {
        let mark = self.undo_needs.len();
        self.active_path.push((node_id, mark));
        let Some(facts) = self.tree.get(&node_id) else {
            return;
        };
        if !self.need_classes.is_empty() && !facts.classes.is_empty() {
            if self.need_classes.len() < facts.classes.len() {
                for (name, &id) in &self.need_classes {
                    if let Some(slot) = self.active_needs.get_mut(id)
                        && !*slot
                        && facts.classes.contains(name)
                    {
                        *slot = true;
                        self.undo_needs.push(id);
                    }
                }
            } else {
                for c in &facts.classes {
                    if let Some(&id) = self.need_classes.get(c)
                        && let Some(slot) = self.active_needs.get_mut(id)
                        && !*slot
                    {
                        *slot = true;
                        self.undo_needs.push(id);
                    }
                }
            }
        }
        if !self.need_ids.is_empty()
            && let Some(raw_id) = facts.attrs.get("id")
            && !raw_id.is_empty()
            && let Some(&id) = self.need_ids.get(&raw_id.to_lowercase())
            && let Some(slot) = self.active_needs.get_mut(id)
            && !*slot
        {
            *slot = true;
            self.undo_needs.push(id);
        }
    }

    fn sync_chain(&mut self, node_id: usize) {
        if self.active_needs.is_empty()
            || self
                .active_path
                .last()
                .is_some_and(|&(id, _)| id == node_id)
        {
            return;
        }
        let parent = self.tree.get(&node_id).and_then(|f| f.parent);
        if self.active_path.last().map(|&(id, _)| id) == parent {
            self.enter_node(node_id);
            return;
        }
        let mut to_enter = Vec::new();
        let mut cur = Some(node_id);
        let mut keep_len = 0usize;
        while let Some(id) = cur {
            if let Some(pos) = self.active_path.iter().rposition(|&(aid, _)| aid == id) {
                keep_len = pos + 1;
                break;
            }
            to_enter.push(id);
            cur = self.tree.get(&id).and_then(|f| f.parent);
        }
        while self.active_path.len() > keep_len {
            if let Some((_, mark)) = self.active_path.pop() {
                while self.undo_needs.len() > mark {
                    if let Some(need_id) = self.undo_needs.pop()
                        && let Some(slot) = self.active_needs.get_mut(need_id)
                    {
                        *slot = false;
                    }
                }
            }
        }
        for id in to_enter.into_iter().rev() {
            self.enter_node(id);
        }
    }

    fn styles_for<T>(
        &mut self,
        node_id: usize,
        attrs: &[Attr],
        f: impl FnOnce(&[&Decl]) -> T,
    ) -> Result<T, ()> {
        let inline_raw = attrs
            .iter()
            .find(|a| a.name == "style")
            .map_or("", |a| a.value.as_str());
        let inline = parse_decls(&strip_comments(inline_raw));
        let inline_bytes: usize = inline.iter().fold(0usize, |acc, d| {
            acc.saturating_add(d.property.len().saturating_add(d.value.len()).max(1))
        });
        self.style_decls = self.style_decls.checked_add(inline.len()).ok_or(())?;
        self.style_bytes = self.style_bytes.checked_add(inline_bytes).ok_or(())?;
        if self.style_decls > MAX_STYLE_DECLS || self.style_bytes > MAX_STYLE_BYTES {
            return Err(());
        }
        if self.parsed.is_empty() || !self.tree.contains_key(&node_id) {
            let refs: Vec<&Decl> = inline.iter().collect();
            return Ok(f(&refs));
        }
        self.sync_chain(node_id);
        let Self {
            parsed,
            index,
            active_needs,
            tree,
            steps,
            need_steps,
            style_decls,
            style_bytes,
            ..
        } = self;
        let lists = {
            let facts = &tree[&node_id];
            let mut lists = Vec::new();
            let mut push_if = |k: &str| {
                if let Some(list) = index.get(k) {
                    lists.push(list.as_slice());
                }
            };
            push_if("*");
            push_if(&facts.tag);
            let mut buf = String::new();
            if let Some(id) = facts.attrs.get("id")
                && !id.is_empty()
            {
                buf.push('#');
                buf.push_str(&id.to_lowercase());
                push_if(&buf);
            }
            for c in &facts.classes {
                buf.clear();
                buf.push('.');
                buf.push_str(c);
                push_if(&buf);
            }
            lists
        };
        let rank = |d: &Decl, spec: u64, order: u64| -> u128 {
            (if d.important {
                1_000_000_000_000u128
            } else {
                0
            }) + u128::from(spec) * 100_000
                + u128::from(order)
        };
        let mut winners: HashMap<&str, (&Decl, u128, u64)> = HashMap::new();
        let mut next_seq = 0u64;
        for list in lists {
            for (ri, needs) in list {
                *steps += 1;
                if *steps > MAX_STEPS {
                    return Err(());
                }
                let mut has_needs = true;
                for &need in needs {
                    *need_steps += 1;
                    if *need_steps > MAX_NEED_CHECKS {
                        return Err(());
                    }
                    if !active_needs.get(need).copied().unwrap_or(false) {
                        has_needs = false;
                        break;
                    }
                }
                let rule = &parsed[*ri];
                let last = rule.selector.compounds.len() - 1;
                if has_needs && walk_sel(parsed, tree, steps, *ri, last, Some(node_id))? {
                    let spec = rule.selector.specificity;
                    let order = rule.order;
                    *style_decls = style_decls.checked_add(rule.declarations.len()).ok_or(())?;
                    *style_bytes = style_bytes.checked_add(rule.decl_bytes).ok_or(())?;
                    if *style_decls > MAX_STYLE_DECLS || *style_bytes > MAX_STYLE_BYTES {
                        return Err(());
                    }
                    for d in rule.declarations.iter() {
                        let r = rank(d, spec, order);
                        offer_decl(&mut winners, &mut next_seq, d, r);
                    }
                }
            }
        }
        for (i, d) in inline.iter().enumerate() {
            let r = rank(d, 1_000_000, 1_000_000_000 + i as u64);
            offer_decl(&mut winners, &mut next_seq, d, r);
        }
        let mut vals: Vec<(&Decl, u128, u64)> = winners.into_values().collect();
        vals.sort_by_key(|&(_, r, seq)| (r, seq));
        let ordered: Vec<&Decl> = vals.into_iter().map(|(d, _, _)| d).collect();
        Ok(f(&ordered))
    }
}

fn survey(
    doc: &Doc,
    parent_id: usize,
    parent_fact: Option<usize>,
    tree: &mut HashMap<usize, Facts>,
) {
    let Some(parent) = doc.get(parent_id) else {
        return;
    };
    let elements: Vec<usize> = parent
        .children
        .iter()
        .copied()
        .filter(|&cid| {
            matches!(
                doc.get(cid).map(|n| &n.kind),
                Some(NodeKind::Element { ns: Ns::Html, .. })
            )
        })
        .collect();
    let siblings = elements.len();
    let mut types: HashMap<String, usize> = HashMap::new();
    let mut previous: Option<usize> = None;
    for (i, &el_id) in elements.iter().enumerate() {
        let Some(Node {
            kind: NodeKind::Element { name, attrs, .. },
            ..
        }) = doc.get(el_id)
        else {
            continue;
        };
        let mut attr_map = HashMap::with_capacity(attrs.len());
        for a in attrs {
            attr_map.insert(a.name.clone(), a.value.clone());
        }
        let classes: HashSet<String> = attr_map
            .get("class")
            .map_or("", String::as_str)
            .to_lowercase()
            .split(jsws)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let ti = types.entry(name.clone()).or_insert(0);
        *ti += 1;
        let type_index = *ti;
        tree.insert(
            el_id,
            Facts {
                tag: name.clone(),
                attrs: attr_map,
                classes,
                parent: parent_fact,
                index: i + 1,
                type_index,
                siblings,
                type_siblings: 0,
                previous,
            },
        );
        previous = Some(el_id);
        survey(doc, el_id, Some(el_id), tree);
    }
    for &el_id in &elements {
        if let Some(f) = tree.get_mut(&el_id)
            && let Some(&count) = types.get(&f.tag)
        {
            f.type_siblings = count;
        }
    }
}

fn is_dropped_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script"
            | "style"
            | "template"
            | "noscript"
            | "noembed"
            | "noframes"
            | "iframe"
            | "frame"
            | "frameset"
            | "object"
            | "embed"
            | "applet"
            | "link"
            | "meta"
            | "base"
            | "title"
            | "xml"
            | "canvas"
            | "audio"
            | "video"
            | "source"
            | "track"
            | "map"
            | "area"
            | "form"
            | "input"
            | "button"
            | "select"
            | "option"
            | "optgroup"
            | "textarea"
            | "datalist"
            | "output"
            | "progress"
            | "meter"
            | "dialog"
            | "slot"
    )
}

fn is_kept_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "abbr"
            | "address"
            | "article"
            | "aside"
            | "b"
            | "bdi"
            | "big"
            | "blockquote"
            | "br"
            | "caption"
            | "center"
            | "cite"
            | "code"
            | "col"
            | "colgroup"
            | "dd"
            | "del"
            | "dfn"
            | "div"
            | "dl"
            | "dt"
            | "em"
            | "figcaption"
            | "figure"
            | "font"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "i"
            | "img"
            | "ins"
            | "kbd"
            | "li"
            | "main"
            | "mark"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "q"
            | "s"
            | "samp"
            | "section"
            | "small"
            | "span"
            | "strike"
            | "strong"
            | "sub"
            | "sup"
            | "table"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "time"
            | "tr"
            | "tt"
            | "u"
            | "ul"
            | "var"
            | "wbr"
    )
}

fn is_valid_dim_attr(v: &str) -> bool {
    let digits = v.strip_suffix('%').unwrap_or(v);
    (1..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

fn font_size_attr(v: &str) -> Option<f64> {
    match v {
        "1" => Some(10.0),
        "2" => Some(13.0),
        "3" => Some(16.0),
        "4" => Some(18.0),
        "5" => Some(24.0),
        "6" => Some(32.0),
        "7" => Some(48.0),
        _ => None,
    }
}

fn ua_scale(tag: &str) -> Option<f64> {
    match tag {
        "small" | "sub" | "sup" => Some(1.0 / 1.2),
        "big" => Some(1.2),
        "h5" => Some(0.83),
        "h6" => Some(0.67),
        _ => None,
    }
}

fn length_of(v: Option<&str>) -> Option<f64> {
    let v = v?;
    let n = if let Some(prefix) = v.strip_suffix('%') {
        let ok = !prefix.is_empty()
            && prefix.bytes().any(|b| b.is_ascii_digit())
            && prefix.bytes().filter(|&b| b == b'.').count() <= 1
            && prefix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !prefix.ends_with('.');
        ok.then(|| prefix.parse::<f64>().ok().map(|f| js_round(f * 6.0)))
            .flatten()?
    } else if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        v.parse::<f64>().ok()?
    } else {
        px(v, 16.0, 16.0)?
    };
    (n >= 0.0).then_some(n)
}

fn drawn_area(
    attr_w: Option<&str>,
    attr_h: Option<&str>,
    style_w: Option<&str>,
    style_h: Option<&str>,
) -> f64 {
    let side = |a: Option<&str>, s: Option<&str>| -> Option<f64> {
        match (length_of(s), length_of(a)) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    };
    let width = side(attr_w, style_w);
    let height = side(attr_h, style_h);
    let w = width.unwrap_or(600.0);
    let h = height.unwrap_or_else(|| match width {
        None => 400.0,
        Some(wv) => js_round(wv * 2.0 / 3.0),
    });
    w * h
}

fn too_few_words(image_area: f64, words: usize) -> bool {
    image_area.is_nan() || image_area > IMAGE_FREE_PIXELS + (words as f64) * IMAGE_PIXELS_PER_WORD
}

fn words_needed(image_area: f64) -> Option<u64> {
    if image_area.is_nan() {
        return None;
    }
    let ceil = ((image_area - IMAGE_FREE_PIXELS) / IMAGE_PIXELS_PER_WORD).ceil();
    let raw = if ceil <= 0.0 { 0.0 } else { ceil };
    if !raw.is_finite() || raw > MAX_SAFE_INT_F64 {
        return None;
    }
    let mut n = raw as u64;
    while too_few_words_u64(image_area, n) {
        n = n.checked_add(1)?;
    }
    while n > 0 && !too_few_words_u64(image_area, n - 1) {
        n -= 1;
    }
    Some(n)
}

fn too_few_words_u64(image_area: f64, words: u64) -> bool {
    image_area.is_nan() || image_area > IMAGE_FREE_PIXELS + (words as f64) * IMAGE_PIXELS_PER_WORD
}

#[derive(Clone, Copy)]
struct PaintState {
    font_px: f64,
    color: Rgb,
    background: Rgb,
}

fn compute_styled(
    tag: &str,
    attrs: &[Attr],
    inherited: PaintState,
    merged: &[&Decl],
) -> (PaintState, Option<String>, Option<String>) {
    let mut state = inherited;
    let allow_bgcolor = matches!(tag, "body" | "table" | "td" | "th" | "tr");
    if allow_bgcolor
        && let Some(raw_bg) = attrs
            .iter()
            .find(|a| a.name == "bgcolor")
            .map(|a| a.value.as_str())
        && let Some(c) = color_of(raw_bg)
    {
        state.background = blend(c.rgb, c.alpha, state.background);
    }
    if tag == "font" {
        if let Some(raw_fc) = attrs
            .iter()
            .find(|a| a.name == "color")
            .map(|a| a.value.as_str())
            && let Some(c) = color_of(raw_fc)
        {
            state.color = blend(c.rgb, c.alpha, state.background);
        }
        if let Some(raw_fs) = attrs
            .iter()
            .find(|a| a.name == "size")
            .map(|a| a.value.as_str())
            && let Some(sz) = font_size_attr(raw_fs)
        {
            state.font_px = sz;
        }
    }
    if let Some(scale) = ua_scale(tag) {
        state.font_px *= scale;
    }
    let mut kept_w: Option<String> = None;
    let mut kept_h: Option<String> = None;
    for d in merged {
        if !matches!(
            d.property.as_str(),
            "background-color" | "background" | "color" | "font-size" | "font" | "width" | "height"
        ) {
            continue;
        }
        let value = normalize_style_value(&d.value);
        if value.is_empty()
            || value.contains('\\')
            || value.contains("/*")
            || value.contains('{')
            || value.contains('}')
        {
            continue;
        }
        if d.property == "background-color" || d.property == "background" {
            if let Some(tok) = value.split(' ').find(|t| color_of(t).is_some())
                && let Some(c) = color_of(tok)
            {
                state.background = blend(c.rgb, c.alpha, state.background);
            }
        } else if has_non_rgb_paren(&value) {
            continue;
        } else if d.property == "color" {
            if let Some(c) = color_of(&value) {
                state.color = blend(c.rgb, c.alpha, state.background);
            }
        } else if d.property == "font-size" {
            if let Some(sz) = font_px(&value, state.font_px)
                && sz >= MIN_FONT_PX
            {
                state.font_px = sz;
            }
        } else if d.property == "font" {
            if let Some(cap) = FONT_SHORTHAND_RE
                .as_ref()
                .and_then(|re| re.captures(&value))
                && let Some(sz) = cap.get(1).and_then(|m| font_px(m.as_str(), state.font_px))
                && sz >= MIN_FONT_PX
                && cap.get(2).is_none_or(|m| is_valid_line_height(m.as_str()))
                && cap.get(3).is_some_and(|m| is_valid_family(m.as_str()))
            {
                state.font_px = sz;
            }
        } else if (d.property == "width" || d.property == "height")
            && (value == "auto" || value == "none" || within(&value, f64::INFINITY))
        {
            if d.property == "width" {
                kept_w = Some(value);
            } else {
                kept_h = Some(value);
            }
        }
    }
    if state.font_px < MIN_FONT_PX {
        state.font_px = MIN_FONT_PX;
    }
    (state, kept_w, kept_h)
}

fn words_in(doc: &Doc, id: usize) -> usize {
    let Some(node) = doc.get(id) else {
        return 0;
    };
    match &node.kind {
        NodeKind::Text(t) => visible_words_count(t),
        NodeKind::Element { .. } => node.children.iter().map(|&c| words_in(doc, c)).sum(),
        _ => 0,
    }
}

fn collect_html_sheets(doc: &Doc, parent_id: usize, sheets: &mut Vec<String>) {
    let Some(parent) = doc.get(parent_id) else {
        return;
    };
    for &cid in &parent.children {
        let Some(node) = doc.get(cid) else {
            continue;
        };
        match &node.kind {
            NodeKind::Element { name, ns, .. } => {
                if *ns == Ns::Html {
                    if name == "style" {
                        let mut s = String::new();
                        for &tid in &node.children {
                            if let Some(Node {
                                kind: NodeKind::Text(t),
                                ..
                            }) = doc.get(tid)
                            {
                                s.push_str(t);
                            }
                        }
                        sheets.push(s);
                    } else {
                        collect_html_sheets(doc, cid, sheets);
                    }
                }
            }
            _ if !node.children.is_empty() => collect_html_sheets(doc, cid, sheets),
            _ => {}
        }
    }
}

pub(crate) fn screened_html_stats(doc: &Doc) -> Result<HtmlStats, ()> {
    let Some(root_node) = doc.get(doc.root) else {
        return Ok(HtmlStats {
            image_rule_passes: true,
            words_required_by_images: Some(0),
            ..HtmlStats::default()
        });
    };
    let Some(&html_id) = root_node.children.iter().find(|&&cid| {
        matches!(
            doc.get(cid).map(|n| &n.kind),
            Some(NodeKind::Element { name, .. }) if name == "html"
        )
    }) else {
        return Ok(HtmlStats {
            image_rule_passes: true,
            words_required_by_images: Some(0),
            ..HtmlStats::default()
        });
    };
    let mut sheets = Vec::new();
    collect_html_sheets(doc, html_id, &mut sheets);
    let mut inliner = Inliner::build(&sheets, doc, html_id);

    let body_id = doc.get(html_id).and_then(|h| {
        h.children.iter().copied().find(|&cid| {
            matches!(
                doc.get(cid).map(|n| &n.kind),
                Some(NodeKind::Element { name, .. }) if name == "body"
            )
        })
    });
    let mut stats = HtmlStats::default();
    let mut seen_text = false;
    let mut image_area = 0.0f64;

    if let Some(bid) = body_id
        && let Some(Node {
            kind: NodeKind::Element { attrs, .. },
            children,
            ..
        }) = doc.get(bid)
    {
        let initial = PaintState {
            font_px: 16.0,
            color: [0, 0, 0],
            background: [255, 255, 255],
        };
        let (state, _, _) = inliner.styles_for(bid, attrs, |merged| {
            compute_styled("body", attrs, initial, merged)
        })?;
        let mut stack: Vec<(usize, PaintState)> =
            children.iter().rev().map(|&c| (c, state)).collect();
        while let Some((nid, inherited)) = stack.pop() {
            let Some(node) = doc.get(nid) else {
                continue;
            };
            match &node.kind {
                NodeKind::Text(raw) => {
                    let cleaned = jevf::probation_text(raw);
                    if !js_trim(&cleaned).is_empty() {
                        seen_text = true;
                        let wc = visible_words_count(&cleaned);
                        stats.words += wc;
                        if contrast(inherited.color, inherited.background) < READABLE {
                            stats.recolored_words += wc;
                        }
                    }
                }
                NodeKind::Element {
                    name, ns, attrs, ..
                } => {
                    let tag = name.as_str();
                    if *ns != Ns::Html
                        || is_dropped_tag(tag)
                        || attrs.iter().any(|a| {
                            a.name == "data-bane-preview" || a.name == "data-opensend-preview"
                        })
                    {
                        continue;
                    }
                    let has_hidden_attr = attrs.iter().any(|a| a.name == "hidden");
                    let is_kept = is_kept_tag(tag);
                    let (is_hidden_style, is_disp_none, styled) =
                        inliner.styles_for(nid, attrs, |merged| {
                            let is_hidden_style = merged.iter().any(|d| d.hides);
                            let is_disp_none = has_hidden_attr
                                || merged.iter().find(|d| d.property == "display").is_some_and(
                                    |d| js_trim(&d.value).eq_ignore_ascii_case("none"),
                                );
                            let styled = (!is_disp_none && is_kept)
                                .then(|| compute_styled(tag, attrs, inherited, merged));
                            (is_hidden_style, is_disp_none, styled)
                        })?;
                    let all_text = node
                        .children
                        .iter()
                        .all(|&c| matches!(doc.get(c).map(|n| &n.kind), Some(NodeKind::Text(_))));
                    if !seen_text && (tag == "div" || tag == "p") && is_hidden_style && all_text {
                        let mut text = String::new();
                        for &c in &node.children {
                            if let Some(Node {
                                kind: NodeKind::Text(t),
                                ..
                            }) = doc.get(c)
                            {
                                text.push_str(t);
                            }
                        }
                        if !js_trim(&text).is_empty() {
                            let folded: String = text
                                .nfkc()
                                .filter(|&c| {
                                    !matches!(c.general_category(), GeneralCategory::Format)
                                })
                                .collect();
                            if u16len(&collapse_js_ws(&folded)) <= 300 {
                                seen_text = true;
                                continue;
                            }
                        }
                    }
                    if is_disp_none {
                        stats.hidden_words += words_in(doc, nid);
                        continue;
                    }
                    if is_hidden_style {
                        stats.hidden_words += words_in(doc, nid);
                    }
                    let Some((state, kept_w, kept_h)) = styled else {
                        for &cid in node.children.iter().rev() {
                            stack.push((cid, inherited));
                        }
                        continue;
                    };
                    if tag == "img" {
                        let attr_w = attrs
                            .iter()
                            .find(|a| a.name == "width" && is_valid_dim_attr(&a.value))
                            .map(|a| a.value.as_str());
                        let attr_h = attrs
                            .iter()
                            .find(|a| a.name == "height" && is_valid_dim_attr(&a.value))
                            .map(|a| a.value.as_str());
                        image_area +=
                            drawn_area(attr_w, attr_h, kept_w.as_deref(), kept_h.as_deref());
                    }
                    for &cid in node.children.iter().rev() {
                        stack.push((cid, state));
                    }
                }
                _ => {}
            }
        }
    }

    stats.words_required_by_images = words_needed(image_area);
    stats.image_rule_passes = !too_few_words(image_area, stats.words);
    Ok(stats)
}

// ===================================================================================================================
// Shared JS-compatibility helpers
// ===================================================================================================================

const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0xAD, 0xAD),
    (0x34F, 0x34F),
    (0x61C, 0x61C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

fn default_ignorable(c: char) -> bool {
    let code = u32::from(c);
    DEFAULT_IGNORABLE
        .binary_search_by(|&(first, last)| {
            if code < first {
                std::cmp::Ordering::Greater
            } else if code > last {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

pub(crate) fn jsws(c: char) -> bool {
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

pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(jsws)
}

pub(crate) fn u16len(s: &str) -> usize {
    s.encode_utf16().count()
}

pub(crate) fn js_round(v: f64) -> f64 {
    (v + 0.5).floor()
}

fn collapse_js_ws(s: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in s.chars() {
        if jsws(c) {
            gap = !out.is_empty();
        } else {
            if gap {
                out.push(' ');
                gap = false;
            }
            out.push(c);
        }
    }
    out
}

fn split_js_ws(s: &str) -> impl Iterator<Item = &str> {
    s.split(jsws).filter(|p| !p.is_empty())
}

/// JS `str.split(/\s+/)` (keeps leading/trailing empty segments, drops consecutive separators).
fn split_js_ws_all(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_ws = false;
    for (idx, c) in s.char_indices() {
        if jsws(c) {
            if !in_ws {
                out.push(&s[start..idx]);
                in_ws = true;
            }
        } else if in_ws {
            start = idx;
            in_ws = false;
        }
        i = idx + c.len_utf8();
    }
    if in_ws {
        out.push("");
    } else {
        out.push(&s[start..i]);
    }
    out
}

/// Advances past a `\` and the immediately following Unicode scalar value (if any).
fn skip_escape(s: &str, backslash_idx: usize) -> usize {
    s.get(backslash_idx + 1..)
        .and_then(|r| r.chars().next())
        .map_or(s.len(), |c| backslash_idx + 1 + c.len_utf8())
}

// ===================================================================================================================
// Host extraction, HTML URL validation, `screenedHtml`, `assertKeptImages`, and `hostedCopy`
// ===================================================================================================================

const PREHEADER_STYLE: &str = "display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all";

static URL_BASE: LazyLock<Option<Url>> =
    LazyLock::new(|| Url::parse("https://template.invalid/").ok());

/// Matches JavaScript RegExp `\s` (excludes U+0085, includes U+FEFF), matching [`jsws`].
const JS_WS_CLASS: &str = r"[\t\n\x0b\x0c\r \u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}]";

static SVG_DATA_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let pat =
        format!(r"(?i)data{JS_WS_CLASS}*:{JS_WS_CLASS}*image{JS_WS_CLASS}*/{JS_WS_CLASS}*svg");
    regex::RegexBuilder::new(&pat)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static SHEET_IMPORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)@import[^;]*;?")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static SHEET_FONTFACE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let pat = format!(r"(?i)@font-face{JS_WS_CLASS}*\{{[^}}]*\}}");
    regex::RegexBuilder::new(&pat)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static SHEET_URL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"(?i)(?-u:\b)(?:url|image-set)\(")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

static LANG_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$")
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
});

/// Strips closed `/* ... */` blocks regardless of strings, matching JS `/\/\*[\s\S]*?\*\//g`.
fn strip_block_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            out.push(' ');
            rest = &after[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Extracts URL hosts matching `/(?:https?:)?\/\/[^\s,)'"<>]+/gi` in first-seen order.
fn extract_url_hosts(text: &str, hosts: &mut OrderedSet) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let prefix_len = if bytes
            .get(i..i + 8)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"https://"))
        {
            8
        } else if bytes
            .get(i..i + 7)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"http://"))
        {
            7
        } else if bytes.get(i..i + 2) == Some(b"//") {
            2
        } else {
            0
        };
        if prefix_len > 0 {
            let mut end = i + prefix_len;
            while let Some(ch) = text.get(end..).and_then(|s| s.chars().next()) {
                if jsws(ch) || matches!(ch, ',' | ')' | '\'' | '"' | '<' | '>') {
                    break;
                }
                end += ch.len_utf8();
            }
            if end > i + prefix_len {
                let h = url_host(&text[i..end]);
                if !h.is_empty() {
                    hosts.insert(h);
                }
                i = end;
                continue;
            }
        }
        let step = text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        i += step;
    }
}

/// Refusal from `api/src/sending/mime.ts validateHtmlUrls`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValidateHtmlError {
    TooComplex,
    InvalidUrl,
    UnsafeProtocol,
}

impl ValidateHtmlError {
    pub(crate) fn into_failure(self, item: Option<u16>) -> Failure {
        let mut failure = match self {
            Self::TooComplex => {
                let mut f = Failure::known(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "CONTENT_TOO_LARGE_TO_SCREEN",
                    "Simplify the HTML so it can be validated safely.",
                );
                f.field = Some("html");
                f
            }
            Self::InvalidUrl => Failure::known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UNSAFE_HTML_URL",
                "HTML contains an invalid URL.",
            ),
            Self::UnsafeProtocol => Failure::known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UNSAFE_HTML_URL",
                "HTML URLs must use HTTP(S), mailto, tel, CID, or relative references.",
            ),
        };
        failure.item = item;
        failure
    }
}

fn validate_url(value: &str) -> Result<(), ValidateHtmlError> {
    let normalized: String = value
        .chars()
        .filter(|&c| u32::from(c) > 0x20 && c != '\x7f')
        .collect();
    let Some(base) = URL_BASE.as_ref() else {
        return Err(ValidateHtmlError::InvalidUrl);
    };
    let parsed = base
        .join(&normalized)
        .map_err(|_| ValidateHtmlError::InvalidUrl)?;
    if !matches!(parsed.scheme(), "http" | "https" | "mailto" | "tel" | "cid") {
        return Err(ValidateHtmlError::UnsafeProtocol);
    }
    Ok(())
}

fn is_url_attr(attr: &Attr) -> bool {
    if attr.has_prefix {
        matches!(attr.name.as_str(), "href" | "src")
    } else {
        matches!(
            attr.name.as_str(),
            "href"
                | "src"
                | "action"
                | "formaction"
                | "poster"
                | "background"
                | "cite"
                | "longdesc"
                | "data"
                | "codebase"
                | "profile"
                | "manifest"
                | "xlink:href"
        ) || attr.name.ends_with(":href")
            || attr.name.ends_with(":src")
    }
}

/// `api/src/sending/mime.ts validateHtmlUrls`: parses as a document with `clients: true` and checks
/// every URL attribute (including `<template>` contents, comments, and `<iframe>` fallbacks/`srcdoc`).
pub(crate) fn validate_html_urls(html: &str) -> Result<(), ValidateHtmlError> {
    if html.is_empty() {
        return Ok(());
    }
    let doc = parse_document_clients(html).ok_or(ValidateHtmlError::TooComplex)?;
    let mut stack = vec![doc.root];
    while let Some(id) = stack.pop() {
        let Some(node) = doc.get(id) else {
            continue;
        };
        let mut template_contents = None;
        if let NodeKind::Element {
            attrs,
            template_contents: tc,
            ..
        } = &node.kind
        {
            template_contents = *tc;
            for attr in attrs {
                if is_url_attr(attr) {
                    validate_url(&attr.value)?;
                }
                if !attr.has_prefix
                    && matches!(
                        attr.name.as_str(),
                        "srcset" | "imagesrcset" | "ping" | "archive"
                    )
                {
                    if attr.name.ends_with("srcset") {
                        for part in attr.value.split(',') {
                            let trimmed = js_trim(part);
                            if let Some(first) = split_js_ws(trimmed).next() {
                                validate_url(first)?;
                            }
                        }
                    } else {
                        for url in split_js_ws(js_trim(&attr.value)) {
                            validate_url(url)?;
                        }
                    }
                }
            }
        }
        // Match `mime.ts inspectHtml` LIFO push order (`childNodes`, then `content`).
        for &cid in &node.children {
            stack.push(cid);
        }
        if let Some(tc) = template_contents {
            stack.push(tc);
        }
        if let Some(cid) = node.content {
            stack.push(cid);
        }
    }
    Ok(())
}

/// Refusal from `screened-html.ts` (`screenedHtml` / `assertKeptImages` / `hostedCopy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HtmlScreenError {
    /// `422 CONTENT_TOO_LARGE_TO_SCREEN`: body, tree, sheet, rule, or step budget exceeded.
    TooLarge,
    /// `422 CONTENT_IMAGE_ONLY`: drawn image area outweighs visible words.
    ImageOnly {
        words: usize,
        words_needed: Option<u64>,
    },
    /// `422 ATTACHMENT_TYPE_UNSCREENABLE`: `data:image/svg` URL inside a `<style>` or `style` attr.
    SvgDataStyle,
}

impl HtmlScreenError {
    pub(crate) fn into_failure(self, item: Option<u16>) -> Failure {
        let mut failure = match self {
            Self::TooLarge => Failure::known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "CONTENT_TOO_LARGE_TO_SCREEN",
                "Shorten the message so Hosted sending can screen it.",
            ),
            Self::ImageOnly {
                words,
                words_needed,
            } => {
                let has = match words {
                    0 => String::from("no words"),
                    1 => String::from("1 word"),
                    n => format!("{n} words"),
                };
                let message = match words_needed {
                    None => format!(
                        "This message has {has} beside its images, which are too large for any amount of text. Use smaller images."
                    ),
                    Some(needed) => format!(
                        "This message has {has} beside its images and needs at least {needed}. Add body text or use smaller images."
                    ),
                };
                let mut f = Failure::known(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "CONTENT_IMAGE_ONLY",
                    message,
                );
                f.details = Some(Box::new(Details::Json(json!([{
                    "words": words,
                    "wordsNeeded": words_needed,
                }]))));
                f
            }
            Self::SvgDataStyle => Failure::known(
                StatusCode::UNPROCESSABLE_ENTITY,
                "ATTACHMENT_TYPE_UNSCREENABLE",
                "Hosted sending cannot screen an SVG image a style draws (a data:image/svg+xml URL): SVG images are never sent. Use a PNG or JPEG.",
            ),
        };
        failure.item = item;
        failure
    }
}

/// `screened-html.ts screenedHtml`: rewrites HTML to the probation copy, running up to two
/// fixed-point passes so the serialized tree reads back identically.
pub(crate) fn screened_html(
    html: &str,
    preview_text: Option<&str>,
) -> Result<String, HtmlScreenError> {
    let mut copy = pass_document(html, preview_text, false)?;
    for _ in 0..2 {
        let again = pass_document(&copy, preview_text, false)?;
        if again == copy {
            break;
        }
        copy = again;
    }
    Ok(copy)
}

/// `screened-html.ts assertKeptImages`: enforces the SVG-in-CSS ban and the image-to-word ratio for
/// a message delivered as written (`kept = true`).
pub(crate) fn assert_kept_images(html: &str) -> Result<(), HtmlScreenError> {
    let _ = pass_document(html, None, true)?;
    Ok(())
}

/// `screened-html.ts hostedCopy` for the HTML part alone: returns `Ok(Some(rewritten))` on
/// probation, or `Ok(None)` when kept as written after checking images and stylesheet SVG URLs.
pub(crate) fn hosted_copy_html(
    html: &str,
    preview_text: Option<&str>,
    probation: bool,
) -> Result<Option<String>, HtmlScreenError> {
    if html.is_empty() {
        return Ok(None);
    }
    if probation {
        screened_html(html, preview_text).map(Some)
    } else {
        assert_kept_images(html).map(|()| None)
    }
}

/// Small insertion-ordered map mirroring JS `Map<string, string>` (updates keep original slot).
#[derive(Default)]
struct OrderedMap {
    entries: Vec<(String, String)>,
}

impl OrderedMap {
    fn set(&mut self, key: &str, value: String) {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == key) {
            *existing = value;
        } else {
            self.entries.push((key.to_owned(), value));
        }
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn remove(&mut self, key: &str) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == key) {
            self.entries.remove(pos);
        }
    }

    fn format_style(&self) -> String {
        let mut out = String::new();
        for (i, (k, v)) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push(';');
            }
            out.push_str(k);
            out.push(':');
            out.push_str(v);
        }
        out
    }
}

fn kept_attrs(tag: &str) -> Option<&'static [&'static str]> {
    Some(match tag {
        "a" => &["href"],
        "caption" => &["align"],
        "col" | "colgroup" => &["span", "width", "align", "valign"],
        "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" => &["align"],
        "font" => &["color", "face", "size"],
        "hr" => &["align", "width", "size", "noshade"],
        "img" => &[
            "src", "alt", "width", "height", "border", "align", "hspace", "vspace",
        ],
        "table" => &[
            "role",
            "width",
            "height",
            "align",
            "bgcolor",
            "border",
            "cellpadding",
            "cellspacing",
        ],
        "tbody" | "tfoot" | "thead" => &["align", "valign"],
        "td" | "th" => &[
            "width", "height", "align", "valign", "bgcolor", "colspan", "rowspan", "nowrap",
        ],
        "tr" => &["align", "valign", "bgcolor", "height"],
        "abbr" | "address" | "article" | "aside" | "b" | "bdi" | "big" | "blockquote" | "br"
        | "center" | "cite" | "code" | "dd" | "del" | "dfn" | "dl" | "dt" | "em" | "figcaption"
        | "figure" | "footer" | "header" | "i" | "ins" | "kbd" | "li" | "main" | "mark" | "nav"
        | "ol" | "pre" | "q" | "s" | "samp" | "section" | "small" | "span" | "strike"
        | "strong" | "sub" | "sup" | "time" | "tt" | "u" | "ul" | "var" | "wbr" => &[],
        _ => return None,
    })
}

fn digits_1_4(v: &str) -> bool {
    (1..=4).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}

fn is_allowed_src(trimmed: &str) -> bool {
    if trimmed.len() >= 5
        && trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("http:"))
        || trimmed.len() >= 6
            && trimmed
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("https:"))
        || trimmed.len() >= 4
            && trimmed
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("cid:"))
    {
        return true;
    }
    let Some(rest) = trimmed
        .get(..11)
        .filter(|p| p.eq_ignore_ascii_case("data:image/"))
        .and_then(|_| trimmed.get(11..))
    else {
        return false;
    };
    let Some(rest) = [
        "png;base64,",
        "jpg;base64,",
        "jpeg;base64,",
        "gif;base64,",
        "webp;base64,",
        "bmp;base64,",
    ]
    .iter()
    .find_map(|prefix| {
        rest.get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &rest[prefix.len()..])
    }) else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') || jsws(c))
}

fn filter_attr(name: &str, value: &str) -> Option<String> {
    match name {
        "href" => {
            let t = js_trim(value);
            let ok = t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("http:"))
                || t.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("https:"))
                || t.get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("mailto:"))
                || t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tel:"));
            ok.then(|| t.to_owned())
        }
        "src" => {
            let t = js_trim(value);
            is_allowed_src(t).then(|| t.to_owned())
        }
        "alt" => Some(jevf::probation_text(value)),
        "lang" => LANG_RE
            .as_ref()
            .is_some_and(|re| re.is_match(value))
            .then(|| value.to_owned()),
        "role" => matches!(value, "presentation" | "none").then(|| value.to_owned()),
        "align" => matches!(
            value,
            "left" | "center" | "right" | "justify" | "top" | "middle" | "bottom"
        )
        .then(|| value.to_owned()),
        "valign" => {
            matches!(value, "top" | "middle" | "bottom" | "baseline").then(|| value.to_owned())
        }
        "width" | "height" => is_valid_dim_attr(value).then(|| value.to_owned()),
        "border" | "cellpadding" | "cellspacing" | "colspan" | "rowspan" | "span" | "start"
        | "value" => digits_1_4(value).then(|| value.to_owned()),
        "hspace" | "vspace" => (digits_1_4(value) && value.parse::<u32>().is_ok_and(|n| n <= 300))
            .then(|| value.to_owned()),
        "size" => (value.len() == 1 && matches!(value.as_bytes()[0], b'1'..=b'7'))
            .then(|| value.to_owned()),
        "bgcolor" | "color" => color_of(value).map(|_| value.to_owned()),
        "face" => is_valid_family(value).then(|| value.to_owned()),
        "type" => matches!(
            value,
            "1" | "a" | "A" | "i" | "I" | "disc" | "circle" | "square"
        )
        .then(|| value.to_owned()),
        "nowrap" | "noshade" => Some(String::new()),
        _ => None,
    }
}

fn filter_meta_attr(name: &str, value: &str) -> Option<String> {
    match name {
        "charset" => Some(String::from("utf-8")),
        "name" => matches!(
            value,
            "viewport" | "x-apple-disable-message-reformatting" | "format-detection"
        )
        .then(|| value.to_owned()),
        "http-equiv" => {
            matches!(value, "content-type" | "x-ua-compatible").then(|| value.to_owned())
        }
        "content" => (u16len(value) <= 200
            && value.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '_' | ',' | ';' | '=' | ':' | '.' | '/' | '-')
                    || jsws(c)
            }))
        .then(|| value.to_owned()),
        _ => None,
    }
}

fn retain_attrs(attrs: &mut Vec<Attr>, allowed: &[&str], include_lang: bool) {
    let mut out = Vec::with_capacity(attrs.len());
    for a in attrs.drain(..) {
        if (allowed.contains(&a.name.as_str()) || (include_lang && a.name == "lang"))
            && let Some(val) = filter_attr(&a.name, &a.value)
        {
            out.push(Attr {
                name: a.name,
                value: val,
                has_ns: false,
                has_prefix: false,
            });
        }
    }
    *attrs = out;
}

fn retain_meta_attrs(attrs: &mut Vec<Attr>) {
    let mut out = Vec::with_capacity(attrs.len());
    for a in attrs.drain(..) {
        if let Some(val) = filter_meta_attr(&a.name, &a.value) {
            out.push(Attr {
                name: a.name,
                value: val,
                has_ns: false,
                has_prefix: false,
            });
        }
    }
    *attrs = out;
}

fn is_list_type(t: &str) -> bool {
    matches!(t, "none" | "disc" | "circle" | "square" | "decimal")
}

fn is_border_style(t: &str) -> bool {
    matches!(
        t,
        "none"
            | "hidden"
            | "solid"
            | "dashed"
            | "dotted"
            | "double"
            | "groove"
            | "ridge"
            | "inset"
            | "outset"
    )
}

fn is_border_token(t: &str) -> bool {
    matches!(t, "thin" | "medium" | "thick")
        || is_border_style(t)
        || within(t, 50.0)
        || color_of(t).is_some()
}

fn each_space_token(v: &str, max: usize, ok: impl Fn(&str) -> bool) -> bool {
    let mut count = 0usize;
    for tok in v.split(' ') {
        count += 1;
        if count > max || !ok(tok) {
            return false;
        }
    }
    true
}

fn is_allowed_property(property: &str, v: &str) -> bool {
    match property {
        "font-family" => is_valid_family(v),
        "font-weight" => matches!(
            v,
            "normal"
                | "bold"
                | "bolder"
                | "lighter"
                | "100"
                | "200"
                | "300"
                | "400"
                | "500"
                | "600"
                | "700"
                | "800"
                | "900"
        ),
        "font-style" => matches!(v, "normal" | "italic" | "oblique"),
        "font-variant" => matches!(v, "normal" | "small-caps"),
        "line-height" => is_valid_line_height(v),
        "letter-spacing" => v == "normal" || within(v, 20.0),
        "word-spacing" => v == "normal" || within(v, 40.0),
        "text-align" => matches!(v, "left" | "right" | "center" | "justify" | "start" | "end"),
        "text-transform" => matches!(v, "none" | "uppercase" | "lowercase" | "capitalize"),
        "vertical-align" => {
            matches!(
                v,
                "baseline"
                    | "sub"
                    | "super"
                    | "top"
                    | "text-top"
                    | "middle"
                    | "bottom"
                    | "text-bottom"
            ) || px(v, 16.0, 16.0).is_some_and(|n| n.abs() <= 50.0)
        }
        "text-decoration" => each_space_token(v, 4, |t| {
            matches!(
                t,
                "none"
                    | "underline"
                    | "overline"
                    | "line-through"
                    | "solid"
                    | "double"
                    | "dotted"
                    | "dashed"
                    | "wavy"
            ) || color_of(t).is_some()
        }),
        "text-decoration-line" => each_space_token(v, 4, |t| {
            matches!(t, "none" | "underline" | "overline" | "line-through")
        }),
        "text-decoration-style" => matches!(v, "solid" | "double" | "dotted" | "dashed" | "wavy"),
        "text-decoration-color" => color_of(v).is_some(),
        "white-space" => matches!(v, "normal" | "nowrap" | "pre" | "pre-wrap" | "pre-line"),
        "word-break" => matches!(v, "normal" | "break-all" | "keep-all" | "break-word"),
        "overflow-wrap" => matches!(v, "normal" | "break-word" | "anywhere"),
        "word-wrap" => matches!(v, "normal" | "break-word"),
        "display" => matches!(v, "block" | "inline" | "inline-block" | "list-item"),
        "box-sizing" => matches!(v, "border-box" | "content-box"),
        "table-layout" => matches!(v, "auto" | "fixed"),
        "list-style-type" => is_list_type(v),
        "list-style-position" => matches!(v, "inside" | "outside"),
        "list-style" => {
            each_space_token(v, 2, |t| is_list_type(t) || t == "inside" || t == "outside")
        }
        "border-collapse" => matches!(v, "collapse" | "separate"),
        "border-spacing" => each_space_token(v, 2, |t| within(t, 50.0)),
        "border-radius" => each_space_token(v, 4, |t| within(t, 300.0)),
        "-webkit-text-size-adjust" | "-ms-text-size-adjust" => {
            matches!(v, "100%" | "none" | "auto")
        }
        "margin" => each_space_token(v, 4, |t| t == "auto" || within(t, 300.0)),
        "margin-top" | "margin-right" | "margin-bottom" | "margin-left" => {
            each_space_token(v, 1, |t| t == "auto" || within(t, 300.0))
        }
        "padding" => each_space_token(v, 4, |t| within(t, 300.0)),
        "padding-top" | "padding-right" | "padding-bottom" | "padding-left" => {
            each_space_token(v, 1, |t| within(t, 300.0))
        }
        "border" | "border-top" | "border-right" | "border-bottom" | "border-left" => {
            each_space_token(v, 3, is_border_token)
        }
        "border-width" | "border-style" | "border-color" => each_space_token(v, 4, is_border_token),
        "border-top-width"
        | "border-top-style"
        | "border-top-color"
        | "border-right-width"
        | "border-right-style"
        | "border-right-color"
        | "border-bottom-width"
        | "border-bottom-style"
        | "border-bottom-color"
        | "border-left-width"
        | "border-left-style"
        | "border-left-color" => each_space_token(v, 1, is_border_token),
        "width" | "min-width" | "max-width" | "height" | "min-height" | "max-height" => {
            v == "auto" || v == "none" || within(v, f64::INFINITY)
        }
        _ => false,
    }
}

fn compute_styled_full(
    tag: &str,
    attrs: &[Attr],
    inherited: PaintState,
    merged: &[&Decl],
) -> (PaintState, OrderedMap) {
    let mut state = inherited;
    let mut kept = OrderedMap::default();
    if let Some(raw_bg) = attrs
        .iter()
        .find(|a| a.name == "bgcolor")
        .map(|a| a.value.as_str())
        && let Some(c) = color_of(raw_bg)
    {
        state.background = blend(c.rgb, c.alpha, state.background);
    }
    if tag == "font" {
        if let Some(raw_fc) = attrs
            .iter()
            .find(|a| a.name == "color")
            .map(|a| a.value.as_str())
            && let Some(c) = color_of(raw_fc)
        {
            state.color = blend(c.rgb, c.alpha, state.background);
        }
        if let Some(raw_fs) = attrs
            .iter()
            .find(|a| a.name == "size")
            .map(|a| a.value.as_str())
            && let Some(sz) = font_size_attr(raw_fs)
        {
            state.font_px = sz;
        }
    }
    if let Some(scale) = ua_scale(tag) {
        state.font_px *= scale;
    }
    for d in merged {
        let value = normalize_style_value(&d.value);
        if value.is_empty()
            || value.contains('\\')
            || value.contains("/*")
            || value.contains('{')
            || value.contains('}')
        {
            continue;
        }
        if d.property == "background-color" || d.property == "background" {
            if let Some(tok) = value.split(' ').find(|t| color_of(t).is_some())
                && let Some(c) = color_of(tok)
            {
                state.background = blend(c.rgb, c.alpha, state.background);
                kept.set("background-color", tok.to_owned());
            }
        } else if has_non_rgb_paren(&value) {
            continue;
        } else if d.property == "color" {
            if let Some(c) = color_of(&value) {
                state.color = blend(c.rgb, c.alpha, state.background);
                kept.set("color", value);
            }
        } else if d.property == "font-size" {
            if let Some(sz) = font_px(&value, state.font_px)
                && sz >= MIN_FONT_PX
            {
                state.font_px = sz;
                kept.set("font-size", value);
            }
        } else if d.property == "font" {
            if let Some(cap) = FONT_SHORTHAND_RE
                .as_ref()
                .and_then(|re| re.captures(&value))
                && let Some(sz) = cap.get(1).and_then(|m| font_px(m.as_str(), state.font_px))
                && sz >= MIN_FONT_PX
                && cap.get(2).is_none_or(|m| is_valid_line_height(m.as_str()))
                && cap.get(3).is_some_and(|m| is_valid_family(m.as_str()))
            {
                state.font_px = sz;
                kept.set("font", value);
            }
        } else if is_allowed_property(&d.property, &value) {
            kept.set(&d.property, value);
        }
    }
    if state.font_px < MIN_FONT_PX {
        state.font_px = MIN_FONT_PX;
        kept.set("font-size", format!("{}px", MIN_FONT_PX as u32));
    }
    (state, kept)
}

fn is_sizing_prop(p: &str) -> bool {
    matches!(
        p,
        "width"
            | "height"
            | "min-width"
            | "min-height"
            | "max-width"
            | "max-height"
            | "zoom"
            | "inline-size"
            | "block-size"
            | "min-inline-size"
            | "min-block-size"
            | "max-inline-size"
            | "max-block-size"
            | "aspect-ratio"
            | "transform"
            | "scale"
            | "all"
    )
}

fn is_width_prop(p: &str) -> bool {
    matches!(p, "width" | "min-width" | "inline-size" | "min-inline-size")
}

fn is_height_prop(p: &str) -> bool {
    matches!(p, "height" | "min-height" | "block-size" | "min-block-size")
}

#[derive(Clone, Copy)]
struct Sizes {
    width: f64,
    height: f64,
    zoom: f64,
}

/// Leading decimal float parse mirroring JS `parseFloat` (for CSS `zoom`).
fn js_parse_float(s: &str) -> f64 {
    let trimmed = s.trim_start_matches(jsws);
    if trimmed.is_empty() {
        return f64::NAN;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let neg = if bytes[0] == b'-' {
        i = 1;
        true
    } else if bytes[0] == b'+' {
        i = 1;
        false
    } else {
        false
    };
    if trimmed[i..].starts_with("Infinity") {
        return if neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let start_digits = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let has_int = i > start_digits;
    let mut has_frac = false;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        has_frac = i > frac_start;
    }
    if !has_int && !has_frac {
        return f64::NAN;
    }
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        let mut e = i + 1;
        if e < bytes.len() && (bytes[e] == b'+' || bytes[e] == b'-') {
            e += 1;
        }
        let exp_start = e;
        while e < bytes.len() && bytes[e].is_ascii_digit() {
            e += 1;
        }
        if e > exp_start {
            i = e;
        }
    }
    trimmed[..i].parse::<f64>().unwrap_or(f64::NAN)
}

fn enlarge_pairs<'a>(
    mut into: Sizes,
    decls: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Sizes {
    for (prop, raw_val) in decls {
        let v = raw_val.to_lowercase();
        if prop == "zoom" {
            let n = if v.ends_with('%') {
                js_parse_float(&v) / 100.0
            } else {
                js_parse_float(&v)
            };
            if n.is_finite() {
                into.zoom = into.zoom.max(n);
            }
            continue;
        }
        let Some(n) = length_of(Some(&v)) else {
            continue;
        };
        if n.is_nan() || n <= 0.0 {
            continue;
        }
        if is_width_prop(prop) {
            into.width = into.width.max(n);
        } else if is_height_prop(prop) {
            into.height = into.height.max(n);
        }
    }
    into
}

fn sizing_rules(sheets: &[String]) -> Result<SelectorSubjects<Sizes>, ()> {
    let css = strip_comments(&sheets.join("\n"));
    if u16len(&css) > MAX_SHEET_BYTES {
        return Err(());
    }
    let mut index = SelectorSubjects::<Sizes>::default();
    for rule in css_rules(&css) {
        if rule.prelude.is_empty() || rule.prelude.starts_with('@') {
            continue;
        }
        let mut decls: Vec<(&str, String)> = Vec::new();
        for (prop, value) in &rule.decls {
            if !is_sizing_prop(prop) {
                continue;
            }
            let unescaped = unescape_css(value);
            let stripped = IMPORTANT_RE.as_ref().map_or(unescaped.clone(), |re| {
                re.replace(&unescaped, "").into_owned()
            });
            decls.push((prop.as_str(), js_trim(&stripped).to_owned()));
        }
        if decls.is_empty() {
            continue;
        }
        let sizes = enlarge_pairs(
            Sizes {
                width: 0.0,
                height: 0.0,
                zoom: 1.0,
            },
            decls.iter().map(|(p, v)| (*p, v.as_str())),
        );
        for (_, bare) in selector_list(&rule.prelude) {
            if !index.add(&bare, sizes) {
                return Err(());
            }
        }
    }
    Ok(index)
}

fn has_svg_data_css(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let Some(re) = SVG_DATA_RE.as_ref() else {
        return false;
    };
    if re.is_match(&unescape_css(text)) {
        return true;
    }
    let stripped = strip_comments(text);
    re.is_match(&unescape_css(&stripped))
}

fn refuse_svg_data(doc: &Doc, root_id: usize) -> Result<(), HtmlScreenError> {
    let mut stack = vec![root_id];
    while let Some(id) = stack.pop() {
        let Some(node) = doc.get(id) else {
            continue;
        };
        if let NodeKind::Element { name, attrs, .. } = &node.kind {
            if name == "style" {
                let mut sheet = String::new();
                for &cid in &node.children {
                    if let Some(Node {
                        kind: NodeKind::Text(t),
                        ..
                    }) = doc.get(cid)
                    {
                        sheet.push_str(t);
                    }
                }
                if has_svg_data_css(&sheet) {
                    return Err(HtmlScreenError::SvgDataStyle);
                }
            }
            if let Some(style) = attrs.iter().find(|a| a.name == "style")
                && has_svg_data_css(&style.value)
            {
                return Err(HtmlScreenError::SvgDataStyle);
            }
        }
        for &cid in node.children.iter().rev() {
            stack.push(cid);
        }
    }
    Ok(())
}

fn is_picture(tag: &str, attrs: &[Attr]) -> bool {
    tag == "img"
        || tag == "image"
        || tag == "svg"
        || (tag == "input"
            && attrs
                .iter()
                .find(|a| a.name == "type")
                .is_some_and(|a| a.value.eq_ignore_ascii_case("image")))
        || ((tag.ends_with(":imagedata") || tag.ends_with(":image") || tag.ends_with(":fill"))
            && attrs.iter().any(|a| a.name == "src"))
}

fn attr_of<'a>(attrs: &'a [Attr], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.name == name)
        .map(|a| a.value.as_str())
}

fn decl_map_lower(decls: &[Decl]) -> HashMap<&str, String> {
    let mut map = HashMap::with_capacity(decls.len());
    for d in decls {
        map.insert(d.property.as_str(), d.value.to_lowercase());
    }
    map
}

fn has_url_or_image_set(lower: &str) -> bool {
    lower.contains("url(") || lower.contains("image-set(")
}

fn background_area(attrs: &[Attr]) -> f64 {
    let style = attr_of(attrs, "style").unwrap_or("");
    let decls = parse_decls(&strip_comments(&unescape_css(style)));
    let own = decl_map_lower(&decls);
    let drawn = attr_of(attrs, "background").is_some_and(|v| !js_trim(v).is_empty())
        || own
            .get("background")
            .is_some_and(|v| has_url_or_image_set(v))
        || own
            .get("background-image")
            .is_some_and(|v| has_url_or_image_set(v));
    if drawn {
        drawn_area(
            attr_of(attrs, "width"),
            attr_of(attrs, "height"),
            own.get("width").map(String::as_str),
            own.get("height").map(String::as_str),
        )
    } else {
        0.0
    }
}

fn full_size(
    tag: &str,
    attrs: &[Attr],
    sizing: &SelectorSubjects<Sizes>,
    sizing_steps: &mut usize,
) -> Result<Option<f64>, ()> {
    let style = attr_of(attrs, "style").unwrap_or("");
    let own_all = parse_decls(&strip_comments(&unescape_css(style)));
    let own: Vec<&Decl> = own_all
        .iter()
        .filter(|d| is_sizing_prop(&d.property))
        .collect();
    let mut size = enlarge_pairs(
        Sizes {
            width: 600.0,
            height: 400.0,
            zoom: 1.0,
        },
        own.iter().map(|d| (d.property.as_str(), d.value.as_str())),
    );
    let mut matched = !own.is_empty();
    let class_str = attr_of(attrs, "class").unwrap_or("").to_lowercase();
    let classes: HashSet<String> = split_js_ws_all(&class_str)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let id = attr_of(attrs, "id").map(str::to_lowercase);
    sizing.visit_matching(tag, id.as_deref(), &classes, sizing_steps, MAX_STEPS, |r| {
        matched = true;
        size.width = size.width.max(r.width);
        size.height = size.height.max(r.height);
        size.zoom = size.zoom.max(r.zoom);
        true
    })?;
    if !matched {
        return Ok(None);
    }
    let declared = |name: &str| {
        let v = length_of(attr_of(attrs, name)).unwrap_or(0.0);
        if v.is_nan() || v == 0.0 { 0.0 } else { v }
    };
    Ok(Some(
        size.width.max(declared("width"))
            * size.height.max(declared("height"))
            * size.zoom
            * size.zoom,
    ))
}

fn pictures_area(
    doc: &Doc,
    start_id: usize,
    sizing: &SelectorSubjects<Sizes>,
    sizing_steps: &mut usize,
) -> Result<f64, ()> {
    let mut area = 0.0f64;
    let mut stack = vec![start_id];
    while let Some(id) = stack.pop() {
        let Some(node) = doc.get(id) else {
            continue;
        };
        if let NodeKind::Element { name, attrs, .. } = &node.kind {
            let tag = name.as_str();
            if matches!(tag, "script" | "style" | "template") {
                continue;
            }
            area += background_area(attrs);
            if is_picture(tag, attrs) {
                let sz = match full_size(tag, attrs, sizing, sizing_steps)? {
                    Some(v) => v,
                    None => {
                        let style = attr_of(attrs, "style").unwrap_or("");
                        let decls = parse_decls(&strip_comments(style));
                        let own = decl_map_lower(&decls);
                        drawn_area(
                            attr_of(attrs, "width"),
                            attr_of(attrs, "height"),
                            own.get("width").map(String::as_str),
                            own.get("height").map(String::as_str),
                        )
                    }
                };
                area += sz;
            }
            if tag == "svg" {
                continue;
            }
        }
        for &cid in node.children.iter().rev() {
            stack.push(cid);
        }
    }
    Ok(area)
}

fn sheet_image_area(sheets: &[String]) -> f64 {
    let mut area = 0.0f64;
    for sheet in sheets {
        let mut css = unescape_css(&strip_comments(sheet));
        if let Some(re) = SHEET_IMPORT_RE.as_ref() {
            css = re.replace_all(&css, " ").into_owned();
        }
        if let Some(re) = SHEET_FONTFACE_RE.as_ref() {
            css = re.replace_all(&css, " ").into_owned();
        }
        let count = SHEET_URL_RE
            .as_ref()
            .map_or(0, |re| re.find_iter(&css).count());
        area += (count as f64) * 600.0 * 400.0;
    }
    area
}

fn push_new_node(doc: &mut Doc, kind: NodeKind, parent: Option<usize>) -> usize {
    let id = doc.nodes.len();
    doc.nodes.push(Node {
        kind,
        parent,
        children: Vec::new(),
        content: None,
    });
    id
}

fn pass_document(
    html: &str,
    preview_text: Option<&str>,
    kept: bool,
) -> Result<String, HtmlScreenError> {
    if html.len() > HTML_MAX_U16 * 3 || u16len(html) > HTML_MAX_U16 {
        return Err(HtmlScreenError::TooLarge);
    }
    let mut doc = if kept {
        parse_document_clients(html)
    } else {
        parse_document(html, false)
    }
    .ok_or(HtmlScreenError::TooLarge)?;

    let html_id = doc
        .get(doc.root)
        .and_then(|r| {
            r.children.iter().copied().find(|&cid| {
                matches!(
                    doc.get(cid).map(|n| &n.kind),
                    Some(NodeKind::Element { name, .. }) if name == "html"
                )
            })
        })
        .ok_or(HtmlScreenError::TooLarge)?;

    let mut ensure_part = |tag: &str| -> usize {
        if let Some(found) = doc.get(html_id).and_then(|h| {
            h.children.iter().copied().find(|&cid| {
                matches!(
                    doc.get(cid).map(|n| &n.kind),
                    Some(NodeKind::Element { name, .. }) if name == tag
                )
            })
        }) {
            return found;
        }
        let id = push_new_node(
            &mut doc,
            NodeKind::Element {
                name: tag.to_owned(),
                ns: Ns::Html,
                attrs: Vec::new(),
                template_contents: None,
            },
            Some(html_id),
        );
        if let Some(h) = doc.nodes.get_mut(html_id) {
            h.children.push(id);
        }
        id
    };
    let head_id = ensure_part("head");
    let body_id = ensure_part("body");

    if kept {
        refuse_svg_data(&doc, html_id)?;
    }

    let mut sheets = Vec::new();
    collect_html_sheets(&doc, html_id, &mut sheets);
    let mut inliner = Inliner::build_checked(&sheets, &doc, html_id, kept)
        .map_err(|()| HtmlScreenError::TooLarge)?;
    let sizing = if kept {
        Some(sizing_rules(&sheets).map_err(|()| HtmlScreenError::TooLarge)?)
    } else {
        None
    };
    let mut sizing_steps = 0usize;
    let mut seen_text = false;
    let mut words = 0usize;
    let mut image_area = if kept { sheet_image_area(&sheets) } else { 0.0 };

    // Clean document, <html>, and <head> (skipped when `kept = true` since markup is not emitted).
    if !kept {
        if let Some(root) = doc.nodes.get_mut(doc.root) {
            root.children.retain(|&cid| cid == html_id);
        }
        if let Some(Node {
            kind: NodeKind::Element { attrs, .. },
            ..
        }) = doc.nodes.get_mut(html_id)
        {
            retain_attrs(attrs, &[], true);
        }
        if let Some(h) = doc.nodes.get_mut(html_id) {
            h.children.retain(|&cid| cid == head_id || cid == body_id);
        }
        let head_kids = doc
            .get(head_id)
            .map(|h| h.children.clone())
            .unwrap_or_default();
        let mut kept_head = Vec::with_capacity(head_kids.len() + 1);
        let mut has_charset = false;
        for cid in head_kids {
            let is_meta = matches!(
                doc.get(cid).map(|n| &n.kind),
                Some(NodeKind::Element { name, .. }) if name == "meta"
            );
            if !is_meta {
                continue;
            }
            if let Some(Node {
                kind: NodeKind::Element { attrs, .. },
                ..
            }) = doc.nodes.get_mut(cid)
            {
                retain_meta_attrs(attrs);
                if attrs.is_empty() || (attrs.len() == 1 && attrs[0].name == "content") {
                    continue;
                }
                if attrs.iter().any(|a| a.name == "charset") {
                    has_charset = true;
                }
                kept_head.push(cid);
            }
        }
        if !has_charset {
            let meta_id = push_new_node(
                &mut doc,
                NodeKind::Element {
                    name: String::from("meta"),
                    ns: Ns::Html,
                    attrs: vec![Attr {
                        name: String::from("charset"),
                        value: String::from("utf-8"),
                        has_ns: false,
                        has_prefix: false,
                    }],
                    template_contents: None,
                },
                Some(head_id),
            );
            kept_head.insert(0, meta_id);
        }
        if let Some(h) = doc.nodes.get_mut(head_id) {
            h.children = kept_head;
        }
    }

    // Style <body>.
    let body_attrs_orig = match doc.get(body_id).map(|n| &n.kind) {
        Some(NodeKind::Element { attrs, .. }) => attrs.clone(),
        _ => Vec::new(),
    };
    if kept {
        image_area += background_area(&body_attrs_orig);
    }
    let mut body_attrs_clean = body_attrs_orig.clone();
    retain_attrs(&mut body_attrs_clean, &["bgcolor"], true);
    let initial = PaintState {
        font_px: 16.0,
        color: [0, 0, 0],
        background: [255, 255, 255],
    };
    let (body_state, body_style) = inliner
        .styles_for(body_id, &body_attrs_orig, |merged| {
            let (st, kept_map) = compute_styled_full("body", &body_attrs_clean, initial, merged);
            (st, kept_map.format_style())
        })
        .map_err(|()| HtmlScreenError::TooLarge)?;
    if !kept {
        if !body_style.is_empty() {
            body_attrs_clean.push(Attr {
                name: String::from("style"),
                value: body_style,
                has_ns: false,
                has_prefix: false,
            });
        }
        if let Some(Node {
            kind: NodeKind::Element { attrs, .. },
            ..
        }) = doc.nodes.get_mut(body_id)
        {
            *attrs = body_attrs_clean;
        }
    }

    // Iteratively clean `<body>` matching `screened-html.ts clean()`.
    enum Frame {
        Children {
            parent: usize,
            idx: usize,
            state: PaintState,
        },
        PostLi {
            li_id: usize,
        },
    }
    let mut frames = vec![Frame::Children {
        parent: body_id,
        idx: 0,
        state: body_state,
    }];
    while let Some(frame) = frames.pop() {
        match frame {
            Frame::PostLi { li_id } => {
                let empty_li = words_in(&doc, li_id) == 0;
                if let Some(Frame::Children { parent, idx, .. }) = frames.last_mut() {
                    if empty_li {
                        if let Some(p) = doc.nodes.get_mut(*parent)
                            && *idx < p.children.len()
                        {
                            p.children.remove(*idx);
                        }
                        if let Some(n) = doc.nodes.get_mut(li_id) {
                            n.parent = None;
                        }
                    } else {
                        *idx += 1;
                    }
                }
            }
            Frame::Children { parent, idx, state } => {
                let Some(nid) = doc.get(parent).and_then(|p| p.children.get(idx).copied()) else {
                    continue;
                };
                let is_text = matches!(doc.get(nid).map(|n| &n.kind), Some(NodeKind::Text(_)));
                if is_text {
                    let cleaned = match doc.get(nid).map(|n| &n.kind) {
                        Some(NodeKind::Text(raw)) => jevf::probation_text(raw),
                        _ => String::new(),
                    };
                    if let Some(Node {
                        kind: NodeKind::Text(t),
                        ..
                    }) = doc.nodes.get_mut(nid)
                    {
                        *t = cleaned.clone();
                    }
                    if !js_trim(&cleaned).is_empty() {
                        seen_text = true;
                        words += visible_words_count(&cleaned);
                        if !kept && contrast(state.color, state.background) < READABLE {
                            let ink = if contrast([0, 0, 0], state.background)
                                >= contrast([255, 255, 255], state.background)
                            {
                                "#000000"
                            } else {
                                "#ffffff"
                            };
                            let span_id = push_new_node(
                                &mut doc,
                                NodeKind::Element {
                                    name: String::from("span"),
                                    ns: Ns::Html,
                                    attrs: vec![Attr {
                                        name: String::from("style"),
                                        value: format!("color:{ink}"),
                                        has_ns: false,
                                        has_prefix: false,
                                    }],
                                    template_contents: None,
                                },
                                Some(parent),
                            );
                            if let Some(span) = doc.nodes.get_mut(span_id) {
                                span.children.push(nid);
                            }
                            if let Some(t) = doc.nodes.get_mut(nid) {
                                t.parent = Some(span_id);
                            }
                            if let Some(p) = doc.nodes.get_mut(parent) {
                                p.children[idx] = span_id;
                            }
                        }
                    }
                    frames.push(Frame::Children {
                        parent,
                        idx: idx + 1,
                        state,
                    });
                    continue;
                }

                let elem_info = match doc.get(nid).map(|n| &n.kind) {
                    Some(NodeKind::Element {
                        name, ns, attrs, ..
                    }) if *ns == Ns::Html
                        && !is_dropped_tag(name)
                        && !attrs.iter().any(|a| {
                            a.name == "data-bane-preview" || a.name == "data-opensend-preview"
                        }) =>
                    {
                        Some((name.clone(), attrs.clone()))
                    }
                    _ => None,
                };
                let Some((tag, orig_attrs)) = elem_info else {
                    if let Some(sz) = sizing.as_ref() {
                        image_area += pictures_area(&doc, nid, sz, &mut sizing_steps)
                            .map_err(|()| HtmlScreenError::TooLarge)?;
                    }
                    if let Some(p) = doc.nodes.get_mut(parent) {
                        p.children.remove(idx);
                    }
                    if let Some(n) = doc.nodes.get_mut(nid) {
                        n.parent = None;
                    }
                    frames.push(Frame::Children { parent, idx, state });
                    continue;
                };

                let has_hidden_attr = orig_attrs.iter().any(|a| a.name == "hidden");
                let allowed = kept_attrs(&tag);
                let mut clean_attrs = if allowed.is_some() {
                    orig_attrs.clone()
                } else {
                    Vec::new()
                };
                if let Some(list) = allowed {
                    retain_attrs(&mut clean_attrs, list, true);
                }

                let full = if let Some(sz) = sizing.as_ref()
                    && is_picture(&tag, &orig_attrs)
                {
                    full_size(&tag, &orig_attrs, sz, &mut sizing_steps)
                        .map_err(|()| HtmlScreenError::TooLarge)?
                } else {
                    None
                };

                let (is_hidden_style, is_disp_none, styled_out) = inliner
                    .styles_for(nid, &orig_attrs, |merged| {
                        let is_hidden_style = merged.iter().any(|d| d.hides);
                        let is_disp_none = has_hidden_attr
                            || merged
                                .iter()
                                .find(|d| d.property == "display")
                                .is_some_and(|d| js_trim(&d.value).eq_ignore_ascii_case("none"));
                        let styled_out = (!is_disp_none && allowed.is_some())
                            .then(|| compute_styled_full(&tag, &clean_attrs, state, merged));
                        (is_hidden_style, is_disp_none, styled_out)
                    })
                    .map_err(|()| HtmlScreenError::TooLarge)?;

                let kids = doc.get(nid).map(|n| n.children.clone()).unwrap_or_default();
                let all_text = kids
                    .iter()
                    .all(|&c| matches!(doc.get(c).map(|n| &n.kind), Some(NodeKind::Text(_))));
                if !seen_text && (tag == "div" || tag == "p") && is_hidden_style && all_text {
                    let mut text = String::new();
                    for &c in &kids {
                        if let Some(Node {
                            kind: NodeKind::Text(t),
                            ..
                        }) = doc.get(c)
                        {
                            text.push_str(t);
                        }
                    }
                    if !js_trim(&text).is_empty() {
                        let folded: String = text
                            .nfkc()
                            .filter(|&c| !matches!(c.general_category(), GeneralCategory::Format))
                            .collect();
                        if u16len(&collapse_js_ws(&folded)) <= 300 {
                            if !kept {
                                if let Some(Node {
                                    kind: NodeKind::Element { attrs, .. },
                                    ..
                                }) = doc.nodes.get_mut(nid)
                                {
                                    *attrs = vec![Attr {
                                        name: String::from("style"),
                                        value: String::from(PREHEADER_STYLE),
                                        has_ns: false,
                                        has_prefix: false,
                                    }];
                                }
                                for c in kids {
                                    if let Some(Node {
                                        kind: NodeKind::Text(t),
                                        ..
                                    }) = doc.nodes.get_mut(c)
                                    {
                                        *t = jevf::probation_text(t);
                                    }
                                }
                            }
                            seen_text = true;
                            frames.push(Frame::Children {
                                parent,
                                idx: idx + 1,
                                state,
                            });
                            continue;
                        }
                    }
                }

                if is_disp_none {
                    if let Some(sz) = sizing.as_ref() {
                        image_area += pictures_area(&doc, nid, sz, &mut sizing_steps)
                            .map_err(|()| HtmlScreenError::TooLarge)?;
                    }
                    if let Some(p) = doc.nodes.get_mut(parent) {
                        p.children.remove(idx);
                    }
                    if let Some(n) = doc.nodes.get_mut(nid) {
                        n.parent = None;
                    }
                    frames.push(Frame::Children { parent, idx, state });
                    continue;
                }

                if kept {
                    image_area += background_area(&orig_attrs);
                }

                let Some((child_state, mut declared)) = styled_out else {
                    // Unwrap element: children take its place in document order.
                    for &cid in &kids {
                        if let Some(c) = doc.nodes.get_mut(cid) {
                            c.parent = Some(parent);
                        }
                    }
                    if let Some(n) = doc.nodes.get_mut(nid) {
                        n.children.clear();
                        n.parent = None;
                    }
                    if let Some(p) = doc.nodes.get_mut(parent) {
                        p.children.splice(idx..=idx, kids);
                    }
                    frames.push(Frame::Children { parent, idx, state });
                    continue;
                };

                if tag == "img" {
                    declared.remove("min-width");
                    declared.remove("min-height");
                    let area = full.unwrap_or_else(|| {
                        drawn_area(
                            attr_of(&clean_attrs, "width"),
                            attr_of(&clean_attrs, "height"),
                            declared.get("width"),
                            declared.get("height"),
                        )
                    });
                    image_area += area;
                }

                if !kept {
                    let applied = declared.format_style();
                    if !applied.is_empty() {
                        clean_attrs.push(Attr {
                            name: String::from("style"),
                            value: applied,
                            has_ns: false,
                            has_prefix: false,
                        });
                    }
                    if let Some(Node {
                        kind: NodeKind::Element { attrs, .. },
                        ..
                    }) = doc.nodes.get_mut(nid)
                    {
                        *attrs = clean_attrs;
                    }
                }

                if tag == "li" {
                    frames.push(Frame::Children { parent, idx, state });
                    frames.push(Frame::PostLi { li_id: nid });
                } else {
                    frames.push(Frame::Children {
                        parent,
                        idx: idx + 1,
                        state,
                    });
                }
                frames.push(Frame::Children {
                    parent: nid,
                    idx: 0,
                    state: child_state,
                });
            }
        }
    }

    if too_few_words(image_area, words) {
        return Err(HtmlScreenError::ImageOnly {
            words,
            words_needed: words_needed(image_area),
        });
    }
    if kept {
        return Ok(String::new());
    }

    if let Some(pt) = preview_text
        && !pt.is_empty()
    {
        let div_id = push_new_node(
            &mut doc,
            NodeKind::Element {
                name: String::from("div"),
                ns: Ns::Html,
                attrs: vec![
                    Attr {
                        name: String::from("data-bane-preview"),
                        value: String::from("true"),
                        has_ns: false,
                        has_prefix: false,
                    },
                    Attr {
                        name: String::from("data-skip-in-text"),
                        value: String::from("true"),
                        has_ns: false,
                        has_prefix: false,
                    },
                    Attr {
                        name: String::from("style"),
                        value: String::from(PREHEADER_STYLE),
                        has_ns: false,
                        has_prefix: false,
                    },
                ],
                template_contents: None,
            },
            Some(body_id),
        );
        let text_id = push_new_node(&mut doc, NodeKind::Text(pt.to_owned()), Some(div_id));
        if let Some(div) = doc.nodes.get_mut(div_id) {
            div.children.push(text_id);
        }
        if let Some(b) = doc.nodes.get_mut(body_id) {
            b.children.insert(0, div_id);
        }
    }

    let mut out = String::from("<!DOCTYPE html>");
    serialize_outer_into(&doc, html_id, &mut out);
    Ok(out)
}

fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "basefont"
            | "bgsound"
            | "br"
            | "col"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn has_unescaped_text(tag: &str) -> bool {
    matches!(
        tag,
        "style" | "script" | "xmp" | "iframe" | "noembed" | "noframes" | "plaintext" | "noscript"
    )
}

fn escape_attr_into(value: &str, out: &mut String) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '\u{00a0}' => out.push_str("&nbsp;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
}

fn escape_text_into(value: &str, out: &mut String) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '\u{00a0}' => out.push_str("&nbsp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
}

/// Iterative outer-HTML serializer matching `parse5`'s `serializeOuter` (with default
/// `scriptingEnabled: true` and `entities/escape`).
fn serialize_outer_into(doc: &Doc, root: usize, out: &mut String) {
    enum Step<'a> {
        Node(usize),
        Close(&'a str),
    }
    let mut stack = vec![Step::Node(root)];
    while let Some(step) = stack.pop() {
        match step {
            Step::Close(tag) => {
                out.push_str("</");
                out.push_str(tag);
                out.push('>');
            }
            Step::Node(id) => {
                let Some(node) = doc.get(id) else {
                    continue;
                };
                match &node.kind {
                    NodeKind::Element {
                        name,
                        ns,
                        attrs,
                        template_contents,
                    } => {
                        out.push('<');
                        out.push_str(name);
                        for attr in attrs {
                            out.push(' ');
                            out.push_str(&attr.name);
                            out.push_str("=\"");
                            escape_attr_into(&attr.value, out);
                            out.push('"');
                        }
                        out.push('>');
                        if !(*ns == Ns::Html && is_void_element(name)) {
                            stack.push(Step::Close(name.as_str()));
                            let container = if *ns == Ns::Html && name == "template" {
                                *template_contents
                            } else {
                                Some(id)
                            };
                            if let Some(cid) = container
                                && let Some(cnode) = doc.get(cid)
                            {
                                for &kid in cnode.children.iter().rev() {
                                    stack.push(Step::Node(kid));
                                }
                            }
                        }
                    }
                    NodeKind::Text(val) => {
                        let raw = node.parent.and_then(|pid| doc.get(pid)).is_some_and(|p| {
                            matches!(
                                &p.kind,
                                NodeKind::Element { name, ns, .. }
                                    if *ns == Ns::Html && has_unescaped_text(name)
                            )
                        });
                        if raw {
                            out.push_str(val);
                        } else {
                            escape_text_into(val, out);
                        }
                    }
                    NodeKind::Comment(data) => {
                        out.push_str("<!--");
                        out.push_str(data);
                        out.push_str("-->");
                    }
                    NodeKind::Doctype | NodeKind::Document | NodeKind::ProcessingInstruction => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::respond::RequestId;

    #[test]
    fn screened_html_inlines_deterministically_and_recolors_low_contrast() {
        let html = "<!doctype html><style>p{color:#333;font-size:14px}.hi{color:blue!important}</style>\
            <div style=\"background:#fff;color:#fefefe\">Hidden</div>\
            <p class=\"hi\" style=\"color:purple\">One</p>\
            <p>Two\u{202e}!</p>\
            <ul><li></li><li>Keep</li></ul>";
        let out = screened_html(html, Some("Preview & <ok>")).unwrap();
        assert!(out.starts_with(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body>\
             <div data-bane-preview=\"true\" data-skip-in-text=\"true\" style=\"display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all\">Preview &amp; &lt;ok&gt;</div>"
        ));
        // Same-rule declarations keep deterministic source order (`color` before `font-size`).
        assert!(out.contains("<p style=\"color:#333;font-size:14px\">Two!</p>"));
        assert!(out.contains("<p style=\"font-size:14px;color:blue\">One</p>"));
        assert!(out.contains("<span style=\"color:#000000\">Hidden</span>"));
        assert!(out.contains("<ul><li>Keep</li></ul>"));
        // Calling twice returns the exact same bytes (no HashMap tie-break drift).
        assert_eq!(out, screened_html(html, Some("Preview & <ok>")).unwrap());
    }

    #[test]
    fn screened_html_and_kept_images_enforce_ratios_and_svg_ban() {
        let id = RequestId::new();
        assert!(
            screened_html(
                "<!doctype html><img src=\"https://x.example/a.png\" width=\"200\" height=\"200\">",
                None
            )
            .is_ok()
        );
        let err = screened_html(
            "<!doctype html><img src=\"https://x.example/hero.png\" width=\"600\" height=\"300\">",
            None,
        )
        .unwrap_err();
        let failure = err.into_failure(Some(2));
        assert_eq!(failure.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure.code, "CONTENT_IMAGE_ONLY");
        assert_eq!(failure.field_path().as_deref(), Some("emails.2"));
        assert!(failure.body(&id).contains("\"words\":0,\"wordsNeeded\":20"));

        // Standard (`kept = true`) rejects SVG data URLs in style attributes, escaped sheets, and <svg>.
        for bad_svg in [
            "<!doctype html><div style=\"background:url(data:image/svg+xml;base64,PHN2Zz4=)\">ok</div>",
            "<!doctype html><style>body{background:url(d\\61ta:image/svg+xml,x)}</style><p>ok</p>",
            "<!doctype html><style>body{background:url(data/*c*/:/*c*/image/svg+xml,x)}</style><p>ok</p>",
            "<!doctype html><svg><style>a{fill:url(data:image/svg+xml,x)}</style></svg><p>ok</p>",
        ] {
            let e = assert_kept_images(bad_svg).unwrap_err();
            assert_eq!(e, HtmlScreenError::SvgDataStyle, "{bad_svg}");
            assert_eq!(e.into_failure(None).code, "ATTACHMENT_TYPE_UNSCREENABLE");
        }
        // @font-face and @import are excluded from stylesheet image counting.
        assert!(assert_kept_images(
            "<!doctype html><style>@font-face{src:url(https://cdn.example/f.woff2)}@import url(https://cdn.example/a.css);</style><p>hi</p>"
        ).is_ok());
        // Nested CSS sizing and conditional-comment images are counted.
        assert!(matches!(
            assert_kept_images(
                "<!doctype html><body><!--[if mso]><img src=\"https://x.example/a.png\" width=\"600\" height=\"400\"><![endif]--><p>hi</p></body>"
            ),
            Err(HtmlScreenError::ImageOnly { .. })
        ));
        assert!(matches!(
            assert_kept_images(
                "<!doctype html><style>img{@media all{width:1000px;zoom:200%}}</style><img width=\"10\" height=\"10\"><p>hi</p>"
            ),
            Err(HtmlScreenError::ImageOnly { .. })
        ));
    }

    #[test]
    fn words_needed_and_image_area_handle_nan_and_infinity_without_spinning() {
        assert_eq!(words_needed(f64::NAN), None);
        assert_eq!(words_needed(f64::INFINITY), None);
        assert_eq!(words_needed(0.0), Some(0));
        assert_eq!(words_needed(40_000.0), Some(0));
        assert_eq!(words_needed(40_001.0), Some(1));
        assert_eq!(words_needed(220_000.0), Some(25));

        // 0 * Infinity produces NaN; must immediately return ImageOnly { words_needed: None }.
        let huge = "9".repeat(320);
        let nan_html =
            format!("<!doctype html><img width=\"0\" style=\"height:{huge}px\"><p>hi</p>");
        assert_eq!(
            screened_html(&nan_html, None),
            Err(HtmlScreenError::ImageOnly {
                words: 1,
                words_needed: None,
            })
        );
        assert_eq!(
            assert_kept_images(&nan_html),
            Err(HtmlScreenError::ImageOnly {
                words: 1,
                words_needed: None,
            })
        );
    }

    #[test]
    fn validate_html_urls_checks_all_client_containers_and_schemes() {
        assert!(validate_html_urls(
            "<!doctype html><a href=\"https://a.example\">1</a><a href=\"mailto:u@a.example\">2</a>\
             <a href=\"tel:+1555\">3</a><img src=\"cid:logo\"><a href=\"/rel\">4</a><a href=\"#top\">5</a>"
        ).is_ok());

        for unsafe_html in [
            "<a href=\"javascript:alert(1)\">x</a>",
            "<a href=\"  java\t\nscript:alert(1)\">x</a>",
            "<a href=\"&#106;avascript:alert(1)\">x</a>",
            "<img src=\"data:image/png;base64,AA==\">",
            "<img srcset=\"https://ok.example 1x, javascript:alert(1) 2x\">",
            "<a ping=\"https://ok.example vbscript:x\">x</a>",
            "<v:roundrect o:href=\"javascript:alert(1)\"></v:roundrect>",
            "<svg><a xlink:href=\"javascript:alert(1)\">x</a></svg>",
            "<template><a href=\"javascript:alert(1)\">x</a></template>",
            "<template><!--[if mso]><a href=\"javascript:alert(1)\">x</a><![endif]--></template>",
            "<!-- <a href=\"javascript:alert(1)\" --><p>ok</p>",
            "<!--[if mso]><a href=\"javascript:alert(1)\">x</a><![endif]-->",
            "<iframe srcdoc=\"<a href=javascript:alert(1)>x</a>\"></iframe>",
            "<iframe><a href=\"javascript:alert(1)\">x</a></iframe>",
        ] {
            let err = validate_html_urls(unsafe_html).unwrap_err();
            assert_eq!(err, ValidateHtmlError::UnsafeProtocol, "{unsafe_html}");
            let f = err.into_failure(Some(1));
            assert_eq!(f.code, "UNSAFE_HTML_URL");
            assert_eq!(f.field_path().as_deref(), Some("emails.1"));
        }

        assert_eq!(
            validate_html_urls("<a href=\"http://[::1\">x</a>"),
            Err(ValidateHtmlError::InvalidUrl)
        );
        let deep = "<div>".repeat(400);
        let err = validate_html_urls(&deep).unwrap_err();
        assert_eq!(err, ValidateHtmlError::TooComplex);
        let f = err.into_failure(Some(0));
        assert_eq!(f.code, "CONTENT_TOO_LARGE_TO_SCREEN");
        assert_eq!(f.field_path().as_deref(), Some("emails.0.html"));
    }

    #[test]
    fn read_html_signals_preserves_host_and_mismatch_order() {
        let html = "<!doctype html><style>/* https://skip.example */ .a{background:url(https://css.example/1)} \
            .b{background:url(\\68ttps://esc.example/2)} /* unclosed https://tail.example</style>\
            <a href=\"https://dest.example\">bank.example</a>\
            <img src=\"//cdn.example/i.png\" alt=\"Alt\">";
        let read = read_html_signals(html).unwrap();
        assert_eq!(
            read.hosts,
            vec![
                "css.example",
                "esc.example",
                "tail.example",
                "dest.example",
                "cdn.example"
            ]
        );
        assert_eq!(read.mismatches, vec!["bank.example → dest.example"]);
    }

    #[test]
    fn adversarial_css_and_html_dos_budgets_hold() {
        // 256 KiB HTML cap on inspect_html_supported.
        assert_eq!(
            inspect_html_supported(&"a".repeat(HTML_MAX_BYTES + 1)),
            HtmlSupport::OverLimit
        );
        // 512 KiB UTF-16 cap on read_html_signals and screened_html.
        let over_u16 = "a".repeat(HTML_MAX_U16 + 1);
        assert!(read_html_signals(&over_u16).is_err());
        assert_eq!(
            screened_html(&over_u16, None),
            Err(HtmlScreenError::TooLarge)
        );
        // CSS var() expansion bomb exceeds CSS_MAX_VARIANT_BYTES / CSS_MAX_TOTAL_BYTES.
        let mut css = String::from(":root{--v0:\"");
        css.push_str(&"x".repeat(4096));
        css.push_str("\";");
        for i in 1..15 {
            write!(
                css,
                "--v{i}:var(--v{p}) var(--v{p}) var(--v{p}) var(--v{p});",
                p = i - 1
            )
            .unwrap();
        }
        css.push_str("}p::before{content:var(--v14)}");
        assert!(read_html_signals(&format!("<style>{css}</style><p>a</p>")).is_err());
        // 4,000 rules in kept mode are refused as TooLarge.
        let rules_4k = format!(
            "<!doctype html><style>{}</style><p>ok</p>",
            "p{color:red}".repeat(MAX_RULES)
        );
        assert_eq!(
            assert_kept_images(&rules_4k),
            Err(HtmlScreenError::TooLarge)
        );
        // Universal-selector declaration bomb hits MAX_STYLE_DECLS / MAX_STYLE_BYTES in screened_html.
        let mut decls = String::new();
        for i in 0..16_000u32 {
            write!(decls, "a{i:x}:b;").unwrap();
        }
        let elems = "<b></b>".repeat(18_000);
        assert_eq!(
            screened_html(
                &format!("<!doctype html><style>*{{{decls}}}</style>{elems}"),
                None
            ),
            Err(HtmlScreenError::TooLarge)
        );
        // Non-doctype parse errors defer cleanly as PassThrough.
        assert_eq!(inspect_html_supported("<div/>"), HtmlSupport::PassThrough);
        assert_eq!(
            inspect_html_supported("<p id=\"1\" id=\"2\">x</p>"),
            HtmlSupport::PassThrough
        );
        // 257 nested <template> around a javascript: comment is strictly rejected (never skipped).
        let deep_tmpl = format!(
            "<!doctype html><html><head></head><body>{}<!--<a href=\"javascript:alert(1)\">x</a>-->{}",
            "<template>".repeat(257),
            "</template>".repeat(257)
        );
        assert_eq!(inspect_html_supported(&deep_tmpl), HtmlSupport::OverLimit);
        assert_eq!(
            validate_html_urls(&deep_tmpl),
            Err(ValidateHtmlError::TooComplex)
        );
        assert_eq!(
            validate_html_urls(&deep_tmpl)
                .unwrap_err()
                .into_failure(None)
                .code,
            "CONTENT_TOO_LARGE_TO_SCREEN"
        );
        // Nested <noembed> fallback (~256 KiB) trips the cumulative re-parsed-bytes budget.
        let pad = "a".repeat(256 * 1024 - "<noembed>".len() * 253);
        let nested_noembed = format!("{}{pad}</noembed>", "<noembed>".repeat(253));
        assert_eq!(
            validate_html_urls(&nested_noembed),
            Err(ValidateHtmlError::TooComplex)
        );
        // JS regex whitespace parity: U+FEFF matches \s, U+0085 does not.
        assert_eq!(
            assert_kept_images(
                "<style>b{background:url(data\u{feff}:image/svg+xml,x)}</style><p>hi</p>"
            ),
            Err(HtmlScreenError::SvgDataStyle)
        );
        assert!(has_svg_data_css("url(data\u{feff}:image/svg)"));
        assert!(!has_svg_data_css("url(data\u{0085}:image/svg)"));
        assert_eq!(
            sheet_image_area(&["@font-face\u{feff}{src:url(a)}".to_owned()]),
            0.0
        );
        assert!(sheet_image_area(&["@font-face\u{0085}{src:url(a)}".to_owned()]) > 0.0);
        // Empty HTML is passed through untouched (matching TS `hostedCopy`).
        assert_eq!(hosted_copy_html("", Some("preview"), true), Ok(None));
        assert_eq!(hosted_copy_html("", None, false), Ok(None));
    }

    #[test]
    fn walk_sel_handles_deep_selectors_on_1_mib_stack() {
        let run = || {
            // ~19,990-compound adjacent-sibling selector against ~19,990 sibling <br> elements.
            let n = 19_990;
            let sel = format!("{}b", "*+".repeat(n));
            let html = format!(
                "<!doctype html><html><head><style>{sel}{{color:#112233}}</style></head><body>{}<b>x</b></body></html>",
                "<br>".repeat(n)
            );
            let started = std::time::Instant::now();
            let out = screened_html(&html, None)
                .expect("19,990-compound + selector matches within budget");
            assert!(
                out.contains("color:rgb(17, 34, 51)") || out.contains("color:#112233"),
                "{out}"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "took {:?}",
                started.elapsed()
            );

            // Deep child combinator chain (250 levels, inside MAX_DEPTH).
            let depth = 250;
            let child_sel = format!("{}b", "div>".repeat(depth));
            let child_html = format!(
                "<!doctype html><html><head><style>{child_sel}{{color:#112233}}</style></head><body>{}<b>y</b>{}</body></html>",
                "<div>".repeat(depth),
                "</div>".repeat(depth)
            );
            let out = screened_html(&child_html, None).expect("250-deep > selector matches");
            assert!(out.contains("112233") || out.contains("17, 34, 51"));

            // Descendant combinator backtracking (a b c ... matching and non-matching).
            let desc_sel = format!("{}span", "div ".repeat(200));
            let desc_html = format!(
                "<!doctype html><html><head><style>{desc_sel}{{color:#223344}}</style></head><body>{}<span>z</span>{}</body></html>",
                "<div>".repeat(200),
                "</div>".repeat(200)
            );
            let out =
                screened_html(&desc_html, None).expect("200-deep descendant selector matches");
            assert!(out.contains("223344") || out.contains("34, 51, 68"));

            // Deep general-sibling chain exercises the explicit heap backtracking stack on 1 MiB.
            let gs_sel = format!("{}b", "*~".repeat(n));
            let gs_html = format!(
                "<!doctype html><html><head><style>{gs_sel}{{color:#556677}}</style></head><body>{}<b>w</b></body></html>",
                "<br>".repeat(n)
            );
            let out = screened_html(&gs_html, None)
                .expect("19,990-compound ~ selector matches within budget");
            assert!(
                out.contains("556677") || out.contains("85, 102, 119"),
                "{out}"
            );

            // General-sibling backtracking across mismatches preserves exact DFS semantics.
            let sib_html = "<!doctype html><html><head><style>a ~ i ~ b{color:#334455}p ~ i ~ u{color:#445566}</style></head><body><a></a><i></i><em></em><i></i><b>m</b><u>n</u></body></html>";
            let out = screened_html(sib_html, None).unwrap();
            assert!(out.contains("334455") || out.contains("51, 68, 85"));
            assert!(!out.contains("445566") && !out.contains("68, 85, 102"));
        };
        std::thread::Builder::new()
            .name("html-screen-stack-1m".to_owned())
            .stack_size(1024 * 1024)
            .spawn(run)
            .expect("spawn 1 MiB stack thread")
            .join()
            .expect("walk_sel must not overflow a 1 MiB stack");
    }
}
