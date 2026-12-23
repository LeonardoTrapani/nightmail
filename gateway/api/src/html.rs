//! Bounded WHATWG HTML5 parser built on `html5ever`, mirroring `api/src/sending/bounded-html.ts`
//! (`scriptingEnabled: false`, `drop_doctype: false`, `nodes <= 20_000`, `attrs_per_tag <= 256`,
//! `attribute_bytes <= 512 KiB`, `depth <= 256`).
//!
//! Produces a flat `Send + Sync` arena (`Vec<Node>`) with `usize` handles so parsing finishes
//! synchronously before any `.await`.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use html5ever::interface::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::interface::{Attribute, ElemName, QualName};
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use html5ever::tree_builder::{TreeBuilder, TreeBuilderOpts, create_element as h5_create_element};
use html5ever::{LocalName, Namespace, ParseOpts, TokenizerResult, ns};

/// Maximum element + comment nodes across one parse (`bounded-html.ts:52`).
pub(crate) const MAX_NODES: usize = 20_000;
/// Maximum attributes on a single start tag (`bounded-html.ts:15`).
pub(crate) const MAX_ATTRS_PER_TAG: usize = 256;
/// Maximum cumulative attribute name + value UTF-8 bytes (`bounded-html.ts:62`).
pub(crate) const MAX_ATTR_BYTES: usize = 512 * 1024;
/// Maximum cumulative text + comment UTF-8 bytes across one parse (including expanded sub-parses).
const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum tree depth (`bounded-html.ts:56`).
pub(crate) const MAX_DEPTH: usize = 256;
/// Hard arena cap (including text/fragment nodes) to guard against pathological fragmentation.
const MAX_ARENA: usize = 200_000;
/// Input chunk size fed to `html5ever` between budget checks (aligned down to UTF-8 boundaries).
const PARSE_CHUNK_BYTES: usize = 4 * 1024;
/// Cumulative UTF-8 byte cap across all recursive client-mode sub-parses (comments, fallbacks,
/// and `srcdoc`), preventing quadratic re-parsing of nested raw-text fallback elements.
const MAX_EXPAND_BYTES: usize = 1024 * 1024;
/// Maximum number of client-mode fragment sub-parses across one expansion.
const MAX_EXPAND_PARSES: usize = 2_048;
/// Cap on recorded parse error strings per document.
const MAX_PARSE_ERRORS: usize = 64;

#[derive(Clone)]
struct ExecBudget {
    deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
    /// Additional enclosing cancellation flags preserved across nested `with_budget` calls.
    parent_cancels: Vec<Arc<AtomicBool>>,
}

impl ExecBudget {
    fn is_tripped(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
            || self
                .parent_cancels
                .iter()
                .any(|c| c.load(Ordering::Relaxed))
            || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

thread_local! {
    static BUDGET_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static BUDGET_EXCEEDED: Cell<bool> = const { Cell::new(false) };
    static BUDGET_TICKS: Cell<u32> = const { Cell::new(0) };
    static BUDGET: RefCell<Option<ExecBudget>> = const { RefCell::new(None) };
}

struct BudgetGuard {
    prev_active: bool,
    prev_exceeded: bool,
    prev_ticks: u32,
    prev_budget: Option<ExecBudget>,
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        let inner_exceeded = BUDGET_EXCEEDED.with(Cell::get);
        let prev = self.prev_budget.take();
        // Propagate a timeout/cancellation latched inside the nested scope only if the enclosing
        // budget itself is already tripped; reset to false when the outermost guard drops.
        let outer_exceeded = self.prev_exceeded
            || (inner_exceeded && prev.as_ref().is_some_and(ExecBudget::is_tripped));
        BUDGET_ACTIVE.with(|c| c.set(self.prev_active));
        BUDGET_EXCEEDED.with(|c| c.set(outer_exceeded));
        BUDGET_TICKS.with(|c| c.set(self.prev_ticks));
        BUDGET.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Runs `f` with a thread-local cooperative wall-clock deadline and/or cancellation flag.
/// Never weakens or clears an enclosing budget: the effective deadline is `min(outer, inner)` and
/// every enclosing cancellation flag remains active. Restores any enclosing budget on return or
/// panic.
pub(crate) fn with_budget<T>(
    deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
    f: impl FnOnce() -> T,
) -> T {
    if deadline.is_none() && cancel.is_none() {
        return f();
    }
    let next = BUDGET.with(|slot| {
        let borrow = slot.borrow();
        let (outer_deadline, mut merged_cancel, mut parent_cancels) = match borrow.as_ref() {
            Some(prev) => (
                prev.deadline,
                prev.cancel.clone(),
                prev.parent_cancels.clone(),
            ),
            None => (None, None, Vec::new()),
        };
        let merged_deadline = match (outer_deadline, deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(new_cancel) = cancel {
            match merged_cancel.as_ref() {
                None => merged_cancel = Some(new_cancel),
                Some(existing) if Arc::ptr_eq(existing, &new_cancel) => {}
                Some(_) if parent_cancels.iter().any(|c| Arc::ptr_eq(c, &new_cancel)) => {}
                Some(_) => parent_cancels.push(new_cancel),
            }
        }
        ExecBudget {
            deadline: merged_deadline,
            cancel: merged_cancel,
            parent_cancels,
        }
    });
    let prev_active = BUDGET_ACTIVE.with(|c| c.replace(true));
    let prev_exceeded = BUDGET_EXCEEDED.with(Cell::get);
    let prev_ticks = BUDGET_TICKS.with(|c| c.replace(0));
    let prev_budget = BUDGET.with(|slot| slot.replace(Some(next)));
    let _guard = BudgetGuard {
        prev_active,
        prev_exceeded,
        prev_ticks,
        prev_budget,
    };
    f()
}

/// Installs a deadline of `now + timeout` only when no cooperative budget is already active on
/// this thread, preserving any tighter caller deadline or cancellation flag.
pub(crate) fn with_default_budget<T>(timeout: Duration, f: impl FnOnce() -> T) -> T {
    if BUDGET_ACTIVE.with(Cell::get) {
        f()
    } else {
        with_budget(Instant::now().checked_add(timeout), None, f)
    }
}

/// Returns `true` if the active cooperative budget on this thread tripped its wall-clock deadline
/// or cancellation flag. Always `false` for deterministic structural caps and reset when the
/// outermost budget exits.
#[inline]
pub(crate) fn budget_timed_out() -> bool {
    BUDGET_EXCEEDED.with(Cell::get)
}

/// Cooperative budget poll for tight loops. Checks the cancellation flag and clock on tick 0 and
/// every 256 calls thereafter; returns `false` once cancelled or past deadline.
#[inline]
pub(crate) fn check_budget() -> bool {
    if !BUDGET_ACTIVE.with(Cell::get) {
        return true;
    }
    if BUDGET_EXCEEDED.with(Cell::get) {
        return false;
    }
    let tick = BUDGET_TICKS.with(|c| {
        let v = c.get();
        c.set(v.wrapping_add(1));
        v
    });
    if tick & 0xff != 0 {
        return true;
    }
    check_budget_now()
}

/// Unsampled cooperative budget poll for coarse boundaries (e.g. between parser chunks).
/// Returns `false` once cancelled or past deadline.
#[inline]
pub(crate) fn check_budget_now() -> bool {
    if !BUDGET_ACTIVE.with(Cell::get) {
        return true;
    }
    if BUDGET_EXCEEDED.with(Cell::get) {
        return false;
    }
    let tripped = BUDGET.with(|slot| slot.borrow().as_ref().is_some_and(ExecBudget::is_tripped));
    if tripped {
        BUDGET_EXCEEDED.with(|c| c.set(true));
        return false;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ns {
    Html,
    Svg,
    MathMl,
    Other,
}

impl Ns {
    fn from_h5(ns: &Namespace) -> Self {
        if *ns == ns!(html) {
            Self::Html
        } else if *ns == ns!(svg) {
            Self::Svg
        } else if *ns == ns!(mathml) {
            Self::MathMl
        } else {
            Self::Other
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attr {
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) has_ns: bool,
    pub(crate) has_prefix: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum NodeKind {
    Document,
    Doctype,
    Element {
        name: String,
        ns: Ns,
        attrs: Vec<Attr>,
        template_contents: Option<usize>,
    },
    Text(String),
    Comment(String),
    ProcessingInstruction,
}

#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub(crate) kind: NodeKind,
    pub(crate) parent: Option<usize>,
    pub(crate) children: Vec<usize>,
    /// Optional auxiliary fragment parsed for `clients: true` (`bounded-html.ts:39-40`):
    /// non-conditional comment markup, or `<iframe>`/`<noembed>`/`<noframes>` fallback + `srcdoc`.
    pub(crate) content: Option<usize>,
}

impl Node {
    fn new(kind: NodeKind) -> Self {
        Self {
            kind,
            parent: None,
            children: Vec::new(),
            content: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Doc {
    pub(crate) nodes: Vec<Node>,
    pub(crate) root: usize,
    pub(crate) parse_errors: Vec<Cow<'static, str>>,
}

impl Doc {
    pub(crate) fn get(&self, id: usize) -> Option<&Node> {
        self.nodes.get(id)
    }
}

/// Parses an HTML document within `bounded-html.ts` budgets. Returns `None` when any budget is exceeded.
pub(crate) fn parse_document(html: &str, track_errors: bool) -> Option<Doc> {
    parse_inner(html, false, track_errors, Budget::default())
}

/// Parses an HTML fragment (no context element, matching `parse5`'s `Parser.getFragmentParser(null)`)
/// within `bounded-html.ts` budgets. Returns `None` when any budget is exceeded.
// Reserved for deferred R7b checkEmail (covered by html::tests).
#[allow(dead_code)]
pub(crate) fn parse_fragment(html: &str, track_errors: bool) -> Option<Doc> {
    parse_inner(html, true, track_errors, Budget::default())
}

/// Parses an HTML fragment and recursively expands Outlook conditional comments (into `node.children`)
/// and non-conditional comments / `<iframe>` / `<noembed>` / `<noframes>` fallback + `srcdoc`
/// (into `node.content`) under the shared `bounded-html.ts` budgets (`clients: true`).
pub(crate) fn parse_fragment_clients(html: &str) -> Option<Doc> {
    let doc = parse_inner(html, true, false, Budget::default())?;
    expand_clients(doc)
}

/// Parses an HTML document and recursively expands Outlook conditional comments (into `node.children`)
/// and non-conditional comments / `<iframe>` / `<noembed>` / `<noframes>` fallback + `srcdoc`
/// (into `node.content`) under the shared `bounded-html.ts` budgets (`clients: true`).
pub(crate) fn parse_document_clients(html: &str) -> Option<Doc> {
    let doc = parse_inner(html, false, false, Budget::default())?;
    expand_clients(doc)
}

fn expand_clients(mut doc: Doc) -> Option<Doc> {
    let mut budget = count_budget(&doc);
    let mut expanded_bytes = 0usize;
    let mut expanded_parses = 0usize;
    // (node_id, depth)
    let mut pending: Vec<(usize, usize)> = vec![(doc.root, 0)];
    while let Some((node_id, depth)) = pending.pop() {
        if depth > MAX_DEPTH || !check_budget() {
            return None;
        }
        let Some(node) = doc.nodes.get(node_id) else {
            continue;
        };
        let mut shown = false;
        let mut sources: Vec<String> = Vec::new();
        match &node.kind {
            NodeKind::Comment(data) => {
                if let Some(inner) = conditional_comment_inner(data.trim()) {
                    shown = true;
                    if !inner.trim().is_empty() {
                        if expanded_bytes.saturating_add(inner.len()) > MAX_EXPAND_BYTES {
                            return None;
                        }
                        sources.push(inner.to_owned());
                    }
                } else if data.contains('<') {
                    let closed_len = data.len().checked_add(1)?;
                    if expanded_bytes.saturating_add(closed_len) > MAX_EXPAND_BYTES {
                        return None;
                    }
                    let mut closed = String::with_capacity(closed_len);
                    closed.push_str(data);
                    closed.push('>');
                    sources.push(closed);
                }
            }
            NodeKind::Element {
                name, ns, attrs, ..
            } if *ns == Ns::Html && matches!(name.as_str(), "iframe" | "noembed" | "noframes") => {
                let mut fallback_len = 0usize;
                let mut fallback_has_lt = false;
                for &child_id in &node.children {
                    if let Some(Node {
                        kind: NodeKind::Text(t),
                        ..
                    }) = doc.nodes.get(child_id)
                    {
                        fallback_len = fallback_len.saturating_add(t.len());
                        fallback_has_lt |= t.contains('<');
                    }
                }
                if fallback_has_lt {
                    if expanded_bytes.saturating_add(fallback_len) > MAX_EXPAND_BYTES {
                        return None;
                    }
                    let mut fallback = String::with_capacity(fallback_len);
                    for &child_id in &node.children {
                        if let Some(Node {
                            kind: NodeKind::Text(t),
                            ..
                        }) = doc.nodes.get(child_id)
                        {
                            fallback.push_str(t);
                        }
                    }
                    sources.push(fallback);
                }
                if let Some(srcdoc) = attrs.iter().find(|a| a.name == "srcdoc")
                    && srcdoc.value.contains('<')
                {
                    if expanded_bytes.saturating_add(srcdoc.value.len()) > MAX_EXPAND_BYTES {
                        return None;
                    }
                    sources.push(srcdoc.value.clone());
                }
            }
            _ => {}
        }

        if !sources.is_empty() {
            let mut merged_children: Vec<usize> = Vec::new();
            for src in sources {
                if !check_budget_now() {
                    return None;
                }
                expanded_bytes = expanded_bytes.checked_add(src.len())?;
                expanded_parses += 1;
                if expanded_bytes > MAX_EXPAND_BYTES || expanded_parses > MAX_EXPAND_PARSES {
                    return None;
                }
                let (sub, next_budget) = parse_inner_budget(&src, true, false, budget, depth)?;
                budget = next_budget;
                let offset = doc.nodes.len();
                if offset + sub.nodes.len() > MAX_ARENA {
                    return None;
                }
                for mut sn in sub.nodes {
                    if !check_budget() {
                        return None;
                    }
                    sn.parent = sn.parent.map(|p| p + offset);
                    for c in &mut sn.children {
                        *c += offset;
                    }
                    sn.content = sn.content.map(|c| c + offset);
                    if let NodeKind::Element {
                        template_contents: Some(tc),
                        ..
                    } = &mut sn.kind
                    {
                        *tc += offset;
                    }
                    doc.nodes.push(sn);
                }
                let sub_root = sub.root + offset;
                let sub_kids = doc
                    .nodes
                    .get(sub_root)
                    .map(|n| n.children.clone())
                    .unwrap_or_default();
                merged_children.extend(sub_kids);
            }
            if !merged_children.is_empty() {
                if shown {
                    for &cid in &merged_children {
                        if let Some(c) = doc.nodes.get_mut(cid) {
                            c.parent = Some(node_id);
                        }
                    }
                    if let Some(n) = doc.nodes.get_mut(node_id) {
                        n.children = merged_children;
                    }
                } else {
                    let frag_id = doc.nodes.len();
                    if frag_id >= MAX_ARENA {
                        return None;
                    }
                    for &cid in &merged_children {
                        if let Some(c) = doc.nodes.get_mut(cid) {
                            c.parent = Some(frag_id);
                        }
                    }
                    let mut frag = Node::new(NodeKind::Document);
                    frag.children = merged_children;
                    doc.nodes.push(frag);
                    if let Some(n) = doc.nodes.get_mut(node_id) {
                        n.content = Some(frag_id);
                    }
                }
            }
        }

        if let Some(node) = doc.nodes.get(node_id) {
            let next_depth = depth + 1;
            let content = node.content;
            let template_contents = match &node.kind {
                NodeKind::Element {
                    template_contents, ..
                } => *template_contents,
                _ => None,
            };
            let children = node.children.clone();
            // `template_contents` and `content` are synthetic document wrappers for this node, so
            // they stay at `depth` (counting each `<template>` once without double-counting its
            // wrapper, while keeping depth strictly enforced through nested templates and never
            // silently skipping descendants past `MAX_DEPTH`).
            if let Some(tc) = template_contents {
                pending.push((tc, depth));
            }
            if let Some(cid) = content {
                pending.push((cid, depth));
            }
            if !children.is_empty() {
                if next_depth > MAX_DEPTH {
                    return None;
                }
                for cid in children.into_iter().rev() {
                    pending.push((cid, next_depth));
                }
            }
        }
    }
    Some(doc)
}

/// `bounded-html.ts:22`: `/^\[if\b[^\]<>]*\]>([\s\S]*)<!\[endif\]$/i`.
fn conditional_comment_inner(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('[')?;
    let bytes = rest.as_bytes();
    if bytes.len() < 2
        || !bytes[0].eq_ignore_ascii_case(&b'i')
        || !bytes[1].eq_ignore_ascii_case(&b'f')
    {
        return None;
    }
    // `\b` after `if`: next char must not be ASCII word char [A-Za-z0-9_].
    if let Some(&b) = bytes.get(2)
        && (b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let after_if = rest.get(2..)?;
    let close = after_if.find("]>")?;
    let cond = after_if.get(..close)?;
    if cond.contains(']') || cond.contains('<') || cond.contains('>') {
        return None;
    }
    let body_and_end = after_if.get(close + 2..)?;
    let end_len = "<![endif]".len();
    if body_and_end.len() < end_len {
        return None;
    }
    let split = body_and_end.len() - end_len;
    let (inner, suffix) = body_and_end.split_at_checked(split)?;
    suffix.eq_ignore_ascii_case("<![endif]").then_some(inner)
}

/// True when `html5ever`'s error string represents a missing DOCTYPE before the root element
/// (`parse5`'s `missing-doctype`, skipped by `api/src/sending/sendability/check.ts:127`).
pub(crate) fn is_missing_doctype_error(msg: &str) -> bool {
    msg.starts_with("Unexpected token ") && msg.ends_with(" in insertion mode Initial")
}

/// Missing or non-conforming/XHTML doctype diagnostic (e.g. `Bad DOCTYPE: ...`), ignored on send
/// routes that do not report `parse5` parse-error diagnostics.
pub(crate) fn is_doctype_error(msg: &str) -> bool {
    is_missing_doctype_error(msg) || msg == "Bad DOCTYPE" || msg.starts_with("Bad DOCTYPE:")
}

#[derive(Clone, Copy, Default)]
struct Budget {
    nodes: usize,
    attr_bytes: usize,
    text_bytes: usize,
}

fn count_budget(doc: &Doc) -> Budget {
    let mut b = Budget::default();
    for n in &doc.nodes {
        match &n.kind {
            NodeKind::Element { attrs, .. } => {
                b.nodes += 1;
                for a in attrs {
                    b.attr_bytes = b
                        .attr_bytes
                        .saturating_add(a.name.len().saturating_add(a.value.len()));
                }
            }
            NodeKind::Comment(data) => {
                b.nodes += 1;
                b.text_bytes = b.text_bytes.saturating_add(data.len());
            }
            NodeKind::Text(data) => {
                b.text_bytes = b.text_bytes.saturating_add(data.len());
            }
            _ => {}
        }
    }
    b
}

#[derive(Clone, Debug)]
struct OwnedElemName {
    ns: Namespace,
    local: LocalName,
}

impl ElemName for OwnedElemName {
    fn ns(&self) -> &Namespace {
        &self.ns
    }
    fn local_name(&self) -> &LocalName {
        &self.local
    }
}

struct SinkState {
    nodes: Vec<Node>,
    names: Vec<Option<OwnedElemName>>,
    depths: Vec<usize>,
    /// Minimal `(ns, local)` table for distinct handles issued on the single failing token after
    /// `exceeded` flips, preserving `html5ever`'s `elem_name` / `same_node` invariants without
    /// allocating `Node`s or cloning attributes before `BoundedTokenSink` halts tokenization.
    overflow_names: Vec<OwnedElemName>,
    budget: Budget,
    base_depth: usize,
    exceeded: bool,
    track_errors: bool,
    parse_errors: Vec<Cow<'static, str>>,
}

const DOC_HANDLE: usize = 0;
const SENTINEL_ELEM: usize = 1;
const OVERFLOW_BASE: usize = usize::MAX / 2;

impl SinkState {
    fn new(budget: Budget, base_depth: usize, track_errors: bool) -> Self {
        let mut nodes = Vec::with_capacity(64);
        let mut names = Vec::with_capacity(64);
        let mut depths = Vec::with_capacity(64);
        nodes.push(Node::new(NodeKind::Document));
        names.push(None);
        depths.push(base_depth);
        // Handle 1: unattached sentinel `<div>` returned when budget is exceeded so `elem_name` never panics.
        nodes.push(Node::new(NodeKind::Element {
            name: String::from("div"),
            ns: Ns::Html,
            attrs: Vec::new(),
            template_contents: None,
        }));
        names.push(Some(OwnedElemName {
            ns: ns!(html),
            local: LocalName::from("div"),
        }));
        depths.push(base_depth);
        Self {
            nodes,
            names,
            depths,
            overflow_names: Vec::new(),
            budget,
            base_depth,
            exceeded: false,
            track_errors,
            parse_errors: Vec::new(),
        }
    }

    fn tick_node(&mut self) -> bool {
        if self.exceeded {
            return false;
        }
        self.budget.nodes += 1;
        if self.budget.nodes > MAX_NODES || self.nodes.len() + 2 >= MAX_ARENA || !check_budget() {
            self.exceeded = true;
            return false;
        }
        true
    }

    fn charge_text(&mut self, len: usize) -> bool {
        if self.exceeded {
            return false;
        }
        self.budget.text_bytes = self.budget.text_bytes.saturating_add(len);
        if self.budget.text_bytes > MAX_TEXT_BYTES || !check_budget() {
            self.exceeded = true;
            return false;
        }
        true
    }

    fn push_overflow(&mut self, name: QualName) -> usize {
        if self.overflow_names.len() >= MAX_ARENA {
            return SENTINEL_ELEM;
        }
        let idx = self.overflow_names.len();
        self.overflow_names.push(OwnedElemName {
            ns: name.ns,
            local: name.local,
        });
        OVERFLOW_BASE + idx
    }

    fn push_node(&mut self, node: Node, name: Option<OwnedElemName>) -> Option<usize> {
        if self.nodes.len() >= MAX_ARENA {
            self.exceeded = true;
            return None;
        }
        let id = self.nodes.len();
        self.nodes.push(node);
        self.names.push(name);
        self.depths.push(self.base_depth);
        Some(id)
    }

    fn detach(&mut self, child: usize) {
        let Some(parent) = self.nodes.get_mut(child).and_then(|n| n.parent.take()) else {
            return;
        };
        if let Some(p) = self.nodes.get_mut(parent)
            && let Some(pos) = p.children.iter().position(|&c| c == child)
        {
            p.children.remove(pos);
        }
    }

    fn record_place(&mut self, parent: usize, child: usize) -> bool {
        let parent_depth = self.depths.get(parent).copied().unwrap_or(self.base_depth);
        let level = parent_depth + 1;
        if level > MAX_DEPTH {
            self.exceeded = true;
            return false;
        }
        if let Some(d) = self.depths.get_mut(child) {
            *d = level;
        }
        if let Some(Node {
            kind:
                NodeKind::Element {
                    template_contents: Some(tc),
                    ..
                },
            ..
        }) = self.nodes.get(child)
        {
            let tc = *tc;
            if let Some(d) = self.depths.get_mut(tc) {
                *d = level;
            }
        }
        true
    }
}

struct Sink(RefCell<SinkState>);

impl Sink {
    fn is_exceeded(&self) -> bool {
        self.0.borrow().exceeded
    }

    fn mark_exceeded(&self) {
        self.0.borrow_mut().exceeded = true;
    }
}

fn is_sentinel(handle: usize) -> bool {
    handle == SENTINEL_ELEM || handle >= OVERFLOW_BASE
}

impl TreeSink for Sink {
    type Handle = usize;
    type Output = Option<(Doc, Budget)>;
    type ElemName<'a> = OwnedElemName;

    fn finish(self) -> Self::Output {
        let st = self.0.into_inner();
        if st.exceeded {
            return None;
        }
        Some((
            Doc {
                nodes: st.nodes,
                root: DOC_HANDLE,
                parse_errors: st.parse_errors,
            },
            st.budget,
        ))
    }

    fn parse_error(&self, msg: Cow<'static, str>) {
        let mut st = self.0.borrow_mut();
        if st.track_errors && !st.exceeded && st.parse_errors.len() < MAX_PARSE_ERRORS {
            st.parse_errors.push(msg);
        }
    }

    fn get_document(&self) -> usize {
        DOC_HANDLE
    }

    fn elem_name<'a>(&'a self, target: &'a usize) -> OwnedElemName {
        let st = self.0.borrow();
        if let Some(idx) = target.checked_sub(OVERFLOW_BASE)
            && let Some(name) = st.overflow_names.get(idx)
        {
            return name.clone();
        }
        if let Some(Some(name)) = st.names.get(*target) {
            return name.clone();
        }
        OwnedElemName {
            ns: ns!(html),
            local: LocalName::from("div"),
        }
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> usize {
        let mut st = self.0.borrow_mut();
        if !st.tick_node() {
            return st.push_overflow(name);
        }
        if attrs.len() > MAX_ATTRS_PER_TAG {
            st.exceeded = true;
            return st.push_overflow(name);
        }
        let mut out_attrs = Vec::with_capacity(attrs.len());
        for a in attrs {
            let add = a.name.local.len().saturating_add(a.value.len());
            if st.budget.attr_bytes.saturating_add(add) > MAX_ATTR_BYTES {
                st.exceeded = true;
                return st.push_overflow(name);
            }
            st.budget.attr_bytes += add;
            out_attrs.push(Attr {
                name: (*a.name.local).to_owned(),
                value: a.value.as_ref().to_owned(),
                has_ns: a.name.ns != ns!(),
                has_prefix: a.name.prefix.is_some(),
            });
        }
        let template_contents = if flags.template {
            let Some(frag) = st.push_node(Node::new(NodeKind::Document), None) else {
                return st.push_overflow(name);
            };
            Some(frag)
        } else {
            None
        };
        let owned = OwnedElemName {
            ns: name.ns.clone(),
            local: name.local.clone(),
        };
        let kind = NodeKind::Element {
            name: (*name.local).to_owned(),
            ns: Ns::from_h5(&name.ns),
            attrs: out_attrs,
            template_contents,
        };
        match st.push_node(Node::new(kind), Some(owned)) {
            Some(id) => id,
            None => st.push_overflow(name),
        }
    }

    fn create_comment(&self, text: StrTendril) -> usize {
        let mut st = self.0.borrow_mut();
        if !st.tick_node() || !st.charge_text(text.len()) {
            return SENTINEL_ELEM;
        }
        st.push_node(Node::new(NodeKind::Comment(text.as_ref().to_owned())), None)
            .unwrap_or(SENTINEL_ELEM)
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> usize {
        let mut st = self.0.borrow_mut();
        if !st.tick_node() {
            return SENTINEL_ELEM;
        }
        st.push_node(Node::new(NodeKind::ProcessingInstruction), None)
            .unwrap_or(SENTINEL_ELEM)
    }

    fn append(&self, parent: &usize, child: NodeOrText<usize>) {
        let mut st = self.0.borrow_mut();
        if st.exceeded {
            return;
        }
        if !check_budget() {
            st.exceeded = true;
            return;
        }
        if is_sentinel(*parent) {
            return;
        }
        match child {
            NodeOrText::AppendNode(id) => {
                if is_sentinel(id) || id == *parent {
                    return;
                }
                st.detach(id);
                if !st.record_place(*parent, id) {
                    return;
                }
                if let Some(c) = st.nodes.get_mut(id) {
                    c.parent = Some(*parent);
                }
                if let Some(p) = st.nodes.get_mut(*parent) {
                    p.children.push(id);
                }
            }
            NodeOrText::AppendText(text) => {
                if !st.charge_text(text.len()) {
                    return;
                }
                let last = st
                    .nodes
                    .get(*parent)
                    .and_then(|p| p.children.last().copied());
                if let Some(last_id) = last
                    && let Some(Node {
                        kind: NodeKind::Text(existing),
                        ..
                    }) = st.nodes.get_mut(last_id)
                {
                    existing.push_str(text.as_ref());
                    return;
                }
                let Some(id) =
                    st.push_node(Node::new(NodeKind::Text(text.as_ref().to_owned())), None)
                else {
                    return;
                };
                if !st.record_place(*parent, id) {
                    return;
                }
                if let Some(c) = st.nodes.get_mut(id) {
                    c.parent = Some(*parent);
                }
                if let Some(p) = st.nodes.get_mut(*parent) {
                    p.children.push(id);
                }
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &usize,
        prev_element: &usize,
        child: NodeOrText<usize>,
    ) {
        let (exceeded, has_parent) = {
            let st = self.0.borrow();
            let has_parent =
                !st.exceeded && st.nodes.get(*element).and_then(|n| n.parent).is_some();
            (st.exceeded, has_parent)
        };
        if exceeded {
            return;
        }
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
        let mut st = self.0.borrow_mut();
        if st.exceeded {
            return;
        }
        let Some(id) = st.push_node(Node::new(NodeKind::Doctype), None) else {
            return;
        };
        if let Some(c) = st.nodes.get_mut(id) {
            c.parent = Some(DOC_HANDLE);
        }
        if let Some(doc) = st.nodes.get_mut(DOC_HANDLE) {
            doc.children.push(id);
        }
    }

    fn get_template_contents(&self, target: &usize) -> usize {
        let st = self.0.borrow();
        if st.exceeded || is_sentinel(*target) {
            return SENTINEL_ELEM;
        }
        if let Some(Node {
            kind:
                NodeKind::Element {
                    template_contents: Some(tc),
                    ..
                },
            ..
        }) = st.nodes.get(*target)
        {
            return *tc;
        }
        SENTINEL_ELEM
    }

    fn same_node(&self, x: &usize, y: &usize) -> bool {
        x == y
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &usize, new_node: NodeOrText<usize>) {
        let mut st = self.0.borrow_mut();
        if st.exceeded {
            return;
        }
        if !check_budget() {
            st.exceeded = true;
            return;
        }
        if is_sentinel(*sibling) {
            return;
        }
        let Some(parent) = st.nodes.get(*sibling).and_then(|n| n.parent) else {
            return;
        };
        if let NodeOrText::AppendNode(id) = new_node {
            if is_sentinel(id) || id == *sibling || id == parent {
                return;
            }
            st.detach(id);
        }
        let Some(pos) = st
            .nodes
            .get(parent)
            .and_then(|p| p.children.iter().position(|&c| c == *sibling))
        else {
            return;
        };
        match new_node {
            NodeOrText::AppendNode(id) => {
                if !st.record_place(parent, id) {
                    return;
                }
                if let Some(c) = st.nodes.get_mut(id) {
                    c.parent = Some(parent);
                }
                if let Some(p) = st.nodes.get_mut(parent) {
                    p.children.insert(pos, id);
                }
            }
            NodeOrText::AppendText(text) => {
                if !st.charge_text(text.len()) {
                    return;
                }
                if pos > 0
                    && let Some(prev_id) = st
                        .nodes
                        .get(parent)
                        .and_then(|p| p.children.get(pos - 1).copied())
                    && let Some(Node {
                        kind: NodeKind::Text(existing),
                        ..
                    }) = st.nodes.get_mut(prev_id)
                {
                    existing.push_str(text.as_ref());
                    return;
                }
                let Some(id) =
                    st.push_node(Node::new(NodeKind::Text(text.as_ref().to_owned())), None)
                else {
                    return;
                };
                if !st.record_place(parent, id) {
                    return;
                }
                if let Some(c) = st.nodes.get_mut(id) {
                    c.parent = Some(parent);
                }
                if let Some(p) = st.nodes.get_mut(parent) {
                    p.children.insert(pos, id);
                }
            }
        }
    }

    fn add_attrs_if_missing(&self, target: &usize, attrs: Vec<Attribute>) {
        let mut st = self.0.borrow_mut();
        if st.exceeded {
            return;
        }
        if !check_budget() {
            st.exceeded = true;
            return;
        }
        if is_sentinel(*target) {
            return;
        }
        if attrs.len() > MAX_ATTRS_PER_TAG {
            st.exceeded = true;
            return;
        }
        let base_bytes = st.budget.attr_bytes;
        let mut added_bytes = 0usize;
        let mut over = false;
        if let Some(Node {
            kind: NodeKind::Element {
                attrs: existing, ..
            },
            ..
        }) = st.nodes.get_mut(*target)
        {
            for a in attrs {
                let aname = a.name.local.as_ref();
                if existing.iter().any(|e| e.name == aname) {
                    continue;
                }
                let add = aname.len().saturating_add(a.value.len());
                if existing.len() >= MAX_ATTRS_PER_TAG
                    || base_bytes.saturating_add(added_bytes).saturating_add(add) > MAX_ATTR_BYTES
                {
                    over = true;
                    break;
                }
                added_bytes += add;
                existing.push(Attr {
                    name: aname.to_owned(),
                    value: a.value.as_ref().to_owned(),
                    has_ns: a.name.ns != ns!(),
                    has_prefix: a.name.prefix.is_some(),
                });
            }
        }
        st.budget.attr_bytes = base_bytes.saturating_add(added_bytes);
        if over {
            st.exceeded = true;
        }
    }

    fn remove_from_parent(&self, target: &usize) {
        let mut st = self.0.borrow_mut();
        if st.exceeded || is_sentinel(*target) {
            return;
        }
        st.detach(*target);
    }

    fn reparent_children(&self, node: &usize, new_parent: &usize) {
        let mut st = self.0.borrow_mut();
        if st.exceeded {
            return;
        }
        if !check_budget() {
            st.exceeded = true;
            return;
        }
        if is_sentinel(*node) || is_sentinel(*new_parent) || node == new_parent {
            return;
        }
        let kids = match st.nodes.get_mut(*node) {
            Some(n) => std::mem::take(&mut n.children),
            None => return,
        };
        for &cid in &kids {
            if let Some(c) = st.nodes.get_mut(cid) {
                c.parent = Some(*new_parent);
            }
        }
        if let Some(np) = st.nodes.get_mut(*new_parent) {
            np.children.extend(kids);
        }
    }

    fn allow_declarative_shadow_roots(&self, _intended_parent: &usize) -> bool {
        false
    }
}

/// Token-sink wrapper that stops forwarding to `TreeBuilder` on the exact token where the sink
/// budget or cooperative deadline trips, and pauses tokenization on `TagToken` via
/// `TokenSinkResult::Script` (non-tag emitters in `html5ever` assert `Continue`).
struct BoundedTokenSink(TreeBuilder<usize, Sink>);

impl TokenSink for BoundedTokenSink {
    type Handle = usize;

    fn process_token(&self, token: Token, line_number: u64) -> TokenSinkResult<usize> {
        let is_tag = matches!(token, Token::TagToken(_));
        let stop = |is_tag| {
            if is_tag {
                TokenSinkResult::Script(SENTINEL_ELEM)
            } else {
                TokenSinkResult::Continue
            }
        };
        if self.0.sink.is_exceeded() || !check_budget() {
            self.0.sink.mark_exceeded();
            return stop(is_tag);
        }
        if let Token::TagToken(ref tag) = token
            && tag.attrs.len() > MAX_ATTRS_PER_TAG
        {
            self.0.sink.mark_exceeded();
            return stop(true);
        }
        let res = self.0.process_token(token, line_number);
        if self.0.sink.is_exceeded() {
            stop(is_tag)
        } else {
            res
        }
    }

    fn end(&self) {
        if !self.0.sink.is_exceeded() {
            self.0.end();
        }
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        if self.0.sink.is_exceeded() {
            return false;
        }
        self.0
            .adjusted_current_node_present_but_not_in_html_namespace()
    }
}

fn run_chunked(tokenizer: Tokenizer<BoundedTokenSink>, html: &str) -> Option<(Doc, Budget)> {
    if tokenizer.sink.0.sink.is_exceeded() || !check_budget_now() {
        return None;
    }
    let input = BufferQueue::default();
    let mut offset = 0usize;
    while offset < html.len() {
        let end =
            html.floor_char_boundary(offset.saturating_add(PARSE_CHUNK_BYTES).min(html.len()));
        input.push_back(StrTendril::from_slice(&html[offset..end]));
        loop {
            if tokenizer.sink.0.sink.is_exceeded() || !check_budget_now() {
                return None;
            }
            if matches!(tokenizer.feed(&input), TokenizerResult::Done) {
                break;
            }
        }
        if tokenizer.sink.0.sink.is_exceeded() || !check_budget_now() {
            return None;
        }
        offset = end;
    }
    tokenizer.end();
    tokenizer.sink.0.sink.finish()
}

fn parse_inner(html: &str, fragment: bool, track_errors: bool, budget: Budget) -> Option<Doc> {
    parse_inner_budget(html, fragment, track_errors, budget, 0).map(|(doc, _)| doc)
}

fn parse_inner_budget(
    html: &str,
    fragment: bool,
    track_errors: bool,
    budget: Budget,
    base_depth: usize,
) -> Option<(Doc, Budget)> {
    if base_depth > MAX_DEPTH || !check_budget_now() {
        return None;
    }
    let opts = ParseOpts {
        tokenizer: TokenizerOpts {
            exact_errors: track_errors,
            discard_bom: false,
            ..TokenizerOpts::default()
        },
        tree_builder: TreeBuilderOpts {
            exact_errors: track_errors,
            scripting_enabled: false,
            drop_doctype: false,
            ..TreeBuilderOpts::default()
        },
    };
    let sink = Sink(RefCell::new(SinkState::new(
        budget,
        base_depth,
        track_errors,
    )));
    let (mut doc, next_budget) = if fragment {
        // Matches `parse5` `Parser.getFragmentParser(null)` (HTML `<template>` context, no scripting).
        let ctx = QualName::new(None, ns!(html), LocalName::from("template"));
        let context_elem = h5_create_element(&sink, ctx, Vec::new());
        if sink.is_exceeded() {
            return None;
        }
        let tb = TreeBuilder::new_for_fragment(sink, context_elem, None, opts.tree_builder);
        if tb.sink.is_exceeded() {
            return None;
        }
        let tok_opts = TokenizerOpts {
            initial_state: Some(tb.tokenizer_state_for_context_elem(false)),
            ..opts.tokenizer
        };
        let tokenizer = Tokenizer::new(BoundedTokenSink(tb), tok_opts);
        let (mut doc, mut nb) = run_chunked(tokenizer, html)?;
        // Subtract the synthetic context element and its template-contents document wrapper from budget.
        nb.nodes = nb.nodes.saturating_sub(1);
        // `html5ever::parse_fragment` places a synthetic `<html>` element under the root document; unwrap it.
        if let Some(&first) = doc.nodes.get(doc.root).and_then(|r| r.children.first())
            && let Some(Node {
                kind:
                    NodeKind::Element {
                        name, ns: Ns::Html, ..
                    },
                children,
                ..
            }) = doc.nodes.get(first)
            && name == "html"
        {
            let kids = children.clone();
            for &cid in &kids {
                if let Some(c) = doc.nodes.get_mut(cid) {
                    c.parent = Some(doc.root);
                }
            }
            if let Some(r) = doc.nodes.get_mut(doc.root) {
                r.children = kids;
            }
        }
        (doc, nb)
    } else {
        let tb = TreeBuilder::new(sink, opts.tree_builder);
        let tokenizer = Tokenizer::new(BoundedTokenSink(tb), opts.tokenizer);
        run_chunked(tokenizer, html)?
    };
    // Verify iterative final depth (reparenting / foster parenting can move subtrees deeper).
    let mut stack = vec![(doc.root, base_depth)];
    let mut visited = 0usize;
    while let Some((id, depth)) = stack.pop() {
        visited += 1;
        if depth > MAX_DEPTH || visited > MAX_ARENA || !check_budget() {
            return None;
        }
        if let Some(node) = doc.nodes.get(id) {
            if let NodeKind::Element {
                template_contents: Some(tc),
                ..
            } = &node.kind
            {
                // Keep `tc` at the `<template>` element's depth so each nested `<template>` counts
                // once (matching `parse5`'s open-element cap without double-counting the wrapper).
                stack.push((*tc, depth));
            }
            for &cid in &node.children {
                stack.push((cid, depth + 1));
            }
        }
    }
    doc.parse_errors.retain(|e| !e.is_empty());
    Some((doc, next_budget))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_document_and_tracks_missing_doctype() {
        let doc = parse_document("<p id=\"x\">Hello &amp; world</p>", true).unwrap();
        assert!(doc.parse_errors.iter().all(|e| is_missing_doctype_error(e)));
        let root = doc.get(doc.root).unwrap();
        let html_id = root.children[0];
        let NodeKind::Element { name, ns, .. } = &doc.get(html_id).unwrap().kind else {
            panic!("expected html");
        };
        assert_eq!(name, "html");
        assert_eq!(*ns, Ns::Html);
        let with_dt = parse_document(
            "<!doctype html><html><head></head><body><p>ok</p></body></html>",
            true,
        )
        .unwrap();
        assert!(
            with_dt.parse_errors.is_empty(),
            "{:?}",
            with_dt.parse_errors
        );
    }

    #[test]
    fn distinguishes_broken_markup_from_missing_doctype() {
        let broken = parse_document("<!doctype html><p>hi</div>", true).unwrap();
        assert!(
            broken
                .parse_errors
                .iter()
                .any(|e| !is_missing_doctype_error(e)),
            "{:?}",
            broken.parse_errors
        );
    }

    #[test]
    fn parses_fragment_unwrapping_html() {
        let doc = parse_fragment("<p>One</p><noscript><span>Two</span></noscript>", false).unwrap();
        let kids = &doc.get(doc.root).unwrap().children;
        assert_eq!(kids.len(), 2);
        let NodeKind::Element { name, .. } = &doc.get(kids[1]).unwrap().kind else {
            panic!("expected noscript");
        };
        assert_eq!(name, "noscript");
        assert_eq!(doc.get(kids[1]).unwrap().children.len(), 1);
    }

    #[test]
    fn enforces_depth_and_node_budgets() {
        assert!(parse_document(&"<div>".repeat(400), false).is_none());
        assert!(parse_document(&"<span></span>".repeat(20_005), false).is_none());
        let mut many_attrs = String::from("<div ");
        for i in 0..260 {
            many_attrs.push_str(&format!("a{i}=\"1\" "));
        }
        many_attrs.push('>');
        assert!(parse_document(&many_attrs, false).is_none());
    }

    #[test]
    fn expands_conditional_comments_and_iframe_srcdoc() {
        let doc = parse_fragment_clients(
            "<!--[if mso]><a href=\"https://a.example\">MSO</a><![endif]--><iframe srcdoc=\"<b>Hi</b>\"></iframe>",
        )
        .unwrap();
        let kids = &doc.get(doc.root).unwrap().children;
        assert_eq!(kids.len(), 2);
        assert_eq!(doc.get(kids[0]).unwrap().children.len(), 1);
        let iframe_content = doc.get(kids[1]).unwrap().content.unwrap();
        assert_eq!(doc.get(iframe_content).unwrap().children.len(), 1);
    }

    #[test]
    fn enforces_depth_through_template_contents_and_expand_budget() {
        // 254 nested empty templates under <body> reach depth 256 (matching parse5's open-element
        // cap); 255 nested templates and 257 wrapping a comment are refused.
        let at_limit = format!(
            "<!doctype html><html><head></head><body>{}{}</body></html>",
            "<template>".repeat(254),
            "</template>".repeat(254)
        );
        assert!(parse_document(&at_limit, true).is_some());
        assert!(parse_document_clients(&at_limit).is_some());

        let over_by_one = format!(
            "<!doctype html><html><head></head><body>{}{}</body></html>",
            "<template>".repeat(255),
            "</template>".repeat(255)
        );
        assert!(parse_document(&over_by_one, true).is_none());
        assert!(parse_document_clients(&over_by_one).is_none());

        let deep_comment = format!(
            "<!doctype html><html><head></head><body>{}<!--<a href=\"javascript:alert(1)\">x</a>-->{}",
            "<template>".repeat(257),
            "</template>".repeat(257)
        );
        assert!(parse_document(&deep_comment, true).is_none());
        assert!(parse_document_clients(&deep_comment).is_none());

        // Valid nested template containing a safe comment still passes.
        let nested_ok = format!(
            "<!doctype html><html><head></head><body>{}<!--<a href=\"https://ok.example\">x</a>-->{}",
            "<template>".repeat(16),
            "</template>".repeat(16)
        );
        assert!(parse_document_clients(&nested_ok).is_some());

        // Nested raw-text fallbacks (~256 KiB) stop at MAX_EXPAND_BYTES instead of quadratic expansion.
        for tag in ["noembed", "iframe", "noframes"] {
            let open = format!("<{tag}>");
            let pad = "a".repeat(256 * 1024 - open.len() * 253);
            let nested = format!("{}{pad}</{tag}>", open.repeat(253));
            let started = std::time::Instant::now();
            assert!(parse_document_clients(&nested).is_none(), "{tag}");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "{tag} took {:?}",
                started.elapsed()
            );
        }
        // Large fallback with no `<` is not re-parsed and still succeeds.
        let plain_fallback = format!("<noembed>{}</noembed>", "a".repeat(300 * 1024));
        assert!(parse_document_clients(&plain_fallback).is_some());
        // Sub-parse count cap rejects thousands of tiny comment re-parses.
        let many_comments = "<!--<-->".repeat(MAX_EXPAND_PARSES + 10);
        assert!(parse_document_clients(&many_comments).is_none());
    }

    #[test]
    fn chunked_parse_stops_early_and_preserves_utf8_boundaries() {
        // Multi-byte UTF-8, CRLF, entities, and start tags crossing the 4 KiB chunk boundary.
        let pad = "a".repeat(PARSE_CHUNK_BYTES - 2);
        let boundary_html = format!("<p>{pad}🎉\r\n&amp;</p><span id=\"k\">ok</span>");
        let doc = parse_document(&boundary_html, false).expect("valid chunk boundary parse");
        let has_emoji = doc
            .nodes
            .iter()
            .any(|n| matches!(&n.kind, NodeKind::Text(t) if t.contains("🎉") && t.contains('&')));
        assert!(has_emoji);

        let crlf_pad = "b".repeat(PARSE_CHUNK_BYTES - 1);
        let crlf_html = format!("<p>{crlf_pad}\r\nz</p>");
        let crlf_doc = parse_document(&crlf_html, false).expect("valid crlf boundary parse");
        assert!(
            crlf_doc
                .nodes
                .iter()
                .any(|n| matches!(&n.kind, NodeKind::Text(t) if t.ends_with("\nz")))
        );

        // 256 KiB malformed HTML across diverse insertion modes stops cleanly without panicking.
        let patterns = [
            "<b><a><i>",
            "<div><p><span>",
            "<table><tr><td>",
            "<template><div>",
            "<select><option>",
            "<svg><g>",
            "<math><mi>",
            "<b></b>",
        ];
        for pat in patterns {
            let payload = pat.repeat((256 * 1024) / pat.len());
            assert!(parse_document(&payload, false).is_none(), "{pat}");
            assert!(parse_document(&payload, true).is_none(), "{pat}");
            assert!(parse_fragment(&payload, false).is_none(), "{pat}");
            assert!(parse_fragment_clients(&payload).is_none(), "{pat}");
        }

        let deep_fmt = format!("{}{}", "<b><a>".repeat(20_000), "</b></a>".repeat(20_000));
        assert!(parse_document(&deep_fmt, false).is_none());

        // Cumulative text byte cap refuses > MAX_TEXT_BYTES.
        let huge_text = format!("<p>{}</p>", "x".repeat(MAX_TEXT_BYTES + 16));
        assert!(parse_document(&huge_text, false).is_none());
    }

    #[test]
    fn root_attribute_table_shapes_never_panic() {
        let shapes = [
            "<table><html a=1>",
            "<html a=1><table><html b=2>",
            "<html a=1><table><html a=override b=2>",
            "<table><body a=1>",
            "<body a=1><table><body b=2>",
            "<table><thead><html a=1>",
            "<table><tbody><html a=1>",
            "<table><tfoot><html a=1>",
            "<table><caption><html a=1>",
            "<table><colgroup><html a=1>",
            "<table><colgroup><col><html a=1>",
            "<table><tr><td><html a=1>",
            "<table><tr><th><body a=1>",
            "<table><select><html a=1>",
            "<table>x<html a=1>",
            "<table>x<body a=1>",
            "<table><html a=1><html a=2 b=3>",
            "<template><table><html a=1>",
            "<template><table><body a=1>",
            "<frameset><html a=1>",
            "<svg><table><html a=1>",
            "<math><table><html a=1>",
            "<table><tr></tr></table>",
            "<table><tr><td><html a=1><b><a></b></a>",
        ];

        // Under budget: none panic; duplicate/missing root attrs follow add_attrs_if_missing.
        for shape in shapes {
            drop(parse_document(shape, false));
            drop(parse_document(shape, true));
            drop(parse_fragment(shape, false));
            drop(parse_fragment(shape, true));
            drop(parse_document_clients(shape));
            drop(parse_fragment_clients(shape));
        }

        let merged = parse_document("<html a=1><table><html a=override b=2>", false).unwrap();
        let html_attrs = merged
            .nodes
            .iter()
            .find_map(|n| match &n.kind {
                NodeKind::Element { name, attrs, .. } if name == "html" => Some(attrs.as_slice()),
                _ => None,
            })
            .expect("html element");
        assert!(html_attrs.iter().any(|a| a.name == "a" && a.value == "1"));
        assert!(!html_attrs.iter().any(|a| a.value == "override"));
        assert!(html_attrs.iter().any(|a| a.name == "b" && a.value == "2"));

        // Crossing MAX_NODES and MAX_DEPTH right inside each shape never panics.
        for k in 0..=6 {
            let depth_prefix = "<div>".repeat(MAX_DEPTH - k);
            for shape in shapes {
                let near_depth = format!("{depth_prefix}{shape}");
                drop(parse_document(&near_depth, false));
                drop(parse_fragment(&near_depth, false));
            }
        }
        for k in [0usize, 1, 2, 4, 6] {
            let node_prefix = "<i></i>".repeat(MAX_NODES - k);
            for shape in shapes {
                let near_nodes = format!("{node_prefix}{shape}");
                drop(parse_document(&near_nodes, false));
                drop(parse_fragment(&near_nodes, false));
            }
        }

        // Oversized attribute counts and bytes on foster-parented root tags return None.
        let mut many_root_attrs = String::from("<table><html ");
        for i in 0..=MAX_ATTRS_PER_TAG {
            many_root_attrs.push_str(&format!("a{i}=1 "));
        }
        many_root_attrs.push('>');
        assert!(parse_document(&many_root_attrs, false).is_none());

        let huge_root_attr = format!("<table><html a=\"{}\">", "x".repeat(MAX_ATTR_BYTES + 16));
        assert!(parse_document(&huge_root_attr, false).is_none());
    }

    #[test]
    fn cooperative_budget_aborts_and_restores_across_panic() {
        assert!(!budget_timed_out());
        let past = Instant::now().checked_sub(Duration::from_millis(1));
        with_budget(past, None, || {
            assert!(!check_budget());
            assert!(budget_timed_out());
            assert!(parse_document("<p>hello</p>", false).is_none());
        });
        assert!(!budget_timed_out());

        let cancel = Arc::new(AtomicBool::new(true));
        with_budget(None, Some(Arc::clone(&cancel)), || {
            assert!(!check_budget_now());
            assert!(budget_timed_out());
            assert!(parse_document_clients("<p>hello</p>").is_none());
            // `with_default_budget` preserves an active enclosing budget instead of widening it.
            with_default_budget(Duration::from_secs(60), || {
                assert!(!check_budget_now());
                assert!(budget_timed_out());
            });
        });
        assert!(!budget_timed_out());

        // Nested `with_budget(None, None, ...)` never clears an outer deadline or cancel flag.
        let future = Instant::now().checked_add(Duration::from_secs(60));
        let outer_flag = Arc::new(AtomicBool::new(false));
        with_budget(past, Some(Arc::clone(&outer_flag)), || {
            with_budget(None, None, || {
                assert!(!check_budget_now());
                assert!(budget_timed_out());
            });
            assert!(budget_timed_out());
        });
        assert!(!budget_timed_out());

        with_budget(future, Some(Arc::clone(&outer_flag)), || {
            with_budget(None, None, || {
                assert!(check_budget_now());
                outer_flag.store(true, Ordering::Relaxed);
                assert!(!check_budget_now());
                assert!(budget_timed_out());
            });
            assert!(budget_timed_out());
        });
        assert!(!budget_timed_out());

        // Nested wider deadline / separate cancel flag still respects outer deadline and cancel,
        // and propagates `budget_timed_out()` back when the outer budget itself is tripped.
        let outer_flag2 = Arc::new(AtomicBool::new(false));
        with_budget(future, Some(Arc::clone(&outer_flag2)), || {
            with_budget(
                Instant::now().checked_add(Duration::from_secs(120)),
                Some(Arc::new(AtomicBool::new(false))),
                || {
                    outer_flag2.store(true, Ordering::Relaxed);
                    assert!(!check_budget_now());
                    assert!(budget_timed_out());
                },
            );
            assert!(budget_timed_out());
        });
        assert!(!budget_timed_out());

        with_budget(past, None, || {
            with_budget(future, None, || {
                assert!(!check_budget_now());
                assert!(budget_timed_out());
            });
            assert!(budget_timed_out());
        });
        assert!(!budget_timed_out());

        // Deterministic `MAX_NODES` overflow leaves `budget_timed_out()` false.
        let too_many_nodes = "<i></i>".repeat(MAX_NODES + 8);
        with_budget(future, None, || {
            assert!(parse_document(&too_many_nodes, false).is_none());
            assert!(!budget_timed_out());
        });
        assert!(!budget_timed_out());

        // Panic inside a tighter inner budget restores the still-valid enclosing state.
        let outer_cancel = Arc::new(AtomicBool::new(false));
        with_budget(None, Some(Arc::clone(&outer_cancel)), || {
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_budget(None, Some(Arc::new(AtomicBool::new(true))), || {
                    assert!(!check_budget_now());
                    assert!(budget_timed_out());
                    assert_eq!(1, 2);
                });
            }));
            assert!(panicked.is_err());
            assert!(!budget_timed_out());
            assert!(check_budget_now());
            assert!(parse_document("<p>ok</p>", false).is_some());
        });
        assert!(check_budget_now());
        assert!(!budget_timed_out());
    }
}
