//! Bounded WHATWG HTML5 parser built on `html5ever`, mirroring `api/src/sending/bounded-html.ts`
//! (`scriptingEnabled: false`, `drop_doctype: false`, `nodes <= 20_000`, `attrs_per_tag <= 256`,
//! `attribute_bytes <= 512 KiB`, `depth <= 256`).
//!
//! Produces a flat `Send + Sync` arena (`Vec<Node>`) with `usize` handles so parsing finishes
//! synchronously before any `.await`.

use std::borrow::Cow;
use std::cell::RefCell;

use html5ever::interface::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::interface::{Attribute, ElemName, QualName};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tokenizer::TokenizerOpts;
use html5ever::tree_builder::TreeBuilderOpts;
use html5ever::{
    LocalName, Namespace, ParseOpts, ns, parse_document as h5_parse_document,
    parse_fragment as h5_parse_fragment,
};

/// Maximum element + comment nodes across one parse (`bounded-html.ts:52`).
pub(crate) const MAX_NODES: usize = 20_000;
/// Maximum attributes on a single start tag (`bounded-html.ts:15`).
pub(crate) const MAX_ATTRS_PER_TAG: usize = 256;
/// Maximum cumulative attribute name + value UTF-8 bytes (`bounded-html.ts:62`).
pub(crate) const MAX_ATTR_BYTES: usize = 512 * 1024;
/// Maximum tree depth (`bounded-html.ts:56`).
pub(crate) const MAX_DEPTH: usize = 256;
/// Hard arena cap (including text/fragment nodes) to guard against pathological fragmentation.
const MAX_ARENA: usize = 200_000;
/// Cumulative UTF-8 byte cap across all recursive client-mode sub-parses (comments, fallbacks,
/// and `srcdoc`), preventing quadratic re-parsing of nested raw-text fallback elements.
const MAX_EXPAND_BYTES: usize = 1024 * 1024;
/// Maximum number of client-mode fragment sub-parses across one expansion.
const MAX_EXPAND_PARSES: usize = 2_048;
/// Cap on recorded parse error strings per document.
const MAX_PARSE_ERRORS: usize = 64;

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
        if depth > MAX_DEPTH {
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

#[derive(Clone, Copy, Default)]
struct Budget {
    nodes: usize,
    attr_bytes: usize,
}

fn count_budget(doc: &Doc) -> Budget {
    let mut b = Budget::default();
    for n in &doc.nodes {
        match &n.kind {
            NodeKind::Element { attrs, .. } => {
                b.nodes += 1;
                for a in attrs {
                    b.attr_bytes += a.name.len() + a.value.len();
                }
            }
            NodeKind::Comment(_) => {
                b.nodes += 1;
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
    budget: Budget,
    base_depth: usize,
    exceeded: bool,
    track_errors: bool,
    parse_errors: Vec<Cow<'static, str>>,
}

const DOC_HANDLE: usize = 0;
const SENTINEL_ELEM: usize = 1;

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
        if self.budget.nodes > MAX_NODES || self.nodes.len() + 2 >= MAX_ARENA {
            self.exceeded = true;
            return false;
        }
        true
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
            return SENTINEL_ELEM;
        }
        if attrs.len() > MAX_ATTRS_PER_TAG {
            st.exceeded = true;
            return SENTINEL_ELEM;
        }
        let mut out_attrs = Vec::with_capacity(attrs.len());
        for a in attrs {
            let aname = (*a.name.local).to_owned();
            let aval = a.value.as_ref().to_owned();
            st.budget.attr_bytes = st
                .budget
                .attr_bytes
                .saturating_add(aname.len() + aval.len());
            if st.budget.attr_bytes > MAX_ATTR_BYTES {
                st.exceeded = true;
                return SENTINEL_ELEM;
            }
            out_attrs.push(Attr {
                name: aname,
                value: aval,
                has_ns: a.name.ns != ns!(),
                has_prefix: a.name.prefix.is_some(),
            });
        }
        let template_contents = if flags.template {
            let Some(frag) = st.push_node(Node::new(NodeKind::Document), None) else {
                return SENTINEL_ELEM;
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
        st.push_node(Node::new(kind), Some(owned))
            .unwrap_or(SENTINEL_ELEM)
    }

    fn create_comment(&self, text: StrTendril) -> usize {
        let mut st = self.0.borrow_mut();
        if !st.tick_node() {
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
        if st.exceeded || *parent == SENTINEL_ELEM {
            return;
        }
        match child {
            NodeOrText::AppendNode(id) => {
                if id == SENTINEL_ELEM || id == *parent {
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
        let has_parent = self
            .0
            .borrow()
            .nodes
            .get(*element)
            .and_then(|n| n.parent)
            .is_some();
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
        if st.exceeded || *sibling == SENTINEL_ELEM {
            return;
        }
        let Some(parent) = st.nodes.get(*sibling).and_then(|n| n.parent) else {
            return;
        };
        if let NodeOrText::AppendNode(id) = new_node {
            if id == SENTINEL_ELEM || id == *sibling || id == parent {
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
        if st.exceeded || *target == SENTINEL_ELEM {
            return;
        }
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
                if existing.len() >= MAX_ATTRS_PER_TAG {
                    over = true;
                    break;
                }
                added_bytes = added_bytes.saturating_add(aname.len() + a.value.len());
                existing.push(Attr {
                    name: aname.to_owned(),
                    value: a.value.as_ref().to_owned(),
                    has_ns: a.name.ns != ns!(),
                    has_prefix: a.name.prefix.is_some(),
                });
            }
        }
        st.budget.attr_bytes = st.budget.attr_bytes.saturating_add(added_bytes);
        if over || st.budget.attr_bytes > MAX_ATTR_BYTES {
            st.exceeded = true;
        }
    }

    fn remove_from_parent(&self, target: &usize) {
        let mut st = self.0.borrow_mut();
        if st.exceeded || *target == SENTINEL_ELEM {
            return;
        }
        st.detach(*target);
    }

    fn reparent_children(&self, node: &usize, new_parent: &usize) {
        let mut st = self.0.borrow_mut();
        if st.exceeded
            || *node == SENTINEL_ELEM
            || *new_parent == SENTINEL_ELEM
            || node == new_parent
        {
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
    if base_depth > MAX_DEPTH {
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
        let (mut doc, mut nb) = h5_parse_fragment(sink, opts, ctx, Vec::new(), false).one(html)?;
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
        h5_parse_document(sink, opts).one(html)?
    };
    // Verify iterative final depth (reparenting / foster parenting can move subtrees deeper).
    let mut stack = vec![(doc.root, base_depth)];
    let mut visited = 0usize;
    while let Some((id, depth)) = stack.pop() {
        visited += 1;
        if depth > MAX_DEPTH || visited > MAX_ARENA {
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
}
