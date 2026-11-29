use crate::{fetch::header_end, imap::seq_ranges, store::Entry};
use imap_codec::imap_types::{search::SearchKey as K, sequence::SequenceSet};
use mail_parser::{Message, MessageParser};
use std::{cell::OnceCell, collections::BTreeMap};
// Runs per message, so it walks the set's ranges instead of building merged runs.
pub fn contains(set: &SequenceSet, n: u32, last: u32) -> bool {
    seq_ranges(set, last).any(|(a, b)| (a..=b).contains(&n))
}
/// Whether `n` occurs in `h`, ignoring ASCII case (RFC 3501 6.4.4); an empty needle always does.
/// Lowers the haystack a window at a time into a stack buffer rather than copying the message.
fn contains_ci(h: &[u8], n: &[u8]) -> bool {
    const WINDOW: usize = 8192;
    const NEEDLE: usize = 1024; // bounded() caps SEARCH strings at this length
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    if n.len() > NEEDLE {
        return memchr::memmem::find(&h.to_ascii_lowercase(), &n.to_ascii_lowercase()).is_some();
    }
    let mut needle = [0; NEEDLE];
    let needle = &mut needle[..n.len()];
    needle.copy_from_slice(n);
    needle.make_ascii_lowercase();
    let finder = memchr::memmem::Finder::new(needle);
    // Consecutive windows overlap by n.len() - 1 bytes, so every occurrence fits whole in one.
    let step = WINDOW - (n.len() - 1);
    let mut buf = [0; WINDOW];
    let mut at = 0;
    loop {
        let w = &h[at..h.len().min(at + WINDOW)];
        let b = &mut buf[..w.len()];
        b.copy_from_slice(w);
        b.make_ascii_lowercase();
        if finder.find(b).is_some() {
            return true;
        }
        if at + WINDOW >= h.len() {
            return false;
        }
        at += step;
    }
}
/// One message under test: its header block is parsed at most once, on first use, however
/// many header keys the query has.
struct Probe<'a> {
    e: &'a Entry,
    seq: u32,
    last: u32,
    uidmax: u32,
    headers: OnceCell<Option<Message<'a>>>,
}
impl<'a> Probe<'a> {
    fn new(e: &'a Entry, seq: u32, last: u32, uidmax: u32) -> Self {
        Probe {
            e,
            seq,
            last,
            uidmax,
            headers: OnceCell::new(),
        }
    }
    fn headers(&self) -> Option<&Message<'a>> {
        self.headers
            .get_or_init(|| MessageParser::default().parse_headers(&*self.e.raw))
            .as_ref()
    }
    /// Whether a header named `name` has a trimmed raw value containing `n`.
    fn hdr(m: &Message<'_>, name: &[u8], n: &[u8]) -> bool {
        m.headers_raw().any(|(k, v)| {
            k.as_bytes().eq_ignore_ascii_case(name) && contains_ci(v.trim().as_bytes(), n)
        })
    }
    fn sent(&self) -> Option<chrono::NaiveDate> {
        self.headers()
            .and_then(|m| m.date().copied())
            .and_then(|d| {
                chrono::NaiveDate::from_ymd_opt(d.year as i32, d.month.into(), d.day.into())
            })
    }
    fn matches(&self, k: &K<'_>) -> bool {
        let e = self.e;
        let has = |s: &str| e.flags.iter().any(|f| f.eq_ignore_ascii_case(s));
        let date = e.date.date_naive();
        match k {
            K::And(v) => v.as_ref().iter().all(|k| self.matches(k)),
            K::Or(a, b) => self.matches(a) || self.matches(b),
            K::Not(a) => !self.matches(a),
            K::SequenceSet(s) => contains(s, self.seq, self.last),
            K::Uid(s) => contains(s, e.uid, self.uidmax),
            K::All | K::Old => true,
            K::New | K::Recent => false,
            K::Seen => has("\\Seen"),
            K::Unseen => !has("\\Seen"),
            K::Deleted => has("\\Deleted"),
            K::Undeleted => !has("\\Deleted"),
            K::Flagged => has("\\Flagged"),
            K::Unflagged => !has("\\Flagged"),
            K::Answered => has("\\Answered"),
            K::Unanswered => !has("\\Answered"),
            K::Draft => has("\\Draft"),
            K::Undraft => !has("\\Draft"),
            K::Keyword(a) => has(a.inner()),
            K::Unkeyword(a) => !has(a.inner()),
            K::Before(d) => date < *d.as_ref(),
            K::On(d) => date == *d.as_ref(),
            K::Since(d) => date >= *d.as_ref(),
            K::SentBefore(d) => self.sent().is_some_and(|s| s < *d.as_ref()),
            K::SentOn(d) => self.sent() == Some(*d.as_ref()),
            K::SentSince(d) => self.sent().is_some_and(|s| s >= *d.as_ref()),
            K::Larger(s) => e.size > *s as usize,
            K::Smaller(s) => e.size < *s as usize,
            K::Body(n) => contains_ci(&e.raw[header_end(&e.raw)..], n.as_ref()),
            K::Text(n) => contains_ci(&e.raw, n.as_ref()),
            K::Header(k, n) => self
                .headers()
                .is_some_and(|m| Self::hdr(m, k.as_ref(), n.as_ref())),
            K::From(n) | K::To(n) | K::Cc(n) | K::Bcc(n) => {
                let Some(m) = self.headers() else {
                    return false;
                };
                let (name, a) = match k {
                    K::From(_) => ("From", m.from()),
                    K::To(_) => ("To", m.to()),
                    K::Cc(_) => ("Cc", m.cc()),
                    _ => ("Bcc", m.bcc()),
                };
                Self::hdr(m, name.as_bytes(), n.as_ref())
                    || a.is_some_and(|a| {
                        a.iter()
                            .filter_map(|a| a.address.as_deref())
                            .any(|s| contains_ci(s.as_bytes(), n.as_ref()))
                    })
            }
            K::Subject(n) => self
                .headers()
                .is_some_and(|m| Self::hdr(m, b"Subject", n.as_ref())),
            // One MODSEQ per message: a flag's entry name and type narrow nothing (RFC 7162 3.1.5).
            K::ModSequence { modseq, .. } => e.modseq >= *modseq,
        }
    }
    fn planned(&self, k: &K<'_>, hits: &BTreeMap<(Field, &str), Vec<u32>>) -> bool {
        if let Some(term) = indexed(k) {
            return hits
                .get(&term)
                .is_some_and(|uids| uids.binary_search(&self.e.uid).is_ok());
        }
        match k {
            K::And(v) => v.as_ref().iter().all(|k| self.planned(k, hits)),
            K::Or(a, b) => self.planned(a, hits) || self.planned(b, hits),
            K::Not(q) => !self.planned(q, hits),
            _ => self.matches(k),
        }
    }
}
pub fn matches(k: &K<'_>, e: &Entry, seq: u32, last: u32, uidmax: u32) -> bool {
    Probe::new(e, seq, last, uidmax).matches(k)
}
/// Whether a message matches every key (SEARCH's implicit AND), parsing its headers once.
pub fn matches_all(keys: &[K<'_>], e: &Entry, seq: u32, last: u32, uidmax: u32) -> bool {
    let p = Probe::new(e, seq, last, uidmax);
    keys.iter().all(|k| p.matches(k))
}
/// Whether a MODSEQ criterion appears anywhere in the key.
pub fn has_modseq(k: &K<'_>) -> bool {
    match k {
        K::ModSequence { .. } => true,
        K::Not(q) => has_modseq(q),
        K::Or(a, b) => has_modseq(a) || has_modseq(b),
        K::And(v) => v.as_ref().iter().any(has_modseq),
        _ => false,
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Clone, Copy, Default)]
pub enum Need {
    #[default]
    Meta,
    Header,
    Body,
}
pub fn need(k: &K<'_>) -> Need {
    match k {
        K::Body(_) | K::Text(_) => Need::Body,
        K::From(_)
        | K::To(_)
        | K::Cc(_)
        | K::Bcc(_)
        | K::Header(..)
        | K::Subject(_)
        | K::SentBefore(_)
        | K::SentOn(_)
        | K::SentSince(_) => Need::Header,
        K::Or(a, b) => need(a).max(need(b)),
        K::Not(k) => need(k),
        K::And(v) => v.as_ref().iter().map(need).max().unwrap_or_default(),
        _ => Need::Meta,
    }
}

pub fn bounded(k: &K<'_>) -> bool {
    match k {
        K::Body(q) | K::Text(q) | K::From(q) | K::To(q) | K::Cc(q) | K::Bcc(q) | K::Subject(q) => {
            q.as_ref().len() <= 1024
        }
        K::Header(key, q) => key.as_ref().len() <= 256 && q.as_ref().len() <= 1024,
        K::Not(q) => bounded(q),
        K::Or(a, b) => bounded(a) && bounded(b),
        K::And(v) => v.as_ref().iter().all(bounded),
        _ => true,
    }
}

/// Upper bound on repeated scans of a candidate message, independent of short-circuiting.
pub fn scan_count(k: &K<'_>) -> usize {
    match k {
        K::Not(q) => scan_count(q),
        K::Or(a, b) => scan_count(a).saturating_add(scan_count(b)),
        K::And(v) => v
            .as_ref()
            .iter()
            .map(scan_count)
            .fold(0, usize::saturating_add),
        K::From(_) | K::To(_) | K::Cc(_) | K::Bcc(_) => 3,
        _ => usize::from(need(k) != Need::Meta),
    }
}

/// A header field a store can index (MailStore::indexed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    Subject,
    From,
    To,
    Cc,
}
impl Field {
    pub fn name(self) -> &'static str {
        match self {
            Field::Subject => "subject",
            Field::From => "from",
            Field::To => "to",
            Field::Cc => "cc",
        }
    }
}
/// The indexed field and term of a key, if it has one.
pub fn indexed<'a>(k: &'a K<'_>) -> Option<(Field, &'a str)> {
    let (field, q) = match k {
        K::Subject(q) => (Field::Subject, q),
        K::From(q) => (Field::From, q),
        K::To(q) => (Field::To, q),
        K::Cc(q) => (Field::Cc, q),
        _ => return None,
    };
    str::from_utf8(q.as_ref())
        .ok()
        .filter(|t| !t.is_empty())
        .map(|t| (field, t))
}
/// Lift SUBJECT, FROM, TO and CC predicates to the store even when nested under Boolean operators.
/// Date/flag/UID predicates already have an authoritative local snapshot.
pub fn index_plan<'a>(
    k: &'a K<'_>,
    terms: &mut std::collections::BTreeSet<(Field, &'a str)>,
) -> bool {
    if let Some(term) = indexed(k) {
        terms.insert(term);
        return terms.len() <= 8;
    }
    match k {
        K::And(v) => v.as_ref().iter().all(|k| index_plan(k, terms)),
        K::Or(a, b) => index_plan(a, terms) && index_plan(b, terms),
        K::Not(q) => index_plan(q, terms),
        _ => need(k) == Need::Meta,
    }
}
/// Whether a message matches every key, with SUBJECT/FROM/TO/CC answered by the store's index hits.
pub fn planned_all(
    keys: &[K<'_>],
    e: &Entry,
    seq: u32,
    last: u32,
    max: u32,
    hits: &BTreeMap<(Field, &str), Vec<u32>>,
) -> bool {
    let p = Probe::new(e, seq, last, max);
    keys.iter().all(|k| p.planned(k, hits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use imap_codec::imap_types::core::AString;
    use proptest::prelude::*;

    fn entry(raw: &[u8]) -> Entry {
        Entry {
            size: raw.len(),
            uid: 1,
            id: 0,
            raw: raw.into(),
            date: chrono::DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z").unwrap(),
            flags: Default::default(),
            modseq: 1,
        }
    }
    fn s(v: &str) -> AString<'static> {
        AString::try_from(v.to_owned()).unwrap()
    }
    fn hit(k: K<'_>, raw: &[u8]) -> bool {
        matches(&k, &entry(raw), 1, 1, 1)
    }
    /// The matcher this module used before windowed lowering: lower both sides whole.
    fn reference(h: &[u8], n: &[u8]) -> bool {
        n.is_empty()
            || memchr::memmem::find(&h.to_ascii_lowercase(), &n.to_ascii_lowercase()).is_some()
    }

    const MAIL: &[u8] = b"From: Ada Lovelace <Ada@Example.COM>\r\nTo: bob@b.test, \"Carol\" <carol@c.test>\r\nCc: dave@d.test\r\nSubject: Quarterly REPORT\r\nX-Tag:   Spaced Value  \r\nDate: Fri, 2 Jan 2026 03:04:05 +0000\r\n\r\nHello WORLD, caf\xc3\xa9 body\r\n";

    #[test]
    fn body_and_text_ignore_ascii_case_only() {
        assert!(hit(K::Body(s("hello world")), MAIL));
        assert!(
            hit(K::Body(s("CAF\u{e9}")), MAIL),
            "ASCII folds, the UTF-8 bytes match exactly"
        );
        assert!(
            !hit(K::Body(s("CAF\u{c9}")), MAIL),
            "non-ASCII letters do not fold"
        );
        assert!(
            !hit(K::Body(s("quarterly")), MAIL),
            "BODY skips the header block"
        );
        assert!(hit(K::Text(s("quarterly report")), MAIL));
        assert!(hit(K::Text(s("ld, CA")), MAIL));
        assert!(!hit(K::Text(s("absent")), MAIL));
    }

    #[test]
    fn header_and_address_keys_match_raw_values_and_addresses() {
        assert!(hit(K::Subject(s("quarterly report")), MAIL));
        assert!(!hit(K::Subject(s("ada")), MAIL));
        assert!(
            hit(K::Header(s("x-tag"), s("spaced value")), MAIL),
            "names and values fold"
        );
        assert!(
            !hit(K::Header(s("X-Tag"), s("value  ")), MAIL),
            "values are trimmed first"
        );
        assert!(hit(K::From(s("ada@example.com")), MAIL));
        assert!(
            hit(K::From(s("LOVELACE")), MAIL),
            "the raw header covers display names"
        );
        assert!(hit(K::To(s("CAROL@c")), MAIL));
        assert!(hit(K::Cc(s("dave")), MAIL));
        assert!(!hit(K::Bcc(s("dave")), MAIL));
        assert!(!hit(K::From(s("bob")), MAIL));
    }

    #[test]
    fn empty_needles_match_whenever_the_field_exists() {
        assert!(hit(K::Text(s("")), b""));
        assert!(hit(K::Body(s("")), MAIL));
        assert!(hit(K::Subject(s("")), MAIL));
        assert!(hit(K::Header(s("x-tag"), s("")), MAIL));
        assert!(!hit(K::Header(s("X-Missing"), s("")), MAIL));
        assert!(!hit(K::Bcc(s("")), MAIL));
        assert!(hit(K::Cc(s("")), MAIL));
    }

    #[test]
    fn malformed_headers_never_panic_and_still_match_what_parses() {
        for raw in [
            &b""[..],
            b"\r\n\r\n",
            b"no colon here\r\n\r\nbody",
            b"From:\r\nSubject\r\n\r\n",
            b"From: <<<@@>>>\r\nTo: ,,,\r\n\r\n",
            b"Subject: \xff\xfe broken\r\n",
            b"From: a@b.test",
        ] {
            for k in [
                K::From(s("a@b")),
                K::To(s("x")),
                K::Subject(s("broken")),
                K::Header(s("From"), s("")),
                K::SentOn(
                    chrono::NaiveDate::from_ymd_opt(2026, 1, 2)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                ),
                K::Text(s("\u{ff}")),
            ] {
                let _ = hit(k, raw);
            }
        }
        assert!(hit(K::From(s("A@B.TEST")), b"From: a@b.test"));
        assert!(hit(K::Text(s("<<<@@")), b"From: <<<@@>>>\r\n\r\n"));
    }

    #[test]
    fn matches_all_agrees_with_each_key() {
        let e = entry(MAIL);
        let keys = [
            K::From(s("ada")),
            K::Subject(s("report")),
            K::Cc(s("dave")),
            K::Text(s("world")),
        ];
        assert!(matches_all(&keys, &e, 1, 1, 1));
        assert!(keys.iter().all(|k| matches(k, &e, 1, 1, 1)));
        let keys = [K::From(s("ada")), K::Subject(s("nope"))];
        assert!(!matches_all(&keys, &e, 1, 1, 1));
    }

    #[test]
    fn matches_across_window_boundaries() {
        let mut h = vec![b'x'; 8192 * 3];
        for at in [0, 8191 - 3, 8192 - 1023, 8192, 8192 * 2 - 7, 8192 * 3 - 5] {
            let mut h = h.clone();
            h[at..at + 5].copy_from_slice(b"NeEdL");
            assert!(contains_ci(&h, b"needl"), "at {at}");
        }
        let long: Vec<u8> = (0..1024).map(|i| b'a' + (i % 26) as u8).collect();
        h[8192 - 1000..8192 - 1000 + 1024].copy_from_slice(&long.to_ascii_uppercase());
        assert!(contains_ci(&h, &long));
        assert!(contains_ci(&long, &long));
        assert!(!contains_ci(&long[1..], &long));
        let huge = vec![b'Q'; 2000];
        assert!(
            contains_ci(&[&h[..], &huge].concat(), &vec![b'q'; 2000]),
            "needles past the cap still work"
        );
    }

    proptest! {
        #[test]
        fn windowed_matcher_agrees_with_whole_copy_lowering(
            h in proptest::collection::vec(prop::sample::select(b"aAbB\xc3\xa9-".to_vec()), 0..20000),
            n in proptest::collection::vec(prop::sample::select(b"aAbB\xc3\xa9-".to_vec()), 0..12),
            plant in any::<Option<prop::sample::Index>>(),
        ) {
            let mut h = h;
            if let Some(at) = plant && h.len() >= n.len() {
                let at = at.index(h.len() - n.len() + 1);
                h[at..at + n.len()].copy_from_slice(&n.to_ascii_uppercase());
            }
            prop_assert_eq!(contains_ci(&h, &n), reference(&h, &n));
        }
    }
}
