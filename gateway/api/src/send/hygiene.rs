//! The recipient warnings of a send's receipt (api/src/audience/hygiene/lists.ts recipientWarnings and classifyAddress),
//! as a TypeScript process answers them before it has loaded the hygiene lists: the typo and role rules and the
//! built-in floor of disposable domains. A process that has loaded the lists also flags other disposable domains.

/// lists.ts FLOOR: the disposable domains a process knows without its lists.
const FLOOR: [&str; 60] = [
    "mailinator.com",
    "guerrillamail.com",
    "guerrillamail.net",
    "guerrillamail.org",
    "guerrillamail.biz",
    "guerrillamailblock.com",
    "sharklasers.com",
    "grr.la",
    "pokemail.net",
    "spam4.me",
    "10minutemail.com",
    "10minutemail.net",
    "tempmail.com",
    "temp-mail.org",
    "temp-mail.io",
    "tempmail.net",
    "tempmail.dev",
    "tempmailo.com",
    "tempail.com",
    "tempr.email",
    "tmpmail.org",
    "tmpmail.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
    "trashmail.com",
    "trashmail.net",
    "trashmail.de",
    "getnada.com",
    "nada.email",
    "dispostable.com",
    "maildrop.cc",
    "throwawaymail.com",
    "fakeinbox.com",
    "mohmal.com",
    "emailondeck.com",
    "mintemail.com",
    "mytemp.email",
    "mailnesia.com",
    "moakt.com",
    "1secmail.com",
    "1secmail.org",
    "1secmail.net",
    "discard.email",
    "mailsac.com",
    "harakirimail.com",
    "emailfake.com",
    "generator.email",
    "minuteinbox.com",
    "mail.tm",
    "mail.gw",
    "dropmail.me",
    "fexpost.com",
    "fexbox.org",
    "fextemp.com",
    "mailto.plus",
    "merepost.com",
    "rover.info",
    "uberip.com",
    "maxxspace.com",
];

/// lists.ts PUBLIC_MAILBOXES: real providers, never a typo of another.
const PUBLIC_MAILBOXES: [&str; 75] = [
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "ymail.com",
    "rocketmail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "gmx.com",
    "gmx.net",
    "gmx.de",
    "web.de",
    "mail.com",
    "zoho.com",
    "zohomail.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "qq.com",
    "163.com",
    "126.com",
    "sina.com",
    "fastmail.com",
    "fastmail.fm",
    "hey.com",
    "tutanota.com",
    "tuta.io",
    "tuta.com",
    "tutamail.com",
    "duck.com",
    "hotmail.co.uk",
    "hotmail.fr",
    "hotmail.de",
    "hotmail.it",
    "hotmail.es",
    "outlook.fr",
    "outlook.de",
    "outlook.es",
    "outlook.it",
    "live.co.uk",
    "live.fr",
    "yahoo.co.uk",
    "yahoo.fr",
    "yahoo.de",
    "yahoo.es",
    "yahoo.it",
    "yahoo.co.jp",
    "yahoo.co.in",
    "yahoo.com.br",
    "yahoo.ca",
    "comcast.net",
    "verizon.net",
    "att.net",
    "sbcglobal.net",
    "cox.net",
    "orange.fr",
    "free.fr",
    "laposte.net",
    "t-online.de",
    "libero.it",
    "naver.com",
    "daum.net",
    "seznam.cz",
    "wp.pl",
    "o2.pl",
    "btinternet.com",
    "sky.com",
];

/// lists.ts TYPO_NAMES: providers whose name (before the first dot) is mistyped.
const TYPO_NAMES: [&str; 14] = [
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "icloud.com",
    "comcast.net",
    "protonmail.com",
    "sbcglobal.net",
    "btinternet.com",
    "rocketmail.com",
    "bellsouth.net",
    "hotmail.co.uk",
    "yahoo.co.uk",
];

/// lists.ts TYPO_SUFFIXES after TYPO_NAMES: providers whose suffix (after the first dot) is mistyped.
const MORE_TYPO_SUFFIXES: [&str; 19] = [
    "aol.com",
    "live.com",
    "msn.com",
    "ymail.com",
    "me.com",
    "mac.com",
    "att.net",
    "verizon.net",
    "cox.net",
    "charter.net",
    "earthlink.net",
    "juno.com",
    "qq.com",
    "163.com",
    "126.com",
    "mail.com",
    "gmx.com",
    "gmx.net",
    "live.co.uk",
];

/// lists.ts NOT_TYPOS: real domains one edit from a provider.
const NOT_TYPOS: [&str; 11] = [
    "mail.com",
    "email.com",
    "ymail.com",
    "gmx.com",
    "cloud.com",
    "wahoo.com",
    "hotmail.co.jp",
    "live.co.uk",
    "live.co.za",
    "yahoo.co.in",
    "yahoo.co.jp",
];

/// lists.ts ROLES: mailboxes nobody subscribes from.
const ROLES: [&str; 18] = [
    "abuse",
    "postmaster",
    "hostmaster",
    "mailer-daemon",
    "noc",
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "nobody",
    "devnull",
    "spam",
    "usenet",
    "uucp",
    "unsubscribe",
    "list-request",
];

/// What classifyAddress says of a valid address with no lists loaded: its risk and suggestion, or None.
pub(super) fn classify(email: &str) -> Option<(&'static str, Option<String>)> {
    let (local, domain) = email.rsplit_once('@')?;
    let domain = domain.to_ascii_lowercase();
    if let Some(fix) = typo_of(&domain) {
        return Some(("typo_domain", Some(format!("{local}@{fix}"))));
    }
    if FLOOR.contains(&domain.as_str()) {
        return Some(("disposable", None));
    }
    let mailbox = match local.split_once('+') {
        Some((before, _)) if !before.is_empty() => before,
        _ => local,
    };
    ROLES
        .contains(&mailbox.to_ascii_lowercase().as_str())
        .then_some(("role", None))
}

/// lists.ts typoOf without its table: the provider a lower-cased domain is one edit from. TypeScript fills a map with
/// every edit of each TYPO_NAMES name, then of each TYPO_SUFFIXES suffix, the first provider to claim a domain keeping
/// it, and then removes the real domains; the providers are tried here in that order, so the same one wins.
fn typo_of(domain: &str) -> Option<&'static str> {
    let real = PUBLIC_MAILBOXES
        .iter()
        .chain(&TYPO_NAMES)
        .chain(&MORE_TYPO_SUFFIXES)
        .chain(&NOT_TYPOS);
    if real.clone().any(|known| *known == domain) {
        return None;
    }
    let by_name = TYPO_NAMES.iter().find(|target| {
        target.split_once('.').is_some_and(|(name, suffix)| {
            domain
                .strip_suffix(suffix)
                .and_then(|rest| rest.strip_suffix('.'))
                .is_some_and(|variant| edited(name, variant))
        })
    });
    let by_suffix = || {
        TYPO_NAMES.iter().chain(&MORE_TYPO_SUFFIXES).find(|target| {
            target.split_once('.').is_some_and(|(name, suffix)| {
                domain
                    .strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix('.'))
                    .is_some_and(|variant| edited(suffix, variant))
            })
        })
    };
    by_name.or_else(by_suffix).copied()
}

/// Whether oneEdit(word) in lists.ts holds variant: one insertion or substitution of a character of EDIT, one
/// deletion, or one swap of neighbours, not the word itself, and shaped like a domain part.
fn edited(word: &str, variant: &str) -> bool {
    let tidy = variant
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && variant
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && variant
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && !variant.contains("..");
    tidy && one_edit(word.as_bytes(), variant.as_bytes())
}

/// One edit apart, as oneEdit makes them. Each kind of edit is decided at the first difference: if removing,
/// replacing or swapping there does not give the other, no edit elsewhere does.
fn one_edit(word: &[u8], variant: &[u8]) -> bool {
    let edit = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
    let same = word.iter().zip(variant).take_while(|(a, b)| a == b).count();
    let (Some(word), Some(variant)) = (word.get(same..), variant.get(same..)) else {
        return false;
    };
    match (word.split_first(), variant.split_first()) {
        // Inserted.
        (None, Some((&c, rest))) => edit(c) && rest.is_empty(),
        (Some(_), Some((&c, rest))) if variant.len() == word.len() + 1 => edit(c) && rest == word,
        // Deleted.
        (Some((_, rest)), None) => rest.is_empty(),
        (Some((_, rest)), Some(_)) if variant.len() + 1 == word.len() => rest == variant,
        // Replaced, or swapped with the next.
        (Some((&a, word_rest)), Some((&b, variant_rest))) if variant.len() == word.len() => {
            (edit(b) && word_rest == variant_rest)
                || match (word_rest.split_first(), variant_rest.split_first()) {
                    (Some((&a2, word_tail)), Some((&b2, variant_tail))) => {
                        a2 == b && b2 == a && word_tail == variant_tail
                    }
                    _ => false,
                }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typos_are_one_edit_from_a_provider_and_real_domains_are_not() {
        assert_eq!(typo_of("gmial.com"), Some("gmail.com"));
        assert_eq!(typo_of("gmail.con"), Some("gmail.com"));
        assert_eq!(typo_of("gmai.com"), Some("gmail.com"));
        assert_eq!(typo_of("gmaill.com"), Some("gmail.com"));
        assert_eq!(typo_of("hotmial.co.uk"), Some("hotmail.co.uk"));
        assert_eq!(typo_of("aol.cm"), Some("aol.com"));
        assert_eq!(typo_of("comcast.ner"), Some("comcast.net"));
        assert_eq!(typo_of("gmail.com"), None);
        assert_eq!(typo_of("ymail.com"), None);
        assert_eq!(typo_of("email.com"), None);
        assert_eq!(typo_of("example.net"), None);
        assert_eq!(typo_of("gmial.co"), None);
        // A suffix edit may not leave two dots, or a dot at either end.
        assert_eq!(typo_of("hotmail.c.uk"), Some("hotmail.co.uk"));
        assert_eq!(typo_of("hotmail.co..uk"), None);
    }

    #[test]
    fn roles_read_the_mailbox_before_a_plus_that_is_not_first() {
        assert_eq!(classify("abuse+ops@acme.com"), Some(("role", None)));
        assert_eq!(classify("NoReply@Acme.COM"), Some(("role", None)));
        assert_eq!(classify("+noreply@acme.com"), None);
        assert_eq!(classify("y@MAILINATOR.com"), Some(("disposable", None)));
        assert_eq!(classify("y@sub.mailinator.com"), None);
        assert_eq!(
            classify("X.Y@GMIAL.COM"),
            Some(("typo_domain", Some("X.Y@gmail.com".to_owned())))
        );
    }
}
