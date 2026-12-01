#![no_main]
//! Arbitrary bytes, cut at arbitrary places, through an MX session with a scripted shell. The input is a count, that many
//! control bytes (the size of each piece and every decision, repeated as needed), and then what the client sends.
use libfuzzer_sys::fuzz_target;
use mailgw_core::{
    mx::{BODY_STEP, DataDecision, Limits, Mx, Outcome, RcptDecision, Step},
    reason::Reason,
};

fn reply(bytes: &[u8]) {
    assert!(bytes.ends_with(b"\r\n"));
    let lines: Vec<_> = bytes[..bytes.len() - 2].split(|&b| b == b'\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let last = i + 1 == lines.len();
        let line = if last {
            line
        } else {
            line.strip_suffix(b"\r").unwrap()
        };
        assert!(line.len() > 4 && line.iter().all(|b| b.is_ascii_graphic() || *b == b' '));
        assert!(line[..3].iter().all(u8::is_ascii_digit));
        assert_eq!(line[..3], bytes[..3]);
        assert_eq!(line[3], if last { b' ' } else { b'-' });
    }
}

/// How long the first message in these DATA bytes is, with its end: to .CRLF at the very start, or to the first CRLF.CRLF.
fn end(raw: &[u8]) -> Option<usize> {
    if raw.starts_with(b".\r\n") {
        return Some(3);
    }
    raw.windows(5)
        .position(|w| w == b"\r\n.\r\n")
        .map(|n| n + 5)
}

fuzz_target!(|input: &[u8]| {
    let Some((&n, rest)) = input.split_first() else {
        return;
    };
    let Some((control, mut wire)) = rest.split_at_checked(usize::from(n % 32)) else {
        return;
    };
    let mut control = control.iter().copied().cycle();
    let mut choose = move || control.next().unwrap_or(0);
    let limits = Limits {
        max_size: u64::from(choose()) * 8,
        max_recipients: usize::from(choose() % 4) + 1,
        max_unclaimed: choose() % 4 + 1,
    };
    let mut mx = Mx::new("mx.test", limits, choose() & 1 == 1, choose() & 1 == 0);
    reply(&mx.greeting());
    let (mut body, mut size, mut going, mut failed) = (vec![], 0u64, false, false);
    // The bytes of the message being read, as fed; and, outside messages, lines fed against replies.
    let (mut raw, mut commands, mut replies) = (vec![], 0, 0);
    let mut steps = 4 * wire.len() + 4;
    while !wire.is_empty() {
        let cut = match choose() {
            0 => wire.len(),
            n => usize::from(n).min(wire.len()),
        };
        let (mut src, after) = wire.split_at(cut);
        wire = after;
        loop {
            steps = steps.checked_sub(1).expect("the session makes progress");
            let (before, of_message) = (src, going);
            assert!(body.is_empty());
            let asked = mx.next(&mut src, &mut body);
            let fed = &before[..before.len() - src.len()];
            if going {
                raw.extend_from_slice(fed);
                // Told at the end and only there, kept or not.
                let ended = matches!(asked, Step::EndOfData { .. } | Step::Reply(_));
                if ended {
                    assert_eq!(end(&raw), Some(raw.len()));
                } else if asked == Step::More && wire.is_empty() {
                    assert_eq!(end(&raw), None);
                }
            } else {
                let lines = fed.iter().filter(|&&b| b == b'\n').count();
                match &asked {
                    // These also empty the source, so what follows their line was never a command.
                    Step::Close(r) if lines == 0 => {
                        assert!(r.starts_with(b"500 "));
                        commands += 1;
                    }
                    Step::Close(_) | Step::StartTls(_) => {
                        assert!(src.is_empty() && lines > 0);
                        commands += 1;
                    }
                    _ => {
                        assert!(lines == 0 || fed.ends_with(b"\n"));
                        commands += lines;
                    }
                }
                assert!(mx.helo().is_ascii() && mx.helo().len() <= 255);
            }
            assert!(body.len() <= BODY_STEP && body.is_empty() != (asked == Step::Body));
            let step = match asked {
                Step::Rcpt(a) => {
                    assert!(!going && a.is_ascii() && a == a.to_ascii_lowercase());
                    assert!(
                        a.rsplit_once('@')
                            .is_some_and(|(l, h)| !l.is_empty() && !h.is_empty())
                    );
                    let before = mx.recipients().len();
                    let (d, more) = match choose() % 4 {
                        0 => (RcptDecision::Unclaimed(Reason::Unclaimed), 0),
                        1 => (RcptDecision::Temporary(Reason::LookupTimeout), 0),
                        _ => (RcptDecision::Accept, 1),
                    };
                    let step = mx.rcpt(d);
                    assert_eq!(mx.recipients().len(), before + more);
                    assert!(mx.recipients().len() <= limits.max_recipients);
                    step
                }
                Step::Data => {
                    assert!(!going && !mx.recipients().is_empty());
                    going = choose() % 4 != 0;
                    (size, failed) = (0, false);
                    raw.clear();
                    mx.data(if going {
                        DataDecision::Go
                    } else {
                        DataDecision::Busy(Reason::UploadIp)
                    })
                }
                Step::EndOfData { size: told } => {
                    assert!(going && !failed && told == size && size <= limits.max_size);
                    assert!(!mx.recipients().is_empty());
                    going = false;
                    let step = mx.finish(match choose() % 4 {
                        0 => Outcome::Accepted("mx-1".into()),
                        1 => Outcome::Temporary(Reason::CommitZero),
                        2 => Outcome::Refused(Reason::BuiltinSpam),
                        _ => Outcome::Virus,
                    });
                    assert!(mx.recipients().is_empty() && mx.mail_from().is_empty());
                    step
                }
                step => {
                    // Any other reply while a message is being read is the one that refuses it at its end.
                    if let Step::Reply(r) = &step
                        && going
                    {
                        assert!(r.starts_with(b"552 ") || (failed && r.starts_with(b"451 ")));
                        going = false;
                    }
                    step
                }
            };
            // Every reply says why, and a permanent refusal is one of the allowlist.
            if let Step::Reply(r) | Step::Close(r) | Step::StartTls(r) = &step {
                let answer = mx.answer().unwrap();
                assert_eq!(answer.code.to_string().as_bytes(), &r[..3]);
                assert!(answer.allowed(), "{answer:?}");
            }
            match step {
                Step::More => {
                    assert!(src.is_empty() && commands == replies);
                    break;
                }
                Step::Reply(r) => {
                    reply(&r);
                    if !of_message {
                        replies += 1;
                    }
                }
                Step::Close(r) => {
                    assert!(!going, "8 MiB of excess is out of reach");
                    assert_eq!(commands, replies + 1);
                    return reply(&r);
                }
                Step::StartTls(r) => {
                    reply(&r);
                    replies += 1;
                    assert_eq!(commands, replies);
                    assert!(!going);
                    mx.tls_established();
                    break;
                }
                Step::Body => {
                    assert!(going && !failed);
                    size += body.len() as u64;
                    assert!(size <= limits.max_size);
                    body.clear();
                    if choose() % 16 == 15 {
                        mx.fail_body(Reason::SpoolWrite);
                        failed = true;
                    }
                }
                Step::Rcpt(_) | Step::Data | Step::EndOfData { .. } => {
                    panic!("an answer asked another question")
                }
            }
        }
    }
});
