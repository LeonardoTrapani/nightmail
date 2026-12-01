//! What decides whether a message may be recorded: sender authentication and scanning, both at once.
use super::{
    api::{Verdict, Verdicts},
    auth::{self, Auth, Envelope},
    config::{Config, SlowScans},
    ready::Ready,
    scan::{Meta, Scan, Scanner, Unavailable, Virus},
    spool::Stored,
};
use anyhow::Result;
use mailgw_core::reason::Reason;
use std::{net::IpAddr, sync::Arc, time::Duration};
#[cfg(test)]
use tokio::time::timeout_at;
use tokio::time::{Instant, timeout};

/// All checks of one message together.
const BUDGET: Duration = Duration::from_secs(15);
/// What the budget grows by for each whole MiB of a message.
const PER_MIB: Duration = Duration::from_millis(500);
/// The most the checks of one message may take.
const MOST: Duration = Duration::from_secs(35);
/// How much of a message is worth another check slot.
const SLOT_BYTES: u64 = 10 << 20;

#[derive(Debug)]
pub enum Checked {
    Verdicts(Verdicts),
    /// The run took too long. These are recorded, but say nothing about whether the checks work.
    CutOff(Verdicts),
    /// An official signature matched: the one refusal for good that the server makes of content by itself.
    Virus(Verdict), // Rspamd also returned before the terminal ClamAV decision.
    /// The scanners aren't working, for this reason, which is not the same as slow: the sender keeps the message.
    Unavailable(Reason),
}

/// What a run found besides its verdicts, for the message's record.
#[derive(Debug, Default)]
pub struct Report {
    /// Why a verdict is no plain one: a half that was cut off, a scan that was skipped or didn't finish.
    pub causes: Vec<Reason>,
    pub rspamd_ms: Option<u64>,
    pub clamd_ms: Option<u64>,
    /// Authentication's parts, none for one that wasn't reached (`auth::Took`).
    pub spf_ms: Option<u64>,
    pub dkim_ms: Option<u64>,
    pub dmarc_ms: Option<u64>,
}

/// A whole message and how it came.
pub struct Mail<'a> {
    pub id: &'a str,
    pub stored: &'a Stored,
    /// The length of the gateway's own `Received:` field, which the object starts with.
    pub received: usize,
    /// How many From values the session took from the header: all of them, or none when the header can't be relied on.
    pub froms: usize,
    pub peer: IpAddr,
    pub helo: &'a str,
    /// Empty for the null sender.
    pub mail_from: &'a str,
    pub recipients: &'a [String],
    /// The receiving host.
    pub hostname: &'a str,
}
impl Mail<'_> {
    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            peer: self.peer,
            helo: self.helo,
            mail_from: self.mail_from,
            hostname: self.hostname,
        }
    }
    fn meta(&self) -> Meta<'_> {
        Meta {
            peer: Some(self.peer),
            helo: self.helo,
            mail_from: self.mail_from,
            recipients: self.recipients,
            id: self.id,
        }
    }
}

pub enum Checks {
    Real(Auth, Scanner),
    #[cfg(test)]
    Faked(tests::Faked),
    #[cfg(test)]
    Scripted(tests::Scripted),
}
impl Checks {
    pub fn new(config: &Config, ready: Arc<Ready>) -> Result<Self> {
        Ok(Self::Real(
            Auth::system(config.auth_bytes, config.scan_slots)?,
            Scanner::new(&config.clamd_addr, &config.rspamd_url, ready)?.with(config.slow_scans),
        ))
    }
    /// The checks, and what they found besides their verdicts. Authentication's timings and causes are kept here as
    /// they come, so they survive its being cut off, or the scan's deciding first.
    pub async fn run(&self, mail: &Mail<'_>) -> (Checked, Report) {
        let budget = self.budget(mail.stored.size);
        let until = Instant::now() + budget;
        let mut took = auth::Took::default();
        let (checked, mut report) = match self {
            Self::Real(auth, scanner) => {
                let envelope = mail.envelope();
                let meta = mail.meta();
                let auth = auth.verify(mail.stored, mail.received, &envelope, &mut took);
                both(
                    mail,
                    auth,
                    scanner.scan_until(mail.stored, &meta, until),
                    budget,
                )
                .await
            }
            #[cfg(test)]
            Self::Faked(faked) => {
                let auth = faked.verify(mail, &mut took);
                both(mail, auth, faked.scan(mail, until), budget).await
            }
            #[cfg(test)]
            Self::Scripted(scripted) => {
                let scan = async {
                    timeout_at(until, scripted.scan(mail))
                        .await
                        .ok()
                        .transpose()
                };
                both(mail, scripted.verify(), scan, budget).await
            }
        };
        took.settle();
        // Authentication's causes first, in the order they came, then the halves' and the scan's.
        report.causes.splice(0..0, took.causes);
        (report.spf_ms, report.dkim_ms, report.dmarc_ms) = (took.spf, took.dkim, took.dmarc);
        (checked, report)
    }
    /// The check slots a message of this size holds, before its shares limit them: 1 with Defer.
    pub fn slots(&self, size: u64) -> usize {
        match self.slow_scans() {
            SlowScans::Defer => 1,
            SlowScans::Quarantine => {
                1usize.saturating_add(usize::try_from(size / SLOT_BYTES).unwrap_or(usize::MAX))
            }
        }
    }
    /// How long the checks of a message of this size may take: BUDGET with Defer.
    fn budget(&self, size: u64) -> Duration {
        match self.slow_scans() {
            SlowScans::Defer => BUDGET,
            SlowScans::Quarantine => {
                let mibs = u32::try_from(size >> 20).unwrap_or(u32::MAX);
                BUDGET
                    .saturating_add(PER_MIB.saturating_mul(mibs))
                    .min(MOST)
            }
        }
    }
    /// The rule for a scan that clamd hasn't answered `STALL` after it had the whole message.
    fn slow_scans(&self) -> SlowScans {
        match self {
            Self::Real(_, scanner) => scanner.slow_scans(),
            #[cfg(test)]
            Self::Faked(faked) => faked.scanner.slow_scans(),
            #[cfg(test)]
            Self::Scripted(scripted) => scripted.slow_scans(),
        }
    }
    /// Bytes of messages being verified now, and the most there may be.
    pub fn auth_bytes(&self) -> Option<(u64, u64)> {
        match self {
            Self::Real(auth, _) => Some(auth.bytes()),
            #[cfg(test)]
            Self::Faked(faked) => Some(faked.auth_bytes()),
            #[cfg(test)]
            Self::Scripted(_) => None,
        }
    }
    /// Whether the scanners scan again.
    pub async fn probe(&self) -> bool {
        match self {
            Self::Real(_, scanner) => scanner.probe().await,
            #[cfg(test)]
            Self::Faked(faked) => faked.scanner.probe().await,
            #[cfg(test)]
            Self::Scripted(scripted) => scripted.probe(),
        }
    }
}

/// Runs both halves of the checks. One that takes too long is cut off and reported as not processed, which is recorded
/// (and, for the scan, quarantined). A scan that decides the message ends both. Authentication has its own times
/// within this one (`auth`), so it is cut off here only when it stalls: then nothing is known, not even a policy. Says
/// whether it was.
async fn both(
    mail: &Mail<'_>,
    auth: impl Future<Output = auth::Verdicts>,
    scan: impl Future<Output = Result<Option<Scan>, Unavailable>>,
    budget: Duration,
) -> (Checked, Report) {
    let mut report = Report::default();
    // What a scan found besides its verdicts goes into the report, also for a scan that decides the message.
    let found = |scan: Scan| Report {
        causes: scan.causes,
        rspamd_ms: scan.rspamd_ms,
        clamd_ms: scan.clamd_ms,
        ..Report::default()
    };
    let auth = async { Ok(timeout(budget, auth).await) };
    let scan = async {
        match scan.await {
            Ok(Some(scan)) => {
                let verdict = match scan.virus {
                    Virus::Found { official: true } => {
                        return Err((Checked::Virus(scan.spam), found(scan)));
                    }
                    Virus::Found { official: false } => Verdict::Fail,
                    Virus::Unfinished(_) => Verdict::ProcessingFailed,
                    Virus::Clean => Verdict::Pass,
                };
                Ok(Some((scan.spam, verdict, scan)))
            }
            Err(Unavailable(reason)) => Err((Checked::Unavailable(reason), Report::default())),
            Ok(None) => Ok(None),
        }
    };
    let (auth, scan) = match tokio::try_join!(auth, scan) {
        Ok(checked) => checked,
        Err(decided) => return decided,
    };
    if auth.is_err() {
        report.causes.push(Reason::ChecksDeadline);
    }
    let scan = match scan {
        Some((spam, virus, scan)) => {
            let Report {
                causes,
                rspamd_ms,
                clamd_ms,
                ..
            } = found(scan);
            report.causes.extend(causes);
            (report.rspamd_ms, report.clamd_ms) = (rspamd_ms, clamd_ms);
            Some((spam, virus))
        }
        None => {
            report.causes.push(Reason::ScanDeadline);
            None
        }
    };
    let mut auth = auth.unwrap_or(auth::Verdicts {
        spf: Verdict::ProcessingFailed,
        dkim: Verdict::ProcessingFailed,
        dmarc: Verdict::ProcessingFailed,
    });
    // The session's own reading of the From fields is what the commit has, and it is all of them or none.
    if mail.froms != 1 {
        (auth.dkim, auth.dmarc) = (Verdict::Fail, Verdict::Fail);
    }
    let (spam, virus) = scan.unwrap_or((Verdict::ProcessingFailed, Verdict::ProcessingFailed));
    let verdicts = Verdicts {
        spf: auth.spf,
        dkim: auth.dkim,
        dmarc: auth.dmarc,
        spam,
        virus,
    };
    // A scan that was cut off says nothing about whether the scanners work; an authentication that was doesn't either,
    // but the scanners' answer does.
    let checked = match scan {
        Some(_) => Checked::Verdicts(verdicts),
        None => Checked::CutOff(verdicts),
    };
    (checked, report)
}

#[cfg(test)]
pub mod tests {
    use super::super::{
        auth::tests::{KEY, Key, SMALL, Zone, auth},
        fake::fast,
        ready::Dependency,
        scan::{
            self,
            tests::{Act, Fakes, action, clamd_says, rspamd_says},
        },
        session::tests::{
            BODY, LATER, Lab, Log, REFUSED, Random, Settings, TO, accepted, pass, soak_on,
            soak_settings,
        },
        spool::Spool,
    };
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::{
        collections::{BTreeMap, HashMap, VecDeque},
        net::UdpSocket,
        sync::Mutex,
    };
    use tokio::time::{Instant, sleep};

    /// What one run finds.
    #[derive(Clone, Copy, Default)]
    pub enum Scan {
        #[default]
        Pass,
        /// These for spam and for virus.
        Found(Verdict, Verdict),
        Virus,
        Unavailable,
        /// Passes after this long.
        Delay(Duration),
    }
    /// What the next runs find, and then every later one. Nothing is authenticated.
    #[derive(Clone)]
    pub struct Scripted {
        runs: Arc<Mutex<Runs>>,
        ready: Arc<Ready>,
    }
    #[derive(Default)]
    struct Runs {
        next: VecDeque<Scan>,
        then: Scan,
        last: Option<(IpAddr, String, String)>,
        slow: SlowScans,
    }
    impl Scripted {
        pub fn new(ready: Arc<Ready>) -> Self {
            Self {
                runs: Arc::default(),
                ready,
            }
        }
        /// Sets the rule for a slow scan.
        pub fn set_slow_scans(&self, slow: SlowScans) {
            self.runs.lock().unwrap().slow = slow;
        }
        /// The rule for a slow scan.
        pub fn slow_scans(&self) -> SlowScans {
            self.runs.lock().unwrap().slow
        }
        pub fn script(&self, scans: impl IntoIterator<Item = Scan>) {
            self.runs.lock().unwrap().next.extend(scans);
        }
        pub fn always(&self, scan: Scan) {
            self.runs.lock().unwrap().then = scan;
        }
        /// What the last run was given besides the message.
        pub fn last(&self) -> Option<(IpAddr, String, String)> {
            self.runs.lock().unwrap().last.clone()
        }
        pub async fn verify(&self) -> auth::Verdicts {
            auth::Verdicts {
                spf: Verdict::ProcessingFailed,
                dkim: Verdict::ProcessingFailed,
                dmarc: Verdict::ProcessingFailed,
            }
        }
        /// Reports as the real scanner does: not a scan that is given up on.
        pub async fn scan(&self, mail: &Mail<'_>) -> Result<scan::Scan, Unavailable> {
            // The message has at least its Received line.
            assert!(mail.stored.size > 0);
            let scan = {
                let mut runs = self.runs.lock().unwrap();
                let (helo, from) = (mail.helo.to_owned(), mail.mail_from.to_owned());
                runs.last = Some((mail.peer, helo, from));
                let then = runs.then;
                runs.next.pop_front().unwrap_or(then)
            };
            if let Scan::Delay(time) = scan {
                sleep(time).await;
            }
            let works = !matches!(scan, Scan::Unavailable);
            self.ready.report(Dependency::Scanner, works);
            let (spam, virus) = match scan {
                Scan::Unavailable => return Err(Unavailable(Reason::ClamdConnect)),
                Scan::Pass | Scan::Delay(_) => (Verdict::Pass, Virus::Clean),
                Scan::Virus => (Verdict::Pass, Virus::Found { official: true }),
                Scan::Found(spam, virus) => {
                    let virus = match virus {
                        Verdict::Pass => Virus::Clean,
                        Verdict::ProcessingFailed => Virus::Unfinished(Reason::ClamdIncomplete),
                        Verdict::Fail | Verdict::Gray => Virus::Found { official: false },
                    };
                    (spam, virus)
                }
            };
            Ok(scan::Scan::new(spam, virus))
        }
        pub fn probe(&self) -> bool {
            !matches!(self.runs.lock().unwrap().then, Scan::Unavailable)
        }
    }

    /// The real checks, but that DNS is in memory, and either half may start late.
    pub struct Faked {
        auth: Auth<Zone>,
        late: Duration,
        pub scanner: Scanner,
        slow: Duration,
    }
    impl Faked {
        pub fn auth_bytes(&self) -> (u64, u64) {
            self.auth.bytes()
        }
        pub async fn verify(&self, mail: &Mail<'_>, took: &mut auth::Took) -> auth::Verdicts {
            sleep(self.late).await;
            let envelope = mail.envelope();
            self.auth
                .verify(mail.stored, mail.received, &envelope, took)
                .await
        }
        pub async fn scan(
            &self,
            mail: &Mail<'_>,
            until: Instant,
        ) -> Result<Option<scan::Scan>, Unavailable> {
            tokio::time::sleep_until(until.min(Instant::now() + self.slow)).await;
            self.scanner
                .scan_until(mail.stored, &mail.meta(), until)
                .await
        }
    }

    /// A whole server with these checks, on fake scanners.
    struct Checking {
        lab: Lab,
        scanners: Fakes,
        _dns: UdpSocket,
    }
    impl Checking {
        async fn start(records: &[(&str, &str)]) -> Self {
            Self::late(records, Duration::ZERO, Duration::ZERO).await
        }
        /// With quarantine for a scan that is slow.
        async fn quarantine(records: &[(&str, &str)]) -> Self {
            let no_delay = Duration::ZERO;
            Self::late_with(records, no_delay, no_delay, SlowScans::Quarantine).await
        }
        /// With the authentication or the scan starting this late.
        async fn late(records: &[(&str, &str)], late: Duration, slow: Duration) -> Self {
            Self::late_with(records, late, slow, SlowScans::Defer).await
        }
        /// With the authentication or the scan starting this late, and this rule for slow scans.
        async fn late_with(
            records: &[(&str, &str)],
            late: Duration,
            slow: Duration,
            slow_scans: SlowScans,
        ) -> Self {
            let scanners = Fakes::start().await;
            let (lab, _dns) = checked(
                Settings::default(),
                records,
                SMALL,
                &scanners,
                late,
                slow,
                slow_scans,
            )
            .await;
            Self {
                lab,
                scanners,
                _dns,
            }
        }
        /// SPF, DKIM, DMARC, spam and virus of a message that is answered `250`, as they were committed.
        async fn verdicts(&self, message: &[u8]) -> [String; 5] {
            let reply = self.lab.deliver(message).await;
            let commit = self.lab.arrived(&reply, message);
            ["spf", "dkim", "dmarc", "spam", "virus"]
                .map(|name| commit["verdicts"][name].as_str().unwrap().to_owned())
        }
        fn nothing_kept(&self) {
            let (puts, commits) = (self.lab.store.put.calls(), self.lab.api.commit.calls());
            assert_eq!((puts, commits), (0, 0));
        }
    }
    /// A server whose checks use these scanners and this zone.
    async fn checked(
        settings: Settings,
        records: &[(&str, &str)],
        budget: u32,
        scanners: &Fakes,
        late: Duration,
        slow: Duration,
        slow_scans: SlowScans,
    ) -> (Lab, UdpSocket) {
        let ready = Arc::default();
        let (dns, auth) = auth(Zone::new(records), budget);
        let checks = Checks::Faked(Faked {
            auth,
            late,
            scanner: scanners.scanner_on(&ready).with(slow_scans),
            slow,
        });
        (Lab::checked(settings, ready, checks).await, dns)
    }
    const SPF: (&str, &str) = ("example.org", "v=spf1 ip4:127.0.0.1 -all");
    const REJECT: (&str, &str) = ("_dmarc.example.org", "v=DMARC1; p=reject");
    const FAILED: &str = "PROCESSING_FAILED";
    const RECEIVED: &str = "Received: x\r\n";

    #[tokio::test]
    async fn an_unsigned_message_is_checked_and_recorded() {
        let checking = Checking::start(&[SPF]).await;
        let expected = ["PASS", "GRAY", "GRAY", "PASS", "PASS"];
        assert_eq!(checking.verdicts(BODY).await, expected);
        // Both scanners were given the stored object, and rspamd how it came.
        let commits = checking.lab.api.commits();
        let id = commits.keys().next().unwrap();
        let object = checking.lab.store.object(id).unwrap().bytes;
        let (clamd, rspamd) = (
            checking.scanners.clamd.calls(),
            checking.scanners.rspamd.calls(),
        );
        assert!(clamd.iter().any(|call| call.body == object));
        let scanned = rspamd.iter().find(|call| call.body == object).unwrap();
        for (header, value) in [
            ("ip", "127.0.0.1"),
            ("helo", "c.example.org"),
            ("from", "s@example.org"),
            ("rcpt", TO),
            ("queue-id", id),
        ] {
            assert_eq!(scanned.header(header), [value]);
        }
        checking.lab.holds(&[]);
        // Another zone, other verdicts.
        let checking = Checking::start(&[("example.org", "v=spf1 -all"), REJECT]).await;
        let expected = ["FAIL", "GRAY", "FAIL", "PASS", "PASS"];
        assert_eq!(checking.verdicts(BODY).await, expected);
    }
    #[tokio::test]
    async fn an_aligned_signature_is_recorded() {
        let key = Key::new();
        let checking = Checking::start(&[SPF, REJECT, (KEY, &key.record)]).await;
        let body = str::from_utf8(BODY).unwrap();
        // The signature covers the sender's own hop, which the gateway's line must not be taken for.
        let hop = format!("Received: from x by y; Mon, 09 Nov 2026 08:04:05 +0000\r\n{body}");
        let fields = ["From", "Subject", "Received", "Received"];
        let signed = key.sign("example.org", &fields, &hop);
        let expected = ["PASS", "PASS", "PASS", "PASS", "PASS"];
        assert_eq!(checking.verdicts(signed.as_bytes()).await, expected);
        let changed = signed.replace("Subject: Hello", "Subject: Other");
        let expected = ["PASS", "FAIL", "PASS", "PASS", "PASS"];
        assert_eq!(checking.verdicts(changed.as_bytes()).await, expected);
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_message_without_exactly_one_from_field_fails() {
        let key = Key::new();
        let records = [SPF, REJECT, (KEY, &*key.record)];
        let checking = Checking::start(&records).await;
        let expected = ["PASS", "FAIL", "FAIL", "PASS", "PASS"];
        let body = str::from_utf8(BODY).unwrap();
        let signed = key.sign("example.org", &["From"], body);
        let twice = format!("From: Eve <eve@example.net>\r\n{signed}");
        assert_eq!(checking.verdicts(twice.as_bytes()).await, expected);
        assert_eq!(checking.verdicts(b"\r\nhi\r\n").await, expected);
        checking.lab.holds(&[]);
        // Nor does it depend on the authentication ending in time.
        let checking = Checking::late(&records, Duration::from_secs(60), Duration::ZERO).await;
        let expected = [FAILED, "FAIL", "FAIL", "PASS", "PASS"];
        let verdicts = fast(checking.verdicts(twice.as_bytes())).await;
        assert_eq!(verdicts, expected);
    }
    #[tokio::test]
    async fn a_header_that_can_be_read_two_ways_fails() {
        let key = Key::new();
        let checking = Checking::start(&[SPF, REJECT, (KEY, &key.record)]).await;
        let body = str::from_utf8(BODY).unwrap();
        let signed = key.sign("example.org", &["From"], body);
        let expected = ["PASS", "PASS", "PASS", "PASS", "PASS"];
        assert_eq!(checking.verdicts(signed.as_bytes()).await, expected);
        let expected = ["PASS", "FAIL", "FAIL", "PASS", "PASS"];
        // The verifier and the commit's own reading both find these unreliable: the commit has no From value.
        let spaced = format!(" x\r\n{signed}");
        let bare = signed.replacen("\r\n", "\n", 1);
        // Only the commit's reading does here: its header doesn't end within what the session keeps of it, so the From
        // value the verifier checked isn't the one the commit would carry.
        let pad = format!("X-Pad: {}\r\n", "x".repeat(4_000)).repeat(20);
        let padded = format!("{pad}{signed}");
        for message in [spaced, bare, padded] {
            let reply = checking.lab.deliver(message.as_bytes()).await;
            let commit = checking.lab.arrived(&reply, message.as_bytes());
            let verdicts = ["spf", "dkim", "dmarc", "spam", "virus"]
                .map(|name| commit["verdicts"][name].as_str().unwrap().to_owned());
            assert_eq!(verdicts, expected, "{:?}", &message[..20]);
            assert_eq!(commit["headers"]["from"], serde_json::json!([]));
        }
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn an_official_virus_is_refused_and_every_other_answer_is_recorded() {
        let checking = Checking::start(&[SPF]).await;
        let official = clamd_says("stream: Eicar-Signature FOUND");
        checking.scanners.clamd.script([official]);
        let refusal = "550 5.7.1 Message refused: it contains a virus";
        assert_eq!(checking.lab.deliver(BODY).await, refusal);
        checking.nothing_kept();
        for (answer, virus) in [
            ("stream: Sanesecurity.Phishing.1.UNOFFICIAL FOUND", "FAIL"),
            ("stream: Heuristics.Phishing.Email FOUND", "FAIL"),
            ("INSTREAM size limit exceeded. ERROR", FAILED),
            ("stream: OK", "PASS"),
        ] {
            checking.scanners.clamd.script([clamd_says(answer)]);
            let expected = ["PASS", "GRAY", "GRAY", "PASS", virus];
            assert_eq!(checking.verdicts(BODY).await, expected, "{answer}");
        }
        assert_eq!(checking.lab.api.commits().len(), 4);
        checking.lab.holds(&[refusal]);
    }
    /// The scanners' lines say why, never a signature's name, rspamd's action, an error's words or anything of the
    /// message; and the record of a message refused for a virus keeps the scan's times and causes.
    #[tokio::test]
    async fn scanner_lines_hold_no_names_and_a_virus_keeps_its_report() {
        let (log, _guard) = Log::capture();
        let checking = Checking::start(&[SPF]).await;
        let virus = "550 5.7.1 Message refused: it contains a virus";
        checking.scanners.rspamd.script([action("quarantine")]);
        let official = clamd_says("stream: Eicar-Signature FOUND");
        checking.scanners.clamd.script([official]);
        assert_eq!(checking.lab.deliver(BODY).await, virus);
        for (clamd, rspamd) in [
            (
                "stream: Sanesecurity.Phishing.1.UNOFFICIAL FOUND",
                action("no action"),
            ),
            ("INSTREAM size limit exceeded. ERROR", action("soft reject")),
            (
                "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND",
                rspamd_says("200 OK", "?"),
            ),
        ] {
            checking.scanners.clamd.script([clamd_says(clamd)]);
            checking.scanners.rspamd.script([rspamd]);
            let reply = checking.lab.deliver(BODY).await;
            checking.lab.arrived(&reply, BODY);
        }
        let failing = clamd_says("stream: Can't allocate memory ERROR");
        checking.scanners.clamd.script([failing]);
        assert_eq!(checking.lab.deliver(BODY).await, LATER);
        let messages = checking.lab.recorded("MX_MESSAGE", 5).await;
        let causes: Vec<_> = messages
            .iter()
            .map(|m| (m["reason"].clone(), m["check_causes"].clone()))
            .collect();
        assert_eq!(
            causes,
            [
                (json!("official_virus"), json!(["rspamd_action"])),
                (json!("accepted"), json!(["clamd_unofficial"])),
                (
                    json!("accepted"),
                    json!(["rspamd_soft_reject", "clamd_limit"])
                ),
                (
                    json!("accepted"),
                    json!(["rspamd_unreadable", "clamd_incomplete"])
                ),
                (json!("clamd_protocol"), json!([])),
            ]
        );
        assert!(messages[0]["rspamd_ms"].is_u64() && messages[0]["clamd_ms"].is_u64());
        // And authentication's times, also for the message the scan refused.
        for message in &messages[..4] {
            let times = ["spf_ms", "dkim_ms"].map(|field| message[field].is_u64());
            assert_eq!(times, [true; 2], "{message}");
        }
        let text = log.text();
        let ours: Vec<_> = text.lines().filter(|line| line.contains("\"MX_")).collect();
        for line in [
            "MX_VIRUS_FOUND",
            "MX_VIRUS_SCAN_UNFINISHED",
            "MX_SPAM_SCAN_UNFINISHED",
            "MX_SPAM_NOT_SCANNED",
            "MX_SCAN_FAILED",
        ] {
            assert!(ours.iter().any(|l| l.contains(line)), "{line}");
        }
        for private in [
            "Eicar",
            "Sanesecurity",
            "Heuristics",
            "quarantine",
            "soft reject",
            "allocate",
            "mx-",
            "@",
            "example",
        ] {
            let found = ours.iter().find(|line| line.contains(private));
            assert!(found.is_none(), "{private} in {found:?}");
        }
        checking.lab.holds(&[virus]);
    }
    #[tokio::test]
    async fn every_action_reaches_the_commit() {
        let checking = Checking::start(&[SPF]).await;
        for (act, spam) in [
            (action("no action"), "PASS"),
            (action("greylist"), "GRAY"),
            (action("soft reject"), FAILED),
            (action("add header"), "FAIL"),
            (action("rewrite subject"), "FAIL"),
            (action("reject"), "FAIL"),
            (action("quarantine"), FAILED),
            (rspamd_says("200 OK", "?"), FAILED),
        ] {
            checking.scanners.rspamd.script([act]);
            let expected = ["PASS", "GRAY", "GRAY", spam, "PASS"];
            assert_eq!(checking.verdicts(BODY).await, expected);
        }
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_clamd_that_errs_or_says_something_else_is_answered_451() {
        let checking = Checking::start(&[SPF]).await;
        for answer in [
            "stream: Can't allocate memory ERROR",
            "stream: Can't open file ERROR",
            "ERROR",
            "UNKNOWN COMMAND",
            // Nothing that only resembles a match refuses mail.
            "stream: FOUND",
            "stream:  Eicar-Signature FOUND",
            "stream: Eicar-Signature  FOUND",
            "stream: Eicar-Signature FOUND\n",
            "stream: Eicar\tSignature FOUND",
            "Eicar-Signature FOUND",
            "stream: Eicar-Signature found",
        ] {
            checking.scanners.clamd.script([clamd_says(answer)]);
            assert_eq!(checking.lab.deliver(BODY).await, LATER, "{answer:?}");
            checking.nothing_kept();
        }
        let expected = ["PASS", "GRAY", "GRAY", "PASS", "PASS"];
        assert_eq!(checking.verdicts(BODY).await, expected);
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_scanner_that_takes_the_message_and_hangs_is_a_failure() {
        for clamd in [true, false] {
            let checking = Checking::start(&[SPF]).await;
            let Fakes {
                clamd: c,
                rspamd: r,
                ..
            } = &checking.scanners;
            let hung = if clamd { c } else { r };
            hung.script([Act::Hang]);
            let start = Instant::now();
            assert_eq!(fast(checking.lab.deliver(BODY)).await, LATER);
            // The scanner's own limit, within the cut.
            let took = start.elapsed();
            assert!(took >= Duration::from_secs(10) && took < BUDGET, "{took:?}");
            checking.nothing_kept();
            assert!(checking.lab.server.ready.ready());
            pass(Duration::from_secs(30)).await;
            hung.script([Act::Hang]);
            assert_eq!(fast(checking.lab.deliver(BODY)).await, LATER);
            // Both were reported: half a minute of only failures.
            assert!(!checking.lab.server.ready.ready());
            checking.nothing_kept();
            checking.lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn a_clamd_that_is_gone_is_answered_451_then_421_until_it_is_back() {
        let mut checking = Checking::start(&[SPF]).await;
        checking.scanners.stop_clamd().await;
        assert_eq!(checking.lab.deliver(BODY).await, LATER);
        assert!(checking.lab.server.ready.ready());
        pass(Duration::from_secs(30)).await;
        assert_eq!(checking.lab.deliver(BODY).await, LATER);
        fast(checking.lab.healthy("503")).await;
        assert_eq!(checking.lab.connect().await.reply().await, REFUSED);
        checking.nothing_kept();
        // Listening isn't enough, nor is answering: both have to scan.
        for answer in ["UNKNOWN COMMAND", "PONG"] {
            checking.scanners.clamd.always(clamd_says(answer));
            checking.scanners.start_clamd().await;
            fast(sleep(Duration::from_secs(11))).await;
            assert_eq!(checking.lab.connect().await.reply().await, REFUSED);
        }
        checking.scanners.clamd.always(clamd_says("stream: OK"));
        fast(checking.lab.healthy("200")).await;
        let expected = ["PASS", "GRAY", "GRAY", "PASS", "PASS"];
        assert_eq!(checking.verdicts(BODY).await, expected);
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_server_whose_scanner_scans_nothing_stays_out_of_service() {
        // clamd answers a ping, and everything else as one; rspamd likewise, or refuses every message.
        let pong = || rspamd_says("200 OK", "pong\r\n");
        for (clamd, rspamd) in [
            (clamd_says("PONG"), action("no action")),
            (clamd_says("PONG"), pong()),
            (
                clamd_says("stream: OK"),
                rspamd_says("401 Unauthorized", ""),
            ),
            (clamd_says("stream: OK"), rspamd_says("403 Forbidden", "")),
            (clamd_says("stream: OK"), rspamd_says("404 Not Found", "")),
        ] {
            let checking = Checking::start(&[SPF]).await;
            checking.scanners.clamd.always(clamd);
            checking.scanners.rspamd.always(rspamd);
            assert_eq!(checking.lab.deliver(BODY).await, LATER);
            pass(Duration::from_secs(30)).await;
            assert_eq!(checking.lab.deliver(BODY).await, LATER);
            // For as long as that is so, at every look.
            for _ in 0..8 {
                fast(sleep(Duration::from_secs(4))).await;
                assert!(!checking.lab.server.ready.ready());
                assert_eq!(checking.lab.connect().await.reply().await, REFUSED);
            }
            fast(checking.lab.healthy("503")).await;
            checking.nothing_kept();
            checking.scanners.clamd.always(clamd_says("stream: OK"));
            checking.scanners.rspamd.always(action("no action"));
            fast(checking.lab.healthy("200")).await;
            let expected = ["PASS", "GRAY", "GRAY", "PASS", "PASS"];
            assert_eq!(checking.verdicts(BODY).await, expected);
            checking.lab.holds(&[]);
        }
    }
    #[tokio::test]
    async fn the_half_that_is_too_slow_is_cut_off_and_the_other_kept() {
        // A scan that is slow without stalling: one that doesn't answer in time at all is a failure.
        let expected = ["PASS", "GRAY", "GRAY", FAILED, FAILED];
        let checking = Checking::late(&[SPF], Duration::ZERO, Duration::from_secs(60)).await;
        let start = Instant::now();
        assert_eq!(fast(checking.verdicts(BODY)).await, expected);
        let took = start.elapsed();
        assert!(took >= BUDGET && took < BUDGET + Duration::from_secs(2));
        checking.lab.holds(&[]);

        let checking = Checking::late(&[SPF], Duration::from_secs(60), Duration::ZERO).await;
        checking.scanners.rspamd.script([action("greylist")]);
        let unofficial = clamd_says("stream: X.UNOFFICIAL FOUND");
        checking.scanners.clamd.script([unofficial]);
        let expected = [FAILED, FAILED, FAILED, "GRAY", "FAIL"];
        let start = Instant::now();
        assert_eq!(fast(checking.verdicts(BODY)).await, expected);
        let took = start.elapsed();
        assert!(took >= BUDGET && took < BUDGET + Duration::from_secs(2));
        // What the log line carries says why, and has no times for parts that weren't reached.
        let stored = Spool::new(RECEIVED.into()).await.unwrap().finish().unwrap();
        let mail = Mail {
            id: "mx-0",
            stored: &stored,
            received: RECEIVED.len(),
            froms: 1,
            peer: "192.0.2.1".parse().unwrap(),
            helo: "c.example.org",
            mail_from: "",
            recipients: &[],
            hostname: "mx.example.net",
        };
        let (_, report) = fast(checking.lab.server.checks.run(&mail)).await;
        assert_eq!(report.causes, [Reason::ChecksDeadline]);
        let times = [report.spf_ms, report.dkim_ms, report.dmarc_ms];
        assert_eq!(times, [None; 3]);
        // A scan that decides the message doesn't wait for the rest.
        let start = Instant::now();
        let official = clamd_says("stream: Eicar-Signature FOUND");
        checking.scanners.clamd.script([official]);
        let refusal = "550 5.7.1 Message refused: it contains a virus";
        assert_eq!(fast(checking.lab.deliver(BODY)).await, refusal);
        assert!(start.elapsed() < BUDGET);
        checking.lab.holds(&[refusal]);

        // A resolver that never answers is given up on by the verification itself.
        let key = Key::new();
        let body = str::from_utf8(BODY).unwrap();
        let signed = key.sign("example.org", &["From"], body);
        let silent = [("example.org", "silent"), (KEY, "silent"), REJECT];
        let checking = Checking::start(&silent).await;
        let expected = [FAILED, FAILED, FAILED, "PASS", "PASS"];
        let verdicts = fast(checking.verdicts(signed.as_bytes())).await;
        assert_eq!(verdicts, expected);
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_scanner_refusal_reports_the_unfinished_signature_and_prior_dns_error() {
        // SPF immediately gets SERVFAIL; the signer's key lookup is still pending when clamd decides.
        let records = [("example.org", "servfail"), (KEY, "silent")];
        let checking = Checking::late(&records, Duration::ZERO, Duration::from_secs(1)).await;
        checking
            .scanners
            .clamd
            .script([clamd_says("stream: Eicar-Signature FOUND")]);
        checking.scanners.rspamd.script([action("quarantine")]);
        let body = Key::new().sign("example.org", &["From"], str::from_utf8(BODY).unwrap());
        assert_eq!(
            fast(checking.lab.deliver(body.as_bytes())).await,
            "550 5.7.1 Message refused: it contains a virus"
        );
        checking.nothing_kept();
        let messages = checking.lab.recorded("MX_MESSAGE", 1).await;
        let message = &messages[0];
        assert!(
            message["dkim_ms"].as_u64().is_some_and(|ms| ms > 0),
            "unfinished signature must retain its elapsed time: {message}"
        );
        assert!(
            message["dmarc_ms"].is_null(),
            "DMARC was not reached: {message}"
        );
        assert_eq!(
            message["check_causes"],
            json!(["dns_error", "rspamd_action"]),
            "authentication cause precedes scanner cause"
        );
    }
    #[tokio::test]
    async fn a_real_scan_still_making_progress_is_cut_off_and_reports_nothing() {
        let checking = Checking::start(&[SPF]).await;
        let down = || checking.scanners.clamd.script([Act::Say(vec![])]);
        down();
        assert_eq!(checking.lab.deliver(BODY).await, LATER);
        pass(Duration::from_secs(30)).await;
        // rspamd's answer comes a byte every half second: never a stall, never in time.
        let Act::Say(answer) = action("no action") else {
            panic!()
        };
        let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!((answer.len() - head) / 2 > BUDGET.as_secs() as usize);
        let trickle = Act::Trickle(answer, head, Duration::from_millis(500));
        checking.scanners.rspamd.script([trickle]);
        let start = Instant::now();
        let verdicts = fast(checking.verdicts(BODY)).await;
        let took = start.elapsed();
        assert!(
            took >= BUDGET && took < BUDGET + Duration::from_secs(2),
            "{took:?}"
        );
        assert_eq!(verdicts, ["PASS", "GRAY", "GRAY", FAILED, FAILED]);
        assert!(checking.lab.server.ready.ready());
        // Had it reported a success, the half minute would start again; a failure, and the server would be down.
        down();
        assert_eq!(checking.lab.deliver(BODY).await, LATER);
        assert!(!checking.lab.server.ready.ready());
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_scan_that_is_cut_off_says_nothing_about_the_scanners() {
        // The scripted scan reports as the scanner does, so this is the session's part: it reports nothing itself.
        let lab = Lab::start().await;
        lab.checks.always(Scan::Unavailable);
        assert_eq!(lab.deliver(BODY).await, LATER);
        pass(Duration::from_secs(30)).await;
        lab.checks.script([Scan::Delay(Duration::from_secs(60))]);
        let reply = fast(lab.deliver(BODY)).await;
        assert!(accepted(&reply).is_some());
        assert!(lab.server.ready.ready());
        // The half minute still counts from the first failure.
        assert_eq!(lab.deliver(BODY).await, LATER);
        assert!(!lab.server.ready.ready());
        lab.holds(&[]);
    }
    /// clamd's answer to a message it has read whole, all of it but its end, and then its end 12 s later.
    fn answered_late(answer: &[u8]) -> Act {
        Act::Trickle(answer.to_vec(), answer.len() - 1, Duration::from_secs(12))
    }
    #[tokio::test]
    async fn a_late_answer_is_a_stall_today_and_a_scan_with_quarantine() {
        let answer = answered_late(b"stream: OK\0");
        // Today the answer is waited for ten seconds: a clamd still scanning is taken for a hung one.
        let checking = Checking::start(&[SPF]).await;
        checking.scanners.clamd.script([answer.clone()]);
        assert_eq!(fast(checking.lab.deliver(BODY)).await, LATER);
        checking.nothing_kept();
        checking.lab.holds(&[]);
        // With quarantine it is only slow: the answer is waited for, and recorded as it is.
        let checking = Checking::quarantine(&[SPF]).await;
        checking.scanners.clamd.script([answer]);
        let expected = ["PASS", "GRAY", "GRAY", "PASS", "PASS"];
        assert_eq!(fast(checking.verdicts(BODY)).await, expected);
        checking.lab.holds(&[]);
        // An official match is refused for good, however late it comes.
        let checking = Checking::quarantine(&[SPF]).await;
        let found = b"stream: Eicar-Signature FOUND\0";
        checking.scanners.clamd.script([answered_late(found)]);
        let refusal = "550 5.7.1 Message refused: it contains a virus";
        assert_eq!(fast(checking.lab.deliver(BODY)).await, refusal);
        checking.nothing_kept();
        checking.lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn an_official_match_in_time_still_refuses_when_the_spam_check_runs_out_of_time() {
        let checking = Checking::quarantine(&[SPF]).await;
        let Act::Say(answer) = action("no action") else {
            panic!()
        };
        let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        checking
            .scanners
            .rspamd
            .script([Act::Trickle(answer, head, Duration::from_millis(500))]);
        checking
            .scanners
            .clamd
            .script([answered_late(b"stream: Eicar-Signature FOUND\0")]);
        let refusal = "550 5.7.1 Message refused: it contains a virus";
        assert_eq!(fast(checking.lab.deliver(BODY)).await, refusal);
        checking.nothing_kept();
        checking.lab.holds(&[refusal]);
    }
    #[tokio::test]
    async fn an_unanswered_scanner_check_at_the_deadline_defers_the_message() {
        // The scanner starts four seconds into the 15-second checking window. Its small check starts
        // after ten more seconds, with less than its own three-second timeout remaining.
        let checking = Checking::late_with(
            &[SPF],
            Duration::ZERO,
            Duration::from_secs(4),
            SlowScans::Quarantine,
        )
        .await;
        let startup_calls = checking.scanners.clamd.calls().len();
        checking.scanners.clamd.always(Act::Hang);
        assert_eq!(fast(checking.lab.deliver(BODY)).await, LATER);
        assert_eq!(checking.scanners.clamd.calls().len() - startup_calls, 2);
        checking.nothing_kept();
        checking.lab.holds(&[]);
    }
    #[tokio::test]
    async fn a_scan_that_hangs_on_one_message_is_cut_off_and_quarantined() {
        let checking = Checking::quarantine(&[SPF]).await;
        checking.scanners.clamd.script([Act::Hang]);
        let expected = ["PASS", "GRAY", "GRAY", FAILED, FAILED];
        let start = Instant::now();
        assert_eq!(fast(checking.verdicts(BODY)).await, expected);
        // Cut off at the budget, and the server is still ready to scan.
        let took = start.elapsed();
        assert!(
            took >= BUDGET && took < BUDGET + Duration::from_secs(2),
            "{took:?}"
        );
        assert!(checking.lab.server.ready.ready());
        let messages = checking.lab.recorded("MX_MESSAGE", 1).await;
        let causes = messages[0]["check_causes"].clone();
        assert!(
            causes.as_array().unwrap().contains(&json!("scan_deadline")),
            "{causes}"
        );
        checking.lab.holds(&[]);
        // A clamd that hangs on every connection is still a failure, and stays down.
        let checking = Checking::quarantine(&[SPF]).await;
        checking.scanners.clamd.always(Act::Hang);
        assert_eq!(fast(checking.lab.deliver(BODY)).await, LATER);
        checking.nothing_kept();
        assert!(checking.lab.server.ready.ready());
        pass(Duration::from_secs(30)).await;
        assert_eq!(fast(checking.lab.deliver(BODY)).await, LATER);
        assert!(!checking.lab.server.ready.ready());
        checking.nothing_kept();
        checking.lab.holds(&[]);
    }
    /// The soak with the real checks: the scanners and the authentication run on every message, and the scanners fail
    /// now and then, at random. Run it in release.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "minutes; run by hand in release"]
    async fn soak_with_real_checks() {
        let scanners = Fakes::start().await;
        let key = Arc::new(Key::new());
        let records = [SPF, REJECT, (KEY, &*key.record)];
        let (lab, _dns) = checked(
            soak_settings(),
            &records,
            auth::BUDGET,
            &scanners,
            Duration::ZERO,
            Duration::ZERO,
            SlowScans::Defer,
        )
        .await;
        // A third are signed by the sender's domain, with a body of any size; the others are any bytes at all. A signature
        // has the time it was made, so a signed message is kept from when it is sent until it is checked.
        let kept = Arc::new(Mutex::new(HashMap::<usize, Vec<u8>>::new()));
        let message = move |n: usize| {
            let bytes = Random(n as u64).body();
            if !n.is_multiple_of(3) {
                return bytes;
            }
            if let Some(sent) = kept.lock().unwrap().remove(&n) {
                return sent;
            }
            let text = STANDARD.encode(&bytes);
            let lines: Vec<_> = text.as_bytes().chunks(76).map(str::from_utf8).collect();
            let lines = lines.into_iter().map(Result::unwrap).collect::<Vec<_>>();
            let body = format!(
                "From: Ann <ann@example.org>\r\nSubject: {n}\r\n\r\n{}\r\n",
                lines.join("\r\n")
            );
            let signed = key
                .sign("example.org", &["From", "Subject"], &body)
                .into_bytes();
            kept.lock().unwrap().insert(n, signed.clone());
            signed
        };
        let lab = soak_on(lab, 20_000, message, |_, random, calls| {
            let clamd = (0..calls).map(|_| match random.below(1_000) {
                0..5 => Act::Say(vec![]),
                5..10 => clamd_says("stream: Local.1.UNOFFICIAL FOUND"),
                10..15 => clamd_says("INSTREAM size limit exceeded. ERROR"),
                _ => clamd_says("stream: OK"),
            });
            scanners.clamd.script(clamd.collect::<Vec<_>>());
            let rspamd = (0..calls).map(|_| match random.below(1_000) {
                0..5 => rspamd_says("503 Service Unavailable", ""),
                5..20 => action("greylist"),
                20..40 => action("add header"),
                _ => action("no action"),
            });
            scanners.rspamd.script(rspamd.collect::<Vec<_>>());
        })
        .await;
        let commits = lab.api.commits();
        let mut verdicts = BTreeMap::<String, usize>::new();
        let mut signed = 0;
        for commit in commits.values() {
            let verdict = |name: &str| commit["verdicts"][name].as_str().unwrap().to_owned();
            for name in ["spf", "dkim", "dmarc", "spam", "virus"] {
                *verdicts
                    .entry(format!("{name} {}", verdict(name)))
                    .or_default() += 1;
            }
            // The signed ones are the ones with a From field; each passes, and only those do.
            let from = commit["headers"]["from"].as_array().unwrap();
            if from.is_empty() {
                assert_eq!([verdict("dkim"), verdict("dmarc")], ["FAIL"; 2]);
            } else {
                assert_eq!(from[0], "Ann <ann@example.org>");
                assert_eq!([verdict("dkim"), verdict("dmarc")], ["PASS"; 2]);
                signed += 1;
            }
        }
        println!("verdicts: {verdicts:?}; {signed} signed");
        assert!(signed * 4 > commits.len() && signed * 2 < commits.len());
        // Every one was checked for real.
        let checked = scanners
            .clamd
            .calls()
            .len()
            .min(scanners.rspamd.calls().len());
        assert!(checked >= commits.len());
        assert!(verdicts.contains_key("virus FAIL") && verdicts.contains_key("spam GRAY"));
    }
    #[tokio::test]
    async fn a_run_is_cut_off_at_its_budget() {
        let scripted = Scripted::new(Arc::default());
        let checks = Checks::Scripted(scripted.clone());
        let stored = Spool::new("Received: x\r\n".into()).await.unwrap();
        let stored = stored.finish().unwrap();
        let mail = Mail {
            id: "mx-0",
            stored: &stored,
            received: 0,
            froms: 1,
            peer: "192.0.2.1".parse().unwrap(),
            helo: "c.example.org",
            mail_from: "",
            recipients: &[],
            hostname: "mx.example.net",
        };
        for (delay, passed) in [(14, true), (16, false)] {
            scripted.script([Scan::Delay(Duration::from_secs(delay))]);
            let start = Instant::now();
            let verdicts = match fast(checks.run(&mail)).await.0 {
                Checked::Verdicts(verdicts) if passed => verdicts,
                Checked::CutOff(verdicts) if !passed => verdicts,
                checked => panic!("{checked:?}"),
            };
            let took = start.elapsed();
            assert!(took < BUDGET + Duration::from_secs(1), "{took:?}");
            for verdict in [verdicts.spam, verdicts.virus] {
                assert_eq!(matches!(verdict, Verdict::Pass), passed);
                assert_eq!(matches!(verdict, Verdict::ProcessingFailed), !passed);
            }
        }
    }
    #[test]
    fn a_large_message_gets_more_time_and_more_slots_with_quarantine() {
        let scripted = Scripted::new(Arc::default());
        let checks = Checks::Scripted(scripted.clone());
        let mib: u64 = 1 << 20;
        // Today a message of any size is one slot and the same budget.
        assert_eq!(checks.budget(0), BUDGET);
        assert_eq!(checks.budget(10 * mib), BUDGET);
        assert_eq!(checks.budget(40 * mib), BUDGET);
        for size in [0, 10 * mib, 40 * mib] {
            assert_eq!(checks.slots(size), 1, "{size}");
        }
        scripted.set_slow_scans(SlowScans::Quarantine);
        for (size, budget) in [
            (0, BUDGET),
            (mib, BUDGET + PER_MIB),
            (20 * mib, Duration::from_secs(25)),
            (40 * mib, MOST),
            (u64::MAX, MOST),
        ] {
            assert_eq!(checks.budget(size), budget, "{size}");
        }
        for (size, slots) in [(0, 1), (10 * mib - 1, 1), (10 * mib, 2), (40 * mib, 5)] {
            assert_eq!(checks.slots(size), slots, "{size}");
        }
    }
    #[tokio::test]
    async fn a_large_message_run_is_cut_off_at_its_own_budget() {
        let scripted = Scripted::new(Arc::default());
        scripted.set_slow_scans(SlowScans::Quarantine);
        let checks = Checks::Scripted(scripted.clone());
        let size: usize = 20 << 20;
        let body: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let mut spool = Spool::new("Received: x\r\n".into()).await.unwrap();
        for part in body.chunks(1 << 20) {
            spool.write(part.to_vec()).await.unwrap();
        }
        let stored = spool.finish().unwrap();
        assert_eq!(stored.size >> 20, 20);
        let mail = Mail {
            id: "mx-0",
            stored: &stored,
            received: 0,
            froms: 1,
            peer: "192.0.2.1".parse().unwrap(),
            helo: "c.example.org",
            mail_from: "",
            recipients: &[],
            hostname: "mx.example.net",
        };
        let budget = checks.budget(stored.size);
        for (delay, passed) in [(24, true), (26, false)] {
            scripted.script([Scan::Delay(Duration::from_secs(delay))]);
            let start = Instant::now();
            let verdicts = match fast(checks.run(&mail)).await.0 {
                Checked::Verdicts(verdicts) if passed => verdicts,
                Checked::CutOff(verdicts) if !passed => verdicts,
                checked => panic!("{checked:?}"),
            };
            let took = start.elapsed();
            assert!(took < budget + Duration::from_secs(1), "{took:?}");
            for verdict in [verdicts.spam, verdicts.virus] {
                assert_eq!(matches!(verdict, Verdict::Pass), passed);
                assert_eq!(matches!(verdict, Verdict::ProcessingFailed), !passed);
            }
        }
    }
}
