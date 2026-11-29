//! What decides whether a message may be recorded: sender authentication and scanning. This is the one seam they are
//! built behind. Until they exist nothing outside the tests can make a [`Checks`], so the MX mode can't start and nothing
//! unscanned can be recorded.
use super::{
    api::{Verdict, Verdicts},
    spool::Stored,
};
use anyhow::{Result, bail};
use std::{net::IpAddr, time::Duration};
use tokio::time::timeout;

/// All checks of one message together.
const BUDGET: Duration = Duration::from_secs(15);

#[derive(Debug)]
#[cfg_attr(not(test), expect(dead_code, reason = "the real checks make these"))]
pub enum Checked {
    Verdicts(Verdicts),
    /// The run took too long. These are recorded, but say nothing about whether the checks work.
    CutOff(Verdicts),
    /// An official signature matched: the one refusal for good that is based on content.
    Virus,
    /// The checks aren't working, which is not the same as slow: the sender keeps the message.
    Unavailable,
}

pub enum Checks {
    #[cfg(test)]
    Scripted(tests::Scripted),
}
impl Checks {
    pub fn from_config() -> Result<Self> {
        bail!("scanning is not built yet, so the MX mode can't start")
    }
    /// A run that takes too long is cut off and reported as not processed, which is recorded and quarantined.
    pub async fn run(&self, message: &Stored, peer: IpAddr, helo: &str, from: &str) -> Checked {
        timeout(BUDGET, self.scan(message, peer, helo, from))
            .await
            .unwrap_or(Checked::CutOff(Verdicts {
                spf: Verdict::ProcessingFailed,
                dkim: Verdict::ProcessingFailed,
                dmarc: Verdict::ProcessingFailed,
                spam: Verdict::ProcessingFailed,
                virus: Verdict::ProcessingFailed,
            }))
    }
    #[cfg_attr(not(test), expect(unused_variables))]
    async fn scan(&self, message: &Stored, peer: IpAddr, helo: &str, from: &str) -> Checked {
        match *self {
            #[cfg(test)]
            Self::Scripted(ref scripted) => scripted.scan(message, peer, helo, from).await,
        }
    }
    /// Whether the scanners answer again.
    pub async fn probe(&self) -> bool {
        match *self {
            #[cfg(test)]
            Self::Scripted(ref scripted) => scripted.probe(),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::{fake::fast, spool::Spool};
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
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
    /// What the next runs find, and then every later one.
    #[derive(Clone, Default)]
    pub struct Scripted(Arc<Mutex<Runs>>);
    #[derive(Default)]
    struct Runs {
        next: VecDeque<Scan>,
        then: Scan,
        last: Option<(IpAddr, String, String)>,
    }
    impl Scripted {
        pub fn script(&self, scans: impl IntoIterator<Item = Scan>) {
            self.0.lock().unwrap().next.extend(scans);
        }
        pub fn always(&self, scan: Scan) {
            self.0.lock().unwrap().then = scan;
        }
        /// What the last run was given besides the message.
        pub fn last(&self) -> Option<(IpAddr, String, String)> {
            self.0.lock().unwrap().last.clone()
        }
        pub async fn scan(&self, m: &Stored, peer: IpAddr, helo: &str, from: &str) -> Checked {
            // The message has at least its Received line.
            assert!(m.size > 0);
            let scan = {
                let mut runs = self.0.lock().unwrap();
                runs.last = Some((peer, helo.to_owned(), from.to_owned()));
                let then = runs.then;
                runs.next.pop_front().unwrap_or(then)
            };
            let (spam, virus) = match scan {
                Scan::Pass => (Verdict::Pass, Verdict::Pass),
                Scan::Found(spam, virus) => (spam, virus),
                Scan::Virus => return Checked::Virus,
                Scan::Unavailable => return Checked::Unavailable,
                Scan::Delay(time) => {
                    sleep(time).await;
                    (Verdict::Pass, Verdict::Pass)
                }
            };
            Checked::Verdicts(Verdicts {
                spf: Verdict::ProcessingFailed,
                dkim: Verdict::ProcessingFailed,
                dmarc: Verdict::ProcessingFailed,
                spam,
                virus,
            })
        }
        pub fn probe(&self) -> bool {
            !matches!(self.0.lock().unwrap().then, Scan::Unavailable)
        }
    }

    #[test]
    fn nothing_is_checked_for_real_yet() {
        let error = Checks::from_config().err().unwrap();
        assert!(error.to_string().contains("scanning is not built yet"));
    }
    #[tokio::test]
    async fn a_run_is_cut_off_at_its_budget() {
        let scripted = Scripted::default();
        let checks = Checks::Scripted(scripted.clone());
        let stored = Spool::new("Received: x\r\n".into()).await.unwrap();
        let stored = stored.finish().unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        let run = || checks.run(&stored, ip, "c.example.org", "");
        for (delay, passed) in [(14, true), (16, false)] {
            scripted.script([Scan::Delay(Duration::from_secs(delay))]);
            let start = Instant::now();
            let verdicts = match fast(run()).await {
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
}
