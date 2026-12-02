//! The MX mode's configuration: everything from the environment, checked before anything starts.
use super::{auth, session, store};
use anyhow::{Context, Result, anyhow, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use std::{
    env::VarError,
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZero,
    str::FromStr,
};
use tokio::sync::Semaphore;
use tokio_rustls::rustls::ServerConfig;

/// What a virus scan comes to that clamd hasn't answered `STALL` (scan.rs) after it had the whole message:
/// `MAILGW_MX_SLOW_SCANS`, `defer` unless set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SlowScans {
    /// `defer`: today's behaviour, byte for byte: 10 s for an answer, 15 s of checks, one check slot per message.
    /// clamd's `MaxScanTime` must be under 10 s.
    #[default]
    Defer,
    /// `quarantine`: a clamd that is only slow is waited for, up to a budget that grows with the message; a scan
    /// still going at the end is recorded as not scanned, which the API quarantines.
    /// clamd's `MaxScanTime` must be 30 s.
    Quarantine,
}
pub struct Config {
    pub hostname: String,
    pub bind: Ipv4Addr,
    pub port: u16,
    /// The health endpoint's own address, so port 25 can be on every interface and health on one; `bind` unless set.
    pub health_bind: Ipv4Addr,
    pub health_port: u16,
    /// Without a certificate STARTTLS isn't offered.
    pub tls: Option<ServerConfig>,
    /// When the certificate stops being valid.
    pub cert_expires: Option<DateTime<Utc>>,
    /// Which of the two hosts this is, A or B, for the records.
    pub slot: Option<String>,
    pub api_url: String,
    pub api_key: super::api::RequestKey,
    pub store: store::Config,
    /// ClamAV's daemon, as `host:port`.
    pub clamd_addr: String,
    /// rspamd's normal worker.
    pub rspamd_url: String,
    /// What a scan still going after `STALL` (scan.rs) comes to.
    pub slow_scans: SlowScans,
    /// Bytes of messages whose authentication is verified at once.
    pub auth_bytes: u32,
    /// Messages being checked, stored or recorded at once.
    pub scan_slots: usize,
    /// Bytes of messages on disk at once.
    pub spool_bytes: usize,
    /// Bytes of memory the messages arriving at once may hold, `session::ARRIVING` for each.
    pub arriving_bytes: usize,
    pub connections: u32,
}
impl Config {
    /// From `get`, which is the environment outside tests.
    pub fn read(get: impl Fn(&str) -> Result<String, VarError>) -> Result<Self> {
        let optional = |name: &str| match get(name) {
            Ok(value) => Ok(Some(value)),
            Err(VarError::NotPresent) => Ok(None),
            Err(VarError::NotUnicode(_)) => Err(invalid(name)),
        };
        let required = |name: &str| {
            optional(name)?
                .filter(|value| !value.is_empty())
                .with_context(|| format!("{name} is required"))
        };
        let pem = |value: &str, file: &str| {
            if let Some(pem) = optional(value)? {
                return Ok(Some(pem.into_bytes()));
            }
            optional(file)?
                .map(|path| fs::read(path).with_context(|| format!("{file} can't be read")))
                .transpose()
        };

        let hostname = required("MAILGW_MX_HOSTNAME")?;
        let name = |c: u8| c.is_ascii_alphanumeric() || c == b'.' || c == b'-';
        ensure!(
            hostname.len() <= 253 && hostname.bytes().all(name),
            invalid("MAILGW_MX_HOSTNAME")
        );
        let (tls, cert_expires) = match (
            pem("MAILGW_CERT_PEM", "MAILGW_CERT")?,
            pem("MAILGW_KEY_PEM", "MAILGW_KEY")?,
        ) {
            (Some(cert), Some(key)) => tls(&cert, &key)?,
            (None, None) => (None, None),
            _ => {
                return Err(anyhow!(
                    "a certificate needs its key, and a key its certificate"
                ));
            }
        };
        let api_url = required("MAILGW_MX_API_URL")?;
        ensure!(private(&api_url), invalid("MAILGW_MX_API_URL"));
        let seed = match optional("MAILGW_MX_SIGNING_KEY_FILE")? {
            Some(path) => {
                Some(fs::read_to_string(path).context("MAILGW_MX_SIGNING_KEY_FILE can't be read")?)
            }
            None => optional("MAILGW_MX_SIGNING_KEY")?,
        };
        let api_key = if let Some(seed) = seed {
            super::api::RequestKey::seed(zeroize::Zeroizing::new(seed))?
        } else {
            let api_token = match optional("MAILGW_MX_API_TOKEN_FILE")? {
                Some(path) => {
                    fs::read_to_string(path).context("MAILGW_MX_API_TOKEN_FILE can't be read")?
                }
                None => required("MAILGW_MX_API_TOKEN")?,
            };
            ensure!(api_token.len() >= 32, invalid("MAILGW_MX_API_TOKEN"));
            super::api::RequestKey::from(api_token)
        };
        let endpoint = optional("MAILGW_MX_S3_ENDPOINT")?;
        ensure!(
            endpoint.as_deref().is_none_or(private),
            invalid("MAILGW_MX_S3_ENDPOINT")
        );
        // Mail goes to the scanners in the clear, so both are on this host until there is an encrypted channel.
        let clamd_addr = required("MAILGW_MX_CLAMD_ADDR")?;
        ensure!(local_address(&clamd_addr), invalid("MAILGW_MX_CLAMD_ADDR"));
        let rspamd_url = required("MAILGW_MX_RSPAMD_URL")?;
        ensure!(
            private(&rspamd_url) && plain(&rspamd_url),
            invalid("MAILGW_MX_RSPAMD_URL")
        );
        let slow_scans = match optional("MAILGW_MX_SLOW_SCANS")?.as_deref() {
            None | Some("defer") => SlowScans::Defer,
            Some("quarantine") => SlowScans::Quarantine,
            Some(_) => return Err(invalid("MAILGW_MX_SLOW_SCANS")),
        };
        let auth_bytes = optional("MAILGW_MX_AUTH_BYTES")?;
        let auth_bytes = number("MAILGW_MX_AUTH_BYTES", auth_bytes, auth::BUDGET)?;
        ensure!(auth_bytes > 0, invalid("MAILGW_MX_AUTH_BYTES"));
        let spool_bytes = optional("MAILGW_MX_SPOOL_BYTES")?;
        let spool_bytes = number("MAILGW_MX_SPOOL_BYTES", spool_bytes, 2 << 30)?;
        ensure!(
            (1..=Semaphore::MAX_PERMITS).contains(&spool_bytes),
            invalid("MAILGW_MX_SPOOL_BYTES")
        );
        // 128 MiB is sized for the smallest MX host (8 GiB, which also runs both scanners), about 1,600 messages
        // arriving at once; less than one message's charge would refuse every message.
        let arriving_bytes = optional("MAILGW_MX_ARRIVING_BYTES")?;
        let arriving_bytes = number("MAILGW_MX_ARRIVING_BYTES", arriving_bytes, 128 << 20)?;
        ensure!(
            (session::ARRIVING..=Semaphore::MAX_PERMITS).contains(&arriving_bytes),
            invalid("MAILGW_MX_ARRIVING_BYTES")
        );
        let slot = optional("MAILGW_MX_SLOT")?;
        ensure!(
            slot.as_deref()
                .is_none_or(|slot| ["A", "B"].contains(&slot)),
            invalid("MAILGW_MX_SLOT")
        );
        let bind = number("MAILGW_BIND", optional("MAILGW_BIND")?, Ipv4Addr::LOCALHOST)?;
        let health_bind = optional("MAILGW_HEALTH_BIND")?;
        Ok(Self {
            hostname,
            bind,
            health_bind: number("MAILGW_HEALTH_BIND", health_bind, bind)?,
            port: number("MAILGW_MX_PORT", optional("MAILGW_MX_PORT")?, 25)?,
            health_port: number("MAILGW_HEALTH_PORT", optional("MAILGW_HEALTH_PORT")?, 8080)?,
            tls,
            cert_expires,
            slot,
            api_url,
            api_key,
            store: store::Config {
                bucket: required("MAILGW_MX_BUCKET")?,
                region: required("MAILGW_MX_REGION")?,
                path_style: endpoint.is_some(),
                endpoint,
            },
            clamd_addr,
            rspamd_url,
            slow_scans,
            auth_bytes,
            scan_slots: number(
                "MAILGW_MX_SCAN_SLOTS",
                optional("MAILGW_MX_SCAN_SLOTS")?,
                NonZero::<u16>::MIN.saturating_add(31),
            )?
            .get()
            .into(),
            spool_bytes,
            arriving_bytes,
            connections: number(
                "MAILGW_MX_CONNECTIONS",
                optional("MAILGW_MX_CONNECTIONS")?,
                NonZero::<u32>::MIN.saturating_add(4095),
            )?
            .get(),
        })
    }
}
fn invalid(name: &str) -> anyhow::Error {
    anyhow!("Invalid {name}")
}
fn number<T: FromStr>(name: &str, value: Option<String>, default: T) -> Result<T> {
    value.map_or(Ok(default), |value| {
        value.parse().map_err(|_| invalid(name))
    })
}
/// Encrypted, or not leaving this machine.
fn private(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| {
        url.has_host()
            && (url.scheme() == "https"
                || url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "localhost")))
    })
}
/// A URL that paths can be added to: no user name or password, query or fragment.
fn plain(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}
/// `host:port` or `[v6]:port` on this machine, and nothing else.
fn local_address(address: &str) -> bool {
    let (host, port) = match address.strip_prefix('[') {
        Some(rest) => match rest.split_once("]:") {
            Some((v6, port)) => (
                v6.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback()),
                port,
            ),
            None => return false,
        },
        None => match address.rsplit_once(':') {
            Some((host, port)) => {
                let v4 = host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
                (host == "localhost" || v4, port)
            }
            None => return false,
        },
    };
    let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    host && digits && port.parse::<NonZero<u16>>().is_ok()
}
fn tls(cert: &[u8], key: &[u8]) -> Result<(Option<ServerConfig>, Option<DateTime<Utc>>)> {
    let (cert, key) = crate::tls_materials(cert, key)?;
    let expires = cert.first().and_then(|leaf| not_after(leaf));
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert, key)?;
    config.send_tls13_tickets = 0;
    Ok((Some(config), expires))
}
/// When a certificate (DER) stops being valid: its validity's notAfter, read without a parser of all of X.509. Nothing
/// when it isn't shaped as RFC 5280 says.
fn not_after(der: &[u8]) -> Option<DateTime<Utc>> {
    /// The content of the element `data` starts with, if it has this tag, and what follows it.
    fn element(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&found, rest) = data.split_first()?;
        if found != tag {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let bytes = usize::from(first & 0x7f);
            if !(1..=4).contains(&bytes) || rest.len() < bytes {
                return None;
            }
            let (size, after) = rest.split_at(bytes);
            rest = after;
            size.iter().fold(0, |n, &b| n << 8 | usize::from(b))
        };
        (rest.len() >= length).then(|| rest.split_at(length))
    }
    fn skip(data: &[u8]) -> Option<&[u8]> {
        element(data, *data.first()?).map(|(_, rest)| rest)
    }
    let (certificate, _) = element(der, 0x30)?;
    let (mut tbs, _) = element(certificate, 0x30)?;
    // The version, when it is there; the serial number, the signature's algorithm and the issuer.
    if tbs.first() == Some(&0xa0) {
        tbs = skip(tbs)?;
    }
    for _ in 0..3 {
        tbs = skip(tbs)?;
    }
    let (validity, _) = element(tbs, 0x30)?;
    let after = skip(validity)?;
    let tag = *after.first()?;
    let (time, _) = element(after, tag)?;
    let time = str::from_utf8(time).ok()?.strip_suffix('Z')?;
    // UTCTime has two digits of the year, 1950 to 2049; GeneralizedTime four.
    let (year, rest) = match tag {
        0x17 => {
            let year: i32 = time.get(..2)?.parse().ok()?;
            (
                if year < 50 { 2000 + year } else { 1900 + year },
                time.get(2..)?,
            )
        }
        0x18 => (time.get(..4)?.parse().ok()?, time.get(4..)?),
        _ => return None,
    };
    if rest.len() != 10 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let two = |at: usize| rest.get(at..at + 2)?.parse::<u32>().ok();
    let day = NaiveDate::from_ymd_opt(year, two(0)?, two(2)?)?;
    Some(day.and_hms_opt(two(4)?, two(6)?, two(8)?)?.and_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const REQUIRED: [(&str, &str); 7] = [
        ("MAILGW_MX_HOSTNAME", "mx1.example.net"),
        ("MAILGW_MX_API_URL", "https://api.example.net"),
        ("MAILGW_MX_API_TOKEN", "test-key-test-key-test-key-test-key"),
        ("MAILGW_MX_BUCKET", "inbound"),
        ("MAILGW_MX_REGION", "us-east-2"),
        ("MAILGW_MX_CLAMD_ADDR", "127.0.0.1:3310"),
        ("MAILGW_MX_RSPAMD_URL", "http://127.0.0.1:11333"),
    ];
    fn read(more: &[(&str, &str)]) -> Result<Config> {
        let env: HashMap<_, _> = REQUIRED.into_iter().chain(more.iter().copied()).collect();
        Config::read(|name| {
            let value = env.get(name).map(|value| value.to_string());
            value.ok_or(VarError::NotPresent)
        })
    }
    fn error(more: &[(&str, &str)]) -> String {
        read(more).err().unwrap().to_string()
    }

    #[test]
    fn the_defaults() {
        let config = read(&[]).unwrap();
        assert_eq!(config.bind, Ipv4Addr::LOCALHOST);
        assert_eq!(config.health_bind, Ipv4Addr::LOCALHOST);
        assert_eq!((config.port, config.health_port), (25, 8080));
        assert!(config.tls.is_none());
        assert!(config.store.endpoint.is_none() && !config.store.path_style);
        assert_eq!((config.scan_slots, config.connections), (32, 4096));
        assert_eq!(config.spool_bytes, 2 << 30);
        assert_eq!(config.arriving_bytes, 128 << 20);
        assert_eq!(config.auth_bytes, 256 << 20);
        assert_eq!(config.slow_scans, SlowScans::Defer);
    }
    #[tokio::test]
    async fn configured_scan_mode_is_used_for_message_checks() {
        use super::super::checks::Checks;
        let quarantine = [("MAILGW_MX_SLOW_SCANS", "quarantine")];
        for (settings, weight) in [(&[][..], 1), (&quarantine[..], 3)] {
            let config = read(settings).unwrap();
            let checks = Checks::new(&config, Default::default()).unwrap();
            assert_eq!(checks.slots(21 << 20), weight);
        }
    }

    #[test]
    fn configured_checks_keep_authentication_evidence_when_the_scanner_decides() {
        use super::super::{
            checks::{Checked, Checks, Mail},
            fake::fast,
            scan::tests::{Act, Fakes, action, clamd_says},
            spool::Spool,
        };
        use std::time::Duration;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let scanners = Fakes::start().await;
            let config = read(&[
                ("MAILGW_MX_CLAMD_ADDR", &scanners.clamd_addr),
                ("MAILGW_MX_RSPAMD_URL", &scanners.rspamd_url),
                ("MAILGW_MX_AUTH_BYTES", "64"),
                ("MAILGW_MX_SCAN_SLOTS", "8"),
                ("MAILGW_MX_SLOW_SCANS", "quarantine"),
            ])
            .unwrap();
            let checks = Checks::new(&config, Default::default()).unwrap();
            // No domain to resolve. The official match arrives before the deadline, while the
            // spam scanner is still answering. The completed authentication timings must survive.
            let Act::Say(answer) = action("no action") else {
                unreachable!()
            };
            let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            scanners
                .rspamd
                .script([Act::Trickle(answer, head, Duration::from_millis(500))]);
            scanners
                .clamd
                .script([clamd_says("stream: Eicar-Signature FOUND")]);
            let mut spool = Spool::new("Received: x\r\n".into()).await.unwrap();
            spool
                .write(
                    b"Subject: test\r\n\r\n"
                        .iter()
                        .copied()
                        .chain([b'x'; 64])
                        .collect(),
                )
                .await
                .unwrap();
            let stored = spool.finish().unwrap();
            let mail = Mail {
                id: "mx-0",
                stored: &stored,
                received: "Received: x\r\n".len(),
                froms: 0,
                peer: "127.0.0.1".parse().unwrap(),
                helo: "[127.0.0.1]",
                mail_from: "",
                recipients: &[],
                hostname: "mx.example.net",
            };
            // Hold the disk worker through the first poll so we can observe the live reservation:
            // four of the eight configured check slots belong to one address.
            let (release, held) = std::sync::mpsc::channel::<()>();
            let worker = tokio::task::spawn_blocking(move || held.recv());
            let mut run = std::pin::pin!(checks.run(&mail));
            assert!(futures_util::poll!(run.as_mut()).is_pending());
            assert_eq!(
                checks.auth_bytes(),
                Some((32, 64)),
                "configured authentication share"
            );
            drop(release);
            worker.await.unwrap().unwrap_err();
            let (result, report) = fast(run).await;
            assert!(
                matches!(result, Checked::Virus(_)),
                "official match at the scan deadline: {result:?}"
            );
            assert!(
                report.spf_ms.is_some() && report.dkim_ms.is_some(),
                "authentication times on refusal: {report:?}"
            );
            assert_eq!(checks.auth_bytes(), Some((0, 64)));
        });
    }

    #[test]
    fn token_file_is_read_at_start_and_never_falls_back_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let setting = ("MAILGW_MX_API_TOKEN_FILE", path.to_str().unwrap());
        let token = "local-file-only-synthetic-token-for-test";
        fs::write(&path, token).unwrap();
        let config = read(&[setting, ("MAILGW_MX_API_TOKEN", "")]).unwrap();
        fs::remove_file(path.as_path()).unwrap();
        assert!(
            matches!(config.api_key, super::super::api::RequestKey::Legacy(ref value) if value.as_str() == token)
        );
        assert_eq!(error(&[setting]), "MAILGW_MX_API_TOKEN_FILE can't be read");
    }
    #[test]
    fn the_slot_is_a_or_b_and_the_certificate_says_when_it_expires() {
        assert_eq!(read(&[]).unwrap().slot, None);
        for slot in ["A", "B"] {
            assert_eq!(
                read(&[("MAILGW_MX_SLOT", slot)]).unwrap().slot.as_deref(),
                Some(slot)
            );
        }
        for slot in ["a", "C", "", "AB"] {
            assert_eq!(error(&[("MAILGW_MX_SLOT", slot)]), "Invalid MAILGW_MX_SLOT");
        }
        for (year, month, day) in [(2049, 12, 31), (2050, 1, 2), (2031, 6, 30)] {
            let mut params = rcgen::CertificateParams::new(["mx1.example.net".to_owned()]).unwrap();
            params.not_after = rcgen::date_time_ymd(year, month, day);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            let config = read(&[
                ("MAILGW_CERT_PEM", &cert.pem()),
                ("MAILGW_KEY_PEM", &key.serialize_pem()),
            ])
            .unwrap();
            let expires = NaiveDate::from_ymd_opt(year, month.into(), day.into()).unwrap();
            let expires = expires.and_hms_opt(0, 0, 0).unwrap().and_utc();
            assert_eq!(config.cert_expires, Some(expires));
        }
        assert_eq!(not_after(b"\x30\x03\x30\x01"), None);
        assert_eq!(not_after(&[]), None);
    }
    #[test]
    fn what_is_set_is_used() {
        let config = read(&[
            ("MAILGW_BIND", "0.0.0.0"),
            ("MAILGW_MX_PORT", "2525"),
            ("MAILGW_HEALTH_PORT", "8081"),
            ("MAILGW_MX_S3_ENDPOINT", "http://127.0.0.1:9000"),
            ("MAILGW_MX_SCAN_SLOTS", "1"),
            ("MAILGW_MX_SPOOL_BYTES", "1000"),
            ("MAILGW_MX_ARRIVING_BYTES", "1000000"),
            ("MAILGW_MX_CLAMD_ADDR", "localhost:3311"),
            ("MAILGW_MX_RSPAMD_URL", "https://rspamd.example.net"),
            ("MAILGW_MX_SLOW_SCANS", "quarantine"),
            ("MAILGW_MX_AUTH_BYTES", "2000"),
            ("MAILGW_MX_CONNECTIONS", "10"),
        ])
        .unwrap();
        assert_eq!(config.bind, Ipv4Addr::UNSPECIFIED);
        // Unset, health follows MAILGW_BIND as before.
        assert_eq!(config.health_bind, Ipv4Addr::UNSPECIFIED);
        assert_eq!((config.port, config.health_port), (2525, 8081));
        let apart = read(&[
            ("MAILGW_BIND", "0.0.0.0"),
            ("MAILGW_HEALTH_BIND", "127.0.0.1"),
        ]);
        let apart = apart.unwrap();
        assert_eq!(
            (apart.bind, apart.health_bind),
            (Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST)
        );
        assert!(config.store.endpoint.is_some() && config.store.path_style);
        assert_eq!((config.scan_slots, config.connections), (1, 10));
        assert_eq!(config.spool_bytes, 1000);
        assert_eq!(config.arriving_bytes, 1_000_000);
        assert_eq!(config.clamd_addr, "localhost:3311");
        assert_eq!(config.rspamd_url, "https://rspamd.example.net");
        assert_eq!(config.slow_scans, SlowScans::Quarantine);
        let defer = read(&[("MAILGW_MX_SLOW_SCANS", "defer")]).unwrap();
        assert_eq!(defer.slow_scans, SlowScans::Defer);
        assert_eq!(config.auth_bytes, 2000);
        assert_eq!(
            read(&[("MAILGW_MX_ARRIVING_BYTES", "81920")])
                .unwrap()
                .arriving_bytes,
            session::ARRIVING
        );
    }
    #[test]
    fn what_is_missing_or_wrong_is_named() {
        for (name, _) in REQUIRED {
            assert_eq!(error(&[(name, "")]), format!("{name} is required"));
        }
        for (name, value) in [
            ("MAILGW_MX_HOSTNAME", "mx1 example"),
            ("MAILGW_MX_HOSTNAME", "mx1\r\n"),
            ("MAILGW_BIND", "everywhere"),
            ("MAILGW_HEALTH_BIND", "localhost"),
            ("MAILGW_HEALTH_BIND", "::1"),
            ("MAILGW_MX_PORT", "70000"),
            ("MAILGW_HEALTH_PORT", "x"),
            ("MAILGW_MX_API_URL", "http://api.example.net"),
            ("MAILGW_MX_API_URL", "api.example.net"),
            ("MAILGW_MX_API_TOKEN", "short"),
            ("MAILGW_MX_S3_ENDPOINT", "http://s3.example.net"),
            ("MAILGW_MX_SCAN_SLOTS", "0"),
            ("MAILGW_MX_SCAN_SLOTS", "-1"),
            ("MAILGW_MX_SPOOL_BYTES", "0"),
            ("MAILGW_MX_SPOOL_BYTES", "18446744073709551615"),
            ("MAILGW_MX_ARRIVING_BYTES", "0"),
            // One byte less than one message's charge.
            ("MAILGW_MX_ARRIVING_BYTES", "81919"),
            ("MAILGW_MX_ARRIVING_BYTES", "18446744073709551615"),
            ("MAILGW_MX_ARRIVING_BYTES", "x"),
            ("MAILGW_MX_CONNECTIONS", "0"),
            ("MAILGW_MX_CLAMD_ADDR", "clamd"),
            ("MAILGW_MX_CLAMD_ADDR", ":3310"),
            ("MAILGW_MX_CLAMD_ADDR", "127.0.0.1:0"),
            ("MAILGW_MX_CLAMD_ADDR", "127.0.0.1:+3310"),
            ("MAILGW_MX_CLAMD_ADDR", "127.0.0.1:70000"),
            ("MAILGW_MX_CLAMD_ADDR", "/run/clamd.sock"),
            ("MAILGW_MX_CLAMD_ADDR", "http://127.0.0.1:3310"),
            ("MAILGW_MX_CLAMD_ADDR", "tcp://clamd:3310"),
            ("MAILGW_MX_CLAMD_ADDR", "bad host:3310"),
            ("MAILGW_MX_CLAMD_ADDR", "::1:3310"),
            ("MAILGW_MX_CLAMD_ADDR", "127.0.0.1:3310/x"),
            ("MAILGW_MX_CLAMD_ADDR", " 127.0.0.1:3310"),
            ("MAILGW_MX_CLAMD_ADDR", "[::1]3310"),
            ("MAILGW_MX_CLAMD_ADDR", "[2001:db8::1]:3310"),
            // Mail would leave this machine unencrypted.
            ("MAILGW_MX_CLAMD_ADDR", "clamd:3310"),
            ("MAILGW_MX_CLAMD_ADDR", "192.0.2.1:3310"),
            ("MAILGW_MX_RSPAMD_URL", "rspamd:11333"),
            ("MAILGW_MX_RSPAMD_URL", "ftp://rspamd"),
            ("MAILGW_MX_RSPAMD_URL", "http://rspamd.example.net:11333"),
            ("MAILGW_MX_RSPAMD_URL", "http://192.0.2.1:11333"),
            ("MAILGW_MX_RSPAMD_URL", "http://127.0.0.1:11333/?x=1"),
            ("MAILGW_MX_RSPAMD_URL", "http://127.0.0.1:11333/#a"),
            (
                "MAILGW_MX_RSPAMD_URL",
                "https://user:password@rspamd.example.net",
            ),
            ("MAILGW_MX_RSPAMD_URL", "https://user@rspamd.example.net"),
            ("MAILGW_MX_SLOW_SCANS", ""),
            ("MAILGW_MX_SLOW_SCANS", "on"),
            ("MAILGW_MX_SLOW_SCANS", "Quarantine"),
            ("MAILGW_MX_AUTH_BYTES", "0"),
            ("MAILGW_MX_AUTH_BYTES", "4294967296"),
        ] {
            assert_eq!(error(&[(name, value)]), format!("Invalid {name}"));
        }
    }
    #[test]
    fn the_scanners_may_be_on_this_host_or_behind_https() {
        for clamd in [
            "127.0.0.1:3310",
            "127.1.2.3:3310",
            "[::1]:3310",
            "localhost:3310",
        ] {
            let config = read(&[("MAILGW_MX_CLAMD_ADDR", clamd)]).unwrap();
            assert_eq!(config.clamd_addr, clamd);
        }
        for rspamd in [
            "http://127.0.0.1:11333",
            "http://localhost:11333/",
            "https://rspamd.example.net",
            "https://rspamd.example.net:11333/rspamd",
        ] {
            let config = read(&[("MAILGW_MX_RSPAMD_URL", rspamd)]).unwrap();
            assert_eq!(config.rspamd_url, rspamd);
        }
    }
    #[test]
    fn a_certificate_and_its_key_come_together() {
        tokio_rustls::rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let made = rcgen::generate_simple_self_signed(["mx1.example.net".into()]).unwrap();
        let (cert, key) = (made.cert.pem(), made.signing_key.serialize_pem());
        let (cert, key) = (("MAILGW_CERT_PEM", &*cert), ("MAILGW_KEY_PEM", &*key));
        assert!(read(&[cert, key]).unwrap().tls.is_some());
        assert!(read(&[cert]).is_err());
        assert!(read(&[key]).is_err());
        assert!(read(&[cert, ("MAILGW_KEY_PEM", "not a key")]).is_err());
        assert!(error(&[cert, ("MAILGW_KEY", "/nowhere")]).contains("MAILGW_KEY"));
    }
}
