//! The MX mode's configuration: everything from the environment, checked before anything starts.
use super::store;
use anyhow::{Context, Result, anyhow, ensure};
use std::{env::VarError, fs, net::Ipv4Addr, num::NonZero, str::FromStr};
use tokio::sync::Semaphore;
use tokio_rustls::rustls::ServerConfig;

pub struct Config {
    pub hostname: String,
    pub bind: Ipv4Addr,
    pub port: u16,
    pub health_port: u16,
    /// Without a certificate STARTTLS isn't offered.
    pub tls: Option<ServerConfig>,
    pub api_url: String,
    pub api_token: String,
    pub store: store::Config,
    /// Messages being checked, stored or recorded at once.
    pub scan_slots: usize,
    /// Bytes of messages on disk at once.
    pub spool_bytes: usize,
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
        let tls = match (
            pem("MAILGW_CERT_PEM", "MAILGW_CERT")?,
            pem("MAILGW_KEY_PEM", "MAILGW_KEY")?,
        ) {
            (Some(cert), Some(key)) => Some(tls(&cert, &key)?),
            (None, None) => None,
            _ => {
                return Err(anyhow!(
                    "a certificate needs its key, and a key its certificate"
                ));
            }
        };
        let api_url = required("MAILGW_MX_API_URL")?;
        ensure!(private(&api_url), invalid("MAILGW_MX_API_URL"));
        let api_token = required("MAILGW_MX_API_TOKEN")?;
        ensure!(api_token.len() >= 32, invalid("MAILGW_MX_API_TOKEN"));
        let endpoint = optional("MAILGW_MX_S3_ENDPOINT")?;
        ensure!(
            endpoint.as_deref().is_none_or(private),
            invalid("MAILGW_MX_S3_ENDPOINT")
        );
        let spool_bytes = optional("MAILGW_MX_SPOOL_BYTES")?;
        let spool_bytes = number("MAILGW_MX_SPOOL_BYTES", spool_bytes, 2 << 30)?;
        ensure!(
            (1..=Semaphore::MAX_PERMITS).contains(&spool_bytes),
            invalid("MAILGW_MX_SPOOL_BYTES")
        );
        Ok(Self {
            hostname,
            bind: number("MAILGW_BIND", optional("MAILGW_BIND")?, Ipv4Addr::LOCALHOST)?,
            port: number("MAILGW_MX_PORT", optional("MAILGW_MX_PORT")?, 25)?,
            health_port: number("MAILGW_HEALTH_PORT", optional("MAILGW_HEALTH_PORT")?, 8080)?,
            tls,
            api_url,
            api_token,
            store: store::Config {
                bucket: required("MAILGW_MX_BUCKET")?,
                region: required("MAILGW_MX_REGION")?,
                path_style: endpoint.is_some(),
                endpoint,
            },
            scan_slots: number(
                "MAILGW_MX_SCAN_SLOTS",
                optional("MAILGW_MX_SCAN_SLOTS")?,
                NonZero::<u16>::MIN.saturating_add(31),
            )?
            .get()
            .into(),
            spool_bytes,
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
fn tls(cert: &[u8], key: &[u8]) -> Result<ServerConfig> {
    let (cert, key) = crate::tls_materials(cert, key)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert, key)?;
    config.send_tls13_tickets = 0;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const REQUIRED: [(&str, &str); 5] = [
        ("MAILGW_MX_HOSTNAME", "mx1.example.net"),
        ("MAILGW_MX_API_URL", "https://api.example.net"),
        ("MAILGW_MX_API_TOKEN", "test-key-test-key-test-key-test-key"),
        ("MAILGW_MX_BUCKET", "inbound"),
        ("MAILGW_MX_REGION", "us-east-2"),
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
        assert_eq!((config.port, config.health_port), (25, 8080));
        assert!(config.tls.is_none());
        assert!(config.store.endpoint.is_none() && !config.store.path_style);
        assert_eq!((config.scan_slots, config.connections), (32, 4096));
        assert_eq!(config.spool_bytes, 2 << 30);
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
            ("MAILGW_MX_CONNECTIONS", "10"),
        ])
        .unwrap();
        assert_eq!(config.bind, Ipv4Addr::UNSPECIFIED);
        assert_eq!((config.port, config.health_port), (2525, 8081));
        assert!(config.store.endpoint.is_some() && config.store.path_style);
        assert_eq!((config.scan_slots, config.connections), (1, 10));
        assert_eq!(config.spool_bytes, 1000);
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
            ("MAILGW_MX_CONNECTIONS", "0"),
        ] {
            assert_eq!(error(&[(name, value)]), format!("Invalid {name}"));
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
