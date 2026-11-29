//! The environment, validated once at start. Anything invalid stops the process.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::uri::{Authority, Uri};
use tokio_postgres::config::{Host, SslMode};

#[derive(Debug, PartialEq)]
pub struct Config {
    pub listen: SocketAddr,
    /// The TypeScript server's host and port.
    pub upstream: Authority,
    pub header_timeout: Duration,
    /// What this server needs to answer requests itself; without DATABASE_URL every request passes through.
    pub owned: Option<Owned>,
}

/// The names, defaults and limits of api/src/config.ts: both servers must be given the same values.
#[derive(Clone, Debug, PartialEq)]
pub struct Owned {
    pub connection: Connection,
    /// API_RATE_LIMIT_PER_MINUTE.
    pub rate_limit: i32,
    pub account_issuer: String,
    pub multi_tenant: bool,
    pub allowed_subjects: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Connection {
    pub postgres: tokio_postgres::Config,
    pub pool: usize,
}

/// The variable that was refused. Its value is never logged.
#[derive(Debug, PartialEq)]
pub struct Invalid(pub &'static str);

impl Config {
    pub fn load(env: impl Fn(&str) -> Option<OsString>) -> Result<Self, Invalid> {
        let read = |name, default| read(&env, name, default);
        let host: IpAddr = read("HOST", "127.0.0.1")?
            .parse()
            .map_err(|_| Invalid("HOST"))?;
        // Loopback only, for now. The TypeScript server behind this one takes the client's address from its own socket,
        // which is this process, unless it runs as a test fixture: on a public address every caller would share one
        // rate-limit and audit identity. This goes when the two servers have an authenticated way to pass the address.
        if !host.is_loopback() {
            return Err(Invalid("HOST"));
        }
        let port: u16 = read("PORT", "8788")?.parse().map_err(|_| Invalid("PORT"))?;
        let upstream =
            origin(&read("NIGHTMAIL_TS_UPSTREAM", "")?).ok_or(Invalid("NIGHTMAIL_TS_UPSTREAM"))?;
        // Above the API's longest waits: a 30 s long poll (GET /v1/inbound/events, GET /v1/inboxes/{id}/messages) and
        // receiving setup's 100 s of AWS calls (api/src/mailbox/setup.ts).
        let header_timeout: u32 = read("NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS", "130000")?
            .parse()
            .ok()
            .filter(|ms| *ms > 0)
            .ok_or(Invalid("NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS"))?;
        Ok(Self {
            listen: SocketAddr::new(host, port),
            upstream,
            header_timeout: Duration::from_millis(header_timeout.into()),
            owned: owned(&env)?,
        })
    }
}

impl Connection {
    /// Nothing without DATABASE_URL.
    pub fn load(env: impl Fn(&str) -> Option<OsString>) -> Result<Option<Self>, Invalid> {
        let pool = read(&env, "NIGHTMAIL_DB_POOL", "4")?
            .parse()
            .ok()
            .filter(|size| (1..=32).contains(size))
            .ok_or(Invalid("NIGHTMAIL_DB_POOL"))?;
        if env("DATABASE_URL").is_none() {
            return Ok(None);
        }
        let url = read(&env, "DATABASE_URL", "")?;
        let postgres = postgres(&url).ok_or(Invalid("DATABASE_URL"))?;
        Ok(Some(Self { postgres, pool }))
    }
}

fn read(
    env: impl Fn(&str) -> Option<OsString>,
    name: &'static str,
    default: &str,
) -> Result<String, Invalid> {
    match env(name) {
        None => Ok(default.to_owned()),
        Some(value) => value.into_string().map_err(|_| Invalid(name)),
    }
}

fn owned(env: impl Fn(&str) -> Option<OsString>) -> Result<Option<Owned>, Invalid> {
    let rate_limit = read(&env, "API_RATE_LIMIT_PER_MINUTE", "1200")?
        .parse()
        .ok()
        .filter(|limit| (60..=100_000).contains(limit))
        .ok_or(Invalid("API_RATE_LIMIT_PER_MINUTE"))?;
    let issuer = read(&env, "ACCOUNT_ISSUER", "")?;
    let account_issuer = match issuer.trim() {
        // Empty means unset, as in config.ts.
        "" if issuer.is_empty() => "https://account.anoma.ly".to_owned(),
        issuer if https(issuer) => issuer.to_owned(),
        _ => return Err(Invalid("ACCOUNT_ISSUER")),
    };
    let multi_tenant = match read(&env, "MULTI_TENANT", "false")?.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(Invalid("MULTI_TENANT")),
    };
    let mut allowed_subjects: Vec<String> = Vec::new();
    for subject in read(&env, "AUTH_ALLOWED_SUBJECTS", "")?.split(',') {
        let subject = subject.trim();
        if !subject.is_empty() && !allowed_subjects.iter().any(|known| known == subject) {
            allowed_subjects.push(subject.to_owned());
        }
    }
    Ok(Connection::load(&env)?.map(|connection| Owned {
        connection,
        rate_limit,
        account_issuer,
        multi_tenant,
        allowed_subjects,
    }))
}

fn https(text: &str) -> bool {
    text.parse::<Uri>().is_ok_and(|uri| {
        uri.scheme_str() == Some("https") && uri.host().is_some_and(|host| !host.is_empty())
    })
}

/// This server speaks to Postgres without TLS for now, so only to this machine, or where the URL says in so many words that
/// there is no TLS. An address in `hostaddr` is the one connected to, whatever the host says.
fn postgres(url: &str) -> Option<tokio_postgres::Config> {
    if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
        return None;
    }
    let mut config: tokio_postgres::Config = url.parse().ok()?;
    let loopback = |host: &Host| match host {
        Host::Tcp(name) => {
            name == "localhost" || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }
        Host::Unix(_) => false,
    };
    let local = !config.get_hosts().is_empty()
        && config.get_hosts().iter().all(loopback)
        && config.get_hostaddrs().iter().all(IpAddr::is_loopback);
    let allowed = match config.get_ssl_mode() {
        SslMode::Disable => true,
        SslMode::Prefer => local,
        _ => false,
    };
    config.ssl_mode(SslMode::Disable);
    allowed.then_some(config)
}

/// Exactly `http://host:port`: no path (not even a slash), query or credentials.
fn origin(text: &str) -> Option<Authority> {
    let authority = text.parse::<Uri>().ok()?.into_parts().authority?;
    let exact = text == format!("http://{authority}");
    let port = authority.port_u16().is_some_and(|port| port > 0);
    (exact && port && !authority.host().is_empty() && !authority.as_str().contains('@'))
        .then_some(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(vars: &[(&str, &str)]) -> Result<Config, Invalid> {
        Config::load(|name| {
            let found = vars.iter().find(|(key, _)| *key == name)?;
            Some(OsString::from(found.1))
        })
    }
    const UPSTREAM: (&str, &str) = ("NIGHTMAIL_TS_UPSTREAM", "http://127.0.0.1:8787");
    const LOCAL: (&str, &str) = ("DATABASE_URL", "postgres://localhost/db");

    #[test]
    fn defaults() {
        let config = load(&[UPSTREAM]).unwrap();
        assert_eq!(config.listen, "127.0.0.1:8788".parse().unwrap());
        assert_eq!(config.upstream.as_str(), "127.0.0.1:8787");
        assert_eq!(config.header_timeout, Duration::from_secs(130));
        assert_eq!(config.owned, None);
        let owned = load(&[UPSTREAM, LOCAL]).unwrap().owned.unwrap();
        assert_eq!(owned.connection.pool, 4);
        assert_eq!(owned.rate_limit, 1200);
        assert_eq!(owned.account_issuer, "https://account.anoma.ly");
        assert!(!owned.multi_tenant);
        assert!(owned.allowed_subjects.is_empty());
    }

    #[test]
    fn every_variable_is_read() {
        let config = load(&[
            ("HOST", "::1"),
            ("PORT", "9000"),
            ("NIGHTMAIL_TS_UPSTREAM", "http://api.internal:8080"),
            ("NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS", "1500"),
        ])
        .unwrap();
        assert_eq!(config.listen, "[::1]:9000".parse().unwrap());
        assert_eq!(config.upstream.as_str(), "api.internal:8080");
        assert_eq!(config.header_timeout, Duration::from_millis(1500));
        let owned = load(&[
            UPSTREAM,
            ("DATABASE_URL", "postgresql://api:pw@[::1]:6432/nightmail"),
            ("NIGHTMAIL_DB_POOL", "32"),
            ("API_RATE_LIMIT_PER_MINUTE", "10000"),
            ("ACCOUNT_ISSUER", "https://account.example/x"),
            ("MULTI_TENANT", "true"),
            ("AUTH_ALLOWED_SUBJECTS", " b ,a,, b,a "),
        ])
        .unwrap()
        .owned
        .unwrap();
        assert_eq!(owned.connection.pool, 32);
        assert_eq!(owned.connection.postgres.get_ports(), [6432]);
        assert_eq!(owned.connection.postgres.get_dbname(), Some("nightmail"));
        assert_eq!(owned.rate_limit, 10_000);
        assert_eq!(owned.account_issuer, "https://account.example/x");
        assert!(owned.multi_tenant);
        assert_eq!(owned.allowed_subjects, ["b", "a"]);
        let empty = load(&[UPSTREAM, LOCAL, ("ACCOUNT_ISSUER", "")]).unwrap();
        let issuer = empty.owned.unwrap().account_issuer;
        assert_eq!(issuer, "https://account.anoma.ly");
    }

    #[test]
    fn the_database_is_never_reached_in_clear_text_by_accident() {
        for url in [
            "postgres://localhost/db",
            "postgresql://u:p@127.0.0.1:5432/db",
            "postgres://127.8.9.1",
            "postgres://[::1]/db",
            "postgres://localhost,127.0.0.1/db",
            "postgres://localhost/db?hostaddr=127.0.0.1",
            "postgres://localhost/db?sslmode=prefer",
            "postgres://db.example/db?sslmode=disable",
            "postgres://192.0.2.1:6432/db?application_name=api&sslmode=disable",
            "postgres://%2Frun%2Fpostgresql/db?sslmode=disable",
        ] {
            let config = postgres(url).expect(url);
            assert_eq!(config.get_ssl_mode(), SslMode::Disable, "{url}");
        }
        for url in [
            "",
            "localhost",
            "host=localhost",
            "mysql://localhost/db",
            "postgres://",
            "postgres:///db",
            "postgres://db.example/db",
            "postgres://postgres/db",
            "postgres://192.0.2.1/db",
            "postgres://127.0.0.1.example/db",
            "postgres://localhost.example/db",
            "postgres://localhost,db.example/db",
            "postgres://localhost/db?host=db.example",
            "postgres://localhost/db?hostaddr=192.0.2.1",
            "postgres://%2Frun%2Fpostgresql/db",
            "postgres://localhost/db?sslmode=require",
            "postgres://db.example/db?sslmode=require",
            "postgres://db.example/db?sslmode=verify-full",
            "postgres://db.example/db?sslmode=disable&sslmode=prefer",
            "postgres://localhost:port/db",
        ] {
            assert_eq!(postgres(url), None, "{url}");
        }
    }

    #[test]
    fn invalid_values_are_refused() {
        for (name, values) in [
            (
                "HOST",
                &["", "nowhere", "127.0.0.1:80", "0.0.0.0", "::", "192.0.2.1"][..],
            ),
            ("PORT", &["", "-1", "65536", "http"]),
            (
                "NIGHTMAIL_TS_UPSTREAM",
                &[
                    "",
                    "127.0.0.1:8787",
                    "https://127.0.0.1:8787",
                    "http://127.0.0.1",
                    "http://127.0.0.1:0",
                    "http://:8787",
                    "http://127.0.0.1:8787/",
                    "http://127.0.0.1:8787/api",
                    "http://127.0.0.1:8787?a=1",
                    "http://127.0.0.1:8787#a",
                    "http://user:secret@127.0.0.1:8787",
                ],
            ),
            (
                "NIGHTMAIL_UPSTREAM_HEADER_TIMEOUT_MS",
                &["", "0", "-1", "1.5", "soon", "99999999999"],
            ),
            ("DATABASE_URL", &["", "postgres://db.example/db"]),
            ("NIGHTMAIL_DB_POOL", &["", "0", "33", "-1", "four"]),
            (
                "API_RATE_LIMIT_PER_MINUTE",
                &["", "59", "100001", "1200.5", "-60", "many"],
            ),
            (
                "ACCOUNT_ISSUER",
                &[
                    " ",
                    "account.anoma.ly",
                    "http://account.anoma.ly",
                    "https://",
                    "https:///x",
                ],
            ),
            ("MULTI_TENANT", &["", "TRUE", "1", "yes"]),
        ] {
            for value in values {
                let refused = load(&[(name, value), UPSTREAM]);
                assert_eq!(refused, Err(Invalid(name)), "{name}={value:?}");
            }
        }
        assert_eq!(load(&[]), Err(Invalid("NIGHTMAIL_TS_UPSTREAM")));
    }

    #[cfg(unix)]
    #[test]
    fn values_that_are_not_text_are_refused() {
        use std::os::unix::ffi::OsStringExt;
        let refused = Config::load(|_| Some(OsString::from_vec(vec![0xff])));
        assert_eq!(refused, Err(Invalid("HOST")));
    }
}
