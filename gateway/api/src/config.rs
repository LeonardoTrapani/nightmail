//! The environment, validated once at start. Anything invalid stops the process.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::uri::{Authority, Uri};
use serde_json::Value;
use tokio_postgres::config::{Host, SslMode, SslNegotiation};
use tokio_rustls::rustls::pki_types::ServerName;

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
    pub senders: bool,
    pub allowed_subjects: Vec<String>,
    /// NIGHTMAIL_RS_SENDS=self-hosted-simulated: this server answers the sends it owns (routes.rs).
    pub sends: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Connection {
    /// TLS (SslMode::Require, always verified) or none (SslMode::Disable): never anything in between.
    pub postgres: tokio_postgres::Config,
    pub pool: usize,
    pub statements: Statements,
    /// NIGHTMAIL_DB_IDLE_MS: how long an idle connection is kept, node-postgres's idleTimeoutMillis (30 s,
    /// api/src/adapters/node.ts).
    pub idle: Duration,
    /// NIGHTMAIL_DB_LIFETIME_MS: how long a connection is used at most from its start (30 minutes). node-postgres keeps one
    /// for as long as it works.
    pub lifetime: Duration,
}

/// NIGHTMAIL_DB_STATEMENTS: how the request statements are sent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Statements {
    /// "unnamed", the default and the production choice, through PgBouncer: parse, bind and execute in one round trip,
    /// nothing named.
    Unnamed,
    /// "prepared", a comparison mode for direct connections (port 5432): each request statement is prepared once per
    /// connection with its declared types and executed by name from then on.
    Prepared,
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
        // The origin's TLS terminator and Node upstream live on the same host.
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
        let mut connection = Self::load_unbounded(env)?;
        if let Some(connection) = connection.as_mut() {
            apply_statement_timeout(&mut connection.postgres, crate::db::READ_STATEMENT_TIMEOUT);
        }
        Ok(connection)
    }

    fn load_unbounded(env: impl Fn(&str) -> Option<OsString>) -> Result<Option<Self>, Invalid> {
        let pool = read(&env, "NIGHTMAIL_DB_POOL", "4")?
            .parse()
            .ok()
            .filter(|size| (1..=32).contains(size))
            .ok_or(Invalid("NIGHTMAIL_DB_POOL"))?;
        let millis = |name, default| {
            read(&env, name, default)?
                .parse::<u32>()
                .ok()
                .filter(|ms| *ms >= 1000)
                .map(|ms| Duration::from_millis(ms.into()))
                .ok_or(Invalid(name))
        };
        let idle = millis("NIGHTMAIL_DB_IDLE_MS", "30000")?;
        let lifetime = millis("NIGHTMAIL_DB_LIFETIME_MS", "1800000")?;
        let statements = match read(&env, "NIGHTMAIL_DB_STATEMENTS", "unnamed")?.as_str() {
            "unnamed" => Statements::Unnamed,
            "prepared" => Statements::Prepared,
            _ => return Err(Invalid("NIGHTMAIL_DB_STATEMENTS")),
        };
        if env("DATABASE_URL").is_none() {
            return Ok(None);
        }
        let url = read(&env, "DATABASE_URL", "")?;
        let postgres = postgres(&url).ok_or(Invalid("DATABASE_URL"))?;
        // A named statement behind a transaction pooler that does not track them can be bound on a server connection where
        // another client gave a different statement the same name. 6432 is the pooler's port (PgBouncer's, and PlanetScale's).
        if statements == Statements::Prepared && postgres.get_ports().contains(&6432) {
            return Err(Invalid("NIGHTMAIL_DB_STATEMENTS"));
        }
        Ok(Some(Self {
            postgres,
            pool,
            statements,
            idle,
            lifetime,
        }))
    }
}

/// NIGHTMAIL_MAX_CONNECTIONS: client connections served at once, 1,024 unless set (1 to 65,536). Each can hold one more
/// descriptor to the upstream, so the process needs about twice as many file descriptors, plus the pool's.
pub fn max_connections(env: impl Fn(&str) -> Option<OsString>) -> Result<usize, Invalid> {
    read(&env, "NIGHTMAIL_MAX_CONNECTIONS", "1024")?
        .parse()
        .ok()
        .filter(|cap| (1..=65_536).contains(cap))
        .ok_or(Invalid("NIGHTMAIL_MAX_CONNECTIONS"))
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
    let senders = match read(&env, "NIGHTMAIL_SENDERS", "off")?.as_str() {
        "on" => multi_tenant,
        "off" => false,
        _ => return Err(Invalid("NIGHTMAIL_SENDERS")),
    };
    let mut allowed_subjects: Vec<String> = Vec::new();
    for subject in read(&env, "AUTH_ALLOWED_SUBJECTS", "")?.split(',') {
        let subject = subject.trim();
        if !subject.is_empty() && !allowed_subjects.iter().any(|known| known == subject) {
            allowed_subjects.push(subject.to_owned());
        }
    }
    let mut connection = Connection::load_unbounded(&env)?;
    let sends = sends(&env, connection.is_some())?;
    if let Some(connection) = connection.as_mut() {
        let timeout = if sends {
            crate::db::SEND_STATEMENT_TIMEOUT
        } else {
            crate::db::READ_STATEMENT_TIMEOUT
        };
        apply_statement_timeout(&mut connection.postgres, timeout);
    }
    Ok(connection.map(|connection| Owned {
        connection,
        rate_limit,
        account_issuer,
        multi_tenant,
        senders,
        allowed_subjects,
        sends,
    }))
}

const SENDS: &str = "NIGHTMAIL_RS_SENDS";

/// NIGHTMAIL_RS_SENDS: unset, every send passes through and nothing below is read. "self-hosted-simulated" needs the
/// database, and refuses to start where TypeScript would give its admission a policy other than the generated one
/// (fixtures/send/policy.json startup): a mode setting outside its defaults (MULTI_TENANT and ENABLE_LIVE_SES unset or
/// "false"), or a refused setting present with any value, empty included. Any other value refuses to start.
fn sends(env: &impl Fn(&str) -> Option<OsString>, database: bool) -> Result<bool, Invalid> {
    let Some(value) = env(SENDS) else {
        return Ok(false);
    };
    // Every key of the generated policy must be one this server says how it keeps (admit.rs POLICY_KEYS).
    let handled = crate::admit::POLICY.as_ref().is_some_and(|policy| {
        policy.keys().all(|key| {
            crate::admit::POLICY_KEYS
                .iter()
                .any(|(known, _)| known == key)
        })
    });
    if value != "self-hosted-simulated" || !database || !handled {
        return Err(Invalid(SENDS));
    }
    let file: Value =
        serde_json::from_str(crate::admit::POLICY_FILE).map_err(|_| Invalid(SENDS))?;
    let startup = &file["startup"];
    let (Some(modes), Some(refused)) = (startup["mode"].as_object(), startup["refuse"].as_object())
    else {
        return Err(Invalid(SENDS));
    };
    for (name, mode) in modes {
        let defaults = mode["default"].as_array().ok_or(Invalid(SENDS))?;
        let default = |text: &str| defaults.iter().any(|value| value == text);
        let kept = match env(name) {
            None => default("(absent)"),
            Some(value) => value
                .to_str()
                .is_some_and(|value| value != "(absent)" && default(value)),
        };
        if !kept {
            return Err(named(name));
        }
    }
    match refused.keys().find(|name| env(name).is_some()) {
        Some(name) => Err(named(name)),
        None => Ok(true),
    }
}

/// The variable a start-up rule of the fixture names. Once per process, on the way out.
fn named(name: &str) -> Invalid {
    Invalid(Box::leak(name.to_owned().into_boxed_str()))
}

fn https(text: &str) -> bool {
    text.parse::<Uri>().is_ok_and(|uri| {
        uri.scheme_str() == Some("https") && uri.host().is_some_and(|host| !host.is_empty())
    })
}

/// DATABASE_URL. TLS ("require" or "verify-full", the same here) always verifies the server's chain against the built-in roots
/// and its host name, and never falls back to clear text. Without TLS only to this machine, or where the URL says in so many
/// words that there is none ("disable"). An address in `hostaddr` is the one connected to, whatever the host says; with TLS
/// the host is the name verified. sslrootcert=system is the built-in roots and, as in libpq, makes verify-full the default.
/// TLS is asked for the Postgres way; sslnegotiation=direct is refused, because nothing here would check the server's ALPN
/// answer.
fn postgres(url: &str) -> Option<tokio_postgres::Config> {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))?;
    // The TLS parameters are read here (tokio-postgres knows no verify-full or sslrootcert); the rest goes to tokio-postgres,
    // split where its parser splits: the parameters start at the first `?` after the credentials.
    let after_credentials = rest.find('@').map_or(0, |at| at + 1);
    let start = rest[after_credentials..]
        .find('?')
        .map_or(rest.len(), |at| after_credentials + at);
    let (base, query) = rest.split_at(start);
    let (mut mode, mut root, mut negotiation) = (None, None, None);
    let mut kept = String::new();
    let pairs = query.strip_prefix('?').filter(|pairs| !pairs.is_empty());
    for pair in pairs.into_iter().flat_map(|pairs| pairs.split('&')) {
        let (key, value) = pair.split_once('=')?;
        let slot = match decode(key)?.as_str() {
            "sslmode" => &mut mode,
            "sslrootcert" => &mut root,
            "sslnegotiation" => &mut negotiation,
            // sslcert, sslkey and every other TLS parameter are unknown to tokio-postgres, which refuses them.
            _ => {
                kept.push(if kept.is_empty() { '?' } else { '&' });
                kept.push_str(pair);
                continue;
            }
        };
        // Said twice is refused, whatever the two say.
        if slot.replace(decode(value)?).is_some() {
            return None;
        }
    }
    let mut config: tokio_postgres::Config = format!("postgres://{base}{kept}").parse().ok()?;
    let loopback = |host: &Host| match host {
        Host::Tcp(name) => {
            name == "localhost" || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }
        Host::Unix(_) => false,
    };
    // Every host a name the certificate must carry: no socket path, no bare hostaddr.
    let named = |host: &Host| matches!(host, Host::Tcp(name) if ServerName::try_from(name.as_str()).is_ok());
    let hosts = config.get_hosts();
    let local = !hosts.is_empty()
        && hosts.iter().all(loopback)
        && config.get_hostaddrs().iter().all(IpAddr::is_loopback);
    let verifiable = !hosts.is_empty() && hosts.iter().all(named);
    let system = match root.as_deref() {
        None => false,
        Some("system") => true,
        Some(_) => return None,
    };
    let tls = match (mode.as_deref(), system) {
        (Some("require" | "verify-full"), _) | (None, true) => true,
        (Some("disable"), false) => false,
        (None | Some("prefer"), false) if local => false,
        _ => return None,
    };
    let asked_first = matches!(negotiation.as_deref(), None | Some("postgres"));
    if !asked_first || tls && !verifiable {
        return None;
    }
    config.ssl_mode(if tls {
        SslMode::Require
    } else {
        SslMode::Disable
    });
    config.ssl_negotiation(SslNegotiation::Postgres);
    Some(config)
}

/// Applies a session `statement_timeout` via startup `options` on direct connections so Postgres cancels slow
/// queries before the client deadline. Skipped on transaction-pooler port 6432 (PgBouncer rejects unknown startup
/// parameters with 08P01; set `statement_timeout` on the database role there) and when `DATABASE_URL` already sets it.
fn apply_statement_timeout(postgres: &mut tokio_postgres::Config, timeout: Duration) {
    if postgres.get_ports().contains(&6432) {
        return;
    }
    let flag = format!("-c statement_timeout={}", timeout.as_millis());
    match postgres.get_options() {
        Some(existing) if has_statement_timeout(existing) => {}
        Some(existing) if !existing.trim().is_empty() => {
            let combined = format!("{existing} {flag}");
            postgres.options(combined);
        }
        _ => {
            postgres.options(flag);
        }
    }
}

fn has_statement_timeout(options: &str) -> bool {
    options.split_ascii_whitespace().any(|token| {
        let name = token.trim_start_matches('-');
        let name = name
            .strip_prefix('c')
            .filter(|rest| !rest.is_empty())
            .unwrap_or(name);
        name.starts_with("statement_timeout=") || name.starts_with("statement-timeout=")
    })
}

/// Percent-decoding as tokio-postgres's URL parser does it: a `%` without two hex digits is itself.
fn decode(text: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let digit = |at: usize| {
            tail.get(at)
                .and_then(|digit| char::from(*digit).to_digit(16))
        };
        match (byte, digit(0), digit(1)) {
            (b'%', Some(high), Some(low)) => {
                decoded.push(u8::try_from(high * 16 + low).ok()?);
                rest = &tail[2..];
            }
            _ => {
                decoded.push(byte);
                rest = tail;
            }
        }
    }
    String::from_utf8(decoded).ok()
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
            ("NIGHTMAIL_SENDERS", "on"),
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
        assert!(owned.senders);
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
            "postgres://localhost/db?sslnegotiation=postgres",
            "postgres://localhost/db?ssl%6Dode=%64isable",
            "postgres://localhost/db?",
        ] {
            let config = postgres(url).expect(url);
            assert_eq!(config.get_ssl_mode(), SslMode::Disable, "{url}");
            assert_eq!(config.get_ssl_negotiation(), SslNegotiation::Postgres);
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
            "postgres://db.example/db?sslmode=prefer",
            "postgres://db.example/db?sslmode=disable&sslmode=prefer",
            "postgres://localhost:port/db",
        ] {
            assert_eq!(postgres(url), None, "{url}");
        }
    }

    #[test]
    fn tls_is_verified_for_every_host_and_never_optional() {
        for url in [
            "postgres://db.example/db?sslmode=require",
            "postgres://db.example/db?sslmode=verify-full",
            "postgres://localhost/db?sslmode=require",
            "postgres://127.0.0.1:6432/db?sslmode=verify-full",
            "postgres://[2001:db8::1]/db?sslmode=require",
            // PlanetScale's documented form.
            "postgresql://u:p@db.example:5432/postgres?sslmode=verify-full&sslrootcert=system",
            "postgres://db.example/db?sslrootcert=system&sslmode=require",
            // As in libpq: the system roots make verify-full the default.
            "postgres://db.example/db?sslrootcert=system",
            "postgres://localhost/db?sslrootcert=system",
            "postgres://db.example/db?ssl%6Dode=verify%2Dfull",
            "postgres://db.example/db?sslrootcert=%73ystem",
            "postgres://db.example,db2.example:6432/db?sslmode=require",
            "postgres://db.example/db?sslmode=require&host=db2.example",
            "postgres://db.example/db?hostaddr=192.0.2.1&sslmode=require",
            "postgres://u:p%3F%26@db.example/db?application_name=a%3Db&sslmode=require",
            "postgres://u:p?w@db.example/db?sslmode=require",
            "postgres://db.example/db?sslmode=require&sslnegotiation=postgres",
        ] {
            let config = postgres(url).expect(url);
            assert_eq!(config.get_ssl_mode(), SslMode::Require, "{url}");
            assert_eq!(config.get_ssl_negotiation(), SslNegotiation::Postgres);
        }
        let kept = postgres("postgres://u:p%3F%26@db.example/db?application_name=a%3Db&sslmode=require&connect_timeout=5").unwrap();
        assert_eq!(kept.get_password(), Some(&b"p?&"[..]));
        assert_eq!(kept.get_application_name(), Some("a=b"));
        assert_eq!(kept.get_connect_timeout(), Some(&Duration::from_secs(5)));
        let raw = postgres("postgres://u:p?w@db.example/db?sslmode=require").unwrap();
        assert_eq!(raw.get_password(), Some(&b"p?w"[..]));
        assert_eq!(raw.get_hosts(), [Host::Tcp("db.example".into())]);
        let addressed =
            postgres("postgres://db.example/db?hostaddr=192.0.2.1&sslmode=require").unwrap();
        assert_eq!(
            addressed.get_hostaddrs(),
            ["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        for url in [
            // Modes this server does not have, or does not spell that way.
            "postgres://db.example/db?sslmode=allow",
            "postgres://db.example/db?sslmode=verify-ca",
            "postgres://db.example/db?sslmode=REQUIRE",
            "postgres://db.example/db?sslmode=require%20",
            "postgres://db.example/db?sslmode=",
            "postgres://db.example/db?sslmode",
            "postgres://db.example/db?sslmode=%FF",
            // Said twice.
            "postgres://db.example/db?sslmode=require&sslmode=require",
            "postgres://db.example/db?sslmode=require&ssl%6Dode=disable",
            "postgres://db.example/db?sslrootcert=system&sslrootcert=system",
            "postgres://db.example/db?sslmode=require&sslnegotiation=direct&sslnegotiation=direct",
            // Trust other than the built-in roots, or a client certificate.
            "postgres://localhost/db?sslrootcert=/some/file",
            "postgres://db.example/db?sslmode=require&sslrootcert=/etc/ssl/ca.pem",
            "postgres://db.example/db?sslmode=require&sslrootcert=System",
            "postgres://db.example/db?sslmode=require&sslrootcert=",
            "postgres://db.example/db?sslmode=require&sslcert=/c.pem",
            "postgres://db.example/db?sslmode=require&sslkey=/k.pem",
            "postgres://db.example/db?sslmode=require&sslpassword=x",
            "postgres://db.example/db?sslmode=require&sslcrl=/crl.pem",
            "postgres://db.example/db?sslmode=require&sslsni=0",
            "postgres://db.example/db?requiressl=1",
            // The system roots with a mode that does not verify.
            "postgres://localhost/db?sslmode=disable&sslrootcert=system",
            "postgres://localhost/db?sslmode=prefer&sslrootcert=system",
            // TLS first, with no request for it: not offered.
            "postgres://db.example/db?sslmode=require&sslnegotiation=direct",
            "postgres://db.example/db?sslnegotiation=direct&sslrootcert=system",
            "postgres://db.example/db?sslmode=require&sslnegotiation=%64irect",
            "postgres://localhost/db?sslnegotiation=direct",
            "postgres://localhost/db?sslmode=disable&sslnegotiation=direct",
            "postgres://db.example/db?sslmode=require&sslnegotiation=Direct",
            "postgres://db.example/db?sslmode=require&sslnegotiation=",
            // No name to verify.
            "postgres://%2Frun%2Fpostgresql/db?sslmode=require",
            "postgres://localhost,%2Frun%2Fpostgresql/db?sslmode=require",
            "postgres:///db?hostaddr=192.0.2.1&sslmode=require",
            "postgres:///db?hostaddr=127.0.0.1&sslmode=require",
            "postgres://db..example/db?sslmode=require",
            // Malformed parameters.
            "postgres://db.example/db?sslmode=require&",
            "postgres://db.example/db?&sslmode=require",
        ] {
            assert_eq!(postgres(url), None, "{url}");
        }
    }

    #[test]
    fn statements_are_unnamed_unless_prepared_is_asked_for() {
        let mode = |vars: &[(&str, &str)]| {
            load(vars).map(|config| config.owned.unwrap().connection.statements)
        };
        assert_eq!(mode(&[UPSTREAM, LOCAL]), Ok(Statements::Unnamed));
        let unnamed = ("NIGHTMAIL_DB_STATEMENTS", "unnamed");
        assert_eq!(mode(&[UPSTREAM, LOCAL, unnamed]), Ok(Statements::Unnamed));
        let prepared = ("NIGHTMAIL_DB_STATEMENTS", "prepared");
        assert_eq!(mode(&[UPSTREAM, LOCAL, prepared]), Ok(Statements::Prepared));
        // Never through the pooler's port, whichever of the hosts has it.
        for url in [
            "postgres://localhost:6432/db",
            "postgres://localhost:5432,localhost:6432/db",
            "postgres://db.example/db?sslmode=require&port=6432",
        ] {
            let pooled = ("DATABASE_URL", url);
            let refused = mode(&[UPSTREAM, pooled, prepared]);
            assert_eq!(refused, Err(Invalid("NIGHTMAIL_DB_STATEMENTS")), "{url}");
            assert_eq!(mode(&[UPSTREAM, pooled]), Ok(Statements::Unnamed));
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
                "NIGHTMAIL_DB_STATEMENTS",
                &["", "fast", "Prepared", "named", "unnamed "],
            ),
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

    const SENDS_ON: (&str, &str) = ("NIGHTMAIL_RS_SENDS", "self-hosted-simulated");

    fn startup() -> Value {
        let file: Value = serde_json::from_str(crate::admit::POLICY_FILE).unwrap();
        file["startup"].clone()
    }

    fn sends(vars: &[(&str, &str)]) -> Result<bool, Invalid> {
        let mut all = vec![UPSTREAM, LOCAL];
        all.extend_from_slice(vars);
        load(&all).map(|config| config.owned.unwrap().sends)
    }

    #[test]
    fn sends_are_off_unless_asked_for_and_then_need_the_database() {
        assert_eq!(sends(&[]), Ok(false));
        assert_eq!(sends(&[SENDS_ON]), Ok(true));
        assert_eq!(
            load(&[UPSTREAM, SENDS_ON]),
            Err(Invalid("NIGHTMAIL_RS_SENDS"))
        );
        for value in [
            "",
            "on",
            "true",
            "Self-hosted-simulated",
            "self-hosted-simulated ",
            "self-hosted",
            "hosted",
        ] {
            assert_eq!(
                sends(&[("NIGHTMAIL_RS_SENDS", value)]),
                Err(Invalid("NIGHTMAIL_RS_SENDS")),
                "{value:?}"
            );
        }
        // Off, none of the start-up rules is read: today's behaviour.
        let mut every = vec![("MULTI_TENANT", "true"), ("ENABLE_LIVE_SES", "true")];
        for name in startup()["refuse"].as_object().unwrap().keys() {
            every.push((String::leak(name.clone()), "1"));
        }
        assert_eq!(sends(&every), Ok(false));
    }

    /// Generated from policy.json: every value outside a mode's defaults refuses, every default starts.
    #[test]
    fn each_mode_setting_starts_only_at_its_defaults() {
        let modes = startup()["mode"].as_object().unwrap().clone();
        for name in ["MULTI_TENANT", "ENABLE_LIVE_SES"] {
            assert!(modes.contains_key(name), "{name}");
        }
        for (name, mode) in &modes {
            let name: &'static str = String::leak(name.clone());
            for value in mode["other"].as_object().unwrap().keys() {
                assert_eq!(
                    sends(&[SENDS_ON, (name, value)]),
                    Err(Invalid(name)),
                    "{name}={value:?}"
                );
            }
            for value in mode["default"].as_array().unwrap() {
                let value = value.as_str().unwrap();
                let vars: &[(&str, &str)] = if value == "(absent)" {
                    &[SENDS_ON]
                } else {
                    &[SENDS_ON, (name, value)]
                };
                assert_eq!(sends(vars), Ok(true), "{name}={value:?}");
            }
        }
    }

    /// Generated from policy.json: a refused setting stops the start with its example and with an empty value; an ignored
    /// one does not.
    #[test]
    fn refused_settings_stop_the_start_and_ignored_ones_do_not() {
        let startup = startup();
        let refused = startup["refuse"].as_object().unwrap();
        assert!(!refused.is_empty());
        for (name, rule) in refused {
            let name: &'static str = String::leak(name.clone());
            for value in [rule["example"].as_str().unwrap(), ""] {
                assert_eq!(
                    sends(&[SENDS_ON, (name, value)]),
                    Err(Invalid(name)),
                    "{name}={value:?}"
                );
            }
        }
        let ignored = startup["ignored"].as_object().unwrap();
        assert!(!ignored.is_empty());
        for name in ignored.keys() {
            for value in ["", "true", "https://mail.example.org"] {
                assert_eq!(
                    sends(&[SENDS_ON, (name, value)]),
                    Ok(true),
                    "{name}={value:?}"
                );
            }
        }
        // Every setting that feeds the policy is a mode, refused or ignored: none is left undecided.
        let file: Value = serde_json::from_str(crate::admit::POLICY_FILE).unwrap();
        for (key, names) in file["settings"].as_object().unwrap() {
            let Some(names) = names.as_array() else {
                continue;
            };
            for name in names {
                let name = name.as_str().unwrap();
                let decided = ["mode", "refuse", "ignored"]
                    .iter()
                    .any(|kind| startup[kind].get(name).is_some());
                assert!(
                    decided,
                    "policy.{key} is fed by {name}, which no start-up rule names"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn values_that_are_not_text_are_refused() {
        use std::os::unix::ffi::OsStringExt;
        let refused = Config::load(|_| Some(OsString::from_vec(vec![0xff])));
        assert_eq!(refused, Err(Invalid("HOST")));
    }

    #[test]
    fn idle_connections_and_old_ones_end() {
        let load = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = [("DATABASE_URL", "postgres://api@127.0.0.1/db")]
                .iter()
                .chain(vars)
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            Connection::load(move |name| {
                vars.iter()
                    .find(|(known, _)| known == name)
                    .map(|(_, value)| value.into())
            })
            .map(|connection| connection.map(|c| (c.idle, c.lifetime)))
        };
        let (s, m) = (Duration::from_secs, |minutes: u64| {
            Duration::from_secs(60 * minutes)
        });
        assert_eq!(load(&[]), Ok(Some((s(30), m(30)))));
        let set = [
            ("NIGHTMAIL_DB_IDLE_MS", "1000"),
            ("NIGHTMAIL_DB_LIFETIME_MS", "60000"),
        ];
        assert_eq!(load(&set), Ok(Some((s(1), m(1)))));
        for name in ["NIGHTMAIL_DB_IDLE_MS", "NIGHTMAIL_DB_LIFETIME_MS"] {
            for refused in ["999", "0", "-1", "", "5s", "4294967296"] {
                assert_eq!(
                    load(&[(name, refused)]),
                    Err(Invalid(name)),
                    "{name}={refused}"
                );
            }
        }
    }

    #[test]
    fn the_connection_cap_is_1024_unless_set() {
        let cap = |value: Option<&str>| {
            max_connections(|name| {
                assert_eq!(name, "NIGHTMAIL_MAX_CONNECTIONS");
                value.map(OsString::from)
            })
        };
        assert_eq!(cap(None), Ok(1024));
        assert_eq!(cap(Some("1")), Ok(1));
        assert_eq!(cap(Some("65536")), Ok(65_536));
        for refused in ["0", "65537", "-1", "", "1k"] {
            assert_eq!(
                cap(Some(refused)),
                Err(Invalid("NIGHTMAIL_MAX_CONNECTIONS"))
            );
        }
    }

    #[test]
    fn direct_connections_set_statement_timeout_and_pooler_or_explicit_values_are_left_alone() {
        let opts = |vars: &[(&str, &str)]| {
            load(vars)
                .unwrap()
                .owned
                .unwrap()
                .connection
                .postgres
                .get_options()
                .map(str::to_owned)
        };
        assert_eq!(
            opts(&[UPSTREAM, LOCAL]).as_deref(),
            Some("-c statement_timeout=4500")
        );
        assert_eq!(
            opts(&[
                UPSTREAM,
                LOCAL,
                ("NIGHTMAIL_RS_SENDS", "self-hosted-simulated")
            ])
            .as_deref(),
            Some("-c statement_timeout=14000")
        );
        assert_eq!(
            opts(&[
                UPSTREAM,
                (
                    "DATABASE_URL",
                    "postgres://localhost/db?options=-c%20jit%3Doff"
                )
            ])
            .as_deref(),
            Some("-c jit=off -c statement_timeout=4500")
        );
        for explicit in [
            "-c statement_timeout=1234",
            "-cstatement_timeout=0",
            "--statement-timeout=2500",
        ] {
            let encoded = explicit.replace(' ', "%20").replace('=', "%3D");
            let url = format!("postgres://localhost/db?options={encoded}");
            assert_eq!(
                opts(&[UPSTREAM, ("DATABASE_URL", &url)]).as_deref(),
                Some(explicit)
            );
        }
        assert_eq!(
            opts(&[UPSTREAM, ("DATABASE_URL", "postgres://localhost:6432/db")]),
            None
        );
    }
}
