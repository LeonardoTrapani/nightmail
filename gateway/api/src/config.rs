//! The environment, validated once at start. Anything invalid stops the process.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::uri::{Authority, Uri};

#[derive(Debug, PartialEq)]
pub struct Config {
    pub listen: SocketAddr,
    /// The TypeScript server's host and port.
    pub upstream: Authority,
    pub header_timeout: Duration,
}

/// The variable that was refused. Its value is never logged.
#[derive(Debug, PartialEq)]
pub struct Invalid(pub &'static str);

impl Config {
    pub fn load(env: impl Fn(&str) -> Option<OsString>) -> Result<Self, Invalid> {
        let read = |name: &'static str, default: &str| match env(name) {
            None => Ok(default.to_owned()),
            Some(value) => value.into_string().map_err(|_| Invalid(name)),
        };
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
        })
    }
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

    #[test]
    fn defaults() {
        let config = load(&[UPSTREAM]).unwrap();
        assert_eq!(config.listen, "127.0.0.1:8788".parse().unwrap());
        assert_eq!(config.upstream.as_str(), "127.0.0.1:8787");
        assert_eq!(config.header_timeout, Duration::from_secs(130));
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
