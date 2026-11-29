//! One JSON object per line on stdout, with the fields of api/src/log.ts. Never log headers, bodies, query strings or
//! addresses.

use std::fmt;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

pub fn init(deploy_sha: Option<&str>) {
    tracing_subscriber::fmt()
        .event_format(JsonLine {
            deploy: deploy(deploy_sha),
        })
        .init();
}

/// As log.ts setLogContext: a commit, cut to 12 characters; anything else is left out.
fn deploy(sha: Option<&str>) -> Option<String> {
    let sha = sha?;
    let hex = sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (hex && (7..=40).contains(&sha.len())).then(|| sha.chars().take(12).collect())
}

struct JsonLine {
    deploy: Option<String>,
}

impl<S, N> FormatEvent<S, N> for JsonLine
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut timestamp = String::new();
        SystemTime.format_time(&mut Writer::new(&mut timestamp))?;
        let mut line = Map::new();
        let level = event.metadata().level().as_str().to_lowercase();
        line.insert("level".into(), level.into());
        line.insert("timestamp".into(), timestamp.into());
        line.insert("service".into(), "api-rs".into());
        if let Some(deploy) = &self.deploy {
            line.insert("deploy".into(), deploy.as_str().into());
        }
        event.record(&mut Fields(&mut line));
        writeln!(writer, "{}", Value::Object(line))
    }
}

struct Fields<'a>(&'a mut Map<String, Value>);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0
            .insert(field.name().into(), format!("{value:?}").into());
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().into(), value.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek};

    #[test]
    fn lines_carry_the_fields_of_the_typescript_log() {
        let file = std::env::temp_dir().join(format!("nightmail-api-log-{}", uuid::Uuid::new_v4()));
        let mut out = std::fs::File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&file)
            .unwrap();
        let subscriber = tracing_subscriber::fmt()
            .event_format(JsonLine {
                deploy: deploy(Some("0123456789abcdef")),
            })
            .with_writer(std::sync::Mutex::new(out.try_clone().unwrap()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(event = "request", status = 503_u16, durationMs = 12_u64);
        });
        let mut text = String::new();
        out.rewind().unwrap();
        out.read_to_string(&mut text).unwrap();
        std::fs::remove_file(file).unwrap();
        assert_eq!(text.lines().count(), 1);
        let line: Value = serde_json::from_str(&text).unwrap();
        for (name, value) in [
            ("level", Value::from("error")),
            ("service", "api-rs".into()),
            ("deploy", "0123456789ab".into()),
            ("event", "request".into()),
            ("status", 503.into()),
            ("durationMs", 12.into()),
        ] {
            assert_eq!(line[name], value, "{name}");
        }
        assert!(line["timestamp"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn only_a_commit_is_stamped() {
        assert_eq!(deploy(Some("abcdef0")).as_deref(), Some("abcdef0"));
        for refused in [
            None,
            Some(""),
            Some("abcdef"),
            Some("ABCDEF0"),
            Some("main-branch"),
        ] {
            assert_eq!(deploy(refused), None);
        }
    }
}
