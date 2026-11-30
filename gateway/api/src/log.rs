//! One JSON object per line on stdout, with the fields of api/src/log.ts in its order. Never log headers, bodies, paths,
//! query strings or addresses.

use std::fmt;
use std::io::{Write, stdout};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::respond::{Failure, RequestId, tenths};

static DEPLOY: OnceLock<String> = OnceLock::new();

pub fn init(deploy_sha: Option<&str>) {
    let deploy = deploy(deploy_sha);
    if let Some(deploy) = &deploy {
        DEPLOY.set(deploy.clone()).unwrap_or_default();
    }
    tracing_subscriber::fmt()
        .event_format(JsonLine { deploy })
        .init();
}

type Fields = Vec<(&'static str, Value)>;

/// Writes a line whose fields are only known when it is written.
pub fn write(level: &str, fields: Fields) {
    if let Ok(line) = line(level, DEPLOY.get().map(String::as_str), fields) {
        // Nowhere left to say that stdout is gone.
        stdout()
            .lock()
            .write_all(line.as_bytes())
            .unwrap_or_default();
    }
}

fn line(level: &str, deploy: Option<&str>, fields: Fields) -> Result<String, fmt::Error> {
    let mut timestamp = String::new();
    SystemTime.format_time(&mut Writer::new(&mut timestamp))?;
    let mut line = format!(
        "{{\"level\":{},\"timestamp\":{},\"service\":\"api-rs\"",
        json!(level),
        json!(timestamp)
    );
    let deploy = deploy.map(|deploy| ("deploy", deploy.into()));
    for (name, value) in deploy.into_iter().chain(fields) {
        use fmt::Write;
        write!(line, ",{}:{value}", json!(name))?;
    }
    line.push_str("}\n");
    Ok(line)
}

/// What api/src/app.ts logRequest writes about a request this server answered.
pub struct RequestLine<'a> {
    pub request_id: &'a RequestId,
    pub route: &'static str,
    pub method: &'static str,
    pub status: u16,
    pub took: Duration,
    pub failure: Option<&'a Failure>,
    /// Once the key was accepted.
    pub workspace: Option<&'a str>,
    /// What the request's steps took, by the names TypeScript times them under, in the order they first ran.
    pub steps: &'a [(&'static str, Duration)],
}

const SLOW_MS: u128 = 2000;

impl RequestLine<'_> {
    pub fn write(&self) {
        if let Some((level, fields)) = self.fields() {
            write(level, fields);
        }
    }

    /// Nothing for a quick success outside the sample (api/src/log.ts sampleRate).
    fn fields(&self) -> Option<(&'static str, Fields)> {
        let level = match self.status {
            500.. => "error",
            400.. => "warn",
            _ => "info",
        };
        let slow = self.took.as_millis() >= SLOW_MS;
        let sampled = level == "info" && !slow;
        if sampled && !self.request_id.sampled() {
            return None;
        }
        let duration = u64::try_from(self.took.as_millis()).unwrap_or(u64::MAX);
        let mut fields: Fields = vec![
            ("event", "request".into()),
            ("requestId", self.request_id.to_string().into()),
            ("route", self.route.into()),
            ("method", self.method.into()),
            ("status", self.status.into()),
            ("durationMs", duration.into()),
        ];
        if slow {
            fields.push(("slow", true.into()));
        }
        if let Some(failure) = self.failure {
            fields.push(("code", failure.code.into()));
            // Only a schema's own field name (app.ts schemaFields): this server's refusals name nothing else.
            if let Some(field) = failure.logged_field() {
                fields.push(("field", field.into()));
            }
            if let Some(code) = &failure.database_code {
                fields.push(("databaseCode", code.as_str().into()));
            }
        }
        if let Some(workspace) = self.workspace {
            fields.push(("workspace", workspace.into()));
        }
        let principal = self.workspace.map_or("anonymous", |_| "apiKey");
        fields.push(("principal", principal.into()));
        if !self.steps.is_empty() {
            let mut timings = serde_json::Map::new();
            for (name, took) in self.steps {
                timings.insert((*name).to_owned(), millis(*took));
            }
            fields.push(("timings", timings.into()));
        }
        if sampled {
            fields.push(("sampleRate", 0.1.into()));
        }
        Some((level, fields))
    }
}

/// A number as JavaScript writes it: `1`, not `1.0`.
fn millis(took: Duration) -> Value {
    let text = tenths(took);
    let whole = text.strip_suffix(".0").unwrap_or(&text);
    serde_json::from_str(whole).unwrap_or_default()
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
        // A library's own lines (the pool's) quote errors, whose text can name what is never logged.
        if !event.metadata().target().starts_with("nightmail_api") {
            return Ok(());
        }
        let level = event.metadata().level().as_str().to_lowercase();
        let mut fields = Recorded(Vec::new());
        event.record(&mut fields);
        writer.write_str(&line(&level, self.deploy.as_deref(), fields.0)?)
    }
}

struct Recorded(Fields);

impl Visit for Recorded {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push((field.name(), format!("{value:?}").into()));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name(), value.into()));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.push((field.name(), value.into()));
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
            tracing::error!(target: "deadpool.postgres", "Connection error: secret");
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

    fn request<'a>(
        id: &'a RequestId,
        status: u16,
        ms: u64,
        failure: Option<&'a Failure>,
        workspace: Option<&'a str>,
        timing_us: u64,
    ) -> Option<String> {
        let request = RequestLine {
            request_id: id,
            route: "/v1/emails/:id",
            method: "GET",
            status,
            took: Duration::from_millis(ms),
            failure,
            workspace,
            steps: &[("budget-db", Duration::from_micros(timing_us))],
        };
        let (level, fields) = request.fields()?;
        let text = line(level, Some("0123456789ab"), fields).unwrap();
        // The timestamp is the only part that varies.
        let (start, rest) = text.split_once("\"timestamp\":\"").unwrap();
        let (_, rest) = rest.split_once("\",").unwrap();
        Some(format!("{start}{rest}"))
    }

    #[test]
    fn request_lines_have_the_typescript_keys_in_their_order() {
        let id = RequestId::from_u128(1);
        let mut failure = Failure::unauthorized("never logged");
        assert_eq!(
            request(&id, 401, 12, Some(&failure), None, 1000).unwrap(),
            "{\"level\":\"warn\",\"service\":\"api-rs\",\"deploy\":\"0123456789ab\",\"event\":\"request\",\"requestId\":\"req_00000000000000000000000000000001\",\"route\":\"/v1/emails/:id\",\"method\":\"GET\",\"status\":401,\"durationMs\":12,\"code\":\"AUTH_INVALID\",\"principal\":\"anonymous\",\"timings\":{\"budget-db\":1}}\n"
        );
        failure = Failure::internal();
        failure.database_code = Some("42P01".into());
        assert_eq!(
            request(&id, 500, 2000, Some(&failure), Some("ws_1"), 1250).unwrap(),
            "{\"level\":\"error\",\"service\":\"api-rs\",\"deploy\":\"0123456789ab\",\"event\":\"request\",\"requestId\":\"req_00000000000000000000000000000001\",\"route\":\"/v1/emails/:id\",\"method\":\"GET\",\"status\":500,\"durationMs\":2000,\"slow\":true,\"code\":\"INTERNAL_ERROR\",\"databaseCode\":\"42P01\",\"workspace\":\"ws_1\",\"principal\":\"apiKey\",\"timings\":{\"budget-db\":1.3}}\n"
        );
    }

    #[test]
    fn a_send_line_names_its_method_field_and_admission_timing() {
        let id = RequestId::from_u128(1);
        let mut failure = Failure::known(
            axum::http::StatusCode::FORBIDDEN,
            "SENDER_DOMAIN_FORBIDDEN",
            "never logged",
        );
        failure.field = Some("from");
        let line = RequestLine {
            request_id: &id,
            route: "/v1/emails/send",
            method: "POST",
            status: 403,
            took: Duration::from_millis(3),
            failure: Some(&failure),
            workspace: Some("ws_1"),
            steps: &[("admit-db", Duration::from_micros(2_340))],
        };
        let (level, fields) = line.fields().unwrap();
        let text = line_text(level, fields);
        assert_eq!(
            text,
            "{\"level\":\"warn\",\"service\":\"api-rs\",\"deploy\":\"0123456789ab\",\"event\":\"request\",\"requestId\":\"req_00000000000000000000000000000001\",\"route\":\"/v1/emails/send\",\"method\":\"POST\",\"status\":403,\"durationMs\":3,\"code\":\"SENDER_DOMAIN_FORBIDDEN\",\"field\":\"from\",\"workspace\":\"ws_1\",\"principal\":\"apiKey\",\"timings\":{\"admit-db\":2.3}}\n"
        );
    }

    fn line_text(level: &str, fields: Fields) -> String {
        let text = line(level, Some("0123456789ab"), fields).unwrap();
        let (start, rest) = text.split_once("\"timestamp\":\"").unwrap();
        let (_, rest) = rest.split_once("\",").unwrap();
        format!("{start}{rest}")
    }

    #[test]
    fn one_quick_success_in_ten_is_written_and_everything_else_always() {
        let (kept, dropped) = (RequestId::from_u128(10), RequestId::from_u128(11));
        assert_eq!(request(&dropped, 200, 1999, None, Some("ws_1"), 0), None);
        let line = request(&kept, 200, 1999, None, Some("ws_1"), 0).unwrap();
        assert!(line.starts_with("{\"level\":\"info\","));
        assert!(line.ends_with(
            "\"status\":200,\"durationMs\":1999,\"workspace\":\"ws_1\",\"principal\":\"apiKey\",\"timings\":{\"budget-db\":0},\"sampleRate\":0.1}\n"
        ));
        for (status, ms) in [(200, 2000), (404, 1), (429, 1), (503, 1)] {
            let line = request(&dropped, status, ms, None, None, 0).unwrap();
            assert!(!line.contains("sampleRate"), "{status}");
        }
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
