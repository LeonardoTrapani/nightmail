//! Writes a message to the object store. Nothing is ever read, listed or deleted there.
use super::{
    api::Probe,
    ready::{Dependency, Ready},
    spool::Stored,
};
use aws_config::{BehaviorVersion, Region, SdkConfig, retry::RetryConfig};
use aws_sdk_s3::{
    Client,
    error::ProvideErrorMetadata,
    primitives::{ByteStream, SdkBody},
};
use aws_smithy_http_client::{
    Builder,
    tls::{Provider, rustls_provider::CryptoMode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mailgw_core::reason::Reason;
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, sleep, timeout_at};

/// Both writes of one message together.
pub const BUDGET: Duration = Duration::from_secs(8);
/// The first write, so a hung one leaves time for the second.
const FIRST: Duration = Duration::from_secs(5);
const PAUSE: Duration = Duration::from_millis(100);
/// The most a probe's write may take.
pub const PROBE: Duration = Duration::from_secs(5);
/// The object's user metadata with the hex SHA-256 of its commit.
const COMMIT: &str = "commit-sha256";

pub struct Config {
    pub bucket: String,
    pub region: String,
    /// Only for a store that isn't AWS (MinIO).
    pub endpoint: Option<String>,
    pub path_style: bool,
}

/// What one write came to.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Written {
    Stored,
    /// `412`: an object is there already. None is ever replaced.
    Exists,
    /// Another answer of the store.
    Refused,
    /// No answer, so it may have been applied or not.
    Unknown,
}

/// What storing a message came to.
#[derive(Debug, PartialEq)]
pub struct Put {
    /// Writes made.
    pub tries: u32,
    /// stored, exists (the key is taken by another object), refused or unknown (it may have landed).
    pub state: &'static str,
    /// Stored, or why not: the sender keeps the message and tries again.
    pub result: Result<(), Reason>,
}

pub struct Store {
    client: Client,
    bucket: String,
    ready: Arc<Ready>,
}
impl Store {
    /// Credentials come from the SDK's default chain: the instance or task role in the cloud, the environment in a lab.
    pub async fn new(config: Config, ready: Arc<Ready>) -> Self {
        let sdk = aws_config::defaults(BehaviorVersion::latest())
            .http_client(http())
            .region(Region::new(config.region.clone()))
            .load()
            .await;
        Self::with(&sdk, config, ready)
    }
    fn with(sdk: &SdkConfig, config: Config, ready: Arc<Ready>) -> Self {
        let mut s3 = aws_sdk_s3::config::Builder::from(sdk)
            .region(Region::new(config.region))
            .force_path_style(config.path_style)
            // put() is the only thing that retries, inside its budget.
            .retry_config(RetryConfig::disabled());
        if let Some(endpoint) = config.endpoint {
            s3 = s3.endpoint_url(endpoint);
        }
        Self {
            client: Client::from_conf(s3.build()),
            bucket: config.bucket,
            ready,
        }
    }
    /// Writes the message to `staging/<id>` once, with the SHA-256 of the one commit that may record it. The API reads the
    /// object again after the commit, so a write never replaces an object (`If-None-Match: *`).
    #[cfg(test)]
    pub async fn put(&self, id: &str, message: &Stored, commit: [u8; 32]) -> Put {
        let mut tries = 0;
        self.put_counting(id, message, commit, &mut tries).await
    }
    /// The same, counting each write in `tries` as it starts, so that a caller cut off meanwhile knows it was sent.
    pub async fn put_counting(
        &self,
        id: &str,
        message: &Stored,
        commit: [u8; 32],
        tries: &mut u32,
    ) -> Put {
        let start = Instant::now();
        let stored = |tries| Put {
            tries,
            state: "stored",
            result: Ok(()),
        };
        *tries += 1;
        let (first, cause) = self.put_once(id, message, commit, start + FIRST).await;
        match first {
            Written::Stored => return stored(1),
            // The key isn't ours to use; the sender's next attempt has another ID.
            Written::Exists => return taken(1),
            Written::Refused | Written::Unknown => (),
        }
        sleep(PAUSE).await;
        *tries += 1;
        let (second, last) = self.put_once(id, message, commit, start + BUDGET).await;
        // The last write's cause is the one given, the first's when the last has none.
        let cause = last.or(cause).unwrap_or(Reason::StoreUnknown);
        match second {
            Written::Stored => stored(2),
            // The first write landed after all. The API checks the object's size, checksum and commit before it records it.
            Written::Exists if first == Written::Unknown => stored(2),
            Written::Exists => taken(2),
            Written::Refused => Put {
                tries: 2,
                state: "refused",
                result: Err(cause),
            },
            Written::Unknown => Put {
                tries: 2,
                state: "unknown",
                result: Err(cause),
            },
        }
    }
    async fn put_once(
        &self,
        id: &str,
        message: &Stored,
        commit: [u8; 32],
        until: Instant,
    ) -> (Written, Option<Reason>) {
        let body = SdkBody::from_body_1_x(reqwest::Body::wrap_stream(message.chunks()));
        self.write(
            id,
            ByteStream::new(body),
            message.size,
            message.sha256,
            Some(commit),
            until,
        )
        .await
    }
    /// Writes the recording probe's object as a message's is written, to a key of its own: only a new object stored is an
    /// answer, and otherwise the store's reason (store_exists when an object is there already). Neither logged nor
    /// reported: the caller counts it.
    pub async fn probe(&self, probe: &Probe) -> Result<(), Reason> {
        let body = ByteStream::from(probe.object.clone());
        let size = probe.object.len() as u64;
        let until = Instant::now() + PROBE;
        let (written, cause) = self
            .send(
                &probe.key,
                body,
                size,
                probe.sha256,
                Some(probe.request),
                until,
            )
            .await;
        match written {
            Written::Stored => Ok(()),
            _ => Err(cause.unwrap_or(Reason::StoreRefused)),
        }
    }
    /// One write of a message, reported to readiness, and logged when it failed.
    async fn write(
        &self,
        id: &str,
        body: ByteStream,
        size: u64,
        sha256: [u8; 32],
        commit: Option<[u8; 32]>,
        until: Instant,
    ) -> (Written, Option<Reason>) {
        let (written, cause) = self.send(id, body, size, sha256, commit, until).await;
        // An object that is there already is an answer from a working store.
        let answered = matches!(written, Written::Stored | Written::Exists);
        self.ready.report(Dependency::Store, answered);
        // Whether an object that is there already is a failure is for the caller to say.
        if let Some(reason) = cause.filter(|_| written != Written::Exists) {
            tracing::warn!(reason = reason.as_str(), ?written, "MX_STORE_FAILED");
        }
        (written, cause)
    }
    /// One write, and why it failed.
    async fn send(
        &self,
        id: &str,
        body: ByteStream,
        size: u64,
        sha256: [u8; 32],
        commit: Option<[u8; 32]>,
        until: Instant,
    ) -> (Written, Option<Reason>) {
        let Ok(size) = i64::try_from(size) else {
            return (Written::Refused, Some(Reason::StoreRefused));
        };
        let write = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(format!("staging/{id}"))
            .content_length(size)
            .checksum_sha256(STANDARD.encode(sha256))
            .set_metadata(commit.map(|commit| [(COMMIT.into(), hex::encode(commit))].into()))
            .if_none_match("*")
            .body(body)
            .send();
        let (written, cause) = match timeout_at(until, write).await {
            Ok(Ok(_)) => (Written::Stored, None),
            Ok(Err(error)) => {
                let status = error.raw_response().map(|answer| answer.status().as_u16());
                // S3's own code, which tells a request to slow down from a service that is unavailable.
                let slow_down = error.code() == Some("SlowDown");
                match status {
                    Some(412) => (Written::Exists, Some(Reason::StoreExists)),
                    // A success whose answer broke off: the object may well be there.
                    Some(200..=299) => (Written::Unknown, Some(Reason::StoreUnknown)),
                    None => (Written::Unknown, Some(Reason::StoreTransport)),
                    Some(401 | 403) => (Written::Refused, Some(Reason::StoreDenied)),
                    Some(503) if slow_down => (Written::Refused, Some(Reason::StoreThrottled)),
                    Some(429) => (Written::Refused, Some(Reason::StoreThrottled)),
                    Some(500..) => (Written::Refused, Some(Reason::StoreServerError)),
                    Some(_) => (Written::Refused, Some(Reason::StoreRefused)),
                }
            }
            Err(_) => (Written::Unknown, Some(Reason::StoreTimeout)),
        };
        (written, cause)
    }
}

/// A message whose key is taken by an object that isn't its own.
fn taken(tries: u32) -> Put {
    let reason = Reason::StoreExists;
    tracing::warn!(reason = reason.as_str(), written = ?Written::Exists, "MX_STORE_FAILED");
    Put {
        tries,
        state: "exists",
        result: Err(reason),
    }
}

/// The SDK on the ring-based rustls the rest of the gateway uses.
fn http() -> aws_sdk_s3::config::SharedHttpClient {
    Builder::new()
        .tls_provider(Provider::Rustls(CryptoMode::Ring))
        .build_https()
}

#[cfg(test)]
pub mod tests {
    use super::super::{
        fake::{BUCKET, FakeStore, Fault, fast},
        session::tests::Log,
        spool::Spool,
    };
    use super::*;
    use aws_sdk_s3::config::Credentials;
    use sha2::{Digest, Sha256};

    const ID: &str = "mx-01JDK4Z0000000000000000000";
    const NAMED: [u8; 32] = [0xab; 32];
    /// What S3 answers a client that writes too fast.
    const SLOW_DOWN: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>";

    /// A store client on the fake, with credentials made up here rather than this machine's.
    /// It writes only new objects, so the fake refuses any write that could replace one.
    pub async fn client(fake: &FakeStore, ready: &Arc<Ready>) -> Store {
        fake.only_new();
        let sdk = aws_config::defaults(BehaviorVersion::latest())
            .http_client(http())
            .region(Region::new("us-east-2"))
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .load()
            .await;
        Store::with(
            &sdk,
            Config {
                bucket: BUCKET.into(),
                region: "us-east-2".into(),
                endpoint: Some(fake.url.clone()),
                path_style: true,
            },
            ready.clone(),
        )
    }
    async fn message(size: usize) -> (Stored, Vec<u8>) {
        let line = "Received: from a ([192.0.2.1])\r\n";
        let body: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let mut spool = Spool::new(line.into()).await.unwrap();
        spool.write(body.clone()).await.unwrap();
        (
            spool.finish().unwrap(),
            [line.as_bytes(), &body[..]].concat(),
        )
    }

    #[tokio::test]
    async fn a_message_is_stored_byte_for_byte_with_its_checksum() {
        let fake = FakeStore::start().await;
        let ready = Arc::default();
        let store = client(&fake, &ready).await;
        for size in [0, 1, 70_000, 300_000] {
            let (stored, bytes) = message(size).await;
            let id = format!("{ID}{size}");
            assert_eq!(store.put(&id, &stored, NAMED).await.result, Ok(()));
            let object = fake.object(&id).unwrap();
            assert!(object.bytes == bytes);
            assert_eq!(object.sha256, STANDARD.encode(Sha256::digest(&bytes)));
            assert_eq!(object.sha256, STANDARD.encode(stored.sha256));
            assert_eq!(object.commit, "ab".repeat(32));
        }
        assert_eq!(fake.put.calls(), 4);
        // The fake answers HEAD as the API's check expects.
        let head = reqwest::Client::new()
            .head(format!("{}/{BUCKET}/staging/{ID}0", fake.url))
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), 200);
        assert!(head.headers().contains_key("x-amz-checksum-sha256"));
        assert_eq!(head.headers()["x-amz-meta-commit-sha256"], "ab".repeat(32));
        assert_eq!(fake.refused(), Vec::<String>::new());
    }
    #[tokio::test]
    async fn one_failed_write_is_repeated() {
        for fault in [
            Fault::Status(500),
            Fault::Status(503),
            Fault::Close,
            Fault::ApplyThenClose,
        ] {
            let fake = FakeStore::start().await;
            let store = client(&fake, &Arc::default()).await;
            let (stored, bytes) = message(200_000).await;
            fake.put.script([fault]);
            assert_eq!(store.put(ID, &stored, NAMED).await.result, Ok(()));
            assert_eq!(fake.put.calls(), 2);
            assert!(fake.object(ID).unwrap().bytes == bytes);
            assert_eq!(fake.named(), vec!["ab".repeat(32); 2]);
            assert_eq!(fake.refused(), Vec::<String>::new());
        }
    }
    #[tokio::test]
    async fn an_object_is_written_once() {
        // A first write applied whose answer was lost: the retry finds it there, and that is the message stored.
        let fake = FakeStore::start().await;
        let store = client(&fake, &Arc::default()).await;
        let (stored, bytes) = message(200_000).await;
        fake.put.script([Fault::ApplyThenClose]);
        assert_eq!(store.put(ID, &stored, NAMED).await.result, Ok(()));
        assert_eq!((fake.put.calls(), fake.objects()), (2, 1));
        assert!(fake.object(ID).unwrap().bytes == bytes);
        // Any other write to a key that is taken fails, and nothing is replaced.
        let (other, _) = message(10).await;
        let put = store.put(ID, &other, NAMED).await;
        assert_eq!(
            (put.result, put.state, put.tries),
            (Err(Reason::StoreExists), "exists", 1)
        );
        assert_eq!(fake.put.calls(), 3);
        assert!(fake.object(ID).unwrap().bytes == bytes);
        for faults in [
            vec![Fault::Status(412)],
            vec![Fault::Status(500), Fault::Status(412)],
        ] {
            let fake = FakeStore::start().await;
            let store = client(&fake, &Arc::default()).await;
            let tries = faults.len();
            fake.put.script(faults);
            let put = store.put(ID, &stored, NAMED).await;
            assert_eq!(put.result, Err(Reason::StoreExists));
            assert_eq!((fake.put.calls(), put.tries as usize), (tries, tries));
        }
        assert_eq!(fake.refused(), Vec::<String>::new());
    }
    #[tokio::test]
    async fn a_success_whose_answer_broke_off_may_have_landed() {
        let (log, _guard) = Log::capture();
        let fake = FakeStore::start().await;
        let store = client(&fake, &Arc::default()).await;
        let (stored, bytes) = message(200_000).await;
        fake.put.script([Fault::ApplyThenCut]);
        assert_eq!(store.put(ID, &stored, NAMED).await.result, Ok(()));
        assert_eq!((fake.put.calls(), fake.objects()), (2, 1));
        assert!(fake.object(ID).unwrap().bytes == bytes);
        // The first write's lost answer is a failure in the log; the second's 412, which is the message stored, isn't.
        let failed = log.lines("MX_STORE_FAILED");
        let written: Vec<_> = failed.iter().map(|line| line["written"].clone()).collect();
        assert_eq!(written, ["Unknown"]);
        // Why, and nothing of the message or the store's words.
        assert_eq!(failed[0]["reason"], "store_unknown");
        let keys: Vec<_> = failed[0].as_object().unwrap().keys().cloned().collect();
        assert!(
            keys.iter()
                .all(|key| !["id", "error"].contains(&key.as_str())),
            "{keys:?}"
        );
    }
    #[tokio::test]
    async fn only_a_write_that_failed_is_logged_as_one() {
        let (log, _guard) = Log::capture();
        let fake = FakeStore::start().await;
        let store = client(&fake, &Arc::default()).await;
        // A probe's write logs nothing, stored or not.
        let probe = Probe::new().unwrap();
        assert_eq!(store.probe(&probe).await, Ok(()));
        assert_eq!(store.probe(&probe).await, Err(Reason::StoreExists));
        assert_eq!(fake.probe.calls(), 2);
        assert_eq!(log.lines("MX_STORE_FAILED").len(), 0);
        // A key taken on the first write is a failure.
        let (stored, _) = message(10).await;
        fake.put.script([Fault::Status(412)]);
        let put = store.put(ID, &stored, NAMED).await;
        assert_eq!(put.result, Err(Reason::StoreExists));
        let failed = log.lines("MX_STORE_FAILED");
        let written: Vec<_> = failed.iter().map(|line| line["written"].clone()).collect();
        assert_eq!(written, ["Exists"]);
    }
    #[tokio::test]
    async fn a_write_that_could_replace_an_object_is_refused() {
        let fake = FakeStore::start().await;
        let _store = client(&fake, &Arc::default()).await;
        let body = b"1";
        let put = |condition: Option<&str>| {
            let mut put = reqwest::Client::new()
                .put(format!("{}/{BUCKET}/staging/{ID}", fake.url))
                .header(
                    "x-amz-checksum-sha256",
                    STANDARD.encode(Sha256::digest(body)),
                )
                .header("x-amz-meta-commit-sha256", "ab".repeat(32))
                .header("authorization", "AWS4-HMAC-SHA256 x")
                .body(body.to_vec());
            if let Some(condition) = condition {
                put = put.header("if-none-match", condition);
            }
            put.send()
        };
        assert_eq!(put(None).await.unwrap().status(), 403);
        assert_eq!(put(Some("\"etag\"")).await.unwrap().status(), 403);
        assert_eq!(fake.refused().len(), 2);
        assert_eq!(put(Some("*")).await.unwrap().status(), 200);
        assert_eq!(put(Some("*")).await.unwrap().status(), 412);
        assert_eq!(fake.objects(), 1);
    }
    #[tokio::test]
    async fn two_failed_writes_are_a_temporary_failure() {
        for (fault, reason, state) in [
            (Fault::Status(503), Reason::StoreServerError, "refused"),
            (
                Fault::Answer(503, SLOW_DOWN.to_vec()),
                Reason::StoreThrottled,
                "refused",
            ),
            (Fault::Status(500), Reason::StoreServerError, "refused"),
            (Fault::Status(403), Reason::StoreDenied, "refused"),
            (Fault::Status(400), Reason::StoreRefused, "refused"),
            (Fault::Close, Reason::StoreTransport, "unknown"),
        ] {
            let fake = FakeStore::start().await;
            let store = client(&fake, &Arc::default()).await;
            let (stored, _) = message(200_000).await;
            fake.put.always(fault);
            let put = store.put(ID, &stored, NAMED).await;
            assert_eq!((put.result, put.state, put.tries), (Err(reason), state, 2));
            assert_eq!(fake.put.calls(), 2);
            assert!(fake.object(ID).is_none());
        }
    }
    #[tokio::test]
    async fn a_hung_store_is_cut_off_at_the_budget() {
        let fake = FakeStore::start().await;
        let store = client(&fake, &Arc::default()).await;
        let (stored, bytes) = message(200_000).await;
        fake.put.script([Fault::Hang, Fault::Hang, Fault::Hang]);
        let start = Instant::now();
        let put = fast(store.put(ID, &stored, NAMED)).await;
        assert_eq!(
            (put.result, put.state),
            (Err(Reason::StoreTimeout), "unknown")
        );
        let took = start.elapsed();
        assert!(
            took >= BUDGET && took < BUDGET + Duration::from_secs(1),
            "{took:?}"
        );
        assert_eq!(fake.put.calls(), 2);
        // A first write that hangs still leaves time for the second.
        assert_eq!(fast(store.put(ID, &stored, NAMED)).await.result, Ok(()));
        assert!(fake.object(ID).unwrap().bytes == bytes);
    }
    #[tokio::test]
    async fn a_failed_store_answers_the_probe_once_it_takes_writes_again() {
        let fake = FakeStore::start().await;
        let ready = Arc::new(Ready::default());
        let store = client(&fake, &ready).await;
        let (stored, _) = message(10).await;
        fake.put.always(Fault::Status(500));
        assert!(store.put(ID, &stored, NAMED).await.result.is_err());
        assert!(ready.ready());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::resume();
        assert!(store.put(ID, &stored, NAMED).await.result.is_err());
        assert!(!ready.ready());
        let failed = store.probe(&Probe::new().unwrap()).await;
        assert_eq!(failed, Err(Reason::StoreServerError));
        fake.put.always(Fault::None);
        let probe = Probe::new().unwrap();
        assert_eq!(store.probe(&probe).await, Ok(()));
        assert_eq!(fake.object(&probe.key).unwrap().bytes, probe.object);
        assert_eq!((fake.probes(), fake.objects(), fake.put.calls()), (1, 0, 4));
        // Its caller counts it: a probe reports nothing itself.
        assert!(!ready.ready());
    }
    #[tokio::test]
    async fn every_probe_stores_a_new_object_as_a_message_is_stored() {
        let fake = FakeStore::start().await;
        let ready = Arc::new(Ready::default());
        let store = client(&fake, &ready).await;
        // Each probe is a new object under a key of its own, with its checksum and the request it names.
        let probes: Vec<_> = (0..3).map(|_| Probe::new().unwrap()).collect();
        for probe in &probes {
            // A message's ID is upper case after "mx-"; a key is flat under staging/.
            assert!(probe.key.starts_with("mx-probe-") && !probe.key.contains('/'));
            assert_eq!(store.probe(probe).await, Ok(()));
            let object = fake.object(&probe.key).unwrap();
            assert!(object.bytes == probe.object);
            let sha256 = STANDARD.encode(Sha256::digest(&probe.object));
            assert_eq!(object.sha256, sha256);
            assert_eq!(object.commit, hex::encode(probe.request));
        }
        assert_eq!((fake.probe.calls(), fake.probes()), (3, 3));
        // An object already there is no write: the probe fails, and nothing is replaced.
        assert_eq!(store.probe(&probes[0]).await, Err(Reason::StoreExists));
        assert_eq!((fake.probe.calls(), fake.probes()), (4, 3));
        assert_eq!((fake.put.calls(), fake.objects()), (0, 0));
        assert_eq!(fake.refused(), Vec::<String>::new());
        // A store that refuses the write fails the probe with its reason, and a message's write isn't held up by it.
        for (fault, reason) in [
            (Fault::Status(503), Reason::StoreServerError),
            (Fault::Status(403), Reason::StoreDenied),
            (Fault::Close, Reason::StoreTransport),
        ] {
            fake.probe.always(fault);
            assert_eq!(store.probe(&Probe::new().unwrap()).await, Err(reason));
        }
        let (stored, _) = message(10).await;
        assert_eq!(store.put(ID, &stored, NAMED).await.result, Ok(()));
        assert!(ready.ready());
    }
}
