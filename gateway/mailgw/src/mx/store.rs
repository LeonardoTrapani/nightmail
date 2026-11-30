//! Writes a message to the object store. Nothing is ever read, listed or deleted there.
use super::{
    ready::{Dependency, Ready},
    spool::Stored,
};
use aws_config::{BehaviorVersion, Region, SdkConfig, retry::RetryConfig};
use aws_sdk_s3::{
    Client,
    error::DisplayErrorContext,
    primitives::{ByteStream, SdkBody},
};
use aws_smithy_http_client::{
    Builder,
    tls::{Provider, rustls_provider::CryptoMode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::time::{Instant, sleep, timeout_at};

/// Both writes of one message together.
const BUDGET: Duration = Duration::from_secs(8);
/// The first write, so a hung one leaves time for the second.
const FIRST: Duration = Duration::from_secs(5);
const PAUSE: Duration = Duration::from_millis(100);
const PROBE: Duration = Duration::from_secs(5);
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

/// The message isn't stored; the sender keeps it and tries again.
#[derive(Debug, PartialEq)]
pub struct Temporary;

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
    pub async fn put(&self, id: &str, message: &Stored, commit: [u8; 32]) -> Result<(), Temporary> {
        let start = Instant::now();
        let first = self.put_once(id, message, commit, start + FIRST).await;
        match first {
            Written::Stored => return Ok(()),
            // The key isn't ours to use; the sender's next attempt has another ID.
            Written::Exists => return taken(id),
            Written::Refused | Written::Unknown => (),
        }
        sleep(PAUSE).await;
        match self.put_once(id, message, commit, start + BUDGET).await {
            Written::Stored => Ok(()),
            // The first write landed after all. The API checks the object's size, checksum and commit before it records it.
            Written::Exists if first == Written::Unknown => Ok(()),
            Written::Exists => taken(id),
            Written::Refused | Written::Unknown => Err(Temporary),
        }
    }
    async fn put_once(
        &self,
        id: &str,
        message: &Stored,
        commit: [u8; 32],
        until: Instant,
    ) -> Written {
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
    /// One byte, to see whether the store takes writes again. After the first probe the object is there, and the store's
    /// refusal to replace it is as good an answer.
    pub async fn probe(&self) -> bool {
        let body = b"1";
        let written = self
            .write(
                "mx-probe",
                ByteStream::from_static(body),
                1,
                Sha256::digest(body).into(),
                // No commit can name this key.
                None,
                Instant::now() + PROBE,
            )
            .await;
        matches!(written, Written::Stored | Written::Exists)
    }
    async fn write(
        &self,
        id: &str,
        body: ByteStream,
        size: u64,
        sha256: [u8; 32],
        commit: Option<[u8; 32]>,
        until: Instant,
    ) -> Written {
        let Ok(size) = i64::try_from(size) else {
            return Written::Refused;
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
        let (written, error) = match timeout_at(until, write).await {
            Ok(Ok(_)) => (Written::Stored, None),
            Ok(Err(error)) => {
                let status = error.raw_response().map(|answer| answer.status().as_u16());
                let written = match status {
                    Some(412) => Written::Exists,
                    // A success whose answer broke off: the object may well be there.
                    Some(200..=299) | None => Written::Unknown,
                    Some(_) => Written::Refused,
                };
                (written, Some(DisplayErrorContext(error).to_string()))
            }
            Err(_) => (Written::Unknown, Some("timed out".into())),
        };
        // An object that is there already is an answer from a working store.
        let answered = matches!(written, Written::Stored | Written::Exists);
        self.ready.report(Dependency::Store, answered);
        // Whether an object that is there already is a failure is for the caller to say.
        if let Some(error) = error.filter(|_| written != Written::Exists) {
            tracing::warn!(id, error, ?written, "MX_STORE_FAILED");
        }
        written
    }
}

/// A message whose key is taken by an object that isn't its own.
fn taken(id: &str) -> Result<(), Temporary> {
    tracing::warn!(id, written = ?Written::Exists, "MX_STORE_FAILED");
    Err(Temporary)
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

    const ID: &str = "mx-01JDK4Z0000000000000000000";
    const NAMED: [u8; 32] = [0xab; 32];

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
            assert_eq!(store.put(&id, &stored, NAMED).await, Ok(()));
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
            assert_eq!(store.put(ID, &stored, NAMED).await, Ok(()));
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
        assert_eq!(store.put(ID, &stored, NAMED).await, Ok(()));
        assert_eq!((fake.put.calls(), fake.objects()), (2, 1));
        assert!(fake.object(ID).unwrap().bytes == bytes);
        // Any other write to a key that is taken fails, and nothing is replaced.
        let (other, _) = message(10).await;
        assert_eq!(store.put(ID, &other, NAMED).await, Err(Temporary));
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
            assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
            assert_eq!(fake.put.calls(), tries);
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
        assert_eq!(store.put(ID, &stored, NAMED).await, Ok(()));
        assert_eq!((fake.put.calls(), fake.objects()), (2, 1));
        assert!(fake.object(ID).unwrap().bytes == bytes);
        // The first write's lost answer is a failure in the log; the second's 412, which is the message stored, isn't.
        let failed = log.lines("MX_STORE_FAILED");
        let written: Vec<_> = failed.iter().map(|line| line["written"].clone()).collect();
        assert_eq!(written, ["Unknown"]);
    }
    #[tokio::test]
    async fn only_a_write_that_failed_is_logged_as_one() {
        let (log, _guard) = Log::capture();
        let fake = FakeStore::start().await;
        let store = client(&fake, &Arc::default()).await;
        // The probe's object is there after the first probe; the store refusing to replace it is an answer.
        assert!(store.probe().await && store.probe().await);
        assert_eq!(fake.put.calls(), 2);
        assert_eq!(log.lines("MX_STORE_FAILED").len(), 0);
        // A key taken on the first write is a failure.
        let (stored, _) = message(10).await;
        fake.put.script([Fault::Status(412)]);
        assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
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
                .put(format!("{}/{BUCKET}/staging/mx-probe", fake.url))
                .header(
                    "x-amz-checksum-sha256",
                    STANDARD.encode(Sha256::digest(body)),
                )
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
        for fault in [Fault::Status(503), Fault::Status(403), Fault::Close] {
            let fake = FakeStore::start().await;
            let store = client(&fake, &Arc::default()).await;
            let (stored, _) = message(200_000).await;
            fake.put.always(fault);
            assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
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
        assert_eq!(fast(store.put(ID, &stored, NAMED)).await, Err(Temporary));
        let took = start.elapsed();
        assert!(
            took >= BUDGET && took < BUDGET + Duration::from_secs(1),
            "{took:?}"
        );
        assert_eq!(fake.put.calls(), 2);
        // A first write that hangs still leaves time for the second.
        assert_eq!(fast(store.put(ID, &stored, NAMED)).await, Ok(()));
        assert!(fake.object(ID).unwrap().bytes == bytes);
    }
    #[tokio::test]
    async fn a_failed_store_is_not_ready_until_a_probe_writes() {
        let fake = FakeStore::start().await;
        let ready = Arc::new(Ready::default());
        let store = client(&fake, &ready).await;
        let (stored, _) = message(10).await;
        fake.put.always(Fault::Status(500));
        assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
        assert!(ready.ready());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::resume();
        assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
        assert!(!ready.ready());
        assert!(!store.probe().await);
        assert!(!ready.ready());
        fake.put.always(Fault::None);
        assert!(store.probe().await);
        assert!(ready.ready());
        let probe = fake.object("mx-probe").unwrap();
        assert_eq!((probe.bytes.len(), &*probe.commit), (1, ""));
        // The probe's object is there now: the store refusing to replace it is an answer too, and brings it back.
        fake.put.always(Fault::Status(500));
        assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::resume();
        assert_eq!(store.put(ID, &stored, NAMED).await, Err(Temporary));
        assert!(!ready.ready());
        fake.put.always(Fault::None);
        assert!(store.probe().await);
        assert!(ready.ready());
        assert_eq!(fake.object("mx-probe").unwrap().bytes.len(), 1);
    }
}
