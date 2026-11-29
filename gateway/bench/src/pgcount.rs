//! A TCP pass-through between a server and Postgres that counts the frontend messages the server sends. It reads only
//! the framing (type byte and length; the untyped startup packet before that) and forwards every byte unchanged,
//! except a TLS or GSSAPI encryption request, which it answers itself with N as a server without TLS does.

use std::collections::BTreeMap;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};

use crate::Flags;

const CANCEL_REQUEST: u32 = 80_877_102;
const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;

const NAMES: [&str; 13] = [
    "query",
    "parse",
    "bind",
    "describe",
    "execute",
    "sync",
    "close",
    "flush",
    "terminate",
    "other",
    "startups",
    "cancels",
    "tls_refused",
];
const STARTUPS: usize = 10;
const CANCELS: usize = 11;
const TLS_REFUSED: usize = 12;

fn kind(message: u8) -> usize {
    match message {
        b'Q' => 0,
        b'P' => 1,
        b'B' => 2,
        b'D' => 3,
        b'E' => 4,
        b'S' => 5,
        b'C' => 6,
        b'H' => 7,
        b'X' => 8,
        _ => 9,
    }
}

#[derive(Default)]
pub struct Counters([AtomicU64; NAMES.len()]);

impl Counters {
    fn add(&self, index: usize) {
        self.0[index].fetch_add(1, Ordering::Relaxed);
    }

    /// Every counter, plus round_trips = query + sync, and resets them to zero.
    pub fn take(&self) -> BTreeMap<&'static str, u64> {
        let mut counts: BTreeMap<_, _> = NAMES
            .iter()
            .zip(&self.0)
            .map(|(name, n)| (*name, n.swap(0, Ordering::Relaxed)))
            .collect();
        let round_trips = counts["query"] + counts["sync"];
        counts.insert("round_trips", round_trips);
        counts
    }
}

#[derive(Debug, PartialEq)]
pub struct BadFrame(&'static str);

#[derive(Default, PartialEq)]
enum Phase {
    /// Untyped packets: an encryption request, a CancelRequest or the StartupMessage.
    #[default]
    Startup,
    Typed,
    /// After a CancelRequest: nothing more is a message.
    Opaque,
}

/// The client-to-server framing, fed in whatever chunks the socket gives. It holds at most one 8-byte header.
#[derive(Default)]
pub struct Frontend {
    phase: Phase,
    header: [u8; 8],
    have: usize,
    /// Bytes of the current message still to pass.
    body: usize,
}

impl Frontend {
    pub fn in_startup(&self) -> bool {
        self.phase == Phase::Startup
    }

    /// Appends to forward what must reach the server (the input unchanged, less the encryption requests it answers)
    /// and returns how many of those requests the client must get an N for.
    pub fn feed(
        &mut self,
        mut input: &[u8],
        forward: &mut Vec<u8>,
        counters: &Counters,
    ) -> Result<usize, BadFrame> {
        let mut refusals = 0;
        while !input.is_empty() {
            if self.body > 0 || self.phase == Phase::Opaque {
                let n = if self.phase == Phase::Opaque {
                    input.len()
                } else {
                    self.body.min(input.len())
                };
                forward.extend_from_slice(&input[..n]);
                self.body -= n.min(self.body);
                input = &input[n..];
                continue;
            }
            let size = if self.phase == Phase::Startup { 8 } else { 5 };
            let n = (size - self.have).min(input.len());
            self.header[self.have..self.have + n].copy_from_slice(&input[..n]);
            if self.phase == Phase::Typed {
                forward.extend_from_slice(&input[..n]);
            }
            self.have += n;
            input = &input[n..];
            if self.have < size {
                continue;
            }
            self.have = 0;
            let [a, b, c, d, e, f, g, h] = self.header;
            if self.phase == Phase::Typed {
                let length = u32::from_be_bytes([b, c, d, e]) as usize;
                self.body = length
                    .checked_sub(4)
                    .ok_or(BadFrame("message length under 4"))?;
                counters.add(kind(a));
                continue;
            }
            let length = u32::from_be_bytes([a, b, c, d]) as usize;
            let code = u32::from_be_bytes([e, f, g, h]);
            self.body = length
                .checked_sub(8)
                .ok_or(BadFrame("startup packet length under 8"))?;
            if matches!(code, SSL_REQUEST | GSSENC_REQUEST) && self.body == 0 {
                counters.add(TLS_REFUSED);
                refusals += 1;
                continue;
            }
            forward.extend_from_slice(&self.header);
            if code == CANCEL_REQUEST {
                counters.add(CANCELS);
                self.phase = Phase::Opaque;
            } else {
                counters.add(STARTUPS);
                self.phase = Phase::Typed;
            }
        }
        Ok(refusals)
    }
}

async fn relay(client: TcpStream, to: &str, counters: &Counters) -> io::Result<()> {
    let server = TcpStream::connect(to).await?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let (mut frontend, mut buffer, mut forward) = (
        Frontend::default(),
        vec![0; 16 * 1024],
        Vec::with_capacity(16 * 1024),
    );
    let bad = |BadFrame(why)| io::Error::new(io::ErrorKind::InvalidData, why);
    // Until the startup packet has passed, the server has sent nothing, so this task alone writes to the client.
    while frontend.in_startup() {
        let n = client_read.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        forward.clear();
        for _ in 0..frontend
            .feed(&buffer[..n], &mut forward, counters)
            .map_err(bad)?
        {
            client_write.write_all(b"N").await?;
        }
        server_write.write_all(&forward).await?;
    }
    let back = tokio::spawn(async move {
        let copied = tokio::io::copy(&mut server_read, &mut client_write).await;
        let _closed = client_write.shutdown().await;
        copied
    });
    loop {
        let n = client_read.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        forward.clear();
        frontend
            .feed(&buffer[..n], &mut forward, counters)
            .map_err(bad)?;
        server_write.write_all(&forward).await?;
    }
    server_write.shutdown().await?;
    back.await.map_err(io::Error::other)?.map(|_| ())
}

pub async fn serve(listener: TcpListener, to: String, counters: Arc<Counters>) {
    let to = Arc::new(to);
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let (to, counters) = (to.clone(), counters.clone());
                tokio::spawn(async move {
                    if let Err(error) = relay(client, &to, &counters).await {
                        eprintln!("pgcount: connection ended: {error}");
                    }
                });
            }
            Err(error) => eprintln!("pgcount: accept: {error}"),
        }
    }
}

fn line(counters: &Counters) -> String {
    serde_json::json!(counters.take()).to_string()
}

pub async fn main(args: &[String]) -> Result<ExitCode, String> {
    let flags = Flags::parse(args, &["listen", "to"])?;
    let (Some(listen), Some(to)) = (flags.one("listen"), flags.one("to")) else {
        return Err("pgcount needs --listen 127.0.0.1:PORT and --to HOST:PORT".into());
    };
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|error| format!("{listen}: {error}"))?;
    let watch = |kind: SignalKind| signal(kind).map_err(|error| format!("signal: {error}"));
    let (mut usr1, mut term, mut int) = (
        watch(SignalKind::user_defined1())?,
        watch(SignalKind::terminate())?,
        watch(SignalKind::interrupt())?,
    );
    let counters = Arc::new(Counters::default());
    tokio::spawn(serve(listener, to.to_string(), counters.clone()));
    eprintln!("pgcount: listening on {listen}, forwarding to {to}");
    loop {
        tokio::select! {
            _ = usr1.recv() => println!("{}", line(&counters)),
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    println!("{}", line(&counters));
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        message.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
        message.extend_from_slice(body);
        message
    }

    fn untyped(code: u32, body: &[u8]) -> Vec<u8> {
        let mut packet = (body.len() as u32 + 8).to_be_bytes().to_vec();
        packet.extend_from_slice(&code.to_be_bytes());
        packet.extend_from_slice(body);
        packet
    }

    fn startup() -> Vec<u8> {
        untyped(196_608, b"user\0bench\0database\0nightmail\0\0")
    }

    /// A startup, a password and one extended-protocol query, one simple query, then Terminate.
    fn session() -> Vec<u8> {
        let mut bytes = startup();
        for (kind, body) in [
            (b'p', &b"secret\0"[..]),
            (b'P', b"s1\0SELECT $1::int\0\0\0"),
            (b'B', b"\0s1\0\0\0\0\x01\0\0\0\x011\0\0"),
            (b'D', b"P\0"),
            (b'E', b"\0\0\0\0\0"),
            (b'C', b"Ss1\0"),
            (b'H', b""),
            (b'S', b""),
            (b'Q', b"BEGIN\0"),
            (b'X', b""),
        ] {
            bytes.extend(typed(kind, body));
        }
        bytes
    }

    fn feed(chunks: &[&[u8]]) -> (Vec<u8>, usize, BTreeMap<&'static str, u64>) {
        let (mut frontend, counters, mut forward, mut refusals) =
            (Frontend::default(), Counters::default(), Vec::new(), 0);
        for chunk in chunks {
            refusals += frontend.feed(chunk, &mut forward, &counters).unwrap();
        }
        (forward, refusals, counters.take())
    }

    fn expected_session_counts() -> BTreeMap<&'static str, u64> {
        let mut counts: BTreeMap<_, _> = NAMES.iter().map(|name| (*name, 1)).collect();
        counts.extend([("cancels", 0), ("tls_refused", 0), ("round_trips", 2)]);
        counts
    }

    #[test]
    fn a_session_fed_one_byte_at_a_time_is_forwarded_unchanged_and_counted() {
        let bytes = session();
        let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(feed(&chunks), (bytes.clone(), 0, expected_session_counts()));
    }

    #[test]
    fn every_split_into_two_reads_gives_the_same_result() {
        let bytes = session();
        for at in 0..=bytes.len() {
            let (first, second) = bytes.split_at(at);
            assert_eq!(
                feed(&[first, second]),
                (bytes.clone(), 0, expected_session_counts()),
                "split at {at}"
            );
        }
    }

    #[test]
    fn several_pipelined_queries_in_one_read_each_count() {
        let mut bytes = startup();
        for _ in 0..3 {
            for kind in *b"PBES" {
                bytes.extend(typed(kind, b"xx"));
            }
        }
        let (forward, _, counts) = feed(&[&bytes]);
        assert_eq!(forward, bytes);
        assert_eq!(
            (
                counts["parse"],
                counts["bind"],
                counts["execute"],
                counts["sync"],
                counts["round_trips"]
            ),
            (3, 3, 3, 3, 3)
        );
    }

    #[test]
    fn a_long_message_split_anywhere_counts_once() {
        let mut bytes = startup();
        bytes.extend(typed(b'Q', &vec![b'x'; 100_000]));
        bytes.extend(typed(b'S', b""));
        let chunks: Vec<&[u8]> = bytes.chunks(7).collect();
        let (forward, _, counts) = feed(&chunks);
        assert_eq!(forward, bytes);
        assert_eq!(
            (counts["query"], counts["sync"], counts["other"]),
            (1, 1, 0)
        );
    }

    #[test]
    fn encryption_requests_are_answered_here_and_not_forwarded() {
        let (gss, ssl, startup) = (
            untyped(GSSENC_REQUEST, b""),
            untyped(SSL_REQUEST, b""),
            startup(),
        );
        let query = typed(b'Q', b"SELECT 1\0");
        let (forward, refusals, counts) = feed(&[&gss, &ssl[..3], &ssl[3..], &startup, &query]);
        assert_eq!(forward, [startup, query].concat());
        assert_eq!(
            (
                refusals,
                counts["tls_refused"],
                counts["startups"],
                counts["query"]
            ),
            (2, 2, 1, 1)
        );

        let mut frontend = Frontend::default();
        assert_eq!(
            frontend.feed(&ssl[..7], &mut Vec::new(), &Counters::default()),
            Ok(0)
        );
        assert!(frontend.in_startup());
    }

    #[test]
    fn a_cancel_request_passes_and_nothing_after_it_is_counted() {
        let cancel = untyped(CANCEL_REQUEST, &[0, 0, 0x30, 0x39, 1, 2, 3, 4]);
        let after = typed(b'Q', b"SELECT 1\0");
        let (forward, refusals, counts) = feed(&[&cancel[..5], &cancel[5..], &after]);
        assert_eq!(forward, [cancel, after].concat());
        assert_eq!(
            (
                refusals,
                counts["cancels"],
                counts["startups"],
                counts["query"]
            ),
            (0, 1, 0, 0)
        );
    }

    #[test]
    fn impossible_lengths_are_refused() {
        let counters = Counters::default();
        assert_eq!(
            Frontend::default().feed(&[0, 0, 0, 4, 0, 3, 0, 0], &mut Vec::new(), &counters),
            Err(BadFrame("startup packet length under 8"))
        );
        let mut frontend = Frontend::default();
        let bytes = [startup(), vec![b'Q', 0, 0, 0, 3]].concat();
        assert_eq!(
            frontend.feed(&bytes, &mut Vec::new(), &counters),
            Err(BadFrame("message length under 4"))
        );
    }

    #[test]
    fn take_resets() {
        let counters = Counters::default();
        counters.add(kind(b'S'));
        assert_eq!(
            (
                counters.take()["round_trips"],
                counters.take()["round_trips"]
            ),
            (1, 0)
        );
    }

    #[tokio::test]
    async fn relays_both_ways_unchanged_and_counts_through_a_socket() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (socket, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut read, mut write) = socket.into_split();
                    let _copied = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        let counters = Arc::new(Counters::default());
        tokio::spawn(serve(proxy, echo_address, counters.clone()));

        let mut client = TcpStream::connect(proxy_address).await.unwrap();
        client.write_all(&untyped(SSL_REQUEST, b"")).await.unwrap();
        let mut answer = [0; 1];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"N");
        let bytes = session();
        client.write_all(&bytes).await.unwrap();
        let mut echoed = vec![0; bytes.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, bytes);
        let mut expected = expected_session_counts();
        expected.insert("tls_refused", 1);
        assert_eq!(counters.take(), expected);

        client.shutdown().await.unwrap();
        assert_eq!(
            client.read(&mut answer).await.unwrap(),
            0,
            "the server's end closes after the client's"
        );
    }
}
