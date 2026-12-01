//! One inbound message on disk while it arrives, its ID and the `Received:` line it starts with.
use chrono::{DateTime, Utc};
use futures_util::{Stream, stream::try_unfold};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Write},
    net::IpAddr,
    os::unix::fs::FileExt,
    sync::Arc,
};
use tokio::task::spawn_blocking;

/// What a read of the finished object takes from disk at once.
const CHUNK: u64 = 64 << 10;

/// A message's ID: `mx-` and a ULID (48 bits of milliseconds, then 80 random bits) in Crockford base32. Made once per
/// SMTP transaction and never derived from content.
pub fn new_id(now: DateTime<Utc>) -> io::Result<String> {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut random = [0; 10];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    let mut bits = (now.timestamp_millis() as u64 & 0xffff_ffff_ffff) as u128;
    for byte in random {
        bits = bits << 8 | u128::from(byte);
    }
    let digits = (0..26)
        .rev()
        .map(|i| char::from(ALPHABET[(bits >> (5 * i) & 31) as usize]));
    Ok("mx-".chars().chain(digits).collect())
}

/// The `Received:` field the stored object starts with. It never has a `for` clause, so it can't show one recipient to
/// another.
pub fn received(
    helo: &str,
    peer: IpAddr,
    hostname: &str,
    tls: bool,
    id: &str,
    date: DateTime<Utc>,
) -> String {
    let mut helo: String = helo
        .chars()
        .filter(|c| c.is_ascii_graphic() && !"()[];\"\\".contains(*c))
        .take(255)
        .collect();
    if helo.is_empty() {
        helo.push_str("unknown");
    }
    format!(
        "Received: from {helo} ([{}])\r\n\tby {hostname} with {} id {id};\r\n\t{}\r\n",
        peer.to_canonical(),
        if tls { "ESMTPS" } else { "ESMTP" },
        date.format("%a, %d %b %Y %H:%M:%S +0000"),
    )
}

struct Open {
    file: File,
    object: Sha256,
    body: Sha256,
    size: u64,
}

/// The message while it arrives: an anonymous (already unlinked) file that starts with the `Received:` line, so it is
/// exactly the object to store. The connection owns it; dropping it frees it.
pub struct Spool {
    /// Gone once a write failed or was cancelled: the file may then hold part of a write, so it must not be stored.
    open: Option<Open>,
}
impl Spool {
    pub async fn new(received: String) -> io::Result<Self> {
        blocking(move || Self::on(tempfile::tempfile()?, &received)).await
    }
    fn on(mut file: File, received: &str) -> io::Result<Self> {
        file.write_all(received.as_bytes())?;
        Ok(Self {
            open: Some(Open {
                file,
                object: Sha256::new_with_prefix(received),
                body: Sha256::new(),
                size: received.len() as u64,
            }),
        })
    }
    /// Append the owner's bytes off-thread and return the owner. A cancelled caller leaves the
    /// buffer and its memory reservation together until the blocking job drops them.
    pub async fn append<B: AsRef<[u8]> + Send + 'static>(&mut self, buffer: B) -> io::Result<B> {
        let mut open = self.open.take().ok_or_else(unusable)?;
        let (open, buffer) = blocking(move || {
            let data = buffer.as_ref();
            open.file.write_all(data)?;
            open.object.update(data);
            open.body.update(data);
            open.size += data.len() as u64;
            Ok((open, buffer))
        })
        .await?;
        self.open = Some(open);
        Ok(buffer)
    }
    #[cfg(test)]
    pub async fn write(&mut self, data: Vec<u8>) -> io::Result<Vec<u8>> {
        let mut empty = self.append(data).await?;
        empty.clear();
        Ok(empty)
    }
    pub fn finish(self) -> io::Result<Stored> {
        let open = self.open.ok_or_else(unusable)?;
        Ok(Stored {
            file: Arc::new(open.file),
            size: open.size,
            sha256: open.object.finalize().into(),
            body_sha256: open.body.finalize().into(),
        })
    }
}

/// A complete message on disk.
pub struct Stored {
    file: Arc<File>,
    /// Of the whole object, with the `Received:` line.
    pub size: u64,
    pub sha256: [u8; 32],
    /// Of the bytes as sent.
    pub body_sha256: [u8; 32],
}
impl Stored {
    /// The whole object, from its start. Each call reads at its own offset, so an abandoned read (a store write that
    /// timed out) doesn't disturb the next one.
    pub fn chunks(&self) -> impl Stream<Item = io::Result<Vec<u8>>> + Send + use<> {
        let (file, size) = (self.file.clone(), self.size);
        try_unfold(0, move |at| {
            let file = file.clone();
            async move {
                if at == size {
                    return Ok(None);
                }
                let chunk = blocking(move || {
                    let mut chunk = vec![0; CHUNK.min(size - at) as usize];
                    file.read_exact_at(&mut chunk, at)?;
                    Ok(chunk)
                })
                .await?;
                let next = at + chunk.len() as u64;
                Ok(Some((chunk, next)))
            }
        })
    }
}

fn unusable() -> io::Error {
    io::Error::other("an earlier write failed")
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    spawn_blocking(work).await.map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::TryStreamExt;
    use std::{collections::HashSet, os::unix::fs::MetadataExt};

    async fn read(stored: &Stored) -> Vec<u8> {
        stored.chunks().try_concat().await.unwrap()
    }
    fn date() -> DateTime<Utc> {
        "2026-11-09T08:04:05Z".parse().unwrap()
    }

    #[tokio::test]
    async fn the_file_is_the_received_line_and_the_bytes_as_sent() {
        let line = "Received: from a ([192.0.2.1])\r\n";
        let mut spool = Spool::new(line.into()).await.unwrap();
        let sent: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut buffer = vec![];
        for part in sent.chunks(7_001) {
            buffer.extend_from_slice(part);
            buffer = spool.write(buffer).await.unwrap();
            assert!(buffer.is_empty());
        }
        let stored = spool.finish().unwrap();
        let whole = [line.as_bytes(), &sent].concat();
        assert_eq!(stored.size, whole.len() as u64);
        assert_eq!(stored.sha256[..], Sha256::digest(&whole)[..]);
        assert_eq!(stored.body_sha256[..], Sha256::digest(&sent)[..]);
        // A read left half way doesn't move the next one.
        let mut partial = Box::pin(stored.chunks());
        assert_eq!(
            partial.try_next().await.unwrap().unwrap().len() as u64,
            CHUNK
        );
        assert_eq!(read(&stored).await, whole);
        assert_eq!(read(&stored).await, whole);
    }
    #[tokio::test]
    async fn an_empty_message_is_only_the_received_line() {
        let stored = Spool::new("Received: x\r\n".into())
            .await
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(read(&stored).await, b"Received: x\r\n");
        assert_eq!(stored.body_sha256[..], Sha256::digest(b"")[..]);
    }
    #[tokio::test]
    async fn a_failed_write_is_reported_at_once_and_the_spool_stays_unusable() {
        let mut spool = Spool::on(tempfile::tempfile().unwrap(), "").unwrap();
        // A file opened for reading refuses the write.
        let path = std::env::current_exe().unwrap();
        spool.open.as_mut().unwrap().file = File::open(path).unwrap();
        assert!(spool.write(b"x".to_vec()).await.is_err());
        assert!(spool.write(b"x".to_vec()).await.is_err());
        assert!(spool.finish().is_err());
    }
    #[tokio::test]
    async fn the_file_has_no_name_so_nothing_stays_on_disk() {
        let spool = Spool::new("Received: x\r\n".into()).await.unwrap();
        let file = spool.open.as_ref().unwrap().file.try_clone().unwrap();
        assert_eq!(file.metadata().unwrap().nlink(), 0);
        let stored = spool.finish().unwrap();
        drop(stored);
        assert_eq!(file.metadata().unwrap().nlink(), 0);
    }
    #[test]
    fn ids_are_ulids_and_never_repeat() {
        let mut seen = HashSet::new();
        for _ in 0..100_000 {
            let id = new_id(date()).unwrap();
            let ulid = id.strip_prefix("mx-").unwrap();
            assert_eq!(ulid.len(), 26);
            assert!(
                ulid.chars()
                    .all(|c| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c))
            );
            // 130 bits of digits hold 128, so the first is at most 7.
            assert!(ulid.as_bytes()[0] <= b'7');
            assert!(seen.insert(id));
        }
        // The time part, from the ULID specification's own example.
        let id = new_id(DateTime::from_timestamp_millis(1_469_918_176_385).unwrap()).unwrap();
        assert_eq!(&id[..13], "mx-01ARYZ6S41");
    }
    #[test]
    fn the_received_line_has_the_agreed_shape() {
        let line = |helo, peer: &str, tls| {
            received(
                helo,
                peer.parse().unwrap(),
                "mx1.example.net",
                tls,
                "mx-0",
                date(),
            )
        };
        assert_eq!(
            line("mail.example.org", "203.0.113.9", true),
            "Received: from mail.example.org ([203.0.113.9])\r\n\tby mx1.example.net with ESMTPS id mx-0;\r\n\tMon, 09 Nov 2026 08:04:05 +0000\r\n"
        );
        assert!(line("a", "::ffff:203.0.113.9", false).contains("([203.0.113.9])"));
        assert!(
            line("a", "2001:db8::1", false)
                .contains("([2001:db8::1])\r\n\tby mx1.example.net with ESMTP id")
        );
        assert!(line("[192.0.2.1]", "203.0.113.9", true).starts_with("Received: from 192.0.2.1 "));
        assert!(line("\r\n", "203.0.113.9", true).starts_with("Received: from unknown "));
    }
    #[test]
    fn a_hostile_helo_stays_one_word_of_the_line() {
        let long = "a".repeat(1_000);
        for helo in [
            "x\r\nBcc: victim@example.org\r\n",
            "x\n\tfor <victim@example.org>; now",
            "x) (by evil) for <victim@example.org>",
            "x;\r\n\r\nbody",
            "\u{e9}\u{2028}\u{0}\u{7f}\u{a0}for",
            "\"\\",
            &long,
        ] {
            let line = received(
                helo,
                "203.0.113.9".parse().unwrap(),
                "mx1.example.net",
                false,
                "mx-0",
                date(),
            );
            assert!(line.is_ascii() && line.len() < 1_024);
            let lines: Vec<_> = line.split("\r\n").collect();
            assert_eq!(lines.len(), 4, "{line:?}");
            assert!(
                lines[1].starts_with('\t') && lines[2].starts_with('\t') && lines[3].is_empty()
            );
            assert!(!line.replace("\r\n", "").contains(['\r', '\n']));
            let words: Vec<_> = lines[0].split(' ').collect();
            assert_eq!(words.len(), 4, "{line:?}");
            assert_eq!(words[3], "([203.0.113.9])");
            assert!(words[2].len() <= 255 && !words[2].contains(['(', ')', ';', '"', '\\']));
            // Besides the HELO name itself, which a sender may well call "for".
            let rest = line.replacen(words[2], "", 1);
            assert!(!rest.split_whitespace().any(|word| word == "for"));
        }
    }
}
