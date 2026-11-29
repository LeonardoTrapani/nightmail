//! The SMTP DATA decoder: streaming dot-unstuffing (RFC 5321 4.5.2) that leaves every other byte as it was sent.
//!
//! A message ends only at CRLF.CRLF, or at .CRLF as its very first line. The CRLF that ends its last line is part of the
//! message. A dot that begins a line (right after CRLF, or at the very start) and isn't that end is removed. A bare CR or
//! a bare LF is an ordinary byte: it begins no line and ends no message.

/// Where the decoder is. This is all it remembers between chunks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Decoder {
    /// At the very start, or right after CRLF.
    #[default]
    LineStart,
    Text,
    /// Right after a CR, which has been kept.
    Cr,
    /// Right after a dot that begins a line: not kept.
    Dot,
    /// Right after a dot that begins a line, and a CR: neither has been kept.
    DotCr,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The source is used up.
    More,
    /// The next byte has no room, or the end of the message is next and the bytes before it have to be taken first.
    Full,
    /// The end of the message was consumed; what follows it in the source is untouched. No bytes were kept in this call.
    End,
}
impl Decoder {
    /// Decodes from `src`, keeping at most `room` bytes (appended to `out`, or only counted when there is none). Answers
    /// how many were kept and why it stopped.
    pub(crate) fn decode(
        &mut self,
        src: &mut &[u8],
        room: usize,
        mut out: Option<&mut Vec<u8>>,
    ) -> (usize, Stop) {
        let mut kept = 0;
        let mut keep = |bytes: &[u8], kept: &mut usize| {
            if let Some(out) = out.as_deref_mut() {
                out.extend_from_slice(bytes);
            }
            *kept += bytes.len();
        };
        while let Some(&b) = src.first() {
            match (*self, b) {
                (Self::LineStart, b'.') => {
                    *self = Self::Dot;
                    *src = &src[1..];
                }
                (Self::Dot, b'\r') => {
                    *self = Self::DotCr;
                    *src = &src[1..];
                }
                // The dot is gone; this byte is handled as the text it is.
                (Self::Dot, _) => *self = Self::Text,
                (Self::DotCr, b'\n') => {
                    if kept > 0 {
                        return (kept, Stop::Full);
                    }
                    *self = Self::LineStart;
                    *src = &src[1..];
                    return (0, Stop::End);
                }
                _ if kept == room => return (kept, Stop::Full),
                // The dot is gone and its CR is text; this byte is handled as one that follows a CR.
                (Self::DotCr, _) => {
                    keep(b"\r", &mut kept);
                    *self = Self::Cr;
                }
                (Self::Cr, b'\n') => {
                    keep(b"\n", &mut kept);
                    *self = Self::LineStart;
                    *src = &src[1..];
                }
                (_, b'\r') => {
                    keep(b"\r", &mut kept);
                    *self = Self::Cr;
                    *src = &src[1..];
                }
                _ => {
                    let most = src.len().min(room - kept);
                    let n = memchr::memchr(b'\r', &src[..most]).unwrap_or(most);
                    keep(&src[..n], &mut kept);
                    *self = Self::Text;
                    *src = &src[n..];
                }
            }
        }
        (kept, Stop::More)
    }
}
