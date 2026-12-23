//! A strict JSON reader for send bodies. It reads only what an owned body can hold (strings, booleans, arrays and
//! objects, no numbers and no null), refuses what JSON.parse would accept but TypeScript and Rust might read apart (a
//! repeated key, which JSON.parse silently resolves to the last; a lone surrogate; U+0000), and bounds its work by the
//! shape the schema allows, so a hostile body costs one pass over its bytes.

/// A value of a kind an owned body can hold.
#[derive(Debug)]
pub(super) enum Json {
    Str(String),
    Bool(bool),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

/// What a route's owned body can hold.
pub(super) struct Limits {
    /// The deepest it nests.
    depth: usize,
    /// The longest array directly in the body.
    outer_items: usize,
    /// The longest array anywhere else.
    items: usize,
    /// The most members an owned object has (a header has two, `unsubscribe` one, a batch one).
    max_members: usize,
}

/// A single plain-text send: the body (15 keys), its `headers` array, one header object; `to` with 50 addresses
/// (cc and bcc 49, headers 15, replyTo 10).
pub(super) const SEND: Limits = Limits {
    depth: 3,
    outer_items: 50,
    items: 50,
    max_members: 15,
};

/// A single hosted send (adds optional `html`, 16 keys).
pub(super) const SEND_HOSTED: Limits = Limits {
    depth: 3,
    outer_items: 50,
    items: 50,
    max_members: 16,
};

/// A plain-text batch: the body, `emails` with up to 100 items, an item, its `headers`, one header.
pub(super) const BATCH: Limits = Limits {
    depth: 5,
    outer_items: 100,
    items: 50,
    max_members: 15,
};

/// A hosted batch (each item may include optional `html`, 16 keys).
pub(super) const BATCH_HOSTED: Limits = Limits {
    depth: 5,
    outer_items: 100,
    items: 50,
    max_members: 16,
};

/// The value the text holds, or None when it is not JSON, or is JSON an owned body cannot be (see the module doc).
/// Whitespace is JSON's own four characters, as JSON.parse reads it.
pub(super) fn parse(text: &str, limits: &Limits) -> Option<Json> {
    let mut reader = Reader {
        bytes: text.as_bytes(),
        at: 0,
        limits,
    };
    let value = reader.value(0)?;
    reader.space();
    (reader.at == reader.bytes.len()).then_some(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    limits: &'a Limits,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn eat(&mut self, expected: u8) -> Option<()> {
        (self.next()? == expected).then_some(())
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// A value inside depth open arrays and objects.
    fn value(&mut self, depth: usize) -> Option<Json> {
        self.space();
        match self.peek()? {
            b'{' if depth < self.limits.depth => self.object(depth + 1),
            b'[' if depth < self.limits.depth => self.array(depth + 1),
            b'"' => self.string().map(Json::Str),
            b't' => self.literal(b"true").map(|()| Json::Bool(true)),
            b'f' => self.literal(b"false").map(|()| Json::Bool(false)),
            // null, a number, nesting deeper than an owned body, or not JSON.
            _ => None,
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<()> {
        let end = self.at.checked_add(word.len())?;
        (self.bytes.get(self.at..end)? == word).then_some(())?;
        self.at = end;
        Some(())
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.eat(b'{')?;
        let mut members: Vec<(String, Json)> = Vec::new();
        self.space();
        if self.peek()? == b'}' {
            self.at += 1;
            return Some(Json::Obj(members));
        }
        loop {
            self.space();
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.string()?;
            // A repeated key (compared decoded, as JSON.parse compares them), or more members than an owned object has.
            if members.len() == self.limits.max_members
                || members.iter().any(|(seen, _)| *seen == key)
            {
                return None;
            }
            self.space();
            self.eat(b':')?;
            let value = self.value(depth)?;
            members.push((key, value));
            self.space();
            match self.next()? {
                b',' => {}
                b'}' => return Some(Json::Obj(members)),
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.space();
        if self.peek()? == b']' {
            self.at += 1;
            return Some(Json::Arr(items));
        }
        let most = if depth == 2 {
            self.limits.outer_items
        } else {
            self.limits.items
        };
        loop {
            if items.len() == most {
                return None;
            }
            items.push(self.value(depth)?);
            self.space();
            match self.next()? {
                b',' => {}
                b']' => return Some(Json::Arr(items)),
                _ => return None,
            }
        }
    }

    /// A string, its escapes decoded. The text is valid UTF-8 and every delimiter is ASCII, so the bytes copied between
    /// escapes are whole characters.
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.next()? {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let byte = match self.next()? {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'/' => b'/',
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'u' => {
                            let mut buffer = [0; 4];
                            let decoded = self.escaped()?.encode_utf8(&mut buffer);
                            out.extend_from_slice(decoded.as_bytes());
                            continue;
                        }
                        _ => return None,
                    };
                    out.push(byte);
                }
                // A raw control character, which JSON does not allow in a string.
                0x00..=0x1f => return None,
                byte => out.push(byte),
            }
        }
    }

    /// The character a \u escape names, its \u already read: a surrogate pair is one character; a lone surrogate
    /// and U+0000 are refused.
    fn escaped(&mut self) -> Option<char> {
        let first = self.hex4()?;
        let code = match first {
            0xd800..=0xdbff => {
                self.eat(b'\\')?;
                self.eat(b'u')?;
                let low = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return None;
                }
                0x10000 + ((first - 0xd800) << 10) + (low - 0xdc00)
            }
            0 | 0xdc00..=0xdfff => return None,
            _ => first,
        };
        char::from_u32(code)
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + char::from(self.next()?).to_digit(16)?;
        }
        Some(value)
    }
}
