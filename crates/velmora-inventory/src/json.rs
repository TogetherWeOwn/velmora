use crate::types::{fail, is_safe_int, require, BlobSpan, Failure, SAFE_INT};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::{alphabet, Engine};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

// Python base64.b64decode(..., validate=True) enforces canonical padding and
// rejects whitespace, while tolerating non-zero trailing bits in the final pad.
const PYTHON_B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

const PYTHON_B64_NO_PAD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

pub fn decode_b64(input: &str, what: &str) -> Result<Vec<u8>, Failure> {
    PYTHON_B64
        .decode(input.as_bytes())
        .map_err(|_| fail(format!("{what} is not base64")))
}

pub fn decode_b64_bytes(input: &[u8], what: &str) -> Result<Vec<u8>, Failure> {
    PYTHON_B64
        .decode(input)
        .map_err(|_| fail(format!("{what} is not base64")))
}

pub fn decode_b64_into(input: &[u8], arena: &mut Vec<u8>, what: &str) -> Result<BlobSpan, Failure> {
    let start = arena.len();
    PYTHON_B64
        .decode_vec(input, arena)
        .map_err(|_| fail(format!("{what} is not base64")))?;
    let len = arena.len() - start;
    if start > u32::MAX as usize || len > u32::MAX as usize {
        return Err(fail("blob arena overflow"));
    }
    Ok((start as u32, len as u32))
}

pub fn sha256_b64_streaming(input: &[u8], what: &str) -> Result<[u8; 32], Failure> {
    if (input.len() & 3) != 0 {
        return Err(fail(format!("{what} is not base64")));
    }
    let mut hasher = Sha256::new();
    let mut scratch = [0u8; 12288];
    let mut off = 0usize;
    while input.len() - off > 16384 {
        let chunk = &input[off..off + 16384];
        let n = PYTHON_B64_NO_PAD
            .decode_slice(chunk, &mut scratch)
            .map_err(|_| fail(format!("{what} is not base64")))?;
        hasher.update(&scratch[..n]);
        off += 16384;
    }
    let rem = &input[off..];
    if !rem.is_empty() {
        let n = PYTHON_B64
            .decode_slice(rem, &mut scratch)
            .map_err(|_| fail(format!("{what} is not base64")))?;
        hasher.update(&scratch[..n]);
    }
    Ok(hasher.finalize().into())
}

pub struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Scanner<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    pub fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    #[inline]
    pub fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    pub fn expect_byte(&mut self, b: u8) -> Result<(), Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(fail("invalid JSON"))
        }
    }

    pub fn finish(&mut self) -> Result<(), Failure> {
        self.skip_ws();
        require(self.pos == self.bytes.len(), "trailing JSON data")
    }

    #[inline]
    pub fn parse_str(&mut self) -> Result<Cow<'a, str>, Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(fail("expected JSON string"));
        }
        self.pos += 1;
        let start = self.pos;
        let bytes = self.bytes;
        let mut p = start;
        let fast_lim = bytes.len().min(start + 64);
        while p < fast_lim {
            let b = bytes[p];
            if b == b'"' {
                let s = std::str::from_utf8(&bytes[start..p])
                    .map_err(|_| fail("invalid UTF-8 in JSON string"))?;
                self.pos = p + 1;
                return Ok(Cow::Borrowed(s));
            }
            if b == b'\\' {
                return self.parse_str_escaped(start, p - start);
            }
            if b < 0x20 {
                return Err(fail("unescaped control character in JSON string"));
            }
            p += 1;
        }
        let tail = &bytes[p..];
        let Some(rel) = memchr::memchr2(b'"', b'\\', tail) else {
            return Err(fail("unterminated JSON string"));
        };
        let hit = (p - start) + rel;
        if tail[rel] == b'"' {
            let slice = &bytes[start..start + hit];
            if tail[..rel].iter().any(|&c| c < 0x20) {
                return Err(fail("unescaped control character in JSON string"));
            }
            let s = std::str::from_utf8(slice).map_err(|_| fail("invalid UTF-8 in JSON string"))?;
            self.pos = start + hit + 1;
            return Ok(Cow::Borrowed(s));
        }
        self.parse_str_escaped(start, hit)
    }

    #[cold]
    fn parse_str_escaped(&mut self, start: usize, hit: usize) -> Result<Cow<'a, str>, Failure> {
        let tail = &self.bytes[start..];
        let mut out = Vec::with_capacity(hit + 16);
        let prefix = &tail[..hit];
        if prefix.iter().any(|&c| c < 0x20) {
            return Err(fail("unescaped control character in JSON string"));
        }
        out.extend_from_slice(prefix);
        self.pos = start + hit;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => {
                    let s =
                        String::from_utf8(out).map_err(|_| fail("invalid UTF-8 in JSON string"))?;
                    return Ok(Cow::Owned(s));
                }
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| fail("truncated JSON escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.read_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                require(
                                    self.bytes.get(self.pos) == Some(&b'\\')
                                        && self.bytes.get(self.pos + 1) == Some(&b'u'),
                                    "unpaired UTF-16 surrogate in JSON string",
                                )?;
                                self.pos += 2;
                                let low = self.read_hex4()?;
                                require(
                                    (0xDC00..=0xDFFF).contains(&low),
                                    "invalid low UTF-16 surrogate in JSON string",
                                )?;
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                char::from_u32(cp)
                                    .ok_or_else(|| fail("invalid Unicode code point"))?
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(fail("unexpected low UTF-16 surrogate in JSON string"));
                            } else {
                                char::from_u32(code as u32)
                                    .ok_or_else(|| fail("invalid Unicode code point"))?
                            };
                            let mut tmp = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        }
                        _ => return Err(fail("invalid JSON escape")),
                    }
                }
                0x00..=0x1f => return Err(fail("unescaped control character in JSON string")),
                _ => out.push(b),
            }
        }
        Err(fail("unterminated JSON string"))
    }

    // Fast base64 decode directly into arena; base64 rejects controls and non-ASCII.
    #[inline]
    pub fn parse_b64_into(&mut self, arena: &mut Vec<u8>, what: &str) -> Result<BlobSpan, Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(fail("expected JSON string"));
        }
        self.pos += 1;
        let start = self.pos;
        let tail = &self.bytes[start..];
        let Some(hit) = memchr::memchr2(b'"', b'\\', tail) else {
            return Err(fail("unterminated JSON string"));
        };
        if tail[hit] == b'"' {
            let slice = &tail[..hit];
            self.pos = start + hit + 1;
            return decode_b64_into(slice, arena, what);
        }
        let s = self.parse_str_escaped(start, hit)?;
        decode_b64_into(s.as_bytes(), arena, what)
    }

    #[inline]
    pub fn parse_b64_vec(&mut self, what: &str) -> Result<Vec<u8>, Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(fail("expected JSON string"));
        }
        self.pos += 1;
        let start = self.pos;
        let tail = &self.bytes[start..];
        let Some(hit) = memchr::memchr2(b'"', b'\\', tail) else {
            return Err(fail("unterminated JSON string"));
        };
        if tail[hit] == b'"' {
            let slice = &tail[..hit];
            self.pos = start + hit + 1;
            return decode_b64_bytes(slice, what);
        }
        let s = self.parse_str_escaped(start, hit)?;
        decode_b64_bytes(s.as_bytes(), what)
    }

    #[inline]
    pub fn parse_b64_sha256(&mut self, what: &str) -> Result<[u8; 32], Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(fail("expected JSON string"));
        }
        self.pos += 1;
        let start = self.pos;
        let tail = &self.bytes[start..];
        let Some(hit) = memchr::memchr2(b'"', b'\\', tail) else {
            return Err(fail("unterminated JSON string"));
        };
        if tail[hit] == b'"' {
            let slice = &tail[..hit];
            self.pos = start + hit + 1;
            return sha256_b64_streaming(slice, what);
        }
        let s = self.parse_str_escaped(start, hit)?;
        sha256_b64_streaming(s.as_bytes(), what)
    }

    fn read_hex4(&mut self) -> Result<u16, Failure> {
        require(self.pos + 4 <= self.bytes.len(), "truncated \\u escape")?;
        let mut val = 0u16;
        for i in 0..4 {
            let d = match self.bytes[self.pos + i] {
                b'0'..=b'9' => (self.bytes[self.pos + i] - b'0') as u16,
                b'a'..=b'f' => (self.bytes[self.pos + i] - b'a' + 10) as u16,
                b'A'..=b'F' => (self.bytes[self.pos + i] - b'A' + 10) as u16,
                _ => return Err(fail("invalid hex digit in \\u escape")),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    pub fn parse_opt_str(&mut self) -> Result<Option<Cow<'a, str>>, Failure> {
        if self.peek() == Some(b'n') {
            self.parse_null()?;
            Ok(None)
        } else {
            Ok(Some(self.parse_str()?))
        }
    }

    #[inline]
    pub fn parse_null(&mut self) -> Result<(), Failure> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(())
        } else {
            Err(fail("expected JSON null"))
        }
    }

    #[inline]
    pub fn parse_bool(&mut self) -> Result<bool, Failure> {
        self.skip_ws();
        let rest = &self.bytes[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(fail("expected JSON boolean"))
        }
    }

    #[inline]
    pub fn parse_i64(&mut self) -> Result<i64, Failure> {
        self.skip_ws();
        let neg = if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let d0 = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| fail("expected JSON integer"))?;
        if !d0.is_ascii_digit() {
            return Err(fail("expected JSON integer"));
        }
        let mut acc: u64 = (d0 - b'0') as u64;
        self.pos += 1;
        if d0 == b'0' {
            if matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(fail("leading zero in JSON integer"));
            }
        } else {
            while let Some(&b) = self.bytes.get(self.pos) {
                if !b.is_ascii_digit() {
                    break;
                }
                acc = acc
                    .checked_mul(10)
                    .and_then(|v| v.checked_add((b - b'0') as u64))
                    .ok_or_else(|| fail("JSON integer out of range"))?;
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(fail("expected integer, got float"));
        }
        if neg {
            if acc == (i64::MAX as u64) + 1 {
                Ok(i64::MIN)
            } else if acc <= i64::MAX as u64 {
                Ok(-(acc as i64))
            } else {
                Err(fail("JSON integer out of range"))
            }
        } else {
            i64::try_from(acc).map_err(|_| fail("JSON integer out of range"))
        }
    }

    /// Python also takes a negative one. Refusing it here leaves such a file to Python.
    #[inline]
    pub fn parse_safe_int(&mut self) -> Result<i64, Failure> {
        let v = self.parse_i64()?;
        require(v >= 0 && is_safe_int(v), "integer out of range")?;
        Ok(v)
    }

    #[inline]
    pub fn parse_uint(&mut self, bits: u32) -> Result<i64, Failure> {
        let v = self.parse_i64()?;
        let limit: i64 = if bits >= 53 {
            SAFE_INT
        } else {
            (1i64 << bits) - 1
        };
        require((0..=limit).contains(&v), "record integer out of range")?;
        Ok(v)
    }

    #[inline]
    pub fn parse_key_bytes(&mut self) -> Result<Cow<'a, [u8]>, Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(fail("expected JSON string"));
        }
        self.pos += 1;
        let start = self.pos;
        let bytes = self.bytes;
        let mut p = start;
        let lim = bytes.len().min(start + 64);
        while p < lim {
            let b = bytes[p];
            if b == b'"' {
                self.pos = p + 1;
                return Ok(Cow::Borrowed(&bytes[start..p]));
            }
            if b == b'\\' || b >= 0x80 {
                let s = if b == b'\\' {
                    self.parse_str_escaped(start, p - start)?
                } else {
                    self.pos = start - 1;
                    self.parse_str()?
                };
                return Ok(match s {
                    Cow::Borrowed(st) => Cow::Borrowed(st.as_bytes()),
                    Cow::Owned(st) => Cow::Owned(st.into_bytes()),
                });
            }
            if b < 0x20 {
                return Err(fail("unescaped control character in JSON string"));
            }
            p += 1;
        }
        self.pos = start - 1;
        match self.parse_str()? {
            Cow::Borrowed(st) => Ok(Cow::Borrowed(st.as_bytes())),
            Cow::Owned(st) => Ok(Cow::Owned(st.into_bytes())),
        }
    }

    #[inline]
    pub fn parse_object_bytes<F>(&mut self, mut on_field: F) -> Result<(), Failure>
    where
        F: FnMut(Cow<'a, [u8]>, &mut Self) -> Result<(), Failure>,
    {
        self.expect_byte(b'{')?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_key_bytes()?;
            self.expect_byte(b':')?;
            on_field(key, self)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(fail("expected , or } in JSON object")),
            }
        }
    }

    #[inline]
    pub fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), Failure>
    where
        F: FnMut(Cow<'a, str>, &mut Self) -> Result<(), Failure>,
    {
        self.expect_byte(b'{')?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_str()?;
            self.expect_byte(b':')?;
            on_field(key, self)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(fail("expected , or } in JSON object")),
            }
        }
    }

    #[inline]
    pub fn parse_array<F>(&mut self, mut on_elem: F) -> Result<(), Failure>
    where
        F: FnMut(&mut Self) -> Result<(), Failure>,
    {
        self.expect_byte(b'[')?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            on_elem(self)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(fail("expected , or ] in JSON array")),
            }
        }
    }

    pub fn skip_value(&mut self) -> Result<(), Failure> {
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_str()?;
                Ok(())
            }
            Some(b'{') => self.parse_object(|_, s| s.skip_value()),
            Some(b'[') => self.parse_array(|s| s.skip_value()),
            Some(b't') | Some(b'f') => {
                let _ = self.parse_bool()?;
                Ok(())
            }
            Some(b'n') => self.parse_null(),
            Some(b'-') | Some(b'0'..=b'9') => {
                self.skip_number()?;
                Ok(())
            }
            _ => Err(fail("invalid JSON value")),
        }
    }

    fn skip_number(&mut self) -> Result<(), Failure> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let d0 = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| fail("invalid JSON number"))?;
        require(d0.is_ascii_digit(), "invalid JSON number")?;
        self.pos += 1;
        if d0 != b'0' {
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        } else if matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
            return Err(fail("leading zero in JSON number"));
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            require(
                matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')),
                "invalid JSON fraction",
            )?;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            require(
                matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')),
                "invalid JSON exponent",
            )?;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn parse_raw_json_slice(&mut self) -> Result<&'a [u8], Failure> {
        self.skip_ws();
        let start = self.pos;
        self.skip_value()?;
        Ok(&self.bytes[start..self.pos])
    }
}

#[inline]
pub fn mark_field(seen: &mut u32, bit: u32) -> Result<(), Failure> {
    let mask = 1u32 << bit;
    if (*seen & mask) != 0 {
        return Err(fail("duplicate key in JSON object"));
    }
    *seen |= mask;
    Ok(())
}
