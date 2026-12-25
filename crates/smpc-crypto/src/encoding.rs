//! Byte strings with length prefixes, the signing payload, and lowercase hexadecimal text.

use crate::{CryptoError, SessionId, Suite};

const SIGN_TAG: &[u8] = b"THESMPC-v1.1-sign";

/// Builds a canonical encoding. All integers are unsigned and big-endian.
#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    #[must_use]
    pub fn new(tag: &[u8]) -> Self {
        Self(tag.to_vec())
    }

    #[must_use]
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn u16(self, value: u16) -> Self {
        self.raw(&value.to_be_bytes())
    }

    #[must_use]
    pub fn u32(self, value: u32) -> Self {
        self.raw(&value.to_be_bytes())
    }

    #[must_use]
    pub fn u64(self, value: u64) -> Self {
        self.raw(&value.to_be_bytes())
    }

    /// Appends the 4-byte length of `bytes`, then `bytes`.
    #[must_use]
    pub fn lp(self, bytes: &[u8]) -> Self {
        let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.u32(length).raw(bytes)
    }

    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads a canonical encoding and rejects missing or extra bytes.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub fn take(&mut self, length: usize) -> Result<&'a [u8], CryptoError> {
        let (head, tail) =
            self.0.split_at_checked(length).ok_or(CryptoError::Encoding("the input is too short"))?;
        self.0 = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn tag(&mut self, tag: &[u8]) -> Result<(), CryptoError> {
        if self.take(tag.len())? == tag { Ok(()) } else { Err(CryptoError::Encoding("wrong domain tag")) }
    }

    pub fn u8(&mut self) -> Result<u8, CryptoError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub fn u16(&mut self) -> Result<u16, CryptoError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, CryptoError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn lp(&mut self) -> Result<&'a [u8], CryptoError> {
        let length = u32::from_be_bytes(self.array()?);
        self.take(usize::try_from(length).map_err(|_| CryptoError::Encoding("the length is too large"))?)
    }

    pub fn text(&mut self) -> Result<&'a str, CryptoError> {
        std::str::from_utf8(self.lp()?).map_err(|_| CryptoError::Encoding("the text is not UTF-8"))
    }

    pub const fn finish(self) -> Result<(), CryptoError> {
        if self.0.is_empty() { Ok(()) } else { Err(CryptoError::Encoding("the input is too long")) }
    }
}

/// Returns the bytes that the signer nodes sign for one `message_digest`.
///
/// Only the hybrid suite binds `session_id`. The FROST suite signs the digest without a prefix.
#[must_use]
pub fn signing_payload(suite: Suite, key_id: &str, digest: &[u8], session: &SessionId) -> Vec<u8> {
    if suite == Suite::Frost {
        return digest.to_vec();
    }
    let writer = Writer::new(SIGN_TAG).lp(suite.id().as_bytes()).lp(key_id.as_bytes()).lp(digest);
    if suite == Suite::Hybrid { writer.lp(session).finish() } else { writer.finish() }
}

/// Returns true if `key_id` matches `^[a-z0-9][a-z0-9_-]{0,63}$`.
#[must_use]
pub fn valid_key_id(key_id: &str) -> bool {
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    match key_id.as_bytes() {
        [first, rest @ ..] => {
            plain(first)
                && rest.len() <= 63
                && rest.iter().all(|byte| plain(byte) || matches!(byte, b'_' | b'-'))
        }
        [] => false,
    }
}

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encodes bytes as lowercase hexadecimal text.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let digit = |value: u8| DIGITS.get(usize::from(value)).copied().map_or('0', char::from);
    bytes.iter().flat_map(|byte| [digit(byte >> 4), digit(byte & 15)]).collect()
}

/// Decodes lowercase hexadecimal text. Uppercase digits are invalid, so each value has one form.
pub fn from_hex(text: &str) -> Result<Vec<u8>, CryptoError> {
    let value = |digit: &u8| match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(CryptoError::Encoding("invalid hexadecimal text")),
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(CryptoError::Encoding("odd number of hexadecimal digits"));
    }
    pairs.iter().map(|[high, low]| Ok(value(high)? << 4 | value(low)?)).collect()
}

/// Decodes lowercase hexadecimal text of an exact length.
pub fn array_from_hex<const N: usize>(text: &str) -> Result<[u8; N], CryptoError> {
    from_hex(text)?.try_into().map_err(|_| CryptoError::Encoding("wrong number of bytes"))
}
