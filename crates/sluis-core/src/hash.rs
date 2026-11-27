//! Universal and native hashes (spec 001, Req 14): sluis's own SHA-256 as
//! identity, and each ecosystem's native hash alongside. Store keys use the
//! sluis hash; verification and the lockfile audit use each ecosystem's own
//! (see [`crate::model::NativeHash`]).
//!
//! Digests parsed from registry metadata are validated here, so a malformed
//! `cksum` or `integrity` is a typed error, never a panic or a silent miss.

use ring::digest::{Context, SHA256, SHA512};

/// Why a hash from registry metadata was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// A hex digest that isn't 64 hex characters.
    BadHex(String),
    /// An npm `integrity` without a `sha512-` entry, e.g. only `sha1-`.
    UnsupportedAlgorithm(String),
    /// A `sha512-` entry whose payload isn't 88 characters of base64.
    BadBase64(String),
}

/// A SHA-256 digest, as lower-case hex: sluis's own identity for an
/// artifact, and the native hash of cargo (`cksum`) and PyPI
/// (`hashes.sha256`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sha256(String);

impl Sha256 {
    /// The SHA-256 of `bytes`.
    #[mvl::total]
    pub fn of(bytes: &[u8]) -> Sha256 {
        let mut context = Context::new(&SHA256);
        context.update(bytes);
        Sha256(hex(context.finish().as_ref()))
    }

    /// The SHA-256 of everything `reader` yields, read in chunks so a large
    /// file is never held in memory.
    #[mvl::partial]
    pub fn of_reader<R: std::io::Read>(mut reader: R) -> std::io::Result<Sha256> {
        let mut context = Context::new(&SHA256);
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            context.update(chunk.get(..n).unwrap_or(&[]));
        }
        Ok(Sha256(hex(context.finish().as_ref())))
    }

    /// A digest from registry metadata: exactly 64 hex characters, in either
    /// case (normalized to lower case).
    #[mvl::total]
    pub fn from_hex(s: &str) -> Result<Sha256, HashError> {
        if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(Sha256(s.to_ascii_lowercase()))
        } else {
            Err(HashError::BadHex(s.to_string()))
        }
    }

    /// The digest as lower-case hex.
    #[mvl::total]
    pub fn hex(&self) -> &str {
        &self.0
    }
}

/// A SHA-512 digest, in npm's Subresource Integrity form (`sha512-<base64>`):
/// the native hash of npm (`dist.integrity`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sha512(String);

/// The base64 length of a SHA-512 digest: 64 bytes, padded.
const SHA512_BASE64_LEN: usize = 88;

impl Sha512 {
    /// The SHA-512 of `bytes`.
    #[mvl::total]
    pub fn of(bytes: &[u8]) -> Sha512 {
        let mut context = Context::new(&SHA512);
        context.update(bytes);
        Sha512(base64_standard(context.finish().as_ref()))
    }

    /// The `sha512-` entry of an npm `integrity` string. An integrity may list
    /// several space-separated entries (SRI); only SHA-512 is accepted
    /// (spike 002), so one without it is [`HashError::UnsupportedAlgorithm`].
    #[mvl::total]
    pub fn from_integrity(integrity: &str) -> Result<Sha512, HashError> {
        let Some(payload) = integrity
            .split_ascii_whitespace()
            .find_map(|entry| entry.strip_prefix("sha512-"))
        else {
            return Err(HashError::UnsupportedAlgorithm(integrity.to_string()));
        };
        if payload.len() == SHA512_BASE64_LEN && payload.chars().all(is_base64_char) {
            Ok(Sha512(payload.to_string()))
        } else {
            Err(HashError::BadBase64(payload.to_string()))
        }
    }

    /// The digest in npm's integrity form, `sha512-<base64>`.
    #[mvl::total]
    pub fn integrity(&self) -> String {
        format!("sha512-{}", self.0)
    }
}

/// Lower-case hex, without indexing into `bytes`.
/// Lower-case hex of `bytes`.
#[mvl::total]
pub fn to_hex(bytes: &[u8]) -> String {
    hex(bytes)
}

/// The bytes a hex string spells, or `None` for odd length or a non-hex digit.
#[mvl::total]
pub fn from_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    let digits = text.as_bytes();
    digits
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => {
                let high = char::from(*high).to_digit(16)?;
                let low = char::from(*low).to_digit(16)?;
                u8::try_from(high.saturating_mul(16).saturating_add(low)).ok()
            }
            // An odd number of digits.
            _ => None,
        })
        .collect()
}

#[mvl::total]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[mvl::total]
fn is_base64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
}

/// Standard (RFC 4648), padded base64: what Subresource Integrity strings
/// use. No external crate (ADR-0001); implemented over `chunks`, so no
/// manual indexing.
#[mvl::total]
pub(crate) fn base64_standard(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = *chunk.first().unwrap_or(&0);
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let sextet = |shift: u32| -> char {
            let index = ((n >> shift) & 0x3f) as usize;
            char::from(*BASE64_ALPHABET.get(index).unwrap_or(&b'A'))
        };
        out.push(sextet(18));
        out.push(sextet(12));
        out.push(if chunk.len() > 1 { sextet(6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(0) } else { '=' });
    }
    out
}

/// Standard, padded base64 of `bytes`: how Go writes an `h1:` hash.
#[mvl::total]
pub fn to_base64(bytes: &[u8]) -> String {
    base64_standard(bytes)
}

/// The bytes a standard, padded base64 string spells (what HTTP `Basic`
/// credentials are), or `None` if it isn't one.
#[mvl::total]
pub fn from_base64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| BASE64_ALPHABET.iter().position(|a| *a == c);
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let [a, b, c, d] = chunk else {
            return None;
        };
        let (a, b) = (value(*a)?, value(*b)?);
        let n = (a << 18) | (b << 12);
        out.push(u8::try_from((n >> 16) & 0xff).ok()?);
        match (c, d) {
            (b'=', b'=') => {}
            (c, b'=') => {
                let n = n | (value(*c)? << 6);
                out.push(u8::try_from((n >> 8) & 0xff).ok()?);
            }
            (c, d) => {
                let n = n | (value(*c)? << 6) | value(*d)?;
                out.push(u8::try_from((n >> 8) & 0xff).ok()?);
                out.push(u8::try_from(n & 0xff).ok()?);
            }
        }
    }
    Some(out)
}
