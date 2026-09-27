//! Universal and native hashes (spec 001, Req 14): sluis's own SHA-256 as
//! identity, and each ecosystem's native hash alongside. Store keys use the
//! sluis hash; verification and the lockfile audit use each ecosystem's own.

use crate::model::NativeHash;
use ring::digest::{Context, SHA256, SHA512};

/// sluis's own identity for an artifact: the SHA-256 of its bytes, as
/// lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sha256(String);

impl Sha256 {
    /// The SHA-256 of `bytes`, as sluis's own identity.
    #[mvl::total]
    pub fn of(bytes: &[u8]) -> Sha256 {
        let mut context = Context::new(&SHA256);
        context.update(bytes);
        Sha256(hex(context.finish().as_ref()))
    }

    /// The hash as lower-case hex.
    #[mvl::total]
    pub fn hex(&self) -> &str {
        &self.0
    }
}

/// cargo's `cksum`, computed over `bytes` (spike 001, finding 7): the same
/// SHA-256 as sluis's own identity, carried as a [`NativeHash`].
#[mvl::total]
pub fn cargo_cksum(bytes: &[u8]) -> NativeHash {
    NativeHash::Sha256Hex(Sha256::of(bytes).hex().to_string())
}

/// Whether `bytes` matches a cargo `cksum`.
#[mvl::total]
pub fn verify_cargo_cksum(native: &NativeHash, bytes: &[u8]) -> bool {
    match native {
        NativeHash::Sha256Hex(cksum) => Sha256::of(bytes).hex() == cksum,
        NativeHash::Integrity(_) => false,
    }
}

/// npm's `integrity`, computed over `bytes` (spike 002): SHA-512, base64
/// encoded, in Subresource Integrity form (`sha512-<base64>`).
#[mvl::total]
pub fn npm_integrity(bytes: &[u8]) -> NativeHash {
    let mut context = Context::new(&SHA512);
    context.update(bytes);
    NativeHash::Integrity(format!(
        "sha512-{}",
        base64_standard(context.finish().as_ref())
    ))
}

/// Whether `bytes` matches an npm `integrity` string. Only the `sha512-`
/// algorithm is checked (spike 002); other algorithms never match.
#[mvl::total]
pub fn verify_npm_integrity(native: &NativeHash, bytes: &[u8]) -> bool {
    match native {
        NativeHash::Integrity(_) => npm_integrity(bytes) == *native,
        NativeHash::Sha256Hex(_) => false,
    }
}

/// Lower-case hex, without indexing into `bytes`.
#[mvl::total]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard (RFC 4648), padded base64: what Subresource Integrity strings
/// use. No external crate (ADR-0001); implemented over `chunks`, so no
/// manual indexing.
#[mvl::total]
fn base64_standard(bytes: &[u8]) -> String {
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
