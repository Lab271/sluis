//! Universal and native hashes (spec 001, Req 14): sluis's own SHA-256 as
//! identity, and each ecosystem's native hash alongside. Store keys use the
//! sluis hash; verification and the lockfile audit use each ecosystem's own.

use crate::model::NativeHash;
use ring::digest::{Context, SHA256};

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

/// Lower-case hex, without indexing into `bytes`.
#[mvl::total]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
