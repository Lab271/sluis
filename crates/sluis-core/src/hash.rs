//! Universal and native hashes (spec 001, Req 14): sluis's own SHA-256 as
//! identity, and each ecosystem's native hash alongside. Store keys use the
//! sluis hash; verification and the lockfile audit use each ecosystem's own.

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

/// A registry's own hash of an artifact, alongside sluis's [`Sha256`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NativeHash {
    /// cargo's sparse-index `cksum`: SHA-256 of the crate file, lower-case hex
    /// (spike 001, finding 7).
    Cargo(String),
}

impl NativeHash {
    /// cargo's `cksum` computed over `bytes`.
    #[mvl::total]
    pub fn cargo(bytes: &[u8]) -> NativeHash {
        NativeHash::Cargo(Sha256::of(bytes).hex().to_string())
    }

    /// Whether `bytes` matches this native hash.
    #[mvl::total]
    pub fn verify(&self, bytes: &[u8]) -> bool {
        match self {
            NativeHash::Cargo(cksum) => Sha256::of(bytes).hex() == cksum,
        }
    }
}

/// Lower-case hex, without indexing into `bytes`.
#[mvl::total]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
