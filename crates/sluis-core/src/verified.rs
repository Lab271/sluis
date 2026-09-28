//! Tainted and Verified bytes (ADR-0004), checked by `rust-ifc`: artifact
//! bytes from a registry, another sluis layer or the disk are `Tainted`;
//! [`verify`] is the only function that may relabel them `Verified`; and
//! [`into_served`] is the only way back out, for the store and the response
//! writer. Serving or storing unverified bytes is a compile-time violation.
//!
//! The quarantine's `Released` label joins in E3; until then the gate
//! releases everything it has verified.

use crate::hash::{Sha256, Sha512};
use crate::model::NativeHash;
use mvl::{Labeled, Tainted};

/// The label of artifact bytes that matched their registry's published hash.
#[mvl::label]
pub struct Verified;

/// Artifact bytes that matched their native hash.
pub type VerifiedBytes = Labeled<Verified, Vec<u8>>;

/// Why bytes weren't verified: they don't match the published hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The native hash the registry published.
    pub expected: NativeHash,
    /// The same kind of hash, computed over the bytes that arrived.
    pub actual: NativeHash,
}

/// Bytes as they arrive from outside this function's trust: a registry,
/// another sluis layer, or a file in the store.
#[mvl::relabel(from = "_", to = "Tainted", audit)]
#[mvl::total]
pub fn received(bytes: Vec<u8>) -> Tainted<Vec<u8>> {
    Tainted::new(bytes)
}

/// The only way bytes become `Verified`: they match `native`, the hash their
/// registry publishes (spec 001, Req 14).
#[mvl::relabel(from = "Tainted", to = "Verified", audit)]
#[mvl::total]
pub fn verify(bytes: Tainted<Vec<u8>>, native: &NativeHash) -> Result<VerifiedBytes, Mismatch> {
    let raw = bytes.into_inner();
    if native.verify(&raw) {
        Ok(Labeled::<Verified, _>::new(raw))
    } else {
        let actual = match native {
            NativeHash::Cargo(_) => NativeHash::Cargo(Sha256::of(&raw)),
            NativeHash::Npm(_) => NativeHash::Npm(Sha512::of(&raw)),
            NativeHash::Pypi(_) => NativeHash::Pypi(Sha256::of(&raw)),
        };
        Err(Mismatch {
            expected: native.clone(),
            actual,
        })
    }
}

/// Verified bytes, handed to the store or the response writer: the only
/// place a `Verified` label is removed.
#[mvl::relabel(from = "Verified", to = "_", audit)]
#[mvl::total]
pub fn into_served(bytes: VerifiedBytes) -> Vec<u8> {
    bytes.into_inner()
}
