//! Tainted and Verified bytes (ADR-0004), checked by `rust-ifc`: artifact
//! bytes from a registry, another sluis layer or the disk are `Tainted`;
//! [`verify`] is the only function that may relabel them `Verified`; and
//! [`into_served`] is the only way back out, for the store and the response
//! writer. Serving or storing unverified bytes is a compile-time violation.
//!
//! The quarantine's `Released` label (E3-S5) is layer 2's: [`release`] turns
//! `Verified` bytes into `Released` ones, and needs a [`ReleasePermit`], which
//! only the book of records grants, for an artifact whose signed record says
//! `released`. The gate's response writer takes only `Released` bytes.

use crate::hash::{Sha256, Sha512};
use crate::model::NativeHash;
use crate::references::{ArtifactKey, describe};
use crate::refusal::Refusal;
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

/// Why an artifact wasn't verified: the refusal to send, and the mismatch
/// behind it (none when there was no published hash to check against).
#[derive(Debug)]
pub struct Rejected {
    pub refusal: Refusal,
    pub mismatch: Option<Mismatch>,
}

/// The step both the gate and layer 3 take: check `body` against the hash
/// current metadata publishes for `key`. No published hash is `unverifiable`;
/// a mismatch is `integrity_mismatch`. `prefix` names the layer speaking.
#[mvl::total]
pub fn verify_artifact(
    prefix: &str,
    key: &ArtifactKey,
    expected: Option<&NativeHash>,
    body: Vec<u8>,
) -> Result<VerifiedBytes, Rejected> {
    let Some(native) = expected else {
        return Err(Rejected {
            refusal: Refusal::unverifiable(prefix, &describe(key)),
            mismatch: None,
        });
    };
    verify(received(body), native).map_err(|mismatch| Rejected {
        refusal: Refusal::integrity_mismatch(
            prefix,
            &describe(key),
            &mismatch.expected.describe(),
            &mismatch.actual.describe(),
        ),
        mismatch: Some(mismatch),
    })
}

/// Verified bytes, handed to the store or the response writer: the only
/// place a `Verified` label is removed.
#[mvl::relabel(from = "Verified", to = "_", audit)]
#[mvl::total]
pub fn into_served(bytes: VerifiedBytes) -> Vec<u8> {
    bytes.into_inner()
}

/// The label of verified bytes whose record says they may cross to layer 3.
#[mvl::label]
pub struct Released;

/// Verified artifact bytes that may be served downward.
pub type ReleasedBytes = Labeled<Released, Vec<u8>>;

/// Proof that the book of records holds a trusted, released record for an
/// artifact. It can't be made anywhere else.
#[derive(Debug)]
pub struct ReleasePermit(());

impl ReleasePermit {
    /// Only the book grants a permit.
    #[mvl::total]
    pub(crate) fn granted() -> ReleasePermit {
        ReleasePermit(())
    }
}

/// The only way bytes become `Released`: they're verified, and the record
/// says the artifact is released.
#[mvl::relabel(from = "Verified", to = "Released", audit)]
#[mvl::total]
pub fn release(bytes: VerifiedBytes, _permit: &ReleasePermit) -> ReleasedBytes {
    Labeled::<Released, _>::new(bytes.into_inner())
}

/// Released bytes, handed to layer 2's response writer: the only place a
/// `Released` label is removed.
#[mvl::relabel(from = "Released", to = "_", audit)]
#[mvl::total]
pub fn into_response_body(bytes: ReleasedBytes) -> Vec<u8> {
    bytes.into_inner()
}
