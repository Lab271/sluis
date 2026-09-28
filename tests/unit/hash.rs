//! Universal and native hashes (spec 001, Req 14), against real artifacts:
//! the committed fixtures carry the hashes their registries publish.

use sluis_core::hash::{HashError, Sha256, Sha512};
use sluis_core::model::NativeHash;

const CRATE: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if-1.0.0.crate");
const TARBALL: &[u8] = include_bytes!("../fixtures/registry/npm/ms-2.1.3.tgz");
const WHEEL: &[u8] = include_bytes!("../fixtures/registry/pypi/iniconfig-2.3.0-py3-none-any.whl");

/// cfg-if 1.0.0's `cksum` in the crates.io sparse index.
const CFG_IF_CKSUM: &str = "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd";
/// ms 2.1.3's `dist.integrity` in the npm packument.
const MS_INTEGRITY: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";
/// iniconfig 2.3.0's wheel `hashes.sha256` in PyPI's JSON Simple API.
const INICONFIG_SHA256: &str = "f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12";

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// Spec 001, Req 14, scenario "one identity, native checks": the same bytes
/// get sluis's SHA-256 as their identity, and are checked against cargo's
/// own `cksum`.
#[test]
fn native_and_universal() {
    let identity = Sha256::of(CRATE);
    assert_eq!(identity.hex().len(), 64);
    let native = NativeHash::Cargo(ok(Sha256::from_hex(CFG_IF_CKSUM)));
    assert!(native.verify(CRATE));
    assert!(!native.verify(TARBALL));
    // For cargo the identity and the native hash are the same function, but
    // they stay distinct values: one keys the store, the other is checked.
    assert_eq!(identity.hex(), CFG_IF_CKSUM);
}

#[test]
fn npm_integrity_verifies_the_real_tarball() {
    let native = NativeHash::Npm(ok(Sha512::from_integrity(MS_INTEGRITY)));
    assert!(native.verify(TARBALL));
    assert!(!native.verify(CRATE));
    assert_eq!(Sha512::of(TARBALL).integrity(), MS_INTEGRITY);
}

#[test]
fn pypi_sha256_verifies_the_real_wheel() {
    let native = NativeHash::Pypi(ok(Sha256::from_hex(INICONFIG_SHA256)));
    assert!(native.verify(WHEEL));
    assert!(!native.verify(CRATE));
}

#[test]
fn a_tampered_artifact_fails_its_native_hash() {
    let mut tampered = TARBALL.to_vec();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xff;
    }
    assert!(!NativeHash::Npm(ok(Sha512::from_integrity(MS_INTEGRITY))).verify(&tampered));
}

#[test]
fn an_integrity_without_sha512_is_a_typed_error() {
    assert_eq!(
        Sha512::from_integrity("sha1-V0/F4QRA3NnlKqDeJWuDd7ZCmzU="),
        Err(HashError::UnsupportedAlgorithm(
            "sha1-V0/F4QRA3NnlKqDeJWuDd7ZCmzU=".to_string()
        ))
    );
    assert!(matches!(
        Sha512::from_integrity(""),
        Err(HashError::UnsupportedAlgorithm(_))
    ));
    assert!(matches!(
        Sha512::from_integrity("sha512-short"),
        Err(HashError::BadBase64(_))
    ));
    // SRI allows several entries; the sha512 one is used wherever it is.
    let both = format!("sha1-V0/F4QRA3NnlKqDeJWuDd7ZCmzU= {MS_INTEGRITY}");
    assert_eq!(ok(Sha512::from_integrity(&both)).integrity(), MS_INTEGRITY);
}

#[test]
fn a_hex_digest_must_be_64_hex_characters() {
    assert!(matches!(
        Sha256::from_hex(&CFG_IF_CKSUM[1..]),
        Err(HashError::BadHex(_))
    ));
    assert!(matches!(
        Sha256::from_hex(&CFG_IF_CKSUM.replace('b', "g")),
        Err(HashError::BadHex(_))
    ));
    assert_eq!(
        ok(Sha256::from_hex(&CFG_IF_CKSUM.to_ascii_uppercase())).hex(),
        CFG_IF_CKSUM
    );
}

#[test]
fn sha512_matches_a_known_vector() {
    // SHA-512 of the empty string, base64 encoded (RFC 4648).
    assert_eq!(
        Sha512::of(b"").integrity(),
        "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="
    );
}

#[test]
fn verify_relabels_only_matching_bytes_and_reports_a_mismatch() {
    use sluis_core::verified::{into_served, received, verify};
    let native = NativeHash::Npm(ok(Sha512::from_integrity(MS_INTEGRITY)));
    let verified = ok(verify(received(TARBALL.to_vec()), &native));
    assert_eq!(into_served(verified), TARBALL);

    let mismatch = match verify(received(CRATE.to_vec()), &native) {
        Ok(_) => unreachable!("the crate isn't ms's tarball"),
        Err(m) => m,
    };
    assert_eq!(mismatch.expected, native);
    assert_eq!(mismatch.actual.describe(), Sha512::of(CRATE).integrity());
    assert_eq!(
        NativeHash::Cargo(ok(Sha256::from_hex(CFG_IF_CKSUM))).describe(),
        format!("cksum {CFG_IF_CKSUM}")
    );
}
