//! Universal and native hashes (spec 001, Req 14).

use sluis_core::hash::{
    Sha256, cargo_cksum, npm_integrity, verify_cargo_cksum, verify_npm_integrity,
};

#[test]
fn native_and_universal() {
    let bytes = b"a small crate file";
    let identity = Sha256::of(bytes);
    let cksum = cargo_cksum(bytes);
    assert_eq!(identity.hex().len(), 64);
    assert!(verify_cargo_cksum(&cksum, bytes));
    assert!(!verify_cargo_cksum(&cksum, b"different bytes"));
}

#[test]
fn npm_integrity_is_sha512_and_verifies() {
    let bytes = b"a small tarball";
    let integrity = npm_integrity(bytes);
    assert!(verify_npm_integrity(&integrity, bytes));
    assert!(!verify_npm_integrity(&integrity, b"different bytes"));
    // A known SHA-512 vector, base64 encoded (RFC 4648): the SRI form npm
    // records in a packument's `dist.integrity`.
    assert_eq!(
        npm_integrity(b""),
        sluis_core::model::NativeHash::Integrity(
            "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="
                .to_string()
        )
    );
}
