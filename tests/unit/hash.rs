//! Universal and native hashes (spec 001, Req 14).

use sluis_core::hash::{Sha256, cargo_cksum, verify_cargo_cksum};

#[test]
fn native_and_universal() {
    let bytes = b"a small crate file";
    let identity = Sha256::of(bytes);
    let cksum = cargo_cksum(bytes);
    assert_eq!(identity.hex().len(), 64);
    assert!(verify_cargo_cksum(&cksum, bytes));
    assert!(!verify_cargo_cksum(&cksum, b"different bytes"));
}
