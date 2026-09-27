//! Universal and native hashes (spec 001, Req 14).

use sluis_core::hash::{NativeHash, Sha256};

#[test]
fn native_and_universal() {
    let bytes = b"a small crate file";
    let identity = Sha256::of(bytes);
    let cargo = NativeHash::cargo(bytes);
    assert_eq!(identity.hex().len(), 64);
    assert!(cargo.verify(bytes));
    assert!(!cargo.verify(b"different bytes"));
}
