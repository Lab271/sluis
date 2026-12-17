//! Which refused handshakes share one report (#476): by reason and the
//! certificate presented, so one client's refusals don't hide another's
//! behind the NLB's shared address.

use sluis_core::http::tls::refusal_key;
use sluis_core::identity::ClientCert;

fn cert(fingerprint: &str) -> ClientCert {
    ClientCert {
        fingerprint: fingerprint.to_string(),
        ..Default::default()
    }
}

#[test]
fn a_refusal_is_keyed_by_reason_and_certificate() {
    let a = refusal_key("revoked", Some(&cert("aa")));
    let b = refusal_key("revoked", Some(&cert("bb")));
    let other_reason = refusal_key("expired", Some(&cert("aa")));
    assert_ne!(a, b);
    assert_ne!(a, other_reason);
    assert_eq!(a, refusal_key("revoked", Some(&cert("aa"))));
}

#[test]
fn a_refusal_without_a_certificate_is_keyed_by_reason_alone() {
    assert_eq!(refusal_key("timeout", None), "timeout");
    assert_ne!(
        refusal_key("timeout", None),
        refusal_key("unknown CA", None)
    );
}
