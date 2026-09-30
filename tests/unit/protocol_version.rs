//! Version negotiation between the layers (E3-S2; spec 002, Req 18): a total
//! function over (ours, theirs), and the refusal text for a pair that
//! doesn't work together.

use sluis_core::http::request::RequestHead;
use sluis_core::protocol::version::{Negotiation, Side, negotiate, upgrade_message};
use sluis_core::protocol::{PROTOCOL_HEADER, check_version_as};

#[test]
fn equal_and_adjacent_versions_are_compatible_and_speak_the_older() {
    assert_eq!(negotiate(1, 1), Negotiation::Compatible(1));
    assert_eq!(negotiate(2, 1), Negotiation::Compatible(1));
    assert_eq!(negotiate(1, 2), Negotiation::Compatible(1));
    assert_eq!(negotiate(0, 1), Negotiation::Compatible(0));
}

#[test]
fn two_or_more_apart_is_incompatible_and_names_the_older_side() {
    assert_eq!(
        negotiate(3, 1),
        Negotiation::Incompatible {
            older: Side::Theirs
        }
    );
    assert_eq!(
        negotiate(1, 3),
        Negotiation::Incompatible { older: Side::Ours }
    );
    assert_eq!(
        negotiate(0, u32::MAX),
        Negotiation::Incompatible { older: Side::Ours }
    );
    assert_eq!(
        negotiate(u32::MAX, 0),
        Negotiation::Incompatible {
            older: Side::Theirs
        }
    );
}

#[test]
fn negotiation_is_symmetric_in_compatibility() {
    for ours in 0..6u32 {
        for theirs in 0..6u32 {
            let forward = matches!(negotiate(ours, theirs), Negotiation::Compatible(_));
            let backward = matches!(negotiate(theirs, ours), Negotiation::Compatible(_));
            assert_eq!(forward, backward, "{ours} vs {theirs}");
        }
    }
}

#[test]
fn the_upgrade_message_names_both_versions_and_what_to_upgrade() {
    let proxy_behind = upgrade_message(3, 1, Side::Theirs);
    assert!(proxy_behind.contains("Sluis-Protocol: 3"));
    assert!(proxy_behind.contains("the request says 1"));
    assert!(proxy_behind.ends_with("upgrade the proxy\n"));
    let server_behind = upgrade_message(1, 3, Side::Ours);
    assert!(server_behind.ends_with("upgrade the server\n"));
}

fn request(path: &str, version: Option<&str>) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: version
            .map(|v| vec![(PROTOCOL_HEADER.to_string(), v.to_string())])
            .unwrap_or_default(),
    }
}

#[test]
fn check_version_accepts_adjacent_and_refuses_the_rest() {
    assert!(check_version_as(&request("/npm/ms", Some("1")), 2).is_ok());
    assert!(check_version_as(&request("/npm/ms", Some("2")), 1).is_ok());
    for (theirs, ours) in [(Some("1"), 3), (Some("3"), 1), (Some("x"), 1), (None, 1)] {
        let Err(refusal) = check_version_as(&request("/npm/ms", theirs), ours) else {
            unreachable!("{theirs:?} vs {ours} should be refused");
        };
        assert_eq!(refusal.status, 400);
        // npm shows only the message of a JSON body.
        assert_eq!(refusal.header("content-type"), Some("application/json"));
    }
}
