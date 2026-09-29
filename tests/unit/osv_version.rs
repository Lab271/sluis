//! Semver ordering and OSV `affected` ranges (E2b-S3, offline matching).

use sluis_core::json::{self, Value};
use sluis_core::osv::version::{Version, affects};

fn v(text: &str) -> Version {
    match Version::parse(text) {
        Some(v) => v,
        None => unreachable!("{text} is a version"),
    }
}

fn doc(text: &str) -> Value {
    match json::parse(text.as_bytes()) {
        Ok(v) => v,
        Err(e) => unreachable!("{e:?}"),
    }
}

#[test]
fn versions_order_per_semver() {
    // The examples in the semver specification, in order.
    let ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.2.0",
        "2.0.0",
        "10.0.0",
    ];
    for pair in ordered.windows(2) {
        let (a, b) = (
            pair.first().copied().unwrap_or(""),
            pair.get(1).copied().unwrap_or(""),
        );
        assert!(v(a) < v(b), "{a} < {b}");
    }
    assert_eq!(v("1.2.3+build5"), v("1.2.3"));
    assert_eq!(v("v1.2"), v("1.2.0"));
    assert_eq!(v("0"), v("0.0.0"));
    for bad in ["", "x", "1.2.3.4", "1..2", "1.2.3-", "-1", "1.a"] {
        assert!(Version::parse(bad).is_none(), "{bad:?}");
    }
}

fn advisory(events: &str) -> Value {
    doc(&format!(
        r#"{{"affected":[{{"package":{{"ecosystem":"npm","name":"p"}},"ranges":[{{"type":"SEMVER","events":{events}}}]}}]}}"#
    ))
}

#[test]
fn ranges_follow_introduced_and_fixed() {
    let a = advisory(
        r#"[{"introduced":"1.0.0"},{"fixed":"1.5.0"},{"introduced":"2.0.0"},{"fixed":"2.1.0"}]"#,
    );
    for (version, expected) in [
        ("0.9.9", false),
        ("1.0.0", true),
        ("1.4.9", true),
        ("1.5.0", false),
        ("1.9.0", false),
        ("2.0.5", true),
        ("2.1.0", false),
    ] {
        assert_eq!(affects(&a, "npm", "p", version), expected, "{version}");
    }
    let from_zero = advisory(r#"[{"introduced":"0"},{"last_affected":"1.2.3"}]"#);
    assert!(affects(&from_zero, "npm", "p", "0.0.1"));
    assert!(affects(&from_zero, "npm", "p", "1.2.3"));
    assert!(!affects(&from_zero, "npm", "p", "1.2.4"));
    let open_ended = advisory(r#"[{"introduced":"3.0.0"}]"#);
    assert!(affects(&open_ended, "npm", "p", "99.0.0"));
}

#[test]
fn only_the_named_package_and_ecosystem_match() {
    let a = advisory(r#"[{"introduced":"0"}]"#);
    assert!(!affects(&a, "crates.io", "p", "1.0.0"));
    assert!(!affects(&a, "npm", "q", "1.0.0"));
    let listed = doc(
        r#"{"affected":[{"package":{"ecosystem":"npm","name":"p"},"versions":["1.0.0","weird-1"]}]}"#,
    );
    assert!(affects(&listed, "npm", "p", "1.0.0"));
    assert!(
        affects(&listed, "npm", "p", "weird-1"),
        "a listed version needs no semver"
    );
    assert!(!affects(&listed, "npm", "p", "1.0.1"));
}

#[test]
fn an_unreadable_range_errs_on_the_side_of_affected() {
    let odd = advisory(r#"[{"introduced":"0"},{"fixed":"not-a-version"}]"#);
    assert!(affects(&odd, "npm", "p", "1.0.0"));
    let git = doc(
        r#"{"affected":[{"package":{"ecosystem":"npm","name":"p"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]}"#,
    );
    assert!(
        !affects(&git, "npm", "p", "1.0.0"),
        "commit ranges say nothing about releases"
    );
    assert!(!affects(&doc("{}"), "npm", "p", "1.0.0"));
}

#[test]
fn a_version_that_does_not_parse_is_affected_by_any_range() {
    let ranged = doc(r#"{"affected":[{"package":{"ecosystem":"npm","name":"x"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}"#);
    assert!(affects(&ranged, "npm", "x", "not-a-version"));
    assert!(!affects(&ranged, "npm", "x", "1.0.0"));
    let git_only = doc(r#"{"affected":[{"package":{"ecosystem":"npm","name":"x"},
            "ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]}"#);
    assert!(!affects(&git_only, "npm", "x", "not-a-version"));
}
