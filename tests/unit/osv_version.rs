//! Semver ordering and OSV `affected` ranges (E2b-S3, offline matching).

use sluis_core::json::{self, Value};
use sluis_core::osv::version::{Version, affects, fixes};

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

#[test]
fn pypi_ranges_are_placed_by_pep_440() {
    // From 2.3.0rc1 up to and including 2.3.0: a semver reading would put
    // `2.3.0rc1` nowhere, and miss `2.3.0.post0` coming after 2.3.0.
    let advisory = doc(
        r#"{"id":"MAL-2026-0102","affected":[{"package":{"ecosystem":"PyPI","name":"IniConfig"},
            "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.3.0rc1"},{"last_affected":"2.3.0"}]}]}]}"#,
    );
    let hit = |name: &str, version: &str| affects(&advisory, "PyPI", name, version);
    for affected in ["2.3.0rc1", "2.3.0rc2", "2.3", "2.3.0", "2.3.0+local"] {
        assert!(hit("iniconfig", affected), "{affected}");
    }
    for clean in ["2.2.0", "2.3.0b9", "2.3.0.post1", "2.3.1", "1!0.1"] {
        assert!(!hit("iniconfig", clean), "{clean}");
    }
    // OSV keeps the published spelling; sluis asks with the normalised one.
    assert!(hit("iniconfig", "2.3.0") && hit("IniConfig", "2.3.0"));
    assert!(!hit("pytest", "2.3.0"));
    // A listed version matches however it is spelled.
    let listed = doc(
        r#"{"id":"MAL-2026-0103","affected":[{"package":{"ecosystem":"PyPI","name":"evil"},"versions":["1.0.0"]}]}"#,
    );
    assert!(affects(&listed, "PyPI", "evil", "1.0"));
    // A version that isn't PEP 440 can't be placed: fail closed.
    assert!(hit("iniconfig", "not-a-version"));
}

/// A version is an advisory's fix only when a range names exactly it as
/// `fixed` (#190): a later version, another package or a `versions` list
/// entry is not.
#[test]
fn only_the_exact_fixed_version_is_a_fix() {
    let a = advisory(
        r#"[{"introduced":"1.0.0"},{"fixed":"1.5.0"},{"introduced":"2.0.0"},{"fixed":"2.1.0"}]"#,
    );
    for (version, expected) in [
        ("1.5.0", true),
        ("2.1.0", true),
        ("v1.5", true),
        ("1.5.1", false),
        ("1.4.9", false),
        ("2.0.0", false),
        ("not a version", false),
    ] {
        assert_eq!(fixes(&a, "npm", "p", version), expected, "{version}");
    }
    assert!(!fixes(&a, "npm", "other", "1.5.0"));
    assert!(!fixes(&a, "crates.io", "p", "1.5.0"));
    let listed =
        doc(r#"{"affected":[{"package":{"ecosystem":"npm","name":"p"},"versions":["1.5.0"]}]}"#);
    assert!(!fixes(&listed, "npm", "p", "1.5.0"));
    // PyPI: the same version spelled another way, and the name normalised.
    let pypi = doc(
        r#"{"affected":[{"package":{"ecosystem":"PyPI","name":"Zope.Interface"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.0"}]}]}]}"#,
    );
    assert!(fixes(&pypi, "PyPI", "zope-interface", "5.0.0"));
    assert!(!fixes(&pypi, "PyPI", "zope-interface", "5.0.1"));
}
