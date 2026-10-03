//! Exclusion ranges in each ecosystem's syntax (E2b-S5).

use sluis_core::audit::ranges::{matches, readable};
use sluis_core::registry::Registry::{Cargo, Go, Npm};

#[test]
fn cargo_requirements() {
    for (range, version, expected) in [
        (">=0.2, <0.5", "0.1.9", false),
        (">=0.2, <0.5", "0.2.0", true),
        (">=0.2, <0.5", "0.4.99", true),
        (">=0.2, <0.5", "0.5.0", false),
        ("^1.2.3", "1.2.2", false),
        ("^1.2.3", "1.9.0", true),
        ("^1.2.3", "2.0.0", false),
        ("1.2", "1.2.9", true),
        ("1.2", "1.3.0", true),
        ("1.2", "2.0.0", false),
        ("^0.2.3", "0.2.9", true),
        ("^0.2.3", "0.3.0", false),
        ("^0.0.3", "0.0.3", true),
        ("^0.0.3", "0.0.4", false),
        ("^0", "0.9.9", true),
        ("^0", "1.0.0", false),
        ("~1.2.3", "1.2.9", true),
        ("~1.2.3", "1.3.0", false),
        ("~1", "1.9.0", true),
        ("~1", "2.0.0", false),
        ("=1.2.3", "1.2.3", true),
        ("=1.2.3", "1.2.4", false),
        ("=1.2", "1.2.7", true),
        ("1.2.*", "1.2.9", true),
        ("1.2.*", "1.3.0", false),
        ("1.*", "1.5.0", true),
        ("1.*", "2.0.0", false),
        ("*", "9.9.9", true),
        (">1.2", "1.2.9", false),
        (">1.2", "1.3.0", true),
        ("<=1.2", "1.2.9", true),
        ("<=1.2", "1.3.0", false),
        (">1.2.3", "1.2.3", false),
        ("<1.2.3", "1.2.3", false),
        ("<=1.2.3", "1.2.3", true),
    ] {
        assert_eq!(
            matches(Cargo, range, version),
            expected,
            "{range} vs {version}"
        );
    }
}

#[test]
fn npm_ranges() {
    for (range, version, expected) in [
        (">=1.3.0 <1.4.0 || 2.x", "1.3.5", true),
        (">=1.3.0 <1.4.0 || 2.x", "1.4.0", false),
        (">=1.3.0 <1.4.0 || 2.x", "2.7.1", true),
        (">=1.3.0 <1.4.0 || 2.x", "3.0.0", false),
        ("1.2.3 - 2.3.4", "1.2.2", false),
        ("1.2.3 - 2.3.4", "2.3.4", true),
        ("1.2.3 - 2.3.4", "2.3.5", false),
        ("1.2.3 - 2.3", "2.3.9", true),
        ("1.2.3 - 2.3", "2.4.0", false),
        ("1.2", "1.2.5", true),
        ("1.2", "1.3.0", false),
        ("1.2.3", "1.2.3", true),
        ("1.2.3", "1.2.4", false),
        ("^1.2.3", "1.9.9", true),
        ("^1.2.3", "2.0.0", false),
        ("^0.2.3", "0.2.4", true),
        ("^0.2.3", "0.3.0", false),
        ("~1.2.3", "1.2.9", true),
        ("~1.2.3", "1.3.0", false),
        (">= 1.2.3", "1.2.3", true),
        ("> 1.2.3", "1.2.3", false),
        ("*", "5.0.0", true),
        ("", "5.0.0", true),
        ("v1.2.3", "1.2.3", true),
        ("<2.0.0", "1.9.9", true),
    ] {
        assert_eq!(
            matches(Npm, range, version),
            expected,
            "{range} vs {version}"
        );
    }
}

#[test]
fn what_cant_be_read_matches() {
    for range in [
        "latest", ">>1.0", "1.2.3.4", "1.x.3", ">=", "^1.2,", ",", "1 - ",
    ] {
        assert!(matches(Cargo, range, "1.0.0"), "cargo {range:?}");
        assert!(matches(Npm, range, "1.0.0"), "npm {range:?}");
    }
    assert!(
        matches(Npm, "1.0.0", "not-a-version"),
        "an unreadable version is excluded, not passed"
    );
}

#[test]
fn go_ranges_read_go_versions() {
    for (range, version, expected) in [
        (">=v1.2.0 <v1.4.0", "v1.3.0", true),
        (">=v1.2.0 <v1.4.0", "v1.4.0", false),
        (">=v1.2.0 <v1.4.0", "v1.1.9", false),
        (">=1.2.0 <1.4.0", "v1.3.0", true),
        ("v1.2.3", "v1.2.3", true),
        ("v1.2.3", "v1.2.4", false),
        ("^v1.2.3", "v1.9.0", true),
        ("^v1.2.3", "v2.0.0", false),
        ("<v2.0.0 || >=v3.0.0", "v3.1.0", true),
        ("<v2.0.0 || >=v3.0.0", "v2.5.0", false),
        // A pseudo-version is a pre-release of the version before it.
        ("<v0.5.0", "v0.0.0-20200101000000-abcdefabcdef", true),
        (">=v1.0.0", "v0.0.0-20200101000000-abcdefabcdef", false),
        // `+incompatible` is build metadata.
        ("<v3.0.0", "v2.1.0+incompatible", true),
        // The `v` in a pre-release stays.
        (">=v1.0.0-dev", "v1.0.0-dev", true),
        (">v1.0.0-dev", "v1.0.0-dev", false),
    ] {
        assert!(readable(Go, range), "{range} is readable");
        assert_eq!(
            matches(Go, range, version),
            expected,
            "{version} in {range}"
        );
    }
}
