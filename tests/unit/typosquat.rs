//! The typosquat score (E4-S6): edit distance against the most downloaded
//! names of each registry, and what it deliberately leaves alone.

use sluis_core::registry::Registry;
use sluis_core::typosquat::{Lookalike, distance, lookalike, lookalike_in, popular};

fn near(popular: &str, distance: u32) -> Option<Lookalike> {
    Some(Lookalike {
        popular: popular.to_string(),
        distance,
    })
}

#[test]
fn distance_counts_edits_and_neighbour_swaps() {
    for (a, b, d) in [
        ("serde", "serde", 0),
        ("serde", "sedre", 1),
        ("crossenv", "cross-env", 1),
        ("lodash", "lodahs", 1),
        ("faster-log", "fast-log", 2),
        ("abc", "xyz", 3),
    ] {
        assert_eq!(distance(a, b, 3), d, "{a} {b}");
    }
    // Past the limit it stops counting.
    assert_eq!(distance("completely", "different", 1), 2);
}

#[test]
fn known_squats_of_popular_names_are_lookalikes() {
    // crossenv (npm, 2017) and rustdecimal (crates.io, 2022) were malicious.
    assert_eq!(lookalike(Registry::Npm, "crossenv"), near("cross-env", 1));
    assert_eq!(
        lookalike(Registry::Cargo, "rustdecimal"),
        near("rust_decimal", 1)
    );
    // faster_log (2025) is two edits from fast_log, which is below the top
    // 5000; against a list that has it, it is found at distance 2.
    assert_eq!(
        lookalike_in(&["fast_log"], Registry::Cargo, "faster_log"),
        near("fast_log", 2)
    );
}

#[test]
fn a_popular_name_is_never_a_lookalike() {
    for registry in Registry::ALL {
        let flagged: Vec<(&str, Option<Lookalike>)> = popular(registry)
            .iter()
            .map(|n| (*n, lookalike(registry, n)))
            .filter(|(_, l)| l.is_some())
            .collect();
        assert!(flagged.is_empty(), "{registry:?}: {flagged:?}");
        match registry {
            // PyPI's list arrives with E5-S5 (#121).
            Registry::Pypi => assert!(popular(registry).is_empty()),
            Registry::Cargo | Registry::Npm => {
                assert!(popular(registry).len() >= 5000, "{registry:?}")
            }
        }
    }
    // cargo takes `_` and `-` as one crate.
    assert_eq!(lookalike(Registry::Cargo, "rust-decimal"), None);
    // npm doesn't: lodash-merge is not lodash.merge.
    assert_eq!(
        lookalike_in(&["lodash.merge"], Registry::Npm, "lodash-merge"),
        near("lodash.merge", 0)
    );
}

#[test]
fn short_names_digit_families_and_one_scope_are_left_alone() {
    assert_eq!(lookalike_in(&["serde"], Registry::Cargo, "serdx"), None);
    assert_eq!(
        lookalike_in(&["gtk3-macros"], Registry::Cargo, "gtk4-macros"),
        None
    );
    assert_eq!(
        lookalike_in(
            &["@aws-sdk/client-sts"],
            Registry::Npm,
            "@aws-sdk/client-sns"
        ),
        None
    );
    // Another scope is someone else's.
    assert_eq!(
        lookalike_in(
            &["@aws-sdk/client-sts"],
            Registry::Npm,
            "@aws-sdkk/client-sts"
        ),
        near("@aws-sdk/client-sts", 1)
    );
}
