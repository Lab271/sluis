//! Edits `sluis admin` makes to the policy file (E4-S3): an `[[exclude]]`
//! table added or removed as text, everything else kept byte for byte.

use sluis_core::policy::edit::{add_exclusion, remove_exclusion};
use sluis_core::policy::{self, Exclusion};
use sluis_core::registry::Registry;

const EXAMPLE: &str = include_str!("../fixtures/policy/sluis-policy.toml");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn err<T: std::fmt::Debug, E>(r: Result<T, E>) -> E {
    match r {
        Ok(v) => unreachable!("expected an error, got {v:?}"),
        Err(e) => e,
    }
}

fn exclusion(name: &str, versions: Option<&str>) -> Exclusion {
    Exclusion {
        registry: Registry::Npm,
        name: name.to_string(),
        versions: versions.map(str::to_string),
        reason: "a \"quoted\" reason \\ with a backslash".to_string(),
        date: "2026-09-30".to_string(),
    }
}

#[test]
fn an_exclusion_is_added_to_an_empty_file() {
    let text = ok(add_exclusion("", &exclusion("evil", None)));
    let policy = ok(policy::parse(&text));
    assert_eq!(policy.exclusions, vec![exclusion("evil", None)]);
    assert!(text.starts_with("[[exclude]]\n"), "{text}");
}

#[test]
fn adding_keeps_the_rest_of_the_file_as_it_was() {
    let text = ok(add_exclusion(
        EXAMPLE,
        &exclusion("evil", Some(">=1.0.0 <2.0.0")),
    ));
    assert!(text.starts_with(EXAMPLE), "{text}");
    let policy = ok(policy::parse(&text));
    assert_eq!(policy.exclusions.len(), 4);
    assert_eq!(policy.delay_days, 7);
}

#[test]
fn the_same_exclusion_twice_is_refused() {
    let once = ok(add_exclusion("", &exclusion("evil", None)));
    let why = err(add_exclusion(&once, &exclusion("evil", None)));
    assert!(why.contains("already excluded"), "{why}");
    // Another range of the same package is another exclusion.
    ok(add_exclusion(&once, &exclusion("evil", Some("1.x"))));
}

#[test]
fn a_range_the_registry_cannot_read_is_refused() {
    let why = err(add_exclusion("", &exclusion("evil", Some("not a range"))));
    assert!(why.contains("not a npm version range"), "{why}");
}

#[test]
fn removing_takes_only_that_table() {
    let text = ok(remove_exclusion(
        EXAMPLE,
        Registry::Cargo,
        "evil-crate",
        None,
    ));
    let policy = ok(policy::parse(&text));
    let names: Vec<&str> = policy.exclusions.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["left-pad", "old-parser"]);
    assert_eq!(policy.allowed_sources.len(), 1);
    // Every other line is still there, comments included.
    let removed: Vec<&str> = EXAMPLE
        .lines()
        .filter(|l| !text.lines().any(|k| k == *l))
        .collect();
    assert_eq!(
        removed,
        [
            "name = \"evil-crate\"",
            "reason = \"typosquat of a popular crate\"  # every version",
            "date = 2026-08-15",
        ],
        "{text}"
    );
    assert!(!text.contains("\n\n\n"), "{text}");
}

#[test]
fn removing_the_last_table_leaves_one_newline_at_the_end() {
    let added = ok(add_exclusion(EXAMPLE, &exclusion("evil", None)));
    let text = ok(remove_exclusion(&added, Registry::Npm, "evil", None));
    assert_eq!(text, EXAMPLE);
}

#[test]
fn removing_needs_the_range_exactly_as_excluded() {
    let why = err(remove_exclusion(EXAMPLE, Registry::Npm, "left-pad", None));
    assert!(why.contains("not on the exclusion list"), "{why}");
    let text = ok(remove_exclusion(
        EXAMPLE,
        Registry::Npm,
        "left-pad",
        Some(">=1.3.0 <1.4.0 || 2.x"),
    ));
    assert_eq!(ok(policy::parse(&text)).exclusions.len(), 2);
}

#[test]
fn a_cargo_name_matches_as_cargo_does() {
    let text = ok(remove_exclusion(
        EXAMPLE,
        Registry::Cargo,
        "Evil_Crate",
        None,
    ));
    assert_eq!(ok(policy::parse(&text)).exclusions.len(), 2);
}
