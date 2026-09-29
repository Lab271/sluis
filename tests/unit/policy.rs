//! The policy file (E2b-S2): the example fixture, the defaults, and that
//! every kind of mistake is an error with its line.

use sluis_core::policy::{self, AllowedSource, Policy, PolicyError, Severity};
use sluis_core::registry::Registry;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn refused(text: &str) -> PolicyError {
    match policy::parse(text) {
        Ok(p) => unreachable!("expected an error, got {p:?}"),
        Err(e) => e,
    }
}

#[test]
fn the_example_policy_parses() {
    let p = ok(policy::parse(include_str!(
        "../fixtures/policy/sluis-policy.toml"
    )));
    assert_eq!(p.delay_days, 7);
    assert_eq!(p.cve_threshold, Some(Severity::High));
    assert_eq!(p.exclusions.len(), 3);
    let Some(first) = p.exclusions.first() else {
        unreachable!("three exclusions");
    };
    assert_eq!(first.registry, Registry::Npm);
    assert_eq!(first.name, "left-pad");
    assert_eq!(first.versions.as_deref(), Some(">=1.3.0 <1.4.0 || 2.x"));
    assert_eq!(first.date, "2026-09-01");
    assert_eq!(p.exclusions.get(1).map(|e| e.versions.clone()), Some(None));
    assert_eq!(
        p.allowed_sources,
        [AllowedSource {
            name: "mvl".to_string(),
            source: "git+https://github.com/mvl-lang/mvl-rust".to_string(),
            reason: "the build gate; a git dependency because it isn't on crates.io (#25)"
                .to_string(),
        }]
    );
}

#[test]
fn no_file_means_a_three_day_delay_and_warn_only_cves() {
    let p = Policy::default();
    assert_eq!(p.delay_days, 3);
    assert_eq!(p.cve_threshold, None);
    assert!(p.exclusions.is_empty() && p.allowed_sources.is_empty());
    assert_eq!(ok(policy::parse("# nothing set\n")), p);
}

#[test]
fn unknown_keys_and_tables_are_errors_with_their_line() {
    assert_eq!(refused("delay_day = 3\n").line, 1);
    assert_eq!(refused("delay_days = 3\n\n[[exlude]]\n").line, 3);
    let typo = "[[exclude]]\nregistry = \"npm\"\nname = \"x\"\nreason = \"r\"\ndate = 2026-01-01\nversion = \"1\"\n";
    let e = refused(typo);
    assert_eq!(e.line, 6);
    assert!(e.what.contains("version"), "{}", e.what);
}

#[test]
fn bad_values_are_errors() {
    assert_eq!(refused("delay_days = \"3\"\n").line, 1);
    assert_eq!(refused("delay_days = -1\n").line, 1);
    assert_eq!(refused("delay_days = 99999\n").line, 1);
    assert_eq!(refused("cve_threshold = \"severe\"\n").line, 1);
    assert_eq!(refused("delay_days = 3 4\n").line, 1);
    assert_eq!(refused("reason = \"open\n").line, 1);
    assert_eq!(refused("reason = \"a\" b\n").line, 1);
    assert_eq!(refused("reason = \"a\\n\"\n").line, 1);
    assert_eq!(refused("delay_days = 3\ndelay_days = 4\n").line, 2);
    assert_eq!(refused("[exclude]\n").line, 1);
}

fn exclude(body: &str) -> String {
    format!("[[exclude]]\nname = \"x\"\nreason = \"r\"\ndate = 2026-01-01\n{body}")
}

#[test]
fn an_exclusion_needs_its_fields_and_a_valid_range() {
    for missing in ["name", "reason", "date", "registry"] {
        let text: String = exclude("registry = \"cargo\"\n")
            .lines()
            .filter(|l| !l.starts_with(missing))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(refused(&text).what.contains(missing), "{missing}");
    }
    assert!(policy::parse(&exclude("registry = \"pypi\"\n")).is_err());
    assert!(policy::parse(&exclude("registry = \"cargo\"\ndate = 2026-13-01\n")).is_err());
    for (registry, range, valid) in [
        ("cargo", ">=1.2, <2", true),
        ("cargo", "^0.4.1", true),
        ("cargo", "=1.0.0-rc.1", true),
        ("cargo", "*", true),
        ("cargo", ">= 1.2", true),
        ("npm", ">= 1.2.3", true),
        ("cargo", ">=1.2 <2", false),
        ("cargo", "1.2,", false),
        ("cargo", "latest", false),
        ("cargo", "1.x || 2", false),
        ("npm", ">=1.2 <2", true),
        ("npm", "^1.2.3 || 2.x", true),
        ("npm", "1.2.3 - 2.3.4", true),
        ("npm", "v1.0.0", true),
        ("npm", ">>>1.0", false),
        ("npm", "latest", false),
        ("npm", "1.0; drop", false),
    ] {
        let body = format!("registry = \"{registry}\"\nversions = \"{range}\"\n");
        let text = exclude(&body)
            .replace("date = 2026-01-01\n", "")
            .replace("name = \"x\"", "name = \"x\"\ndate = 2026-01-01");
        assert_eq!(
            policy::parse(&text).is_ok(),
            valid,
            "{registry} range `{range}`"
        );
    }
}

#[test]
fn a_hostile_policy_is_an_error_not_a_panic() {
    for text in [
        "[[",
        "[[]]",
        "=",
        "= 3",
        "a = ",
        "a = \"",
        "a = \"\\",
        "a = 99999999999999999999",
        "\u{0}",
        "[[exclude]]\ndate = 2026-02-",
        "[[exclude]]\ndate = \u{e9}026-02-03",
    ] {
        assert!(policy::parse(text).is_err(), "{text:?}");
    }
}
