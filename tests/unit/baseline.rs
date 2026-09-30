//! The security baseline (E4-S1, spec 002, Req 3): a pure function of the
//! policy, the version's facts and the time.

use sluis_core::policy::baseline::{Candidate, Verdict, judge};
use sluis_core::policy::{self, Policy};
use sluis_core::registry::Registry;

const NOW: i64 = 1_790_000_000;
const DAY: i64 = 86_400;

/// `NOW` minus `days` days.
fn ago(days: i64) -> i64 {
    NOW.saturating_sub(days.saturating_mul(DAY))
}

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn example() -> Policy {
    ok(policy::parse(include_str!(
        "../fixtures/policy/sluis-policy.toml"
    )))
}

fn candidate(registry: Registry, package: &str, version: &str) -> Candidate {
    Candidate {
        registry,
        package: package.to_string(),
        version: version.to_string(),
        published_at: Some(ago(365)),
        first_seen: None,
    }
}

fn rule(verdict: &Verdict) -> Option<&'static str> {
    match verdict {
        Verdict::Release => None,
        Verdict::Hold(held) | Verdict::Block(held) => Some(held.rule),
    }
}

#[test]
fn an_old_version_with_nothing_against_it_is_released() {
    let v = judge(
        &example(),
        &candidate(Registry::Cargo, "serde", "1.0.0"),
        NOW,
    );
    assert_eq!(v, Verdict::Release);
    assert!(v.released());
}

#[test]
fn an_excluded_package_is_blocked_with_its_reason() {
    let v = judge(
        &example(),
        &candidate(Registry::Cargo, "evil-crate", "0.1.0"),
        NOW,
    );
    let Verdict::Block(held) = &v else {
        unreachable!("expected a block, got {v:?}")
    };
    assert_eq!(held.rule, "excluded");
    assert!(held.reason.contains("since 2026-08-15"), "{}", held.reason);
    assert!(held.reason.contains("typosquat"), "{}", held.reason);
    assert!(!v.released());
}

#[test]
fn a_cargo_exclusion_ignores_case_and_underscores() {
    let v = judge(
        &example(),
        &candidate(Registry::Cargo, "Evil_Crate", "0.1.0"),
        NOW,
    );
    assert_eq!(rule(&v), Some("excluded"));
}

#[test]
fn an_exclusion_with_a_range_blocks_only_that_range() {
    let p = example();
    for (version, blocked) in [
        ("1.2.9", false),
        ("1.3.0", true),
        ("2.0.1", true),
        ("3.0.0", false),
    ] {
        let v = judge(&p, &candidate(Registry::Npm, "left-pad", version), NOW);
        assert_eq!(v.released(), !blocked, "left-pad {version}: {v:?}");
    }
}

#[test]
fn an_exclusion_applies_to_its_own_registry_only() {
    let v = judge(
        &example(),
        &candidate(Registry::Npm, "evil-crate", "0.1.0"),
        NOW,
    );
    assert_eq!(v, Verdict::Release);
}

#[test]
fn the_same_version_gets_the_same_verdict_for_everyone() {
    // No team, user or client in the input: the baseline can't differ by them.
    let p = example();
    let c = candidate(Registry::Npm, "left-pad", "1.3.0");
    assert_eq!(judge(&p, &c, NOW), judge(&p, &c.clone(), NOW));
}

fn with_delay(days: u32) -> Policy {
    Policy {
        delay_days: days,
        ..Policy::default()
    }
}

fn published(days_ago: i64) -> Candidate {
    Candidate {
        published_at: Some(ago(days_ago)),
        ..candidate(Registry::Cargo, "serde", "1.0.1")
    }
}

#[test]
fn a_version_younger_than_the_delay_is_held_until_it_is_old_enough() {
    let v = judge(&with_delay(3), &published(1), NOW);
    let Verdict::Hold(held) = &v else {
        unreachable!("expected a hold, got {v:?}")
    };
    assert_eq!(held.rule, "delay");
    assert!(
        held.reason.contains("younger than the 3-day delay"),
        "{}",
        held.reason
    );
    // Released two days from now, at publish time plus three days.
    let until = sluis_core::time::format_rfc3339(ago(-2));
    assert!(held.reason.contains(&until), "{}", held.reason);
}

#[test]
fn the_delay_ends_exactly_at_publish_time_plus_the_delay() {
    let p = with_delay(3);
    let at = ago(3);
    let c = Candidate {
        published_at: Some(at),
        ..published(0)
    };
    assert!(judge(&p, &c, NOW).released());
    assert!(!judge(&p, &c, NOW.saturating_sub(1)).released());
}

#[test]
fn a_delay_of_zero_holds_nothing() {
    assert!(judge(&with_delay(0), &published(0), NOW).released());
}

#[test]
fn without_a_publish_time_the_delay_counts_from_first_seen() {
    let p = with_delay(3);
    let seen = |days_ago: i64| Candidate {
        published_at: None,
        first_seen: Some(ago(days_ago)),
        ..published(0)
    };
    let v = judge(&p, &seen(1), NOW);
    let Verdict::Hold(held) = &v else {
        unreachable!("expected a hold, got {v:?}")
    };
    assert!(
        held.reason.contains("first seen by this sluis server"),
        "{}",
        held.reason
    );
    assert!(judge(&p, &seen(4), NOW).released());
    // Neither known: counted from now, so held for the whole delay.
    let unknown = Candidate {
        published_at: None,
        first_seen: None,
        ..published(0)
    };
    assert!(!judge(&p, &unknown, NOW).released());
}

#[test]
fn an_exclusion_is_reported_before_the_delay() {
    let mut p = example();
    p.delay_days = 3;
    let c = Candidate {
        published_at: Some(NOW),
        ..candidate(Registry::Cargo, "evil-crate", "0.1.0")
    };
    assert_eq!(rule(&judge(&p, &c, NOW)), Some("excluded"));
}
