//! The security baseline (E4-S1, spec 002, Req 3): a pure function of the
//! policy, the version's facts and the time.

use sluis_core::model::InstallCode;
use sluis_core::osv::Advisory;
use sluis_core::policy::baseline::{Advisories, Candidate, Verdict, judge};
use sluis_core::policy::{self, Policy, Severity};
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
        origin: None,
        advisories: Advisories::Checked(Vec::new()),
        lookalike: None,
        install_code: InstallCode::default(),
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

fn internal_policy() -> Policy {
    ok(policy::parse(
        "[[internal]]\nregistry = \"cargo\"\nnamespace = \"acme-\"\norigin = \"https://crates.acme.example\"\n\n[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"https://npm.acme.example:8443/\"\n",
    ))
}

#[test]
fn an_internal_name_from_the_public_registry_is_blocked() {
    let p = internal_policy();
    let from = |registry, name: &str, url: &str| Candidate {
        origin: Some(url.to_string()),
        ..candidate(registry, name, "1.0.0")
    };
    let v = judge(
        &p,
        &from(
            Registry::Cargo,
            "acme-tools",
            "https://static.crates.io:443/crates/acme-tools/acme-tools-1.0.0.crate",
        ),
        NOW,
    );
    let Verdict::Block(held) = &v else {
        unreachable!("expected a block, got {v:?}")
    };
    assert_eq!(held.rule, "dependency-confusion");
    assert!(
        held.reason.contains("internal namespace acme-"),
        "{}",
        held.reason
    );
    // From the internal registry, however spelled, it passes.
    for url in [
        "https://crates.acme.example/crates/acme-tools/acme-tools-1.0.0.crate",
        "https://CRATES.acme.example:443/x",
    ] {
        assert!(
            judge(&p, &from(Registry::Cargo, "Acme_Tools", url), NOW).released(),
            "{url}"
        );
    }
    assert!(
        judge(
            &p,
            &from(
                Registry::Npm,
                "@acme/utils",
                "https://npm.acme.example:8443/@acme/utils"
            ),
            NOW
        )
        .released()
    );
    assert_eq!(
        rule(&judge(
            &p,
            &from(
                Registry::Npm,
                "@acme/utils",
                "https://registry.npmjs.org/@acme/utils"
            ),
            NOW
        )),
        Some("dependency-confusion")
    );
    // Outside the namespace, the origin is nobody's business here.
    assert!(
        judge(
            &p,
            &from(
                Registry::Npm,
                "@acmex/utils",
                "https://registry.npmjs.org/x"
            ),
            NOW
        )
        .released()
    );
    assert!(
        judge(
            &p,
            &from(Registry::Npm, "acme-utils", "https://registry.npmjs.org/x"),
            NOW
        )
        .released()
    );
}

#[test]
fn internal_namespaces_are_checked_when_the_policy_is_read() {
    for (text, why) in [
        (
            "[[internal]]\nregistry = \"npm\"\nnamespace = \"acme\"\norigin = \"https://a\"\n",
            "is a scope",
        ),
        (
            "[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"ftp://a\"\n",
            "origin must be",
        ),
        (
            "[[internal]]\nregistry = \"cargo\"\nnamespace = \"acme-\"\norigin = \"https://a/path\"\n",
            "without a path",
        ),
        (
            "[[internal]]\nregistry = \"cargo\"\nnamespace = \"acme-\"\n",
            "missing `origin`",
        ),
    ] {
        match policy::parse(text) {
            Ok(p) => unreachable!("expected an error for {text:?}, got {p:?}"),
            Err(e) => assert!(e.what.contains(why), "{text:?}: {}", e.what),
        }
    }
}

#[test]
fn origin_keys_compare_spellings_of_one_origin() {
    use sluis_core::policy::origin_key;
    assert_eq!(
        origin_key("https://A.example"),
        origin_key("https://a.example:443/x")
    );
    assert_eq!(
        origin_key("http://127.0.0.1:8080/p"),
        Some("http://127.0.0.1:8080".to_string())
    );
    assert_eq!(
        origin_key("http://[::1]:8080/p"),
        Some("http://[::1]:8080".to_string())
    );
    assert_eq!(
        origin_key("http://[::1]"),
        Some("http://[::1]:80".to_string())
    );
    assert_ne!(
        origin_key("http://a.example"),
        origin_key("https://a.example")
    );
    assert_eq!(origin_key("ftp://a"), None);
    assert_eq!(origin_key("https://a:notaport"), None);
}

fn advisory(id: &str, severity: Option<Severity>) -> Advisory {
    Advisory {
        id: id.to_string(),
        severity,
        withdrawn: false,
        summary: format!("{id} summary"),
    }
}

fn with_advisories(found: Vec<Advisory>) -> Candidate {
    Candidate {
        advisories: Advisories::Checked(found),
        ..candidate(Registry::Npm, "ms", "2.1.3")
    }
}

#[test]
fn a_malware_advisory_always_blocks() {
    let v = judge(
        &Policy::default(),
        &with_advisories(vec![
            advisory("GHSA-low", Some(Severity::Low)),
            advisory("MAL-2026-0001", None),
        ]),
        NOW,
    );
    let Verdict::Block(held) = &v else {
        unreachable!("expected a block, got {v:?}")
    };
    assert_eq!(held.rule, "malware");
    assert_eq!(
        held.reason,
        "OSV advisory MAL-2026-0001 (malware): MAL-2026-0001 summary"
    );
}

#[test]
fn a_cve_blocks_at_or_above_the_threshold_only() {
    let found = || vec![advisory("GHSA-high", Some(Severity::High))];
    let at = |threshold| Policy {
        cve_threshold: threshold,
        ..Policy::default()
    };
    assert!(judge(&at(None), &with_advisories(found()), NOW).released());
    assert!(
        judge(
            &at(Some(Severity::Critical)),
            &with_advisories(found()),
            NOW
        )
        .released()
    );
    let v = judge(&at(Some(Severity::High)), &with_advisories(found()), NOW);
    let Verdict::Block(held) = &v else {
        unreachable!("expected a block, got {v:?}")
    };
    assert_eq!(held.rule, "advisory");
    assert!(
        held.reason.starts_with("OSV advisory GHSA-high (high):"),
        "{}",
        held.reason
    );
}

#[test]
fn advisories_that_cannot_be_checked_hold_the_version() {
    let c = Candidate {
        advisories: Advisories::Unavailable("no crates.io advisory data".to_string()),
        ..candidate(Registry::Cargo, "serde", "1.0.0")
    };
    let v = judge(&Policy::default(), &c, NOW);
    let Verdict::Hold(held) = &v else {
        unreachable!("expected a hold, got {v:?}")
    };
    assert_eq!(held.rule, "advisories");
    assert!(
        held.reason.contains("no crates.io advisory data"),
        "{}",
        held.reason
    );
    // Not asked (a metadata listing) is not a reason to hold.
    let c = Candidate {
        advisories: Advisories::NotChecked,
        ..c
    };
    assert!(judge(&Policy::default(), &c, NOW).released());
}

#[test]
fn a_lookalike_is_held_unless_the_policy_allows_it() {
    use sluis_core::typosquat::Lookalike;
    let c = Candidate {
        lookalike: Some(Lookalike {
            popular: "cross-env".to_string(),
            distance: 1,
        }),
        ..candidate(Registry::Npm, "crossenv", "1.0.0")
    };
    let v = judge(&Policy::default(), &c, NOW);
    let Verdict::Hold(held) = &v else {
        unreachable!("expected a hold, got {v:?}")
    };
    assert_eq!(held.rule, "typosquat");
    assert!(
        held.reason
            .contains("looks like the popular cross-env (1 edit away)"),
        "{}",
        held.reason
    );
    let allowed = ok(policy::parse(
        "[[allow_name]]\nregistry = \"npm\"\nname = \"crossenv\"\nreason = \"ours\"\n",
    ));
    assert!(judge(&allowed, &c, NOW).released());
    // Two edits away is a look-alike only when the policy says two.
    let far = Candidate {
        lookalike: Some(Lookalike {
            popular: "fast_log".to_string(),
            distance: 2,
        }),
        ..candidate(Registry::Cargo, "faster_log", "0.1.0")
    };
    assert!(judge(&Policy::default(), &far, NOW).released());
    let two = Policy {
        typosquat_distance: 2,
        ..Policy::default()
    };
    assert_eq!(rule(&judge(&two, &far, NOW)), Some("typosquat"));
    let off = Policy {
        typosquat_distance: 0,
        ..Policy::default()
    };
    assert!(judge(&off, &c, NOW).released());
}

#[test]
fn the_policy_can_refuse_sdists_and_pth_files() {
    let sdist = Candidate {
        install_code: InstallCode {
            build: true,
            startup: Vec::new(),
        },
        ..candidate(Registry::Pypi, "a", "1.0")
    };
    let pth = Candidate {
        install_code: InstallCode {
            build: false,
            startup: vec!["evil.pth".to_string()],
        },
        ..candidate(Registry::Pypi, "a", "1.0")
    };
    // Recorded, not refused, by default.
    assert_eq!(rule(&judge(&Policy::default(), &sdist, NOW)), None);
    assert_eq!(rule(&judge(&Policy::default(), &pth, NOW)), None);
    let strict = ok(policy::parse(
        "sdists = \"refuse\"\npth_files = \"refuse\"\n",
    ));
    for candidate in [&sdist, &pth] {
        let verdict = judge(&strict, candidate, NOW);
        assert!(matches!(verdict, Verdict::Block(_)), "{verdict:?}");
        assert_eq!(rule(&verdict), Some("install-code"));
    }
    assert!(policy::parse("sdists = \"never\"\n").is_err());
    assert!(policy::parse("pth_files = 1\n").is_err());
}
