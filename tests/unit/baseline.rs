//! The security baseline (E4-S1, spec 002, Req 3): a pure function of the
//! policy, the version's facts and the time.

use sluis_core::model::InstallCode;
use sluis_core::osv::Advisory;
use sluis_core::policy::baseline::{Advisories, Candidate, Verdict, judge, rule_of_reason};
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
        fixes: Vec::new(),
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
        informational: None,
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

/// RUSTSEC-2026-0192 names every ttf-parser version and has no severity
/// (#409): under `cve_threshold = "high"` none of them may be blocked.
#[test]
fn an_unmaintained_notice_does_not_block_any_version() {
    let notice = sluis_core::osv::parse_advisory(
        br#"{"id":"RUSTSEC-2026-0192","summary":"unmaintained","database_specific":{"informational":"unmaintained"}}"#,
    );
    let Ok(notice) = notice else {
        unreachable!("advisory must parse")
    };
    let policy = Policy {
        cve_threshold: Some(Severity::High),
        ..Policy::default()
    };
    for version in ["0.1.0", "0.20.0", "0.25.1"] {
        let c = Candidate {
            advisories: Advisories::Checked(vec![notice.clone()]),
            ..candidate(Registry::Cargo, "ttf-parser", version)
        };
        assert!(judge(&policy, &c, NOW).released(), "{version}");
    }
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

// == the baseline as a list of rules (#204)

mod rules {
    use super::{NOW, ago, candidate, example, ok};
    use sluis_core::model::InstallCode;
    use sluis_core::osv::Advisory;
    use sluis_core::policy::baseline::{
        Advisories, Held, RULES, Rule, Ruling, VersionFacts, advisories, delay, delay_until,
        exclusions, install_build, install_startup, internal_namespace, rulings, typosquat,
    };
    use sluis_core::policy::{self, Policy};
    use sluis_core::registry::Registry;
    use sluis_core::typosquat::Lookalike;

    fn facts(registry: Registry, package: &str, version: &str) -> VersionFacts {
        VersionFacts::from(&candidate(registry, package, version))
    }

    /// A rule, a policy and facts it applies to, and the ruling's kind and id.
    type Case<'a> = (
        &'a str,
        Rule,
        &'a Policy,
        &'a VersionFacts,
        (&'a str, &'a str),
    );

    /// The kind of a ruling and its rule id.
    fn kind(ruling: &Ruling) -> (&'static str, &'static str) {
        match ruling {
            Ruling::Warn(h) => ("warn", h.rule),
            Ruling::Hold(h) => ("hold", h.rule),
            Ruling::HoldUntil(_, h) => ("hold-until", h.rule),
            Ruling::HoldForReview(h) => ("hold-for-review", h.rule),
            Ruling::Block(h) => ("block", h.rule),
        }
    }

    #[test]
    fn a_plain_old_version_gets_no_ruling_from_any_rule() {
        let plain = facts(Registry::Cargo, "serde", "1.0.0");
        for rule in RULES {
            assert_eq!(rule(&example(), &plain, None, NOW), None);
        }
        assert_eq!(rulings(&example(), &plain, None, NOW), Vec::new());
    }

    #[test]
    fn each_rule_rules_on_what_it_is_about_with_its_kind_of_hold() {
        let internal = ok(policy::parse(
            "[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"https://npm.acme.example\"\n",
        ));
        let strict = ok(policy::parse(
            "sdists = \"refuse\"\npth_files = \"refuse\"\n",
        ));
        let confused = VersionFacts {
            origin: Some("https://registry.npmjs.org/@acme/x".to_string()),
            ..facts(Registry::Npm, "@acme/x", "1.0.0")
        };
        let malware = VersionFacts {
            advisories: Advisories::Checked(vec![Advisory {
                id: "MAL-1".to_string(),
                severity: None,
                withdrawn: false,
                informational: None,
                summary: "bad".to_string(),
            }]),
            ..facts(Registry::Npm, "ms", "2.1.3")
        };
        let unchecked = VersionFacts {
            advisories: Advisories::Unavailable("down".to_string()),
            ..facts(Registry::Npm, "ms", "2.1.3")
        };
        let sdist = VersionFacts {
            install_code: InstallCode {
                build: true,
                startup: Vec::new(),
            },
            ..facts(Registry::Pypi, "a", "1.0")
        };
        let pth = VersionFacts {
            install_code: InstallCode {
                build: false,
                startup: vec!["x.pth".to_string()],
            },
            ..facts(Registry::Pypi, "a", "1.0")
        };
        let lookalike = VersionFacts {
            lookalike: Some(Lookalike {
                popular: "cross-env".to_string(),
                distance: 1,
            }),
            ..facts(Registry::Npm, "crossenv", "1.0.0")
        };
        let young = VersionFacts {
            published_at: Some(ago(1)),
            ..facts(Registry::Cargo, "serde", "1.0.0")
        };
        let default = Policy::default();
        let cases: [Case; 8] = [
            (
                "internal",
                internal_namespace,
                &internal,
                &confused,
                ("block", "dependency-confusion"),
            ),
            (
                "excluded",
                exclusions,
                &example(),
                &facts(Registry::Cargo, "evil-crate", "0.1.0"),
                ("block", "excluded"),
            ),
            (
                "malware",
                advisories,
                &default,
                &malware,
                ("block", "malware"),
            ),
            (
                "unchecked",
                advisories,
                &default,
                &unchecked,
                ("hold", "advisories"),
            ),
            (
                "sdist",
                install_build,
                &strict,
                &sdist,
                ("block", "install-code"),
            ),
            (
                "pth",
                install_startup,
                &strict,
                &pth,
                ("block", "install-code"),
            ),
            (
                "lookalike",
                typosquat,
                &default,
                &lookalike,
                ("hold-for-review", "typosquat"),
            ),
            (
                "young",
                delay,
                &Policy {
                    delay_days: 3,
                    ..Policy::default()
                },
                &young,
                ("hold-until", "delay"),
            ),
        ];
        for (name, rule, policy, facts, want) in cases {
            let got = rule(policy, facts, None, NOW);
            assert_eq!(got.as_ref().map(kind), Some(want), "{name}: {got:?}");
        }
    }

    #[test]
    fn the_delay_holds_until_the_instant_the_views_are_good_until() {
        let c = sluis_core::policy::baseline::Candidate {
            published_at: Some(ago(1)),
            ..candidate(Registry::Cargo, "serde", "1.0.0")
        };
        let p = Policy {
            delay_days: 3,
            ..Policy::default()
        };
        let Some(Ruling::HoldUntil(until, _)) = delay(&p, &VersionFacts::from(&c), None, NOW)
        else {
            unreachable!("the delay holds a day-old version")
        };
        assert_eq!(until, delay_until(&p, &c, NOW));
        assert_eq!(until, ago(1).saturating_add(3 * super::DAY));
    }

    #[test]
    fn every_ruling_is_listed_in_rule_order() {
        let both = VersionFacts {
            published_at: Some(ago(1)),
            ..facts(Registry::Cargo, "evil-crate", "0.1.0")
        };
        let p = Policy {
            delay_days: 3,
            ..example()
        };
        let got: Vec<_> = rulings(&p, &both, None, NOW).iter().map(kind).collect();
        assert_eq!(got, [("block", "excluded"), ("hold-until", "delay")]);
    }

    #[test]
    fn judge_takes_the_first_rule_that_decides() {
        use sluis_core::policy::baseline::{Candidate, Verdict, judge};
        let rule = |verdict: Verdict| match verdict {
            Verdict::Release => ("release", ""),
            Verdict::Hold(h) => ("hold", h.rule),
            Verdict::Block(h) => ("block", h.rule),
        };
        // Advisories that can't be checked hold before install code blocks.
        let strict = ok(policy::parse(
            "sdists = \"refuse\"\npth_files = \"refuse\"\n",
        ));
        let unchecked_sdist = Candidate {
            advisories: Advisories::Unavailable("down".to_string()),
            install_code: InstallCode {
                build: true,
                startup: Vec::new(),
            },
            ..candidate(Registry::Pypi, "a", "1.0")
        };
        assert_eq!(
            rule(judge(&strict, &unchecked_sdist, NOW)),
            ("hold", "advisories")
        );
        // An exclusion blocks before the delay holds.
        let young_excluded = Candidate {
            published_at: Some(ago(1)),
            ..candidate(Registry::Cargo, "evil-crate", "0.1.0")
        };
        let p = Policy {
            delay_days: 3,
            ..example()
        };
        assert_eq!(rule(judge(&p, &young_excluded, NOW)), ("block", "excluded"));
    }

    #[test]
    fn malware_advisory_and_exclusion_recall_and_only_the_delay_is_timed() {
        let held = |rule| Held {
            rule,
            reason: String::new(),
        };
        assert!(held("malware").recalls());
        assert!(held("advisory").recalls());
        // An exclusion added after the release recalls it (#280).
        assert!(held("excluded").recalls());
        assert!(!held("advisories").recalls());
        assert!(held("delay").is_delay());
        assert!(!held("typosquat").is_delay());
    }

    #[test]
    fn the_wider_facts_start_empty_from_a_candidate() {
        let f = facts(Registry::Npm, "ms", "2.1.3");
        assert_eq!(
            (
                &f.licence,
                &f.yanked,
                &f.deprecated,
                &f.publisher,
                &f.provenance,
                f.dependencies.len()
            ),
            (&None, &None, &None, &None, &None, 0)
        );
    }
}

mod security_fixes {
    //! `[security_fixes]` (#190): a version an advisory names as its fix
    //! waits hours, not the delay; nothing else about it changes.
    use super::*;
    use sluis_core::policy::SecurityFixes;
    use sluis_core::policy::baseline::{delay_until, released_early};

    const HOUR: i64 = 3_600;

    fn policy(hours: u32, min: Severity) -> Policy {
        Policy {
            delay_days: 3,
            security_fixes: Some(SecurityFixes {
                delay_hours: hours,
                min_severity: min,
            }),
            ..Policy::default()
        }
    }

    /// `rustls 0.23.46`, published `hours_ago`, fixing `fixes`.
    fn fix(hours_ago: i64, fixes: Vec<Advisory>) -> Candidate {
        Candidate {
            published_at: Some(NOW.saturating_sub(hours_ago.saturating_mul(HOUR))),
            fixes,
            ..candidate(Registry::Cargo, "rustls", "0.23.46")
        }
    }

    fn high() -> Vec<Advisory> {
        vec![advisory("RUSTSEC-2026-0348", Some(Severity::High))]
    }

    #[test]
    fn a_fix_waits_its_hours_then_is_released_with_a_note() {
        let p = policy(24, Severity::High);
        let young = judge(&p, &fix(5, high()), NOW);
        let Verdict::Hold(held) = &young else {
            unreachable!("expected a hold, got {young:?}")
        };
        assert_eq!(held.rule, "delay");
        assert!(
            held.reason
                .contains("younger than the 24-hour wait for a fix of RUSTSEC-2026-0348 (high)"),
            "{}",
            held.reason
        );
        assert_eq!(
            delay_until(&p, &fix(5, high()), NOW),
            NOW.saturating_add(19 * HOUR)
        );

        let waited = fix(30, high());
        assert!(judge(&p, &waited, NOW).released());
        assert_eq!(
            released_early(&p, &waited, NOW).as_deref(),
            Some(
                "released after 24 hours, before the 3-day delay: it fixes RUSTSEC-2026-0348 (high) ([security_fixes])"
            )
        );
        // Past the full delay it is an ordinary release.
        assert_eq!(released_early(&p, &fix(80, high()), NOW), None);
    }

    #[test]
    fn only_a_known_severity_at_or_above_the_minimum_shortens_the_delay() {
        let p = policy(24, Severity::High);
        for fixes in [
            Vec::new(),
            vec![advisory("RUSTSEC-2026-0349", Some(Severity::Low))],
            vec![advisory("RUSTSEC-2026-0350", None)],
            vec![advisory("MAL-2026-0001", Some(Severity::Critical))],
            vec![Advisory {
                withdrawn: true,
                ..advisory("GHSA-xxxx", Some(Severity::Critical))
            }],
        ] {
            let c = fix(30, fixes.clone());
            assert!(!judge(&p, &c, NOW).released(), "{fixes:?}");
            assert_eq!(
                delay_until(&p, &c, NOW),
                NOW.saturating_sub(30 * HOUR).saturating_add(3 * DAY)
            );
        }
        // Without the table, a fix is like any version.
        assert!(!judge(&with_delay(3), &fix(30, high()), NOW).released());
    }

    #[test]
    fn it_never_lengthens_the_delay() {
        // Hours at or past the delay: the delay applies, and no note.
        let p = policy(96, Severity::Low);
        assert!(judge(&p, &fix(80, high()), NOW).released());
        assert_eq!(released_early(&p, &fix(80, high()), NOW), None);
        assert!(!judge(&p, &fix(30, high()), NOW).released());
    }

    #[test]
    fn every_other_rule_still_applies_to_a_fix() {
        let p = Policy {
            exclusions: ok(policy::parse(
                "[[exclude]]\nregistry = \"cargo\"\nname = \"rustls\"\nreason = \"drill\"\ndate = 2026-10-14\n",
            ))
            .exclusions,
            ..policy(1, Severity::Low)
        };
        let blocked = judge(&p, &fix(30, high()), NOW);
        assert_eq!(rule(&blocked), Some("excluded"), "{blocked:?}");
        // A fix that another advisory affects is blocked by it.
        let affected = Candidate {
            advisories: Advisories::Checked(vec![advisory("MAL-2026-0002", None)]),
            ..fix(30, high())
        };
        assert_eq!(
            rule(&judge(&policy(1, Severity::Low), &affected, NOW)),
            Some("malware")
        );
    }
}

/// A record keeps a rule in its reason, and the server's counts read it
/// back with `rule_of_reason`. Every rule goes through the real `judge`
/// here: reword a reason, and this fails instead of the counts misnaming it.
#[test]
fn baseline_rules_are_known_by_their_reasons() {
    use sluis_core::typosquat::Lookalike;
    let strict = ok(policy::parse(
        "sdists = \"refuse\"\npth_files = \"refuse\"\n",
    ));
    let from = |registry, name: &str, url: &str| Candidate {
        origin: Some(url.to_string()),
        ..candidate(registry, name, "1.0.0")
    };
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
    let lookalike = Candidate {
        lookalike: Some(Lookalike {
            popular: "cross-env".to_string(),
            distance: 1,
        }),
        ..candidate(Registry::Npm, "crossenv", "1.0.0")
    };
    let unchecked = Candidate {
        advisories: Advisories::Unavailable("no advisory data".to_string()),
        ..candidate(Registry::Cargo, "serde", "1.0.0")
    };
    let verdicts = [
        judge(
            &example(),
            &candidate(Registry::Cargo, "evil-crate", "0.1.0"),
            NOW,
        ),
        judge(&Policy::default(), &unchecked, NOW),
        judge(
            // A CVE blocks only from the policy's threshold up.
            &Policy {
                cve_threshold: Some(Severity::High),
                ..Policy::default()
            },
            &with_advisories(vec![advisory("GHSA-high", Some(Severity::High))]),
            NOW,
        ),
        judge(
            &Policy::default(),
            &with_advisories(vec![advisory("MAL-2026-0001", None)]),
            NOW,
        ),
        judge(&strict, &sdist, NOW),
        judge(&strict, &pth, NOW),
        judge(&Policy::default(), &lookalike, NOW),
        judge(&with_delay(3), &published(1), NOW),
        judge(
            &internal_policy(),
            &from(
                Registry::Cargo,
                "acme-tools",
                "https://static.crates.io:443/crates/acme-tools/acme-tools-1.0.0.crate",
            ),
            NOW,
        ),
    ];
    let mut rules: Vec<&'static str> = Vec::new();
    for v in &verdicts {
        let written = match v {
            Verdict::Hold(held) | Verdict::Block(held) => held,
            Verdict::Release => unreachable!("expected a hold or a block, got {v:?}"),
        };
        assert_eq!(
            rule_of_reason(&written.reason),
            Some(written.rule),
            "{}",
            written.reason
        );
        rules.push(written.rule);
    }
    rules.sort_unstable();
    rules.dedup();
    assert_eq!(
        rules,
        [
            "advisories",
            "advisory",
            "delay",
            "dependency-confusion",
            "excluded",
            "install-code",
            "malware",
            "typosquat",
        ]
    );
    // A reason no rule wrote names none.
    assert_eq!(rule_of_reason("malware: by hand"), None);
    assert_eq!(rule_of_reason(""), None);
}
