//! The publish-age and hash rules (E2b-S4), on their own: pure, with "now"
//! passed in.

use sluis_core::audit::metadata::{Issue, evaluate};
use sluis_core::hash::Sha256;
use sluis_core::model::{LockSource, LockfileEntry, NativeHash, RegistryFacts};
use sluis_core::policy::{OnYanked, Policy};
use sluis_core::registry::{cargo, npm};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

fn hash(hex: &str) -> NativeHash {
    match Sha256::from_hex(hex) {
        Ok(h) => NativeHash::Cargo(h),
        Err(e) => unreachable!("{e:?}"),
    }
}

fn a() -> String {
    "a".repeat(64)
}

fn b() -> String {
    "b".repeat(64)
}

fn entry(locked: Option<NativeHash>) -> LockfileEntry {
    LockfileEntry {
        name: "x".to_string(),
        version: "1.0.0".to_string(),
        native_hash: locked,
        hashes: Vec::new(),
        source: LockSource::Registry { url: String::new() },
        checksum_note: None,
    }
}

fn facts(published_at: Option<i64>, registry: Option<NativeHash>, yanked: bool) -> RegistryFacts {
    RegistryFacts {
        published_at,
        native_hash: registry,
        hashes: Vec::new(),
        yanked,
    }
}

#[test]
fn the_delay_is_exclusive_of_its_own_boundary() {
    let policy = Policy::default(); // 3 days
    let e = entry(Some(hash(&a())));
    let at = |age: i64| {
        evaluate(
            &e,
            Some(&facts(Some(NOW - age), Some(hash(&a())), false)),
            &policy,
            &[],
            NOW,
        )
    };
    assert_eq!(at(3 * DAY), []);
    assert_eq!(at(4 * DAY), []);
    let young = at(3 * DAY - 1);
    assert!(
        matches!(young.as_slice(), [(Issue::TooYoung { age_seconds, .. }, true)] if *age_seconds == 3 * DAY - 1)
    );
    assert!(
        matches!(at(-60).as_slice(), [(Issue::TooYoung { .. }, true)]),
        "published in the future"
    );
    let none = Policy {
        delay_days: 0,
        ..Policy::default()
    };
    assert_eq!(
        evaluate(
            &e,
            Some(&facts(Some(NOW), Some(hash(&a())), false)),
            &none,
            &[],
            NOW
        ),
        []
    );
}

#[test]
fn hashes_are_compared_only_when_both_sides_have_one() {
    let policy = Policy::default();
    let old = Some(NOW - 30 * DAY);
    let same = evaluate(
        &entry(Some(hash(&a()))),
        Some(&facts(old, Some(hash(&a())), false)),
        &policy,
        &[],
        NOW,
    );
    assert_eq!(same, []);
    let different = evaluate(
        &entry(Some(hash(&a()))),
        Some(&facts(old, Some(hash(&b())), false)),
        &policy,
        &[],
        NOW,
    );
    assert_eq!(
        different,
        [(
            Issue::HashMismatch {
                locked: format!("cksum {}", a()),
                registry: format!("cksum {}", b())
            },
            true
        )]
    );
    let unverifiable = evaluate(
        &entry(Some(hash(&a()))),
        Some(&facts(old, None, false)),
        &policy,
        &[],
        NOW,
    );
    assert_eq!(unverifiable, [(Issue::NoRegistryHash, false)]);
    let nothing_locked = evaluate(
        &entry(None),
        Some(&facts(old, Some(hash(&b())), false)),
        &policy,
        &[],
        NOW,
    );
    assert_eq!(
        nothing_locked,
        [(Issue::NoLockHash, true)],
        "a stripped lockfile hash fails, it doesn't skip the cross-check"
    );
}

#[test]
fn missing_facts_are_reported_never_passed_silently() {
    let policy = Policy::default();
    let e = entry(Some(hash(&a())));
    assert_eq!(
        evaluate(
            &e,
            Some(&facts(None, Some(hash(&a())), false)),
            &policy,
            &[],
            NOW
        ),
        [(Issue::NoPublishTime, false)]
    );
    let strict = Policy {
        on_yanked: OnYanked::Fail,
        ..Policy::default()
    };
    assert_eq!(
        evaluate(&e, None, &policy, &[], NOW),
        [(Issue::GoneUpstream { yanked: false }, false)]
    );
    assert_eq!(
        evaluate(&e, None, &strict, &[], NOW),
        [(Issue::GoneUpstream { yanked: false }, true)]
    );
    let yanked = evaluate(
        &e,
        Some(&facts(Some(NOW - 30 * DAY), Some(hash(&a())), true)),
        &strict,
        &[],
        NOW,
    );
    assert_eq!(yanked, [(Issue::GoneUpstream { yanked: true }, true)]);
}

#[test]
fn adapters_read_what_the_registry_says() {
    let index = include_bytes!("../fixtures/registry/cargo/cfg-if.index");
    let Ok(Some(found)) = cargo::version_facts(index, "1.0.0") else {
        unreachable!("cfg-if 1.0.0 is listed");
    };
    assert_eq!(found.published_at, Some(1_602_009_852));
    assert!(!found.yanked);
    assert_eq!(
        found.native_hash.map(|h| h.describe()),
        Some("cksum baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd".to_string())
    );
    assert_eq!(cargo::version_facts(index, "9.9.9"), Ok(None));
    assert!(cargo::version_facts(b"not json\n", "1.0.0").is_err());

    let packument = include_bytes!("../fixtures/registry/npm/ms.json");
    let Ok(doc) = sluis_core::json::parse(packument) else {
        unreachable!("fixture is JSON");
    };
    let Ok(Some(found)) = npm::version_facts(&doc, "2.1.3") else {
        unreachable!("ms 2.1.3 is listed");
    };
    assert_eq!(found.published_at, Some(1_607_435_675));
    assert!(found.native_hash.is_some() && !found.yanked);
    assert_eq!(npm::version_facts(&doc, "9.9.9"), Ok(None));
}

/// The audit applies `[security_fixes]` as the gate does (#190): a fix waits
/// its hours, then passes with a note; the same choice of advisory.
#[test]
fn a_fix_waits_hours_in_the_audit_too() {
    use sluis_core::osv::Advisory;
    use sluis_core::policy::{SecurityFixes, Severity};
    let policy = Policy {
        security_fixes: Some(SecurityFixes {
            delay_hours: 24,
            min_severity: Severity::High,
        }),
        ..Policy::default()
    };
    let fixes = [Advisory {
        id: "RUSTSEC-2026-0348".to_string(),
        severity: Some(Severity::High),
        withdrawn: false,
        informational: None,
        summary: String::new(),
    }];
    let e = entry(Some(hash(&a())));
    let at = |hours: i64, fixes: &[Advisory]| {
        evaluate(
            &e,
            Some(&facts(
                Some(NOW.saturating_sub(hours.saturating_mul(3_600))),
                Some(hash(&a())),
                false,
            )),
            &policy,
            fixes,
            NOW,
        )
    };
    assert!(
        matches!(
            at(5, &fixes).as_slice(),
            [(Issue::TooYoung { fix: Some((id, 24)), .. }, true)] if id == "RUSTSEC-2026-0348"
        ),
        "{:?}",
        at(5, &fixes)
    );
    assert_eq!(
        at(30, &fixes),
        [(
            Issue::ReleasedEarly {
                advisory: "RUSTSEC-2026-0348".to_string(),
                hours: 24
            },
            false
        )]
    );
    assert_eq!(at(80, &fixes), []);
    // Not a fix: the full delay.
    assert!(matches!(
        at(30, &[]).as_slice(),
        [(Issue::TooYoung { fix: None, .. }, true)]
    ));
}

/// `newer` names the newest version the registry lists above the locked one,
/// and passes over what it yanked or deprecated, pre-releases, and versions
/// it cannot read.
#[test]
fn the_newest_version_above_the_locked_one_is_named() {
    use sluis_core::audit::metadata::newer;
    use sluis_core::registry::Registry;
    let line =
        |vers: &str, yanked: bool| format!(r#"{{"name":"x","vers":"{vers}","yanked":{yanked}}}"#);
    let index = [
        line("0.38.2", false),
        line("0.39.0", true),
        line("0.41.0", false),
        line("0.42.0-beta.1", false),
        line("garbage", false),
    ]
    .join("\n");
    let newest = |locked: &str| newer(Registry::Cargo, index.as_bytes(), locked);
    assert_eq!(newest("0.38.2").as_deref(), Some("0.41.0"));
    // The newest already: nothing to say. So with nothing above it.
    assert_eq!(newest("0.41.0"), None);
    assert_eq!(newest("0.99.0"), None);

    let packument = r#"{"name":"ms","versions":{"2.1.3":{},"2.1.4":{"deprecated":"a security issue"},"2.1.5":{},"3.0.0-rc.1":{}}}"#;
    assert_eq!(
        newer(Registry::Npm, packument.as_bytes(), "2.1.3").as_deref(),
        Some("2.1.5")
    );

    let page = r#"{"name":"a","files":[{"filename":"a-1.0.tar.gz","yanked":false},{"filename":"a-1.1.tar.gz","yanked":true},{"filename":"a-1.2.tar.gz","yanked":false},{"filename":"a-1.3rc1.tar.gz","yanked":false}]}"#;
    assert_eq!(
        newer(Registry::Pypi, page.as_bytes(), "1.0").as_deref(),
        Some("1.2")
    );
}
