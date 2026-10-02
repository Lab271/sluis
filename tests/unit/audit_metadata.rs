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
        NOW,
    );
    assert_eq!(same, []);
    let different = evaluate(
        &entry(Some(hash(&a()))),
        Some(&facts(old, Some(hash(&b())), false)),
        &policy,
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
        NOW,
    );
    assert_eq!(unverifiable, [(Issue::NoRegistryHash, false)]);
    let nothing_locked = evaluate(
        &entry(None),
        Some(&facts(old, Some(hash(&b())), false)),
        &policy,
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
            NOW
        ),
        [(Issue::NoPublishTime, false)]
    );
    let strict = Policy {
        on_yanked: OnYanked::Fail,
        ..Policy::default()
    };
    assert_eq!(
        evaluate(&e, None, &policy, NOW),
        [(Issue::GoneUpstream { yanked: false }, false)]
    );
    assert_eq!(
        evaluate(&e, None, &strict, NOW),
        [(Issue::GoneUpstream { yanked: false }, true)]
    );
    let yanked = evaluate(
        &e,
        Some(&facts(Some(NOW - 30 * DAY), Some(hash(&a())), true)),
        &strict,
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
