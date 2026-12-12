//! Rescans (E4-S7): only the packages the advisory change names are looked
//! at, and a recall is recorded with the advisory.

use crate::book::test_book;
use crate::tmp::TempDir;
use sluis_core::book::Draft;
use sluis_core::hash::Sha256;
use sluis_core::model::NativeHash;
use sluis_core::osv::db::{self, Advisories};
use sluis_core::policy::Policy;
use sluis_core::record::State;
use sluis_core::registry::Registry;
use sluis_core::rescan;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn released(package: &str) -> Draft {
    Draft {
        sluis_sha256: Some(Sha256::of(package.as_bytes())),
        native: NativeHash::Cargo(Sha256::of(package.as_bytes())),
        upstream_url: format!("https://static.crates.io/crates/{package}"),
        published_at: Some(1_600_000_000),
        licence: None,
        yanked: None,
        install_code: None,
        advisories: Vec::new(),
        informational: Default::default(),
        state: State::Released,
        reason: "integrity checked".to_string(),
    }
}

#[test]
fn a_rescan_looks_only_at_the_packages_it_is_given() {
    let (_dir, book) = test_book("rescan-scope");
    let cfg = (
        Registry::Cargo,
        "cfg-if".to_string(),
        "1.0.0".to_string(),
        None,
    );
    let other = (
        Registry::Cargo,
        "other".to_string(),
        "1.0.0".to_string(),
        None,
    );
    ok(book.write(&cfg, released("cfg-if")));
    ok(book.write(&other, released("other")));
    let data_dir = TempDir::new("rescan-data");
    ok(db::install(
        data_dir.path(),
        Registry::Cargo,
        include_bytes!("../fixtures/osv/gate/crates.io/all.zip"),
        "",
    ));
    let data = Advisories::at(data_dir.path().to_path_buf());

    // A scope without cfg-if touches nothing, though cfg-if has malware.
    let scope = [(Registry::Cargo, "other".to_string())];
    let report = ok(rescan::run(
        &book,
        &data,
        &Policy::default(),
        Some(&scope),
        1_790_000_000,
    ));
    assert_eq!(report.checked, 1);
    assert!(report.recalled.is_empty());
    assert_eq!(book.record(&cfg).map(|r| r.state), Some(State::Released));

    let scope = [(Registry::Cargo, "cfg-if".to_string())];
    let report = ok(rescan::run(
        &book,
        &data,
        &Policy::default(),
        Some(&scope),
        1_790_000_000,
    ));
    assert_eq!(report.checked, 1);
    assert_eq!(report.recalled.len(), 1, "{report:?}");
    let record = book.record(&cfg);
    assert_eq!(record.as_ref().map(|r| r.state), Some(State::Recalled));
    assert_eq!(
        record.map(|r| r.advisories),
        Some(vec!["MAL-2026-0100".to_string()])
    );
    assert_eq!(book.record(&other).map(|r| r.state), Some(State::Released));
}

fn excluding(package: &str) -> Policy {
    let mut policy = Policy::default();
    policy.exclusions.push(sluis_core::policy::Exclusion {
        registry: Registry::Cargo,
        name: package.to_string(),
        versions: None,
        reason: "test exclusion".to_string(),
        date: "2026-08-15".to_string(),
    });
    policy
}

fn advisory_data() -> (TempDir, Advisories) {
    let data_dir = TempDir::new("rescan-exclusion-data");
    ok(db::install(
        data_dir.path(),
        Registry::Cargo,
        include_bytes!("../fixtures/osv/gate/crates.io/all.zip"),
        "",
    ));
    let data = Advisories::at(data_dir.path().to_path_buf());
    (data_dir, data)
}

#[test]
fn an_exclusion_added_after_release_recalls_the_release() {
    let (_dir, book) = test_book("rescan-exclusion");
    let other = (
        Registry::Cargo,
        "other".to_string(),
        "1.0.0".to_string(),
        None,
    );
    ok(book.write(&other, released("other")));
    let (_data_dir, data) = advisory_data();
    let scope = [(Registry::Cargo, "other".to_string())];

    let report = ok(rescan::run(
        &book,
        &data,
        &excluding("other"),
        Some(&scope),
        1_790_000_000,
    ));
    assert_eq!(report.recalled.len(), 1, "{report:?}");
    let record = book.record(&other);
    assert_eq!(record.as_ref().map(|r| r.state), Some(State::Recalled));
    assert!(
        record.is_some_and(|r| r.reason.contains("exclusion list")),
        "the recall says why"
    );

    // Taking the exclusion off lifts the recall, as for an advisory.
    let report = ok(rescan::run(
        &book,
        &data,
        &Policy::default(),
        Some(&scope),
        1_790_000_000,
    ));
    assert_eq!(report.lifted, vec!["pkg:cargo/other@1.0.0".to_string()]);
    assert_eq!(book.record(&other).map(|r| r.state), Some(State::Released));
}

#[test]
fn a_recall_whose_version_is_later_excluded_stays_recalled() {
    let (_dir, book) = test_book("rescan-recall-then-exclusion");
    let cfg = (
        Registry::Cargo,
        "cfg-if".to_string(),
        "1.0.0".to_string(),
        None,
    );
    ok(book.write(&cfg, released("cfg-if")));
    let (_data_dir, data) = advisory_data();
    let scope = [(Registry::Cargo, "cfg-if".to_string())];

    // The malware advisory recalls it first.
    let report = ok(rescan::run(
        &book,
        &data,
        &Policy::default(),
        Some(&scope),
        1_790_000_000,
    ));
    assert_eq!(report.recalled.len(), 1, "{report:?}");

    // Then it is excluded: still recalled, not released again.
    let report = ok(rescan::run(
        &book,
        &data,
        &excluding("cfg-if"),
        Some(&scope),
        1_790_000_000,
    ));
    assert!(report.lifted.is_empty(), "{report:?}");
    assert_eq!(book.record(&cfg).map(|r| r.state), Some(State::Recalled));
}

#[test]
fn a_release_with_no_kept_hash_is_reported_not_skipped() {
    let (_dir, book) = test_book("rescan-no-hash");
    let bare = (
        Registry::Cargo,
        "bare".to_string(),
        "1.0.0".to_string(),
        None,
    );
    let mut draft = released("bare");
    draft.sluis_sha256 = None;
    ok(book.write(&bare, draft));
    let (_data_dir, data) = advisory_data();
    let scope = [(Registry::Cargo, "bare".to_string())];

    let report = ok(rescan::run(
        &book,
        &data,
        &Policy::default(),
        Some(&scope),
        1_790_000_000,
    ));
    assert_eq!(report.checked, 0);
    assert_eq!(report.unchecked.len(), 1, "{report:?}");
    assert_eq!(
        report.unchecked.first().map(|(purl, _)| purl.as_str()),
        Some("pkg:cargo/bare@1.0.0")
    );
}
