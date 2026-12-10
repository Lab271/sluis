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
