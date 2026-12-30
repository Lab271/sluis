//! `sluis explain`: one package's versions from the book — worst state per
//! version, in version order — and the version sort key itself.

use crate::record::key;
use crate::tmp::TempDir;
use sluis_core::book::{Book, Draft, Id};
use sluis_core::explain;
use sluis_core::hash::Sha256;
use sluis_core::mirror::Mirror;
use sluis_core::model::NativeHash;
use sluis_core::record::State;
use sluis_core::registry::Registry;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn id(version: &str) -> Id {
    (
        Registry::Cargo,
        "cfg-if".to_string(),
        version.to_string(),
        None,
    )
}

fn draft(version: &str, state: State) -> Draft {
    Draft {
        sluis_sha256: Some(Sha256::of(b"the crate")),
        native: NativeHash::Cargo(Sha256::of(version.as_bytes())),
        upstream_url: format!("https://static.crates.io/crates/cfg-if/cfg-if-{version}.crate"),
        published_at: Some(1_600_000_000),
        licence: None,
        yanked: None,
        install_code: None,
        advisories: Vec::new(),
        informational: Default::default(),
        state,
        reason: format!("test: {}", state.name()),
    }
}

fn book(name: &str) -> Book {
    let dir = TempDir::new(name);
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    ok(Book::open(mirror, key(&dir), None)).0
}

#[test]
fn versions_in_version_order_and_owners_apart() {
    let book = book("explain-order");
    // 0.10.0 sorts after 0.9.0, though it sorts before it as text.
    ok(book.write(&id("0.38.2"), draft("0.38.2", State::Quarantined)));
    ok(book.write(&id("0.9.0"), draft("0.9.0", State::Released)));
    ok(book.write(&id("0.10.0"), draft("0.10.0", State::Released)));
    let other: Id = (
        Registry::Cargo,
        "other".to_string(),
        "1.0.0".to_string(),
        None,
    );
    ok(book.write(&other, draft("1.0.0", State::Blocked)));

    let entries = explain::of_package(&book, Registry::Cargo, "cfg-if");
    let versions: Vec<&str> = entries.iter().map(|e| e.version.as_str()).collect();
    let states: Vec<State> = entries.iter().map(|e| e.state).collect();
    assert_eq!(versions, vec!["0.9.0", "0.10.0", "0.38.2"]);
    assert_eq!(
        states.as_slice(),
        [State::Released, State::Released, State::Quarantined]
    );
    assert!(entries.iter().all(|e| e.reason.starts_with("test: ")));
    // `other`'s blocked record stays out of `cfg-if`'s answer.
    assert!(entries.iter().all(|e| e.version != "1.0.0"));
}

#[test]
fn a_version_stands_in_its_record() {
    let book = book("explain-worst");
    // A record is rewritten, not added to: the version stands in the state
    // of the record as it last stood.
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Quarantined)));
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released)));

    let entries = explain::of_package(&book, Registry::Cargo, "cfg-if");
    assert_eq!(entries.first().map(|e| e.state), Some(State::Released));
}

#[test]
fn a_package_without_records_has_no_entries() {
    let book = book("explain-empty");
    assert!(explain::of_package(&book, Registry::Cargo, "cfg-if").is_empty());
}

#[test]
fn version_key_compares_numeric_runs_as_numbers() {
    assert!(explain::version_key("0.10.0") > explain::version_key("0.9.0"));
    assert_eq!(explain::version_key("1.0.0"), explain::version_key("1.0.0"));
    assert!(explain::version_key("0.38.2") > explain::version_key("0.38.1"));
}
