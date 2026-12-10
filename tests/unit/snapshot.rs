//! Snapshots (E4-S9, ADR-0013): signed and checked, never rolled back, the
//! server's key pinned on first use, stale after the maximum age, and issued
//! with a new sequence only when what they hold changes.

use crate::book::test_book;
use crate::record::key;
use crate::tmp::TempDir;
use sluis_core::book::Draft;
use sluis_core::downstream::Downstream;
use sluis_core::hash::Sha256;
use sluis_core::http::Limits;
use sluis_core::model::NativeHash;
use sluis_core::policy::Policy;
use sluis_core::protocol::LayerAddr;
use sluis_core::record::State;
use sluis_core::references::{ArtifactKey, References};
use sluis_core::registry::Registry;
use sluis_core::snapshot::{Accepted, Follower, Issuer, Snapshot, SnapshotError, Withdrawn};
use sluis_core::store::Store;
use sluis_core::verified::{into_served, received, verify};
use std::sync::atomic::{AtomicI64, Ordering};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn snapshot(sequence: u64) -> Snapshot {
    Snapshot {
        sequence,
        issued: 1_790_000_000,
        policy: "sha256:00".to_string(),
        withdrawn: vec![Withdrawn {
            purl: "pkg:cargo/cfg-if@1.0.0".to_string(),
            sha256: Some("ab".repeat(32)),
            state: State::Recalled,
            reason: "policy: OSV advisory MAL-1".to_string(),
            since: 1_789_999_000,
        }],
    }
}

static NOW: AtomicI64 = AtomicI64::new(1_790_000_000);

fn clock() -> i64 {
    NOW.load(Ordering::SeqCst)
}

#[test]
fn a_signed_snapshot_reads_back_and_a_forged_one_does_not() {
    let dir = TempDir::new("snapshot-sign");
    let server = key(&dir);
    let text = snapshot(3).to_signed_json(&server);
    assert_eq!(
        Snapshot::from_signed_json(&text, server.public_hex()),
        Ok(snapshot(3))
    );
    let forged = text.replace("MAL-1", "MAL-2");
    assert_eq!(
        Snapshot::from_signed_json(&forged, server.public_hex()),
        Err(SnapshotError::BadSignature)
    );
    let other = key(&TempDir::new("snapshot-sign-other"));
    assert_eq!(
        Snapshot::from_signed_json(&text, other.public_hex()),
        Err(SnapshotError::BadSignature)
    );
    let unsigned = text
        .split(",\"signature\"")
        .next()
        .unwrap_or("")
        .to_string()
        + "}";
    assert_eq!(
        Snapshot::from_signed_json(&unsigned, server.public_hex()),
        Err(SnapshotError::Unsigned)
    );
}

#[test]
fn a_follower_takes_newer_refuses_older_and_pins_the_key() {
    let dir = TempDir::new("snapshot-follow");
    let server = key(&TempDir::new("snapshot-follow-key"));
    let follower = Follower::open(dir.path(), None, clock);
    assert_eq!(
        follower.accept(&snapshot(1).to_signed_json(&server)),
        Err(SnapshotError::NoKey)
    );
    ok(follower.pin(server.public_hex()));
    assert!(
        follower.pin(&"00".repeat(32)).is_err(),
        "another key replaced the pinned one"
    );
    assert!(matches!(
        follower.accept(&snapshot(42).to_signed_json(&server)),
        Ok(Accepted::Newer(_))
    ));
    assert_eq!(
        follower.accept(&snapshot(42).to_signed_json(&server)),
        Ok(Accepted::Same)
    );
    assert_eq!(
        follower.accept(&snapshot(41).to_signed_json(&server)),
        Err(SnapshotError::Rollback {
            held: 42,
            offered: 41
        })
    );
    assert_eq!(follower.sequence(), Some(42));
    assert_eq!(
        follower
            .withdrawn("pkg:cargo/cfg-if@1.0.0")
            .map(|(s, w)| (s, w.state)),
        Some((42, State::Recalled))
    );
    // A restart reads the pinned key and the snapshot back.
    let again = Follower::open(dir.path(), None, clock);
    assert_eq!(again.sequence(), Some(42));
    assert_eq!(again.key().as_deref(), Some(server.public_hex()));
}

#[test]
fn an_in_memory_follower_works_the_same_and_writes_nothing() {
    let server = key(&TempDir::new("snapshot-memory-key"));
    let follower = Follower::in_memory(None, clock);
    ok(follower.pin(server.public_hex()));
    assert!(
        follower.pin(&"00".repeat(32)).is_err(),
        "another key replaced the pinned one"
    );
    assert!(matches!(
        follower.accept(&snapshot(7).to_signed_json(&server)),
        Ok(Accepted::Newer(_))
    ));
    assert_eq!(
        follower.accept(&snapshot(6).to_signed_json(&server)),
        Err(SnapshotError::Rollback {
            held: 7,
            offered: 6
        })
    );
    assert_eq!(follower.sequence(), Some(7));
    assert_eq!(
        follower
            .withdrawn("pkg:cargo/cfg-if@1.0.0")
            .map(|(s, w)| (s, w.state)),
        Some((7, State::Recalled))
    );
}

#[test]
fn a_follower_goes_stale_after_the_maximum_age() {
    let dir = TempDir::new("snapshot-stale");
    NOW.store(1_790_000_000, Ordering::SeqCst);
    let follower = Follower::open(dir.path(), None, clock).with_max_age(600);
    assert_eq!(follower.stale(), None);
    NOW.store(1_790_000_000 + 660, Ordering::SeqCst);
    assert_eq!(follower.stale(), Some(660));
    follower.confirm();
    assert_eq!(follower.stale(), None);
}

fn draft(state: State) -> Draft {
    Draft {
        sluis_sha256: Some(Sha256::of(b"cfg-if")),
        native: NativeHash::Cargo(Sha256::of(b"cfg-if")),
        upstream_url: "https://static.crates.io/crates/cfg-if".to_string(),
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

#[test]
fn a_new_sequence_only_when_what_it_holds_changes() {
    let (dir, book) = test_book("snapshot-issue");
    let issuer = Issuer::in_dir(dir.path().join("snapshots"));
    let policy = Policy::default();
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
    ok(book.write(&cfg, draft(State::Released)));
    let (first, _) = ok(issuer.current(&book, &policy, 1));
    assert_eq!(first, 1);
    assert_eq!(ok(issuer.current(&book, &policy, 2)).0, 1);
    // Another release changes the book, not the snapshot.
    ok(book.write(&other, draft(State::Released)));
    assert_eq!(ok(issuer.current(&book, &policy, 3)).0, 1);
    // A recall does.
    ok(book.set_state(&cfg, State::Recalled, "by hand"));
    let (second, text) = ok(issuer.current(&book, &policy, 4));
    assert_eq!(second, 2);
    let read = ok(Snapshot::from_signed_json(&text, book.public_hex()));
    assert_eq!(read.withdrawn.len(), 1);
    // So does the policy.
    let stricter = Policy {
        delay_days: 7,
        ..Policy::default()
    };
    assert_eq!(ok(issuer.current(&book, &stricter, 5)).0, 3);
    // The sequence survives a restart.
    let restarted = Issuer::in_dir(dir.path().join("snapshots"));
    ok(book.set_state(&other, State::Blocked, "by hand"));
    assert_eq!(ok(restarted.current(&book, &stricter, 6)).0, 4);
    assert!(dir.path().join("snapshots/4.json").exists());
}

const CRATE: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if-1.0.0.crate");

/// A cargo `cfg-if` proxy: its store holds the crate, its references know
/// its hash, and it follows `server`'s snapshots. The `Purger` shares the
/// references.
struct Proxy {
    _dir: TempDir,
    store: Store,
    follower: std::sync::Arc<Follower>,
    purger: sluis_core::downstream::Purger,
    native: NativeHash,
}

fn proxy(tag: &str, server: &sluis_core::keys::ServerKey) -> Proxy {
    let dir = TempDir::new(tag);
    let store = ok(Store::open(dir.path().join("store")));
    let native = NativeHash::Cargo(Sha256::of(CRATE));
    ok(store.put(&native, ok(verify(received(CRATE.to_vec()), &native))));
    let references = References::default();
    references.insert(
        ArtifactKey {
            registry: Registry::Cargo,
            package: "cfg-if".to_string(),
            artifact: "1.0.0".to_string(),
        },
        native.clone(),
    );
    let follower = std::sync::Arc::new(Follower::open(
        &dir.path().join("follow"),
        Some(server.public_hex().to_string()),
        clock,
    ));
    let addr = LayerAddr {
        host: "127.0.0.1".to_string(),
        port: 1,
    };
    let downstream = Downstream::in_front_of(addr.clone(), addr, Limits::standard())
        .with_store(store.clone())
        .with_follower(std::sync::Arc::clone(&follower))
        .offline(references);
    let Some(purger) = downstream.purger() else {
        unreachable!("a store and a follower: there is a purger");
    };
    Proxy {
        _dir: dir,
        store,
        follower,
        purger,
        native,
    }
}

fn cached(p: &Proxy) -> Option<Vec<u8>> {
    ok(p.store.get(&p.native)).map(into_served)
}

#[test]
fn a_withdrawn_artifact_is_deleted_from_the_proxys_store() {
    let server = key(&TempDir::new("purge-key"));
    let p = proxy("purge-recalled", &server);
    // Nothing withdrawn yet: nothing is deleted.
    assert!(p.purger.run().is_empty());
    assert_eq!(cached(&p).as_deref(), Some(CRATE));
    // The snapshot recalls it: the bytes are gone from disk.
    ok(p.follower.accept(&snapshot(1).to_signed_json(&server)));
    assert_eq!(p.purger.run(), vec!["pkg:cargo/cfg-if@1.0.0".to_string()]);
    assert_eq!(cached(&p), None);
    // Run again: already gone, nothing to report.
    assert!(p.purger.run().is_empty());
}

#[test]
fn a_blocked_artifact_is_deleted_too() {
    let server = key(&TempDir::new("purge-block-key"));
    let p = proxy("purge-blocked", &server);
    let mut blocked = snapshot(1);
    for w in &mut blocked.withdrawn {
        w.state = State::Blocked;
    }
    ok(p.follower.accept(&blocked.to_signed_json(&server)));
    assert_eq!(p.purger.run().len(), 1);
    assert_eq!(cached(&p), None);
}

#[test]
fn a_released_recall_lets_the_proxy_cache_it_again() {
    let server = key(&TempDir::new("purge-release-key"));
    let p = proxy("purge-released", &server);
    ok(p.follower.accept(&snapshot(1).to_signed_json(&server)));
    assert_eq!(p.purger.run().len(), 1);
    // The server releases it: the next snapshot withdraws nothing.
    let mut released = snapshot(2);
    released.withdrawn.clear();
    ok(p.follower.accept(&released.to_signed_json(&server)));
    assert!(p.purger.run().is_empty());
    // The gate hands it out again and the proxy stores it again.
    ok(p.store
        .put(&p.native, ok(verify(received(CRATE.to_vec()), &p.native))));
    assert_eq!(cached(&p).as_deref(), Some(CRATE));
    assert!(p.purger.run().is_empty(), "no longer withdrawn: kept");
    assert_eq!(cached(&p).as_deref(), Some(CRATE));
}

#[test]
fn an_unrelated_artifact_is_kept() {
    let server = key(&TempDir::new("purge-other-key"));
    let p = proxy("purge-other", &server);
    let mut other = snapshot(1);
    for w in &mut other.withdrawn {
        w.purl = "pkg:cargo/other@1.0.0".to_string();
    }
    ok(p.follower.accept(&other.to_signed_json(&server)));
    assert!(p.purger.run().is_empty());
    assert_eq!(cached(&p).as_deref(), Some(CRATE));
}

/// #358: whether the server could issue a snapshot, for `/ready`: its counter
/// reads. A server that has issued none has a counter of zero, not a fault.
#[test]
fn a_snapshot_can_be_issued_while_its_counter_reads() {
    let dir = TempDir::new("issuable");
    let snapshots = dir.path().join("snapshots");
    assert!(sluis_core::snapshot::issuable(&snapshots), "no counter yet");
    ok(std::fs::create_dir_all(&snapshots));
    ok(std::fs::write(snapshots.join("sequence"), "7\n"));
    assert!(sluis_core::snapshot::issuable(&snapshots));
    ok(std::fs::write(snapshots.join("sequence"), "seven\n"));
    assert!(!sluis_core::snapshot::issuable(&snapshots));
    ok(std::fs::remove_file(snapshots.join("sequence")));
    ok(std::fs::create_dir(snapshots.join("sequence")));
    assert!(!sluis_core::snapshot::issuable(&snapshots));
}
