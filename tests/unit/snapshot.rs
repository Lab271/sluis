//! Snapshots (E4-S9, ADR-0013): signed and checked, never rolled back, the
//! server's key pinned on first use, stale after the maximum age, and issued
//! with a new sequence only when what they hold changes.

use crate::book::test_book;
use crate::record::key;
use crate::tmp::TempDir;
use sluis_core::book::Draft;
use sluis_core::hash::Sha256;
use sluis_core::model::NativeHash;
use sluis_core::policy::Policy;
use sluis_core::record::State;
use sluis_core::registry::Registry;
use sluis_core::snapshot::{Accepted, Follower, Issuer, Snapshot, SnapshotError, Withdrawn};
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
