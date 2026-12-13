//! The book of records (E3-S5, E3-S6): sidecars on disk, the index built
//! from them, every change signed and logged, and what a restart or a
//! tampered file does.

use crate::record::key;
use crate::tmp::TempDir;
use sluis_core::book::{Book, ChangeError, Draft, Id, Standing};
use sluis_core::hash::Sha256;
use sluis_core::json::Value;
use sluis_core::logs::{Log, SyncPolicy};
use sluis_core::mirror::{Entry, Kind, Mirror};
use sluis_core::model::NativeHash;
use sluis_core::osv::db::{self, Advisories};
use sluis_core::policy::{Exclusion, Policy};
use sluis_core::record::{Record, State};
use sluis_core::registry::Registry;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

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

/// A version of `other`, which no advisory in the fixture affects.
fn clear(version: &str) -> Id {
    (
        Registry::Cargo,
        "other".to_string(),
        version.to_string(),
        None,
    )
}

/// The fixture's advisories: `cfg-if` 1.0.0 is affected, `other` is not.
fn advisory_data() -> (TempDir, Advisories) {
    let dir = TempDir::new("book-exception-advisories");
    ok(db::install(
        dir.path(),
        Registry::Cargo,
        include_bytes!("../fixtures/osv/gate/crates.io/all.zip"),
        "",
    ));
    let data = Advisories::at(dir.path().to_path_buf());
    (dir, data)
}

/// Keep `bytes` as a Cargo artifact's blob, as a fetch does.
fn keep(f: &Fixture, bytes: &[u8]) {
    let mirror = ok(Mirror::open(f.dir.path().to_path_buf()));
    let entry = Entry {
        body: bytes.to_vec(),
        content_type: None,
        etag: None,
        last_modified: None,
        upstream_url: None,
        removed_upstream: None,
    };
    ok(mirror.put(
        Kind::Artifact,
        Registry::Cargo,
        "other/other-1.0.0.crate",
        &entry,
    ));
}

fn draft(version: &str, state: State, blob: Option<&[u8]>) -> Draft {
    Draft {
        sluis_sha256: blob.map(Sha256::of),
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

fn clock() -> i64 {
    1_700_000_000
}

struct Fixture {
    dir: TempDir,
    decisions: Arc<Log>,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let dir = TempDir::new(tag);
        let decisions = Arc::new(ok(Log::open(
            &dir.path().join("log"),
            "decisions",
            SyncPolicy::Every,
        )));
        Fixture { dir, decisions }
    }

    fn open(&self) -> (Book, Vec<sluis_core::book::Incident>) {
        let mirror = ok(Mirror::open(self.dir.path().to_path_buf()));
        let (book, incidents) = ok(Book::open(
            mirror,
            key(&self.dir),
            Some(Arc::clone(&self.decisions)),
        ));
        (book.with_clock(clock), incidents)
    }

    fn decisions(&self) -> Vec<Value> {
        ok(self.decisions.lines(0))
    }
}

/// A book over a fresh temp directory, for tests of the layers that need
/// one. Keep the directory alive as long as the book is used.
pub fn test_book(tag: &str) -> (TempDir, Arc<Book>) {
    let f = Fixture::new(tag);
    let (book, _) = f.open();
    (f.dir, Arc::new(book))
}

fn sidecars(dir: &TempDir) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![dir.path().join("store")];
    while let Some(d) = dirs.pop() {
        for entry in fs::read_dir(&d).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.to_string_lossy().ends_with(".cdx.json") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_released_artifact_has_a_signed_sidecar_next_to_its_blob() {
    let f = Fixture::new("book-released");
    let (book, incidents) = f.open();
    assert!(incidents.is_empty());
    let record = ok(book.write(
        &id("1.0.0"),
        draft("1.0.0", State::Released, Some(b"bytes")),
    ));
    assert_eq!((record.revision, record.state), (1, State::Released));
    let sidecar = book.sidecar_path(&Sha256::of(b"bytes"));
    assert!(sidecar.exists());
    assert_eq!(sidecars(&f.dir), vec![sidecar.clone()]);
    let text = ok(fs::read_to_string(&sidecar));
    assert_eq!(
        Record::from_signed_json(&text, book.public_hex()),
        Ok(record.clone())
    );
    assert_eq!(
        book.standing(&id("1.0.0")),
        Some(Standing::Trusted(Box::new(record)))
    );
    assert!(book.held(Registry::Cargo, "cfg-if").is_empty());
    assert!(book.permit(&id("1.0.0")).is_some());
    assert!(book.permit(&id("9.9.9")).is_none());
}

#[test]
fn a_refused_artifact_is_held_and_gets_no_permit() {
    let f = Fixture::new("book-held");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"a"))));
    ok(book.write(&id("2.0.0"), draft("2.0.0", State::Quarantined, None)));
    assert_eq!(
        book.held(Registry::Cargo, "cfg-if"),
        vec!["2.0.0".to_string()]
    );
    assert_eq!(book.held(Registry::Cargo, "other"), Vec::<String>::new());
    assert_eq!(book.held(Registry::Npm, "cfg-if"), Vec::<String>::new());
    assert!(book.permit(&id("2.0.0")).is_none());
    let files = sidecars(&f.dir);
    assert!(
        files
            .iter()
            .any(|p| p.to_string_lossy().contains("store/quarantine/"))
    );
}

#[test]
fn releasing_a_held_artifact_moves_its_record_to_its_blob() {
    let f = Fixture::new("book-move");
    let (book, _) = f.open();
    let held = ok(book.write(&id("2.0.0"), draft("2.0.0", State::Quarantined, None)));
    let released = ok(book.write(&id("2.0.0"), draft("2.0.0", State::Released, Some(b"b"))));
    assert_eq!(released.revision, 2);
    assert_eq!(released.first_seen, held.first_seen);
    assert_eq!(sidecars(&f.dir), vec![book.sidecar_path(&Sha256::of(b"b"))]);
    assert!(book.held(Registry::Cargo, "cfg-if").is_empty());
}

#[test]
fn a_state_change_rewrites_the_sidecar_with_a_new_signature_and_logs_it() {
    let f = Fixture::new("book-recall");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"x"))));
    let path = book.sidecar_path(&Sha256::of(b"x"));
    let before = ok(fs::read_to_string(&path));
    let recalled = ok(book.set_state(&id("1.0.0"), State::Recalled, "malware advisory"));
    let after = ok(fs::read_to_string(&path));
    assert_ne!(before, after);
    assert_eq!(recalled.revision, 2);
    assert_eq!(
        Record::from_signed_json(&after, book.public_hex()),
        Ok(recalled)
    );
    assert!(book.permit(&id("1.0.0")).is_none());
    assert_eq!(
        book.held(Registry::Cargo, "cfg-if"),
        vec!["1.0.0".to_string()]
    );

    let lines = f.decisions();
    let [first_line, second_line] = lines.as_slice() else {
        unreachable!("one line per change: {lines:?}");
    };
    let field = |line: &Value, name: &str| {
        line.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(
        (
            field(second_line, "event"),
            field(second_line, "from"),
            field(second_line, "to"),
            field(second_line, "reason")
        ),
        (
            "state".to_string(),
            "released".to_string(),
            "recalled".to_string(),
            "malware advisory".to_string()
        )
    );
    assert_eq!(field(second_line, "purl"), "pkg:cargo/cfg-if@1.0.0");
    assert_eq!(field(first_line, "from"), "none");
    // The query screen lists these members of `fields` for the table; the
    // hash is there only once the artifact's bytes are known.
    for key in sluis_core::web::query::fields_of("decisions") {
        if *key != "sluis-sha256" {
            assert!(first_line.get(key).is_some(), "{key} in {first_line:?}");
        }
    }
}

#[test]
fn a_change_to_an_unknown_artifact_is_refused() {
    let f = Fixture::new("book-unknown");
    let (book, _) = f.open();
    assert!(matches!(
        book.set_state(&id("1.0.0"), State::Recalled, "x"),
        Err(ChangeError::Unknown)
    ));
}

#[test]
fn a_restart_rebuilds_the_same_index_from_the_sidecars() {
    let f = Fixture::new("book-restart");
    let (before, _) = f.open();
    ok(before.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"one"))));
    ok(before.write(&id("2.0.0"), draft("2.0.0", State::Quarantined, None)));
    ok(before.write(
        &id("3.0.0"),
        draft("3.0.0", State::Released, Some(b"three")),
    ));
    ok(before.set_state(&id("3.0.0"), State::Blocked, "policy"));
    let mut expected = before.records();
    expected.sort_by(|a, b| a.version.cmp(&b.version));
    let held = before.held(Registry::Cargo, "cfg-if");
    drop(before);

    let (after, incidents) = f.open();
    assert!(incidents.is_empty(), "{incidents:?}");
    let mut got = after.records();
    got.sort_by(|a, b| a.version.cmp(&b.version));
    assert_eq!(got, expected);
    assert_eq!(after.held(Registry::Cargo, "cfg-if"), held);
}

#[test]
fn a_tampered_sidecar_is_an_incident_and_its_artifact_stays_held() {
    let f = Fixture::new("book-tamper");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Quarantined, None)));
    ok(book.write(&id("2.0.0"), draft("2.0.0", State::Released, Some(b"two"))));
    ok(book.write(
        &id("3.0.0"),
        draft("3.0.0", State::Released, Some(b"three")),
    ));
    let two = book.sidecar_path(&Sha256::of(b"two"));
    let three = book.sidecar_path(&Sha256::of(b"three"));
    drop(book);

    // Someone edits the reason by hand: the signature no longer matches, and
    // the record still names its artifact.
    let text = ok(fs::read_to_string(&two));
    ok(fs::write(
        &two,
        text.replace("test: released", "hand edited"),
    ));
    // Another is damaged so badly that it names nothing.
    let text = ok(fs::read_to_string(&three));
    ok(fs::write(&three, text.replace("\"released\"", "\"rel\"")));

    let (book, incidents) = f.open();
    assert_eq!(incidents.len(), 2, "{incidents:?}");
    let mut paths: Vec<_> = incidents.iter().map(|i| i.path.clone()).collect();
    paths.sort();
    let mut expected = vec![two.clone(), three.clone()];
    expected.sort();
    assert_eq!(paths, expected);
    assert!(
        incidents.iter().any(|i| i.what.contains("signature")),
        "{incidents:?}"
    );

    // By name: held, no record, no permit.
    assert!(matches!(
        book.standing(&id("2.0.0")),
        Some(Standing::Untrusted(_))
    ));
    assert!(book.record(&id("2.0.0")).is_none());
    assert!(book.permit(&id("2.0.0")).is_none());
    assert_eq!(
        book.held(Registry::Cargo, "cfg-if"),
        vec!["1.0.0".to_string(), "2.0.0".to_string()]
    );
    // By bytes: the damaged one can't be named, but its blob is refused.
    assert!(book.blob_untrusted(&Sha256::of(b"three")));
    assert!(!book.blob_untrusted(&Sha256::of(b"two-not-damaged-enough-to-hide")));
    assert!(book.standing(&id("3.0.0")).is_none());
}

#[test]
fn an_unsigned_or_junk_sidecar_is_an_incident_too() {
    let f = Fixture::new("book-unsigned");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"one"))));
    let path = book.sidecar_path(&Sha256::of(b"one"));
    let text = ok(fs::read_to_string(&path));
    let unsigned = text
        .get(..text.rfind(",\"signature\"").unwrap_or(0))
        .unwrap_or("");
    ok(fs::write(&path, format!("{unsigned}}}")));
    let junk = path.with_file_name("ff.cdx.json");
    ok(fs::write(&junk, "not even json"));
    drop(book);

    let (book, incidents) = f.open();
    let whats: Vec<&str> = incidents.iter().map(|i| i.what.as_str()).collect();
    assert_eq!(incidents.len(), 2, "{whats:?}");
    assert!(whats.iter().any(|w| w.contains("no signature")));
    assert!(matches!(
        book.standing(&id("1.0.0")),
        Some(Standing::Untrusted(_))
    ));
}

#[test]
fn a_write_that_didnt_finish_leaves_the_old_sidecar_and_is_cleaned_up() {
    let f = Fixture::new("book-torn");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"one"))));
    let path = book.sidecar_path(&Sha256::of(b"one"));
    let before = ok(fs::read_to_string(&path));
    // What a killed writer leaves: a half-written temp file beside it.
    let leftover = path.with_file_name(format!(
        ".{}.tmp-1-1",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    ok(fs::write(
        &leftover,
        before.get(..before.len() / 2).unwrap_or(""),
    ));
    drop(book);

    let (book, incidents) = f.open();
    assert!(incidents.is_empty(), "{incidents:?}");
    assert!(!leftover.exists());
    assert_eq!(ok(fs::read_to_string(&path)), before);
    assert!(book.permit(&id("1.0.0")).is_some());
}

#[test]
fn two_sidecars_for_one_artifact_keep_the_later_revision() {
    let f = Fixture::new("book-two");
    let (book, _) = f.open();
    let first = ok(book.write(&id("2.0.0"), draft("2.0.0", State::Quarantined, None)));
    let stale = book.sidecar_path(&Sha256::of(b"gone"));
    // A crash after writing the released record, before removing the held one:
    // both exist.
    let quarantine_text = ok(fs::read_to_string(
        sidecars(&f.dir)
            .first()
            .unwrap_or_else(|| unreachable!("no sidecar")),
    ));
    ok(book.write(&id("2.0.0"), draft("2.0.0", State::Released, Some(b"two"))));
    let quarantine = sidecars(&f.dir);
    assert_eq!(quarantine.len(), 1);
    let _ = (first, stale);
    let orphan = f.dir.path().join("store/quarantine/orphan.cdx.json");
    ok(fs::write(&orphan, quarantine_text));
    drop(book);

    let (book, incidents) = f.open();
    assert!(incidents.is_empty(), "{incidents:?}");
    assert!(!orphan.exists(), "the older record is removed");
    assert_eq!(
        book.record(&id("2.0.0")).map(|r| (r.state, r.revision)),
        Some((State::Released, 2))
    );
}

#[test]
fn concurrent_changes_to_one_artifact_take_turns() {
    let f = Fixture::new("book-concurrent");
    let (book, _) = f.open();
    let book = Arc::new(book);
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"x"))));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let book = Arc::clone(&book);
            std::thread::spawn(move || {
                let state = if i % 2 == 0 {
                    State::Recalled
                } else {
                    State::Released
                };
                ok(book.set_state(&id("1.0.0"), state, &format!("thread {i}")))
            })
        })
        .collect();
    let mut revisions: Vec<u32> = threads
        .into_iter()
        .map(|t| ok(t.join().map_err(|_| "thread panicked")).revision)
        .collect();
    revisions.sort_unstable();
    assert_eq!(
        revisions,
        (2..=9).collect::<Vec<u32>>(),
        "no revision written twice"
    );
    let final_record = book
        .record(&id("1.0.0"))
        .unwrap_or_else(|| unreachable!("no record"));
    assert_eq!(final_record.revision, 9);
    assert_eq!(sidecars(&f.dir).len(), 1);
}

#[test]
fn a_release_never_overwrites_a_recall_that_landed_meanwhile() {
    let f = Fixture::new("book-race");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"x"))));
    // An administrator's process recalls it: the file changes under this book.
    let (admin, _) = {
        let mirror = ok(Mirror::open(f.dir.path().to_path_buf()));
        ok(Book::open_for_admin(mirror, key(&f.dir), None))
    };
    ok(admin.set_state(&id("1.0.0"), State::Recalled, "malware"));
    // A fetch that started before the recall now finishes: it may not lift it.
    assert!(
        book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"x")))
            .is_err()
    );
    assert!(
        book.write(&id("1.0.0"), draft("1.0.0", State::Quarantined, None))
            .is_err()
    );
    assert_eq!(
        book.record(&id("1.0.0")).map(|r| r.state),
        Some(State::Recalled)
    );
    // An administrator can.
    ok(book.set_state(&id("1.0.0"), State::Released, "reviewed"));
    assert_eq!(
        book.record(&id("1.0.0")).map(|r| r.state),
        Some(State::Released)
    );
}

#[test]
fn a_release_by_hand_needs_bytes_that_were_kept() {
    let f = Fixture::new("book-nobytes");
    let (book, _) = f.open();
    ok(book.write(&id("2.0.0"), draft("2.0.0", State::Quarantined, None)));
    assert!(matches!(
        book.set_state(&id("2.0.0"), State::Released, "x"),
        Err(ChangeError::NoBytes)
    ));
    // Blocking it is fine.
    ok(book.set_state(&id("2.0.0"), State::Blocked, "policy"));
}

/// #438: a version the baseline only hid (#426) has no bytes to lose, so an
/// administrator can release it; the first fetch then keeps its bytes.
#[test]
fn a_version_the_baseline_hid_can_be_released_without_bytes() {
    let f = Fixture::new("book-release-hidden");
    let (book, _) = f.open();
    let mut hidden = draft("2.0.0", State::Quarantined, None);
    hidden.reason = "policy: held by the delay".to_string();
    ok(book.write(&id("2.0.0"), hidden));
    let released = ok(book.set_state(&id("2.0.0"), State::Released, "reviewed"));
    assert_eq!(released.state, State::Released);
    assert!(released.released_by_admin());
    assert!(released.sluis_sha256.is_none());
}

#[test]
fn an_untrusted_sidecar_is_kept_and_keeps_its_artifact_held() {
    let f = Fixture::new("book-keep-untrusted");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Quarantined, None)));
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"a"))));
    let path = book.sidecar_path(&Sha256::of(b"a"));
    // A stale, validly signed copy sits elsewhere, the current one is damaged.
    let good = ok(fs::read_to_string(&path));
    let copy = f.dir.path().join("store/quarantine/copy.cdx.json");
    ok(fs::write(&copy, &good));
    ok(fs::write(&path, good.replace("test: released", "tampered")));
    drop(book);
    let (book, incidents) = f.open();
    assert_eq!(incidents.len(), 1);
    assert!(matches!(
        book.standing(&id("1.0.0")),
        Some(Standing::Untrusted(_))
    ));
    assert!(path.exists() && copy.exists(), "no evidence is deleted");
}

#[test]
fn a_block_is_permanent_except_through_the_exception_path() {
    let f = Fixture::new("book-block-permanent");
    keep(&f, b"x");
    let (book, _) = f.open();
    let (_adv_dir, advisories) = advisory_data();
    ok(book.write(&clear("1.0.0"), draft("1.0.0", State::Released, Some(b"x"))));
    ok(book.set_state(
        &clear("1.0.0"),
        State::Blocked,
        "blocked by an administrator",
    ));
    // No state change leaves a block, not even a release by hand.
    for state in [State::Released, State::Recalled, State::Quarantined] {
        assert!(matches!(
            book.set_state(&clear("1.0.0"), state, "x"),
            Err(ChangeError::Permanent)
        ));
    }
    assert_eq!(
        book.record(&clear("1.0.0")).map(|r| r.state),
        Some(State::Blocked)
    );
    // Blocking again is no change of state.
    ok(book.set_state(&clear("1.0.0"), State::Blocked, "still blocked"));
    // The exception path lifts it, and says who approved it.
    let released = ok(book.release_exception(
        &clear("1.0.0"),
        "ilja",
        "vendor fix verified",
        &advisories,
        &Policy::default(),
    ));
    assert_eq!(released.state, State::Released);
    assert_eq!(
        released.reason,
        "admin: exception approved by ilja: vendor fix verified"
    );
    let lines = f.decisions();
    let last = lines
        .last()
        .and_then(|l| l.get("reason"))
        .and_then(Value::as_str);
    assert_eq!(
        last,
        Some("admin: exception approved by ilja: vendor fix verified")
    );
}

#[test]
fn a_block_the_baseline_made_is_not_permanent() {
    let f = Fixture::new("book-block-policy");
    let (book, _) = f.open();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Released, Some(b"x"))));
    ok(book.set_state(
        &id("1.0.0"),
        State::Blocked,
        "policy: the delay has not passed",
    ));
    ok(book.set_state(&id("1.0.0"), State::Released, "the policy changed"));
}

#[test]
fn an_exception_needs_the_bytes_too() {
    let f = Fixture::new("book-exception-nobytes");
    let (book, _) = f.open();
    let (_adv_dir, advisories) = advisory_data();
    ok(book.write(&clear("2.0.0"), draft("2.0.0", State::Quarantined, None)));
    ok(book.set_state(
        &clear("2.0.0"),
        State::Blocked,
        "blocked by an administrator",
    ));
    assert!(matches!(
        book.release_exception(
            &clear("2.0.0"),
            "ilja",
            "x",
            &advisories,
            &Policy::default()
        ),
        Err(ChangeError::NoBytes)
    ));
}

#[test]
fn an_exception_is_refused_while_an_advisory_affects_the_version() {
    let f = Fixture::new("book-exception-advisory");
    keep(&f, b"x");
    let (book, _) = f.open();
    let (_adv_dir, advisories) = advisory_data();
    ok(book.write(&id("1.0.0"), draft("1.0.0", State::Quarantined, Some(b"x"))));
    ok(book.set_state(&id("1.0.0"), State::Blocked, "blocked by an administrator"));
    assert!(matches!(
        book.release_exception(&id("1.0.0"), "ilja", "x", &advisories, &Policy::default()),
        Err(ChangeError::Advisories(_))
    ));
    assert_eq!(
        book.record(&id("1.0.0")).map(|r| r.state),
        Some(State::Blocked)
    );
}

#[test]
fn an_exception_is_refused_while_an_exclusion_covers_the_version() {
    let f = Fixture::new("book-exception-excluded");
    keep(&f, b"x");
    let (book, _) = f.open();
    let (_adv_dir, advisories) = advisory_data();
    ok(book.write(
        &clear("1.0.0"),
        draft("1.0.0", State::Quarantined, Some(b"x")),
    ));
    ok(book.set_state(
        &clear("1.0.0"),
        State::Blocked,
        "blocked by an administrator",
    ));
    let policy = Policy {
        exclusions: vec![Exclusion {
            registry: Registry::Cargo,
            name: "other".to_string(),
            versions: None,
            reason: "compromised upstream".to_string(),
            date: "2026-11-02".to_string(),
        }],
        ..Policy::default()
    };
    assert!(matches!(
        book.release_exception(&clear("1.0.0"), "ilja", "x", &advisories, &policy),
        Err(ChangeError::Excluded(_))
    ));
    assert_eq!(
        book.record(&clear("1.0.0")).map(|r| r.state),
        Some(State::Blocked)
    );
}

#[test]
fn an_exception_is_refused_while_the_kept_bytes_are_missing() {
    let f = Fixture::new("book-exception-missing");
    let (book, _) = f.open();
    let (_adv_dir, advisories) = advisory_data();
    ok(book.write(&clear("3.0.0"), draft("3.0.0", State::Released, Some(b"y"))));
    ok(book.set_state(
        &clear("3.0.0"),
        State::Blocked,
        "blocked by an administrator",
    ));
    assert!(matches!(
        book.release_exception(
            &clear("3.0.0"),
            "ilja",
            "x",
            &advisories,
            &Policy::default()
        ),
        Err(ChangeError::Integrity(_))
    ));
}

#[test]
fn an_exception_is_refused_when_the_advisory_data_is_missing() {
    let f = Fixture::new("book-exception-no-data");
    keep(&f, b"x");
    let (book, _) = f.open();
    let nowhere = TempDir::new("book-exception-no-advisories");
    let advisories = Advisories::at(nowhere.path().to_path_buf());
    ok(book.write(&clear("1.0.0"), draft("1.0.0", State::Released, Some(b"x"))));
    ok(book.set_state(
        &clear("1.0.0"),
        State::Blocked,
        "blocked by an administrator",
    ));
    assert!(matches!(
        book.release_exception(
            &clear("1.0.0"),
            "ilja",
            "x",
            &advisories,
            &Policy::default()
        ),
        Err(ChangeError::Advisories(_))
    ));
}
