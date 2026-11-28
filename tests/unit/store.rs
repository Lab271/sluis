//! The content-addressed store's write and read paths (E2-S2, #38), on a
//! temporary directory: atomic, user-only, and never serving a partial or
//! mismatched entry.

use sluis_core::hash::{Sha256, Sha512};
use sluis_core::model::NativeHash;
use sluis_core::store::Store;
use sluis_core::verified::{VerifiedBytes, into_served, received, verify};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const CRATE: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if-1.0.0.crate");
const TARBALL: &[u8] = include_bytes!("../fixtures/registry/npm/ms-2.1.3.tgz");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// A fresh store in its own temp directory, removed on drop.
struct TempStore {
    dir: PathBuf,
    store: Store,
}

impl TempStore {
    fn new(tag: &str) -> TempStore {
        let dir = ok(std::env::temp_dir().canonicalize())
            .join(format!("sluis-store-{tag}-{}", std::process::id()));
        if dir.exists() {
            ok(fs::remove_dir_all(&dir));
        }
        let store = ok(Store::open(dir.clone()));
        TempStore { dir, store }
    }

    fn blob(&self, bytes: &[u8]) -> PathBuf {
        let digest = Sha256::of(bytes);
        let hex = digest.hex();
        self.dir
            .join("sha256")
            .join(hex.get(..2).unwrap_or_default())
            .join(hex)
    }
}

impl Drop for TempStore {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.dir).is_err() {}
    }
}

fn cargo_native() -> NativeHash {
    NativeHash::Cargo(Sha256::of(CRATE))
}

fn npm_native() -> NativeHash {
    NativeHash::Npm(Sha512::of(TARBALL))
}

fn mode(path: &Path) -> u32 {
    ok(fs::metadata(path)).permissions().mode() & 0o777
}

/// Bytes verified the only way there is: against their native hash.
fn verified(native: &NativeHash, bytes: &[u8]) -> VerifiedBytes {
    ok(verify(received(bytes.to_vec()), native))
}

/// Store bytes that match `native`.
fn put(t: &TempStore, native: &NativeHash, bytes: &[u8]) {
    ok(t.store.put(native, verified(native, bytes)));
}

/// What the store serves for `native`, as plain bytes.
fn read(t: &TempStore, native: &NativeHash) -> Option<Vec<u8>> {
    ok(t.store.get(native)).map(into_served)
}

#[test]
fn a_stored_artifact_reads_back_verified() {
    let t = TempStore::new("roundtrip");
    assert_eq!(read(&t, &cargo_native()), None);
    put(&t, &cargo_native(), CRATE);
    put(&t, &npm_native(), TARBALL);
    assert_eq!(read(&t, &cargo_native()).as_deref(), Some(CRATE));
    assert_eq!(read(&t, &npm_native()).as_deref(), Some(TARBALL));
}

#[test]
fn verified_bytes_are_stored_only_under_the_hash_they_match() {
    let t = TempStore::new("refuse");
    // Verified as the crate, offered as ms's tarball: refused, nothing written.
    assert!(
        t.store
            .put(&npm_native(), verified(&cargo_native(), CRATE))
            .is_err()
    );
    assert!(!t.blob(CRATE).exists(), "nothing was written");
    assert_eq!(read(&t, &npm_native()), None);
}

#[test]
fn a_crash_mid_write_leaves_nothing_servable() {
    let t = TempStore::new("crash");
    let half = CRATE.get(..CRATE.len() / 2).unwrap_or_default();
    // A crash before the rename leaves only a temp file: it is never read.
    ok(fs::write(t.dir.join("tmp").join("12345-0-0"), half));
    assert_eq!(read(&t, &cargo_native()), None);
    // A torn file at the final path (a writer that wasn't atomic, or a disk
    // that lost the tail) fails its digest, is deleted, and reads as a miss.
    let blob = t.blob(CRATE);
    ok(fs::create_dir_all(ok(blob.parent().ok_or("no parent"))));
    ok(fs::write(&blob, half));
    assert_eq!(read(&t, &cargo_native()), None);
    assert!(!blob.exists(), "the torn entry was discarded");
    // A successful write leaves no temp file behind.
    ok(fs::remove_file(t.dir.join("tmp").join("12345-0-0")));
    put(&t, &cargo_native(), CRATE);
    assert_eq!(ok(fs::read_dir(t.dir.join("tmp"))).count(), 0);
}

#[test]
fn a_forged_alias_is_dropped_and_its_blob_kept() {
    let t = TempStore::new("alias");
    // A genuine crate blob, and an alias claiming it is ms's tarball.
    put(&t, &cargo_native(), CRATE);
    let alias = t.dir.join("alias").join(
        Sha512::of(TARBALL)
            .integrity()
            .replace('/', "_")
            .replace('+', "-"),
    );
    ok(fs::write(&alias, Sha256::of(CRATE).hex()));
    assert_eq!(read(&t, &npm_native()), None);
    assert!(!alias.exists(), "the lying alias is gone");
    assert_eq!(
        read(&t, &cargo_native()).as_deref(),
        Some(CRATE),
        "the blob is still good"
    );
}

#[test]
fn files_and_directories_are_user_only() {
    let t = TempStore::new("modes");
    put(&t, &npm_native(), TARBALL);
    let blob = t.blob(TARBALL);
    assert_eq!(mode(&blob), 0o600);
    assert_eq!(mode(ok(blob.parent().ok_or("no parent"))), 0o700);
    for dir in ["sha256", "alias", "tmp"] {
        assert_eq!(mode(&t.dir.join(dir)), 0o700, "{dir}");
    }
}

#[test]
fn metadata_reads_back_and_a_torn_copy_is_discarded() {
    let t = TempStore::new("metadata");
    let path = "/cargo/index/cf/g-/cfg-if";
    assert_eq!(ok(t.store.get_metadata(path)), None);
    ok(t.store.put_metadata(path, b"{\"vers\":\"1.0.0\"}\n"));
    assert_eq!(
        ok(t.store.get_metadata(path)).as_deref(),
        Some(b"{\"vers\":\"1.0.0\"}\n".as_slice())
    );
    // A newer copy replaces the older one for the same path.
    ok(t.store.put_metadata(path, b"{\"vers\":\"1.0.1\"}\n"));
    assert_eq!(
        ok(t.store.get_metadata(path)).as_deref(),
        Some(b"{\"vers\":\"1.0.1\"}\n".as_slice())
    );
    // A blob changed on disk no longer matches its digest: gone, not served.
    let blob = t.blob(b"{\"vers\":\"1.0.1\"}\n");
    ok(fs::write(&blob, b"{\"vers\":\"6.6.6\"}\n"));
    assert_eq!(ok(t.store.get_metadata(path)), None);
    assert!(!blob.exists());
    assert_eq!(ok(t.store.get_metadata("/npm/never-kept")), None);
}

#[test]
fn a_zero_length_artifact_round_trips() {
    let t = TempStore::new("empty");
    let native = NativeHash::Npm(Sha512::of(b""));
    put(&t, &native, b"");
    assert_eq!(read(&t, &native).as_deref(), Some(b"".as_slice()));
}

#[test]
fn a_failed_write_hands_the_verified_bytes_back() {
    let t = TempStore::new("unwritable");
    // The blob directory can't be written: the write fails, but the caller
    // still gets the verified bytes to serve.
    let sha256_dir = t.dir.join("sha256");
    ok(fs::set_permissions(
        &sha256_dir,
        fs::Permissions::from_mode(0o500),
    ));
    let result = t
        .store
        .put(&cargo_native(), verified(&cargo_native(), CRATE));
    ok(fs::set_permissions(
        &sha256_dir,
        fs::Permissions::from_mode(0o700),
    ));
    match result {
        Err(sluis_core::store::PutError::NotWritten(_, bytes)) => {
            assert_eq!(into_served(bytes), CRATE);
        }
        Err(other) => unreachable!("expected NotWritten, got {other:?}"),
        Ok(_) => unreachable!("the write can't succeed into a read-only directory"),
    }
    assert_eq!(read(&t, &cargo_native()), None, "and nothing was stored");
}

#[test]
fn an_unchanged_metadata_copy_is_not_written_again() {
    use std::os::unix::fs::MetadataExt;
    let t = TempStore::new("metadata-unchanged");
    let path = "/cargo/index/it/oa/itoa";
    let body = b"{\"vers\":\"1.0.0\"}\n";
    ok(t.store.put_metadata(path, body));
    let files = |t: &TempStore| -> Vec<(PathBuf, u64)> {
        let mut found = Vec::new();
        for dir in ["sha256", "metadata"] {
            let mut stack = vec![t.dir.join(dir)];
            while let Some(d) = stack.pop() {
                for entry in fs::read_dir(&d).into_iter().flatten().flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        found.push((p.clone(), ok(fs::metadata(&p)).ino()));
                    }
                }
            }
        }
        found.sort();
        found
    };
    let before = files(&t);
    assert_eq!(before.len(), 2, "a blob and a pointer");
    ok(t.store.put_metadata(path, body));
    assert_eq!(files(&t), before, "no file was replaced");
    assert_eq!(ok(t.store.get_metadata(path)).as_deref(), Some(&body[..]));

    // A changed document is written; and a torn copy is still found on read
    // and replaced by the next put.
    let newer = b"{\"vers\":\"1.0.1\"}\n";
    ok(t.store.put_metadata(path, newer));
    assert_eq!(ok(t.store.get_metadata(path)).as_deref(), Some(&newer[..]));
    let blob = t.blob(newer);
    ok(fs::write(&blob, b"torn"));
    assert_eq!(ok(t.store.get_metadata(path)), None);
    ok(t.store.put_metadata(path, newer));
    assert_eq!(ok(t.store.get_metadata(path)).as_deref(), Some(&newer[..]));
}

#[test]
fn layer_3s_store_is_a_cache_unless_asked_to_be_durable() {
    let t = TempStore::new("durability");
    assert!(!t.store.is_durable(), "a cache: writes are not fsynced");
    put(&t, &cargo_native(), CRATE);
    assert!(read(&t, &cargo_native()).is_some());

    // Durable writes behave the same way, only synced.
    let d = TempStore::new("durability-on");
    let durable = d.store.clone().with_durable_writes();
    assert!(durable.is_durable());
    ok(durable.put(&cargo_native(), verified(&cargo_native(), CRATE)));
    assert!(ok(durable.get(&cargo_native())).is_some());

    // Without fsync a crash can leave a torn entry under its final name:
    // it is refused, deleted, and the next put stores it whole.
    let blob = t.blob(CRATE);
    ok(fs::write(&blob, CRATE.get(..10).unwrap_or_default()));
    assert_eq!(read(&t, &cargo_native()), None);
    assert!(!blob.exists());
    put(&t, &cargo_native(), CRATE);
    assert_eq!(
        read(&t, &cargo_native()).as_deref(),
        Some(CRATE),
        "refetched and served whole"
    );
}

#[test]
fn removing_an_artifact_deletes_its_bytes_and_alias() {
    let t = TempStore::new("remove");
    put(&t, &cargo_native(), CRATE);
    put(&t, &npm_native(), TARBALL);
    assert!(t.blob(CRATE).exists() && t.blob(TARBALL).exists());
    assert!(ok(t.store.remove(&cargo_native())));
    assert!(ok(t.store.remove(&npm_native())));
    assert!(!t.blob(CRATE).exists(), "the blob is gone from disk");
    assert!(!t.blob(TARBALL).exists(), "the blob is gone from disk");
    assert_eq!(read(&t, &cargo_native()), None);
    assert_eq!(read(&t, &npm_native()), None);
    // Nothing left to remove, and no error saying so.
    assert!(!ok(t.store.remove(&cargo_native())));
    assert!(!ok(t.store.remove(&npm_native())));
    // A fresh fetch stores it again.
    put(&t, &cargo_native(), CRATE);
    assert_eq!(read(&t, &cargo_native()).as_deref(), Some(CRATE));
}
