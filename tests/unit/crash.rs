//! Crash safety of the record write path (E3-S6): killing the process in the
//! middle of writing sidecars leaves each one either old or new, never a
//! partial one. A child process writes records in a loop; the parent kills it
//! at a few different moments and reads every file back, verifying signatures.

use crate::record::{key, sample};
use crate::tmp::TempDir;
use sluis_core::book::{Book, Draft};
use sluis_core::hash::Sha256;
use sluis_core::mirror::Mirror;
use sluis_core::model::NativeHash;
use sluis_core::record::{Record, State};
use sluis_core::registry::Registry;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

const CHILD_ENV: &str = "SLUIS_CRASH_CHILD_DIR";

/// Not a test when run normally: it is the child the tests below start, and
/// it writes records until it is killed.
#[test]
fn crash_child_writer() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return;
    };
    let dir = TempDir::adopt(PathBuf::from(dir));
    let mirror = match Mirror::open(dir.path().to_path_buf()) {
        Ok(m) => m,
        Err(e) => unreachable!("{e}"),
    };
    let (book, _) = match Book::open(mirror, key(&dir), None) {
        Ok(b) => b,
        Err(e) => unreachable!("{e}"),
    };
    let id = (
        Registry::Cargo,
        "cfg-if".to_string(),
        "1.0.0".to_string(),
        None,
    );
    let base = sample();
    for round in 0u64.. {
        // Alternating states and growing reasons, so files differ in length
        // and a torn write would show.
        let state = if round % 2 == 0 {
            State::Released
        } else {
            State::Recalled
        };
        let draft = Draft {
            sluis_sha256: base.sluis_sha256.clone(),
            native: NativeHash::Cargo(Sha256::of(b"the crate")),
            upstream_url: base.upstream_url.clone(),
            published_at: base.published_at,
            licence: base.licence.clone(),
            yanked: base.yanked.clone(),
            install_code: base.install_code.clone(),
            advisories: Vec::new(),
            informational: Default::default(),
            state,
            reason: "x".repeat(usize::try_from(round % 4096).unwrap_or(0)),
        };
        if book.write(&id, draft).is_err() {
            return;
        }
    }
}

#[test]
fn killing_the_writer_mid_write_leaves_a_whole_sidecar() {
    for delay_ms in [30, 55, 80, 110, 140] {
        let dir = TempDir::new("crash");
        // The key exists before the child starts, so both agree on it.
        let key = key(&dir);
        let mut child = match Command::new(match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => unreachable!("{e}"),
        })
        .args([
            "crash_child_writer",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        {
            Ok(c) => c,
            Err(e) => unreachable!("{e}"),
        };
        std::thread::sleep(Duration::from_millis(delay_ms));
        if child.kill().is_err() {
            // Already gone: still checked below.
        }
        match child.wait() {
            Ok(_) | Err(_) => {}
        }

        let sidecar = dir
            .path()
            .join("store/sha256")
            .join(&Sha256::of(b"the crate").hex()[..2])
            .join(format!("{}.cdx.json", Sha256::of(b"the crate").hex()));
        if !sidecar.exists() {
            // Killed before the first write finished: nothing partial either.
            continue;
        }
        let text = std::fs::read_to_string(&sidecar).unwrap_or_default();
        let record = Record::from_signed_json(&text, key.public_hex());
        assert!(record.is_ok(), "after {delay_ms} ms: {record:?}");
    }
}
