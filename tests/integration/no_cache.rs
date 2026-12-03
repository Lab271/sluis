//! `sluis proxy --no-cache` (#266): a proxy for a container build keeps
//! nothing on disk, and still follows the server's snapshots, refuses what is
//! withdrawn and fetches what is released.

use crate::dev::{XdgSandbox, ok, spawn_proxy};
use crate::harness::{body, get};
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, sluis, text};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every file and directory under `root`, sorted.
pub(crate) fn tree(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            out.push(entry.path());
            if entry.path().is_dir() {
                walk(&entry.path(), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out.sort();
    out
}

#[test]
fn a_no_cache_proxy_follows_the_book_and_writes_nothing() {
    let stack = Stack::start("no-cache");
    let sandbox = XdgSandbox::without_advisories("no-cache-proxy");
    let before = tree(&sandbox.root);
    let proxy = spawn_proxy(
        &sandbox,
        stack.server.port,
        &[
            "--no-cache".to_string(),
            "--snapshot-interval-ms".to_string(),
            "100".to_string(),
        ],
    );

    // A released version is fetched, every time: nothing is kept to serve it
    // from.
    assert_eq!(get(proxy.port, CRATE).status, 200);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    assert_eq!(get(proxy.port, TARBALL).status, 200);

    // A blocked one is refused at the server's gate (a record is made when
    // an artifact is first fetched, hence the fetch above).
    let out = sluis(
        &stack.xdg,
        &["server", "block", TARBALL_PURL, "--reason", "test"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let refused = get(proxy.port, TARBALL);
    assert_eq!(refused.status, 403, "{}", body(&refused));

    // A recall reaches it through the snapshot the proxy holds in memory.
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "compromised"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for("the proxy to refuse the recalled crate", || {
        get(proxy.port, CRATE).status == 403
    });
    assert!(
        body(&get(proxy.port, CRATE)).contains("is recalled"),
        "refusal says why"
    );

    // A release brings the crate back; a block is permanent.
    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for("the proxy to serve the released crate", || {
        get(proxy.port, CRATE).status == 200
    });
    assert_eq!(get(proxy.port, TARBALL).status, 403);

    // Nothing was written: no store, no served table, no snapshot, no pinned
    // key. The tree is what the sandbox started with.
    assert_eq!(tree(&sandbox.root), before);
    assert!(!sandbox.store().exists());
}

#[test]
fn no_cache_does_not_go_with_offline() {
    let out = ok(std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["proxy", "--no-cache", "--offline"])
        .output());
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("--no-cache"), "{}", text(&out));
}
