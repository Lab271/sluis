//! `sluis audit --server` (E4-S10, #97; spec 001, Req 10): locked versions
//! checked against what the sluis server decided, after its snapshot is
//! verified. No package is downloaded.

use crate::dev::{XdgSandbox, ok};
use crate::harness::get;
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, sluis, text};
use std::fs;
use std::path::{Path, PathBuf};

const CKSUM: &str = "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd";
const INTEGRITY: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";

fn project(xdg: &XdgSandbox, cfg_if: &str, checksum: &str) -> PathBuf {
    let dir = xdg.root.join("project");
    ok(fs::create_dir_all(&dir));
    ok(fs::write(
        dir.join("Cargo.lock"),
        format!(
            "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"{cfg_if}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{checksum}\"\n"
        ),
    ));
    ok(fs::write(
        dir.join("package-lock.json"),
        format!(
            r#"{{"name":"p","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"p"}},"node_modules/ms":{{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz","integrity":"{INTEGRITY}"}}}}}}"#
        ),
    ));
    dir
}

/// A warm server: cfg-if 1.0.0 and ms 2.1.3 fetched through it.
fn warm(tag: &str) -> Stack {
    let stack = Stack::start(tag);
    let proxy = stack.proxy(0);
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    stack
}

fn audit(stack: &Stack, xdg: &XdgSandbox, dir: &Path, extra: &[&str]) -> std::process::Output {
    let server = format!("http://127.0.0.1:{}", stack.server.port);
    let dir = dir.display().to_string();
    let mut args = vec!["audit", "--server", server.as_str()];
    args.extend_from_slice(extra);
    args.push(&dir);
    sluis(xdg, &args)
}

#[test]
fn what_the_server_released_passes() {
    let stack = warm("audit-server-pass");
    let xdg = XdgSandbox::new("audit-server-pass-ci");
    let out = audit(&stack, &xdg, &project(&xdg, "1.0.0", CKSUM), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    // Nothing was fetched from the registry by the audit.
    assert_eq!(
        stack.upstream.requests("/crates/cfg-if/cfg-if-1.0.0.crate"),
        1
    );
}

#[test]
fn recalled_crate_fails_audit() {
    let stack = warm("audit-server-recalled");
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "MAL-2026-0100"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let xdg = XdgSandbox::new("audit-server-recalled-ci");
    let out = audit(&stack, &xdg, &project(&xdg, "1.0.0", CKSUM), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("cfg-if"), "{said}");
    assert!(said.contains("1.0.0"), "{said}");
    assert!(said.contains("recalled"), "{said}");
    assert!(said.contains("MAL-2026-0100"), "{said}");
}

#[test]
fn a_version_the_gate_never_saw_fails_audit() {
    let stack = warm("audit-server-unknown");
    let xdg = XdgSandbox::new("audit-server-unknown-ci");
    let out = audit(&stack, &xdg, &project(&xdg, "0.1.10", CKSUM), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("not known to the sluis server"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_hash_that_differs_from_the_released_one_fails_audit() {
    let stack = warm("audit-server-hash");
    let xdg = XdgSandbox::new("audit-server-hash-ci");
    let other = "0".repeat(64);
    let out = audit(&stack, &xdg, &project(&xdg, "1.0.0", &other), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("but the server released"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_snapshot_signed_by_another_key_stops_the_audit() {
    let stack = warm("audit-server-key");
    let xdg = XdgSandbox::new("audit-server-key-ci");
    let other = "ab".repeat(32);
    let out = audit(
        &stack,
        &xdg,
        &project(&xdg, "1.0.0", CKSUM),
        &["--server-key", &other],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        text(&out).contains("snapshot can't be trusted"),
        "{}",
        text(&out)
    );
}
