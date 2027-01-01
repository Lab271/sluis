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

// == Python (E5-S8, #124): a record per file, judged by the files a lock pins

const PYLOCK: &str = include_str!("../fixtures/registry/pypi/pylock.toml");
const WHEEL: &str = "/pypi/files/packages/cb/b1/3846dd7f199d53cb17f49cba7e651e9ce294d8497c8c150530ed11865bb8/iniconfig-2.3.0-py3-none-any.whl";

fn python_project(xdg: &XdgSandbox, lock: &str) -> PathBuf {
    python_project_file(xdg, "pylock.toml", lock)
}

fn python_project_file(xdg: &XdgSandbox, name: &str, lock: &str) -> PathBuf {
    let dir = xdg.root.join("py-project");
    ok(fs::create_dir_all(&dir));
    ok(fs::write(dir.join(name), lock));
    dir
}

/// A server with the iniconfig wheel (and so its record) fetched through it.
fn warm_python(tag: &str) -> Stack {
    let stack = Stack::start(tag);
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, WHEEL).status, 200);
    stack
}

#[test]
fn a_python_wheel_the_server_released_passes_and_a_recall_of_its_version_fails() {
    let stack = warm_python("audit-server-py");
    let xdg = XdgSandbox::new("audit-server-py-ci");
    let project = python_project(&xdg, PYLOCK);
    let out = audit(&stack, &xdg, &project, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    // The version's purl, no file name: every file of it.
    let recall = sluis(
        &stack.xdg,
        &[
            "server",
            "recall",
            "pkg:pypi/iniconfig@2.3.0",
            "--reason",
            "MAL-2026-0102",
        ],
    );
    assert_eq!(recall.status.code(), Some(0), "{}", text(&recall));
    let out = audit(&stack, &xdg, &project, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("recalled") && said.contains("iniconfig"),
        "{said}"
    );
}

#[test]
fn a_uv_lock_pinning_a_recalled_version_fails_the_audit() {
    let stack = warm_python("audit-server-uv");
    let xdg = XdgSandbox::new("audit-server-uv-ci");
    let project = python_project_file(
        &xdg,
        "uv.lock",
        include_str!("../fixtures/registry/pypi/uv.lock"),
    );
    // The lock's own root package is a non-registry source, which fails on
    // its own; what matters here is that the released version does not.
    let before = text(&audit(&stack, &xdg, &project, &[]));
    assert!(
        !before.contains("recalled") && !before.contains("never resolved"),
        "{before}"
    );

    let recall = sluis(
        &stack.xdg,
        &[
            "server",
            "recall",
            "pkg:pypi/iniconfig@2.3.0",
            "--reason",
            "MAL-2026-0102",
        ],
    );
    assert_eq!(recall.status.code(), Some(0), "{}", text(&recall));
    let out = audit(&stack, &xdg, &project, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let said = text(&out);
    assert!(
        said.contains("recalled") && said.contains("iniconfig"),
        "{said}"
    );
}

#[test]
fn a_python_version_the_gate_never_saw_fails_and_one_lock_pinning_other_bytes_fails() {
    let stack = warm_python("audit-server-py-other");
    let xdg = XdgSandbox::new("audit-server-py-other-ci");

    let unseen = PYLOCK.replace("2.3.0", "2.2.0");
    let out = audit(&stack, &xdg, &python_project(&xdg, &unseen), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("never resolved through it"),
        "{}",
        text(&out)
    );

    // Pins neither file the server released: not the bytes sluis serves.
    let other = PYLOCK
        .replace("f631c04d2c48", "0000c04d2c48")
        .replace("c76315c77db0", "0000000000b0");
    let out = audit(&stack, &xdg, &python_project(&xdg, &other), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("the server released"), "{}", text(&out));
}

#[test]
fn a_bare_uv_lock_leaves_metadata_records_that_stand_for_the_version() {
    let stack = Stack::start("audit-server-py-meta");
    let proxy = stack.proxy(0);
    // `uv lock` reads the PEP 658 metadata file and fetches no wheel.
    let metadata = format!("{WHEEL}.metadata");
    assert_eq!(get(proxy.port, &metadata).status, 200);
    let xdg = XdgSandbox::new("audit-server-py-meta-ci");
    let out = audit(&stack, &xdg, &python_project(&xdg, PYLOCK), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
}

// ---- go.sum against the server (E6-S6, #164) ----

const GO_SUM: &str = "example.com/m v1.0.0 h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=\nexample.com/m v1.0.0/go.mod h1:1PQX3PQCTSLmC0Te0lhrf6lEdhjhPdh+cAdXyv/CpD0=\n";
const GO_ZIP_PURL: &str = "pkg:golang/example.com/m@v1.0.0?file_name=v1.0.0.zip";

fn go_project(xdg: &XdgSandbox, go_sum: &str) -> PathBuf {
    let dir = xdg.root.join("go-project");
    ok(fs::create_dir_all(&dir));
    ok(fs::write(dir.join("go.sum"), go_sum));
    dir
}

/// A warm server: `example.com/m` v1.0.0, its zip and `go.mod`, fetched
/// through it by go.
fn go_warm(tag: &str) -> Stack {
    let log = crate::go::module_log("example.com/m", "v1.0.0");
    let dir = std::env::temp_dir().join(crate::dev::unique(tag));
    ok(fs::create_dir_all(&dir));
    let policy = dir.join("policy.toml");
    ok(fs::write(&policy, "delay_days = 0\n"));
    let stack = Stack::start_with(
        tag,
        &[
            "--sumdb-key".to_string(),
            log.vkey(),
            "--policy".to_string(),
            policy.to_string_lossy().into_owned(),
        ],
    );
    crate::go::serve_module(&stack.upstream, &log, "example.com/m", "v1.0.0");
    let proxy = stack.proxy(0);
    for document in ["zip", "mod"] {
        let path = crate::go::go_path(&format!("/example.com/m/@v/v1.0.0.{document}"));
        assert_eq!(
            crate::go::go_get(proxy.port, &path).status,
            200,
            "{document}"
        );
    }
    fs::remove_dir_all(&dir).ok();
    stack
}

#[test]
fn a_go_sum_the_server_released_passes() {
    let stack = go_warm("audit-server-go-pass");
    let xdg = XdgSandbox::new("audit-server-go-pass-ci");
    let out = audit(&stack, &xdg, &go_project(&xdg, GO_SUM), &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
}

#[test]
fn a_go_sum_pinning_a_recalled_module_version_fails() {
    let stack = go_warm("audit-server-go-recalled");
    let out = sluis(
        &stack.xdg,
        &["server", "recall", GO_ZIP_PURL, "--reason", "MAL-2026-0202"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let xdg = XdgSandbox::new("audit-server-go-recalled-ci");
    let out = audit(&stack, &xdg, &go_project(&xdg, GO_SUM), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("example.com/m"), "{said}");
    assert!(said.contains("recalled"), "{said}");
    assert!(said.contains("MAL-2026-0202"), "{said}");
}

#[test]
fn a_go_sum_version_the_gate_never_saw_fails() {
    let stack = go_warm("audit-server-go-unknown");
    let xdg = XdgSandbox::new("audit-server-go-unknown-ci");
    let unseen = GO_SUM.replace("v1.0.0", "v1.0.1");
    let out = audit(&stack, &xdg, &go_project(&xdg, &unseen), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("not known to the sluis server"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_go_sum_hash_that_differs_from_the_released_one_fails() {
    let stack = go_warm("audit-server-go-hash");
    let xdg = XdgSandbox::new("audit-server-go-hash-ci");
    let other = GO_SUM.replace(
        "CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    );
    let out = audit(&stack, &xdg, &go_project(&xdg, &other), &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("but the server released"),
        "{}",
        text(&out)
    );
}

/// The gate serves the policy in force as text and the proxy relays it; an
/// audit against that server applies the server's policy to its local
/// checks, so one list rules and no local file is consulted (#500).
#[test]
fn an_audit_against_the_server_applies_the_server_s_policy() {
    let policy = "delay_days = 5\n\n[[allow_git]]\nhost = \"github.com\"\nowner = \"t-rust-db\"\nreason = \"db-core\"\n";
    let path = std::env::temp_dir().join(format!("sluis-policy-{}.toml", std::process::id()));
    ok(fs::write(&path, policy));
    let stack = Stack::start_with(
        "audit-server-policy",
        &["--policy".to_string(), path.display().to_string()],
    );
    let proxy = stack.proxy(0);
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    let served = get(proxy.port, "/-/sluis/policy");
    assert_eq!(
        served.status,
        200,
        "{}",
        String::from_utf8_lossy(&served.body)
    );
    assert_eq!(
        String::from_utf8_lossy(&served.body),
        policy,
        "the policy in force, as text, through the proxy"
    );

    // The audit runs where a local policy says 3 days; the server says 5.
    let xdg = XdgSandbox::new("audit-server-policy-ci");
    let dir = project(&xdg, "1.0.0", CKSUM);
    let out = audit(&stack, &xdg, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("delay=5d"),
        "the server's policy, not a local file's: {}",
        text(&out)
    );
    // A local file cannot skip a lockfile behind the server's back. The
    // audit's directory holds a second lockfile under `fixtures/`, and a
    // local policy (a stale one, delay 3) says to skip it; the server's
    // policy has no skip, so both lockfiles are audited and the server's
    // delay (5) is the one applied.
    ok(fs::create_dir_all(dir.join("fixtures")));
    ok(fs::copy(
        dir.join("Cargo.lock"),
        dir.join("fixtures/Cargo.lock"),
    ));
    let local = dir.join("sluis-policy.toml");
    ok(fs::write(
        &local,
        "delay_days = 3\n\n[[audit_skip]]\npath = \"fixtures\"\nreason = \"a local file must not hide a lockfile from the server\"\n",
    ));
    let out = audit(&stack, &xdg, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("delay=5d"), "the server's delay: {said}");
    assert!(
        said.contains("3 lockfiles"),
        "the lockfile under fixtures/ is audited too: {said}"
    );
    ok(fs::remove_file(&local));

    // A policy given by hand still wins: a reproducible audit.
    let local = dir.join("sluis-policy.toml");
    ok(fs::write(&local, "delay_days = 7\n"));
    let out = audit(
        &stack,
        &xdg,
        &dir,
        &["--policy", local.to_str().unwrap_or_default()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("delay=7d"), "{}", text(&out));
    ok(fs::remove_file(&path));
}
