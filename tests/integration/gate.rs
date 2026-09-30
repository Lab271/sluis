//! The gate verifies every artifact before it is stored or served (E2-S3,
//! #39; ADR-0004), against the local test server: genuine metadata with a
//! tampered crate and a tampered tarball. Real cargo and npm must fail with
//! sluis's own integrity message, and nothing may reach the store.

use crate::adversarial::{body, dev_against, get};
use crate::cache::write;
use crate::dev::{XdgSandbox, npmrc, ok, with_token};
use crate::upstream_server::{CARGO_CRATE, NPM_TARBALL, Scenario, UpstreamServer, fixture};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MS_INTEGRITY: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";

/// The words every integrity refusal carries, whichever layer sends it.
const INTEGRITY_MESSAGE: &str = "doesn't match its published hash";

fn run(program: &str, args: &[&str], dir: &Path, env: &[(&str, PathBuf)]) -> Output {
    ok(Command::new(program)
        .args(args)
        .current_dir(dir)
        .envs(env.iter().map(|(k, v)| (*k, v.as_os_str())))
        .env_remove("CARGO_NET_OFFLINE")
        .output())
}

/// Every file in the store's blob and alias directories.
fn stored_files(store: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![store.join("sha256"), store.join("alias")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn hash_mismatch_refused() {
    let server = UpstreamServer::start();
    server.set(CARGO_CRATE, Scenario::Tampered);
    server.set(NPM_TARBALL, Scenario::Tampered);
    let dev = dev_against(&server, XdgSandbox::new("gate"));
    let root = dev.xdg.root.clone();

    // cargo: the index line is genuine, the crate isn't.
    let crate_project = root.join("cargo-project");
    write(
        &crate_project.join("Cargo.toml"),
        b"[package]\nname = \"e2-s3-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\ncfg-if = \"=1.0.0\"\n",
    );
    write(&crate_project.join("src/main.rs"), b"fn main() {}\n");
    write(
        &crate_project.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"sluis\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:{}/cargo/index/\"\n",
            dev.port
        )
        .as_bytes(),
    );
    let cargo = run(
        "cargo",
        &["build"],
        &crate_project,
        &with_token(
            dev.port,
            vec![
                ("HOME", root.join("home")),
                ("CARGO_HOME", root.join("cargo-home")),
                // A refusal is final; cargo's retries would only slow the test.
                ("CARGO_NET_RETRY", PathBuf::from("0")),
            ],
        ),
    );
    let cargo_err = String::from_utf8_lossy(&cargo.stderr);
    assert!(
        !cargo.status.success(),
        "cargo build must fail on a tampered crate"
    );
    assert!(
        cargo_err.contains(INTEGRITY_MESSAGE) && cargo_err.contains("cfg-if"),
        "cargo should show sluis's integrity message:\n{cargo_err}"
    );

    // npm: a lockfile pinning ms 2.1.3 with its genuine integrity.
    let npm_project = root.join("npm-project");
    write(
        &npm_project.join("package.json"),
        br#"{"name":"e2-s3-demo","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}"#,
    );
    write(
        &npm_project.join("package-lock.json"),
        format!(
            r#"{{"name":"e2-s3-demo","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"e2-s3-demo","version":"1.0.0","dependencies":{{"ms":"2.1.3"}}}},"node_modules/ms":{{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz","integrity":"{MS_INTEGRITY}"}}}}}}"#
        )
        .as_bytes(),
    );
    write(&npm_project.join(".npmrc"), npmrc(dev.port).as_bytes());
    write(&root.join("npmrc"), b"");
    let npm = run(
        "npm",
        &["ci"],
        &npm_project,
        &[
            ("HOME", root.join("home")),
            ("npm_config_userconfig", root.join("npmrc")),
            ("npm_config_cache", root.join("npm-cache")),
        ],
    );
    let npm_err = String::from_utf8_lossy(&npm.stderr);
    assert!(
        !npm.status.success(),
        "npm ci must fail on a tampered tarball"
    );
    assert!(
        npm_err.contains(INTEGRITY_MESSAGE) && npm_err.contains("ms"),
        "npm should show sluis's integrity message:\n{npm_err}"
    );

    // Neither artifact reached the store, tampered or otherwise (only the
    // genuine metadata layer 3 keeps for offline mode), and each refusal was
    // logged as an integrity incident.
    let tampered: Vec<Vec<u8>> = [fixture(CARGO_CRATE), fixture(NPM_TARBALL)]
        .iter()
        .map(|bytes| {
            let mut t = bytes.to_vec();
            if let Some(last) = t.last_mut() {
                *last ^= 0xff;
            }
            t
        })
        .collect();
    for file in stored_files(&dev.xdg.store()) {
        let content = ok(fs::read(&file));
        assert!(
            !file.starts_with(dev.xdg.store().join("alias")),
            "an npm alias was written: {file:?}"
        );
        assert!(
            content != fixture(CARGO_CRATE)
                && content != fixture(NPM_TARBALL)
                && !tampered.contains(&content),
            "an artifact reached the store: {file:?}"
        );
    }
    let log = dev.log();
    for artifact in ["cfg-if 1.0.0", "ms ms-2.1.3.tgz"] {
        assert!(
            log.iter()
                .any(|l| l.starts_with("INTEGRITY INCIDENT") && l.contains(artifact)),
            "no integrity incident for {artifact} in the log:\n{}",
            log.join("\n")
        );
    }
}

#[test]
fn a_tampered_artifact_is_refused_before_any_bytes_are_served() {
    let server = UpstreamServer::start();
    server.set(NPM_TARBALL, Scenario::Tampered);
    let dev = dev_against(&server, XdgSandbox::new("gate-direct"));
    let r = get(dev.port, "/npm/ms/-/ms-2.1.3.tgz");
    assert_eq!(r.status, 502);
    assert!(
        body(&r).starts_with("{\"error\":\""),
        "npm gets JSON: {}",
        body(&r)
    );
    assert!(
        body(&r).contains(&format!("expected {MS_INTEGRITY}")),
        "{}",
        body(&r)
    );

    // Once upstream is honest again, the genuine bytes come through.
    server.set(NPM_TARBALL, Scenario::Genuine);
    assert_eq!(get(dev.port, "/npm/ms/-/ms-2.1.3.tgz").status, 200);
}

/// The mirror (E3-S4, #51): two proxies ask one server for the same new
/// artifact, and the registry sees one download.
#[test]
fn fetched_once() {
    use crate::dev::{spawn_proxy, spawn_server};
    use crate::split::upstream_args;
    let upstream = UpstreamServer::start();
    let server = spawn_server(&XdgSandbox::new("once-server"), &upstream_args(&upstream));
    let first = spawn_proxy(&XdgSandbox::new("once-a"), server.port, &[]);
    let second = spawn_proxy(&XdgSandbox::new("once-b"), server.port, &[]);

    // One after the other...
    for path in ["/cargo/dl/cfg-if/1.0.0/download", "/npm/ms/-/ms-2.1.3.tgz"] {
        assert_eq!(get(first.port, path).status, 200, "{path}");
        assert_eq!(get(second.port, path).status, 200, "{path}");
    }
    assert_eq!(upstream.requests(CARGO_CRATE), 1);
    assert_eq!(upstream.requests(NPM_TARBALL), 1);
}

/// ...and at the same moment: the second request waits for the first.
#[test]
fn simultaneous_requests_fetch_once() {
    use crate::dev::{spawn_proxy, spawn_server};
    use crate::split::upstream_args;
    let upstream = UpstreamServer::start();
    let server = spawn_server(&XdgSandbox::new("race-server"), &upstream_args(&upstream));
    let proxies: Vec<_> = (0..4)
        .map(|i| spawn_proxy(&XdgSandbox::new(&format!("race-{i}")), server.port, &[]))
        .collect();
    let threads: Vec<_> = proxies
        .iter()
        .map(|p| {
            let port = p.port;
            std::thread::spawn(move || get(port, "/cargo/dl/cfg-if/1.0.0/download").status)
        })
        .collect();
    for thread in threads {
        assert_eq!(ok(thread.join().map_err(|_| "thread panicked")), 200);
    }
    assert_eq!(upstream.requests(CARGO_CRATE), 1);
}
