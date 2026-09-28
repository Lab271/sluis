//! Offline mode and `sluis prefetch` (E2-S5, #40; spec 001, Req 4), against
//! the local test server: prefetch a project's lockfiles online, then build
//! it with real cargo and npm while sluis runs offline and upstream is gone.

use crate::adversarial::{body, dev_against, dev_with, get};
use crate::cache::{blob, write};
use crate::dev::{XdgSandbox, npmrc, ok, with_token};
use crate::upstream_server::{CARGO_CRATE, NPM_TARBALL, Scenario, UpstreamServer, fixture};
use sluis_core::hash::{Sha256, Sha512};
use sluis_core::model::NativeHash;
use sluis_core::references::References;
use sluis_core::registry::Registry;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(program: &str, args: &[&str], dir: &Path, env: &[(&str, PathBuf)]) -> Output {
    ok(Command::new(program)
        .args(args)
        .current_dir(dir)
        .envs(env.iter().map(|(k, v)| (*k, v.as_os_str())))
        .env_remove("CARGO_NET_OFFLINE")
        .output())
}

fn succeeded(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A project with one crate and one npm package, both configured for sluis
/// on `port` (rewritten when sluis restarts on another port).
fn configure(project: &Path, port: u16) {
    write(
        &project.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"sluis\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:{port}/cargo/index/\"\n"
        )
        .as_bytes(),
    );
    write(&project.join(".npmrc"), npmrc(port).as_bytes());
}

fn new_project(root: &Path, port: u16) -> PathBuf {
    let project = root.join("project");
    write(
        &project.join("Cargo.toml"),
        b"[package]\nname = \"e2-s5-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\ncfg-if = \"=1.0.0\"\n",
    );
    write(&project.join("src/main.rs"), b"fn main() {}\n");
    write(
        &project.join("package.json"),
        br#"{"name":"e2-s5-demo","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}"#,
    );
    write(&root.join("npmrc"), b"");
    configure(&project, port);
    project
}

fn cargo_env(root: &Path, home: &str, port: u16) -> Vec<(&'static str, PathBuf)> {
    with_token(
        port,
        vec![
            ("HOME", root.join("home")),
            ("CARGO_HOME", root.join(home)),
            ("CARGO_NET_RETRY", PathBuf::from("0")),
        ],
    )
}

fn npm_env(root: &Path, cache: &str) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("HOME", root.join("home")),
        ("npm_config_userconfig", root.join("npmrc")),
        ("npm_config_cache", root.join(cache)),
    ]
}

#[test]
fn prefetched_build_offline() {
    // Online: lock the project through sluis, then prefetch it.
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("offline"));
    let root = dev.xdg.root.clone();
    let project = new_project(&root, dev.port);
    succeeded(
        "cargo generate-lockfile",
        &run(
            "cargo",
            &["generate-lockfile"],
            &project,
            &cargo_env(&root, "cargo-online", dev.port),
        ),
    );
    succeeded(
        "npm install --package-lock-only",
        &run(
            "npm",
            &["install", "--package-lock-only"],
            &project,
            &npm_env(&root, "npm-online"),
        ),
    );
    let prefetch = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["prefetch", "--port", &dev.port.to_string()])
        .arg(&project)
        .envs(dev.xdg.env())
        .output());
    succeeded("sluis prefetch", &prefetch);
    assert!(
        String::from_utf8_lossy(&prefetch.stdout).contains("2 of 2 locked artifacts cached"),
        "{}",
        String::from_utf8_lossy(&prefetch.stdout)
    );

    // Offline: the registry is gone, and sluis restarts in offline mode. A
    // fresh test server stands where upstream was, to catch any connection.
    let xdg = dev.stop();
    drop(server);
    let upstream = UpstreamServer::start();
    let offline = dev_with(&upstream, xdg, &["--offline"]);
    configure(&project, offline.port);

    // Fresh cargo and npm caches: everything has to come from sluis.
    succeeded(
        "cargo build (offline)",
        &run(
            "cargo",
            &["build"],
            &project,
            &cargo_env(&root, "cargo-offline", offline.port),
        ),
    );
    succeeded(
        "npm ci (offline)",
        &run("npm", &["ci"], &project, &npm_env(&root, "npm-offline")),
    );
    assert_eq!(
        upstream.total_requests(),
        0,
        "offline, layer 1 made no connection"
    );

    let log = offline.log();
    for artifact in ["/cargo/dl/cfg-if/1.0.0/download", "/npm/ms/-/ms-2.1.3.tgz"] {
        assert!(
            log.iter()
                .any(|l| l.contains(artifact) && l.ends_with("from cache (offline)")),
            "{artifact} should be served offline from the cache:\n{}",
            log.join("\n")
        );
    }
}

#[test]
fn uncached_fails_with_hint() {
    let upstream = UpstreamServer::start();
    let dev = dev_with(
        &upstream,
        XdgSandbox::new("offline-uncached"),
        &["--offline"],
    );
    for (path, names) in [
        ("/cargo/dl/cfg-if/1.0.0/download", "cfg-if 1.0.0"),
        ("/cargo/index/cf/g-/cfg-if", "/cargo/index/cf/g-/cfg-if"),
        ("/npm/ms/-/ms-2.1.3.tgz", "ms ms-2.1.3.tgz"),
    ] {
        let r = get(dev.port, path);
        assert_eq!(r.status, 503, "{path}");
        let text = body(&r);
        assert!(
            text.contains(names)
                && text.contains("not in the cache")
                && text.contains("sluis prefetch"),
            "{path}: {text}"
        );
    }

    // cargo shows the hint to the developer.
    let root = dev.xdg.root.clone();
    let project = new_project(&root, dev.port);
    let cargo = run(
        "cargo",
        &["build"],
        &project,
        &cargo_env(&root, "cargo-home", dev.port),
    );
    let stderr = String::from_utf8_lossy(&cargo.stderr);
    assert!(!cargo.status.success());
    assert!(
        stderr.contains("sluis prefetch"),
        "cargo should show the hint:\n{stderr}"
    );
    assert_eq!(
        upstream.total_requests(),
        0,
        "offline, nothing reached upstream"
    );
}

#[test]
fn offline_a_tampered_cached_artifact_is_discarded_not_served() {
    // Online: cache ms's tarball, and reference it as a lockfile would.
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("offline-tampered"));
    assert_eq!(
        get(dev.port, "/npm/ms/-/ms-2.1.3.tgz").body,
        fixture(NPM_TARBALL)
    );
    let references = References::default();
    references.insert(
        (Registry::Npm, "ms".to_string(), "ms-2.1.3.tgz".to_string()),
        NativeHash::Npm(Sha512::of(fixture(NPM_TARBALL))),
    );
    ok(references.save(&dev.xdg.root.join("xdg-state/sluis/references")));

    // The cached file is changed on disk, then sluis restarts offline.
    let xdg = dev.stop();
    let entry = blob(&xdg.store(), &Sha256::of(fixture(NPM_TARBALL)));
    let mut tampered = fixture(NPM_TARBALL).to_vec();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xff;
    }
    write(&entry, &tampered);
    let offline = dev_with(&server, xdg, &["--offline"]);

    let r = get(offline.port, "/npm/ms/-/ms-2.1.3.tgz");
    assert_eq!(r.status, 503, "not served: {}", body(&r));
    assert!(body(&r).contains("not in the cache"), "{}", body(&r));
    assert!(!entry.exists(), "the tampered entry was discarded");
    assert_eq!(
        server.requests(NPM_TARBALL),
        1,
        "offline, nothing was fetched"
    );
}

#[test]
fn prefetch_reports_a_failed_artifact_and_keeps_the_rest() {
    let server = UpstreamServer::start();
    server.set(CARGO_CRATE, Scenario::Tampered);
    let dev = dev_against(&server, XdgSandbox::new("offline-partial"));
    let root = dev.xdg.root.clone();
    let project = root.join("project");
    write(
        &project.join("Cargo.lock"),
        b"version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd\"\n",
    );
    write(
        &project.join("package-lock.json"),
        format!(
            r#"{{"lockfileVersion":3,"packages":{{"node_modules/ms":{{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz","integrity":"{}"}}}}}}"#,
            Sha512::of(fixture(NPM_TARBALL)).integrity()
        )
        .as_bytes(),
    );
    let prefetch = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["prefetch", "--port", &dev.port.to_string()])
        .arg(&project)
        .envs(dev.xdg.env())
        .output());
    let stdout = String::from_utf8_lossy(&prefetch.stdout);
    let stderr = String::from_utf8_lossy(&prefetch.stderr);
    assert_eq!(prefetch.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stdout.contains("1 of 2 locked artifacts cached"),
        "{stdout}"
    );
    assert!(
        stderr.contains("cfg-if 1.0.0"),
        "the failure names the crate: {stderr}"
    );

    // The good one is cached and referenced; the tampered one is neither.
    let saved = ok(std::fs::read_to_string(
        root.join("xdg-state/sluis/references"),
    ));
    assert!(saved.contains("npm\tms\tms-2.1.3.tgz"), "{saved}");
    assert!(!saved.contains("cfg-if"), "{saved}");
    assert!(blob(&dev.xdg.store(), &Sha256::of(fixture(NPM_TARBALL))).exists());
}
