//! Offline mode and `sluis prefetch` (E2-S5, #40; spec 001, Req 4), against
//! the local test server: prefetch a project's lockfiles online, then build
//! it with real cargo and npm while sluis runs offline and upstream is gone.

use crate::adversarial::{body, dev_against, dev_with, get};
use crate::cache::write;
use crate::dev::{XdgSandbox, ok};
use crate::upstream_server::UpstreamServer;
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
    write(
        &project.join(".npmrc"),
        format!(
            "registry=http://127.0.0.1:{port}/npm/\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"
        )
        .as_bytes(),
    );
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

fn cargo_env(root: &Path, home: &str) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("HOME", root.join("home")),
        ("CARGO_HOME", root.join(home)),
        ("CARGO_NET_RETRY", PathBuf::from("0")),
    ]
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
            &cargo_env(&root, "cargo-online"),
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
            &cargo_env(&root, "cargo-offline"),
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
        &cargo_env(&root, "cargo-home"),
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
