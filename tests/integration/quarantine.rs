//! Quarantine (E3-S5, #52; spec 002, Req 1): every artifact is held until it
//! verifies; only released artifacts and metadata built from the released set
//! cross to layer 3. Against the split `sluis server`, with the test server
//! standing in for an upstream that tampers.

use crate::adversarial::{body, get};
use crate::cache::write;
use crate::dev::{XdgSandbox, npmrc, ok, with_token};
use crate::listeners::raw_request;
use crate::record::{
    CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, data, decisions, field, record_of, sidecars,
};
use crate::upstream_server::{
    CARGO_CRATE, CARGO_INDEX, NPM_PACKUMENT, NPM_TARBALL, Scenario, fixture,
};
use sluis_core::hash::Sha256;
use sluis_core::record::State;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

fn tampered(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(last) = out.last_mut() {
        *last ^= 0xff;
    }
    out
}

/// Every file under the server's `store/sha256`.
fn stored_blobs(stack: &Stack) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![data(&stack.xdg).join("store/sha256")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if !path.to_string_lossy().ends_with(".cdx.json") {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn hash_mismatch_refused() {
    let stack = Stack::start("quarantine-mismatch");
    stack.upstream.set(CARGO_CRATE, Scenario::Tampered);
    stack.upstream.set(NPM_TARBALL, Scenario::Tampered);
    let proxy = stack.proxy(0);

    for (path, what) in [(CRATE, "cfg-if 1.0.0"), (TARBALL, "ms")] {
        let r = get(proxy.port, path);
        assert_eq!(r.status, 502, "{path}");
        assert!(
            body(&r).contains("doesn't match its published hash"),
            "{}",
            body(&r)
        );
        assert!(body(&r).contains(what), "{}", body(&r));
    }

    // Nothing is stored or released: neither the tampered bytes nor genuine
    // ones are in the store, and every record says quarantined.
    let blobs = stored_blobs(&stack);
    let forbidden = [
        fixture(CARGO_CRATE).to_vec(),
        tampered(fixture(CARGO_CRATE)),
        fixture(NPM_TARBALL).to_vec(),
        tampered(fixture(NPM_TARBALL)),
    ];
    for blob in &blobs {
        let content = ok(fs::read(blob));
        assert!(
            !forbidden.contains(&content),
            "an artifact was kept: {}",
            blob.display()
        );
    }
    let files = sidecars(&stack.xdg);
    assert_eq!(files.len(), 2, "{files:?}");
    for purl in [CRATE_PURL, TARBALL_PURL] {
        let record = record_of(&stack.xdg, purl);
        assert_eq!(record.state, State::Quarantined, "{purl}");
        assert!(
            record.reason.contains("integrity mismatch"),
            "{}",
            record.reason
        );
        assert_eq!(record.sluis_sha256, None, "no bytes were kept");
    }
    for file in &files {
        assert!(
            file.to_string_lossy().contains("store/quarantine/"),
            "{}",
            file.display()
        );
    }

    // An integrity incident was recorded, in the log and in decisions.jsonl.
    std::thread::sleep(Duration::from_millis(200));
    let log = stack
        .server
        .log
        .lock()
        .map(|l| l.clone())
        .unwrap_or_default();
    for artifact in ["cfg-if 1.0.0", "ms ms-2.1.3.tgz"] {
        assert!(
            log.iter()
                .any(|l| l.starts_with("INTEGRITY INCIDENT") && l.contains(artifact)),
            "no incident for {artifact}: {log:?}"
        );
    }
    let lines = decisions(&stack.xdg);
    let incidents = lines
        .iter()
        .filter(|l| field(l, "event") == "incident")
        .count();
    assert_eq!(incidents, 2, "{lines:?}");
    let states: Vec<(String, String)> = lines
        .iter()
        .filter(|l| field(l, "event") == "state")
        .map(|l| (field(l, "from"), field(l, "to")))
        .collect();
    assert_eq!(
        states,
        vec![("none".to_string(), "quarantined".to_string()); 2]
    );

    // Once the registry is honest again, an artifact that verifies is released.
    stack.upstream.set(CARGO_CRATE, Scenario::Genuine);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(r.body, fixture(CARGO_CRATE));
    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!((record.state, record.revision), (State::Released, 2));
    assert_eq!(record.sluis_sha256, Some(Sha256::of(fixture(CARGO_CRATE))));
}

/// A second cfg-if version, 1.0.1, whose index line promises bytes the
/// registry doesn't serve: the test server forces it into quarantine.
fn add_cfg_if_101(stack: &Stack) {
    let index = String::from_utf8_lossy(fixture(CARGO_INDEX)).to_string();
    let promised = Sha256::of(b"the genuine 1.0.1 crate");
    let line = index
        .lines()
        .next()
        .unwrap_or_default()
        .replace("\"vers\":\"1.0.0\"", "\"vers\":\"1.0.1\"")
        .replace(
            "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd",
            promised.hex(),
        );
    stack.upstream.set_body(
        CARGO_INDEX,
        "text/plain",
        format!("{index}{line}\n").into_bytes(),
    );
    stack.upstream.set_body(
        "/crates/cfg-if/cfg-if-1.0.1.crate",
        "application/octet-stream",
        b"not what the index promised".to_vec(),
    );
}

fn run(program: &str, args: &[&str], dir: &Path, env: &[(&str, PathBuf)]) -> Output {
    ok(Command::new(program)
        .args(args)
        .current_dir(dir)
        .envs(env.iter().map(|(k, v)| (*k, v.as_os_str())))
        .env_remove("CARGO_NET_OFFLINE")
        .output())
}

/// A cargo project that depends on `cfg-if = "1"`, resolving through the
/// proxy on `port`; returns its `Cargo.lock` after `cargo generate-lockfile`.
fn cargo_lock(root: &Path, name: &str, port: u16) -> String {
    let project = root.join(name);
    write(
        &project.join("Cargo.toml"),
        b"[package]\nname = \"pick\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\ncfg-if = \"1\"\n",
    );
    write(&project.join("src/main.rs"), b"fn main() {}\n");
    write(
        &project.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"sluis\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:{port}/cargo/index/\"\n"
        )
        .as_bytes(),
    );
    let out = run(
        "cargo",
        &["generate-lockfile"],
        &project,
        &with_token(
            port,
            vec![
                ("HOME", root.join("home")),
                ("CARGO_HOME", root.join(format!("cargo-home-{name}"))),
                ("CARGO_NET_RETRY", PathBuf::from("0")),
            ],
        ),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    ok(fs::read_to_string(project.join("Cargo.lock")))
}

#[test]
fn a_held_version_is_missing_from_cargos_index_and_cargo_update_resolves_the_previous_one() {
    let stack = Stack::start("quarantine-cargo");
    add_cfg_if_101(&stack);
    let proxy = stack.proxy(0);
    let root = XdgSandbox::new("quarantine-cargo-projects");
    ok(fs::create_dir_all(root.root.join("home")));

    // Before: the newest version is listed, and cargo picks it.
    let listed = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        body(&listed).contains("\"vers\":\"1.0.1\""),
        "{}",
        body(&listed)
    );
    let etag_before = listed.header("etag").map(str::to_string);
    assert!(cargo_lock(&root.root, "before", proxy.port).contains("version = \"1.0.1\""));

    // The registry serves 1.0.1 with the wrong bytes: it is refused, held.
    let refused = get(proxy.port, "/cargo/dl/cfg-if/1.0.1/download");
    assert_eq!(refused.status, 502);
    assert!(body(&refused).contains("doesn't match its published hash"));

    // After: the index line is gone, its ETag changed, and cargo picks 1.0.0.
    let fresh = stack.proxy(1);
    let after = get(fresh.port, "/cargo/index/cf/g-/cfg-if");
    assert!(!body(&after).contains("1.0.1"), "{}", body(&after));
    assert!(body(&after).contains("\"vers\":\"1.0.0\""));
    assert_ne!(after.header("etag").map(str::to_string), etag_before);
    let lock = cargo_lock(&root.root, "after", fresh.port);
    assert!(lock.contains("version = \"1.0.0\""), "{lock}");
    assert!(!lock.contains("version = \"1.0.1\""), "{lock}");

    // A conditional request: the old ETag gets the new document, the new one
    // gets a 304.
    let auth = ("Authorization", crate::dev::TEST_TOKEN);
    let stale = raw_request(
        fresh.port,
        "GET",
        "/cargo/index/cf/g-/cfg-if",
        &[
            auth,
            (
                "If-None-Match",
                etag_before.as_deref().unwrap_or("\"none\""),
            ),
        ],
        b"",
    );
    assert_eq!(stale.status, 200);
    let current = after.header("etag").unwrap_or_default();
    let unchanged = raw_request(
        fresh.port,
        "GET",
        "/cargo/index/cf/g-/cfg-if",
        &[auth, ("If-None-Match", current)],
        b"",
    );
    assert_eq!(unchanged.status, 304);
    assert!(unchanged.body.is_empty());
}

/// The ms packument with a second version, 2.1.4, whose tarball the registry
/// serves with the wrong bytes.
fn add_ms_214(stack: &Stack) {
    let packument = String::from_utf8_lossy(fixture(NPM_PACKUMENT)).to_string();
    let promised = sluis_core::hash::Sha512::of(b"the genuine 2.1.4 tarball").integrity();
    let with_new = packument
        .replace("\"latest\":\"2.1.3\"", "\"latest\":\"2.1.4\"")
        .replace(
            "\"versions\":{",
            &format!(
                "\"versions\":{{\"2.1.4\":{{\"name\":\"ms\",\"version\":\"2.1.4\",\"dist\":{{\"tarball\":\"https://registry.npmjs.org/ms/-/ms-2.1.4.tgz\",\"integrity\":\"{promised}\"}}}},"
            ),
        )
        .replace("\"time\":{", "\"time\":{\"2.1.4\":\"2021-01-01T00:00:00.000Z\",");
    stack
        .upstream
        .set_body(NPM_PACKUMENT, "application/json", with_new.into_bytes());
    stack.upstream.set_body(
        "/ms/-/ms-2.1.4.tgz",
        "application/octet-stream",
        b"wrong bytes".to_vec(),
    );
}

#[test]
fn a_held_version_is_missing_from_the_npm_packument_and_npm_install_resolves_the_previous_one() {
    let stack = Stack::start("quarantine-npm");
    add_ms_214(&stack);
    let proxy = stack.proxy(0);
    let root = XdgSandbox::new("quarantine-npm-projects");
    ok(fs::create_dir_all(root.root.join("home")));
    write(&root.root.join("npmrc"), b"");

    let install = |name: &str, port: u16| -> String {
        let project = root.root.join(name);
        write(
            &project.join("package.json"),
            br#"{"name":"pick","version":"1.0.0","private":true,"dependencies":{"ms":"^2.1.0"}}"#,
        );
        write(&project.join(".npmrc"), npmrc(port).as_bytes());
        let out = run(
            "npm",
            &["install", "--package-lock-only"],
            &project,
            &[
                ("HOME", root.root.join("home")),
                ("npm_config_userconfig", root.root.join("npmrc")),
                (
                    "npm_config_cache",
                    root.root.join(format!("npm-cache-{name}")),
                ),
            ],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        ok(fs::read_to_string(project.join("package-lock.json")))
    };

    // Before: latest is 2.1.4.
    let listed = get(proxy.port, "/npm/ms");
    assert!(body(&listed).contains("2.1.4"));
    let etag_before = listed.header("etag").map(str::to_string);
    assert!(install("before", proxy.port).contains("\"version\": \"2.1.4\""));

    // The registry serves 2.1.4's tarball with the wrong bytes: held.
    let refused = get(proxy.port, "/npm/ms/-/ms-2.1.4.tgz");
    assert_eq!(refused.status, 502);
    assert_eq!(
        record_of(&stack.xdg, "pkg:npm/ms@2.1.4").state,
        State::Quarantined
    );

    // After: the packument omits it, `latest` moved back, and npm picks 2.1.3
    // and can install it.
    let fresh = stack.proxy(1);
    let after = get(fresh.port, "/npm/ms");
    assert!(!body(&after).contains("2.1.4"), "{}", body(&after));
    assert!(
        body(&after).contains("\"latest\":\"2.1.3\""),
        "{}",
        body(&after)
    );
    assert_ne!(after.header("etag").map(str::to_string), etag_before);
    let lock = install("after", fresh.port);
    assert!(lock.contains("\"version\": \"2.1.3\""), "{lock}");
    assert!(!lock.contains("2.1.4"), "{lock}");

    let project = root.root.join("after");
    let out = run(
        "npm",
        &["ci"],
        &project,
        &[
            ("HOME", root.root.join("home")),
            ("npm_config_userconfig", root.root.join("npmrc")),
            ("npm_config_cache", root.root.join("npm-cache-after")),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let installed = ok(fs::read_to_string(
        project.join("node_modules/ms/package.json"),
    ));
    assert!(installed.contains("\"version\": \"2.1.3\""), "{installed}");
}
