//! Layer 3's content-addressed cache (E2-S2, #38; spec 001, Req 3), against
//! the local test server: a cached entry is re-verified on every read, served
//! only for the hash current metadata gives it, and a warm second run of real
//! cargo and npm downloads nothing from upstream. Loopback only.

use crate::dev::{XdgSandbox, npmrc, ok, with_token};
use crate::harness::{
    blob, body, cargo_config, cargo_toml, dev_against, get, run, succeeded, tampered, write,
};
use crate::upstream_server::{CARGO_CRATE, NPM_PACKUMENT, NPM_TARBALL, UpstreamServer, fixture};
use sluis_core::hash::{Sha256, Sha512};
use std::fs;
use std::path::{Path, PathBuf};

const CRATE_PATH: &str = "/cargo/dl/cfg-if/1.0.0/download";
const TARBALL_PATH: &str = "/npm/ms/-/ms-2.1.3.tgz";

/// The alias an npm integrity gets in the store.
fn alias(store: &Path, integrity: &str) -> PathBuf {
    store
        .join("alias")
        .join(integrity.replace('/', "_").replace('+', "-"))
}

#[test]
fn tampered_entry_refetched() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("cache-tampered"));

    // No packument first: layer 3 fetches the metadata itself to learn the
    // tarball's integrity, then stores the verified bytes.
    assert_eq!(get(dev.port, TARBALL_PATH).body, fixture(NPM_TARBALL));
    assert_eq!(server.requests(NPM_PACKUMENT), 1);
    assert_eq!(server.requests(NPM_TARBALL), 1);
    let entry = blob(&dev.xdg.store(), &Sha256::of(fixture(NPM_TARBALL)));
    assert!(entry.exists(), "the verified tarball is in the store");

    // Someone modifies the file on disk: it is discarded, fetched again, and
    // the verified bytes are served.
    write(&entry, &tampered(fixture(NPM_TARBALL)));
    assert_eq!(get(dev.port, TARBALL_PATH).body, fixture(NPM_TARBALL));
    // The registry isn't asked again: layer 1's mirror has it (E3-S4).
    assert_eq!(
        server.requests(NPM_TARBALL),
        1,
        "the tampered entry was refetched from the mirror, not the registry"
    );
    assert_eq!(ok(fs::read(&entry)), fixture(NPM_TARBALL), "and replaced");

    // From now on it comes from the store.
    let log = dev.log();
    assert_eq!(get(dev.port, TARBALL_PATH).body, fixture(NPM_TARBALL));
    assert_eq!(server.requests(NPM_TARBALL), 1);
    let log = [log, dev.log()].concat();
    assert!(
        log.iter()
            .any(|l| l.contains(TARBALL_PATH) && l.contains("source=cache")),
        "no cache hit in the log:\n{}",
        log.join("\n")
    );
}

#[test]
fn poisoned_restore_ignored() {
    let xdg = XdgSandbox::new("cache-poisoned");
    let store = xdg.store();
    let evil = b"not what the registry published".as_slice();

    // A restored cache with two kinds of poison, planted before sluis starts:
    // a digest-mismatched blob where cfg-if's crate would be...
    let crate_digest = Sha256::of(fixture(CARGO_CRATE));
    write(&blob(&store, &crate_digest), evil);
    // ...and an extra, internally consistent blob that a forged alias claims
    // is ms's tarball.
    let evil_digest = Sha256::of(evil);
    write(&blob(&store, &evil_digest), evil);
    let ms_integrity = Sha512::of(fixture(NPM_TARBALL)).integrity();
    write(&alias(&store, &ms_integrity), evil_digest.hex().as_bytes());

    let server = UpstreamServer::start();
    let dev = dev_against(&server, xdg);

    let crate_response = get(dev.port, CRATE_PATH);
    assert_eq!(
        crate_response.body,
        fixture(CARGO_CRATE),
        "{}",
        body(&crate_response)
    );
    assert_eq!(
        server.requests(CARGO_CRATE),
        1,
        "the mismatched blob was not served"
    );

    let tarball = get(dev.port, TARBALL_PATH);
    assert_eq!(tarball.body, fixture(NPM_TARBALL));
    assert_eq!(
        server.requests(NPM_TARBALL),
        1,
        "the forged alias was not followed"
    );

    // The store now holds the genuine artifacts in their place.
    assert_eq!(
        ok(fs::read(blob(&store, &crate_digest))),
        fixture(CARGO_CRATE)
    );
    assert_eq!(
        ok(fs::read_to_string(alias(&store, &ms_integrity))),
        Sha256::of(fixture(NPM_TARBALL)).hex()
    );
}

#[test]
fn a_warm_second_cargo_fetch_downloads_nothing_from_upstream() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("cache-cargo"));
    let root = dev.xdg.root.clone();
    let project = root.join("project");
    write(
        &project.join("Cargo.toml"),
        &cargo_toml("e2-s2-demo", "cfg-if = \"=1.0.0\""),
    );
    write(&project.join("src/main.rs"), b"fn main() {}\n");
    cargo_config(&project, dev.port);
    let home = root.join("home");

    // Two fresh CARGO_HOMEs, so cargo itself has nothing cached the second time.
    for (run_number, cargo_home) in [(1, "cargo-home-1"), (2, "cargo-home-2")] {
        succeeded(
            "cargo fetch",
            &run(
                "cargo",
                &["fetch"],
                &project,
                &with_token(
                    dev.port,
                    vec![
                        ("HOME", home.clone().into()),
                        ("CARGO_HOME", root.join(cargo_home).into()),
                    ],
                ),
            ),
        );
        assert_eq!(server.requests(CARGO_CRATE), 1, "after run {run_number}");
    }
    let log = dev.log();
    assert!(
        log.iter()
            .any(|l| l.contains(CRATE_PATH) && l.contains("source=cache")),
        "the second fetch should be served from the cache:\n{}",
        log.join("\n")
    );
}

#[test]
fn a_warm_second_npm_ci_downloads_nothing_from_upstream() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("cache-npm"));
    let root = dev.xdg.root.clone();
    let project = root.join("project");
    write(
        &project.join("package.json"),
        br#"{"name":"e2-s2-demo","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}"#,
    );
    write(&project.join(".npmrc"), npmrc(dev.port).as_bytes());
    write(&root.join("npmrc"), b"");
    let env = |cache: &str| {
        vec![
            ("HOME", root.join("home")),
            ("npm_config_userconfig", root.join("npmrc")),
            ("npm_config_cache", root.join(cache)),
        ]
    };

    succeeded(
        "npm install",
        &run("npm", &["install"], &project, &env("npm-cache-1")),
    );
    assert_eq!(server.requests(NPM_TARBALL), 1);
    ok(fs::remove_dir_all(project.join("node_modules")));
    succeeded(
        "npm ci",
        &run("npm", &["ci"], &project, &env("npm-cache-2")),
    );
    assert_eq!(
        server.requests(NPM_TARBALL),
        1,
        "npm ci was served from the cache"
    );

    let log = dev.log();
    assert!(
        log.iter()
            .any(|l| l.contains(TARBALL_PATH) && l.contains("source=cache")),
        "no cache hit in the log:\n{}",
        log.join("\n")
    );
}

/// `X-Cache` says where each answer came from (#368), on the response and on
/// the request line in the log: artifact and metadata, first fetch and again.
#[test]
fn x_cache_on_response_and_in_log() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("cache-x-cache"));
    let x_cache =
        |r: &sluis_core::http::response::Response| r.header("x-cache").map(str::to_string);

    let first = get(dev.port, TARBALL_PATH);
    assert_eq!(x_cache(&first).as_deref(), Some("MISS"), "fetched now");
    let second = get(dev.port, TARBALL_PATH);
    assert_eq!(
        x_cache(&second).as_deref(),
        Some("HIT"),
        "kept in the store"
    );

    // Metadata: the label follows what upstream saw. The test server sends no
    // validators, so layer 1 can't revalidate and fetches again.
    let packument = get(dev.port, "/npm/ms");
    let before = server.requests(NPM_PACKUMENT);
    let again = get(dev.port, "/npm/ms");
    let fetched = server.requests(NPM_PACKUMENT) > before;
    let label = x_cache(&again).unwrap_or_default();
    assert_eq!(
        fetched,
        label == "MISS",
        "X-Cache {label} disagrees with upstream: fetched again = {fetched}"
    );
    assert!(
        x_cache(&packument).is_some(),
        "metadata carries X-Cache too"
    );
    assert!(
        packument.header("sluis-mirror").is_none(),
        "layer 1's own header doesn't reach the package manager"
    );

    let log = dev.log().join("\n");
    for want in ["cache=MISS", "cache=HIT"] {
        assert!(log.contains(want), "no {want} in the log:\n{log}");
    }
}
