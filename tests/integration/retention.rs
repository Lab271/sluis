//! Keeping what is used (E3-S4, #51; spec 002, Req 7): a package unpublished
//! upstream still resolves and downloads, and the server flags it for review.

use crate::adversarial::{body, get};
use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server};
use crate::split::upstream_args;
use crate::upstream_server::{
    CARGO_CRATE, CARGO_INDEX, NPM_PACKUMENT, NPM_TARBALL, Scenario, UpstreamServer, fixture,
};
use std::fs;
use std::time::Duration;

const INDEX: &str = "/cargo/index/cf/g-/cfg-if";
const CRATE: &str = "/cargo/dl/cfg-if/1.0.0/download";
const PACKUMENT: &str = "/npm/ms";
const TARBALL: &str = "/npm/ms/-/ms-2.1.3.tgz";

/// Every pointer file of the mirror under `dir`, as text.
fn pointers(server_xdg: &XdgSandbox, dir: &str) -> Vec<String> {
    let root = server_xdg.root.join("xdg-data/sluis").join(dir);
    let mut found = Vec::new();
    for registry in fs::read_dir(&root).into_iter().flatten().flatten() {
        for file in fs::read_dir(registry.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            found.push(ok(fs::read_to_string(file.path())));
        }
    }
    found
}

#[test]
fn unpublished_crate_keeps_building() {
    let upstream = UpstreamServer::start();
    let server_xdg = XdgSandbox::new("retention-server");
    let server = spawn_server(&server_xdg, &upstream_args(&upstream));

    // Somebody builds with the crate and the package while they exist.
    let before = spawn_proxy(&XdgSandbox::new("retention-before"), server.port, &[]);
    for path in [INDEX, CRATE, PACKUMENT, TARBALL] {
        assert_eq!(get(before.port, path).status, 200, "{path}");
    }

    // Upstream stops serving them, for whatever reason.
    for path in [CARGO_INDEX, CARGO_CRATE, NPM_PACKUMENT, NPM_TARBALL] {
        upstream.set(path, Scenario::Status(404));
    }

    // A machine with an empty cache still resolves and downloads all of it.
    let after = spawn_proxy(&XdgSandbox::new("retention-after"), server.port, &[]);
    for (path, fixture_path) in [
        (CRATE, Some(CARGO_CRATE)),
        (TARBALL, Some(NPM_TARBALL)),
        (INDEX, None),
        (PACKUMENT, None),
    ] {
        let r = get(after.port, path);
        assert_eq!(r.status, 200, "{path}: {}", body(&r));
        if let Some(fixture_path) = fixture_path {
            assert_eq!(r.body, fixture(fixture_path), "{path}");
        }
    }
    assert_eq!(
        upstream.requests(CARGO_CRATE),
        1,
        "the crate was fetched once"
    );

    // The server flagged the removals for review, once each, and the mirror
    // remembers them.
    std::thread::sleep(Duration::from_millis(200));
    let log = server.log.lock().map(|l| l.clone()).unwrap_or_default();
    let flagged: Vec<&String> = log
        .iter()
        .filter(|l| l.starts_with("UPSTREAM REMOVED:"))
        .collect();
    assert_eq!(flagged.len(), 2, "{log:?}");
    assert!(flagged.iter().any(|l| l.contains("/cf/g-/cfg-if")));
    assert!(flagged.iter().any(|l| l.contains("/ms")));
    let kept = pointers(&server_xdg, "metadata");
    assert_eq!(
        kept.iter()
            .filter(|p| p.contains("\"removed-upstream\":404"))
            .count(),
        2,
        "{kept:?}"
    );
}

#[test]
fn a_failing_registry_serves_the_kept_metadata() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(&XdgSandbox::new("stale-server"), &upstream_args(&upstream));
    let proxy = spawn_proxy(&XdgSandbox::new("stale-first"), server.port, &[]);
    let fresh = get(proxy.port, INDEX);
    assert_eq!(fresh.status, 200);

    // The registry has an outage: metadata already seen still answers.
    upstream.set(CARGO_INDEX, Scenario::Status(503));
    let other = spawn_proxy(&XdgSandbox::new("stale-second"), server.port, &[]);
    let stale = get(other.port, INDEX);
    assert_eq!(stale.status, 200);
    assert_eq!(stale.body, fresh.body);

    // Metadata never seen has nothing to fall back on: the registry's
    // failure is explained.
    upstream.set(NPM_PACKUMENT, Scenario::Status(503));
    let r = get(other.port, PACKUMENT);
    assert_eq!(r.status, 502, "{}", body(&r));
    assert!(body(&r).contains("503"), "{}", body(&r));
}

#[test]
fn an_unchanged_registry_costs_a_revalidation_not_a_download() {
    // The test server has no ETags, so every metadata request is a full
    // fetch; what matters is that artifacts are never asked for twice.
    let upstream = UpstreamServer::start();
    let server = spawn_server(&XdgSandbox::new("reval-server"), &upstream_args(&upstream));
    for i in 0..3 {
        let proxy = spawn_proxy(&XdgSandbox::new(&format!("reval-{i}")), server.port, &[]);
        assert_eq!(get(proxy.port, CRATE).status, 200);
    }
    assert_eq!(upstream.requests(CARGO_CRATE), 1);
}
