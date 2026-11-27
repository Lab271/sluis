//! Keeping what is used (E3-S4, #51; spec 002, Req 7): a package unpublished
//! upstream still resolves and downloads, and the server flags it for review.

use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server};
use crate::harness::{body, get};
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
        .filter(|l| l.contains("event=upstream-removed"))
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

/// Recall overrides retention (E3-S4): a recalled or blocked artifact stays
/// on disk and is never served, with a refusal that says why.
#[test]
fn recalled_kept_never_served() {
    if crate::dev::blobs_in_bucket() {
        return; // looks for the blob file on disk
    }
    use crate::record::{
        CRATE_PURL, TARBALL_PURL, data, gate_get, read_record, record_of, sidecars, sluis, text,
    };
    use sluis_core::record::State;

    let upstream = UpstreamServer::start();
    let server_xdg = XdgSandbox::new("recall-server");
    let server = spawn_server(&server_xdg, &upstream_args(&upstream));
    let first = spawn_proxy(&XdgSandbox::new("recall-first"), server.port, &[]);
    for path in [CRATE, TARBALL, INDEX, PACKUMENT] {
        assert_eq!(get(first.port, path).status, 200, "{path}");
    }
    let digest = record_of(&server_xdg, CRATE_PURL)
        .sluis_sha256
        .unwrap_or_else(|| unreachable!("no hash"));
    let blob = data(&server_xdg)
        .join("store/sha256")
        .join(&digest.hex()[..2])
        .join(digest.hex());
    assert!(blob.exists());

    let out = sluis(
        &server_xdg,
        &[
            "server",
            "recall",
            CRATE_PURL,
            "--reason",
            "malware advisory MAL-2026-1",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let out = sluis(&server_xdg, &["server", "block", TARBALL_PURL]);
    assert!(out.status.success(), "{}", text(&out));

    // Kept: the bytes and the records are still there.
    assert_eq!(ok(fs::read(&blob)), fixture(CARGO_CRATE));
    assert_eq!(record_of(&server_xdg, CRATE_PURL).state, State::Recalled);
    assert_eq!(record_of(&server_xdg, TARBALL_PURL).state, State::Blocked);
    let records: Vec<_> = sidecars(&server_xdg)
        .iter()
        .map(|p| read_record(&server_xdg, p))
        .collect();
    assert_eq!(records.len(), 2, "both records verify: {records:?}");

    // Never served, with the reason, to a machine that asks now...
    let second = spawn_proxy(
        &XdgSandbox::new("recall-second"),
        server.port,
        &["--snapshot-interval-ms".to_string(), "100".to_string()],
    );
    let recalled = get(second.port, CRATE);
    assert_eq!(recalled.status, 403, "{}", body(&recalled));
    assert!(body(&recalled).contains("recalled"), "{}", body(&recalled));
    assert!(
        body(&recalled).contains("malware advisory MAL-2026-1"),
        "{}",
        body(&recalled)
    );
    let blocked = get(second.port, TARBALL);
    assert_eq!(blocked.status, 403);
    assert!(body(&blocked).contains("blocked"), "{}", body(&blocked));
    // ...to the gate itself...
    assert_eq!(gate_get(server.port, CRATE).status, 403);
    // ...and no longer listed in the metadata that is served.
    let index = get(second.port, INDEX);
    assert!(index.body.is_empty(), "{}", body(&index));
    assert!(!body(&get(second.port, PACKUMENT)).contains("2.1.3"));
    // The registry was never asked again.
    assert_eq!(upstream.requests(CARGO_CRATE), 1);

    // An administrator can release it again.
    let out = sluis(&server_xdg, &["server", "release", CRATE_PURL]);
    assert!(out.status.success(), "{}", text(&out));
    // It reaches the proxy with its next snapshot.
    let started = std::time::Instant::now();
    while get(second.port, CRATE).status != 200 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the release never arrived"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(get(second.port, INDEX).status, 200);
    assert!(!get(second.port, INDEX).body.is_empty());
}

#[test]
fn record_commands_explain_what_went_wrong() {
    use crate::record::{sluis, text};
    let upstream = UpstreamServer::start();
    let xdg = XdgSandbox::new("recall-errors");
    let _server = spawn_server(&xdg, &upstream_args(&upstream));
    for (args, code, contains) in [
        (&["server", "recall"][..], 2, "usage"),
        (&["server", "recall", "not-a-purl"], 2, "package URL"),
        (
            &["server", "recall", "pkg:cargo/never-fetched@1.0.0"],
            1,
            "no record",
        ),
        (
            &["server", "recall", "pkg:cargo/x@1", "--bogus"],
            2,
            "unexpected argument",
        ),
        (
            &["server", "recall", "pkg:cargo/x@1", "--reason"],
            2,
            "needs a value",
        ),
        (&["server", "verify", "extra"], 2, "unexpected argument"),
    ] {
        let out = sluis(&xdg, args);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {}", text(&out));
        assert!(text(&out).contains(contains), "{args:?}: {}", text(&out));
    }
}

/// TEST-NET-1 (RFC 5737): nothing answers there, so a connection hangs until
/// it times out, or fails at once where the network knows it is unroutable.
const SILENT: &str = "http://192.0.2.1:80";

#[test]
fn a_silent_registry_is_remembered_as_down() {
    let stack = crate::record::Stack::start("retention-silent");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, INDEX).status, 200);
    assert_eq!(get(proxy.port, CRATE).status, 200);

    // The registry goes silent.
    let stack = stack.restart_with(&["--upstream".to_string(), format!("cargo={SILENT}")]);
    let proxy = stack.proxy(1);
    // The first request pays for finding out, and is answered from the mirror.
    let first = get(proxy.port, INDEX);
    assert_eq!(first.status, 200, "{}", body(&first));
    // The next ones don't ask it again: the kept copy answers at once.
    let started = std::time::Instant::now();
    let second = get(proxy.port, INDEX);
    assert_eq!(second.status, 200, "{}", body(&second));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the second request took {:?}",
        started.elapsed()
    );
    // A name never seen still gets a clear answer, fast.
    let started = std::time::Instant::now();
    let unknown = get(proxy.port, "/cargo/index/se/rd/serde");
    assert_eq!(unknown.status, 502, "{}", body(&unknown));
    assert!(
        body(&unknown).contains("not asking again"),
        "{}",
        body(&unknown)
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}
