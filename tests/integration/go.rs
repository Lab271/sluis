//! Go modules through the three layers (E6-S1, #159; E6-S2, #160): the
//! proxy protocol's documents reach `sluis dev` as GOPROXY asks for them,
//! with the token in the path; a module's zip and `go.mod` are served only
//! once their `h1:` hashes match the checksum database's proven record; and
//! the database itself is served through sluis. The test server plays both
//! the proxy and a checksum database that signs with a key of its own
//! (`--sumdb-key`).

use crate::dev::{TEST_TOKEN, XdgSandbox};
use crate::harness::{Dev, body, dev_with};
use crate::sumdb_log::{Log, record};
use crate::upstream_server::UpstreamServer;
use sluis_core::hash::Sha256;
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::response::Response;
use sluis_core::registry::go::h1;
use sluis_core::registry::go::sumdb::Tile;

const ZIP: &[u8] = include_bytes!("../fixtures/registry/go/example.com-m@v1.0.0.zip");
const MOD: &[u8] = include_bytes!("../fixtures/registry/go/example.com-m@v1.0.0.mod");

const LIST: &str = "/github.com/!azure/x/@v/list";
const ZIP_PATH: &str = "/example.com/m/@v/v1.0.0.zip";
const MOD_PATH: &str = "/example.com/m/@v/v1.0.0.mod";
const LOOKUP: &str = "/lookup/example.com/m@v1.0.0";

/// The record the database holds for the module: its position in the log.
const ID: usize = 3;
const SIZE: usize = 6;

/// A request the way `go` sends it: the token is in the URL's path and
/// nothing else is presented.
fn go_get(port: u16, path: &str) -> Response {
    let client = Limits::standard();
    match fetch_plain("127.0.0.1", port, path, &[], &client) {
        Ok(r) => r,
        Err(e) => unreachable!("request failed: {e:?}"),
    }
}

/// `path` below `/go/<token>`.
fn tokened(path: &str) -> String {
    format!("/go/{TEST_TOKEN}{path}")
}

/// The database's log: six records, the fourth is the module's.
fn log() -> Log {
    let mut records: Vec<Vec<u8>> = (0..SIZE)
        .map(|i| {
            record(
                &format!("example.com/other{i}"),
                "v0.1.0",
                &Sha256::of(b"zip"),
                &Sha256::of(b"mod"),
            )
        })
        .collect();
    let zip = h1::of_zip(ZIP).unwrap_or_else(|| unreachable!("fixture zip"));
    if let Some(slot) = records.get_mut(ID) {
        *slot = record("example.com/m", "v1.0.0", &zip, &h1::of_mod(MOD));
    }
    Log::new(records)
}

/// The test server as the proxy and the database for `log`.
fn serve(server: &UpstreamServer, log: &Log) {
    server.set_body(ZIP_PATH, "application/zip", ZIP.to_vec());
    server.set_body(MOD_PATH, "text/plain; charset=utf-8", MOD.to_vec());
    server.set_body(LOOKUP, "text/plain; charset=utf-8", log.lookup(ID, SIZE));
    let tile = Tile {
        level: 0,
        index: 0,
        width: u32::try_from(SIZE).unwrap_or(0),
    };
    server.set_body(
        &format!("/{}", tile.path()),
        "application/octet-stream",
        log.tile(&tile),
    );
}

/// `sluis dev` against the test server, trusting the log's key. No delay: a
/// Go version's publish time comes with E6-S4 (#162), until then it is the
/// time sluis first saw it.
fn dev(server: &UpstreamServer, log: &Log, tag: &str) -> Dev {
    let xdg = XdgSandbox::new(tag);
    let policy = xdg.root.join("policy.toml");
    crate::harness::write(&policy, b"delay_days = 0\n");
    dev_with(
        server,
        xdg,
        &[
            "--sumdb-key",
            &log.vkey(),
            "--policy",
            &policy.to_string_lossy(),
        ],
    )
}

#[test]
fn the_module_list_comes_through_with_the_token_in_the_path() {
    let server = UpstreamServer::start();
    server.set_body(
        LIST,
        "text/plain; charset=utf-8",
        b"v1.0.0\nv1.1.0\n".to_vec(),
    );
    let dev = dev(&server, &log(), "e6-list");
    let list = go_get(dev.port, &tokened(LIST));
    assert_eq!(list.status, 200, "{}", body(&list));
    assert_eq!(body(&list), "v1.0.0\nv1.1.0\n");
    assert_eq!(server.requests(LIST), 1);
    let log = dev.log().join("\n");
    assert!(
        !log.contains(TEST_TOKEN),
        "the token reached the log:\n{log}"
    );
}

#[test]
fn without_the_token_nothing_is_served() {
    let server = UpstreamServer::start();
    server.set_body(LIST, "text/plain; charset=utf-8", b"v1.0.0\n".to_vec());
    let dev = dev(&server, &log(), "e6-notoken");
    for path in [format!("/go{LIST}"), format!("/go/not-the-token{LIST}")] {
        let refused = go_get(dev.port, &path);
        assert_eq!(refused.status, 401, "{path}: {}", body(&refused));
    }
    assert_eq!(server.total_requests(), 0);
}

#[test]
fn an_unknown_module_is_a_404_go_understands() {
    let server = UpstreamServer::start();
    let dev = dev(&server, &log(), "e6-404");
    let missing = go_get(dev.port, &tokened("/github.com/nobody/@v/list"));
    assert_eq!(missing.status, 404, "{}", body(&missing));
}

#[test]
fn a_zip_and_a_go_mod_come_through_once_their_hashes_match_the_database() {
    let server = UpstreamServer::start();
    let log = log();
    serve(&server, &log);
    let dev = dev(&server, &log, "e6-verified");
    let zip = go_get(dev.port, &tokened(ZIP_PATH));
    assert_eq!(zip.status, 200, "{}", body(&zip));
    assert_eq!(zip.body, ZIP);
    let gomod = go_get(dev.port, &tokened(MOD_PATH));
    assert_eq!(gomod.status, 200, "{}", body(&gomod));
    assert_eq!(gomod.body, MOD);
    // A second time, from the cache.
    let again = go_get(dev.port, &tokened(ZIP_PATH));
    assert_eq!(again.body, ZIP);
}

#[test]
fn the_checksum_database_is_served_through_sluis_for_go_to_check_itself() {
    let server = UpstreamServer::start();
    let log = log();
    serve(&server, &log);
    let dev = dev(&server, &log, "e6-sumdb");
    // Go asks first; without a 200 it would go to sum.golang.org itself.
    let supported = go_get(dev.port, &tokened("/sumdb/sum.golang.org/supported"));
    assert_eq!(supported.status, 200, "{}", body(&supported));
    let lookup = go_get(
        dev.port,
        &tokened("/sumdb/sum.golang.org/lookup/example.com/m@v1.0.0"),
    );
    assert_eq!(lookup.status, 200, "{}", body(&lookup));
    assert_eq!(
        lookup.body,
        log.lookup(ID, SIZE),
        "as the database signed it"
    );
    let tile = go_get(dev.port, &tokened("/sumdb/sum.golang.org/tile/8/0/000.p/6"));
    assert_eq!(tile.status, 200, "{}", body(&tile));
    assert_eq!(tile.body.len(), 6 * 32);
    assert_eq!(
        tile.header("content-type"),
        Some("application/octet-stream")
    );
    // Not another database.
    let other = go_get(dev.port, &tokened("/sumdb/sum.example.org/supported"));
    assert_eq!(other.status, 404);
}

#[test]
fn a_tampered_zip_is_refused_and_not_stored() {
    let server = UpstreamServer::start();
    let log = log();
    serve(&server, &log);
    let mut tampered = ZIP.to_vec();
    let middle = tampered.len() / 2;
    if let Some(byte) = tampered.get_mut(middle) {
        *byte ^= 1;
    }
    server.set_body(ZIP_PATH, "application/zip", tampered);
    let dev = dev(&server, &log, "e6-tampered");
    let zip = go_get(dev.port, &tokened(ZIP_PATH));
    assert_eq!(zip.status, 502, "{}", body(&zip));
    assert!(
        body(&zip).contains("doesn't match its published hash"),
        "{}",
        body(&zip)
    );
    // The go.mod is another document, and still fine.
    assert_eq!(go_get(dev.port, &tokened(MOD_PATH)).status, 200);
}

#[test]
fn a_forged_lookup_is_refused_and_its_module_is_not_served() {
    let server = UpstreamServer::start();
    let log = log();
    let forger = Log::signed_with(log.records.clone(), 9);
    serve(&server, &log);
    server.set_body(LOOKUP, "text/plain; charset=utf-8", forger.lookup(ID, SIZE));
    let dev = dev(&server, &log, "e6-forged");
    let lookup = go_get(
        dev.port,
        &tokened("/sumdb/sum.golang.org/lookup/example.com/m@v1.0.0"),
    );
    assert_eq!(lookup.status, 502, "{}", body(&lookup));
    assert!(body(&lookup).contains("isn't signed"), "{}", body(&lookup));
    let zip = go_get(dev.port, &tokened(ZIP_PATH));
    assert_ne!(zip.status, 200, "{}", body(&zip));
}

#[test]
fn a_record_the_database_does_not_hold_leaves_the_module_unverifiable() {
    let server = UpstreamServer::start();
    let log = log();
    serve(&server, &log);
    server.set_body(
        "/example.com/m/@v/v9.9.9.zip",
        "application/zip",
        ZIP.to_vec(),
    );
    let dev = dev(&server, &log, "e6-unknown-record");
    let zip = go_get(dev.port, &tokened("/example.com/m/@v/v9.9.9.zip"));
    assert_eq!(zip.status, 502, "{}", body(&zip));
    assert!(
        body(&zip).contains("no published hash") || body(&zip).contains("verif"),
        "{}",
        body(&zip)
    );
}
