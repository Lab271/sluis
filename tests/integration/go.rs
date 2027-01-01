//! Go modules through the three layers (E6-S1, #159; E6-S2, #160): the
//! proxy protocol's documents reach `sluis dev` as GOPROXY asks for them,
//! with the token in the path; a module's zip and `go.mod` are served only
//! once their `h1:` hashes match the checksum database's proven record; and
//! the database itself is served through sluis. The test server plays both
//! the proxy and a checksum database that signs with a key of its own
//! (`--sumdb-key`).

use crate::dev::{Spawned, TEST_TOKEN, XdgSandbox, ok, sluis_dev, spawn_dev};
use crate::harness::{Dev, body, dev_with};
use crate::sumdb_log::{Log, record};
use crate::upstream_server::UpstreamServer;
use sluis_core::hash::Sha256;
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::response::Response;
use sluis_core::registry::go::h1;
use sluis_core::registry::go::sumdb::Tile;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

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
pub(crate) fn go_get(port: u16, path: &str) -> Response {
    let client = Limits::standard();
    match fetch_plain("127.0.0.1", port, path, &[], &client) {
        Ok(r) => r,
        Err(e) => unreachable!("request failed: {e:?}"),
    }
}

/// `path` below `/go`: the proxy asks for no token (#496).
pub(crate) fn go_path(path: &str) -> String {
    format!("/go{path}")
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

/// `sluis dev` against the test server, trusting the log's key, with no
/// delay.
fn dev(server: &UpstreamServer, log: &Log, tag: &str) -> Dev {
    dev_delayed(server, log, tag, 0)
}

/// [`dev`] with a delay of `days`.
fn dev_delayed(server: &UpstreamServer, log: &Log, tag: &str, days: u32) -> Dev {
    let xdg = XdgSandbox::new(tag);
    let policy = xdg.root.join("policy.toml");
    crate::harness::write(&policy, format!("delay_days = {days}\n").as_bytes());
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
fn the_module_list_comes_through_with_no_token_in_the_path() {
    let server = UpstreamServer::start();
    server.set_body(
        LIST,
        "text/plain; charset=utf-8",
        b"v1.0.0\nv1.1.0\n".to_vec(),
    );
    let dev = dev(&server, &log(), "e6-list");
    let list = go_get(dev.port, &go_path(LIST));
    assert_eq!(list.status, 200, "{}", body(&list));
    assert_eq!(body(&list), "v1.0.0\nv1.1.0\n");
    assert_eq!(server.requests(LIST), 1);
}

#[test]
fn a_request_with_no_token_is_served_and_a_token_in_the_path_is_not_a_module() {
    let server = UpstreamServer::start();
    server.set_body(LIST, "text/plain; charset=utf-8", b"v1.0.0\n".to_vec());
    let dev = dev(&server, &log(), "e6-notoken");
    let served = go_get(dev.port, &format!("/go{LIST}"));
    assert_eq!(served.status, 200, "{}", body(&served));
    assert_eq!(body(&served), "v1.0.0\n");
    assert_eq!(server.requests(LIST), 1);

    // The token an earlier `sluis setup` put in Go's path is gone (#496):
    // the proxy gives it no special treatment, it is simply no module — and
    // it is kept out of every log.
    let stale = go_get(dev.port, &format!("/go/{TEST_TOKEN}{LIST}"));
    assert_eq!(stale.status, 404, "{}", body(&stale));
    assert!(
        !dev.log().join("\n").contains(TEST_TOKEN),
        "the token reached the log:\n{}",
        dev.log().join("\n")
    );
}

#[test]
fn an_unknown_module_is_a_404_go_understands() {
    let server = UpstreamServer::start();
    let dev = dev(&server, &log(), "e6-404");
    let missing = go_get(dev.port, &go_path("/github.com/nobody/@v/list"));
    assert_eq!(missing.status, 404, "{}", body(&missing));
}

#[test]
fn a_zip_and_a_go_mod_come_through_once_their_hashes_match_the_database() {
    let server = UpstreamServer::start();
    let log = log();
    serve(&server, &log);
    let dev = dev(&server, &log, "e6-verified");
    let zip = go_get(dev.port, &go_path(ZIP_PATH));
    assert_eq!(zip.status, 200, "{}", body(&zip));
    assert_eq!(zip.body, ZIP);
    let gomod = go_get(dev.port, &go_path(MOD_PATH));
    assert_eq!(gomod.status, 200, "{}", body(&gomod));
    assert_eq!(gomod.body, MOD);
    // A second time, from the cache.
    let again = go_get(dev.port, &go_path(ZIP_PATH));
    assert_eq!(again.body, ZIP);
}

#[test]
fn the_checksum_database_is_served_through_sluis_for_go_to_check_itself() {
    let server = UpstreamServer::start();
    let log = log();
    serve(&server, &log);
    let dev = dev(&server, &log, "e6-sumdb");
    // Go asks first; without a 200 it would go to sum.golang.org itself.
    let supported = go_get(dev.port, &go_path("/sumdb/sum.golang.org/supported"));
    assert_eq!(supported.status, 200, "{}", body(&supported));
    let lookup = go_get(
        dev.port,
        &go_path("/sumdb/sum.golang.org/lookup/example.com/m@v1.0.0"),
    );
    assert_eq!(lookup.status, 200, "{}", body(&lookup));
    assert_eq!(
        lookup.body,
        log.lookup(ID, SIZE),
        "as the database signed it"
    );
    let tile = go_get(dev.port, &go_path("/sumdb/sum.golang.org/tile/8/0/000.p/6"));
    assert_eq!(tile.status, 200, "{}", body(&tile));
    assert_eq!(tile.body.len(), 6 * 32);
    assert_eq!(
        tile.header("content-type"),
        Some("application/octet-stream")
    );
    // Not another database.
    let other = go_get(dev.port, &go_path("/sumdb/sum.example.org/supported"));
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
    let zip = go_get(dev.port, &go_path(ZIP_PATH));
    assert_eq!(zip.status, 502, "{}", body(&zip));
    assert!(
        body(&zip).contains("doesn't match its published hash"),
        "{}",
        body(&zip)
    );
    // The go.mod is another document, and still fine.
    assert_eq!(go_get(dev.port, &go_path(MOD_PATH)).status, 200);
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
        &go_path("/sumdb/sum.golang.org/lookup/example.com/m@v1.0.0"),
    );
    assert_eq!(lookup.status, 502, "{}", body(&lookup));
    assert!(body(&lookup).contains("isn't signed"), "{}", body(&lookup));
    let zip = go_get(dev.port, &go_path(ZIP_PATH));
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
    let zip = go_get(dev.port, &go_path("/example.com/m/@v/v9.9.9.zip"));
    assert_eq!(zip.status, 502, "{}", body(&zip));
    assert!(
        body(&zip).contains("no published hash") || body(&zip).contains("verif"),
        "{}",
        body(&zip)
    );
}

// == real go, against the real proxy and checksum database (E6-S3, #161)

/// The module every real-go test uses: small, no dependencies, and its
/// `go.sum` lines are well known.
const MODULE: &str = "github.com/pkg/errors";
const VERSION: &str = "v0.9.1";
const GO_SUM: &str = "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\ngithub.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n";

/// A sandbox for sluis and for `go`, with a project directory.
struct Golang {
    xdg: XdgSandbox,
    project: PathBuf,
}

impl Golang {
    fn new(tag: &str) -> Golang {
        let xdg = XdgSandbox::new(tag);
        let project = xdg.root.join("project");
        ok(fs::create_dir_all(&project));
        // No delay: a Go version's publish time comes with E6-S4 (#162).
        crate::harness::write(&xdg.root.join("policy.toml"), b"delay_days = 0\n");
        ok(fs::write(
            project.join("go.mod"),
            format!("module example.test/app\n\ngo 1.20\n\nrequire {MODULE} {VERSION}\n"),
        ));
        crate::harness::write(
            &project.join("main.go"),
            format!(
                "package main\n\nimport \"{MODULE}\"\n\nfunc main() {{ _ = errors.New(\"x\") }}\n"
            )
            .as_bytes(),
        );
        Golang { xdg, project }
    }

    /// `sluis dev` in this sandbox, against the real proxy and database.
    fn sluis(&self) -> Spawned {
        let policy = self.xdg.root.join("policy.toml");
        let mut command = sluis_dev(&["--policy", &policy.to_string_lossy()]);
        command.envs(self.xdg.env());
        spawn_dev(command)
    }

    /// `sluis setup` in this sandbox: go's env file, where go will look.
    fn setup(&self, port: u16) {
        let root = &self.xdg.root;
        // Setup edits every tool's config, and honours the variables that
        // move them: all of them inside the sandbox, never the developer's.
        let output = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(["setup", "--port", &port.to_string()])
            .envs(self.xdg.env())
            .env("CARGO_HOME", root.join("cargo-home"))
            .env("NPM_CONFIG_USERCONFIG", root.join("npmrc"))
            .env_remove("npm_config_userconfig")
            .env_remove("UV_CONFIG_FILE")
            .env_remove("PIP_CONFIG_FILE")
            .env_remove("GOENV")
            .output());
        assert!(output.status.success(), "setup failed: {output:?}");
    }

    /// `go <args>` in the project: its caches inside the sandbox, no
    /// toolchain downloads, and HTTPS to anywhere sent to a closed port, so
    /// anything that went around sluis (a module host, sum.golang.org)
    /// fails. GOPROXY comes from the env file `sluis setup` wrote.
    fn go(&self, args: &[&str]) -> Output {
        let root = &self.xdg.root;
        ok(Command::new("go")
            .args(args)
            .current_dir(&self.project)
            .envs(self.xdg.env())
            .env("GOMODCACHE", root.join("gomod"))
            .env("GOCACHE", root.join("gocache"))
            .env("GOPATH", root.join("gopath"))
            .env("GOFLAGS", "-modcacherw")
            .env("GOTOOLCHAIN", "local")
            .env("GOTELEMETRY", "off")
            .env("CGO_ENABLED", "0")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1")
            .env_remove("GOENV")
            .env_remove("GOPROXY")
            .env_remove("GOSUMDB")
            .env_remove("GONOSUMDB")
            .env_remove("GONOPROXY")
            .env_remove("GOPRIVATE")
            .output())
    }
}

fn drain(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock()
        .map(|mut l| std::mem::take(&mut *l))
        .unwrap_or_default()
}

fn assert_ok(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn download_with_sumdb_proxy() {
    let go = Golang::new("e6-real");
    let Spawned {
        running: _sluis,
        port,
        log,
    } = go.sluis();
    go.setup(port);

    let tidy = go.go(&["mod", "tidy"]);
    assert_ok("go mod tidy", &tidy);
    let build = go.go(&["build", "./..."]);
    assert_ok("go build", &build);

    // The module and the checksum database both came through sluis. Go
    // would have failed on a request of its own: HTTPS goes to a closed port.
    let lines = drain(&log);
    let seen = |needle: &str| lines.iter().any(|l| l.contains(needle));
    assert!(
        seen(&format!("/go/{MODULE}/@v/{VERSION}.zip")),
        "no zip through sluis:\n{}",
        lines.join("\n")
    );
    assert!(
        seen("/go/sumdb/sum.golang.org/supported"),
        "go did not ask sluis for the checksum database:\n{}",
        lines.join("\n")
    );
    assert!(
        seen(&format!(
            "/go/sumdb/sum.golang.org/lookup/{MODULE}@{VERSION}"
        )),
        "no lookup through sluis:\n{}",
        lines.join("\n")
    );
    assert!(
        seen("/go/sumdb/sum.golang.org/tile/8/"),
        "no tile through sluis:\n{}",
        lines.join("\n")
    );
    assert!(
        !lines.iter().any(|l| l.contains(TEST_TOKEN)),
        "the token reached sluis's log:\n{}",
        lines.join("\n")
    );

    // go.sum is the portable form: contents hashes, no token, no address.
    let sum = ok(fs::read_to_string(go.project.join("go.sum")));
    assert_eq!(sum, GO_SUM);
    assert!(
        !sum.contains(TEST_TOKEN) && !sum.contains("127.0.0.1"),
        "{sum}"
    );
}

#[test]
fn a_build_from_a_go_sum_fetches_and_verifies_through_sluis() {
    let go = Golang::new("e6-gosum");
    let Spawned {
        running: _sluis,
        port,
        log,
    } = go.sluis();
    go.setup(port);
    ok(fs::write(go.project.join("go.sum"), GO_SUM));

    assert_ok("go mod download", &go.go(&["mod", "download"]));
    let build = go.go(&["build", "./..."]);
    assert_ok("go build", &build);
    let lines = drain(&log);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(&format!("/go/{MODULE}/@v/{VERSION}.zip")) && l.contains("200")),
        "no zip through sluis:\n{}",
        lines.join("\n")
    );
    // go.sum was enough for go. That sluis served the zip at all means it
    // checked it against the database's proven record: layer 3 serves no
    // artifact without a published hash (its own lookup is not in the log,
    // which lists what package managers ask for).
    assert_eq!(ok(fs::read_to_string(go.project.join("go.sum"))), GO_SUM);
}

#[test]
fn a_module_with_capitals_in_its_path_comes_through_percent_encoded() {
    let go = Golang::new("e6-caps");
    let Spawned {
        running: _sluis,
        port,
        log,
    } = go.sluis();
    go.setup(port);
    ok(fs::write(
        go.project.join("go.mod"),
        "module example.test/app\n\ngo 1.20\n\nrequire github.com/BurntSushi/toml v1.4.0\n",
    ));
    ok(fs::write(
        go.project.join("main.go"),
        "package main\n\nimport _ \"github.com/BurntSushi/toml\"\n\nfunc main() {}\n",
    ));
    assert_ok("go mod tidy", &go.go(&["mod", "tidy"]));
    assert_ok("go build", &go.go(&["build", "./..."]));
    let lines = drain(&log);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("toml/@v/v1.4.0.zip") && l.contains("200")),
        "{}",
        lines.join("\n")
    );
}

// == the delay rule, from the index feed (E6-S4, #162, ADR-0016)

const M: &str = "example.com/m";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

/// A module `example.com/m` with `v1.0.0` (old: not in the feed) and `v1.1.0`
/// (first served an hour ago), both with the fixture's zip, and a feed of
/// 2,500 other versions so that reading it takes more than one page.
fn young_version(server: &UpstreamServer, tag: &str, delay_days: u32) -> Dev {
    let zip = h1::of_zip(ZIP).unwrap_or_else(|| unreachable!("fixture zip"));
    let gomod = h1::of_mod(MOD);
    let mut records: Vec<Vec<u8>> = (0..6)
        .map(|i| {
            record(
                &format!("example.com/other{i}"),
                "v0.1.0",
                &Sha256::of(b"z"),
                &Sha256::of(b"m"),
            )
        })
        .collect();
    if let Some(slot) = records.get_mut(3) {
        *slot = record(M, "v1.0.0", &zip, &gomod);
    }
    if let Some(slot) = records.get_mut(4) {
        *slot = record(M, "v1.1.0", &zip, &gomod);
    }
    let log = Log::new(records);
    for (version, id) in [("v1.0.0", 3), ("v1.1.0", 4)] {
        server.set_body(
            &format!("/lookup/{M}@{version}"),
            "text/plain; charset=utf-8",
            log.lookup(id, SIZE),
        );
        server.set_body(
            &format!("/{M}/@v/{version}.zip"),
            "application/zip",
            ZIP.to_vec(),
        );
        server.set_body(
            &format!("/{M}/@v/{version}.mod"),
            "text/plain; charset=utf-8",
            MOD.to_vec(),
        );
        let at = if version == "v1.1.0" {
            "2026-10-03T00:00:00Z"
        } else {
            "2020-01-01T00:00:00Z"
        };
        server.set_body(
            &format!("/{M}/@v/{version}.info"),
            "application/json",
            format!("{{\"Version\":\"{version}\",\"Time\":\"{at}\"}}").into_bytes(),
        );
    }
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
    server.set_body(
        &format!("/{M}/@v/list"),
        "text/plain; charset=utf-8",
        b"v1.0.0\nv1.1.0\n".to_vec(),
    );
    // `.info` Time is the commit time: it says v1.1.0 is old. The feed knows
    // better.
    server.set_body(
        &format!("/{M}/@latest"),
        "application/json",
        b"{\"Version\":\"v1.1.0\",\"Time\":\"2020-01-01T00:00:00Z\"}".to_vec(),
    );
    let mut feed: Vec<(String, String, i64)> = (0..2500)
        .map(|i| {
            (
                format!("example.com/filler{i}"),
                "v1.0.0".to_string(),
                now().saturating_sub(2 * 86_400).saturating_add(i),
            )
        })
        .collect();
    feed.push((
        M.to_string(),
        "v1.1.0".to_string(),
        now().saturating_sub(3600),
    ));
    server.set_index(feed);
    dev_delayed(server, &log, tag, delay_days)
}

/// The module's `list` once sluis has read the feed (the first request starts
/// it, and until it has caught up nothing is known and everything is held).
fn list_when_known(port: u16, wanted: &str) -> String {
    let mut last = String::new();
    for _ in 0..50 {
        let list = go_get(port, &go_path(&format!("/{M}/@v/list")));
        last = body(&list);
        if last == wanted {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    last
}

#[test]
fn a_version_published_an_hour_ago_is_left_out_and_latest_is_the_one_before() {
    let server = UpstreamServer::start();
    let dev = young_version(&server, "e6-delay", 3);
    // The feed says an hour ago, though `.info` says 2020: the list leaves it out.
    assert_eq!(list_when_known(dev.port, "v1.0.0\n"), "v1.0.0\n");
    let latest = go_get(dev.port, &go_path(&format!("/{M}/@latest")));
    assert_eq!(latest.status, 200, "{}", body(&latest));
    assert!(body(&latest).contains("\"v1.0.0\""), "{}", body(&latest));
    // Asked for directly, the held version is refused, in every form.
    for document in ["info", "mod", "zip"] {
        let held = go_get(dev.port, &go_path(&format!("/{M}/@v/v1.1.0.{document}")));
        assert_eq!(held.status, 403, "{document}: {}", body(&held));
        assert!(body(&held).contains("delay"), "{document}: {}", body(&held));
    }
    // The old one is served.
    let zip = go_get(dev.port, &go_path(&format!("/{M}/@v/v1.0.0.zip")));
    assert_eq!(zip.status, 200, "{}", body(&zip));
    assert_eq!(
        go_get(dev.port, &go_path(&format!("/{M}/@v/v1.0.0.info"))).status,
        200
    );
    // The feed was read in pages.
    assert!(server.requests_matching("/index?") >= 2);
}

#[test]
fn without_a_delay_the_feed_is_not_read_and_every_version_is_listed() {
    let server = UpstreamServer::start();
    let dev = young_version(&server, "e6-nodelay", 0);
    let list = go_get(dev.port, &go_path(&format!("/{M}/@v/list")));
    assert_eq!(body(&list), "v1.0.0\nv1.1.0\n");
    let latest = go_get(dev.port, &go_path(&format!("/{M}/@latest")));
    assert!(body(&latest).contains("\"v1.1.0\""), "{}", body(&latest));
    assert_eq!(server.requests_matching("/index?"), 0);
}

#[test]
fn listing_a_module_with_hundreds_of_versions_is_one_fast_request() {
    let server = UpstreamServer::start();
    let dev = young_version(&server, "e6-latency", 3);
    let versions: String = (0..600).map(|i| format!("v0.{i}.0\n")).collect();
    server.set_body(
        &format!("/{M}/@v/list"),
        "text/plain; charset=utf-8",
        versions.clone().into_bytes(),
    );
    assert_eq!(list_when_known(dev.port, &versions), versions);
    let started = std::time::Instant::now();
    let list = go_get(dev.port, &go_path(&format!("/{M}/@v/list")));
    assert_eq!(body(&list), versions);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

// == advisories, exclusions and internal modules (E6-S5, #163)

/// A log holding one record, for `module` at `version`, with the fixture's
/// hashes, at position `ID` among fillers.
pub(crate) fn module_log(module: &str, version: &str) -> Log {
    let zip = h1::of_zip(ZIP).unwrap_or_else(|| unreachable!("fixture zip"));
    let mut records: Vec<Vec<u8>> = (0..SIZE)
        .map(|i| {
            record(
                &format!("example.com/other{i}"),
                "v0.1.0",
                &Sha256::of(b"z"),
                &Sha256::of(b"m"),
            )
        })
        .collect();
    if let Some(slot) = records.get_mut(ID) {
        *slot = record(module, version, &zip, &h1::of_mod(MOD));
    }
    Log::new(records)
}

/// `module` at `version` on the test server: its zip, `go.mod` and `.info`,
/// and its record and tile in the database `log`.
pub(crate) fn serve_module(server: &UpstreamServer, log: &Log, module: &str, version: &str) {
    let escaped = sluis_core::registry::go::escape(module);
    server.set_body(
        &format!("/{escaped}/@v/{version}.zip"),
        "application/zip",
        ZIP.to_vec(),
    );
    server.set_body(
        &format!("/{escaped}/@v/{version}.mod"),
        "text/plain; charset=utf-8",
        MOD.to_vec(),
    );
    server.set_body(
        &format!("/{escaped}/@v/{version}.info"),
        "application/json",
        format!("{{\"Version\":\"{version}\",\"Time\":\"2020-01-01T00:00:00Z\"}}").into_bytes(),
    );
    server.set_body(
        &format!("/lookup/{escaped}@{version}"),
        "text/plain; charset=utf-8",
        log.lookup(ID, SIZE),
    );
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

#[test]
fn a_malware_advisory_refuses_a_module_version_at_fetch_time() {
    let server = UpstreamServer::start();
    let log = module_log("example.com/evil", "v0.1.0");
    serve_module(&server, &log, "example.com/evil", "v0.1.0");
    let dev = dev(&server, &log, "e6-malware");
    let zip = go_get(dev.port, &go_path("/example.com/evil/@v/v0.1.0.zip"));
    assert_eq!(zip.status, 403, "{}", body(&zip));
    assert!(
        body(&zip).contains("OSV advisory MAL-2026-0201 (malware)"),
        "{}",
        body(&zip)
    );
    // Another version of it, outside the advisory's versions, is not.
    let log = module_log("example.com/evil", "v0.2.0");
    serve_module(&server, &log, "example.com/evil", "v0.2.0");
    assert_ne!(
        go_get(dev.port, &go_path("/example.com/evil/@v/v0.1.0.zip")).status,
        200
    );
}

#[test]
fn a_new_go_advisory_recalls_a_cached_module_version() {
    use crate::record::{Stack, record_of, sluis, text};
    let log = module_log(M, "v1.0.0");
    let policy_dir = std::env::temp_dir().join(crate::dev::unique("e6-recall-policy"));
    ok(fs::create_dir_all(&policy_dir));
    let policy = policy_dir.join("policy.toml");
    ok(fs::write(&policy, "delay_days = 0\n"));
    let stack = Stack::start_with(
        "e6-recall",
        &[
            "--sumdb-key".to_string(),
            log.vkey(),
            "--policy".to_string(),
            policy.to_string_lossy().into_owned(),
        ],
    );
    serve_module(&stack.upstream, &log, M, "v1.0.0");
    let proxy = stack.proxy(0);
    let purl = format!("pkg:golang/{M}@v1.0.0?file_name=v1.0.0.zip");
    assert_eq!(
        go_get(proxy.port, &go_path(&format!("/{M}/@v/v1.0.0.zip"))).status,
        200
    );
    assert_eq!(
        record_of(&stack.xdg, &purl).state,
        sluis_core::record::State::Released
    );

    stack
        .xdg
        .install_go_advisories(include_bytes!("../fixtures/osv/Go/m-malware.zip"));
    let out = sluis(&stack.xdg, &["server", "rescan"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains(&format!("event=recalled purl=\"{purl}\"")),
        "{}",
        text(&out)
    );
    assert_eq!(
        record_of(&stack.xdg, &purl).state,
        sluis_core::record::State::Recalled
    );
    let again = go_get(
        stack.proxy(1).port,
        &go_path(&format!("/{M}/@v/v1.0.0.zip")),
    );
    assert_eq!(again.status, 403, "{}", body(&again));
    fs::remove_dir_all(&policy_dir).ok();
}

#[test]
fn an_exclusion_range_reads_go_versions() {
    let server = UpstreamServer::start();
    let log = module_log(M, "v1.0.0");
    serve_module(&server, &log, M, "v1.0.0");
    let xdg = XdgSandbox::new("e6-exclude");
    let policy = xdg.root.join("policy.toml");
    crate::harness::write(
        &policy,
        b"delay_days = 0\n\n[[exclude]]\nregistry = \"go\"\nname = \"example.com/m\"\nversions = \">=v1.0.0 <v1.2.0\"\nreason = \"broken release\"\ndate = 2026-10-01\n",
    );
    let dev = dev_with(
        &server,
        xdg,
        &[
            "--sumdb-key",
            &log.vkey(),
            "--policy",
            &policy.to_string_lossy(),
        ],
    );
    let zip = go_get(dev.port, &go_path(&format!("/{M}/@v/v1.0.0.zip")));
    assert_eq!(zip.status, 403, "{}", body(&zip));
    assert!(body(&zip).contains("broken release"), "{}", body(&zip));
}

#[test]
fn an_internal_module_path_never_reaches_the_public_proxy_or_database() {
    let public = UpstreamServer::start();
    let internal = UpstreamServer::start();
    // The public proxy has the name too: that is the confusion.
    let log = module_log("corp.example/tools", "v1.0.0");
    serve_module(&public, &log, "corp.example/tools", "v1.0.0");
    public.set_body(
        "/corp.example/tools/@v/list",
        "text/plain; charset=utf-8",
        b"v1.0.0\n".to_vec(),
    );
    serve_module(&internal, &log, "corp.example/tools", "v1.0.0");
    internal.set_body(
        "/corp.example/tools/@v/list",
        "text/plain; charset=utf-8",
        b"v1.0.0\n".to_vec(),
    );
    let xdg = XdgSandbox::new("e6-internal");
    let policy = xdg.root.join("policy.toml");
    crate::harness::write(
        &policy,
        format!(
            "delay_days = 0\n\n[[internal]]\nregistry = \"go\"\nnamespace = \"corp.example/\"\norigin = \"{}\"\n",
            internal.origin()
        )
        .as_bytes(),
    );
    let dev = dev_with(
        &public,
        xdg,
        &[
            "--sumdb-key",
            &log.vkey(),
            "--policy",
            &policy.to_string_lossy(),
        ],
    );
    // The documents come from the internal registry.
    let list = go_get(dev.port, &go_path("/corp.example/tools/@v/list"));
    assert_eq!(body(&list), "v1.0.0\n");
    assert!(internal.requests("/corp.example/tools/@v/list") >= 1);
    assert_eq!(
        go_get(dev.port, &go_path("/corp.example/tools/@v/v1.0.0.info")).status,
        200
    );
    // A name the internal registry lacks is missing, not found publicly.
    assert_eq!(
        go_get(dev.port, &go_path("/corp.example/other/@v/list")).status,
        404
    );
    // The public checksum database is not asked about it either.
    let lookup = go_get(
        dev.port,
        &go_path("/sumdb/sum.golang.org/lookup/corp.example/tools@v1.0.0"),
    );
    assert_eq!(lookup.status, 404, "{}", body(&lookup));
    assert_eq!(
        public.total_requests(),
        0,
        "a namespaced module reached the public proxy or database"
    );
    // Its zip has no published hash; it is held to the hash of its first
    // fetch (ADR-0017), and still never asks the public side.
    let zip = go_get(dev.port, &go_path("/corp.example/tools/@v/v1.0.0.zip"));
    assert_eq!(zip.status, 200, "{}", body(&zip));
    assert_eq!(public.total_requests(), 0);
}

// == prefetch and offline (E6-S7, #165)

#[test]
fn a_prefetched_go_build_works_offline_from_an_empty_module_cache() {
    use crate::harness::succeeded;
    let go = Golang::new("e6-offline");
    let log = module_log(M, "v1.0.0");
    let server = UpstreamServer::start();
    serve_module(&server, &log, M, "v1.0.0");
    let policy = go.xdg.root.join("policy.toml");
    let sluis_args = |log: &Log| {
        vec![
            "--sumdb-key".to_string(),
            log.vkey(),
            "--policy".to_string(),
            policy.to_string_lossy().into_owned(),
        ]
    };
    let args = sluis_args(&log);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let dev = dev_with(&server, go.xdg.clone(), &refs);

    example_project(&go);

    // Online: prefetch what go.sum pins.
    let prefetch = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["prefetch", "--port", &dev.port.to_string()])
        .arg(&go.project)
        .envs(dev.xdg.env())
        .output());
    succeeded("sluis prefetch", &prefetch);
    assert!(
        String::from_utf8_lossy(&prefetch.stdout).contains("1 of 1 locked artifacts cached"),
        "{}",
        String::from_utf8_lossy(&prefetch.stdout)
    );

    // Offline: the proxy and database are gone, a fresh test server stands
    // where they were to catch any connection, and go starts with an empty
    // module cache.
    let xdg = dev.stop();
    drop(server);
    let upstream = UpstreamServer::start();
    let offline = dev_with(&upstream, xdg, &[&refs[..], &["--offline"]].concat());
    go.setup(offline.port);
    assert!(
        !go.xdg.root.join("gomod").exists(),
        "the module cache starts empty"
    );
    let build = go.go(&["build", "./..."]);
    assert_ok("go build (offline)", &build);
    assert_eq!(
        upstream.total_requests(),
        0,
        "offline, layer 1 made no connection"
    );
    let lines = offline.log();
    assert!(
        lines.iter().any(|l| l.contains("/v1.0.0.zip")
            && l.contains("source=cache")
            && l.contains("mode=offline")),
        "the zip should be served from the cache:\n{}",
        lines.join("\n")
    );
}

/// The project that builds against `example.com/m` v1.0.0, with the `go.sum`
/// a resolve through sluis would have written.
fn example_project(go: &Golang) {
    ok(fs::write(
        go.project.join("go.mod"),
        format!("module example.test/app\n\ngo 1.20\n\nrequire {M} v1.0.0\n"),
    ));
    ok(fs::write(
        go.project.join("main.go"),
        format!("package main\n\nimport \"{M}\"\n\nfunc main() {{ _ = m.Hello() }}\n"),
    ));
    ok(fs::write(
        go.project.join("go.sum"),
        "example.com/m v1.0.0 h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=\nexample.com/m v1.0.0/go.mod h1:1PQX3PQCTSLmC0Te0lhrf6lEdhjhPdh+cAdXyv/CpD0=\n",
    ));
}

// == the exit drill (E6-S8, #166; spec 002, Req 8)

#[test]
fn the_exit_drill_builds_with_the_proxy_cut() {
    use crate::record::Stack;
    let go = Golang::new("e6-drill-client");
    let log = module_log(M, "v1.0.0");
    let dir = std::env::temp_dir().join(crate::dev::unique("e6-drill-policy"));
    ok(fs::create_dir_all(&dir));
    let policy = dir.join("sluis-policy.toml");
    ok(fs::write(&policy, "delay_days = 0\n"));
    let stack = Stack::start_with(
        "e6-drill",
        &[
            "--sumdb-key".to_string(),
            log.vkey(),
            "--policy".to_string(),
            policy.to_string_lossy().into_owned(),
        ],
    );
    serve_module(&stack.upstream, &log, M, "v1.0.0");
    example_project(&go);

    // Used once, through a proxy: the server keeps what it served.
    let first = stack.proxy(0);
    go.setup(first.port);
    assert_ok("go build", &go.go(&["build", "./..."]));

    // The security team cuts the Go registry.
    ok(fs::write(
        &policy,
        "delay_days = 0\n\n[[cut]]\nregistry = \"go\"\nreason = \"exit drill\"\n",
    ));
    let asked = stack.upstream.total_requests();

    // A fresh proxy and an empty module cache: everything already used still
    // builds, from the server alone.
    let second = stack.proxy(1);
    go.setup(second.port);
    ok(fs::remove_dir_all(go.xdg.root.join("gomod")));
    ok(fs::remove_dir_all(go.xdg.root.join("gocache")));
    assert_ok("go build (Go cut)", &go.go(&["build", "./..."]));

    // What isn't kept is refused, naming the kill switch.
    let new = go_get(second.port, &go_path("/example.com/other/@v/list"));
    assert_eq!(new.status, 502, "{}", body(&new));
    assert!(
        body(&new).contains("cut off by the kill switch (exit drill)"),
        "{}",
        body(&new)
    );
    assert_eq!(
        stack.upstream.total_requests(),
        asked,
        "a cut registry was asked"
    );
    fs::remove_dir_all(&dir).ok();
}

// == internal modules: held to the hash of their first fetch (ADR-0017, #173)

/// A policy making `corp.example/` internal to `internal`, with no delay.
fn internal_policy(dir: &std::path::Path, internal: &UpstreamServer) -> PathBuf {
    let policy = dir.join("sluis-policy.toml");
    ok(fs::write(
        &policy,
        format!(
            "delay_days = 0\n\n[[internal]]\nregistry = \"go\"\nnamespace = \"corp.example/\"\norigin = \"{}\"\n",
            internal.origin()
        ),
    ));
    policy
}

fn serve_internal(internal: &UpstreamServer, zip: &[u8]) {
    internal.set_body(
        "/corp.example/tools/@v/v1.0.0.zip",
        "application/zip",
        zip.to_vec(),
    );
    internal.set_body(
        "/corp.example/tools/@v/v1.0.0.mod",
        "text/plain; charset=utf-8",
        MOD.to_vec(),
    );
    internal.set_body(
        "/corp.example/tools/@v/v1.0.0.info",
        "application/json",
        b"{\"Version\":\"v1.0.0\",\"Time\":\"2020-01-01T00:00:00Z\"}".to_vec(),
    );
}

#[test]
fn an_internal_go_module_is_served_and_then_held_to_the_hash_of_its_first_fetch() {
    use crate::record::{Stack, record_of};
    let internal = UpstreamServer::start();
    serve_internal(&internal, ZIP);
    let dir = std::env::temp_dir().join(crate::dev::unique("e6-internal-tofu"));
    ok(fs::create_dir_all(&dir));
    let policy = internal_policy(&dir, &internal);
    let stack = Stack::start_with(
        "e6-internal-tofu",
        &[
            "--policy".to_string(),
            policy.to_string_lossy().into_owned(),
        ],
    );

    // First fetch: no database has a hash for it, so the hash of what the
    // internal registry served is the one its record keeps.
    let first = stack.proxy(0);
    for document in ["zip", "mod"] {
        let r = go_get(
            first.port,
            &go_path(&format!("/corp.example/tools/@v/v1.0.0.{document}")),
        );
        assert_eq!(r.status, 200, "{document}: {}", body(&r));
    }
    assert_eq!(
        go_get(first.port, &go_path("/corp.example/tools/@v/v1.0.0.zip")).body,
        ZIP
    );
    let purl = "pkg:golang/corp.example/tools@v1.0.0?file_name=v1.0.0.zip";
    let record = record_of(&stack.xdg, purl);
    assert_eq!(record.state, sluis_core::record::State::Released);
    assert_eq!(
        record.native.describe(),
        "h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag="
    );
    assert_eq!(
        stack.upstream.total_requests(),
        0,
        "the public side was never asked about an internal module"
    );

    // The internal registry now serves other bytes for the same version, and
    // the server's copy is gone: a fresh proxy asks, and the gate holds the
    // fetch to the first hash.
    let mut changed = ZIP.to_vec();
    let middle = changed.len() / 2;
    if let Some(byte) = changed.get_mut(middle) {
        *byte ^= 1;
    }
    serve_internal(&internal, &changed);
    let mirror = stack.xdg.root.join("xdg-data/sluis/mirror/go");
    for entry in ok(fs::read_dir(&mirror)).flatten() {
        ok(fs::remove_file(entry.path()));
    }
    let second = stack.proxy(1);
    let refused = go_get(second.port, &go_path("/corp.example/tools/@v/v1.0.0.zip"));
    assert_eq!(refused.status, 502, "{}", body(&refused));
    assert!(
        body(&refused).contains("doesn't match its published hash"),
        "{}",
        body(&refused)
    );
    assert_eq!(
        record_of(&stack.xdg, purl).state,
        sluis_core::record::State::Quarantined
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_go_sum_that_disagrees_with_an_internal_modules_bytes_fails_prefetch() {
    use crate::harness::succeeded;
    let internal = UpstreamServer::start();
    serve_internal(&internal, ZIP);
    let public = UpstreamServer::start();
    let xdg = XdgSandbox::new("e6-internal-prefetch");
    let policy = internal_policy(&xdg.root, &internal);
    let dev = dev_with(&public, xdg, &["--policy", &policy.to_string_lossy()]);
    let project = dev.xdg.root.join("project");
    ok(fs::create_dir_all(&project));
    let prefetch = |zip: &str| {
        ok(fs::write(
            project.join("go.sum"),
            format!(
                "corp.example/tools v1.0.0 {zip}\ncorp.example/tools v1.0.0/go.mod h1:1PQX3PQCTSLmC0Te0lhrf6lEdhjhPdh+cAdXyv/CpD0=\n"
            ),
        ));
        ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(["prefetch", "--port", &dev.port.to_string()])
            .arg(&project)
            .envs(dev.xdg.env())
            .output())
    };
    // go.sum has what the registry serves: cached, verified.
    let good = prefetch("h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=");
    succeeded("sluis prefetch", &good);
    // go.sum has something else: the project was resolved against other
    // bytes than the ones the internal registry serves now.
    let bad = prefetch("h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert_eq!(bad.status.code(), Some(1), "{bad:?}");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("doesn't match go.sum"),
        "{}",
        String::from_utf8_lossy(&bad.stderr)
    );
    assert_eq!(public.total_requests(), 0);
}
