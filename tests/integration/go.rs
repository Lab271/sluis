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
