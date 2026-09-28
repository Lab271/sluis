//! `sluis dev` against the local test server (E2-S4): what happens when the
//! upstream fails, stalls or cuts a body short. Loopback only.

use crate::dev::{Running, XdgSandbox, auth, free_port, ok, wait_until_listening};
use crate::upstream_server::{
    CARGO_CRATE, CARGO_INDEX, NPM_PACKUMENT, NPM_TARBALL, Scenario, UpstreamServer, fixture,
};
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::response::Response;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A running `sluis dev`, pointed at a test server, with its log.
pub(crate) struct Dev {
    _running: Running,
    pub(crate) port: u16,
    pub(crate) xdg: XdgSandbox,
    log: Arc<Mutex<Vec<String>>>,
}

impl Dev {
    /// Every line logged since the last call.
    pub(crate) fn log(&self) -> Vec<String> {
        // sluis prints before the response is written, but the reader thread
        // may be a scheduling tick behind.
        std::thread::sleep(Duration::from_millis(200));
        self.log
            .lock()
            .map(|mut l| std::mem::take(&mut *l))
            .unwrap_or_default()
    }

    /// Stop `sluis dev` and keep its directories, so it can be started again
    /// on the same store and state.
    pub(crate) fn stop(self) -> XdgSandbox {
        let Dev { _running, xdg, .. } = self;
        drop(_running);
        xdg
    }
}

/// `sluis dev` with cargo and npm both pointed at `server`, using `xdg` for
/// its directories (so a test can prepare the store first).
pub(crate) fn dev_against(server: &UpstreamServer, xdg: XdgSandbox) -> Dev {
    dev_with(server, xdg, &[])
}

/// [`dev_against`] with extra `sluis dev` arguments, such as `--offline`.
pub(crate) fn dev_with(server: &UpstreamServer, xdg: XdgSandbox, extra: &[&str]) -> Dev {
    let port = free_port();
    let mut child = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args([
            "dev",
            "--port",
            &port.to_string(),
            "--upstream",
            &format!("cargo={}", server.origin()),
            "--upstream",
            &format!("npm={}", server.origin()),
        ])
        .args(extra)
        .envs(xdg.env())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn());
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    if let Some(stdout) = child.stdout.take() {
        let recorder = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(mut lines) = recorder.lock() {
                    lines.push(line);
                }
            }
        });
    }
    let running = Running(child);
    wait_until_listening(port);
    Dev {
        _running: running,
        port,
        xdg,
        log,
    }
}

/// A client like a package manager: it waits longer than layer 3 does
/// (cargo's `http.timeout` is 30s, npm's `fetch-timeout` 5 minutes).
pub(crate) fn get(port: u16, path: &str) -> Response {
    let client = Limits::standard().in_front().in_front().in_front();
    ok(fetch_plain("127.0.0.1", port, path, &auth(), &client))
}

pub(crate) fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

#[test]
fn the_test_server_answers_each_scenario() {
    let server = UpstreamServer::start();
    let port = server.port();
    let direct = |path: &str| fetch_plain("127.0.0.1", port, path, &[], &Limits::standard());

    assert_eq!(ok(direct(NPM_TARBALL)).body, fixture(NPM_TARBALL));

    server.set(NPM_TARBALL, Scenario::Tampered);
    let tampered = ok(direct(NPM_TARBALL)).body;
    assert_eq!(tampered.len(), fixture(NPM_TARBALL).len());
    assert_ne!(tampered, fixture(NPM_TARBALL));

    server.set(CARGO_INDEX, Scenario::Status(404));
    assert_eq!(ok(direct(CARGO_INDEX)).status, 404);
    assert_eq!(ok(direct("/no/such/fixture")).status, 404);

    server.set(CARGO_CRATE, Scenario::Truncated);
    assert!(
        direct(CARGO_CRATE).is_err(),
        "a truncated body is an error, never a short success"
    );

    server.set(NPM_PACKUMENT, Scenario::Stall);
    let quick = Limits {
        io_timeout: Duration::from_millis(300),
        total_timeout: Duration::from_secs(2),
        ..Limits::standard()
    };
    assert!(fetch_plain("127.0.0.1", port, NPM_PACKUMENT, &[], &quick).is_err());
}

#[test]
fn genuine_metadata_and_artifacts_come_through_sluis_dev() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("adversarial"));
    let port = dev.port;
    for (downstream, fixture_path) in [
        ("/cargo/index/cf/g-/cfg-if", CARGO_INDEX),
        ("/cargo/dl/cfg-if/1.0.0/download", CARGO_CRATE),
        ("/npm/ms", NPM_PACKUMENT),
        ("/npm/ms/-/ms-2.1.3.tgz", NPM_TARBALL),
    ] {
        let r = get(port, downstream);
        assert_eq!(r.status, 200, "{downstream}");
        assert_eq!(
            r.body,
            fixture(fixture_path),
            "{downstream} must arrive byte for byte"
        );
    }
}

#[test]
fn an_upstream_502_fails_fast_with_an_explaining_refusal() {
    let server = UpstreamServer::start();
    server.set(CARGO_INDEX, Scenario::Status(502));
    server.set(NPM_PACKUMENT, Scenario::Status(502));
    let dev = dev_against(&server, XdgSandbox::new("adversarial"));
    let port = dev.port;

    let started = Instant::now();
    let cargo = get(port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(cargo.status, 502);
    assert!(
        body(&cargo).contains(&format!(
            "the cargo registry at {} answered 502 Bad Gateway",
            server.origin()
        )),
        "cargo sees: {}",
        body(&cargo)
    );
    let npm = get(port, "/npm/ms");
    assert_eq!(npm.status, 502);
    assert!(
        body(&npm).starts_with("{\"error\":\""),
        "npm gets a JSON error: {}",
        body(&npm)
    );
    assert!(body(&npm).contains("the npm registry at"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn a_stalled_upstream_fails_within_the_timeouts_with_an_explaining_refusal() {
    let server = UpstreamServer::start();
    server.set(NPM_PACKUMENT, Scenario::Stall);
    let dev = dev_against(&server, XdgSandbox::new("adversarial"));
    let port = dev.port;

    let started = Instant::now();
    let r = get(port, "/npm/ms");
    let took = started.elapsed();
    assert_eq!(r.status, 502);
    assert!(
        body(&r).contains("the npm registry at") && body(&r).contains("didn't answer in time"),
        "the refusal names the stalled registry, not an inner layer: {}",
        body(&r)
    );
    assert!(took < Limits::standard().total_timeout, "took {took:?}");
}

#[test]
fn a_truncated_body_is_refused_not_passed_on() {
    let server = UpstreamServer::start();
    server.set(CARGO_CRATE, Scenario::Truncated);
    let dev = dev_against(&server, XdgSandbox::new("adversarial"));
    let port = dev.port;

    let r = get(port, "/cargo/dl/cfg-if/1.0.0/download");
    assert_eq!(r.status, 502);
    assert!(
        body(&r).contains("the cargo registry at"),
        "cargo sees: {}",
        body(&r)
    );
}
