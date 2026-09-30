//! The three append-only logs and the audit-log upload (E3-S8, #55): what the
//! layers write, what the downstream sends up, and what never appears.

use crate::adversarial::get;
use crate::dev::{TEST_TOKEN, XdgSandbox, ok, spawn_proxy, spawn_server_at};
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, decisions, field, sluis};
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_CRATE, NPM_TARBALL, Scenario, UpstreamServer, fixture};
use sluis_core::control::original_line;
use sluis_core::hash::Sha256;
use sluis_core::json::{self, Value};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    ok(listener.local_addr()).port()
}

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn parsed(path: &Path) -> Vec<Value> {
    lines(path)
        .iter()
        .map(|l| ok(json::parse(l.as_bytes())))
        .collect()
}

fn state_log(xdg: &XdgSandbox, name: &str) -> PathBuf {
    xdg.root.join("xdg-state/sluis/log").join(name)
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The extra arguments that make a proxy upload to `control` every 100 ms.
fn uploading_to(control: u16) -> Vec<String> {
    vec![
        "--control".to_string(),
        format!("http://127.0.0.1:{control}"),
        "--upload-interval-ms".to_string(),
        "100".to_string(),
    ]
}

#[test]
fn upload_after_outage() {
    let upstream = UpstreamServer::start();
    let server_xdg = XdgSandbox::new("outage-server");
    let (listen, control) = (free_port(), free_port());
    let server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
    let proxy_xdg = XdgSandbox::new("outage-proxy");
    let proxy = spawn_proxy(&proxy_xdg, listen, &uploading_to(control));
    let served = state_log(&proxy_xdg, "served.jsonl");
    let received = state_log(&server_xdg, "received/served.jsonl");

    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200);
    }
    wait_until("the first entries to arrive", || {
        lines(&received).len() == 2
    });

    // The server goes away. The proxy still serves from its cache, and every
    // artifact it serves is logged.
    drop(server);
    for _ in 0..3 {
        for path in [CRATE, TARBALL] {
            assert_eq!(get(proxy.port, path).status, 200, "{path} from the cache");
        }
    }
    wait_until("the local log to have everything", || {
        lines(&served).len() == 8
    });
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        lines(&received).len(),
        2,
        "nothing arrives while the server is away"
    );

    // It comes back where it was: everything arrives, in order, once.
    let _server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
    let started = Instant::now();
    while lines(&received).len() < 8 {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the upload did not catch up: {} of 8 arrived; proxy log: {:?}; server log: {:?}",
            lines(&received).len(),
            proxy.log.lock().map(|l| l.clone()).unwrap_or_default(),
            _server.log.lock().map(|l| l.clone()).unwrap_or_default(),
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(500));
    let arrived: Vec<String> = lines(&received).iter().map(|l| original_line(l)).collect();
    assert_eq!(arrived, lines(&served));
    assert_eq!(arrived.len(), 8);
}

#[test]
fn every_fetch_and_every_state_change_is_logged() {
    let stack = Stack::start("logs-content");
    let proxy = stack.proxy(0);
    for path in [CRATE, TARBALL, "/cargo/index/cf/g-/cfg-if", "/npm/ms"] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    // Once from the cache and once refused after a recall.
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "test"],
    );
    assert!(out.status.success());
    let other = stack.proxy(1);
    assert_eq!(get(other.port, CRATE).status, 403);
    std::thread::sleep(Duration::from_millis(1200));

    // upstream.jsonl: one line per request the registry saw.
    let upstream_lines = parsed(&state_log(&stack.xdg, "upstream.jsonl"));
    assert_eq!(
        upstream_lines.len(),
        stack.upstream.total_requests(),
        "{upstream_lines:?}"
    );
    let crate_fetch = upstream_lines
        .iter()
        .find(|l| field(l, "url").ends_with("/crates/cfg-if/cfg-if-1.0.0.crate"))
        .unwrap_or_else(|| unreachable!("no crate fetch in {upstream_lines:?}"));
    assert_eq!(
        field(crate_fetch, "sha256"),
        Sha256::of(fixture(CARGO_CRATE)).hex()
    );
    assert_eq!(crate_fetch.get("status"), Some(&Value::Number(200.0)));
    assert!(matches!(
        crate_fetch.get("duration-ms"),
        Some(Value::Number(_))
    ));
    assert!(
        matches!(crate_fetch.get("bytes"), Some(Value::Number(n)) if *n as usize == fixture(CARGO_CRATE).len())
    );
    for line in &upstream_lines {
        assert_eq!(line.get("schema"), Some(&Value::Number(1.0)));
        assert!(field(line, "ts").ends_with('Z'));
    }

    // served.jsonl (the proxy that served): who, what, where from.
    let served = parsed(&state_log(proxy.xdg(), "served.jsonl"));
    let artifacts: Vec<(String, String, String)> = served
        .iter()
        .map(|l| {
            (
                field(l, "purl"),
                field(l, "sluis-sha256"),
                field(l, "cache"),
            )
        })
        .collect();
    assert_eq!(
        artifacts,
        [
            (
                CRATE_PURL.to_string(),
                Sha256::of(fixture(CARGO_CRATE)).hex().to_string(),
                "miss".to_string()
            ),
            (
                TARBALL_PURL.to_string(),
                Sha256::of(fixture(NPM_TARBALL)).hex().to_string(),
                "miss".to_string()
            ),
            (
                CRATE_PURL.to_string(),
                Sha256::of(fixture(CARGO_CRATE)).hex().to_string(),
                "hit".to_string()
            ),
        ]
    );
    for line in &served {
        assert!(!field(line, "who").is_empty());
        assert_eq!(field(line, "state"), "released");
        assert_eq!(line.get("offline"), Some(&Value::Bool(false)));
        assert!(
            line.get("snapshot").is_some(),
            "the snapshot sequence has its place"
        );
    }

    // decisions.jsonl: every state change.
    let states: Vec<(String, String, String)> = decisions(&stack.xdg)
        .iter()
        .filter(|l| field(l, "event") == "state")
        .map(|l| (field(l, "purl"), field(l, "from"), field(l, "to")))
        .collect();
    assert_eq!(
        states,
        [
            (
                CRATE_PURL.to_string(),
                "none".to_string(),
                "released".to_string()
            ),
            (
                TARBALL_PURL.to_string(),
                "none".to_string(),
                "released".to_string()
            ),
            (
                CRATE_PURL.to_string(),
                "released".to_string(),
                "recalled".to_string()
            ),
        ]
    );
}

#[test]
fn no_log_contains_a_token_or_credential() {
    let stack = Stack::start("logs-secrets");
    stack.upstream.set(NPM_TARBALL, Scenario::Tampered);
    let server_control = crate::dev::control_port(&stack.server);
    let proxy_xdg = XdgSandbox::new("logs-secrets-proxy");
    let proxy = spawn_proxy(&proxy_xdg, stack.server.port, &uploading_to(server_control));
    for path in [CRATE, TARBALL, "/cargo/index/cf/g-/cfg-if", "/npm/ms"] {
        get(proxy.port, path);
    }
    let out = sluis(&stack.xdg, &["server", "recall", CRATE_PURL]);
    assert!(out.status.success());
    let out = sluis(&stack.xdg, &["server", "verify"]);
    assert!(out.status.code().is_some());
    std::thread::sleep(Duration::from_millis(1500));

    let mut scanned = 0;
    for xdg in [&stack.xdg, &proxy_xdg] {
        let mut dirs = vec![xdg.root.join("xdg-state/sluis/log")];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let text = fs::read_to_string(&path).unwrap_or_default();
                assert!(
                    !text.contains(TEST_TOKEN),
                    "the token is in {}",
                    path.display()
                );
                assert!(
                    !text.to_ascii_lowercase().contains("authorization"),
                    "{}",
                    path.display()
                );
                assert!(
                    !text.to_ascii_lowercase().contains("bearer"),
                    "{}",
                    path.display()
                );
                scanned += 1;
            }
        }
    }
    assert!(scanned >= 5, "the logs were found: {scanned}");
}
