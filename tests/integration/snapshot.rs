//! Snapshots (E4-S9, #96; spec 002, Req 13; spec 001, Req 7): the server
//! publishes what is withdrawn, signed; every proxy polls for it, refuses a
//! withdrawn artifact even from its own cache, refuses forged and older
//! snapshots, and stops taking uncached artifacts when it hasn't heard from
//! the server for too long.

use crate::dev::{Spawned, TEST_TOKEN, XdgSandbox, ok, spawn_proxy};
use crate::harness::{body, get};
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, gate_get, sluis, text};
use sluis_core::http::Limits;
use sluis_core::http::response::Response;
use sluis_core::http::server::serve;
use sluis_core::keys::ServerKey;
use sluis_core::record::State;
use sluis_core::snapshot::{KEY_PATH, SNAPSHOT_PATH, Snapshot, Withdrawn};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A proxy in front of `server_port` that polls every 100 ms.
fn fast_proxy(tag: &str, server_port: u16, extra: &[&str]) -> Spawned {
    let mut args = vec!["--snapshot-interval-ms".to_string(), "100".to_string()];
    args.extend(extra.iter().map(|s| s.to_string()));
    spawn_proxy(&XdgSandbox::new(tag), server_port, &args)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn logged(spawned: &Spawned, needle: &str) -> bool {
    spawned
        .log
        .lock()
        .map(|l| l.iter().any(|line| line.contains(needle)))
        .unwrap_or(false)
}

#[test]
fn unchanged_is_304() {
    let stack = Stack::start("snapshot-304");
    let first = gate_get(stack.server.port, SNAPSHOT_PATH);
    assert_eq!(first.status, 200, "{}", body(&first));
    let etag = first.header("etag").unwrap_or("").to_string();
    assert!(etag.contains("sluis-snapshot-1"), "{etag}");
    let key = gate_get(stack.server.port, KEY_PATH);
    let snapshot = ok(Snapshot::from_signed_json(&body(&first), &body(&key)));
    assert!(snapshot.withdrawn.is_empty());

    let again = ok(sluis_core::http::client::fetch_plain(
        "127.0.0.1",
        stack.server.port,
        SNAPSHOT_PATH,
        &[
            ("Authorization".to_string(), TEST_TOKEN.to_string()),
            (
                sluis_core::protocol::PROTOCOL_HEADER.to_string(),
                "1".to_string(),
            ),
            ("If-None-Match".to_string(), etag),
        ],
        &Limits::standard(),
    ));
    assert_eq!(again.status, 304);
    assert!(again.body.is_empty());
}

#[test]
fn a_recall_reaches_a_proxy_that_has_it_cached() {
    let stack = Stack::start("snapshot-recall");
    let proxy = fast_proxy("snapshot-recall-proxy", stack.server.port, &[]);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    assert_eq!(get(proxy.port, CRATE).status, 200, "from its own cache");

    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "compromised"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for("the proxy to refuse its cached copy", || {
        get(proxy.port, CRATE).status == 403
    });
    let r = get(proxy.port, CRATE);
    assert!(body(&r).contains("is recalled"), "{}", body(&r));
    assert!(
        body(&r).contains("compromised (snapshot 2)"),
        "{}",
        body(&r)
    );
    assert!(logged(&proxy, "event=snapshot sequence=2 withdrawn=1"));
}

#[test]
fn a_recall_deletes_the_proxys_bytes_and_a_release_brings_them_back() {
    let stack = Stack::start("snapshot-purge");
    let sandbox = XdgSandbox::new("snapshot-purge-proxy");
    let proxy = spawn_proxy(
        &sandbox,
        stack.server.port,
        &["--snapshot-interval-ms".to_string(), "100".to_string()],
    );
    let first = get(proxy.port, CRATE);
    assert_eq!(first.status, 200);
    assert_eq!(get(proxy.port, CRATE).status, 200, "from its own cache");
    // The crate's blob (the store also keeps metadata documents as blobs).
    let digest = sluis_core::hash::Sha256::of(&first.body);
    let hex = digest.hex();
    let blob = sandbox
        .store()
        .join("sha256")
        .join(hex.get(..2).unwrap_or_default())
        .join(hex);
    assert!(blob.exists(), "the crate is on disk");

    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "compromised"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for("the proxy to delete its cached copy", || !blob.exists());
    // The proxy logs the purge after it deletes the blob, so wait for it.
    wait_for("the proxy to log the purge", || {
        logged(&proxy, "event=purged")
    });
    assert_eq!(get(proxy.port, CRATE).status, 403);

    // A recall can be undone: the proxy downloads it again.
    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for("the proxy to serve it again", || {
        get(proxy.port, CRATE).status == 200
    });
    wait_for("the crate to be on disk again", || blob.exists());
}

/// A stand-in for a server's gate: its key, and the snapshot `serve` says.
fn fake_gate(key_hex: String, serving: Arc<Mutex<String>>) -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            let body = match req.path.as_str() {
                KEY_PATH => key_hex.clone(),
                SNAPSHOT_PATH => serving.lock().map(|s| s.clone()).unwrap_or_default(),
                _ => String::new(),
            };
            Response {
                status: if body.is_empty() { 404 } else { 200 },
                reason: "OK".to_string(),
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: body.into_bytes(),
            }
        })
    });
    port
}

fn signed(key: &ServerKey, sequence: u64) -> String {
    Snapshot {
        sequence,
        issued: 1_790_000_000,
        policy: "sha256:00".to_string(),
        withdrawn: vec![Withdrawn {
            purl: CRATE_PURL.to_string(),
            sha256: None,
            state: State::Recalled,
            reason: format!("sequence {sequence}"),
            since: 1_790_000_000,
        }],
    }
    .to_signed_json(key)
}

fn server_key(tag: &str) -> (XdgSandbox, ServerKey) {
    let holder = XdgSandbox::new(tag);
    let key = ok(ServerKey::load_or_create(&holder.root.join("keys")));
    (holder, key)
}

#[test]
fn bad_signature_rejected() {
    let (_a, genuine) = server_key("snapshot-forged-genuine");
    let (_b, forger) = server_key("snapshot-forged-forger");
    let serving = Arc::new(Mutex::new(signed(&forger, 7)));
    let port = fake_gate(genuine.public_hex().to_string(), Arc::clone(&serving));
    let proxy = fast_proxy("snapshot-forged-proxy", port, &[]);
    wait_for("the rejection", || logged(&proxy, "REJECTED"));
    assert!(logged(&proxy, "BadSignature"));
    assert!(!logged(&proxy, "event=snapshot sequence=7 "));
}

#[test]
fn rollback_rejected() {
    let (_a, key) = server_key("snapshot-rollback-key");
    let serving = Arc::new(Mutex::new(signed(&key, 42)));
    let port = fake_gate(key.public_hex().to_string(), Arc::clone(&serving));
    let proxy = fast_proxy("snapshot-rollback-proxy", port, &[]);
    wait_for("sequence 42", || {
        logged(&proxy, "event=snapshot sequence=42 ")
    });
    if let Ok(mut s) = serving.lock() {
        *s = signed(&key, 41);
    }
    wait_for("the rejection", || {
        logged(&proxy, "Rollback { held: 42, offered: 41 }")
    });
    assert!(!logged(&proxy, "event=snapshot sequence=41 "));
}

#[test]
fn a_pinned_key_is_not_replaced() {
    let (_a, key) = server_key("snapshot-pin-key");
    let (_b, other) = server_key("snapshot-pin-other");
    let serving = Arc::new(Mutex::new(signed(&other, 3)));
    let port = fake_gate(other.public_hex().to_string(), Arc::clone(&serving));
    let pinned = key.public_hex().to_string();
    let proxy = fast_proxy("snapshot-pin-proxy", port, &["--server-key", &pinned]);
    wait_for("the rejection", || logged(&proxy, "REJECTED"));
    assert!(!logged(&proxy, "event=snapshot sequence=3 "));
}

/// A sandbox whose state directory already holds the `server.pub` an
/// enrollment pinned (#337).
fn pinned_by_enrollment(tag: &str, key_hex: &str) -> XdgSandbox {
    let sandbox = XdgSandbox::new(tag);
    let state = sandbox.root.join("xdg-state/sluis");
    ok(std::fs::create_dir_all(&state));
    ok(std::fs::write(state.join("server.pub"), key_hex));
    sandbox
}

/// `--no-cache` keeps nothing, but it still trusts the key enrollment pinned
/// rather than the first it sees (#337).
#[test]
fn a_no_cache_proxy_refuses_a_server_that_is_not_the_one_enrollment_pinned() {
    let (_a, pinned) = server_key("snapshot-nc-pinned");
    let (_b, other) = server_key("snapshot-nc-other");
    let serving = Arc::new(Mutex::new(signed(&other, 3)));
    let port = fake_gate(other.public_hex().to_string(), Arc::clone(&serving));
    let sandbox = pinned_by_enrollment("snapshot-nc-wrong", pinned.public_hex());
    let proxy = spawn_proxy(
        &sandbox,
        port,
        &[
            "--no-cache".to_string(),
            "--snapshot-interval-ms".to_string(),
            "100".to_string(),
        ],
    );
    wait_for("the rejection", || logged(&proxy, "REJECTED"));
    assert!(!logged(&proxy, "event=snapshot sequence=3 "));
}

#[test]
fn a_no_cache_proxy_follows_the_server_enrollment_pinned_and_writes_nothing() {
    let (_a, key) = server_key("snapshot-nc-right-key");
    let serving = Arc::new(Mutex::new(signed(&key, 3)));
    let port = fake_gate(key.public_hex().to_string(), Arc::clone(&serving));
    let sandbox = pinned_by_enrollment("snapshot-nc-right", key.public_hex());
    let proxy = spawn_proxy(
        &sandbox,
        port,
        &[
            "--no-cache".to_string(),
            "--snapshot-interval-ms".to_string(),
            "100".to_string(),
        ],
    );
    wait_for("sequence 3", || {
        logged(&proxy, "event=snapshot sequence=3 ")
    });
    // The pin is read, never written: no snapshot.json beside it.
    let state = sandbox.root.join("xdg-state/sluis");
    assert!(!state.join("snapshot.json").exists());
}

#[test]
fn stale_fails_closed() {
    let stack = Stack::start("snapshot-stale");
    let proxy = fast_proxy(
        "snapshot-stale-proxy",
        stack.server.port,
        &["--snapshot-max-age-secs", "1"],
    );
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let Stack { server, .. } = stack;
    drop(server);
    std::thread::sleep(Duration::from_millis(2500));
    // Cached: still served.
    assert_eq!(get(proxy.port, CRATE).status, 200);
    // Not cached: refused, saying why.
    let r = get(proxy.port, TARBALL);
    assert_eq!(r.status, 502, "{}", body(&r));
    assert!(
        body(&r).contains("hasn't had a current snapshot"),
        "{}",
        body(&r)
    );
}

#[test]
fn what_was_served_offline_is_checked_again_on_reconnect() {
    let stack = Stack::start("snapshot-retro");
    let proxy_xdg = XdgSandbox::new("snapshot-retro-proxy");
    // An artifact served offline at 2026-09-30T10:00:00Z, in the proxy's
    // `served` table (closed again, so the proxy can take the lock).
    {
        let text = |s: &str| sluis_core::json::Value::String(s.to_string());
        let log = ok(sluis_core::logs::Log::open(
            &proxy_xdg.root.join("xdg-state/sluis/log"),
            "served",
            sluis_core::logs::SyncPolicy::Every,
        ));
        ok(log.append_at(
            1_790_762_400,
            vec![
                ("event".to_string(), text("served")),
                ("purl".to_string(), text(CRATE_PURL)),
                ("offline".to_string(), sluis_core::json::Value::Bool(true)),
            ],
        ));
        ok(log.close());
    }
    let first = fast_proxy("snapshot-retro-warm", stack.server.port, &[]);
    assert_eq!(get(first.port, CRATE).status, 200);
    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "recall",
            CRATE_PURL,
            "--reason",
            "found out later",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let proxy = spawn_proxy(
        &proxy_xdg,
        stack.server.port,
        &["--snapshot-interval-ms".to_string(), "100".to_string()],
    );
    wait_for("the retro-check", || logged(&proxy, "event=retro-check"));
    assert!(logged(
        &proxy,
        &format!(
            "event=retro-check detail=\"{CRATE_PURL} was served offline at 2026-09-30T10:00:00Z, and is recalled since: found out later\""
        )
    ));
}

#[test]
fn served_lines_carry_the_snapshot_sequence() {
    let stack = Stack::start("snapshot-served");
    let xdg = XdgSandbox::new("snapshot-served-proxy");
    let proxy = spawn_proxy(
        &xdg,
        stack.server.port,
        &["--snapshot-interval-ms".to_string(), "100".to_string()],
    );
    wait_for("the first snapshot", || {
        logged(&proxy, "event=snapshot sequence=1 ")
    });
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let seen = AtomicU64::new(0);
    wait_for("the served event", || {
        let events = crate::record::log_events(&xdg.root, "served");
        seen.store(events.len() as u64, Ordering::SeqCst);
        events
            .iter()
            .any(|e| e.get("snapshot") == Some(&sluis_core::json::Value::Number(1.0)))
    });
}
