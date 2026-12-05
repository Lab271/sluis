//! The layers as separate processes (E3-S1, #48): `sluis server` runs layers
//! 1 and 2, `sluis proxy` runs layer 3, on one machine over loopback. The
//! E1 and E2 suites also run split (`SLUIS_TOPOLOGY=split`, `make test-split`);
//! these tests cover what only the split has.

use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server};
use crate::harness::get;
use crate::upstream_server::{
    CARGO_CRATE, CARGO_INDEX, NPM_PACKUMENT, NPM_TARBALL, UpstreamServer, fixture,
};
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::server::{serve, text};
use sluis_core::protocol::PROTOCOL_HEADER;
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

/// `--upstream cargo=… --upstream npm=…` for a test server.
pub(crate) fn upstream_args(server: &UpstreamServer) -> Vec<String> {
    vec![
        "--upstream".to_string(),
        format!("cargo={}", server.origin()),
        "--upstream".to_string(),
        format!("npm={}", server.origin()),
        "--upstream".to_string(),
        format!("pypi={}", server.origin()),
        "--upstream".to_string(),
        format!("go={}", server.origin()),
    ]
}

const PATHS: [(&str, &str); 4] = [
    ("/cargo/index/cf/g-/cfg-if", CARGO_INDEX),
    ("/cargo/dl/cfg-if/1.0.0/download", CARGO_CRATE),
    ("/npm/ms", NPM_PACKUMENT),
    ("/npm/ms/-/ms-2.1.3.tgz", NPM_TARBALL),
];

#[test]
fn two_proxies_one_server() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(&XdgSandbox::new("split-server"), &upstream_args(&upstream));
    let first = spawn_proxy(&XdgSandbox::new("split-proxy-a"), server.port, &[]);
    let second = spawn_proxy(&XdgSandbox::new("split-proxy-b"), server.port, &[]);
    assert_ne!(first.port, second.port);

    for proxy in [&first, &second] {
        for (downstream, fixture_path) in PATHS {
            let r = get(proxy.port, downstream);
            assert_eq!(r.status, 200, "{downstream}");
            if downstream.contains("/dl/") || downstream.ends_with(".tgz") {
                assert_eq!(r.body, fixture(fixture_path), "{downstream}");
            }
        }
    }
}

#[test]
fn the_proxy_talks_only_to_its_server() {
    // A stand-in server that records everything the proxy sends it.
    let recorder = ok(TcpListener::bind("127.0.0.1:0"));
    let recorder_port = ok(recorder.local_addr()).port();
    let seen: Arc<Mutex<Vec<RequestHead>>> = Arc::default();
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        serve(recorder, Limits::standard(), move |req| {
            if let Ok(mut s) = record.lock() {
                s.push(req);
            }
            text(404, "Not Found", "recorder: nothing here\n")
        })
    });
    let proxy = spawn_proxy(&XdgSandbox::new("split-only"), recorder_port, &[]);

    for (downstream, _) in PATHS {
        get(proxy.port, downstream);
    }
    let got = ok(seen.lock()).clone();
    let paths: Vec<&str> = got.iter().map(|r| r.path.as_str()).collect();
    assert!(
        paths.contains(&"/cargo/index/cf/g-/cfg-if") && paths.contains(&"/npm/ms"),
        "the proxy sent its requests to the server: {paths:?}"
    );
    for request in &got {
        assert_eq!(request.header(PROTOCOL_HEADER), Some("1"));
        assert!(
            request.header("authorization").is_some(),
            "the proxy presents its token"
        );
    }
}

#[test]
fn the_server_refuses_a_proxy_without_the_token() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(&XdgSandbox::new("split-token"), &upstream_args(&upstream));
    let r = ok(sluis_core::http::client::fetch_plain(
        "127.0.0.1",
        server.port,
        "/npm/ms",
        &[(PROTOCOL_HEADER.to_string(), "1".to_string())],
        &Limits::standard(),
    ));
    assert_eq!(r.status, 401);
    assert_eq!(upstream.total_requests(), 0);
}

#[test]
fn server_and_proxy_reject_bad_arguments() {
    // A sandbox, not this machine's home: an enrolled home gives a bare
    // `sluis proxy` its server (#364), and it would start.
    let xdg = XdgSandbox::new("bad-arguments");
    for args in [
        &["server", "--listen"][..],
        &["server", "--listen", "0.0.0.0:7272"],
        &["server", "--listen", "127.0.0.1"],
        &["server", "--upstream", "rubygems=http://x"],
        &["server", "--bogus"],
        &["proxy"],
        &["proxy", "--server", "http://server.example:7272"],
        // A proxy uploads nothing any more (ADR-0023): the option is gone.
        &[
            "proxy",
            "--server",
            "http://127.0.0.1:1",
            "--control",
            "http://127.0.0.1:2",
        ],
        &[
            "proxy",
            "--server",
            "http://127.0.0.1:1",
            "--upload-interval-ms",
            "100",
        ],
        &["proxy", "--server", "http://127.0.0.1:1", "--bogus"],
    ] {
        let out = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(args)
            .envs(xdg.env())
            .output());
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with(&format!("sluis {}: ", args.first().copied().unwrap_or(""))),
            "{stderr}"
        );
    }
}
