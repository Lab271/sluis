//! `sluis server` and `sluis proxy` over mTLS (E8-S1, #141; ADR-0007): the
//! server takes its certificates and CRL from `server.toml`, the proxy pins
//! sluis's CA and presents a client certificate, and every leg between them
//! (artifacts, snapshots) runs over it, with no token. The gate names the
//! proxy in its `downloads` table by its certificate's common name.
//! The certificates are fixtures (`tools/mtls-fixtures.sh`).

use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server_at};
use crate::harness::get;
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_CRATE, NPM_TARBALL, UpstreamServer, fixture};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub(crate) fn mtls(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mtls")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn free_port() -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    ok(listener.local_addr()).port()
}

/// A sandbox whose `server.toml` configures mTLS with the fixtures.
pub(crate) fn tls_server_sandbox(tag: &str) -> XdgSandbox {
    let xdg = XdgSandbox::new(tag);
    let config = format!(
        "metadata-ttl-secs = 0\ntls-cert = \"{}\"\ntls-key = \"{}\"\nclient-ca = \"{}\"\nclient-crl = \"{}\"\n",
        mtls("server.pem"),
        mtls("server.key"),
        mtls("ca.pem"),
        mtls("ca.crl"),
    );
    ok(std::fs::write(
        xdg.root.join("xdg-config/sluis/server.toml"),
        config,
    ));
    xdg
}

/// The proxy arguments for the server at `listen` over mTLS, as `who` (a
/// fixture certificate).
pub(crate) fn over_mtls(listen: u16, who: &str) -> Vec<String> {
    [
        "--server",
        &format!("https://127.0.0.1:{listen}"),
        "--server-ca",
        &mtls("ca.pem"),
        "--client-cert",
        &mtls(&format!("{who}.pem")),
        "--client-key",
        &mtls(&format!("{who}.key")),
        "--snapshot-interval-ms",
        "100",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub(crate) fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

const CRATE: &str = "/cargo/dl/cfg-if/1.0.0/download";
const TARBALL: &str = "/npm/ms/-/ms-2.1.3.tgz";

#[test]
fn a_proxy_resolves_through_a_server_over_mtls() {
    let upstream = UpstreamServer::start();
    let server_xdg = tls_server_sandbox("mtls-server");
    let (listen, control) = (free_port(), free_port());
    let server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
    // The spawn returns once it has the port; the log may still be a line behind.
    let gate = format!("gate:     https://127.0.0.1:{listen}");
    let announced = || server.log.lock().map(|l| l.join("\n")).unwrap_or_default();
    wait_until("the gate's https line", || announced().contains(&gate));
    let proxy_xdg = XdgSandbox::new("mtls-proxy");
    let proxy = spawn_proxy(&proxy_xdg, listen, &over_mtls(listen, "client"));

    let crate_ = get(proxy.port, CRATE);
    assert_eq!(
        (crate_.status, crate_.body),
        (200, fixture(CARGO_CRATE).to_vec())
    );
    let tarball = get(proxy.port, TARBALL);
    assert_eq!(
        (tarball.status, tarball.body),
        (200, fixture(NPM_TARBALL).to_vec())
    );

    // The gate logged both downloads, naming the proxy by its certificate.
    let downloads = || crate::record::log_events(&server_xdg.root, "downloads");
    wait_until("the downloads", || downloads().len() == 2);
    // The fingerprints are of the certificate the proxy presented and of
    // the CA that issued it; the address is in no row (#472).
    let pem = |name| std::fs::read_to_string(mtls(name)).unwrap_or_default();
    let fingerprint = sluis_core::x509::certificate_fingerprint(&pem("client.pem"));
    let issuer = sluis_core::x509::certificate_fingerprint(&pem("ca.pem"));
    assert!(fingerprint.is_some() && issuer.is_some());
    for event in downloads() {
        let field = |name| crate::record::field(&event, name);
        assert_eq!(field("event"), "downloaded", "{event:?}");
        assert_eq!(field("identity-kind"), "machine", "{event:?}");
        assert_eq!(field("name"), "client", "{event:?}");
        assert_eq!(Some(field("cert-fingerprint")), fingerprint, "{event:?}");
        assert_eq!(Some(field("issuer-fingerprint")), issuer, "{event:?}");
        assert!(!format!("{event:?}").contains("127.0.0.1"), "{event:?}");
        assert_eq!(field("sluis-sha256").len(), 64, "{event:?}");
    }
    let purls: Vec<String> = downloads()
        .iter()
        .map(|e| crate::record::field(e, "purl"))
        .collect();
    assert!(
        purls
            .iter()
            .any(|p| p.starts_with("pkg:cargo/cfg-if@1.0.0")),
        "{purls:?}"
    );
    assert!(
        purls.iter().any(|p| p.starts_with("pkg:npm/ms@2.1.3")),
        "{purls:?}"
    );

    // The snapshot travels over mTLS too.
    wait_until("a snapshot", || {
        proxy
            .log
            .lock()
            .map(|l| {
                l.iter()
                    .any(|line| line.contains("event=snapshot sequence="))
            })
            .unwrap_or(false)
    });

    // The app stream: no row of any table, on either side, holds the
    // client's address, under any key (#472). Only the security stream
    // (the edge's, and sluis's own `class=security` events) keeps it.
    for root in [&server_xdg.root, &proxy_xdg.root] {
        let dir = root.join("xdg-state/sluis/log");
        let tables = std::fs::read_dir(&dir).into_iter().flatten().flatten();
        for table in tables {
            let name = table.file_name().to_string_lossy().into_owned();
            for row in crate::record::log_events(root, &name) {
                assert!(!holds_an_address(&row), "{name}: {row:?}");
            }
        }
    }
}

/// Whether a log row names a client address: a `peer`, `ip` or `who` key,
/// or any value that is the loopback address the test clients come from.
fn holds_an_address(row: &sluis_core::json::Value) -> bool {
    use sluis_core::json::Value;
    match row {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            ["peer", "ip", "who"].contains(&key.as_str()) || holds_an_address(value)
        }),
        Value::Array(items) => items.iter().any(holds_an_address),
        Value::String(text) => text == "127.0.0.1",
        _ => false,
    }
}

#[test]
fn a_revoked_proxy_gets_nothing() {
    let upstream = UpstreamServer::start();
    let server_xdg = tls_server_sandbox("mtls-revoked-server");
    let (listen, control) = (free_port(), free_port());
    let server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
    let proxy = spawn_proxy(
        &XdgSandbox::new("mtls-revoked-proxy"),
        listen,
        &over_mtls(listen, "revoked"),
    );
    assert_ne!(get(proxy.port, CRATE).status, 200);
    assert_eq!(upstream.total_requests(), 0);
    // The security stream keeps the address, as it always did, and now
    // also names the revoked certificate by its fingerprint (#472).
    let revoked = std::fs::read_to_string(mtls("revoked.pem")).unwrap_or_default();
    let fingerprint = sluis_core::x509::certificate_fingerprint(&revoked).unwrap_or_default();
    let refused = || {
        server
            .log
            .lock()
            .map(|l| {
                l.iter()
                    .find(|line| line.contains("tls-refused"))
                    .cloned()
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };
    wait_until("the refusal", || !refused().is_empty());
    let line = refused();
    for part in ["revoked", "127.0.0.1", "name=revoked", fingerprint.as_str()] {
        assert!(line.contains(part), "{part} not in {line}");
    }
}

#[test]
fn the_server_takes_no_plain_http_and_no_token() {
    let upstream = UpstreamServer::start();
    let server_xdg = tls_server_sandbox("mtls-plain");
    let (listen, control) = (free_port(), free_port());
    let _server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
    // The test token is right, but the token isn't what this server takes.
    let plain = spawn_proxy(&XdgSandbox::new("mtls-plain-proxy"), listen, &[]);
    assert_ne!(get(plain.port, CRATE).status, 200);
    assert_eq!(upstream.total_requests(), 0);
}

fn sluis(args: &[String], xdg: &XdgSandbox) -> std::process::Output {
    ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(args)
        .envs(xdg.env())
        .output())
}

#[test]
fn reload_and_check_over_mtls() {
    let upstream = UpstreamServer::start();
    let server_xdg = tls_server_sandbox("mtls-reload");
    let (listen, control) = (free_port(), free_port());
    let _server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
    let reload = |who: &str| {
        let args: Vec<String> = [
            "server",
            "reload",
            "--control",
            &format!("https://127.0.0.1:{control}"),
            "--server-ca",
            &mtls("ca.pem"),
            "--client-cert",
            &mtls(&format!("{who}.pem")),
            "--client-key",
            &mtls(&format!("{who}.key")),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        sluis(&args, &server_xdg)
    };
    let out = reload("client");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(reload("revoked").status.code(), Some(1));
    // Plain HTTP to the mTLS control plane: refused.
    let plain = sluis(
        &[
            "server".to_string(),
            "reload".to_string(),
            "--control".to_string(),
            format!("127.0.0.1:{control}"),
        ],
        &server_xdg,
    );
    assert_eq!(plain.status.code(), Some(1));

    let check = sluis(&["server".to_string(), "check".to_string()], &server_xdg);
    assert_eq!(
        check.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(String::from_utf8_lossy(&check.stdout).contains("tls: ok"));
}

#[test]
fn a_broken_tls_configuration_stops_the_server_and_fails_the_check() {
    let xdg = XdgSandbox::new("mtls-broken");
    let config: PathBuf = xdg.root.join("xdg-config/sluis/server.toml");
    ok(std::fs::write(
        &config,
        format!(
            "tls-cert = \"{}\"\ntls-key = \"{}\"\nclient-ca = \"{}\"\nclient-crl = \"absent.crl\"\n",
            mtls("server.pem"),
            mtls("server.key"),
            mtls("ca.pem"),
        ),
    ));
    let check = sluis(&["server".to_string(), "check".to_string()], &xdg);
    assert_eq!(check.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&check.stderr).contains("absent.crl"),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let start = sluis(
        &[
            "server".to_string(),
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
        ],
        &xdg,
    );
    assert_eq!(start.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&start.stderr).contains("absent.crl"));
}

#[test]
fn off_loopback_needs_mtls() {
    let xdg = XdgSandbox::new("mtls-exposure");
    for args in [
        &["server", "--listen", "0.0.0.0:0"][..],
        &["proxy", "--server", "http://server.example:7272"],
        &[
            "server",
            "reload",
            "--control",
            "http://server.example:7273",
        ],
        &["audit", "--server", "http://server.example:7272"],
    ] {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let out = sluis(&args, &xdg);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}
