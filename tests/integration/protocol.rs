//! Protocol versioning between the layers (E3-S2, #49; spec 002, Req 18).
//! The real `sluis` binaries speak protocol 1; the other end of each test is
//! a layer built in-process that speaks another version.

use crate::dev::{TEST_TOKEN, XdgSandbox, ok, spawn_proxy, spawn_server};
use crate::harness::{body, get};
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_CRATE, NPM_TARBALL, UpstreamServer, fixture};
use sluis_core::book::Book;
use sluis_core::downstream::Downstream;
use sluis_core::gate::Gate;
use sluis_core::guard::Guard;
use sluis_core::http::Limits;
use sluis_core::http::server::serve;
use sluis_core::http::tls::TlsClient;
use sluis_core::keys::ServerKey;
use sluis_core::mirror::Mirror;
use sluis_core::protocol::LayerAddr;
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::net::TcpListener;
use std::sync::Arc;

fn loopback(port: u16) -> LayerAddr {
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    }
}

fn listener() -> (TcpListener, u16) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    (listener, port)
}

/// Layers 1 and 2 in this process, both speaking protocol `version`, in front
/// of the test server. Returns the gate's port.
fn server_speaking(version: u32, upstream: &UpstreamServer) -> u16 {
    let limits = Limits::standard();
    let mut layer1 = Upstream::public(ok(TlsClient::with_mozilla_roots()), limits)
        .with_protocol_version(version);
    for registry in Registry::ALL {
        layer1 = layer1.with_origin(registry, ok(Origin::parse(&upstream.origin())));
    }
    let (layer1_listener, layer1_port) = listener();
    let guard = Guard::new(TEST_TOKEN.to_string());
    let layer1_guard = guard.clone();
    std::thread::spawn(move || {
        serve(layer1_listener, limits, move |req| {
            match layer1_guard.check(&req, None) {
                Ok(()) => layer1.handle(req),
                Err(refusal) => refusal,
            }
        })
    });
    let dir = ok(std::env::temp_dir().canonicalize()).join(crate::dev::unique("protocol-book"));
    let mirror = ok(Mirror::open(dir.clone()));
    let key = ok(ServerKey::load_or_create(&dir.join("keys")));
    let (book, _) = ok(Book::open(mirror, key, None));
    let gate = Gate::in_front_of(loopback(layer1_port), limits.in_front(), Arc::new(book))
        .with_token(TEST_TOKEN.to_string())
        .with_protocol_version(version);
    let (gate_listener, gate_port) = listener();
    std::thread::spawn(move || {
        serve(gate_listener, limits, move |req| {
            match guard.check(&req, None) {
                Ok(()) => gate.handle(req),
                Err(refusal) => refusal,
            }
        })
    });
    gate_port
}

/// Layer 3 in this process, speaking protocol `version`, in front of the
/// server on `server_port`. Returns its port.
fn proxy_speaking(version: u32, server_port: u16) -> u16 {
    let (proxy_listener, port) = listener();
    let downstream = Downstream::in_front_of(
        loopback(server_port),
        loopback(port),
        Limits::standard().in_front().in_front(),
    )
    .with_guard(Guard::new(TEST_TOKEN.to_string()))
    .with_protocol_version(version);
    std::thread::spawn(move || {
        serve(proxy_listener, Limits::standard(), move |req| {
            downstream.handle(req)
        })
    });
    port
}

const ARTIFACTS: [(&str, &str); 2] = [
    ("/cargo/dl/cfg-if/1.0.0/download", CARGO_CRATE),
    ("/npm/ms/-/ms-2.1.3.tgz", NPM_TARBALL),
];

#[test]
fn adjacent_versions_work() {
    let upstream = UpstreamServer::start();

    // A proxy one version behind a new server.
    let new_server = server_speaking(2, &upstream);
    let old_proxy = spawn_proxy(&XdgSandbox::new("protocol-old-proxy"), new_server, &[]);
    for (path, fixture_path) in ARTIFACTS {
        let r = get(old_proxy.port, path);
        assert_eq!(r.status, 200, "{path}: {}", body(&r));
        assert_eq!(r.body, fixture(fixture_path), "{path}");
    }

    // And a new proxy in front of an old server.
    let old_server = spawn_server(
        &XdgSandbox::new("protocol-old-server"),
        &upstream_args(&upstream),
    );
    let new_proxy = proxy_speaking(2, old_server.port);
    for (path, fixture_path) in ARTIFACTS {
        let r = get(new_proxy, path);
        assert_eq!(r.status, 200, "{path}: {}", body(&r));
        assert_eq!(r.body, fixture(fixture_path), "{path}");
    }
}

#[test]
fn two_behind_refused_with_upgrade_message() {
    let upstream = UpstreamServer::start();

    let new_server = server_speaking(3, &upstream);
    let old_proxy = spawn_proxy(&XdgSandbox::new("protocol-two-behind"), new_server, &[]);
    for (path, _) in ARTIFACTS {
        let r = get(old_proxy.port, path);
        assert_eq!(r.status, 400, "{path}: {}", body(&r));
        let text = body(&r);
        assert!(
            text.contains("speaks Sluis-Protocol: 3") && text.contains("the request says 1"),
            "names both versions: {text}"
        );
        assert!(
            text.contains("upgrade the proxy"),
            "says what to upgrade: {text}"
        );
    }

    let old_server = spawn_server(
        &XdgSandbox::new("protocol-two-ahead"),
        &upstream_args(&upstream),
    );
    let new_proxy = proxy_speaking(3, old_server.port);
    for (path, _) in ARTIFACTS {
        let r = get(new_proxy, path);
        assert_eq!(r.status, 400, "{path}: {}", body(&r));
        let text = body(&r);
        assert!(
            text.contains("speaks Sluis-Protocol: 1") && text.contains("the request says 3"),
            "names both versions: {text}"
        );
        assert!(
            text.contains("upgrade the server"),
            "says what to upgrade: {text}"
        );
    }
    assert_eq!(
        upstream.total_requests(),
        0,
        "a refused pair fetches nothing"
    );
}

/// The management calls check the protocol too (spec 002, Req 18): the
/// server's control plane takes a caller one version apart and refuses one
/// two apart, saying which side to upgrade.
#[test]
fn the_control_plane_takes_adjacent_versions_and_refuses_two_apart() {
    use crate::listeners::raw_request;
    use sluis_core::control::SBOM_PATH;
    use sluis_core::protocol::PROTOCOL_HEADER;
    let upstream = UpstreamServer::start();
    let server = spawn_server(
        &XdgSandbox::new("protocol-control"),
        &upstream_args(&upstream),
    );
    let control = crate::dev::control_port(&server);
    let sbom = b"{\"bomFormat\":\"CycloneDX\",\"components\":[]}";
    let call = |version: &str| {
        raw_request(
            control,
            "POST",
            SBOM_PATH,
            &[("Authorization", TEST_TOKEN), (PROTOCOL_HEADER, version)],
            sbom,
        )
    };
    for version in ["1", "2"] {
        let r = call(version);
        assert_eq!(r.status, 200, "version {version}: {}", body(&r));
    }
    let r = call("3");
    assert_ne!(r.status, 200);
    assert!(body(&r).contains("upgrade the server"), "{}", body(&r));
    let r = call("one");
    assert_ne!(r.status, 200);
    assert!(body(&r).contains("not a version number"), "{}", body(&r));
}
