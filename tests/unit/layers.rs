//! The three layers (E1-S3), each tested in isolation against stand-ins for
//! its neighbours: a local HTTP server that records what it received.

use sluis_core::downstream::Downstream;
use sluis_core::gate::Gate;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::{serve, text};
use sluis_core::http::tls::TlsClient;
use sluis_core::protocol::{LayerAddr, PROTOCOL_HEADER};
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// A stand-in for this downstream's own public address.
fn public() -> LayerAddr {
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port: 7271,
    }
}

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// A stand-in neighbour: answers 200 with `body` and records every request.
fn stand_in(body: &'static str) -> (LayerAddr, Arc<Mutex<Vec<RequestHead>>>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            if let Ok(mut s) = record.lock() {
                s.push(req);
            }
            let mut response = text(200, "OK", body);
            response
                .headers
                .push(("ETag".to_string(), "\"e1\"".to_string()));
            response
        })
    });
    (
        LayerAddr {
            host: "127.0.0.1".to_string(),
            port,
        },
        seen,
    )
}

fn seen_requests(seen: &Arc<Mutex<Vec<RequestHead>>>) -> Vec<RequestHead> {
    ok(seen.lock()).clone()
}

fn request(path: &str, headers: &[(&str, &str)]) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        // Every request a package manager sends names the proxy it means.
        headers: std::iter::once(("Host", "127.0.0.1:7271"))
            .chain(headers.iter().copied())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

fn protocol() -> (&'static str, &'static str) {
    (PROTOCOL_HEADER, "1")
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

// == layer 1, upstream =======================================================

fn layer1_with_origin(origin: &LayerAddr) -> Upstream {
    let origin = ok(Origin::parse(&format!(
        "http://{}:{}",
        origin.host, origin.port
    )));
    Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard())
        .with_origin(Registry::Cargo, origin)
}

#[test]
fn layer1_forwards_the_registry_path_to_its_origin_without_sluis_headers() {
    let (origin, seen) = stand_in("index file");
    let r = layer1_with_origin(&origin).handle(request(
        "/cargo/index/it/oa/itoa",
        &[protocol(), ("If-None-Match", "\"e0\"")],
    ));
    assert_eq!((r.status, body(&r).as_str()), (200, "index file"));
    assert_eq!(r.header("etag"), Some("\"e1\""));
    let got = seen_requests(&seen);
    let first = got.first().map(|g| {
        (
            g.path.as_str(),
            g.header("if-none-match"),
            g.header(PROTOCOL_HEADER),
        )
    });
    assert_eq!(first, Some(("/it/oa/itoa", Some("\"e0\""), None)));
}

#[test]
fn layer1_refuses_requests_without_the_protocol_version() {
    let (origin, seen) = stand_in("unused");
    let r = layer1_with_origin(&origin).handle(request("/cargo/it/oa/itoa", &[]));
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("missing Sluis-Protocol"));
    assert!(seen_requests(&seen).is_empty());
}

#[test]
fn layer1_refuses_a_path_outside_the_registries() {
    let (origin, _) = stand_in("unused");
    assert_eq!(
        layer1_with_origin(&origin)
            .handle(request("/pypi/simple", &[protocol()]))
            .status,
        404
    );
}

#[test]
fn layer1_explains_an_unreachable_origin() {
    let port = ok(ok(TcpListener::bind("127.0.0.1:0")).local_addr()).port();
    let closed = LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    };
    let r = layer1_with_origin(&closed).handle(request("/cargo/index/it/oa/itoa", &[protocol()]));
    assert_eq!(r.status, 502);
    assert!(body(&r).contains("the cargo registry at http://127.0.0.1:"));
    assert!(body(&r).contains("is unreachable"));
}

#[test]
fn layer1_sends_cargo_downloads_to_an_overridden_origin() {
    let (origin, seen) = stand_in("crate bytes");
    let r = layer1_with_origin(&origin)
        .handle(request("/cargo/dl/itoa/1.0.15/download", &[protocol()]));
    assert_eq!((r.status, body(&r).as_str()), (200, "crate bytes"));
    let got = seen_requests(&seen);
    assert_eq!(
        got.first().map(|g| g.path.as_str()),
        Some("/crates/itoa/itoa-1.0.15.crate")
    );
}

/// A stand-in registry that answers every request with `status`.
fn stand_in_status(status: u16) -> LayerAddr {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |_| {
            text(status, "Upstream Says", "the registry's own error page")
        })
    });
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    }
}

#[test]
fn layer1_explains_an_upstream_server_error_and_passes_a_404_through() {
    let failing = stand_in_status(503);
    let r = layer1_with_origin(&failing).handle(request("/cargo/index/it/oa/itoa", &[protocol()]));
    assert_eq!(r.status, 502);
    assert!(body(&r).contains(&format!(
        "the cargo registry at http://127.0.0.1:{} answered 503 Upstream Says",
        failing.port
    )));
    assert!(
        !body(&r).contains("error page"),
        "the registry's own body is dropped"
    );

    let missing = stand_in_status(404);
    let r = layer1_with_origin(&missing).handle(request("/cargo/index/it/oa/itoa", &[protocol()]));
    assert_eq!(
        (r.status, body(&r).as_str()),
        (404, "the registry's own error page")
    );
}

#[test]
fn layer1_origins_parse_and_default() {
    assert_eq!(
        ok(Origin::parse("https://index.crates.io")).url(),
        "https://index.crates.io:443"
    );
    assert_eq!(
        ok(Origin::parse("http://127.0.0.1:8080/")).url(),
        "http://127.0.0.1:8080"
    );
    for bad in [
        "index.crates.io",
        "ftp://x",
        "https://",
        "https://x/path",
        "http://x:port",
    ] {
        assert!(
            Origin::parse(bad).is_err(),
            "origin {bad:?} should be rejected"
        );
    }
    assert_eq!(
        ok(Origin::parse("https://[::1]:8443")).url(),
        "https://[::1]:8443"
    );
    assert_eq!(ok(Origin::parse("http://[::1]")).url(), "http://[::1]:80");
    for bad in ["https://[::1", "https://[::1]:notaport"] {
        assert!(
            Origin::parse(bad).is_err(),
            "origin {bad:?} should be rejected"
        );
    }
    assert_eq!(
        Origin::default_for(Registry::Npm).url(),
        "https://registry.npmjs.org:443"
    );
}

// == layer 2, gate ===========================================================

#[test]
fn layer2_passes_through_to_layer1_with_the_protocol_version() {
    let (layer1, seen) = stand_in("from layer 1");
    let (_dir, book) = crate::book::test_book("layers-gate-a");
    let r = Gate::in_front_of(layer1, Limits::standard(), book).handle(request(
        "/npm/ms",
        &[protocol(), ("Accept", "application/json")],
    ));
    assert_eq!((r.status, body(&r).as_str()), (200, "from layer 1"));
    let got = seen_requests(&seen);
    let first = got.first().map(|g| {
        (
            g.path.as_str(),
            g.header(PROTOCOL_HEADER),
            g.header("accept"),
        )
    });
    assert_eq!(
        first,
        Some(("/npm/ms", Some("1"), Some("application/json")))
    );
}

#[test]
fn layer2_refuses_a_protocol_version_mismatch() {
    let (layer1, seen) = stand_in("unused");
    let (_dir, book) = crate::book::test_book("layers-gate-b");
    let r = Gate::in_front_of(layer1, Limits::standard(), book)
        .handle(request("/npm/ms", &[(PROTOCOL_HEADER, "99")]));
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("protocol version mismatch"));
    assert!(seen_requests(&seen).is_empty());
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gate_respond_be479e97__v1_the_policy_route_is_answered() {
    let (layer1, _) = stand_in("unused");
    let (_dir, book) = crate::book::test_book("layers-gate-policy");
    let r = Gate::in_front_of(layer1, Limits::standard(), book)
        .handle(request("/-/sluis/policy", &[protocol()]));
    // No file backs the gate's policy here: the defaults, said as a 404.
    assert_eq!(r.status, 404, "{}", body(&r));
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__gate_respond_be479e97__v2_any_other_path() {
    let (layer1, seen) = stand_in("from layer 1");
    let (_dir, book) = crate::book::test_book("layers-gate-policy-other");
    let r = Gate::in_front_of(layer1, Limits::standard(), book)
        .handle(request("/npm/ms", &[protocol()]));
    assert_eq!(r.status, 200);
    assert_eq!(seen_requests(&seen).len(), 1);
}

// == layer 3, downstream =====================================================

/// The audit asks the server for its policy through the proxy (#500).
#[test]
fn layer3_relays_the_policy_route_to_the_gate() {
    let (layer2, seen) = stand_in("delay_days = 5\n");
    let r = Downstream::in_front_of(layer2, public(), Limits::standard())
        .handle(request("/-/sluis/policy", &[]));
    assert_eq!((r.status, body(&r).as_str()), (200, "delay_days = 5\n"));
    assert_eq!(
        seen_requests(&seen).first().map(|g| g.path.as_str()),
        Some("/-/sluis/policy")
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_be479e97__v1_the_policy_route_is_relayed() {
    let (layer2, seen) = stand_in("the policy");
    let r = Downstream::in_front_of(layer2, public(), Limits::standard())
        .handle(request("/-/sluis/policy", &[]));
    assert_eq!((r.status, body(&r).as_str()), (200, "the policy"));
    assert_eq!(
        seen_requests(&seen).first().map(|g| g.path.as_str()),
        Some("/-/sluis/policy")
    );
}

#[test]
#[allow(
    non_snake_case,
    reason = "mcdc__<id>__v<N> naming convention, ADR-0011"
)]
fn mcdc__downstream_respond_be479e97__v2_any_other_path_is_not() {
    let (layer2, seen) = stand_in("unused");
    let r = Downstream::in_front_of(layer2, public(), Limits::standard())
        .handle(request("/cargo/index/config.json", &[]));
    assert_eq!(r.status, 200, "answered here, not relayed");
    assert!(seen_requests(&seen).is_empty());
}

#[test]
fn layer3_forwards_to_layer2_and_never_to_a_registry() {
    let (layer2, seen) = stand_in("from the gate");
    let r = Downstream::in_front_of(layer2, public(), Limits::standard())
        .handle(request("/cargo/it/oa/itoa", &[]));
    assert_eq!((r.status, body(&r).as_str()), (200, "from the gate"));
    assert_eq!(
        r.header(PROTOCOL_HEADER),
        None,
        "sluis's own header stays between layers"
    );
    let got = seen_requests(&seen);
    let first = got
        .first()
        .map(|g| (g.path.as_str(), g.header(PROTOCOL_HEADER)));
    assert_eq!(first, Some(("/cargo/it/oa/itoa", Some("1"))));
}

#[test]
fn layer3_refuses_paths_outside_the_registries() {
    let (layer2, seen) = stand_in("unused");
    let r = Downstream::in_front_of(layer2, public(), Limits::standard())
        .handle(request("/favicon.ico", &[]));
    assert_eq!(r.status, 404);
    assert!(body(&r).contains("sluis serves /cargo/ and /npm/"));
    assert!(seen_requests(&seen).is_empty());
}

#[test]
fn layer3_only_answers_get() {
    let (layer2, _) = stand_in("unused");
    let mut post = request("/npm/-/npm/v1/security/advisories/bulk", &[]);
    post.method = "POST".to_string();
    assert_eq!(
        Downstream::in_front_of(layer2, public(), Limits::standard())
            .handle(post)
            .status,
        405
    );
}
