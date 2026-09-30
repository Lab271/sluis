//! Metadata confirmed against its registry stays current for a while (E3-S13):
//! no request to the registry inside the TTL, one revalidation however many
//! ask at once, and a `304` starts the clock again.

use crate::tmp::TempDir;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::serve;
use sluis_core::http::tls::TlsClient;
use sluis_core::mirror::Mirror;
use sluis_core::protocol::PROTOCOL_HEADER;
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// A registry with an ETag: `304` for a matching `If-None-Match`, else the
/// body, after `delay`. Counts the requests it saw.
fn registry(delay: Duration) -> (Origin, Arc<AtomicUsize>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(delay);
            let matches = req.header("if-none-match") == Some("\"v1\"");
            Response {
                status: if matches { 304 } else { 200 },
                reason: if matches { "Not Modified" } else { "OK" }.to_string(),
                headers: vec![
                    ("ETag".to_string(), "\"v1\"".to_string()),
                    ("Content-Type".to_string(), "application/json".to_string()),
                ],
                body: if matches {
                    Vec::new()
                } else {
                    b"{\"name\":\"ms\"}".to_vec()
                },
            }
        })
    });
    (ok(Origin::parse(&format!("http://127.0.0.1:{port}"))), seen)
}

fn layer1(origin: Origin, dir: &TempDir, ttl: Duration) -> Upstream {
    Upstream::public(ok(TlsClient::with_mozilla_roots()), Limits::standard())
        .with_origin(Registry::Npm, origin)
        .with_mirror(ok(Mirror::open(dir.path().to_path_buf())))
        .with_metadata_ttl(ttl)
}

fn get(path: &str, conditional: Option<&str>) -> RequestHead {
    let mut headers = vec![(PROTOCOL_HEADER.to_string(), "1".to_string())];
    if let Some(etag) = conditional {
        headers.push(("If-None-Match".to_string(), etag.to_string()));
    }
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers,
    }
}

#[test]
fn inside_the_ttl_the_registry_is_not_asked_again() {
    let dir = TempDir::new("ttl-inside");
    let (origin, seen) = registry(Duration::ZERO);
    let layer = layer1(origin, &dir, Duration::from_secs(60));
    let first = layer.handle(get("/npm/ms", None));
    assert_eq!(
        (first.status, first.header("sluis-mirror")),
        (200, Some("miss"))
    );
    for _ in 0..5 {
        let again = layer.handle(get("/npm/ms", None));
        assert_eq!(
            (again.status, again.body.as_slice()),
            (200, &b"{\"name\":\"ms\"}"[..])
        );
        assert_eq!(again.header("sluis-mirror"), Some("fresh"));
    }
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    // A caller whose own ETag names the copy gets a 304 without a request.
    let same = layer.handle(get("/npm/ms", Some("\"v1\"")));
    assert_eq!(same.status, 304);
    assert!(same.body.is_empty());
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    // Another document is its own.
    layer.handle(get("/npm/other", None));
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

#[test]
fn a_ttl_of_zero_asks_every_time_and_a_304_starts_the_clock_again() {
    let dir = TempDir::new("ttl-zero");
    let (origin, seen) = registry(Duration::ZERO);
    let always = layer1(origin, &dir, Duration::ZERO);
    always.handle(get("/npm/ms", None));
    let second = always.handle(get("/npm/ms", None));
    assert_eq!(
        second.header("sluis-mirror"),
        Some("revalidated"),
        "a 304 answered from the copy"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 2);

    // With a TTL: the first request after it expires revalidates (a 304),
    // and that confirmation makes the next ones current again.
    let dir = TempDir::new("ttl-expiry");
    let (origin, seen) = registry(Duration::ZERO);
    let layer = layer1(origin, &dir, Duration::from_millis(300));
    layer.handle(get("/npm/ms", None));
    std::thread::sleep(Duration::from_millis(400));
    let revalidated = layer.handle(get("/npm/ms", None));
    assert_eq!(revalidated.header("sluis-mirror"), Some("revalidated"));
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    let current = layer.handle(get("/npm/ms", None));
    assert_eq!(current.header("sluis-mirror"), Some("fresh"));
    assert_eq!(seen.load(Ordering::SeqCst), 2);
}

#[test]
fn sixteen_clients_at_once_cause_one_request_to_the_registry() {
    let dir = TempDir::new("ttl-flight");
    let (origin, seen) = registry(Duration::from_millis(150));
    let layer = Arc::new(layer1(origin, &dir, Duration::from_secs(60)));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let layer = Arc::clone(&layer);
            std::thread::spawn(move || layer.handle(get("/npm/ms", None)).status)
        })
        .collect();
    for t in threads {
        assert_eq!(ok(t.join().map_err(|_| "panicked")), 200);
    }
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}
