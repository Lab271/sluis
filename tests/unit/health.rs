//! Layer 1 remembers an origin that stopped answering (E3-S12): it costs the
//! timeout once, then a kept copy answers at once, and the origin is tried
//! again after a pause.

use crate::tmp::TempDir;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::{Response, write_response};
use sluis_core::http::tls::TlsClient;
use sluis_core::mirror::Mirror;
use sluis_core::protocol::PROTOCOL_HEADER;
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::io::Read;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// An origin that accepts connections and, while `silent`, never answers.
/// Counts the connections it accepted.
fn origin(silent: Arc<AtomicBool>) -> (Origin, Arc<AtomicUsize>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let silent = Arc::clone(&silent);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                if stream.read(&mut buf).is_err() {
                    return;
                }
                if silent.load(Ordering::SeqCst) {
                    // Hold the connection open, saying nothing.
                    std::thread::sleep(Duration::from_secs(3));
                    return;
                }
                let answer = Response {
                    status: 200,
                    reason: "OK".to_string(),
                    headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                    body: b"index".to_vec(),
                };
                if write_response(&mut stream, &answer).is_err() {}
            });
        }
    });
    (
        ok(Origin::parse(&format!("http://127.0.0.1:{port}"))),
        accepted,
    )
}

fn layer1(origin: Origin, mirror: Mirror) -> Upstream {
    let limits = Limits {
        io_timeout: Duration::from_millis(300),
        total_timeout: Duration::from_secs(1),
        ..Limits::standard()
    };
    Upstream::public(ok(TlsClient::with_mozilla_roots()), limits)
        .with_origin(Registry::Cargo, origin)
        .with_mirror(mirror)
        .with_metadata_ttl(Duration::ZERO)
        .with_down_for(Duration::from_millis(600))
}

fn get(path: &str) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: vec![(PROTOCOL_HEADER.to_string(), "1".to_string())],
    }
}

#[test]
fn a_silent_origin_costs_the_timeout_once_and_a_kept_copy_answers_at_once() {
    let dir = TempDir::new("health-kept");
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    let silent = Arc::new(AtomicBool::new(false));
    let (origin, accepted) = origin(Arc::clone(&silent));
    let layer = layer1(origin, mirror);

    // Seen while the origin answered: kept.
    let first = layer.handle(get("/cargo/index/it/oa/itoa"));
    assert_eq!((first.status, first.body.as_slice()), (200, &b"index"[..]));

    // It goes silent. The first request after that waits out the timeout and
    // is answered from the kept copy...
    silent.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let stale = layer.handle(get("/cargo/index/it/oa/itoa"));
    assert_eq!(stale.body, b"index");
    assert_eq!(stale.header("sluis-mirror"), Some("stale"));
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
    let connections = accepted.load(Ordering::SeqCst);

    // ...the next ones don't try at all.
    let started = Instant::now();
    for _ in 0..5 {
        let again = layer.handle(get("/cargo/index/it/oa/itoa"));
        assert_eq!(again.body, b"index");
    }
    assert!(
        started.elapsed() < Duration::from_millis(150),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        connections,
        "no connection was opened"
    );
}

#[test]
fn a_name_never_seen_gets_a_clear_502_without_waiting() {
    let dir = TempDir::new("health-unseen");
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    let silent = Arc::new(AtomicBool::new(true));
    let (origin, _) = origin(silent);
    let layer = layer1(origin, mirror);
    let first = layer.handle(get("/cargo/index/no/ne/none"));
    assert_eq!(first.status, 502);
    let started = Instant::now();
    let second = layer.handle(get("/cargo/index/ot/he/other"));
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(second.status, 502);
    let text = String::from_utf8_lossy(&second.body);
    assert!(text.contains("not asking again"), "{text}");
}

#[test]
fn after_the_pause_the_origin_is_tried_again() {
    let dir = TempDir::new("health-probe");
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    let silent = Arc::new(AtomicBool::new(true));
    let (origin, _) = origin(Arc::clone(&silent));
    let layer = layer1(origin, mirror);
    assert_eq!(layer.handle(get("/cargo/index/it/oa/itoa")).status, 502);
    assert_eq!(
        layer.handle(get("/cargo/index/it/oa/itoa")).status,
        502,
        "left alone"
    );
    silent.store(false, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(700));
    let back = layer.handle(get("/cargo/index/it/oa/itoa"));
    assert_eq!((back.status, back.body.as_slice()), (200, &b"index"[..]));
}
