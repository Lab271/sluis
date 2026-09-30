//! Layer 1 asks for metadata compressed and undoes it (E3-S11): the mirror
//! and the layers above see the plain document; artifacts are never asked for
//! compressed; a bad or oversized stream is a refusal.

use crate::tmp::TempDir;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::serve;
use sluis_core::http::tls::TlsClient;
use sluis_core::mirror::{Kind, Mirror};
use sluis_core::protocol::PROTOCOL_HEADER;
use sluis_core::registry::Registry;
use sluis_core::upstream::{Origin, Upstream};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const HELLO_GZ: &[u8] = include_bytes!("../fixtures/gzip/hello.gz");
const BOMB_GZ: &[u8] = include_bytes!("../fixtures/gzip/bomb.gz");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// An origin that answers with `body` and `encoding` as its Content-Encoding
/// whenever asked for gzip, and records the Accept-Encoding it was sent.
fn origin(body: &'static [u8], encoding: &'static str) -> (Origin, Arc<Mutex<Vec<String>>>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&asked);
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            let wants = req.header("accept-encoding").unwrap_or("").to_string();
            if let Ok(mut a) = record.lock() {
                a.push(wants.clone());
            }
            let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            if wants.contains("gzip") {
                headers.push(("Content-Encoding".to_string(), encoding.to_string()));
            }
            Response {
                status: 200,
                reason: "OK".to_string(),
                headers,
                body: if wants.contains("gzip") {
                    body.to_vec()
                } else {
                    b"plain".to_vec()
                },
            }
        })
    });
    (
        ok(Origin::parse(&format!("http://127.0.0.1:{port}"))),
        asked,
    )
}

fn layer1(origin: Origin, mirror: Mirror, max_body: usize) -> Upstream {
    let limits = Limits {
        max_body_bytes: max_body,
        ..Limits::standard()
    };
    Upstream::public(ok(TlsClient::with_mozilla_roots()), limits)
        .with_origin(Registry::Npm, origin)
        .with_mirror(mirror)
}

fn get(path: &str) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: vec![(PROTOCOL_HEADER.to_string(), "1".to_string())],
    }
}

#[test]
fn metadata_is_asked_for_compressed_and_kept_plain() {
    let dir = TempDir::new("gzip-plain");
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    let (origin, asked) = origin(HELLO_GZ, "gzip");
    let layer = layer1(origin, mirror.clone(), 1 << 20);
    let r = layer.handle(get("/npm/ms"));
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"{\"name\":\"ms\"}\n".repeat(50));
    assert_eq!(
        r.header("content-encoding"),
        None,
        "the coding does not travel up"
    );
    assert_eq!(ok(asked.lock()).clone(), ["gzip"]);
    // The mirror holds the document, not the compressed stream.
    let key = "/npm/ms\naccept:";
    let kept = ok(mirror.get(Kind::Metadata, Registry::Npm, key));
    assert_eq!(
        kept.map(|e| e.body),
        Some(b"{\"name\":\"ms\"}\n".repeat(50))
    );
}

#[test]
fn artifacts_are_never_asked_for_compressed() {
    let dir = TempDir::new("gzip-artifact");
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    let (origin, asked) = origin(HELLO_GZ, "gzip");
    let r = layer1(origin, mirror, 1 << 20).handle(get("/npm/ms/-/ms-2.1.3.tgz"));
    assert_eq!((r.status, r.body.as_slice()), (200, &b"plain"[..]));
    assert_eq!(ok(asked.lock()).clone(), ["identity"]);
}

#[test]
fn a_gzip_bomb_and_a_broken_stream_are_refused() {
    for (body, why) in [
        (BOMB_GZ, "size limit"),
        (
            HELLO_GZ.get(..HELLO_GZ.len() - 3).unwrap_or_default(),
            "not valid gzip",
        ),
    ] {
        let dir = TempDir::new("gzip-bad");
        let mirror = ok(Mirror::open(dir.path().to_path_buf()));
        let (origin, _) = origin(body, "gzip");
        let r = layer1(origin, mirror.clone(), 1024 * 1024).handle(get("/npm/ms"));
        assert_eq!(r.status, 502, "{why}");
        assert!(
            String::from_utf8_lossy(&r.body).contains(why),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert!(ok(mirror.get(Kind::Metadata, Registry::Npm, "/npm/ms\naccept:")).is_none());
    }
}

#[test]
fn a_coding_nobody_asked_for_is_refused() {
    let dir = TempDir::new("gzip-br");
    let mirror = ok(Mirror::open(dir.path().to_path_buf()));
    let (origin, _) = origin(HELLO_GZ, "br");
    let r = layer1(origin, mirror, 1 << 20).handle(get("/npm/ms"));
    assert_eq!(r.status, 502);
    assert!(String::from_utf8_lossy(&r.body).contains("content coding"));
}
