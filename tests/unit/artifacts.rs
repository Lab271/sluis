//! Layers 2 and 3 on the artifact path (E2-S2, E2-S3, E2-S4), each against a
//! stand-in neighbour that serves the real fixtures, so verification, the
//! store, offline mode and the guard run in-process.

use sluis_core::downstream::{CACHE_HEADER, Downstream, STORE_ERROR_HEADER};
use sluis_core::gate::{Gate, INCIDENT_HEADER};
use sluis_core::guard::Guard;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::{serve, text};
use sluis_core::protocol::{LayerAddr, PROTOCOL_HEADER};
use sluis_core::references::{ArtifactKey, References};
use sluis_core::store::Store;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const CFG_IF_INDEX: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if.index");
const CFG_IF_CRATE: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if-1.0.0.crate");
const MS_PACKUMENT: &[u8] = include_bytes!("../fixtures/registry/npm/ms.json");
const MS_TARBALL: &[u8] = include_bytes!("../fixtures/registry/npm/ms-2.1.3.tgz");

const CARGO_INDEX: &str = "/cargo/index/cf/g-/cfg-if";
const CARGO_DOWNLOAD: &str = "/cargo/dl/cfg-if/1.0.0/download";
const NPM_PACKUMENT: &str = "/npm/ms";
const NPM_TARBALL: &str = "/npm/ms/-/ms-2.1.3.tgz";
const TOKEN: &str = "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11";

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn some<T>(o: Option<T>) -> T {
    match o {
        Some(v) => v,
        None => unreachable!("expected a value"),
    }
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

fn tampered(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.push(0);
    out
}

/// What the stand-in serves for the artifacts.
#[derive(Clone, Copy, PartialEq)]
enum Serves {
    Genuine,
    Tampered,
    /// Genuine artifacts, but the metadata is a 404.
    NoMetadata,
}

/// A neighbour that serves the fixtures and records every path it is asked.
struct StandIn {
    addr: LayerAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl StandIn {
    fn start(serves: Serves) -> StandIn {
        let listener = ok(TcpListener::bind("127.0.0.1:0"));
        let port = ok(listener.local_addr()).port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            serve(listener, Limits::standard(), move |req| {
                if let Ok(mut s) = record.lock() {
                    s.push(req.path.clone());
                }
                answer(serves, &req.path)
            })
        });
        StandIn {
            addr: LayerAddr {
                host: "127.0.0.1".to_string(),
                port,
            },
            seen,
        }
    }

    fn count(&self, path: &str) -> usize {
        ok(self.seen.lock()).iter().filter(|p| *p == path).count()
    }
}

fn bytes_response(bytes: Vec<u8>) -> Response {
    Response {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: bytes,
    }
}

fn answer(serves: Serves, path: &str) -> Response {
    let artifact = |genuine: &[u8]| match serves {
        Serves::Tampered => bytes_response(tampered(genuine)),
        _ => bytes_response(genuine.to_vec()),
    };
    let metadata = |genuine: &[u8]| match serves {
        Serves::NoMetadata => text(404, "Not Found", "no metadata\n"),
        _ => bytes_response(genuine.to_vec()),
    };
    match path {
        CARGO_INDEX => metadata(CFG_IF_INDEX),
        CARGO_DOWNLOAD => artifact(CFG_IF_CRATE),
        NPM_PACKUMENT => metadata(MS_PACKUMENT),
        NPM_TARBALL => artifact(MS_TARBALL),
        _ => text(404, "Not Found", "nothing here\n"),
    }
}

fn request(path: &str) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: vec![
            ("Host".to_string(), "127.0.0.1:7271".to_string()),
            (PROTOCOL_HEADER.to_string(), "1".to_string()),
        ],
    }
}

fn with_header(mut req: RequestHead, name: &str, value: &str) -> RequestHead {
    req.headers.push((name.to_string(), value.to_string()));
    req
}

fn public() -> LayerAddr {
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port: 7271,
    }
}

fn dead_addr() -> LayerAddr {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    drop(listener);
    LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    }
}

fn gate(serves: Serves) -> (Gate, StandIn) {
    let upstream = StandIn::start(serves);
    let (_dir, book) = crate::book::test_book("artifacts-gate");
    let gate = Gate::in_front_of(upstream.addr.clone(), Limits::standard(), book);
    (gate, upstream)
}

fn downstream(serves: Serves) -> (Downstream, StandIn) {
    let gate = StandIn::start(serves);
    let layer3 = Downstream::in_front_of(gate.addr.clone(), public(), Limits::standard());
    (layer3, gate)
}

/// A store in its own temp directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let dir = ok(std::env::temp_dir().canonicalize())
            .join(format!("sluis-artifacts-{tag}-{}", std::process::id()));
        if dir.exists() {
            ok(std::fs::remove_dir_all(&dir));
        }
        TempDir(dir)
    }

    fn store(&self) -> Store {
        ok(Store::open(self.0.clone()))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {}
    }
}

// == layer 2, the gate ======================================================

#[test]
fn the_gate_passes_genuine_artifacts_and_asks_for_metadata_itself() {
    for (artifact, metadata, genuine) in [
        (CARGO_DOWNLOAD, CARGO_INDEX, CFG_IF_CRATE),
        (NPM_TARBALL, NPM_PACKUMENT, MS_TARBALL),
    ] {
        let (gate, upstream) = gate(Serves::Genuine);
        let response = gate.handle(request(artifact));
        assert_eq!(response.status, 200, "{}", body(&response));
        assert_eq!(response.body, genuine);
        assert!(response.header(INCIDENT_HEADER).is_none());
        assert_eq!(upstream.count(metadata), 1, "the gate fetched the metadata");
    }
}

#[test]
fn the_gate_remembers_metadata_it_passed() {
    let (gate, upstream) = gate(Serves::Genuine);
    let meta = gate.handle(request(CARGO_INDEX));
    assert_eq!(meta.status, 200);
    assert_eq!(meta.body, CFG_IF_INDEX);
    let artifact = gate.handle(request(CARGO_DOWNLOAD));
    assert_eq!(artifact.status, 200);
    assert_eq!(upstream.count(CARGO_INDEX), 1, "no second metadata fetch");
}

#[test]
fn the_gate_refuses_a_tampered_artifact_as_an_incident() {
    for artifact in [CARGO_DOWNLOAD, NPM_TARBALL] {
        let (gate, _upstream) = gate(Serves::Tampered);
        let response = gate.handle(request(artifact));
        assert_ne!(response.status, 200);
        assert!(body(&response).contains("doesn't match its published hash"));
        assert!(response.header(INCIDENT_HEADER).is_some());
    }
}

#[test]
fn the_gate_refuses_an_artifact_without_a_published_hash() {
    let (gate, _upstream) = gate(Serves::NoMetadata);
    let response = gate.handle(request(NPM_TARBALL));
    assert_ne!(response.status, 200);
    assert!(response.header(INCIDENT_HEADER).is_some());
}

#[test]
fn the_gate_passes_other_answers_back_unchanged() {
    let (gate, _upstream) = gate(Serves::Genuine);
    let missing = gate.handle(request("/cargo/index/zz/zz/zzzz"));
    assert_eq!(missing.status, 404);
    let elsewhere = gate.handle(request("/pypi/simple/x"));
    assert_eq!(elsewhere.status, 404);
}

#[test]
fn the_gate_refuses_what_it_cannot_serve() {
    let (gate, _upstream) = gate(Serves::Genuine);
    let mut post = request(CARGO_INDEX);
    post.method = "POST".to_string();
    assert_ne!(gate.handle(post).status, 200);
    let mut no_version = request(CARGO_INDEX);
    no_version.headers.retain(|(k, _)| k != PROTOCOL_HEADER);
    assert_ne!(gate.handle(no_version).status, 200);

    let (_dir, book) = crate::book::test_book("artifacts-dead");
    let unreachable = Gate::in_front_of(dead_addr(), Limits::standard(), book);
    let response = unreachable.handle(request(CARGO_INDEX));
    assert_eq!(response.status, 502);
    assert!(body(&response).contains("unreachable"));
}

#[test]
fn the_gate_presents_its_token_to_layer_one() {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            if let Ok(mut s) = record.lock() {
                s.push(req.header("authorization").map(str::to_string));
            }
            text(200, "OK", "x")
        })
    });
    let addr = LayerAddr {
        host: "127.0.0.1".to_string(),
        port,
    };
    let (_dir, book) = crate::book::test_book("artifacts-token");
    let gate = Gate::in_front_of(addr, Limits::standard(), book).with_token("tok".to_string());
    assert_eq!(gate.handle(request("/npm/x")).status, 200);
    assert_eq!(*ok(seen.lock()), vec![Some("tok".to_string())]);
}

// == layer 3, downstream ====================================================

#[test]
fn downstream_verifies_artifacts_from_the_gate_without_a_store() {
    for (artifact, genuine) in [(CARGO_DOWNLOAD, CFG_IF_CRATE), (NPM_TARBALL, MS_TARBALL)] {
        let (layer3, _gate) = downstream(Serves::Genuine);
        let response = layer3.handle(request(artifact));
        assert_eq!(response.status, 200, "{}", body(&response));
        assert_eq!(response.body, genuine);
        assert_eq!(response.header(CACHE_HEADER), Some("miss"));
    }
}

#[test]
fn downstream_refuses_what_fails_verification() {
    for artifact in [CARGO_DOWNLOAD, NPM_TARBALL] {
        let (layer3, _gate) = downstream(Serves::Tampered);
        let response = layer3.handle(request(artifact));
        assert_ne!(response.status, 200);
        assert!(body(&response).contains("doesn't match its published hash"));
    }
    let (layer3, _gate) = downstream(Serves::NoMetadata);
    let response = layer3.handle(request(NPM_TARBALL));
    assert_ne!(response.status, 200);
    assert!(response.header(CACHE_HEADER).is_none());
}

#[test]
fn downstream_passes_the_gates_errors_on_and_explains_an_unreachable_gate() {
    let (layer3, _gate) = downstream(Serves::Genuine);
    assert_eq!(layer3.handle(request("/npm/absent")).status, 404);
    assert_eq!(
        layer3
            .handle(request("/npm/absent/-/absent-1.0.0.tgz"))
            .status,
        404
    );

    let lonely = Downstream::in_front_of(dead_addr(), public(), Limits::standard());
    let response = lonely.handle(request(NPM_PACKUMENT));
    assert_eq!(response.status, 502);
    assert!(body(&response).contains("unreachable"));
}

#[test]
fn downstream_answers_locally_and_refuses_bad_requests() {
    let (layer3, gate) = downstream(Serves::Genuine);
    let config = layer3.handle(request("/cargo/index/config.json"));
    assert_eq!(config.status, 200);
    assert!(body(&config).contains("/cargo/dl"));
    assert!(gate.seen.lock().map(|s| s.is_empty()).unwrap_or(false));

    let guarded = layer3.clone().with_guard(Guard::new(TOKEN.to_string()));
    assert!(body(&guarded.handle(request("/cargo/index/config.json"))).contains("auth-required"));
    assert_eq!(guarded.handle(request(NPM_PACKUMENT)).status, 401);
    let authorised = with_header(request(NPM_PACKUMENT), "Authorization", TOKEN);
    assert_eq!(guarded.handle(authorised).status, 200);
    let foreign = with_header(request(NPM_PACKUMENT), "Host", "evil.example");
    assert_ne!(guarded.handle(foreign).status, 200);
}

#[test]
fn downstream_serves_a_second_request_from_the_store() {
    for (artifact, metadata, genuine) in [
        (CARGO_DOWNLOAD, CARGO_INDEX, CFG_IF_CRATE),
        (NPM_TARBALL, NPM_PACKUMENT, MS_TARBALL),
    ] {
        let dir = TempDir::new("hit");
        let (layer3, gate) = downstream(Serves::Genuine);
        let layer3 = layer3.with_store(dir.store());
        let first = layer3.handle(request(artifact));
        assert_eq!(first.header(CACHE_HEADER), Some("miss"));
        assert!(first.header(STORE_ERROR_HEADER).is_none());
        let second = layer3.handle(request(artifact));
        assert_eq!(second.header(CACHE_HEADER), Some("hit"));
        assert_eq!(second.body, genuine);
        assert_eq!(
            gate.count(artifact),
            1,
            "the second one never left the store"
        );
        assert_eq!(gate.count(metadata), 1);
    }
}

#[test]
fn downstream_reports_a_store_that_cannot_be_written() {
    let dir = TempDir::new("broken");
    let (layer3, _gate) = downstream(Serves::Genuine);
    let layer3 = layer3.with_store(dir.store());
    ok(std::fs::remove_dir_all(&dir.0));

    let metadata = layer3.handle(request(NPM_PACKUMENT));
    assert_eq!(metadata.status, 200);
    assert!(metadata.header(STORE_ERROR_HEADER).is_some());

    let artifact = layer3.handle(request(CARGO_DOWNLOAD));
    assert_eq!(artifact.status, 200, "the bytes are still good");
    assert_eq!(artifact.body, CFG_IF_CRATE);
    assert!(artifact.header(STORE_ERROR_HEADER).is_some());
}

#[test]
fn offline_downstream_serves_only_what_the_store_and_references_hold() {
    let dir = TempDir::new("offline");
    let (online, gate) = downstream(Serves::Genuine);
    let online = online.with_store(dir.store());
    assert_eq!(online.handle(request(NPM_TARBALL)).status, 200);
    assert_eq!(online.handle(request(CARGO_INDEX)).status, 200);
    let seen_before = ok(gate.seen.lock()).len();

    // References as `sluis prefetch` would have written them.
    let references_file = dir.0.join("references");
    let references = References::default();
    let key = ArtifactKey {
        registry: sluis_core::registry::Registry::Npm,
        package: "ms".to_string(),
        artifact: "ms-2.1.3.tgz".to_string(),
    };
    let native = some(
        sluis_core::registry::npm::tarball_integrities(&ok(sluis_core::json::parse(MS_PACKUMENT)))
            .ok()
            .and_then(|e| e.into_iter().next().map(|(_, h)| h)),
    );
    references.insert(key, native);
    ok(references.save(&references_file));
    let references = ok(References::load(&references_file));
    assert_eq!(references.entries().len(), 1);

    let offline = Downstream::in_front_of(dead_addr(), public(), Limits::standard())
        .with_store(dir.store())
        .offline(references);
    let tarball = offline.handle(request(NPM_TARBALL));
    assert_eq!(tarball.status, 200);
    assert_eq!(tarball.header(CACHE_HEADER), Some("offline"));
    assert_eq!(tarball.body, MS_TARBALL);

    let index = offline.handle(request(CARGO_INDEX));
    assert_eq!(index.status, 200);
    assert_eq!(index.header("content-type"), Some("text/plain"));
    let packument = offline.handle(request(NPM_PACKUMENT));
    assert_eq!(packument.header("content-type"), Some("application/json"));

    // Referenced by nobody, or never kept: refused with the way out.
    let uncached_artifact = offline.handle(request(CARGO_DOWNLOAD));
    assert_ne!(uncached_artifact.status, 200);
    assert!(body(&uncached_artifact).contains("offline"));
    let uncached_metadata = offline.handle(request("/npm/left-pad"));
    assert_ne!(uncached_metadata.status, 200);
    assert_eq!(ok(gate.seen.lock()).len(), seen_before, "no gate contact");

    let no_store = Downstream::in_front_of(dead_addr(), public(), Limits::standard())
        .offline(References::default());
    assert_ne!(no_store.handle(request(NPM_TARBALL)).status, 200);
    assert_ne!(no_store.handle(request(NPM_PACKUMENT)).status, 200);
}

/// A neighbour whose `/npm/ms` is `packument` under `etag`, which the test
/// changes between requests; the tarball is always the genuine one.
/// What the changing gate serves `/npm/ms` as: a body and its ETag.
type Serving = Arc<Mutex<(Vec<u8>, String)>>;

fn changing_gate() -> (LayerAddr, Serving) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let current = Arc::new(Mutex::new((MS_PACKUMENT.to_vec(), "\"g1\"".to_string())));
    let serving = Arc::clone(&current);
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            if req.path == NPM_TARBALL {
                return bytes_response(MS_TARBALL.to_vec());
            }
            let (body, etag) = ok(serving.lock()).clone();
            let mut response = bytes_response(body);
            response.headers.push(("ETag".to_string(), etag));
            response
        })
    });
    (
        LayerAddr {
            host: "127.0.0.1".to_string(),
            port,
        },
        current,
    )
}

/// `MS_PACKUMENT` with every integrity changed, so no tarball matches it.
fn packument_with_other_hashes() -> Vec<u8> {
    const MARK: &str = "sha512-";
    let text = String::from_utf8_lossy(MS_PACKUMENT).into_owned();
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find(MARK) {
        let (head, tail) = rest.split_at(at.saturating_add(MARK.len()));
        out.push_str(head);
        let first = some(tail.chars().next());
        out.push(if first == 'A' { 'B' } else { 'A' });
        rest = &tail[first.len_utf8()..];
    }
    out.push_str(rest);
    out.into_bytes()
}

#[test]
fn downstream_reads_the_references_of_a_document_once_per_etag() {
    let (gate, current) = changing_gate();
    let layer3 = Downstream::in_front_of(gate, public(), Limits::standard());
    assert_eq!(layer3.handle(request(NPM_PACKUMENT)).status, 200);

    // The same ETag again names the same document, already read: whatever the
    // body says now isn't read again, so the genuine tarball still verifies.
    ok(current.lock()).0 = packument_with_other_hashes();
    assert_eq!(layer3.handle(request(NPM_PACKUMENT)).status, 200);
    let kept = layer3.handle(request(NPM_TARBALL));
    assert_eq!(kept.status, 200, "{}", body(&kept));

    // Another ETag is another document, and is read: its hashes replace the
    // old ones, so the genuine tarball no longer matches.
    ok(current.lock()).1 = "\"g2\"".to_string();
    assert_eq!(layer3.handle(request(NPM_PACKUMENT)).status, 200);
    let changed = layer3.handle(request(NPM_TARBALL));
    assert_ne!(changed.status, 200);
    assert!(body(&changed).contains("doesn't match its published hash"));
}
