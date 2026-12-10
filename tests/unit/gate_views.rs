//! The gate's metadata views (E4-S2b, #104): a filtered view is kept per
//! package and answers an unchanged document without parsing or hashing it.
//! The numbers in `profile_a_big_packument` are for the PR; run it with
//! `cargo test --release --test unit profile_a_big_packument -- --ignored --nocapture`.

use sluis_core::gate::Gate;
use sluis_core::http::Limits;
use sluis_core::http::request::RequestHead;
use sluis_core::http::response::Response;
use sluis_core::http::server::serve;
use sluis_core::protocol::{LayerAddr, PROTOCOL_HEADER};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// `count` versions of `ms`, each padded to about `pad` bytes, all published
/// long ago.
fn packument(count: usize, pad: usize) -> Vec<u8> {
    let filler = "x".repeat(pad);
    let mut versions = Vec::new();
    let mut times = Vec::new();
    for i in 0..count {
        let v = format!("1.{}.{}", i / 100, i % 100);
        versions.push(format!(
            "\"{v}\":{{\"name\":\"ms\",\"version\":\"{v}\",\"description\":\"{filler}\",\"dist\":{{\"tarball\":\"https://registry.npmjs.org/ms/-/ms-{v}.tgz\",\"integrity\":\"sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==\"}}}}"
        ));
        times.push(format!("\"{v}\":\"2020-01-01T00:00:00.000Z\""));
    }
    format!(
        "{{\"name\":\"ms\",\"versions\":{{{}}},\"time\":{{{}}}}}",
        versions.join(","),
        times.join(",")
    )
    .into_bytes()
}

/// What layer 1 was asked.
#[derive(Clone, Default)]
struct Seen {
    total: Arc<AtomicUsize>,
    conditional: Arc<AtomicUsize>,
}

impl Seen {
    fn get(&self) -> (usize, usize) {
        (
            self.total.load(Ordering::SeqCst),
            self.conditional.load(Ordering::SeqCst),
        )
    }
}

/// A layer 1 stand-in serving `body` under the ETag `"o1"`, answering `304`
/// to a matching `If-None-Match`; counts requests and the bytes it sent.
fn layer1(body: Vec<u8>) -> (LayerAddr, Seen) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let seen = Seen::default();
    let count = seen.clone();
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), move |req| {
            count.total.fetch_add(1, Ordering::SeqCst);
            if req.header("if-none-match").is_some() {
                count.conditional.fetch_add(1, Ordering::SeqCst);
            }
            let matches = req.header("if-none-match") == Some("\"o1\"");
            Response {
                status: if matches { 304 } else { 200 },
                reason: if matches { "Not Modified" } else { "OK" }.to_string(),
                headers: vec![("ETag".to_string(), "\"o1\"".to_string())],
                body: if matches { Vec::new() } else { body.clone() },
            }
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

fn get(path: &str, etag: Option<&str>) -> RequestHead {
    let mut headers = vec![(PROTOCOL_HEADER.to_string(), "1".to_string())];
    if let Some(etag) = etag {
        headers.push(("If-None-Match".to_string(), etag.to_string()));
    }
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers,
    }
}

#[test]
#[ignore = "a measurement, not a test: run in release mode"]
fn profile_a_big_packument() {
    // `SLUIS_PROFILE_PACKUMENT=/path/typescript.json` measures a real one.
    let (name, body) = match std::env::var("SLUIS_PROFILE_PACKUMENT") {
        Ok(file) => {
            let path = std::path::Path::new(&file);
            let name = path
                .file_stem()
                .map_or_else(|| "ms".to_string(), |s| s.to_string_lossy().into_owned());
            (name, ok(std::fs::read(path)))
        }
        Err(_) => ("ms".to_string(), packument(3_200, 5_000)),
    };
    let size = body.len();
    let (addr, _) = layer1(body);
    let (_dir, book) = crate::book::test_book("gate-views-profile");
    let gate = Gate::in_front_of(addr, Limits::standard(), book);
    let path = format!("/npm/{name}");
    let started = Instant::now();
    let first = gate.handle(get(&path, None));
    println!(
        "PROFILE {name} {size} bytes: first request {:?}",
        started.elapsed()
    );
    assert_eq!(first.status, 200);
    let etag = first.header("etag").unwrap_or_default().to_string();
    let rounds = 20u32;
    let started = Instant::now();
    for _ in 0..rounds {
        assert_eq!(gate.handle(get(&path, Some(&etag))).status, 304);
    }
    let per = started.elapsed() / rounds;
    println!("PROFILE {name} {size} bytes: {per:?} per conditional request");
}

// == the views ================================================================

use sluis_core::book::Draft;
use sluis_core::hash::Sha256;
use sluis_core::model::NativeHash;
use sluis_core::policy::watch::Watched;
use sluis_core::record::State;
use sluis_core::registry::Registry;
use std::sync::atomic::AtomicI64;

const NOW: i64 = 1_700_000_000;
static CLOCK: AtomicI64 = AtomicI64::new(NOW);

fn clock() -> i64 {
    NOW
}

fn moving_clock() -> i64 {
    CLOCK.load(Ordering::SeqCst)
}

/// `ms` with an old `1.0.0` and a `2.0.0` published `age` seconds before `NOW`.
fn young(age: i64) -> Vec<u8> {
    let published = sluis_core::time::format_rfc3339(NOW.saturating_sub(age));
    format!(
        "{{\"name\":\"ms\",\"versions\":{{\"1.0.0\":{{\"version\":\"1.0.0\"}},\"2.0.0\":{{\"version\":\"2.0.0\"}}}},\"time\":{{\"1.0.0\":\"2020-01-01T00:00:00.000Z\",\"2.0.0\":\"{published}\"}}}}"
    )
    .into_bytes()
}

fn text(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn etag(r: &Response) -> String {
    r.header("etag").unwrap_or_default().to_string()
}

#[test]
fn an_unchanged_view_answers_a_conditional_request_from_layer_1s_304() {
    let (addr, seen) = layer1(young(10 * 86_400));
    let (_dir, book) = crate::book::test_book("views-304");
    let gate = Gate::in_front_of(addr, Limits::standard(), book).with_clock(clock);
    let first = gate.handle(get("/npm/ms", None));
    assert_eq!(first.status, 200);
    assert_eq!(seen.get(), (1, 0));
    // The same document again: layer 1 is asked with its own ETag, says 304,
    // and the view answers: the same body, the same ETag, and for a client
    // that has it, a 304.
    let again = gate.handle(get("/npm/ms", None));
    assert_eq!(
        (again.body.clone(), etag(&again)),
        (first.body.clone(), etag(&first))
    );
    assert_eq!(seen.get(), (2, 1));
    let unchanged = gate.handle(get("/npm/ms", Some(&etag(&first))));
    assert_eq!((unchanged.status, unchanged.body.len()), (304, 0));
    assert_eq!(etag(&unchanged), etag(&first));
    assert_eq!(seen.get(), (3, 2));
    // Another ETag gets the document.
    let other = gate.handle(get("/npm/ms", Some("\"other\"")));
    assert_eq!((other.status, other.body), (200, first.body));
}

#[test]
fn a_recall_changes_the_view_and_its_etag() {
    let index = "{\"name\":\"cfg-if\",\"vers\":\"1.0.0\",\"cksum\":\"aa\"}\n{\"name\":\"cfg-if\",\"vers\":\"1.0.1\",\"cksum\":\"bb\"}\n";
    let (addr, _) = layer1(index.as_bytes().to_vec());
    let (_dir, book) = crate::book::test_book("views-recall");
    let policy = ok(sluis_core::policy::parse("delay_days = 0\n"));
    let gate = Gate::in_front_of(addr, Limits::standard(), Arc::clone(&book))
        .with_policy(policy)
        .with_clock(clock);
    let path = "/cargo/index/cf/g-/cfg-if";
    let before = gate.handle(get(path, None));
    assert!(text(&before).contains("1.0.1"));
    // Served again from the view, until the book changes.
    assert_eq!(etag(&gate.handle(get(path, None))), etag(&before));
    let id = (
        Registry::Cargo,
        "cfg-if".to_string(),
        "1.0.1".to_string(),
        None,
    );
    ok(book.write(
        &id,
        Draft {
            sluis_sha256: Some(Sha256::of(b"x")),
            native: NativeHash::Cargo(Sha256::of(b"x")),
            upstream_url: "https://static.crates.io/x".to_string(),
            published_at: Some(1_600_000_000),
            licence: None,
            yanked: None,
            install_code: None,
            advisories: Vec::new(),
            informational: Default::default(),
            state: State::Recalled,
            reason: "test: recalled".to_string(),
        },
    ));
    let after = gate.handle(get(path, Some(&etag(&before))));
    assert_eq!(after.status, 200, "the old ETag no longer names the view");
    assert!(!text(&after).contains("1.0.1"), "{}", text(&after));
    assert_ne!(etag(&after), etag(&before));
    assert_eq!(gate.handle(get(path, Some(&etag(&after)))).status, 304);
}

#[test]
fn a_policy_reload_changes_the_view_and_its_etag() {
    let dir = crate::tmp::TempDir::new("views-policy");
    let file = dir.path().join("sluis-policy.toml");
    ok(std::fs::write(&file, "delay_days = 0\n"));
    let watched = Arc::new(ok(Watched::open(&file, true)));
    let (addr, _) = layer1(young(86_400));
    let (_book_dir, book) = crate::book::test_book("views-policy-book");
    let gate = Gate::in_front_of(addr, Limits::standard(), book)
        .with_watched_policy(watched)
        .with_clock(clock);
    let before = gate.handle(get("/npm/ms", None));
    assert!(text(&before).contains("2.0.0"));
    assert_eq!(etag(&gate.handle(get("/npm/ms", None))), etag(&before));
    // A stricter delay: the day-old version is held, whatever the view said.
    ok(std::fs::write(&file, "delay_days = 3\n\n"));
    let after = gate.handle(get("/npm/ms", Some(&etag(&before))));
    assert_eq!(after.status, 200);
    assert!(!text(&after).contains("2.0.0"), "{}", text(&after));
    assert_ne!(etag(&after), etag(&before));
}

#[test]
fn a_version_crossing_the_delay_changes_the_view_and_its_etag() {
    let (addr, seen) = layer1(young(3_600));
    let (_dir, book) = crate::book::test_book("views-delay");
    let policy = ok(sluis_core::policy::parse("delay_days = 1\n"));
    let gate = Gate::in_front_of(addr, Limits::standard(), book)
        .with_policy(policy)
        .with_clock(moving_clock);
    CLOCK.store(NOW, Ordering::SeqCst);
    let held = gate.handle(get("/npm/ms", None));
    assert!(!text(&held).contains("2.0.0"), "{}", text(&held));
    // Still inside the delay: the view stands. (The first view wrote the
    // hidden version's record, #426, so the second is built once more.)
    CLOCK.store(NOW + 3_600, Ordering::SeqCst);
    assert_eq!(etag(&gate.handle(get("/npm/ms", None))), etag(&held));
    assert_eq!(seen.get(), (2, 0));
    assert_eq!(etag(&gate.handle(get("/npm/ms", None))), etag(&held));
    assert_eq!(seen.get(), (3, 1));
    // The day passes (the version is 1 h old at NOW; 24 h from publication
    // is NOW + 23 h): the next request builds the view again.
    CLOCK.store(NOW + 23 * 3_600 + 1, Ordering::SeqCst);
    let released = gate.handle(get("/npm/ms", Some(&etag(&held))));
    assert_eq!(released.status, 200);
    assert!(text(&released).contains("2.0.0"), "{}", text(&released));
    assert_ne!(etag(&released), etag(&held));
    CLOCK.store(NOW, Ordering::SeqCst);
}

#[test]
fn a_version_hidden_by_the_delay_is_recorded_once_and_forgotten_when_released() {
    use sluis_core::record::State;
    use sluis_core::registry::Registry;
    // Its own clock: the other tests move the shared one while they run in parallel.
    static HIDDEN_CLOCK: AtomicI64 = AtomicI64::new(NOW);
    fn hidden_clock() -> i64 {
        HIDDEN_CLOCK.load(Ordering::SeqCst)
    }
    let (addr, _) = layer1(young(3_600));
    let (_dir, book) = crate::book::test_book("views-hidden-record");
    let policy = ok(sluis_core::policy::parse("delay_days = 1\n"));
    let gate = Gate::in_front_of(addr, Limits::standard(), Arc::clone(&book))
        .with_policy(policy)
        .with_clock(hidden_clock);
    HIDDEN_CLOCK.store(NOW, Ordering::SeqCst);
    let id = (Registry::Npm, "ms".to_string(), "2.0.0".to_string(), None);
    assert!(book.record(&id).is_none());
    // Listing alone, no download, records the hidden version.
    assert!(!text(&gate.handle(get("/npm/ms", None))).contains("2.0.0"));
    let record = ok(book.record(&id).ok_or("no record"));
    assert_eq!(record.state, State::Quarantined);
    assert!(record.reason.starts_with("policy: "), "{}", record.reason);
    // Asked again, nothing is rewritten.
    let _ = gate.handle(get("/npm/ms", None));
    let again = ok(book.record(&id).ok_or("no record"));
    assert_eq!(again.revision, record.revision);
    // The delay passes: the record goes, and the version is listed.
    HIDDEN_CLOCK.store(NOW + 23 * 3_600 + 1, Ordering::SeqCst);
    assert!(text(&gate.handle(get("/npm/ms", None))).contains("2.0.0"));
    assert!(book.record(&id).is_none());
    HIDDEN_CLOCK.store(NOW, Ordering::SeqCst);
}

#[test]
#[ignore = "a measurement, not a test: run in release mode"]
fn profile_layer_3_over_a_big_packument() {
    use sluis_core::downstream::Downstream;
    let (name, body) = match std::env::var("SLUIS_PROFILE_PACKUMENT") {
        Ok(file) => {
            let path = std::path::Path::new(&file);
            let name = path
                .file_stem()
                .map_or_else(|| "ms".to_string(), |s| s.to_string_lossy().into_owned());
            (name, ok(std::fs::read(path)))
        }
        Err(_) => ("ms".to_string(), packument(3_200, 5_000)),
    };
    let size = body.len();
    let (addr, _) = layer1(body);
    let (_dir, book) = crate::book::test_book("gate-views-profile-3");
    let gate = Arc::new(Gate::in_front_of(addr, Limits::standard(), book));
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || serve(listener, Limits::standard(), move |req| gate.handle(req)));
    let public = LayerAddr {
        host: "127.0.0.1".to_string(),
        port: 7271,
    };
    let layer3 = Downstream::in_front_of(
        LayerAddr {
            host: "127.0.0.1".to_string(),
            port,
        },
        public,
        Limits::standard(),
    );
    let request = RequestHead {
        method: "GET".to_string(),
        path: format!("/npm/{name}"),
        headers: Vec::new(),
    };
    assert_eq!(layer3.handle(request.clone()).status, 200);
    let rounds = 10u32;
    let started = Instant::now();
    for _ in 0..rounds {
        assert_eq!(layer3.handle(request.clone()).status, 200);
    }
    let per = started.elapsed() / rounds;
    println!("PROFILE layer 3 {name} {size} bytes: {per:?} per unconditional request");
}
