//! OSV advisories for `sluis audit` (E2b-S3, spec 001 Req 10): a committed
//! OSV fixture served by a local stand-in, so the results are deterministic.

// The stand-in OSV below is a throwaway socket server whose failures should
// fail the test loudly; the library code under test is held to the workspace
// lints.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use
)]

use sluis_core::json::{self, Value};
use sluis_core::model::{LockSource, LockfileEntry};
use sluis_core::osv::{self, BATCH_SIZE, Endpoint, OsvError, Verdict, db};
use sluis_core::policy::Severity;
use sluis_core::registry::Registry;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAL: &str = include_str!("../fixtures/osv/vulns/MAL-2026-0001.json");
const MS_HIGH: &str = include_str!("../fixtures/osv/vulns/GHSA-ms00-high0-0001.json");
const MS_WITHDRAWN: &str = include_str!("../fixtures/osv/vulns/GHSA-ms00-wthd0-0002.json");
const PAGE_1: &str = include_str!("../fixtures/osv/vulns/GHSA-page-0000-0001.json");
const PAGE_2: &str = include_str!("../fixtures/osv/vulns/GHSA-page-0000-0002.json");
/// The same advisories, as OSV's bulk data (built from the JSON above).
const CRATES_ZIP: &[u8] = include_bytes!("../fixtures/osv/crates.io/all.zip");
const NPM_ZIP: &[u8] = include_bytes!("../fixtures/osv/npm/all.zip");

/// A local OSV: `querybatch` and `vulns/{id}` over the fixture, and the size
/// of every batch it was sent.
struct FakeOsv {
    port: u16,
    batches: Arc<Mutex<Vec<usize>>>,
    stop: Arc<AtomicBool>,
}

impl FakeOsv {
    /// `mode` `None` answers from the fixture; `Some(status)` answers every
    /// request with that status and a body OSV would never send.
    fn start(mode: Option<u16>) -> FakeOsv {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let batches = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (b, s) = (Arc::clone(&batches), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let b = Arc::clone(&b);
                        std::thread::spawn(move || serve(stream, mode, &b));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        FakeOsv {
            port,
            batches,
            stop,
        }
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint::plain("127.0.0.1", self.port)
    }

    fn batch_sizes(&self) -> Vec<usize> {
        self.batches.lock().expect("lock").clone()
    }
}

impl Drop for FakeOsv {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn serve(mut stream: TcpStream, mode: Option<u16>, batches: &Mutex<Vec<usize>>) {
    let _ = stream.set_nonblocking(false);
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let length = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    while raw.len() < head_end + length {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    let body = &raw[head_end..head_end + length];
    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
    let (status, answer) = match mode {
        Some(status) => (status, b"not what OSV sends".to_vec()),
        None => route(&path, body, batches),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nLast-Modified: Tue, 01 Sep 2026 00:00:00 GMT\r\nConnection: close\r\n\r\n",
        answer.len()
    );
    let _ = stream.write_all(&answer);
}

fn route(path: &str, body: &[u8], batches: &Mutex<Vec<usize>>) -> (u16, Vec<u8>) {
    match path {
        "/crates.io/all.zip" => return (200, CRATES_ZIP.to_vec()),
        "/npm/all.zip" => return (200, NPM_ZIP.to_vec()),
        _ => {}
    }
    if path == "/v1/querybatch" {
        let doc = json::parse(body).expect("json body");
        let Some(Value::Array(queries)) = doc.get("queries") else {
            return (400, b"no queries".to_vec());
        };
        batches.lock().expect("lock").push(queries.len());
        let results: Vec<String> = queries.iter().map(answer_query).collect();
        return (
            200,
            format!("{{\"results\":[{}]}}", results.join(",")).into_bytes(),
        );
    }
    let id = path.strip_prefix("/v1/vulns/").unwrap_or("");
    let found = [
        ("MAL-2026-0001", MAL),
        ("GHSA-ms00-high0-0001", MS_HIGH),
        ("GHSA-ms00-wthd0-0002", MS_WITHDRAWN),
        ("GHSA-page-0000-0001", PAGE_1),
        ("GHSA-page-0000-0002", PAGE_2),
    ]
    .into_iter()
    .find(|(known, _)| *known == id);
    match found {
        Some((_, doc)) => (200, doc.as_bytes().to_vec()),
        None => (404, b"{}".to_vec()),
    }
}

/// The IDs OSV would list for one query (IDs and `modified` only).
fn answer_query(query: &Value) -> String {
    let name = query
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let version = query.get("version").and_then(Value::as_str).unwrap_or("");
    let token = query.get("page_token").and_then(Value::as_str);
    let vuln = |id: &str| format!("{{\"id\":\"{id}\",\"modified\":\"2026-09-01T00:00:00Z\"}}");
    match (name, token) {
        ("evil-crate", _) => format!("{{\"vulns\":[{}]}}", vuln("MAL-2026-0001")),
        // OSV matches versions: ms 2.1.4 is past the fix.
        ("ms", _) if version == "2.1.3" => format!(
            "{{\"vulns\":[{},{}]}}",
            vuln("GHSA-ms00-wthd0-0002"),
            vuln("GHSA-ms00-high0-0001")
        ),
        ("paged", None) => format!(
            "{{\"vulns\":[{}],\"next_page_token\":\"page-2\"}}",
            vuln("GHSA-page-0000-0001")
        ),
        ("paged", Some(_)) => format!("{{\"vulns\":[{}]}}", vuln("GHSA-page-0000-0002")),
        _ => "{}".to_string(),
    }
}

fn locked(registry: Registry, name: &str, version: &str) -> (Registry, LockfileEntry) {
    (
        registry,
        LockfileEntry {
            name: name.to_string(),
            version: version.to_string(),
            native_hash: None,
            source: LockSource::Registry {
                url: "https://example.invalid/".to_string(),
            },
        },
    )
}

#[test]
fn standalone_mode() {
    let osv = FakeOsv::start(None);
    let lock = [
        locked(Registry::Cargo, "evil-crate", "0.1.0"),
        locked(Registry::Npm, "ms", "2.1.3"),
        locked(Registry::Cargo, "clean", "1.0.0"),
    ];
    let findings = osv::audit_online(&osv.endpoint(), &lock, None).expect("audit");
    let seen: Vec<_> = findings
        .iter()
        .map(|f| (f.name.as_str(), f.advisory.id.as_str(), f.verdict))
        .collect();
    assert_eq!(
        seen,
        [
            ("evil-crate", "MAL-2026-0001", Verdict::Fails),
            ("ms", "GHSA-ms00-high0-0001", Verdict::Reported),
        ],
        "malware fails whatever the threshold; the withdrawn advisory is dropped"
    );
    let strict = osv::audit_online(&osv.endpoint(), &lock, Some(Severity::High)).expect("audit");
    assert_eq!(
        strict
            .iter()
            .filter(|f| f.verdict == Verdict::Fails)
            .count(),
        2,
        "a HIGH advisory fails at a HIGH threshold"
    );
}

#[test]
fn paginated_results_are_followed_and_large_batches_chunked() {
    let osv = FakeOsv::start(None);
    let mut lock = vec![locked(Registry::Cargo, "paged", "1.0.0")];
    for i in 0..(BATCH_SIZE * 2) {
        lock.push(locked(Registry::Cargo, &format!("clean-{i}"), "1.0.0"));
    }
    let findings = osv::audit_online(&osv.endpoint(), &lock, None).expect("audit");
    let ids: Vec<_> = findings.iter().map(|f| f.advisory.id.as_str()).collect();
    assert_eq!(ids, ["GHSA-page-0000-0001", "GHSA-page-0000-0002"]);
    assert_eq!(
        findings
            .iter()
            .map(|f| f.advisory.severity)
            .collect::<Vec<_>>(),
        [None, Some(Severity::Low)],
        "an advisory without a label has unknown severity, and is reported"
    );
    assert_eq!(osv.batch_sizes(), [BATCH_SIZE, BATCH_SIZE, 1, 1]);
}

#[test]
fn non_registry_entries_are_not_asked_about() {
    let osv = FakeOsv::start(None);
    let (registry, mut entry) = locked(Registry::Cargo, "evil-crate", "0.1.0");
    entry.source = LockSource::NonRegistry {
        source: "git+https://example.invalid/evil".to_string(),
    };
    let findings = osv::audit_online(&osv.endpoint(), &[(registry, entry)], None).expect("audit");
    assert!(findings.is_empty());
    assert!(osv.batch_sizes().is_empty());
}

#[test]
fn a_network_failure_fails_the_audit_closed() {
    let lock = [locked(Registry::Cargo, "evil-crate", "0.1.0")];
    // Nothing listens: bind to learn a free port, then let it go.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let down = osv::audit_online(&Endpoint::plain("127.0.0.1", port), &lock, None);
    assert!(matches!(down, Err(OsvError::Network(_))), "{down:?}");
    for status in [500u16, 429] {
        let osv = FakeOsv::start(Some(status));
        let err = osv::audit_online(&osv.endpoint(), &lock, None);
        assert!(
            matches!(err, Err(OsvError::Status { status: s, .. }) if s == status),
            "{err:?}"
        );
    }
    let osv = FakeOsv::start(Some(200));
    let garbled = osv::audit_online(&osv.endpoint(), &lock, None);
    assert!(
        matches!(garbled, Err(OsvError::Malformed(_))),
        "{garbled:?}"
    );
}

/// Against the real api.osv.dev, so it needs the network: `make test-slow`.
/// `MAL-` advisories are not asserted on (they come and go); the point is
/// that the real service's answers parse and a known-bad version is found.
#[test]
#[ignore = "needs the network"]
fn live_osv_finds_a_known_advisory() {
    // lodash 4.17.15 has long-standing prototype-pollution advisories.
    let lock = [locked(Registry::Npm, "lodash", "4.17.15")];
    let findings = osv::audit_online(&Endpoint::osv(), &lock, Some(Severity::High))
        .expect("api.osv.dev answers");
    assert!(!findings.is_empty(), "lodash 4.17.15 has advisories");
}

/// A fresh directory under the system temp dir.
fn temp_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sluis-osv-{tag}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("create");
    dir
}

fn fixture_lock() -> Vec<(Registry, LockfileEntry)> {
    vec![
        locked(Registry::Cargo, "evil-crate", "0.1.0"),
        locked(Registry::Cargo, "paged", "1.0.0"),
        locked(Registry::Cargo, "clean", "1.0.0"),
        locked(Registry::Npm, "ms", "2.1.3"),
        locked(Registry::Npm, "ms", "2.1.4"),
    ]
}

#[test]
fn offline_and_online_give_identical_results() {
    let osv = FakeOsv::start(None);
    let root = temp_root("identical");
    for registry in Registry::ALL {
        let report = db::update(&root, registry, &osv.endpoint()).expect("update-db");
        assert!(report.advisories > 0);
    }
    let lock = fixture_lock();
    for threshold in [None, Some(Severity::Medium), Some(Severity::Critical)] {
        let online = osv::audit_online(&osv.endpoint(), &lock, threshold).expect("online");
        let offline = db::audit(&root, &lock, threshold).expect("offline");
        assert_eq!(online, offline, "threshold {threshold:?}");
    }
    let offline = db::audit(&root, &lock, None).expect("offline");
    let seen: Vec<_> = offline
        .iter()
        .map(|f| (f.name.as_str(), f.version.as_str(), f.advisory.id.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("evil-crate", "0.1.0", "MAL-2026-0001"),
            ("paged", "1.0.0", "GHSA-page-0000-0001"),
            ("paged", "1.0.0", "GHSA-page-0000-0002"),
            ("ms", "2.1.3", "GHSA-ms00-high0-0001"),
        ],
        "ms 2.1.4 is past the fix; the withdrawn advisory is dropped"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn offline_without_valid_data_fails_closed() {
    let lock = fixture_lock();
    let root = temp_root("closed");
    let none = db::audit(&root, &lock, None);
    assert!(matches!(none, Err(OsvError::NoDatabase(_))), "{none:?}");

    let osv = FakeOsv::start(None);
    db::update(&root, Registry::Cargo, &osv.endpoint()).expect("update-db");
    let only_cargo = [locked(Registry::Cargo, "evil-crate", "0.1.0")];
    assert!(db::audit(&root, &only_cargo, None).is_ok());
    let missing_npm = db::audit(&root, &lock, None);
    assert!(matches!(missing_npm, Err(OsvError::NoDatabase(_))));

    // A tampered archive no longer matches its manifest.
    let zip = db::ecosystem_dir(&root, Registry::Cargo).join("all.zip");
    let mut bytes = std::fs::read(&zip).expect("read");
    bytes[40] ^= 0xFF;
    std::fs::write(&zip, bytes).expect("write");
    let tampered = db::audit(&root, &only_cargo, None);
    assert!(
        matches!(tampered, Err(OsvError::Database(_))),
        "{tampered:?}"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn a_failed_update_keeps_the_old_data() {
    let good = FakeOsv::start(None);
    let root = temp_root("keep");
    db::update(&root, Registry::Cargo, &good.endpoint()).expect("update-db");
    let broken = FakeOsv::start(Some(200));
    let refused = db::update(&root, Registry::Cargo, &broken.endpoint());
    assert!(refused.is_err(), "not a zip: {refused:?}");
    let only_cargo = [locked(Registry::Cargo, "evil-crate", "0.1.0")];
    assert_eq!(
        db::audit(&root, &only_cargo, None)
            .expect("still there")
            .len(),
        1
    );
    let down = FakeOsv::start(Some(500));
    assert!(matches!(
        db::update(&root, Registry::Cargo, &down.endpoint()),
        Err(OsvError::Status { .. })
    ));
    std::fs::remove_dir_all(&root).ok();
}
