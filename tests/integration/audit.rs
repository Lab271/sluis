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

use sluis_core::audit::metadata::{self, Issue, MetaError, Origin};
use sluis_core::json::{self, Value};
use sluis_core::lockfile::{cargo_lock, package_lock};
use sluis_core::model::{LockSource, LockfileEntry};
use sluis_core::osv::{self, BATCH_SIZE, Endpoint, OsvError, Verdict, db};
use sluis_core::policy::{OnYanked, Policy, Severity};
use sluis_core::registry::Registry;
use sluis_core::time::parse_rfc3339;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::upstream_server::{self, CARGO_INDEX, NPM_PACKUMENT, Scenario, UpstreamServer};

/// A PyPI malware advisory, as OSV serves it (E5-S8).
const PYPI_MAL: &str = r#"{"schema_version":"1.6.0","id":"MAL-2026-0101","modified":"2026-09-01T00:00:00Z","summary":"Malicious code in evil-pkg (PyPI)","affected":[{"package":{"ecosystem":"PyPI","name":"evil-pkg"},"versions":["0.1.0"]}]}"#;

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
        "/PyPI/all.zip" => return (200, crate::dev::PYPI_ADVISORIES.to_vec()),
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
        ("MAL-2026-0101", PYPI_MAL),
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
        ("evil-pkg", _) => format!("{{\"vulns\":[{}]}}", vuln("MAL-2026-0101")),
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
            hashes: Vec::new(),
            source: LockSource::Registry {
                url: "https://example.invalid/".to_string(),
            },
            checksum_note: None,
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
    // The fake serves no Go advisories: its fixture comes with E6-S5 (#163).
    for registry in Registry::ALL.into_iter().filter(|r| *r != Registry::Go) {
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

#[test]
fn a_tampered_index_or_stale_data_is_refused() {
    let osv = FakeOsv::start(None);
    let root = temp_root("index");
    db::update(&root, Registry::Cargo, &osv.endpoint()).expect("update-db");
    let only_cargo = [locked(Registry::Cargo, "evil-crate", "0.1.0")];
    let dir = db::ecosystem_dir(&root, Registry::Cargo);

    // Advisories dropped from the index would be missed silently.
    let index = dir.join("index");
    let text = std::fs::read_to_string(&index).expect("index");
    std::fs::write(&index, "").expect("write");
    let emptied = db::audit(&root, &only_cargo, None);
    assert!(
        matches!(&emptied, Err(OsvError::Database(m)) if m.contains("index")),
        "{emptied:?}"
    );
    std::fs::write(&index, text).expect("restore");
    assert!(db::audit(&root, &only_cargo, None).is_ok());

    // Data past its age is refused.
    let manifest = std::fs::File::options()
        .write(true)
        .open(dir.join("manifest"))
        .expect("manifest");
    let old = std::time::SystemTime::now() - Duration::from_secs(31 * 24 * 3600);
    manifest.set_modified(old).expect("set mtime");
    let stale = db::audit(&root, &only_cargo, None);
    assert!(
        matches!(&stale, Err(OsvError::Database(m)) if m.contains("days old")),
        "{stale:?}"
    );
    std::fs::remove_dir_all(&root).ok();
}

// ---- publish age and hash cross-check (E2b-S4) ----

const CKSUM: &str = "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd";
const OTHER_CKSUM: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const INTEGRITY: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";
const OTHER_INTEGRITY: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

fn now() -> i64 {
    parse_rfc3339("2026-09-29T12:00:00Z").expect("a date")
}

fn iso(epoch: i64) -> String {
    // Only the shapes these tests use: whole hours before `now()`.
    let hours_ago = (now() - epoch) / 3600;
    format!("2026-09-29T{:02}:00:00Z", 12 - hours_ago)
}

fn cargo_lock_text(version: &str, checksum: &str) -> String {
    format!(
        "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"{version}\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{checksum}\"\n"
    )
}

fn package_lock_text(version: &str, integrity: &str) -> String {
    format!(
        r#"{{"lockfileVersion":3,"packages":{{"node_modules/ms":{{"version":"{version}","resolved":"https://registry.npmjs.org/ms/-/ms-{version}.tgz","integrity":"{integrity}"}}}}}}"#
    )
}

fn both_locks(cargo_text: &str, npm_text: &str) -> Vec<(Registry, LockfileEntry)> {
    let mut locked: Vec<_> = cargo_lock(cargo_text)
        .expect("Cargo.lock")
        .into_iter()
        .map(|e| (Registry::Cargo, e))
        .collect();
    locked.extend(
        package_lock(npm_text.as_bytes())
            .expect("package-lock.json")
            .into_iter()
            .map(|e| (Registry::Npm, e)),
    );
    locked
}

fn direct(server: &UpstreamServer) -> Origin {
    Origin::Direct {
        cargo: Endpoint::plain("127.0.0.1", server.port()),
        npm: Endpoint::plain("127.0.0.1", server.port()),
        pypi: Endpoint::plain("127.0.0.1", server.port()),
        go: Endpoint::plain("127.0.0.1", server.port()),
        sumdb_key: None,
    }
}

fn failures(findings: &[metadata::MetaFinding]) -> Vec<(&str, &Issue)> {
    findings
        .iter()
        .filter(|f| f.fails)
        .map(|f| (f.name.as_str(), &f.issue))
        .collect()
}

/// The fixture's index line for cfg-if 1.0.0 with a different `pubtime`.
fn cfg_if_index(pubtime: &str) -> Vec<u8> {
    let line = String::from_utf8_lossy(upstream_server::fixture(CARGO_INDEX)).to_string();
    line.replace("2020-10-06T18:44:12Z", pubtime).into_bytes()
}

fn ms_packument(published: &str) -> Vec<u8> {
    let doc = String::from_utf8_lossy(upstream_server::fixture(NPM_PACKUMENT)).to_string();
    doc.replace("2020-12-08T13:54:35.223Z", published)
        .into_bytes()
}

#[test]
fn genuine_old_versions_pass() {
    let server = UpstreamServer::start();
    let locked = both_locks(
        &cargo_lock_text("1.0.0", CKSUM),
        &package_lock_text("2.1.3", INTEGRITY),
    );
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    assert_eq!(failures(&findings), []);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn bot_update_fails_audit() {
    let server = UpstreamServer::start();
    let an_hour_ago = iso(now() - 3600);
    server.set_body(CARGO_INDEX, "text/plain", cfg_if_index(&an_hour_ago));
    server.set_body(
        NPM_PACKUMENT,
        "application/json",
        ms_packument(&an_hour_ago),
    );
    let locked = both_locks(
        &cargo_lock_text("1.0.0", CKSUM),
        &package_lock_text("2.1.3", INTEGRITY),
    );
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    let failed = failures(&findings);
    assert_eq!(failed.len(), 2, "{findings:?}");
    for (name, issue) in failed {
        let Issue::TooYoung {
            age_seconds,
            delay_days,
            ..
        } = issue
        else {
            unreachable!("{name}: {issue:?}");
        };
        assert_eq!((*age_seconds, *delay_days), (3600, 3), "{name}");
    }
    let lenient = Policy {
        delay_days: 0,
        ..Policy::default()
    };
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &lenient,
        &Default::default(),
        now(),
    )
    .expect("check");
    assert_eq!(
        failures(&findings),
        [],
        "a zero-day delay lets an hour-old version through"
    );
}

#[test]
fn lockfile_hash_mismatch_fails() {
    let server = UpstreamServer::start();
    let locked = both_locks(
        &cargo_lock_text("1.0.0", OTHER_CKSUM),
        &package_lock_text("2.1.3", OTHER_INTEGRITY),
    );
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    let failed = failures(&findings);
    assert_eq!(failed.len(), 2, "{findings:?}");
    let cargo_issue = findings
        .iter()
        .find(|f| f.registry == Registry::Cargo)
        .map(|f| &f.issue);
    assert_eq!(
        cargo_issue,
        Some(&Issue::HashMismatch {
            locked: format!("cksum {OTHER_CKSUM}"),
            registry: format!("cksum {CKSUM}"),
        }),
        "both hashes are named"
    );
    let npm_issue = findings
        .iter()
        .find(|f| f.registry == Registry::Npm)
        .map(|f| &f.issue);
    assert_eq!(
        npm_issue,
        Some(&Issue::HashMismatch {
            locked: OTHER_INTEGRITY.to_string(),
            registry: INTEGRITY.to_string(),
        })
    );
}

#[test]
fn a_version_gone_upstream_fails_only_if_the_policy_says_so() {
    let server = UpstreamServer::start();
    let locked = both_locks(
        &cargo_lock_text("9.9.9", CKSUM),
        &package_lock_text("9.9.9", INTEGRITY),
    );
    let warn = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    assert_eq!(warn.len(), 2);
    assert!(
        warn.iter()
            .all(|f| f.issue == Issue::GoneUpstream { yanked: false } && !f.fails)
    );
    let strict = Policy {
        on_yanked: OnYanked::Fail,
        ..Policy::default()
    };
    let fail = metadata::check(
        &direct(&server),
        &locked,
        &strict,
        &Default::default(),
        now(),
    )
    .expect("check");
    assert!(fail.iter().all(|f| f.fails));
    // A yanked line is the same, and an unknown package (404) is gone too.
    let yanked = String::from_utf8_lossy(&cfg_if_index("2020-10-06T18:44:12Z"))
        .replace("\"yanked\":false", "\"yanked\":true");
    server.set_body(CARGO_INDEX, "text/plain", yanked.into_bytes());
    let locked = both_locks(&cargo_lock_text("1.0.0", CKSUM), "{}");
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &strict,
        &Default::default(),
        now(),
    )
    .expect("check");
    assert_eq!(
        failures(&findings),
        [("cfg-if", &Issue::GoneUpstream { yanked: true })]
    );
}

#[test]
fn a_hostile_package_name_is_never_sent_to_a_registry() {
    let server = UpstreamServer::start();
    for name in ["a b", "x\r\nHost: evil", "../cargo/x", "x?y", ""] {
        let lock = [locked(Registry::Npm, name, "1.0.0")];
        let result = metadata::check(
            &direct(&server),
            &lock,
            &Policy::default(),
            &Default::default(),
            now(),
        );
        assert!(matches!(result, Err(MetaError::Malformed(_))), "{name:?}");
    }
}

#[test]
fn each_package_is_fetched_once_and_a_failure_fails_the_audit() {
    let server = UpstreamServer::start();
    let two_versions = format!(
        "{}\n[[package]]\nname = \"cfg-if\"\nversion = \"0.1.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{CKSUM}\"\n",
        cargo_lock_text("1.0.0", CKSUM)
    );
    let locked = both_locks(&two_versions, "{}");
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    // 0.1.0 isn't listed any more, and 1.0.0 is the version to move to.
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(
        findings.iter().any(|found| found.issue
            == Issue::Newer {
                available: "1.0.0".to_string()
            }),
        "{findings:?}"
    );
    assert_eq!(server.requests(CARGO_INDEX), 1);

    server.set_body(NPM_PACKUMENT, "application/json", b"not json".to_vec());
    let locked = both_locks("", &package_lock_text("2.1.3", INTEGRITY));
    let bad = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    );
    assert!(matches!(bad, Err(MetaError::Malformed(_))), "{bad:?}");

    let server = UpstreamServer::start();
    server.set(NPM_PACKUMENT, Scenario::Status(503));
    let unavailable = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    );
    assert!(
        matches!(unavailable, Err(MetaError::Status { status: 503, .. })),
        "{unavailable:?}"
    );

    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let down = Origin::Direct {
        cargo: Endpoint::plain("127.0.0.1", port),
        npm: Endpoint::plain("127.0.0.1", port),
        pypi: Endpoint::plain("127.0.0.1", port),
        go: Endpoint::plain("127.0.0.1", port),
        sumdb_key: None,
    };
    let unreachable = metadata::check(
        &down,
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    );
    assert!(
        matches!(
            &unreachable,
            Err(MetaError::Network { package: Some(p), .. }) if p == "npm:ms"
        ),
        "the error names the package: {unreachable:?}"
    );
}

#[test]
fn other_registries_are_not_checked_and_via_uses_the_sluis_paths() {
    let server = UpstreamServer::start();
    let mirror = "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
         source = \"sparse+https://mirror.invalid/index/\"\nchecksum = \"baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd\"\n";
    let locked = both_locks(mirror, "{}");
    let findings = metadata::check(
        &direct(&server),
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    assert!(
        matches!(findings.as_slice(), [f] if !f.fails && matches!(f.issue, Issue::NotChecked { .. }))
    );
    assert_eq!(server.total_requests(), 0);

    // Through sluis: `/cargo/index…`, with the token.
    server.set_body(
        "/cargo/index/cf/g-/cfg-if",
        "text/plain",
        cfg_if_index(&iso(now() - 3600)),
    );
    let via = Origin::Via {
        endpoint: Endpoint::plain("127.0.0.1", server.port()),
        token: "t".to_string(),
    };
    let locked = both_locks(&cargo_lock_text("1.0.0", CKSUM), "{}");
    let findings = metadata::check(
        &via,
        &locked,
        &Policy::default(),
        &Default::default(),
        now(),
    )
    .expect("check");
    assert_eq!(failures(&findings).len(), 1, "{findings:?}");
}

/// Against the real crates.io: sluis's own `Cargo.lock` has no hash the
/// registry disagrees with. Needs the network: `make test-slow`.
#[test]
#[ignore = "needs the network"]
fn live_registries_agree_with_sluis_own_cargo_lock() {
    let text = include_str!("../../Cargo.lock");
    let locked: Vec<_> = cargo_lock(text)
        .expect("Cargo.lock")
        .into_iter()
        .map(|e| (Registry::Cargo, e))
        .take(25)
        .collect();
    let policy = Policy {
        delay_days: 0,
        ..Policy::default()
    };
    let now = 4_102_444_800; // 2100: no publish time is in the future
    let findings = metadata::check(
        &Origin::registries(),
        &locked,
        &policy,
        &Default::default(),
        now,
    )
    .expect("crates.io answers");
    let hash_problems: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, Issue::HashMismatch { .. }))
        .collect();
    assert!(hash_problems.is_empty(), "{hash_problems:?}");
}

// ---- the `sluis audit` command (E2b-S5) ----

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A project directory holding these files.
fn project(tag: &str, files: &[(&str, String)]) -> PathBuf {
    let dir = temp_root(&format!("cli-{tag}"));
    for (name, content) in files {
        std::fs::write(dir.join(name), content).expect("write");
    }
    dir
}

struct Stand {
    osv: FakeOsv,
    registries: UpstreamServer,
}

impl Stand {
    fn new() -> Stand {
        Stand {
            osv: FakeOsv::start(None),
            registries: UpstreamServer::start(),
        }
    }

    /// `sluis audit --standalone` pointed at the stand-ins, then `args`.
    fn audit(&self, args: &[&str]) -> Output {
        self.audit_in(Path::new("."), args)
    }

    /// [`Stand::audit`], run in the directory `cwd`.
    fn audit_in(&self, cwd: &Path, args: &[&str]) -> Output {
        let registries = format!("http://127.0.0.1:{}", self.registries.port());
        Command::new(env!("CARGO_BIN_EXE_sluis"))
            .current_dir(cwd)
            .args([
                "audit",
                "--standalone",
                "--osv",
                &format!("http://127.0.0.1:{}", self.osv.port),
                "--upstream",
                &format!("cargo={registries}"),
                "--upstream",
                &format!("npm={registries}"),
                "--upstream",
                &format!("pypi={registries}"),
                "--upstream",
                &format!("go={registries}"),
            ])
            .args(args)
            .output()
            .expect("run sluis")
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn cargo_only(tag: &str) -> PathBuf {
    project(tag, &[("Cargo.lock", cargo_lock_text("1.0.0", CKSUM))])
}

fn dir(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

#[test]
fn a_passing_audit_is_one_line() {
    let stand = Stand::new();
    let project = cargo_only("pass");
    let out = stand.audit(&[dir(&project)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "sluis audit: 1 packages · 1 lockfiles · policy delay=3d · ok\n"
    );
    assert_eq!(stderr(&out), "");
    let quiet = stand.audit(&["-q", dir(&project)]);
    assert_eq!(
        (quiet.status.code(), stdout(&quiet)),
        (Some(0), String::new())
    );
}

#[test]
fn a_workspace_crate_is_no_dependency_even_for_a_bare_lockfile_path() {
    let stand = Stand::new();
    let lock = format!(
        "{}\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        cargo_lock_text("1.0.0", CKSUM)
    );
    let project = project(
        "own",
        &[
            ("Cargo.lock", lock),
            ("Cargo.toml", "[package]\nname = \"demo\"\n".to_string()),
        ],
    );
    let out = stand.audit_in(&project, &["Cargo.lock"]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert_eq!(
        stdout(&out),
        "sluis audit: 1 packages · 1 lockfiles · policy delay=3d · ok\n"
    );
}

#[test]
fn warnings_are_reported_and_do_not_fail() {
    let stand = Stand::new();
    let project = project(
        "warn",
        &[
            ("Cargo.lock", cargo_lock_text("1.0.0", CKSUM)),
            ("package-lock.json", package_lock_text("2.1.3", INTEGRITY)),
        ],
    );
    let out = stand.audit(&[dir(&project)]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "warn npm:ms@2.1.3 advisory: GHSA-ms00-high0-0001 (high): Regular expression denial of service in ms; \
             upgrade to a fixed version (in {})\n\
             sluis audit: 2 packages · 2 lockfiles · policy delay=3d · ok (1 warning)\n",
            project.join("package-lock.json").display()
        )
    );
}

#[test]
fn every_failure_says_what_and_what_to_do() {
    let stand = Stand::new();
    stand.registries.set_body(
        CARGO_INDEX,
        "text/plain",
        cfg_if_index("2099-01-01T00:00:00Z"),
    );
    let project = cargo_only("fail");
    let policy = project.join("sluis-policy.toml");
    std::fs::write(
        &policy,
        "[[exclude]]\nregistry = \"cargo\"\nname = \"cfg-if\"\nversions = \">=1.0, <2\"\n\
         reason = \"broken release\"\ndate = 2026-09-01\n",
    )
    .expect("policy");
    let out = stand.audit(&["--policy", dir(&policy), dir(&project)]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let lock = project.join("Cargo.lock");
    assert_eq!(
        stdout(&out),
        format!(
            "FAIL cargo:cfg-if@1.0.0 delay: published in the future; the policy delay is 3d; \
             pin the previous version, or wait until the delay has passed (in {lock})\n\
             FAIL cargo:cfg-if@1.0.0 excluded: on the exclusion list since 2026-09-01: broken release; \
             move to a version outside the excluded range, or remove the package (in {lock})\n\
             sluis audit: 1 packages · 1 lockfiles · policy delay=3d · FAILED (2 failures · 0 warnings)\n",
            lock = lock.display()
        )
    );
}

#[test]
fn malware_and_hash_and_source_failures() {
    let stand = Stand::new();
    let lock = format!(
        "version = 4\n\n\
         [[package]]\nname = \"evil-crate\"\nversion = \"0.1.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{CKSUM}\"\n\n\
         [[package]]\nname = \"mvl\"\nversion = \"0.11.1\"\nsource = \"git+https://github.com/mvl-lang/mvl-rust\"\n"
    );
    let project = project("multi", &[("Cargo.lock", lock)]);
    let out = stand.audit(&[dir(&project)]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("FAIL cargo:evil-crate@0.1.0 malware: MAL-2026-0001 (severity unknown): Malicious code in evil-crate (crates.io); remove it"), "{text}");
    assert!(
        text.contains(
            "FAIL cargo:mvl@0.11.1 git-unlisted: comes from git `git+https://github.com/mvl-lang/mvl-rust`"
        ),
        "{text}"
    );
    // The allowlist makes the git dependency acceptable.
    let policy = project.join("sluis-policy.toml");
    std::fs::write(
        &policy,
        "[[allow_source]]\nname = \"mvl\"\nsource = \"git+https://github.com/mvl-lang/mvl-rust\"\nreason = \"the build gate\"\n",
    )
    .expect("policy");
    let allowed = stand.audit(&["--policy", dir(&policy), dir(&project)]);
    assert!(
        !stdout(&allowed).contains("cargo:mvl@"),
        "{}",
        stdout(&allowed)
    );
}

#[test]
fn a_locked_hash_that_differs_names_both() {
    let stand = Stand::new();
    let project = project(
        "hash",
        &[("Cargo.lock", cargo_lock_text("1.0.0", OTHER_CKSUM))],
    );
    let out = stand.audit(&[dir(&project)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).contains(&format!(
            "hash: the lockfile has cksum {OTHER_CKSUM} but the registry has cksum {CKSUM}"
        )),
        "{}",
        stdout(&out)
    );
}

#[test]
fn an_audit_that_could_not_run_is_exit_code_two() {
    let stand = Stand::new();
    let project = cargo_only("norun");
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    // HOME and XDG inside a sandbox with no advisory data, so `--offline`
    // finds none whatever the machine's own cache holds.
    let xdg = crate::dev::XdgSandbox::without_advisories("norun");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sluis"))
            .arg("audit")
            .args(args)
            .envs(xdg.env())
            .output()
            .expect("run sluis")
    };
    let no_osv = run(&[
        "--standalone",
        "--osv",
        &format!("http://127.0.0.1:{port}"),
        dir(&project),
    ]);
    assert_eq!(no_osv.status.code(), Some(2));
    assert!(
        stderr(&no_osv).starts_with("sluis audit: could not run: cannot reach OSV"),
        "{}",
        stderr(&no_osv)
    );
    assert_eq!(stdout(&no_osv), "");

    let empty = temp_root("cli-empty");
    let none = stand.audit(&[dir(&empty)]);
    assert_eq!(none.status.code(), Some(2));
    assert!(
        stderr(&none)
            .contains("no Cargo.lock, package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, pylock.toml, go.sum or hash-pinned requirements.txt under"),
        "{}",
        stderr(&none)
    );

    let bad_policy = project.join("bad.toml");
    std::fs::write(&bad_policy, "delay_day = 3\n").expect("write");
    let bad = stand.audit(&["--policy", dir(&bad_policy), dir(&project)]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        stderr(&bad).contains("line 1: unknown key `delay_day`"),
        "{}",
        stderr(&bad)
    );

    let missing = stand.audit(&["--policy", "/no/such/policy.toml", dir(&project)]);
    assert_eq!(missing.status.code(), Some(2));

    let unknown = run(&["--nope"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(stderr(&unknown).contains("unknown argument for audit: --nope"));

    let offline = run(&["--offline", dir(&project)]);
    assert_eq!(offline.status.code(), Some(2), "{}", stderr(&offline));
}

#[test]
fn help_documents_every_flag() {
    let out = Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["audit", "--help"])
        .output()
        .expect("run sluis");
    assert_eq!(out.status.code(), Some(0));
    for flag in [
        "--standalone",
        "--policy",
        "--offline",
        "--format",
        "--quiet",
        "--port",
        "--osv",
        "--upstream",
        "--help",
        "update-db",
    ] {
        assert!(stdout(&out).contains(flag), "help lacks {flag}");
    }
}

#[test]
fn json_output_is_sorted_and_stable() {
    let stand = Stand::new();
    let lock = format!(
        "version = 4\n\n\
         [[package]]\nname = \"evil-crate\"\nversion = \"0.1.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{CKSUM}\"\n\n\
         [[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{OTHER_CKSUM}\"\n"
    );
    let a = project("json-a", &[("Cargo.lock", lock.clone())]);
    let b = project("json-b", &[("Cargo.lock", lock)]);
    let first = stand.audit(&["--format", "json", dir(&a), dir(&b)]);
    let second = stand.audit(&["--format", "json", dir(&b), dir(&a)]);
    assert_eq!(first.status.code(), Some(1));
    let doc = json::parse(&first.stdout).expect("JSON");
    assert_eq!(doc.get("schema"), Some(&Value::Number(1.0)));
    assert_eq!(doc.get("result").and_then(Value::as_str), Some("fail"));
    let Some(Value::Array(findings)) = doc.get("findings") else {
        unreachable!("findings");
    };
    let order: Vec<_> = findings
        .iter()
        .map(|f| {
            (
                f.get("package").and_then(Value::as_str).unwrap_or(""),
                f.get("rule").and_then(Value::as_str).unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            ("cfg-if", "hash"),
            ("evil-crate", "malware"),
            ("evil-crate", "missing"),
        ],
        "sorted by package, version, registry, rule; evil-crate isn't on the stand-in registry"
    );
    // The same projects in another order are the same report.
    assert_eq!(stdout(&first), stdout(&second));
}

#[test]
fn an_internal_name_locked_from_the_public_registry_fails_the_audit() {
    let osv = FakeOsv::start(None);
    let server = UpstreamServer::start();
    let policy = sluis_core::policy::parse(
        "delay_days = 0\n[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"https://npm.acme.example\"\n",
    )
    .expect("policy");
    let internal = |url: &str| {
        (
            Registry::Npm,
            LockfileEntry {
                name: "@acme/utils".to_string(),
                version: "1.0.0".to_string(),
                native_hash: None,
                hashes: Vec::new(),
                source: LockSource::Registry {
                    url: url.to_string(),
                },
                checksum_note: None,
            },
        )
    };
    let options = sluis_core::audit::Options {
        policy,
        origin: direct(&server),
        osv: sluis_core::audit::OsvMode::Online(osv.endpoint()),
        now: now(),
    };
    let report = sluis_core::audit::run(
        &[internal(
            "https://registry.npmjs.org/@acme/utils/-/utils-1.0.0.tgz",
        )],
        1,
        &options,
    )
    .expect("audit");
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule).collect();
    assert_eq!(rules, ["dependency-confusion"], "{:?}", report.findings);
    assert!(report.failed());
    assert_eq!(report.packages, 1);
    // Nobody outside was told the internal name.
    assert!(osv.batch_sizes().is_empty(), "{:?}", osv.batch_sizes());
    assert_eq!(server.total_requests(), 0);

    // Locked from the internal registry, it passes.
    let report = sluis_core::audit::run(
        &[internal(
            "https://npm.acme.example/@acme/utils/-/utils-1.0.0.tgz",
        )],
        1,
        &options,
    )
    .expect("audit");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

/// `[security_fixes]` in the offline audit (#190): cfg-if 1.0.1, published
/// two hours ago, fixes the fixture's HIGH RUSTSEC-2026-9001. It passes with
/// a note once its hour has passed, and fails while it hasn't, as the gate
/// would decide.
#[test]
fn an_offline_audit_lets_a_security_fix_through_after_its_hours() {
    let server = UpstreamServer::start();
    let index = String::from_utf8_lossy(&cfg_if_index(&iso(now().saturating_sub(2 * 3600))))
        .replace("\"vers\":\"1.0.0\"", "\"vers\":\"1.0.1\"");
    server.set_body(CARGO_INDEX, "text/plain", index.into_bytes());
    let locked: Vec<(Registry, LockfileEntry)> = cargo_lock(&cargo_lock_text("1.0.1", CKSUM))
        .expect("Cargo.lock")
        .into_iter()
        .map(|e| (Registry::Cargo, e))
        .collect();
    let xdg = crate::dev::XdgSandbox::without_advisories("audit-fix");
    let root = xdg.root.join("osv");
    db::install(
        &root,
        Registry::Cargo,
        include_bytes!("../fixtures/osv/fix/crates.io/all.zip"),
        "",
    )
    .expect("install");
    let options = |hours: u32| sluis_core::audit::Options {
        policy: sluis_core::policy::parse(&format!("[security_fixes]\ndelay_hours = {hours}\n"))
            .expect("policy"),
        origin: direct(&server),
        osv: sluis_core::audit::OsvMode::Offline(root.clone()),
        now: now(),
    };
    let report = sluis_core::audit::run(&locked, 1, &options(1)).expect("audit");
    assert!(!report.failed(), "{:?}", report.findings);
    let early: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == "security-fix")
        .map(|f| f.detail.as_str())
        .collect();
    assert_eq!(
        early,
        [
            "younger than the delay, released after 1h: it fixes RUSTSEC-2026-9001 ([security_fixes])"
        ],
        "{:?}",
        report.findings
    );

    let report = sluis_core::audit::run(&locked, 1, &options(6)).expect("audit");
    assert!(report.failed(), "{:?}", report.findings);
    assert!(
        report.findings.iter().any(|f| f.rule == "delay"
            && f.detail
                .contains("it fixes RUSTSEC-2026-9001, so it waits 6h")),
        "{:?}",
        report.findings
    );
}

#[test]
fn a_lookalike_in_a_lockfile_fails_the_audit() {
    let osv = FakeOsv::start(None);
    let server = UpstreamServer::start();
    let options = |policy: Policy| sluis_core::audit::Options {
        policy,
        origin: direct(&server),
        osv: sluis_core::audit::OsvMode::Online(osv.endpoint()),
        now: now(),
    };
    let lock = [locked(Registry::Npm, "crossenv", "1.0.0")];
    let report = sluis_core::audit::run(&lock, 1, &options(Policy::default())).expect("audit");
    let squat = report.findings.iter().find(|f| f.rule == "typosquat");
    let Some(squat) = squat else {
        unreachable!("no typosquat finding in {:?}", report.findings)
    };
    assert!(squat.fails);
    assert!(squat.detail.contains("cross-env"), "{}", squat.detail);

    let allowed = sluis_core::policy::parse(
        "[[allow_name]]\nregistry = \"npm\"\nname = \"crossenv\"\nreason = \"ours\"\n",
    )
    .expect("policy");
    let report = sluis_core::audit::run(&lock, 1, &options(allowed)).expect("audit");
    assert!(
        report.findings.iter().all(|f| f.rule != "typosquat"),
        "{:?}",
        report.findings
    );
}

#[test]
fn bypasses_flagged() {
    let stand = Stand::new();
    let lock = format!(
        "version = 4\n\n\
         [[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{CKSUM}\"\n\n\
         [[package]]\nname = \"mygit\"\nversion = \"0.1.0\"\n\
         source = \"git+https://github.com/acme/mygit#abc\"\n"
    );
    let dir = project(
        "bypasses",
        &[
            ("Cargo.lock", lock),
            ("Dockerfile", "FROM debian:stable\nRUN true\n".to_string()),
        ],
    );
    let out = stand.audit(&[dir.to_str().unwrap_or(".")]);
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{text}{}", stderr(&out));
    assert!(
        text.contains("FAIL cargo:mygit@0.1.0 git-unlisted"),
        "{text}"
    );
    assert!(
        text.contains("debian:stable: not pinned by digest"),
        "{text}"
    );

    let json = stand.audit(&["--format", "json", dir.to_str().unwrap_or(".")]);
    let doc = json::parse(&json.stdout).expect("json");
    let Some(Value::Array(images)) = doc.get("images") else {
        unreachable!("no images in {}", stdout(&json))
    };
    assert_eq!(images.len(), 1);
}

#[test]
fn pnpm_and_yarn_lockfiles_are_audited() {
    let stand = Stand::new();
    let pnpm = format!(
        "lockfileVersion: '9.0'\n\npackages:\n\n  ms@2.1.3:\n    resolution: {{integrity: {INTEGRITY}}}\n"
    );
    let yarn = format!(
        "# yarn lockfile v1\n\n\nms@^2.1.1:\n  version \"2.1.3\"\n  resolved \"https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz\"\n  integrity {INTEGRITY}\n"
    );
    for (name, content) in [("pnpm-lock.yaml", pnpm), ("yarn.lock", yarn)] {
        let dir = project(&format!("more-{name}"), &[(name, content)]);
        let out = stand.audit(&[dir.to_str().unwrap_or(".")]);
        let text = stdout(&out);
        // ms 2.1.3 has the fixture's HIGH advisory: reported, found through this lockfile.
        assert!(
            text.contains("npm:ms@2.1.3"),
            "{name}: {text}{}",
            stderr(&out)
        );
        assert!(text.contains("1 lockfiles"), "{name}: {text}");
    }
}

// == Python lockfiles (E5-S8, #124) ===========================================

const UV_LOCK: &str = include_str!("../fixtures/registry/pypi/uv.lock");
const PYLOCK: &str = include_str!("../fixtures/registry/pypi/pylock.toml");
const REQUIREMENTS: &str = include_str!("../fixtures/registry/pypi/requirements.txt");

fn python(tag: &str, files: &[(&str, &str)]) -> PathBuf {
    let owned: Vec<(&str, String)> = files.iter().map(|(n, t)| (*n, (*t).to_string())).collect();
    project(tag, &owned)
}

#[test]
fn the_three_python_lock_forms_pass_the_same_audit() {
    let stand = Stand::new();
    // The project itself is a non-registry source, as a cargo workspace
    // member is: allowed once, by name.
    let policy = python(
        "py-policy",
        &[(
            "sluis-policy.toml",
            "[[allow_source]]\nname = \"demo\"\nsource = \"virtual+.\"\nreason = \"the project itself\"\n",
        )],
    );
    let policy = policy.join("sluis-policy.toml");
    for (what, name, text) in [
        ("uv.lock", "uv.lock", UV_LOCK),
        ("pylock.toml", "pylock.toml", PYLOCK),
        ("requirements.txt", "requirements.txt", REQUIREMENTS),
    ] {
        let project = python(&format!("py-pass-{what}"), &[(name, text)]);
        let out = stand.audit(&["--policy", dir(&policy), dir(&project)]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{what}: {}{}",
            stdout(&out),
            stderr(&out)
        );
    }
}

#[test]
fn a_python_hash_the_index_does_not_publish_fails() {
    let stand = Stand::new();
    // One character of the wheel's hash changed: the lock describes bytes
    // PyPI never published.
    let tampered = UV_LOCK.replace("f631c04d2c48", "f631c04d2c49");
    let project = python("py-tampered", &[("uv.lock", &tampered)]);
    let out = stand.audit(&["--format", "json", dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(
        text.contains("\"rule\": \"hash\"") || text.contains("\"hash\""),
        "{text}"
    );
    assert!(text.contains("f631c04d2c49"), "{text}");
    assert!(text.contains("iniconfig"), "{text}");
}

#[test]
fn a_python_version_younger_than_the_delay_fails() {
    let stand = Stand::new();
    // The audit runs on the real clock, not this file's fixed `now()`.
    let real_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let young = sluis_core::time::format_rfc3339(real_now.saturating_sub(3600));
    let page = String::from_utf8_lossy(upstream_server::fixture(upstream_server::PYPI_PAGE))
        .replace("2025-10-18T21:55:41.639305Z", &young)
        .replace("2025-10-18T21:55:43.219048Z", &young);
    stand.registries.set_body(
        upstream_server::PYPI_PAGE,
        "application/vnd.pypi.simple.v1+json",
        page.into_bytes(),
    );
    let project = python("py-young", &[("pylock.toml", PYLOCK)]);
    let out = stand.audit(&["--format", "json", dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("delay"), "{}", stdout(&out));
}

#[test]
fn a_lock_written_through_sluis_audits_like_a_canonical_one() {
    let stand = Stand::new();
    let through = UV_LOCK
        .replace(
            "https://pypi.org/simple",
            "http://127.0.0.1:7271/pypi/simple",
        )
        .replace(
            "https://files.pythonhosted.org/packages",
            "http://127.0.0.1:7271/pypi/files/packages",
        );
    let policy = python(
        "py-through-policy",
        &[(
            "sluis-policy.toml",
            "[[allow_source]]\nname = \"demo\"\nsource = \"virtual+.\"\nreason = \"the project itself\"\n",
        )],
    );
    let project = python("py-through", &[("uv.lock", &through)]);
    let out = stand.audit(&[
        "--policy",
        dir(&policy.join("sluis-policy.toml")),
        dir(&project),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
}

#[test]
fn requirements_are_audited_only_when_they_pin_by_hash_and_a_foreign_source_is_flagged() {
    let stand = Stand::new();
    // Not hash-pinned: not a lockfile, so there is nothing to audit.
    let plain = python("py-plain", &[("requirements.txt", "requests>=2\n")]);
    let out = stand.audit(&[dir(&plain)]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("hash-pinned requirements.txt"),
        "{}",
        stderr(&out)
    );
    // Named on the command line it is read, and what it doesn't pin fails.
    let named = stand.audit(&[dir(&plain.join("requirements.txt"))]);
    assert_eq!(
        named.status.code(),
        Some(1),
        "{}{}",
        stdout(&named),
        stderr(&named)
    );
    // A git source is flagged, never skipped.
    let git = UV_LOCK.replace(
        "source = { registry = \"https://pypi.org/simple\" }",
        "source = { git = \"https://github.com/a/iniconfig?rev=1#abc\" }",
    );
    let project = python("py-git", &[("uv.lock", &git)]);
    let out = stand.audit(&[dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("git+"), "{}", stdout(&out));
}

#[test]
fn a_python_lock_pinning_a_package_with_a_malware_advisory_fails() {
    let stand = Stand::new();
    let sha = "f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12";
    let lock = format!(
        "version = 1\n\n[[package]]\nname = \"evil-pkg\"\nversion = \"0.1.0\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nwheels = [\n    {{ url = \"https://files.pythonhosted.org/packages/aa/bb/cc/evil_pkg-0.1.0-py3-none-any.whl\", hash = \"sha256:{sha}\", size = 1 }},\n]\n"
    );
    let project = python("py-malware", &[("uv.lock", &lock)]);
    let out = stand.audit(&["--format", "json", dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(text.contains("MAL-2026-0101"), "{text}");
    assert!(text.contains("malware"), "{text}");
}

// ---- go.sum and go.mod (E6-S6, #164) ----

const GO_ZIP_H1: &str = "h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=";
const GO_MOD_H1: &str = "h1:1PQX3PQCTSLmC0Te0lhrf6lEdhjhPdh+cAdXyv/CpD0=";

fn go_sum(zip: &str, gomod: &str) -> String {
    format!("example.com/m v1.0.0 {zip}\nexample.com/m v1.0.0/go.mod {gomod}\n")
}

/// `sluis audit --standalone` on a project with this `go.sum` (and `go.mod`),
/// against a test checksum database that holds `example.com/m` v1.0.0.
fn go_audit(tag: &str, files: &[(&str, String)], extra: &[&str]) -> (Output, Stand) {
    let stand = Stand::new();
    let log = crate::go::module_log("example.com/m", "v1.0.0");
    crate::go::serve_module(&stand.registries, &log, "example.com/m", "v1.0.0");
    let project = project(tag, files);
    let mut args = vec!["--sumdb-key".to_string(), log.vkey()];
    args.extend(extra.iter().map(|a| a.to_string()));
    args.push(dir(&project).to_string());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = stand.audit(&refs);
    (out, stand)
}

#[test]
fn a_go_sum_that_matches_the_checksum_database_passes() {
    let (out, _stand) = go_audit("go-ok", &[("go.sum", go_sum(GO_ZIP_H1, GO_MOD_H1))], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("1 packages"), "{}", stdout(&out));
}

#[test]
fn a_go_sum_hash_that_differs_from_the_checksum_database_fails() {
    let other = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    for (tag, zip, gomod) in [("go-zip", other, GO_MOD_H1), ("go-mod", GO_ZIP_H1, other)] {
        let (out, _stand) = go_audit(tag, &[("go.sum", go_sum(zip, gomod))], &[]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{tag}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).contains("hash:"), "{tag}: {}", stdout(&out));
        assert!(
            stdout(&out).contains("example.com/m"),
            "{tag}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn a_go_sum_version_the_database_has_no_record_of_fails() {
    let stand = Stand::new();
    let log = crate::go::module_log("example.com/m", "v1.0.0");
    crate::go::serve_module(&stand.registries, &log, "example.com/m", "v1.0.0");
    let project = project(
        "go-unknown",
        &[(
            "go.sum",
            "example.com/m v9.9.9 h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=\n".to_string(),
        )],
    );
    let out = stand.audit(&["--sumdb-key", &log.vkey(), dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("never seen"), "{}", stdout(&out));
}

#[test]
fn a_forged_checksum_database_answer_stops_the_audit() {
    let stand = Stand::new();
    let log = crate::go::module_log("example.com/m", "v1.0.0");
    crate::go::serve_module(&stand.registries, &log, "example.com/m", "v1.0.0");
    let project = project("go-forged", &[("go.sum", go_sum(GO_ZIP_H1, GO_MOD_H1))]);
    // The audit trusts another key than the one that signed.
    let other = crate::sumdb_log::Log::signed_with(log.records.clone(), 9);
    let out = stand.audit(&["--sumdb-key", &other.vkey(), dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stderr(&out).contains("isn't signed"), "{}", stderr(&out));
}

#[test]
fn a_replace_to_a_local_path_or_another_module_is_flagged_unless_allowed() {
    let gomod = "module example.test/app\n\ngo 1.20\n\nrequire example.com/m v1.0.0\n\nreplace example.com/m => ../m\n\nreplace (\n\texample.com/n v1.2.0 => github.com/fork/n v1.2.1 // a fork\n)\n";
    let files = [
        ("go.sum", go_sum(GO_ZIP_H1, GO_MOD_H1)),
        ("go.mod", gomod.to_string()),
    ];
    let (out, _stand) = go_audit("go-replace", &files, &[]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let said = stdout(&out);
    assert!(said.contains("replaced by a local path, ../m"), "{said}");
    assert!(
        said.contains("replaced by another module, github.com/fork/n v1.2.1"),
        "{said}"
    );

    let policy = project(
        "go-replace-policy",
        &[(
            "policy.toml",
            "delay_days = 0\n\n[[allow_source]]\nname = \"example.com/m\"\nsource = \"replaced by a local path, ../m\"\nreason = \"developed next door\"\n\n[[allow_source]]\nname = \"example.com/n\"\nsource = \"replaced by another module, github.com/fork/n v1.2.1\"\nreason = \"our fork\"\n".to_string(),
        )],
    );
    let policy_file = policy.join("policy.toml");
    let (out, _stand) = go_audit(
        "go-replace-allowed",
        &files,
        &["--policy", policy_file.to_str().expect("utf-8")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
}

#[test]
fn a_vendor_directory_is_noted_and_its_lockfiles_are_not_audited() {
    let project = project("go-vendor", &[("go.sum", go_sum(GO_ZIP_H1, GO_MOD_H1))]);
    let vendor = project.join("vendor/example.com/m");
    std::fs::create_dir_all(&vendor).expect("vendor");
    std::fs::write(
        project.join("vendor/modules.txt"),
        "# example.com/m v1.0.0\n",
    )
    .expect("modules.txt");
    // A vendored dependency's own go.sum names a version nobody can know.
    std::fs::write(
        vendor.join("go.sum"),
        "example.com/zzz v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    )
    .expect("go.sum");
    let stand = Stand::new();
    let log = crate::go::module_log("example.com/m", "v1.0.0");
    crate::go::serve_module(&stand.registries, &log, "example.com/m", "v1.0.0");
    let out = stand.audit(&["--sumdb-key", &log.vkey(), dir(&project)]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    assert!(stdout(&out).contains("vendor"), "noted: {}", stdout(&out));
}
