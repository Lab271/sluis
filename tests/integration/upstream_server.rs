//! A local stand-in for crates.io, the npm registry and PyPI (E2-S4, ADR-0005), for
//! the cases the real registries can't produce on demand: tampered bytes
//! behind genuine metadata, forced errors, stalls and truncated bodies.
//! Test-only; `sluis dev --upstream cargo=… --upstream npm=… --upstream pypi=…`
//! points at it.
//!
//! It serves committed fixtures (real crates and packages with their genuine
//! hashes) at the paths layer 1 asks for, and a [`Scenario`] per path decides
//! how each is answered.

use sluis_core::http::Limits;
use sluis_core::http::request::{parse_request_head, read_request_head};
use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// cfg-if 1.0.0's sparse index file, as layer 1 asks for it.
pub const CARGO_INDEX: &str = "/cf/g-/cfg-if";
/// The cfg-if 1.0.0 crate, as layer 1 asks for it.
pub const CARGO_CRATE: &str = "/crates/cfg-if/cfg-if-1.0.0.crate";
/// The ms packument, trimmed to 2.1.3.
pub const NPM_PACKUMENT: &str = "/ms";
/// The ms 2.1.3 tarball.
pub const NPM_TARBALL: &str = "/ms/-/ms-2.1.3.tgz";
/// iniconfig's PEP 691 project page, as layer 1 asks for it: real, so its
/// file URLs are on files.pythonhosted.org.
pub const PYPI_PAGE: &str = "/simple/iniconfig/";
/// The iniconfig 2.3.0 wheel, at its path on the files host (which a
/// non-default `pypi=` origin serves too).
pub const PYPI_WHEEL: &str = "/packages/cb/b1/3846dd7f199d53cb17f49cba7e651e9ce294d8497c8c150530ed11865bb8/iniconfig-2.3.0-py3-none-any.whl";
/// iniconfig 2.2.0's wheel and metadata file: the version uv falls back to
/// when 2.3.0 is held.
pub const PYPI_WHEEL_220: &str = "/packages/13/71/3970abe530a7a15e406874a30ed6cf1ead266444b4503ebb2f68b4d98f30/iniconfig-2.2.0-py3-none-any.whl";
pub const PYPI_METADATA_220: &str = "/packages/13/71/3970abe530a7a15e406874a30ed6cf1ead266444b4503ebb2f68b4d98f30/iniconfig-2.2.0-py3-none-any.whl.metadata";
/// The wheel's PEP 658 metadata file, next to it.
pub const PYPI_METADATA: &str = "/packages/cb/b1/3846dd7f199d53cb17f49cba7e651e9ce294d8497c8c150530ed11865bb8/iniconfig-2.3.0-py3-none-any.whl.metadata";

/// Each fixture: its path, content type and the real bytes, whose hashes are
/// the ones in the committed index line and packument.
const FIXTURES: [(&str, &str, &[u8]); 9] = [
    (
        CARGO_INDEX,
        "text/plain",
        include_bytes!("../fixtures/registry/cargo/cfg-if.index"),
    ),
    (
        CARGO_CRATE,
        "application/octet-stream",
        include_bytes!("../fixtures/registry/cargo/cfg-if-1.0.0.crate"),
    ),
    (
        NPM_PACKUMENT,
        "application/json",
        include_bytes!("../fixtures/registry/npm/ms.json"),
    ),
    (
        NPM_TARBALL,
        "application/octet-stream",
        include_bytes!("../fixtures/registry/npm/ms-2.1.3.tgz"),
    ),
    (
        PYPI_PAGE,
        "application/vnd.pypi.simple.v1+json",
        include_bytes!("../fixtures/registry/pypi/iniconfig.json"),
    ),
    (
        PYPI_WHEEL,
        "application/octet-stream",
        include_bytes!("../fixtures/registry/pypi/iniconfig-2.3.0-py3-none-any.whl"),
    ),
    (
        PYPI_METADATA,
        "application/octet-stream",
        include_bytes!("../fixtures/registry/pypi/iniconfig-2.3.0-py3-none-any.whl.metadata"),
    ),
    (
        PYPI_WHEEL_220,
        "application/octet-stream",
        include_bytes!("../fixtures/registry/pypi/iniconfig-2.2.0-py3-none-any.whl"),
    ),
    (
        PYPI_METADATA_220,
        "application/octet-stream",
        include_bytes!("../fixtures/registry/pypi/iniconfig-2.2.0-py3-none-any.whl.metadata"),
    ),
];

/// The genuine bytes of a fixture, for assertions.
pub fn fixture(path: &str) -> &'static [u8] {
    FIXTURES
        .iter()
        .find(|(p, _, _)| *p == path)
        .map(|(_, _, bytes)| *bytes)
        .unwrap_or_default()
}

/// How the server answers one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    /// The fixture as it is.
    Genuine,
    /// The fixture with its last byte flipped: same length, wrong hash.
    Tampered,
    /// This status and a short body, instead of the fixture.
    Status(u16),
    /// Accepts the request and never answers, until the server stops.
    Stall,
    /// The full `Content-Length`, half the body, then the connection closes.
    Truncated,
}

/// What the accept loop and every connection share.
#[derive(Default)]
struct Shared {
    scenarios: Mutex<HashMap<String, Scenario>>,
    /// How many requests each path has had: how tests see what sluis fetched.
    requests: Mutex<HashMap<String, usize>>,
    /// Bodies served instead of a fixture (or where there is none): a path's
    /// content type and bytes.
    bodies: Mutex<HashMap<String, (String, Vec<u8>)>>,
    /// Go's index feed: module, version and when it was first served
    /// (unix seconds), served at `/index?since=…&limit=…`.
    index: Mutex<Vec<(String, String, i64)>>,
    stop: AtomicBool,
}

/// The server: listens on an ephemeral loopback port until dropped.
pub struct UpstreamServer {
    port: u16,
    shared: Arc<Shared>,
}

impl UpstreamServer {
    /// Start serving every fixture genuinely.
    pub fn start() -> UpstreamServer {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => unreachable!("test server can't bind: {e}"),
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(e) => unreachable!("test server has no address: {e}"),
        };
        let shared = Arc::new(Shared::default());
        let accept = Arc::clone(&shared);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if accept.stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(stream) = stream else { continue };
                let shared = Arc::clone(&accept);
                std::thread::spawn(move || answer(stream, &shared));
            }
        });
        UpstreamServer { port, shared }
    }

    /// How many requests the server has had so far, for any path.
    pub fn total_requests(&self) -> usize {
        self.shared
            .requests
            .lock()
            .map(|r| r.values().sum())
            .unwrap_or(0)
    }

    /// How many requests `path` has had so far.
    pub fn requests(&self, path: &str) -> usize {
        self.shared
            .requests
            .lock()
            .ok()
            .and_then(|r| r.get(path).copied())
            .unwrap_or(0)
    }

    /// How many requests had a path starting with `prefix` (a query counts).
    pub fn requests_matching(&self, prefix: &str) -> usize {
        self.shared
            .requests
            .lock()
            .map(|r| {
                r.iter()
                    .filter(|(p, _)| p.starts_with(prefix))
                    .map(|(_, n)| *n)
                    .sum()
            })
            .unwrap_or(0)
    }

    /// The loopback port it listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The origin to pass to `--upstream`.
    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Serve `bytes` at `path` from now on, instead of any fixture: for the
    /// metadata a test needs to control, such as a version published an
    /// hour ago.
    pub fn set_body(&self, path: &str, content_type: &str, bytes: Vec<u8>) {
        if let Ok(mut b) = self.shared.bodies.lock() {
            b.insert(path.to_string(), (content_type.to_string(), bytes));
        }
    }

    /// Serve these as Go's index feed: `(module, version, first served)`.
    pub fn set_index(&self, entries: Vec<(String, String, i64)>) {
        if let Ok(mut index) = self.shared.index.lock() {
            *index = entries;
            index.sort_by_key(|(_, _, at)| *at);
        }
    }

    /// Answer `path` according to `scenario` from now on.
    pub fn set(&self, path: &str, scenario: Scenario) {
        if let Ok(mut s) = self.shared.scenarios.lock() {
            s.insert(path.to_string(), scenario);
        }
    }
}

impl Drop for UpstreamServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the flag and exits.
        if TcpStream::connect(("127.0.0.1", self.port)).is_err() {}
    }
}

fn answer(mut stream: TcpStream, shared: &Shared) {
    let limits = Limits::standard();
    let head = {
        let mut reader = BufReader::new(&stream);
        read_request_head(&mut reader, &limits)
    };
    let Ok(request) = head.and_then(|h| parse_request_head(&h, &limits)) else {
        return;
    };
    if let Ok(mut r) = shared.requests.lock() {
        let count = r.entry(request.path.clone()).or_insert(0);
        *count = count.saturating_add(1);
    }
    if request.path.starts_with("/index?") {
        answer_index(&mut stream, shared, &request.path);
        return;
    }
    let stop = &shared.stop;
    let scenario = shared
        .scenarios
        .lock()
        .ok()
        .and_then(|s| s.get(&request.path).copied())
        .unwrap_or(Scenario::Genuine);
    let served = shared
        .bodies
        .lock()
        .ok()
        .and_then(|b| b.get(&request.path).cloned());
    if let Some((content_type, bytes)) = served {
        write(&mut stream, 200, &content_type, &bytes, None);
        return;
    }
    let Some((_, content_type, bytes)) = FIXTURES.iter().find(|(p, _, _)| *p == request.path)
    else {
        write(
            &mut stream,
            404,
            "text/plain",
            b"test server: no such fixture\n",
            None,
        );
        return;
    };
    match scenario {
        Scenario::Genuine => write(&mut stream, 200, content_type, bytes, None),
        Scenario::Tampered => {
            let mut tampered = bytes.to_vec();
            if let Some(last) = tampered.last_mut() {
                *last ^= 0xff;
            }
            write(&mut stream, 200, content_type, &tampered, None);
        }
        Scenario::Status(status) => write(
            &mut stream,
            status,
            "text/plain",
            b"test server: forced status\n",
            None,
        ),
        Scenario::Stall => {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Scenario::Truncated => {
            let half = bytes.get(..bytes.len() / 2).unwrap_or_default();
            write(&mut stream, 200, content_type, half, Some(bytes.len()));
            if stream.shutdown(Shutdown::Both).is_err() {}
        }
    }
}

/// Write a response; `claimed_length` overrides the `Content-Length` sent.
fn write(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    claimed_length: Option<usize>,
) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Test Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        claimed_length.unwrap_or(body.len())
    );
    if stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .is_err()
    {
        // The client went away; nothing left to do.
    }
}

/// Go's index: the entries first served at or after `since`, oldest first,
/// at most `limit`, a JSON object a line.
fn answer_index(stream: &mut TcpStream, shared: &Shared, path: &str) {
    let query = path.split_once('?').map_or("", |(_, q)| q);
    let value = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .map(str::to_string)
    };
    let since = value("since")
        .and_then(|s| sluis_core::time::parse_rfc3339(&s))
        .unwrap_or(0);
    let limit = value("limit")
        .and_then(|l| l.parse::<usize>().ok())
        .unwrap_or(2000)
        .min(2000);
    let body: String = shared
        .index
        .lock()
        .map(|index| {
            index
                .iter()
                .filter(|(_, _, at)| *at >= since)
                .take(limit)
                .map(|(module, version, at)| {
                    format!(
                        "{{\"Path\":\"{module}\",\"Version\":\"{version}\",\"Timestamp\":\"{}\"}}\n",
                        sluis_core::time::format_rfc3339(*at)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    write(
        stream,
        200,
        "text/plain; charset=utf-8",
        body.as_bytes(),
        None,
    );
}
