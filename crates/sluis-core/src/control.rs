//! The control plane (ADR-0008, E3-S3): a second listener, apart from the
//! data plane, that takes machine calls only. E3 has one endpoint, the
//! audit-log batch upload (`POST /control/v1/audit-log`, ADR-0002: logs are
//! pushed up); E7 completes the plane.
//!
//! A batch is JSON lines, each a JSON object with a numeric `schema`. It
//! carries an `Idempotency-Key`: the same key twice is stored once, so an
//! uploader that lost an answer can send the batch again. Batches are
//! appended to `served.jsonl` under the plane's directory (one writer, under
//! a lock) and the key is then recorded in `keys`, so keys survive a restart.

use crate::fsutil::open_append;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::json::{self, Value};
use crate::protocol::{PROTOCOL_VERSION, check_version_as};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Mutex;

/// The one control-plane path.
pub const AUDIT_LOG_PATH: &str = "/control/v1/audit-log";

/// The header that makes an upload safe to repeat.
pub const IDEMPOTENCY_HEADER: &str = "Idempotency-Key";

/// How many recent batch keys the plane remembers. An uploader only ever
/// repeats its latest batch, so a window is enough.
const KEY_WINDOW: usize = 10_000;

/// The longest idempotency key accepted.
const MAX_KEY_LEN: usize = 128;

/// The control plane's state: where batches go, and the keys already seen.
#[derive(Debug)]
pub struct ControlPlane {
    dir: PathBuf,
    protocol: u32,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    recent: VecDeque<String>,
    set: HashSet<String>,
}

impl Seen {
    #[mvl::total]
    fn remember(&mut self, key: String) {
        if self.recent.len() >= KEY_WINDOW {
            if let Some(oldest) = self.recent.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.set.insert(key.clone());
        self.recent.push_back(key);
    }
}

impl ControlPlane {
    /// A control plane keeping uploaded batches under `dir`, with the keys of
    /// earlier batches read back from there.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(dir: PathBuf) -> io::Result<ControlPlane> {
        crate::fsutil::create_private_dir(&dir)?;
        let mut seen = Seen::default();
        match fs::read_to_string(dir.join("keys")) {
            Ok(text) => {
                for key in text.lines().filter(|l| !l.is_empty()) {
                    seen.remember(key.to_string());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(ControlPlane {
            dir,
            protocol: PROTOCOL_VERSION,
            seen: Mutex::new(seen),
        })
    }

    /// The same plane, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> ControlPlane {
        ControlPlane { protocol, ..self }
    }

    /// Where uploaded `served.jsonl` batches are appended.
    #[mvl::total]
    pub fn received_path(&self) -> PathBuf {
        self.dir.join("served.jsonl")
    }

    /// Answer a control-plane request. The caller has already checked the
    /// per-user token and the `Host`.
    #[mvl::partial]
    pub fn handle(&self, request: Request) -> Response {
        let Request { head, body } = request;
        if head.path != AUDIT_LOG_PATH {
            return json_status(404, "Not Found", "no such control-plane endpoint");
        }
        if head.method != "POST" {
            return json_status(
                405,
                "Method Not Allowed",
                "the audit-log endpoint takes POST",
            );
        }
        if let Err(refusal) = check_version_as(&head, self.protocol) {
            return refusal;
        }
        let Some(key) = valid_key(&head) else {
            return json_status(
                400,
                "Bad Request",
                "an Idempotency-Key of 1 to 128 letters, digits and . _ : - is required",
            );
        };
        let lines = match batch_lines(&body) {
            Ok(lines) => lines,
            Err(message) => return json_status(400, "Bad Request", &message),
        };
        self.store(key, &lines)
    }

    /// Append a checked batch, once per key.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn store(&self, key: String, lines: &[&str]) -> Response {
        let Ok(mut seen) = self.seen.lock() else {
            return json_status(
                500,
                "Internal Server Error",
                "the control plane is unavailable",
            );
        };
        if seen.set.contains(&key) {
            return accepted(0, true);
        }
        match self.append(&key, lines) {
            Ok(()) => {
                seen.remember(key);
                accepted(lines.len(), false)
            }
            Err(e) => json_status(
                500,
                "Internal Server Error",
                &format!("the batch was not stored: {e}"),
            ),
        }
    }

    /// One write for the whole batch, synced, then the key.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn append(&self, key: &str, lines: &[&str]) -> io::Result<()> {
        let mut batch = String::new();
        for line in lines {
            batch.push_str(line);
            batch.push('\n');
        }
        let mut log = open_append(&self.received_path())?;
        log.write_all(batch.as_bytes())?;
        log.sync_all()?;
        let mut keys = open_append(&self.dir.join("keys"))?;
        keys.write_all(format!("{key}\n").as_bytes())?;
        keys.sync_all()
    }
}

/// The request's idempotency key, if it is one.
#[mvl::total]
fn valid_key(head: &RequestHead) -> Option<String> {
    let key = head.header(IDEMPOTENCY_HEADER)?.trim();
    let checks = [
        !key.is_empty(),
        key.len() <= MAX_KEY_LEN,
        key.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')),
    ];
    (!checks.contains(&false)).then(|| key.to_string())
}

/// The lines of a batch, each checked to be a JSON object with a numeric
/// `schema`, or the message saying which line isn't.
#[mvl::total]
fn batch_lines(body: &[u8]) -> Result<Vec<&str>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "the batch is not UTF-8".to_string())?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err("the batch has no lines".to_string());
    }
    for (index, line) in lines.iter().enumerate() {
        let number = index.saturating_add(1);
        match json::parse(line.as_bytes()) {
            Ok(value @ Value::Object(_)) => {
                if !matches!(value.get("schema"), Some(Value::Number(_))) {
                    return Err(format!("line {number} has no numeric \"schema\" field"));
                }
            }
            Ok(_) => return Err(format!("line {number} is not a JSON object")),
            Err(e) => return Err(format!("line {number} is not JSON: {e:?}")),
        }
    }
    Ok(lines)
}

#[mvl::total]
fn accepted(count: usize, duplicate: bool) -> Response {
    let mut response = text(
        200,
        "OK",
        &format!("{{\"accepted\":{count},\"duplicate\":{duplicate}}}\n"),
    );
    response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    response
}

/// A JSON error body: control-plane callers are programs, not people.
#[mvl::total]
fn json_status(status: u16, reason: &str, message: &str) -> Response {
    let escaped: String = message
        .chars()
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            c if c.is_control() => vec![' '],
            c => vec![c],
        })
        .collect();
    let mut response = text(status, reason, &format!("{{\"error\":\"{escaped}\"}}\n"));
    response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    response
}
