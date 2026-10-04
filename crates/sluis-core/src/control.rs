//! The control plane (ADR-0008, E3-S3): a second listener, apart from the
//! data plane, that takes every state change. Two endpoints so far: the
//! audit-log batch upload (`POST /control/v1/audit-log`, ADR-0002: logs are
//! pushed up), and the configuration reload (`POST /control/v1/reload`,
//! E7-S2), which reads the policy file again now, logs the diff, and
//! answers what it found. E7 completes the plane.
//!
//! A batch is JSON lines, each a JSON object with a numeric `schema`. It
//! carries an `Idempotency-Key`: the same key twice is stored once, so an
//! uploader that lost an answer can send the batch again.
//!
//! Batches are appended to `served.jsonl` under the plane's directory, one
//! write per batch under a lock. Each stored line is the uploaded line with an
//! `upload` member added (`batch`, `index`, `of`, `received`), so the file
//! itself says which batches it holds and whether each is whole: keys are
//! rebuilt from its tail at startup, and a batch cut short by a crash is
//! removed, so a retry stores it whole rather than being taken for a repeat.
//! [`original_line`] gives an uploaded line back.

use crate::book::Book;
use crate::clock::now_unix;
use crate::fsutil::open_append;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::{Request, text};
use crate::json::{self, Value};
use crate::osv::db::Advisories;
use crate::policy::watch::{Reload, Watched};
use crate::protocol::{PROTOCOL_VERSION, check_version_as};
use crate::record::Record;
use crate::review::{self, Assessment, Known, Now, Target};
use crate::time::format_rfc3339;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Where downstreams upload their audit logs.
pub const AUDIT_LOG_PATH: &str = "/control/v1/audit-log";

/// Where an operator asks the server to read its configuration files again
/// (`sluis server reload`).
pub const RELOAD_PATH: &str = "/control/v1/reload";

/// Where a developer's SBOM is reviewed against what the server knows
/// (`sluis sbom check`, E10 story 3).
pub const SBOM_PATH: &str = "/control/v1/sbom";

/// The header that makes an upload safe to repeat.
pub const IDEMPOTENCY_HEADER: &str = "Idempotency-Key";

/// How many recent batch keys the plane remembers. An uploader only ever
/// repeats its latest batch, so a window is enough.
const KEY_WINDOW: usize = 10_000;

/// How much of the end of `served.jsonl` is read at startup to find the
/// batches already stored.
const TAIL_BYTES: u64 = 16 * 1024 * 1024;

/// The largest audit-log batch accepted. The listener takes more (an SBOM to
/// review can be megabytes); a batch never needs to.
const MAX_BATCH_BYTES: usize = 1024 * 1024;

/// The longest idempotency key accepted.
const MAX_KEY_LEN: usize = 128;

/// The control plane's state: where batches go, and the keys already seen.
#[derive(Debug)]
pub struct ControlPlane {
    dir: PathBuf,
    protocol: u32,
    seen: Mutex<Seen>,
    /// The policy file the gate enforces, and the book its reloads are
    /// noted in: what `POST /control/v1/reload` reads again.
    reload: Option<(Arc<Watched>, Arc<Book>)>,
    /// The book and the advisory data an SBOM is reviewed against: what
    /// `POST /control/v1/sbom` reads.
    review: Option<(Arc<Book>, Arc<Advisories>)>,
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
        let received = dir.join("served.jsonl");
        for key in recover(&received)? {
            seen.remember(key);
        }
        Ok(ControlPlane {
            dir,
            protocol: PROTOCOL_VERSION,
            seen: Mutex::new(seen),
            reload: None,
            review: None,
        })
    }

    /// The same plane, reloading `policy` on request and noting each reload
    /// in `book`.
    #[mvl::total]
    pub fn with_reload(self, policy: Arc<Watched>, book: Arc<Book>) -> ControlPlane {
        ControlPlane {
            reload: Some((policy, book)),
            ..self
        }
    }

    /// The same plane, reviewing SBOMs against `book` and `advisories`.
    #[mvl::total]
    pub fn with_review(self, book: Arc<Book>, advisories: Arc<Advisories>) -> ControlPlane {
        ControlPlane {
            review: Some((book, advisories)),
            ..self
        }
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
        let endpoint = match head.path.as_str() {
            AUDIT_LOG_PATH => "the audit-log endpoint",
            RELOAD_PATH if self.reload.is_some() => "the reload endpoint",
            SBOM_PATH if self.review.is_some() => "the SBOM review endpoint",
            _ => return json_status(404, "Not Found", "no such control-plane endpoint"),
        };
        if head.method != "POST" {
            return json_status(405, "Method Not Allowed", &format!("{endpoint} takes POST"));
        }
        if let Err(refusal) = check_version_as(&head, self.protocol) {
            return refusal;
        }
        if head.path == RELOAD_PATH {
            return self.reload();
        }
        if head.path == SBOM_PATH {
            return self.review(&body);
        }
        if body.len() > MAX_BATCH_BYTES {
            return json_status(
                413,
                "Content Too Large",
                "an audit-log batch is at most 1 MiB; send it in smaller batches",
            );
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

    /// Read the policy file again now, note what that found, and answer
    /// it: `200` with the outcome (and the diff of a change that took), or
    /// `422` with the line a broken file fails at, the policy in force
    /// staying.
    #[mvl::partial]
    #[mvl::effect(Fs, Console)]
    fn reload(&self) -> Response {
        let Some((policy, book)) = &self.reload else {
            return json_status(404, "Not Found", "no such control-plane endpoint");
        };
        let Some(reload) = policy.reload() else {
            return json_status(
                409,
                "Conflict",
                "this server's policy is not read from a file",
            );
        };
        book.note_reload(&reload);
        let (outcome, from, diff) = match &reload {
            Reload::Loaded { from, diff } => ("loaded", from, diff.as_str()),
            Reload::Unchanged(from) => ("unchanged", from, ""),
            Reload::Refused(why) => {
                return json_status(
                    422,
                    "Unprocessable Content",
                    &format!("{why}; the policy in force stays"),
                );
            }
        };
        let mut response = text(
            200,
            "OK",
            &format!(
                "{{\"outcome\":{},\"from\":{},\"diff\":{}}}\n",
                json::quote(outcome),
                json::quote(from),
                json::quote(diff)
            ),
        );
        response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        response
    }

    /// Review an SBOM: each component's package URL looked up in the book
    /// (every record of its version), its advisories now from the offline
    /// data, and how many users the proxies' uploaded logs say were served
    /// it. `400` for a document that isn't a CycloneDX or SPDX SBOM.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn review(&self, body: &[u8]) -> Response {
        let Some((book, advisories)) = &self.review else {
            return json_status(404, "Not Found", "no such control-plane endpoint");
        };
        let purls = match review::purls(body) {
            Ok(purls) => purls,
            Err(why) => return json_status(400, "Bad Request", &format!("not an SBOM: {why}")),
        };
        let users = served_users(&self.received_path());
        let mut assessments = Vec::new();
        for purl in purls {
            let target = review::target(&purl);
            let (known, now, served) = match &target {
                Target::Package {
                    registry,
                    name,
                    version,
                } => {
                    book.refresh_package(*registry, name);
                    let records: Vec<Record> = book
                        .artifacts_of(&(*registry, name.clone(), version.clone(), None))
                        .iter()
                        .filter_map(|id| book.record(id))
                        .collect();
                    let served: HashSet<&String> = records
                        .iter()
                        .filter_map(|r| users.get(&r.purl()))
                        .flatten()
                        .collect();
                    let now = match advisories.affecting(
                        *registry,
                        name,
                        std::slice::from_ref(version),
                    ) {
                        Ok(mut found) => Now::Checked(found.pop().unwrap_or_default()),
                        Err(e) => Now::Unavailable(format!("{e:?}")),
                    };
                    (known(&records), Some(now), served.len())
                }
                Target::Other(_) | Target::Unreadable => (None, None, 0),
            };
            assessments.push(Assessment {
                purl,
                target,
                known,
                now,
                users: served,
            });
        }
        let mut response = text(200, "OK", &review::answer(&assessments).to_json());
        response.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        response
    }

    /// Append a checked batch, once per key.
    #[mvl::partial]
    #[mvl::effect(Fs, Clock)]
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

    /// One write for the whole batch, synced: each line as uploaded, with the
    /// batch's identity added.
    #[mvl::partial]
    #[mvl::effect(Fs, Clock)]
    fn append(&self, key: &str, lines: &[&str]) -> io::Result<()> {
        let received = format_rfc3339(now_unix());
        let mut batch = String::new();
        for (index, line) in lines.iter().enumerate() {
            let head = line.trim_end().strip_suffix('}').unwrap_or(line);
            batch.push_str(&format!(
                "{head},\"upload\":{{\"batch\":{},\"index\":{index},\"of\":{},\"received\":\"{received}\"}}}}\n",
                json::quote(key),
                lines.len()
            ));
        }
        let mut log = open_append(&self.received_path())?;
        let before = log.metadata()?.len();
        let written = log
            .write_all(batch.as_bytes())
            .and_then(|()| log.sync_all());
        if written.is_err() {
            // A batch that failed part-way is taken back out: the retry
            // stores it whole, and the file never holds two copies.
            match log.set_len(before) {
                Ok(()) | Err(_) => {}
            }
        }
        written
    }
}

/// An uploaded line as the downstream wrote it: a stored line without its
/// `upload` member.
#[mvl::total]
pub fn original_line(stored: &str) -> String {
    match stored.rfind(",\"upload\":{") {
        Some(index) => format!("{}}}", stored.get(..index).unwrap_or("")),
        None => stored.to_string(),
    }
}

/// The batch keys in the tail of the received log, oldest first, whole
/// batches only. A batch cut short at the end of the file (one write per
/// batch, so only the last can be) is removed from it, so a retry stores it
/// whole.
#[mvl::partial]
#[mvl::effect(Fs)]
fn recover(path: &std::path::Path) -> io::Result<Vec<String>> {
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    // Whole lines only: a fragment at either end is not read.
    let end = tail
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i.saturating_add(1));
    let skip = if start > 0 {
        tail.iter()
            .position(|b| *b == b'\n')
            .map_or(end, |i| i.saturating_add(1))
    } else {
        0
    };
    let text = String::from_utf8_lossy(tail.get(skip..end).unwrap_or(&[])).into_owned();
    // (key, lines seen, lines in the batch, byte offset of its first line)
    let mut batches: Vec<(String, u64, u64, u64)> = Vec::new();
    let mut offset = start.saturating_add(u64::try_from(skip).unwrap_or(0));
    for line in text.lines() {
        let width = u64::try_from(line.len()).unwrap_or(0).saturating_add(1);
        if let Ok(value) = json::parse(line.as_bytes()) {
            let upload = value.get("upload");
            let key = upload.and_then(|u| u.get("batch")).and_then(Value::as_str);
            let of = match upload.and_then(|u| u.get("of")) {
                Some(Value::Number(n)) => *n as u64,
                _ => 0,
            };
            if let Some(key) = key {
                match batches.last_mut() {
                    Some((last, seen, _, _)) if last == key => *seen = seen.saturating_add(1),
                    _ => batches.push((key.to_string(), 1, of, offset)),
                }
            }
        }
        offset = offset.saturating_add(width);
    }
    let cut = if end < tail.len() {
        // Bytes after the last newline: an unfinished line.
        Some(start.saturating_add(u64::try_from(end).unwrap_or(0)))
    } else {
        None
    };
    let unfinished = batches.last().filter(|(_, seen, of, _)| seen != of);
    let truncate_to = match (unfinished, cut) {
        (Some((_, _, _, first)), _) => Some(*first),
        (None, cut) => cut,
    };
    if let Some(at) = truncate_to {
        file.set_len(at)?;
        file.sync_all()?;
    }
    Ok(batches
        .into_iter()
        .filter(|(_, seen, of, _)| seen == of)
        .map(|(key, _, _, _)| key)
        .collect())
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
                if value.get("upload").is_some() {
                    return Err(format!(
                        "line {number} has an \"upload\" member, which the server adds"
                    ));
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

/// What the records of one version say together: the worst state (and its
/// reason), the earliest first-seen, and every advisory they noted. `None`
/// without records.
#[mvl::partial]
fn known(records: &[Record]) -> Option<Known> {
    let worst = records.iter().max_by_key(|r| review::rank(r.state))?;
    let mut advisories_then: Vec<String> = records
        .iter()
        .flat_map(|r| r.advisories.iter().cloned())
        .collect();
    advisories_then.sort();
    advisories_then.dedup();
    Some(Known {
        state: worst.state,
        reason: worst.reason.clone(),
        first_seen: records
            .iter()
            .map(|r| r.first_seen)
            .min()
            .unwrap_or(worst.first_seen),
        advisories_then,
        files: records.len(),
    })
}

/// Who was served each artifact, by its package URL, from the uploaded
/// `served.jsonl` (missing or unreadable lines count as nothing served).
#[mvl::partial]
#[mvl::effect(Fs)]
fn served_users(path: &std::path::Path) -> HashMap<String, HashSet<String>> {
    let mut users: HashMap<String, HashSet<String>> = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return users;
    };
    for line in text.lines() {
        let Ok(doc) = json::parse(line.as_bytes()) else {
            continue;
        };
        let field = |name: &str| doc.get(name).and_then(Value::as_str).map(str::to_string);
        if let (Some(purl), Some(who)) = (field("purl"), field("who")) {
            users.entry(purl).or_default().insert(who);
        }
    }
    users
}
