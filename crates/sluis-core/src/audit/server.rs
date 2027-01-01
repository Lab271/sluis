//! `sluis audit --server` (E4-S10; spec 001, Req 10; ADR-0013): every locked
//! name, version and hash checked against what the sluis server decided.
//! The snapshot is fetched and verified first (signature against the pinned
//! key, sequence against the one this machine held); then the gate is asked
//! the release state of each locked package. A version that is recalled,
//! blocked, held, or never seen by the gate fails, and so does a locked hash
//! that differs from the one the gate released. No package is downloaded.

use super::Finding;
use crate::guard::with_authorization;
use crate::http::Limits;
use crate::http::client::fetch_via;
use crate::http::request::RequestHead;
use crate::http::tls::TlsClient;
use crate::json::{self, Value};
use crate::model::{LockSource, LockfileEntry};
use crate::protocol::{PROTOCOL_VERSION, STATE_PATH, forward_headers_as};
use crate::record::package_url;
use crate::registry::Registry;
use crate::snapshot::{Accepted, Follower, KEY_PATH, SNAPSHOT_PATH, Snapshot};
use std::collections::BTreeMap;

/// A sluis server's gate: on loopback with the token it requires, or over
/// mTLS, where the client certificate is the credential (E8-S1). The token
/// is `None` when there is none to present: over mTLS, and to the local
/// proxy, which asks for no token (#496).
#[derive(Debug, Clone)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub token: Option<String>,
    pub tls: Option<TlsClient>,
}

/// Why the server couldn't be asked, or its answer couldn't be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    Network(String),
    Status {
        path: String,
        status: u16,
    },
    /// The snapshot was forged, rolled back, or signed by another key.
    Snapshot(String),
    Malformed(String),
}

impl Server {
    #[mvl::partial]
    pub fn get(&self, path: &str) -> Result<Vec<u8>, ServerError> {
        let headers = forward_headers_as(&RequestHead::get(path), PROTOCOL_VERSION);
        let token = self
            .tls
            .is_none()
            .then_some(self.token.as_deref())
            .flatten();
        let headers = with_authorization(&headers, token);
        let response = fetch_via(
            self.tls.as_ref(),
            &self.host,
            self.port,
            path,
            &headers,
            &Limits::standard(),
        )
        .map_err(|e| ServerError::Network(format!("{e:?}")))?;
        if response.status != 200 {
            return Err(ServerError::Status {
                path: path.to_string(),
                status: response.status,
            });
        }
        Ok(response.body)
    }
}

/// The current snapshot, verified: the server's key pinned on first use (or
/// as given), the signature and the sequence checked.
#[mvl::partial]
pub fn snapshot(server: &Server, follower: &Follower) -> Result<Snapshot, ServerError> {
    if follower.key().is_none() {
        let key = server.get(KEY_PATH)?;
        follower
            .pin(String::from_utf8_lossy(&key).trim())
            .map_err(ServerError::Snapshot)?;
    }
    let text = server.get(SNAPSHOT_PATH)?;
    match follower.accept(&String::from_utf8_lossy(&text)) {
        Ok(Accepted::Newer(snapshot)) => Ok(snapshot),
        Ok(Accepted::Same) => Snapshot::from_signed_json(
            &String::from_utf8_lossy(&text),
            &follower.key().unwrap_or_default(),
        )
        .map_err(|e| ServerError::Snapshot(format!("{e:?}"))),
        Err(e) => Err(ServerError::Snapshot(format!("{e:?}"))),
    }
}

/// The findings for `locked` against the server: one per locked registry
/// entry that the server hasn't released as locked.
#[mvl::partial]
pub fn check(
    server: &Server,
    follower: &Follower,
    locked: &[(Registry, LockfileEntry)],
) -> Result<Vec<Finding>, ServerError> {
    let snapshot = snapshot(server, follower)?;
    // Versions by package, asked once per package.
    let mut asked: BTreeMap<(&'static str, String), Vec<String>> = BTreeMap::new();
    for (registry, entry) in locked {
        if matches!(entry.source, LockSource::Registry { .. }) {
            asked
                .entry((registry.name(), entry.name.clone()))
                .or_default()
                .push(entry.version.clone());
        }
    }
    let mut states: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    for ((registry, name), mut versions) in asked {
        versions.sort();
        versions.dedup();
        // npm's scope has one slash; a Go module path has several.
        let encoded = if registry == Registry::Go.name() {
            name.replace('/', "%2f")
        } else {
            name.replacen('/', "%2f", 1)
        };
        let path = format!(
            "{STATE_PATH}{registry}/{encoded}?versions={}",
            versions.join(",")
        );
        let body = server.get(&path)?;
        let doc =
            json::parse(&body).map_err(|e| ServerError::Malformed(format!("{path}: {e:?}")))?;
        let Some(Value::Object(found)) = doc.get("versions") else {
            return Err(ServerError::Malformed(format!("{path}: no versions")));
        };
        for (version, state) in found {
            states.insert(
                (registry.to_string(), name.clone(), version.clone()),
                state.clone(),
            );
        }
    }
    let mut findings = Vec::new();
    for (registry, entry) in locked {
        if !matches!(entry.source, LockSource::Registry { .. }) {
            continue;
        }
        let key = (
            registry.name().to_string(),
            entry.name.clone(),
            entry.version.clone(),
        );
        let state = states.get(&key);
        if [Registry::Pypi, Registry::Go].contains(registry) {
            findings.extend(file_findings(*registry, entry, state, &snapshot));
            continue;
        }
        let field = |name: &str| {
            state
                .and_then(|s| s.get(name))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let purl = package_url(*registry, &entry.name, &entry.version);
        let finding = |rule: &'static str, detail: String, advice: &str| Finding {
            kind: None,
            rule,
            registry: *registry,
            name: entry.name.clone(),
            version: entry.version.clone(),
            fails: true,
            detail,
            advice: advice.to_string(),
        };
        if let Some(withdrawn) = snapshot.withdrawn(&purl) {
            findings.push(finding(
                if withdrawn.state.name() == "blocked" {
                    "blocked"
                } else {
                    "recalled"
                },
                format!(
                    "{} by the sluis server (snapshot {}): {}",
                    withdrawn.state.name(),
                    snapshot.sequence,
                    withdrawn.reason
                ),
                "move to a version the server releases, or remove the package",
            ));
            continue;
        }
        match field("state").as_str() {
            "released" => {
                let locked_hash = entry.native_hash.as_ref().map(|h| h.describe());
                let released = field("native");
                if let Some(locked_hash) = locked_hash.filter(|h| *h != released) {
                    findings.push(finding(
                        "hash",
                        format!("locked as {locked_hash}, but the server released {released}"),
                        "the lockfile doesn't describe the bytes sluis serves: resolve it again through sluis",
                    ));
                }
            }
            "recalled" | "blocked" => findings.push(finding(
                if field("state") == "blocked" { "blocked" } else { "recalled" },
                format!("{} by the sluis server: {}", field("state"), field("reason")),
                "move to a version the server releases, or remove the package",
            )),
            "quarantined" => findings.push(finding(
                "held",
                format!("held by the sluis server: {}", field("reason")),
                "wait until the server releases it, or move to a version it releases",
            )),
            _ => findings.push(finding(
                "unknown",
                "not known to the sluis server: it was never resolved through it".to_string(),
                "resolve it through sluis (`sluis setup`), so the gate checks it before it is locked",
            )),
        }
    }
    Ok(findings)
}

/// The findings for one locked version that has several files: a PyPI
/// version, or a Go module's zip and `go.mod`. The server has a record per
/// file it fetched; the lock pins files by hash, so the files that count are
/// the ones whose hash it pins (all, if it pins none). PyPI's `.metadata`
/// files show the version was resolved through the server but are never
/// pinned.
#[mvl::total]
fn file_findings(
    registry: Registry,
    entry: &LockfileEntry,
    state: Option<&Value>,
    snapshot: &Snapshot,
) -> Vec<Finding> {
    let finding = |rule: &'static str, detail: String, advice: &str| Finding {
        kind: None,
        rule,
        registry,
        name: entry.name.clone(),
        version: entry.version.clone(),
        fails: true,
        detail,
        advice: advice.to_string(),
    };
    let text = |file: &Value, key: &str| {
        file.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let files: Vec<&Value> = match state.and_then(|s| s.get("files")) {
        Some(Value::Array(files)) => files.iter().collect(),
        _ => Vec::new(),
    };
    if files.is_empty() {
        return vec![finding(
            "unknown",
            "not known to the sluis server: it was never resolved through it".to_string(),
            if registry == Registry::Go {
                "resolve it through sluis (`sluis setup`, then `go mod download` or `go build`), so the gate checks it before it is locked"
            } else {
                "resolve it through sluis (`sluis setup`, then `uv sync` or `pip install`), so the gate checks it before it is locked"
            },
        )];
    }
    let (metadata, dists): (Vec<&Value>, Vec<&Value>) = files
        .into_iter()
        .partition(|f| text(f, "purl").ends_with(".metadata"));
    // A Go module's two files each have their own hash: the one the lock
    // pins for the zip must be the zip's, and the one for the `go.mod` the
    // `go.mod`'s, whatever the other says.
    if registry == Registry::Go {
        for locked in &entry.hashes {
            let described = locked.describe();
            let suffix = if described.ends_with(" go.mod") {
                ".mod"
            } else {
                ".zip"
            };
            let released = dists.iter().find(|f| text(f, "purl").ends_with(suffix));
            if let Some(file) = released.filter(|f| text(f, "native") != described) {
                return vec![finding(
                    "hash",
                    format!(
                        "locked as {described}, but the server released {}",
                        text(file, "native")
                    ),
                    "the lockfile doesn't describe the bytes sluis serves: resolve it again through sluis",
                )];
            }
        }
    }
    let pinned: Vec<&Value> = if entry.hashes.is_empty() {
        dists.clone()
    } else {
        dists
            .iter()
            .copied()
            .filter(|f| {
                let native = text(f, "native");
                entry.hashes.iter().any(|h| h.describe() == native)
            })
            .collect()
    };
    if ![pinned.is_empty(), !dists.is_empty()].contains(&false) {
        let released: Vec<String> = dists.iter().map(|f| text(f, "native")).collect();
        return vec![finding(
            "hash",
            format!(
                "the lockfile pins {} file{}, but the server released {}",
                entry.hashes.len(),
                if entry.hashes.len() == 1 { "" } else { "s" },
                released.join(", ")
            ),
            "the lockfile doesn't describe the bytes sluis serves: resolve it again through sluis",
        )];
    }
    // No distribution fetched yet (a bare `uv lock`): the metadata files
    // stand for the version.
    let judged = if pinned.is_empty() { metadata } else { pinned };
    let mut found = Vec::new();
    for file in judged {
        let purl = text(file, "purl");
        if let Some(withdrawn) = snapshot.withdrawn(&purl) {
            found.push(finding(
                if withdrawn.state.name() == "blocked" {
                    "blocked"
                } else {
                    "recalled"
                },
                format!(
                    "{} by the sluis server (snapshot {}): {}",
                    withdrawn.state.name(),
                    snapshot.sequence,
                    withdrawn.reason
                ),
                "move to a version the server releases, or remove the package",
            ));
            continue;
        }
        match text(file, "state").as_str() {
            "recalled" | "blocked" => found.push(finding(
                if text(file, "state") == "blocked" {
                    "blocked"
                } else {
                    "recalled"
                },
                format!(
                    "{} by the sluis server: {}",
                    text(file, "state"),
                    text(file, "reason")
                ),
                "move to a version the server releases, or remove the package",
            )),
            "quarantined" => found.push(finding(
                "held",
                format!("held by the sluis server: {}", text(file, "reason")),
                "wait until the server releases it, or move to a version it releases",
            )),
            _ => {}
        }
    }
    found
}
