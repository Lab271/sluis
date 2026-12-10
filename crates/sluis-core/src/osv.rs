//! Advisories from OSV.dev for `sluis audit` (E2b-S3): which locked
//! versions have a known advisory, and whether that fails the audit.
//!
//! Online, this asks `POST /v1/querybatch` (IDs only), then
//! `GET /v1/vulns/{id}` for each ID found. Any network failure, unexpected
//! status or malformed answer is an [`OsvError`]: the audit fails closed and
//! never treats "couldn't ask" as "no advisories".
//!
//! The rules (`judge`) are shared with the offline mode, so both give the
//! same result on the same data.

use std::collections::BTreeMap;

pub mod db;
pub mod version;

use crate::http::Limits;
use crate::http::client::{self, FetchError};
use crate::http::response::Response;
use crate::http::tls::TlsClient;
use crate::json::{self, Value};
use crate::model::{LockSource, LockfileEntry};
use crate::policy::Severity;
use crate::registry::Registry;

/// Queries per `querybatch` request: OSV's documented limit.
pub const BATCH_SIZE: usize = 1000;

/// Result pages followed per query before giving up, so a peer that never
/// stops paginating can't hold an audit forever.
const MAX_PAGES: usize = 100;

/// Why OSV couldn't be asked, or couldn't be understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsvError {
    /// The request failed before an answer: resolve, connect, TLS, timeout, I/O.
    Network(String),
    /// OSV answered with a status other than 200.
    Status { path: String, status: u16 },
    /// The answer isn't what OSV documents.
    Malformed(&'static str),
    /// A query still had more pages after [`MAX_PAGES`].
    TooManyPages,
    /// Offline, but there is no bulk data for this ecosystem: run
    /// `sluis audit update-db`.
    NoDatabase(String),
    /// The bulk data on disk can't be trusted or read: what is wrong.
    Database(String),
}

/// Where OSV is. [`Endpoint::osv`] is the real service; tests use a plain
/// loopback stand-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Endpoint {
    /// `https://api.osv.dev`.
    #[mvl::total]
    pub fn osv() -> Endpoint {
        Endpoint {
            host: "api.osv.dev".to_string(),
            port: 443,
            tls: true,
        }
    }

    /// `http://{host}:{port}`, for tests.
    #[mvl::total]
    pub fn plain(host: &str, port: u16) -> Endpoint {
        Endpoint {
            host: host.to_string(),
            port,
            tls: false,
        }
    }
}

/// An advisory, as much of it as the rules need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    /// From the GHSA `database_specific.severity` label; `None` when OSV
    /// gives no label (unknown, which is reported rather than passed).
    pub severity: Option<Severity>,
    /// OSV marks it `withdrawn`: it was wrong and is ignored.
    pub withdrawn: bool,
    /// From `database_specific.informational` (RustSec): the advisory is a
    /// kind of notice (`unmaintained`, `notice`), not a vulnerability, and
    /// carries no severity by design. `None` for an ordinary advisory.
    pub informational: Option<String>,
    pub summary: String,
}

/// What an advisory means for the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The audit fails.
    Fails,
    /// Shown, but doesn't fail: below the threshold, or no threshold set.
    Reported,
    /// Withdrawn: not shown.
    Ignored,
}

/// A locked package version with an advisory that isn't ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub registry: Registry,
    pub name: String,
    pub version: String,
    pub advisory: Advisory,
    pub verdict: Verdict,
}

/// The rules: a withdrawn advisory is ignored; `MAL-` (malware) always fails;
/// an informational advisory (`unmaintained`, `notice`) is only reported;
/// otherwise an advisory fails at or above the threshold, and is reported
/// below it or with no threshold. With a threshold set, an unknown severity
/// fails too: an unlabelled advisory can't be shown to be below it.
#[mvl::total]
pub fn judge(advisory: &Advisory, threshold: Option<Severity>) -> Verdict {
    if advisory.withdrawn {
        return Verdict::Ignored;
    }
    if advisory.id.starts_with("MAL-") {
        return Verdict::Fails;
    }
    if advisory.informational.as_deref().is_some_and(is_notice) {
        return Verdict::Reported;
    }
    match (advisory.severity, threshold) {
        (Some(severity), Some(threshold)) if severity >= threshold => Verdict::Fails,
        (None, Some(_)) => Verdict::Fails,
        _ => Verdict::Reported,
    }
}

/// OSV's name for a registry's ecosystem.
#[mvl::total]
pub fn ecosystem(registry: Registry) -> &'static str {
    match registry {
        Registry::Cargo => "crates.io",
        Registry::Npm => "npm",
        Registry::Pypi => "PyPI",
        Registry::Go => "Go",
    }
}

/// Read one advisory (`GET /v1/vulns/{id}`, or an entry of the bulk data).
#[mvl::total]
pub fn parse_advisory(bytes: &[u8]) -> Result<Advisory, OsvError> {
    let doc = json::parse(bytes).map_err(|_| OsvError::Malformed("advisory isn't JSON"))?;
    advisory_from(&doc)
}

/// [`parse_advisory`] for a document that is already parsed.
#[mvl::total]
pub fn advisory_from(doc: &Value) -> Result<Advisory, OsvError> {
    let id = doc
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| is_advisory_id(id))
        .ok_or(OsvError::Malformed("advisory without a usable id"))?;
    let severity = doc
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(Value::as_str)
        .and_then(severity_label);
    Ok(Advisory {
        id: id.to_string(),
        severity,
        withdrawn: doc.get("withdrawn").is_some(),
        informational: doc
            .get("database_specific")
            .and_then(|d| d.get("informational"))
            .and_then(Value::as_str)
            .map(str::to_string),
        summary: doc
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

/// The informational kind of each advisory that has one, by ID: what a
/// record keeps beside the IDs, so a notice reads differently from a CVE.
#[mvl::total]
pub fn kinds(found: &[Advisory]) -> BTreeMap<String, String> {
    found
        .iter()
        .filter_map(|a| Some((a.id.clone(), a.informational.clone()?)))
        .collect()
}

/// `verdict`, raised to [`Verdict::Fails`] when the policy blocks informational
/// advisories (`informational = "block"`) and `advisory` is a notice (#410).
#[mvl::total]
pub fn enforce(verdict: Verdict, advisory: &Advisory, block_informational: bool) -> Verdict {
    if !block_informational {
        return verdict;
    }
    if verdict != Verdict::Reported {
        return verdict;
    }
    if advisory.informational.as_deref().is_some_and(is_notice) {
        Verdict::Fails
    } else {
        verdict
    }
}

/// The informational kinds that only warn. `unsound` is a real soundness
/// bug and keeps failing, as does any kind not known here (#410).
#[mvl::total]
fn is_notice(kind: &str) -> bool {
    matches!(kind, "unmaintained" | "notice")
}

#[mvl::total]
fn severity_label(label: &str) -> Option<Severity> {
    match label.to_ascii_uppercase().as_str() {
        "LOW" => Some(Severity::Low),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "HIGH" => Some(Severity::High),
        "CRITICAL" => Some(Severity::Critical),
        _ => None,
    }
}

/// An advisory ID that is safe to put in a URL path.
#[mvl::total]
fn is_advisory_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | ':'))
}

/// Every registry package in `locked` with a non-ignored OSV advisory,
/// asked of `endpoint`. Non-registry entries aren't asked about: OSV keys on
/// the registry's names. Findings come in lockfile order, then advisory ID.
#[mvl::partial]
pub fn audit_online(
    endpoint: &Endpoint,
    locked: &[(Registry, LockfileEntry)],
    threshold: Option<Severity>,
) -> Result<Vec<Finding>, OsvError> {
    let client = Client::new(endpoint, Limits::standard())?;
    let mut ids: Vec<Vec<String>> = vec![Vec::new(); locked.len()];
    let mut pending: Vec<(usize, Option<String>)> = locked
        .iter()
        .enumerate()
        .filter(|(_, (_, entry))| matches!(entry.source, LockSource::Registry { .. }))
        .map(|(index, _)| (index, None))
        .collect();
    for _ in 0..MAX_PAGES {
        if pending.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for chunk in pending.chunks(BATCH_SIZE) {
            let body = query_body(locked, chunk);
            let answer = client.post("/v1/querybatch", body.as_bytes())?;
            for ((index, _), result) in chunk.iter().zip(parse_batch(&answer, chunk.len())?) {
                if let Some(found) = ids.get_mut(*index) {
                    found.extend(result.ids);
                }
                if let Some(token) = result.next_page_token {
                    next.push((*index, Some(token)));
                }
            }
        }
        pending = next;
    }
    if !pending.is_empty() {
        return Err(OsvError::TooManyPages);
    }
    let mut advisories: BTreeMap<String, Advisory> = BTreeMap::new();
    for id in ids.iter().flatten() {
        if !advisories.contains_key(id) {
            let bytes = client.get(&format!("/v1/vulns/{id}"))?;
            let advisory = parse_advisory(&bytes)?;
            if advisory.id != *id {
                return Err(OsvError::Malformed(
                    "advisory id differs from the one asked",
                ));
            }
            advisories.insert(id.clone(), advisory);
        }
    }
    Ok(build_findings(locked, ids, &advisories, threshold))
}

/// Findings from what each locked entry matched: in lockfile order, then
/// advisory ID, with ignored (withdrawn) advisories left out. Shared by the
/// online and offline modes, so both give the same result on the same data.
#[mvl::total]
pub fn build_findings(
    locked: &[(Registry, LockfileEntry)],
    ids: Vec<Vec<String>>,
    advisories: &BTreeMap<String, Advisory>,
    threshold: Option<Severity>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for ((registry, entry), mut found) in locked.iter().zip(ids) {
        found.sort();
        found.dedup();
        for id in found {
            let Some(advisory) = advisories.get(&id) else {
                continue;
            };
            let verdict = judge(advisory, threshold);
            if verdict != Verdict::Ignored {
                findings.push(Finding {
                    registry: *registry,
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    advisory: advisory.clone(),
                    verdict,
                });
            }
        }
    }
    findings
}

/// One `querybatch` request body for the queries in `chunk` (an index into
/// `locked` and the page token to resume from).
#[mvl::total]
fn query_body(locked: &[(Registry, LockfileEntry)], chunk: &[(usize, Option<String>)]) -> String {
    let queries: Vec<String> = chunk
        .iter()
        .filter_map(|(index, token)| {
            let (registry, entry) = locked.get(*index)?;
            let page = token
                .as_ref()
                .map(|t| format!(",\"page_token\":{}", json_string(t)))
                .unwrap_or_default();
            Some(format!(
                "{{\"package\":{{\"name\":{},\"ecosystem\":\"{}\"}},\"version\":{}{page}}}",
                json_string(&entry.name),
                ecosystem(*registry),
                json_string(&entry.version)
            ))
        })
        .collect();
    format!("{{\"queries\":[{}]}}", queries.join(","))
}

#[mvl::total]
pub(crate) fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One query's answer in a `querybatch` response.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BatchResult {
    ids: Vec<String>,
    next_page_token: Option<String>,
}

/// `expected` results, one per query, in order.
#[mvl::total]
fn parse_batch(bytes: &[u8], expected: usize) -> Result<Vec<BatchResult>, OsvError> {
    let doc =
        json::parse(bytes).map_err(|_| OsvError::Malformed("querybatch answer isn't JSON"))?;
    let Some(Value::Array(results)) = doc.get("results") else {
        return Err(OsvError::Malformed("querybatch answer without results"));
    };
    if results.len() != expected {
        return Err(OsvError::Malformed("querybatch answer of the wrong length"));
    }
    results
        .iter()
        .map(|result| {
            let ids = match result.get("vulns") {
                None => Vec::new(),
                Some(Value::Array(vulns)) => vulns
                    .iter()
                    .map(|v| {
                        v.get("id")
                            .and_then(Value::as_str)
                            .filter(|id| is_advisory_id(id))
                            .map(str::to_string)
                            .ok_or(OsvError::Malformed("vuln without a usable id"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => return Err(OsvError::Malformed("vulns isn't a list")),
            };
            Ok(BatchResult {
                ids,
                next_page_token: result
                    .get("next_page_token")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            })
        })
        .collect()
}

/// An endpoint with the TLS client and limits its requests need.
pub(crate) struct Client {
    endpoint: Endpoint,
    tls: Option<TlsClient>,
    limits: Limits,
}

impl Client {
    #[mvl::partial]
    pub(crate) fn new(endpoint: &Endpoint, limits: Limits) -> Result<Client, OsvError> {
        let tls = if endpoint.tls {
            Some(TlsClient::with_mozilla_roots().map_err(OsvError::Network)?)
        } else {
            None
        };
        Ok(Client {
            endpoint: endpoint.clone(),
            tls,
            limits,
        })
    }

    #[mvl::partial]
    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, OsvError> {
        let e = &self.endpoint;
        let response = match &self.tls {
            Some(tls) => client::post_json(tls, &e.host, e.port, path, body, &self.limits),
            None => client::post_json_plain(&e.host, e.port, path, body, &self.limits),
        };
        ok_body(path, response)
    }

    #[mvl::partial]
    fn get(&self, path: &str) -> Result<Vec<u8>, OsvError> {
        self.get_response(path).map(|r| r.body)
    }

    /// A 200 response to `GET path`.
    #[mvl::partial]
    pub(crate) fn get_response(&self, path: &str) -> Result<Response, OsvError> {
        let e = &self.endpoint;
        let response = match &self.tls {
            Some(tls) => client::fetch(tls, &e.host, e.port, path, &[], &self.limits),
            None => client::fetch_plain(&e.host, e.port, path, &[], &self.limits),
        };
        ok_response(path, response)
    }
}

#[mvl::total]
fn ok_body(path: &str, response: Result<Response, FetchError>) -> Result<Vec<u8>, OsvError> {
    ok_response(path, response).map(|r| r.body)
}

#[mvl::total]
fn ok_response(path: &str, response: Result<Response, FetchError>) -> Result<Response, OsvError> {
    let response = response.map_err(|e| OsvError::Network(format!("{e:?}")))?;
    if response.status == 200 {
        Ok(response)
    } else {
        Err(OsvError::Status {
            path: path.to_string(),
            status: response.status,
        })
    }
}

/// The bulk-data host: `https://osv-vulnerabilities.storage.googleapis.com`.
#[mvl::total]
pub fn bulk_endpoint() -> Endpoint {
    Endpoint {
        host: "osv-vulnerabilities.storage.googleapis.com".to_string(),
        port: 443,
        tls: true,
    }
}
