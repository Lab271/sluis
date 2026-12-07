//! Layer 3, downstream (ADR-0003): what package managers talk to, on loopback.
//! It never contacts a registry itself (spec 001, Req 6): every request goes
//! to layer 2.
//!
//! It keeps the content-addressed cache (spec 001, Req 3). An artifact is
//! served from the store only for the native hash that *current* metadata
//! gives it (see [`crate::references`]), so a poisoned or extra entry in a
//! restored cache is never asked for. Bytes from the gate are `Tainted` too
//! (ADR-0004): they are verified here again before they're stored or served.
//!
//! It answers `npm audit` itself (E4-S5; spike 002, finding 8): npm POSTs its
//! dependency list to the registry, and layer 3 answers from what the gate
//! says about each package, so the list never leaves for the public registry
//! and the data plane between the layers stays `GET` only.

use crate::guard::{Guard, with_authorization};
use crate::hash::Sha256;
use crate::http::Limits;
use crate::http::client::fetch_via;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::Request;
use crate::http::tls::TlsClient;
use crate::json::{self, Value};
use crate::model::NativeHash;
use crate::protocol::{
    ADVISORIES_PATH, LayerAddr, NATIVE_HEADER, PROTOCOL_VERSION, for_client, forward_headers_as,
    harden_data_plane, require_read,
};
use crate::references::{ArtifactKey, References, artifact_id, artifact_key, describe};
use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::go;
use crate::registry::pypi;
use crate::servedlog::ServedLog;
use crate::store::{PutError, Store};
use crate::verified::{VerifiedBytes, into_served, verify_artifact};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The response header that tells the log whether an artifact came from the
/// store (`hit`) or through the gate (`miss`). Package managers ignore it.
pub const CACHE_HEADER: &str = "Sluis-Cache";

/// The header a package manager (or an operator's proxy) can read to see
/// where a response came from: `HIT` (kept by sluis), `MISS` (fetched now),
/// `REVALIDATED` (upstream said nothing changed), `STALE` (upstream failed or
/// dropped it; the kept copy is served) or `OFFLINE`. Set by layer 3 on every
/// 200 and 304, and logged on the request line.
pub const X_CACHE_HEADER: &str = "X-Cache";

/// The `X-Cache` value for `response`: layer 3's own store for an artifact
/// ([`CACHE_HEADER`]), else how layer 1 answered
/// ([`crate::upstream::MIRROR_HEADER`]). `None` for a refusal or any answer
/// that says neither.
#[mvl::total]
pub fn x_cache(response: &Response) -> Option<&'static str> {
    if ![200, 304].contains(&response.status) {
        return None;
    }
    match (
        response.header(CACHE_HEADER),
        response.header(crate::upstream::MIRROR_HEADER),
    ) {
        (Some("hit"), _) | (None, Some("hit")) => Some("HIT"),
        (Some("miss"), _) | (None, Some("miss")) => Some("MISS"),
        (Some("offline"), _) => Some("OFFLINE"),
        (None, Some("revalidated")) => Some("REVALIDATED"),
        (None, Some("stale" | "removed")) => Some("STALE"),
        _ => None,
    }
}

/// The header on a response whose bytes couldn't be kept in the store (a
/// full disk, a permission problem), so `sluis dev` can log it. The response
/// itself is still good. Stripped before it reaches a package manager.
pub const STORE_ERROR_HEADER: &str = "Sluis-Store-Error";

/// Where npm sends `npm audit`'s dependency list, after the registry's path.
pub const NPM_AUDIT_PATH: &str = "/npm/-/npm/v1/security/advisories/bulk";

/// The largest `npm audit` body, decompressed.
const MAX_AUDIT_BYTES: usize = 64 * 1024 * 1024;

/// Layer 3.
#[derive(Debug, Clone)]
pub struct Downstream {
    gate: LayerAddr,
    /// mTLS to a remote gate (E8-S1); plain HTTP on loopback without.
    gate_tls: Option<TlsClient>,
    /// This downstream's own address, for the cargo adapter's `config.json`.
    public: LayerAddr,
    limits: Limits,
    store: Option<Store>,
    references: References,
    /// Offline (spec 001, Req 4): answer only from the store, never the gate.
    offline: bool,
    /// Local protection (spec 001, Req 5): the Host check and the token.
    guard: Option<Guard>,
    /// The protocol version sent to the gate.
    protocol: u32,
    /// The `served` log table: one event per artifact served (E3-S8).
    served: Option<ServedLog>,
    /// The server's snapshots (ADR-0013): what is withdrawn, and whether it
    /// has been heard from recently enough to take new artifacts.
    follower: Option<std::sync::Arc<crate::snapshot::Follower>>,
    /// The ETag of the metadata last read for references, by path (#113).
    /// The gate's ETag follows the document it serves, so the same one again
    /// is a document already read.
    observed: Arc<Mutex<HashMap<String, String>>>,
}

/// Deletes what the snapshot in force withdraws (recalled or blocked) from
/// the proxy's store, so the bytes are gone from disk and local antivirus
/// has nothing to scan. A later snapshot that releases a recalled artifact
/// lets the proxy fetch it again through the gate, verified as ever.
#[derive(Debug, Clone)]
pub struct Purger {
    store: Store,
    references: References,
    follower: std::sync::Arc<crate::snapshot::Follower>,
}

impl Purger {
    /// Delete every cached artifact the snapshot withdraws; the package URLs
    /// of those that were on disk. Only artifacts whose hash current
    /// metadata gave this proxy are found, which is every one it served.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn run(&self) -> Vec<String> {
        let mut purged = Vec::new();
        for (key, native) in self.references.entries() {
            let Some(id) = artifact_id(&key) else {
                continue;
            };
            let purl = crate::record::artifact_url(id.0, &id.1, &id.2, id.3.as_deref());
            if self.follower.withdrawn(&purl).is_none() {
                continue;
            }
            if let Ok(true) = self.store.remove(&native) {
                purged.push(purl);
            }
        }
        purged
    }
}

/// The most paths [`Downstream`] remembers the ETag of.
const MAX_OBSERVED: usize = 4096;

impl Downstream {
    /// A downstream at `public`, in front of the gate at `gate`, without a
    /// store: every artifact comes through the gate.
    #[mvl::total]
    pub fn in_front_of(gate: LayerAddr, public: LayerAddr, limits: Limits) -> Downstream {
        Downstream {
            gate,
            gate_tls: None,
            public,
            limits,
            store: None,
            references: References::default(),
            offline: false,
            guard: None,
            protocol: PROTOCOL_VERSION,
            served: None,
            follower: None,
            observed: Arc::default(),
        }
    }

    /// The same downstream, refusing what the server's snapshots withdraw,
    /// and taking no new artifacts when they are stale.
    #[mvl::total]
    pub fn with_follower(self, follower: std::sync::Arc<crate::snapshot::Follower>) -> Downstream {
        Downstream {
            follower: Some(follower),
            ..self
        }
    }

    /// The same downstream, recording every artifact it serves in `served`.
    #[mvl::total]
    pub fn with_served_log(self, served: ServedLog) -> Downstream {
        Downstream {
            served: Some(served),
            ..self
        }
    }

    /// The same downstream, reaching its gate over mTLS with `tls` (E8-S1).
    /// The client certificate is the credential there, so the per-user
    /// token stays on this machine.
    #[mvl::total]
    pub fn with_gate_tls(self, tls: TlsClient) -> Downstream {
        Downstream {
            gate_tls: Some(tls),
            ..self
        }
    }

    /// The same downstream, speaking another protocol version: for testing
    /// how adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> Downstream {
        Downstream { protocol, ..self }
    }

    /// The same downstream, answering only loopback requests that carry the
    /// per-user token (and cargo's `config.json`, which asks for it).
    #[mvl::total]
    pub fn with_guard(self, guard: Guard) -> Downstream {
        Downstream {
            guard: Some(guard),
            ..self
        }
    }

    /// The same downstream, offline: it serves only what's in the store, and
    /// an artifact only for a hash in `references` (from `sluis prefetch`'s
    /// lockfiles), since there's no current metadata to ask. It never
    /// contacts the gate, so layer 1 makes no connection at all.
    #[mvl::total]
    pub fn offline(self, references: References) -> Downstream {
        Downstream {
            references,
            offline: true,
            ..self
        }
    }

    /// What deletes the cached bytes of what the server's snapshots
    /// withdraw: `None` without a store or a follower.
    #[mvl::total]
    pub fn purger(&self) -> Option<Purger> {
        Some(Purger {
            store: self.store.clone()?,
            references: self.references.clone(),
            follower: std::sync::Arc::clone(self.follower.as_ref()?),
        })
    }

    /// The same downstream, caching artifacts in `store`.
    #[mvl::total]
    pub fn with_store(self, store: Store) -> Downstream {
        Downstream {
            store: Some(store),
            ..self
        }
    }

    /// Answer a request with its body: `npm audit`'s POST here, everything
    /// else as [`Downstream::handle`] does.
    #[mvl::partial]
    pub fn handle_request(&self, request: Request) -> Response {
        let request = Request {
            head: self.admit(request.head),
            ..request
        };
        if request.head.path.starts_with(crate::gitmirror::GIT_PREFIX) {
            return harden_data_plane(self.git(&request));
        }
        let audit = [
            request.head.method == "POST",
            request.head.path == NPM_AUDIT_PATH,
        ];
        if audit.contains(&false) {
            return self.handle(request.head);
        }
        if let Some(guard) = &self.guard {
            if let Err(refusal) = guard.check(&request.head, Some(Registry::Npm)) {
                return refusal;
            }
        }
        harden_data_plane(self.npm_audit(&request))
    }

    /// A git fetch (ADR-0032), passed to the gate unchanged: the ref
    /// advertisement (`GET`) and `git-upload-pack` (`POST`, ADR-0008's one
    /// exception). Only those two routes are forwarded, nothing is cached.
    #[mvl::partial]
    fn git(&self, request: &Request) -> Response {
        if let Some(guard) = &self.guard {
            if let Err(refusal) = guard.check(&request.head, None) {
                return refusal;
            }
        }
        if self.offline {
            return crate::http::server::text(
                503,
                "Service Unavailable",
                "sluis: a git fetch needs the gate, and this sluis is offline\n",
            );
        }
        if crate::gitmirror::route(&request.head.path).is_none() {
            return Refusal::not_found(
                "sluis: not a git path this serves; git fetches with GET info/refs and POST git-upload-pack\n"
                    .to_string(),
            )
            .into_response();
        }
        let token = match &self.gate_tls {
            Some(_) => None,
            None => self.guard.as_ref().map(Guard::token),
        };
        let mut headers =
            with_authorization(&forward_headers_as(&request.head, self.protocol), token);
        let sent = match request.head.method.as_str() {
            "POST" => {
                if let Some(kind) = request.head.header("content-type") {
                    headers.push(("Content-Type".to_string(), kind.to_string()));
                }
                crate::http::client::post_via(
                    self.gate_tls.as_ref(),
                    &self.gate.host,
                    self.gate.port,
                    &request.head.path,
                    &headers,
                    &request.body,
                    &self.limits,
                )
            }
            _ => fetch_via(
                self.gate_tls.as_ref(),
                &self.gate.host,
                self.gate.port,
                &request.head.path,
                &headers,
                &self.limits,
            ),
        };
        match sent {
            Ok(response) => for_client(response),
            Err(e) => Refusal::unreachable(
                "sluis",
                "the gate",
                &format!("{}:{}", self.gate.host, self.gate.port),
                &e,
            )
            .into_response(),
        }
    }

    /// What the gate knows of some packages (`sluis mcp` asks here, on
    /// loopback behind the per-user token): the gate's own answer, relayed
    /// over this proxy's authenticated link. A read; nothing is cached.
    #[mvl::partial]
    fn review(&self, request: &RequestHead) -> Response {
        if self.offline {
            return crate::http::server::text(
                503,
                "Service Unavailable",
                "sluis: a review needs the gate, and this sluis is offline\n",
            );
        }
        let token = match &self.gate_tls {
            Some(_) => None,
            None => self.guard.as_ref().map(Guard::token),
        };
        let headers = with_authorization(&forward_headers_as(request, self.protocol), token);
        match fetch_via(
            self.gate_tls.as_ref(),
            &self.gate.host,
            self.gate.port,
            &request.path,
            &headers,
            &self.limits,
        ) {
            Ok(response) => for_client(response),
            Err(e) => Refusal::unreachable(
                "sluis",
                "the gate",
                &format!("{}:{}", self.gate.host, self.gate.port),
                &e,
            )
            .into_response(),
        }
    }

    /// `npm audit`'s bulk advisory request, answered in npm's format from the
    /// gate: `{name: [{id, url, title, severity, vulnerable_versions}]}`.
    #[mvl::partial]
    fn npm_audit(&self, request: &Request) -> Response {
        let bad = |why: &str| {
            crate::http::server::text(400, "Bad Request", &format!("sluis: npm audit: {why}\n"))
        };
        if self.offline {
            return crate::http::server::text(
                503,
                "Service Unavailable",
                "sluis: npm audit needs the gate, and this sluis is offline\n",
            );
        }
        let gzipped = request
            .head
            .header("content-encoding")
            .is_some_and(|e| e.trim().eq_ignore_ascii_case("gzip"));
        let body = if gzipped {
            match crate::inflate::gunzip(&request.body, MAX_AUDIT_BYTES) {
                Ok(body) => body,
                Err(e) => return bad(&format!("the gzip body can't be read ({e:?})")),
            }
        } else {
            request.body.clone()
        };
        let Ok(Value::Object(packages)) = json::parse(&body) else {
            return bad("the body is not a JSON object of package names");
        };
        let mut answer = Vec::new();
        for (name, versions) in &packages {
            let Value::Array(versions) = versions else {
                return bad(&format!("{name}: not a list of versions"));
            };
            let versions: Vec<&str> = versions.iter().filter_map(Value::as_str).collect();
            match self.package_advisories(name, &versions) {
                Ok(found) if !found.is_empty() => answer.push((name.clone(), Value::Array(found))),
                Ok(_) => {}
                Err(refusal) => return refusal,
            }
        }
        Response {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: Value::Object(answer).to_json().into_bytes(),
        }
    }

    /// One package's advisories from the gate, as npm's bulk entries: one
    /// per advisory, with the asked-for versions it affects.
    #[mvl::partial]
    fn package_advisories(&self, name: &str, versions: &[&str]) -> Result<Vec<Value>, Response> {
        let encoded = name.replacen('/', "%2f", 1);
        let path = format!(
            "{ADVISORIES_PATH}npm/{encoded}?versions={}",
            versions.join(",")
        );
        let response = self.through_gate(
            Registry::Npm,
            &path,
            &forward_headers_as(&RequestHead::get(&path), self.protocol),
        );
        if response.status != 200 {
            return Err(response);
        }
        let doc = json::parse(&response.body).map_err(|_| {
            crate::http::server::text(
                502,
                "Bad Gateway",
                "sluis: the gate's advisories don't parse\n",
            )
        })?;
        // Advisory ID -> (severity, summary, the versions it affects).
        let mut by_id: Vec<(String, Option<String>, String, Vec<String>)> = Vec::new();
        if let Some(Value::Object(found)) = doc.get("versions") {
            for (version, list) in found {
                let Value::Array(list) = list else { continue };
                for advisory in list {
                    let Some(id) = advisory.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    let severity = advisory
                        .get("severity")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let summary = advisory
                        .get("summary")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    match by_id.iter_mut().find(|(i, _, _, _)| i == id) {
                        Some(entry) => entry.3.push(version.clone()),
                        None => {
                            by_id.push((id.to_string(), severity, summary, vec![version.clone()]))
                        }
                    }
                }
            }
        }
        Ok(by_id
            .into_iter()
            .map(|(id, severity, summary, affected)| {
                npm_advisory(&id, severity.as_deref(), &summary, &affected)
            })
            .collect())
    }

    /// The request with Go's path token moved to `Authorization` (see
    /// [`Guard::admit_path_token`]). The listener calls this before it logs
    /// the path, so the token is never written; [`Downstream::handle`]
    /// repeats it, which changes nothing once done.
    #[mvl::total]
    pub fn admit(&self, request: RequestHead) -> RequestHead {
        match &self.guard {
            Some(guard) => guard.admit_path_token(request),
            None => request,
        }
    }

    /// Answer a package manager: `config.json` locally for cargo, artifacts
    /// verified (from the store when current metadata references them),
    /// everything else through the gate.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        let request = self.admit(request);
        let path = request.path.clone();
        let is_head = request.method == "HEAD";
        let response = harden_data_plane(self.respond(request));
        if !is_head {
            self.record_served(&path, &response);
        }
        response
    }

    /// One event in the `served` log for an artifact that went to a package
    /// manager: what, and whether it came from the store or offline.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn record_served(&self, path: &str, response: &Response) {
        let (Some(served), 200) = (&self.served, response.status) else {
            return;
        };
        let Some((registry, rest)) = Registry::from_path(path) else {
            return;
        };
        let Some(id) = artifact_key(registry, rest).and_then(|key| artifact_id(&key)) else {
            return;
        };
        let cache = response.header(CACHE_HEADER).unwrap_or("miss");
        let snapshot = self.follower.as_ref().and_then(|f| f.sequence());
        served.record(
            &id,
            &Sha256::of(&response.body),
            cache,
            self.offline,
            snapshot,
        );
    }

    /// [`Downstream::handle`] before the data plane's last step.
    #[mvl::partial]
    fn respond(&self, request: RequestHead) -> Response {
        if let Some(guard) = &self.guard {
            let registry = Registry::from_path(&request.path).map(|(r, _)| r);
            if let Err(refusal) = guard.check(&request, registry) {
                return refusal;
            }
        }
        if let Err(refusal) = require_read(&request) {
            return refusal;
        }
        if request.path.starts_with(crate::review::REVIEW_PATH) {
            return self.review(&request);
        }
        let Some((registry, rest)) = Registry::from_path(&request.path) else {
            let prefixes: Vec<String> = Registry::ALL
                .iter()
                .map(|r| format!("/{}/", r.name()))
                .collect();
            return Refusal::not_found(format!(
                "sluis: {} is not a registry path; sluis serves {}\n",
                request.path,
                prefixes.join(" and ")
            ))
            .into_response();
        };
        if registry == Registry::Cargo && cargo::route(rest) == Some(cargo::Route::Config) {
            return Response {
                status: 200,
                reason: "OK".to_string(),
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: cargo::config_json(&self.public, self.guard.is_some()).into_bytes(),
            };
        }
        // Go asks first whether this proxy serves the checksum database; if
        // it didn't say so, Go would go to sum.golang.org itself (ADR-0015).
        let supported = match registry {
            Registry::Go => go::route(rest) == Some(go::Route::Sumdb(go::sumdb::Route::Supported)),
            _ => false,
        };
        if supported {
            return Response {
                status: 200,
                reason: "OK".to_string(),
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: Vec::new(),
            };
        }
        if let Some(refusal) =
            artifact_key(registry, rest).and_then(|key| self.withdrawn(registry, &key))
        {
            return refusal;
        }
        match (artifact_key(registry, rest), self.offline) {
            (Some(key), false) => self.artifact(registry, &key, &request),
            (Some(key), true) => self.offline_artifact(registry, &key),
            (None, false) => self.metadata(registry, rest, &request),
            (None, true) => self.offline_metadata(registry, &request.path),
        }
    }

    /// Metadata through the gate. A 200 is remembered for the hashes it
    /// publishes, and kept in the store for offline mode.
    #[mvl::partial]
    fn metadata(&self, registry: Registry, rest: &str, request: &RequestHead) -> Response {
        let mut response = self.through_gate(
            registry,
            &request.path,
            &forward_headers_as(request, self.protocol),
        );
        if response.status == 200 {
            self.observe_once(registry, rest, &request.path, &response);
            if let Some(error) = self.keep_offline_copy(&request.path, &response.body) {
                response
                    .headers
                    .push((STORE_ERROR_HEADER.to_string(), error));
            }
        }
        response
    }

    /// Read the references from a metadata body, unless the gate's ETag says
    /// it is the document already read for `path`: a package manager without
    /// a cache of its own asks for the whole document every time, and it is
    /// the same one until the gate's view changes.
    #[mvl::total]
    fn observe_once(&self, registry: Registry, rest: &str, path: &str, response: &Response) {
        let etag = response.header("etag");
        let seen = etag.is_some_and(|etag| {
            self.observed
                .lock()
                .ok()
                .is_some_and(|observed| observed.get(path).map(String::as_str) == Some(etag))
        });
        if seen {
            return;
        }
        // Read outside the lock: the parse is the slow part.
        self.references.observe(registry, rest, &response.body);
        let Ok(mut observed) = self.observed.lock() else {
            return;
        };
        if observed.len() >= MAX_OBSERVED {
            observed.clear();
        }
        match etag {
            Some(etag) => observed.insert(path.to_string(), etag.to_string()),
            None => observed.remove(path),
        };
    }

    /// Keep a metadata body for offline mode. A failed write only costs
    /// offline coverage, so it doesn't fail the request; it's returned so
    /// the log can show it.
    #[mvl::partial]
    fn keep_offline_copy(&self, path: &str, body: &[u8]) -> Option<String> {
        let store = self.store.as_ref()?;
        store
            .put_metadata(path, body)
            .err()
            .map(|e| format!("{path}: {e}"))
    }

    /// Offline metadata: the last copy kept, or a refusal with the way out.
    #[mvl::partial]
    fn offline_metadata(&self, registry: Registry, path: &str) -> Response {
        match self.store.as_ref().map(|s| s.get_metadata(path)) {
            Some(Ok(Some(body))) => {
                let content_type = match registry {
                    Registry::Npm => "application/json",
                    Registry::Cargo => "text/plain",
                    Registry::Pypi => pypi::PAGE_TYPE,
                    Registry::Go => go_content_type(path),
                };
                Response {
                    status: 200,
                    reason: "OK".to_string(),
                    headers: vec![
                        ("Content-Type".to_string(), content_type.to_string()),
                        (CACHE_HEADER.to_string(), "offline".to_string()),
                    ],
                    body,
                }
            }
            _ => Refusal::offline_uncached(path).into_response_for(Some(registry)),
        }
    }

    /// An offline artifact: only from the store, only for a lockfile hash.
    #[mvl::partial]
    fn offline_artifact(&self, registry: Registry, key: &ArtifactKey) -> Response {
        let cached = self
            .references
            .lookup(key)
            .zip(self.store.as_ref())
            .and_then(|(native, store)| store.get(&native).ok().flatten());
        match cached {
            Some(bytes) => artifact_response(bytes, "offline"),
            None => Refusal::offline_uncached(&describe(key)).into_response_for(Some(registry)),
        }
    }

    /// The refusal for an artifact the snapshot held withdraws, from the
    /// cache as much as through the gate.
    #[mvl::partial]
    fn withdrawn(&self, registry: Registry, key: &ArtifactKey) -> Option<Response> {
        let id = artifact_id(key)?;
        let purl = crate::record::artifact_url(id.0, &id.1, &id.2, id.3.as_deref());
        let (sequence, withdrawn) = self.follower.as_ref()?.withdrawn(&purl)?;
        Some(
            Refusal::withheld(
                "sluis",
                &describe(key),
                withdrawn.state.name(),
                &format!("{} (snapshot {sequence})", withdrawn.reason),
            )
            .into_response_for(Some(registry)),
        )
    }

    /// An artifact: from the store if current metadata references a verified
    /// entry, else through the gate, verified here and then stored.
    #[mvl::partial]
    fn artifact(&self, registry: Registry, key: &ArtifactKey, request: &RequestHead) -> Response {
        let mut store_error: Option<String> = None;
        let expected = self.references.expected(key, |path| {
            let metadata = self.through_gate(
                registry,
                path,
                &forward_headers_as(&RequestHead::get(path), self.protocol),
            );
            if metadata.status != 200 {
                return None;
            }
            store_error = self.keep_offline_copy(path, &metadata.body);
            Some(metadata.body)
        });
        if let (Some(store), Some(native)) = (&self.store, &expected) {
            if let Ok(Some(bytes)) = store.get(native) {
                return artifact_response(bytes, "hit");
            }
        }
        // Not cached: taken only while the server's snapshots are current.
        if let Some(age) = self.follower.as_ref().and_then(|f| f.stale()) {
            return Refusal::new(
                crate::refusal::Reason::Unreachable,
                format!(
                    "sluis: {} isn't cached here, and this sluis hasn't had a current snapshot from its server for {age} s; until it does, only cached artifacts are served\n",
                    describe(key)
                ),
            )
            .into_response_for(Some(registry));
        }
        let published = expected.is_some();
        let (verified, expected) =
            match self.fetch_verified(registry, key, expected.as_ref(), request) {
                Ok(checked) => checked,
                Err(response) => return response,
            };
        // The hash the gate held it to (no registry publishes one): later
        // requests are verified against it, and served from the store.
        if let (false, Some(native)) = (published, &expected) {
            self.references.insert(key.clone(), native.clone());
        }
        let mut response = match (&self.store, &expected) {
            (Some(store), Some(native)) => match store.put(native, verified) {
                Ok(stored) => artifact_response(stored, "miss"),
                // A failed write costs a refetch next time, never this answer:
                // the bytes come back still verified, and are served.
                Err(PutError::NotWritten(error, verified)) => {
                    store_error = Some(format!("{}: {error}", describe(key)));
                    artifact_response(verified, "miss")
                }
                // Can't happen: `fetch_verified` verified against this hash.
                Err(PutError::WrongHash) => {
                    return Refusal::unverifiable("sluis", &describe(key))
                        .into_response_for(Some(registry));
                }
            },
            _ => artifact_response(verified, "miss"),
        };
        if let Some(error) = store_error {
            response
                .headers
                .push((STORE_ERROR_HEADER.to_string(), error));
        }
        response
    }

    /// The artifact through the gate, verified against `expected`, and the
    /// hash it was verified against; or the response to send instead (the
    /// gate's own error, or a refusal). A Go module of an internal namespace
    /// has no published hash: the gate says which one it holds the artifact
    /// to (ADR-0017), and layer 3 checks the bytes against that.
    #[mvl::partial]
    fn fetch_verified(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        expected: Option<&NativeHash>,
        request: &RequestHead,
    ) -> Result<(VerifiedBytes, Option<NativeHash>), Response> {
        let response = self.through_gate(
            registry,
            &request.path,
            &forward_headers_as(request, self.protocol),
        );
        if response.status != 200 {
            return Err(response);
        }
        let claimed = match registry {
            Registry::Go => response
                .header(NATIVE_HEADER)
                .and_then(NativeHash::from_description),
            Registry::Cargo | Registry::Npm | Registry::Pypi => None,
        };
        let native = expected.cloned().or(claimed);
        let verified = verify_artifact("sluis", key, native.as_ref(), response.body)
            .map_err(|rejected| rejected.refusal.into_response_for(Some(registry)))?;
        Ok((verified, native))
    }

    #[mvl::partial]
    fn through_gate(
        &self,
        registry: Registry,
        path: &str,
        headers: &[(String, String)],
    ) -> Response {
        // A gate on loopback requires the same per-user token layer 3 does;
        // one over mTLS takes the client certificate instead.
        let token = match &self.gate_tls {
            Some(_) => None,
            None => self.guard.as_ref().map(Guard::token),
        };
        let headers = with_authorization(headers, token);
        match fetch_via(
            self.gate_tls.as_ref(),
            &self.gate.host,
            self.gate.port,
            path,
            &headers,
            &self.limits,
        ) {
            Ok(response) => for_client(response),
            Err(e) => Refusal::unreachable(
                "sluis",
                "the gate",
                &format!("{}:{}", self.gate.host, self.gate.port),
                &e,
            )
            .into_response_for(Some(registry)),
        }
    }
}

/// One entry of npm's bulk advisory answer. `id` is numeric for npm: a
/// stable number from the OSV ID. Malware is `critical`; OSV's `medium` is
/// npm's `moderate`; an advisory without a severity is reported `high`, as
/// it can't be shown to be lower.
#[mvl::total]
fn npm_advisory(id: &str, severity: Option<&str>, summary: &str, affected: &[String]) -> Value {
    let severity = match (id.starts_with("MAL-"), severity) {
        (true, _) => "critical",
        (false, Some("medium")) => "moderate",
        (false, Some(s @ ("low" | "high" | "critical"))) => s,
        (false, _) => "high",
    };
    let digest = Sha256::of(id.as_bytes());
    let number = u64::from_str_radix(digest.hex().get(..13).unwrap_or("0"), 16).unwrap_or(0);
    let text = |s: &str| Value::String(s.to_string());
    Value::Object(vec![
        ("id".to_string(), Value::Number(number as f64)),
        (
            "url".to_string(),
            text(&format!("https://osv.dev/vulnerability/{id}")),
        ),
        ("title".to_string(), text(&format!("{id}: {summary}"))),
        ("severity".to_string(), text(severity)),
        (
            "vulnerable_versions".to_string(),
            text(&affected.join(" || ")),
        ),
        ("cwe".to_string(), Value::Array(Vec::new())),
        (
            "cvss".to_string(),
            Value::Object(vec![
                ("score".to_string(), Value::Number(0.0)),
                ("vectorString".to_string(), Value::Null),
            ]),
        ),
    ])
}

/// A 200 with verified artifact bytes: the only way layer 3 writes an
/// artifact body.
#[mvl::total]
fn artifact_response(bytes: VerifiedBytes, cache: &str) -> Response {
    Response {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            (CACHE_HEADER.to_string(), cache.to_string()),
        ],
        body: into_served(bytes),
    }
}

/// The content type of a Go metadata document at `path`: `.info` and
/// `@latest` are JSON, a tile is bytes, `list`, `.mod` and a lookup are text.
#[mvl::total]
fn go_content_type(path: &str) -> &'static str {
    let tile = matches!(
        Registry::from_path(path).and_then(|(_, rest)| go::route(rest)),
        Some(go::Route::Sumdb(go::sumdb::Route::Tile(_)))
    );
    if tile {
        "application/octet-stream"
    } else if [path.ends_with(".info"), path.ends_with("/@latest")].contains(&true) {
        "application/json"
    } else {
        "text/plain"
    }
}
