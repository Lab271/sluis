//! Layer 3, downstream (ADR-0003): what package managers talk to, on loopback.
//! It never contacts a registry itself (spec 001, Req 6): every request goes
//! to layer 2.
//!
//! It keeps the content-addressed cache (spec 001, Req 3). An artifact is
//! served from the store only for the native hash that *current* metadata
//! gives it: layer 3 records each version's hash from the index files and
//! packuments it passes through with a 200, and fetches the metadata from the
//! gate itself when it hasn't seen it. Those references live in memory only,
//! so a poisoned or extra entry in a restored cache is never asked for.

use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::model::NativeHash;
use crate::protocol::{LayerAddr, for_client, forward_headers, require_get};
use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::npm;
use crate::store::Store;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The response header that tells the log whether an artifact came from the
/// store (`hit`) or through the gate (`miss`). Package managers ignore it.
pub const CACHE_HEADER: &str = "Sluis-Cache";

/// One artifact as a request names it: registry, package, and the version
/// (cargo) or tarball file name (npm).
type ArtifactKey = (Registry, String, String);

/// Layer 3.
#[derive(Debug, Clone)]
pub struct Downstream {
    gate: LayerAddr,
    /// This downstream's own address, for the cargo adapter's `config.json`.
    public: LayerAddr,
    limits: Limits,
    store: Option<Store>,
    references: Arc<Mutex<HashMap<ArtifactKey, NativeHash>>>,
}

impl Downstream {
    /// A downstream at `public`, in front of the gate at `gate`, without a
    /// store: everything goes through the gate.
    #[mvl::total]
    pub fn in_front_of(gate: LayerAddr, public: LayerAddr, limits: Limits) -> Downstream {
        Downstream {
            gate,
            public,
            limits,
            store: None,
            references: Arc::default(),
        }
    }

    /// The same downstream, caching artifacts in `store`.
    #[mvl::total]
    pub fn with_store(self, store: Store) -> Downstream {
        Downstream {
            store: Some(store),
            ..self
        }
    }

    /// Answer a package manager: `config.json` locally for cargo, artifacts
    /// from the store when current metadata references them, everything else
    /// through the gate.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        if let Err(refusal) = require_get(&request) {
            return refusal;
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
                body: cargo::config_json(&self.public).into_bytes(),
            };
        }
        match artifact_key(registry, rest) {
            Some(key) => self.artifact(registry, &key, &request),
            None => {
                let response = self.through_gate(registry, &request);
                if response.status == 200 {
                    self.observe(registry, rest, &response.body);
                }
                response
            }
        }
    }

    /// An artifact: from the store if current metadata references a verified
    /// entry, else through the gate, storing it when it matches that
    /// reference.
    #[mvl::partial]
    fn artifact(&self, registry: Registry, key: &ArtifactKey, request: &RequestHead) -> Response {
        let expected = self.expected(key);
        if let (Some(store), Some(native)) = (&self.store, &expected) {
            if let Ok(Some(bytes)) = store.get(native) {
                return Response {
                    status: 200,
                    reason: "OK".to_string(),
                    headers: vec![
                        (
                            "Content-Type".to_string(),
                            "application/octet-stream".to_string(),
                        ),
                        (CACHE_HEADER.to_string(), "hit".to_string()),
                    ],
                    body: bytes,
                };
            }
        }
        let mut response = self.through_gate(registry, request);
        if response.status == 200 {
            if let (Some(store), Some(native)) = (&self.store, &expected) {
                // Only bytes matching the reference are stored; a failed write
                // costs a refetch next time, never a wrong answer.
                match store.put(native, &response.body) {
                    Ok(_) | Err(_) => {}
                }
            }
            response
                .headers
                .push((CACHE_HEADER.to_string(), "miss".to_string()));
        }
        response
    }

    /// The native hash current metadata gives `key`: recorded from metadata
    /// that passed through, or fetched from the gate now.
    #[mvl::partial]
    fn expected(&self, key: &ArtifactKey) -> Option<NativeHash> {
        if let Some(native) = self.lookup(key) {
            return Some(native);
        }
        let (registry, package, _) = key;
        let rest = match registry {
            Registry::Cargo => format!("/index{}", cargo::index_path(package)),
            Registry::Npm => npm::packument_path(package),
        };
        let path = format!("/{}{rest}", registry.name());
        let metadata = fetch_plain(
            &self.gate.host,
            self.gate.port,
            &path,
            &forward_headers(&RequestHead {
                method: "GET".to_string(),
                path: path.clone(),
                headers: Vec::new(),
            }),
            &self.limits,
        )
        .ok()
        .filter(|r| r.status == 200)?;
        self.observe(*registry, &rest, &metadata.body);
        self.lookup(key)
    }

    #[mvl::total]
    fn lookup(&self, key: &ArtifactKey) -> Option<NativeHash> {
        self.references.lock().ok()?.get(key).cloned()
    }

    /// Record the references a metadata body gives: every version's hash.
    /// Metadata that doesn't parse records nothing, so its artifacts are
    /// simply not cached.
    #[mvl::total]
    fn observe(&self, registry: Registry, rest: &str, body: &[u8]) {
        let entries = match registry {
            Registry::Cargo => match cargo::route(rest) {
                Some(cargo::Route::Index(path)) => {
                    let package = path.rsplit('/').next().unwrap_or("").to_string();
                    cargo::index_cksums(body).map(|e| (package, e)).ok()
                }
                _ => None,
            },
            Registry::Npm => npm::packument_name(rest).and_then(|package| {
                crate::json::parse(body)
                    .ok()
                    .and_then(|doc| npm::tarball_integrities(&doc).ok())
                    .map(|e| (package, e))
            }),
        };
        let Some((package, entries)) = entries else {
            return;
        };
        if let Ok(mut references) = self.references.lock() {
            for (artifact, native) in entries {
                references.insert((registry, package.clone(), artifact), native);
            }
        }
    }

    #[mvl::partial]
    fn through_gate(&self, registry: Registry, request: &RequestHead) -> Response {
        match fetch_plain(
            &self.gate.host,
            self.gate.port,
            &request.path,
            &forward_headers(request),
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

/// The artifact a request names, if it names one: a crate download or an npm
/// tarball.
#[mvl::total]
fn artifact_key(registry: Registry, rest: &str) -> Option<ArtifactKey> {
    match registry {
        Registry::Cargo => cargo::download_target(rest)
            .map(|(name, version)| (registry, name.to_ascii_lowercase(), version)),
        Registry::Npm => npm::tarball_target(rest).map(|(package, file)| (registry, package, file)),
    }
}
