//! Layer 3, downstream (ADR-0003): what package managers talk to, on loopback.
//! It never contacts a registry itself (spec 001, Req 6): every request goes
//! to layer 2.
//!
//! It keeps the content-addressed cache (spec 001, Req 3). An artifact is
//! served from the store only for the native hash that *current* metadata
//! gives it (see [`crate::references`]), so a poisoned or extra entry in a
//! restored cache is never asked for. Bytes from the gate are `Tainted` too
//! (ADR-0004): they are verified here again before they're stored or served.

use crate::guard::{Guard, with_authorization};
use crate::hash::Sha256;
use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::model::NativeHash;
use crate::protocol::{
    LayerAddr, PROTOCOL_VERSION, for_client, forward_headers_as, harden_data_plane, require_read,
};
use crate::references::{ArtifactKey, References, artifact_id, artifact_key, describe};
use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::servedlog::ServedLog;
use crate::store::{PutError, Store};
use crate::verified::{VerifiedBytes, into_served, received, verify};

/// The response header that tells the log whether an artifact came from the
/// store (`hit`) or through the gate (`miss`). Package managers ignore it.
pub const CACHE_HEADER: &str = "Sluis-Cache";

/// The header on a response whose bytes couldn't be kept in the store (a
/// full disk, a permission problem), so `sluis dev` can log it. The response
/// itself is still good. Stripped before it reaches a package manager.
pub const STORE_ERROR_HEADER: &str = "Sluis-Store-Error";

/// Layer 3.
#[derive(Debug, Clone)]
pub struct Downstream {
    gate: LayerAddr,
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
    /// `served.jsonl`: one line per artifact served (E3-S8).
    served: Option<ServedLog>,
}

impl Downstream {
    /// A downstream at `public`, in front of the gate at `gate`, without a
    /// store: every artifact comes through the gate.
    #[mvl::total]
    pub fn in_front_of(gate: LayerAddr, public: LayerAddr, limits: Limits) -> Downstream {
        Downstream {
            gate,
            public,
            limits,
            store: None,
            references: References::default(),
            offline: false,
            guard: None,
            protocol: PROTOCOL_VERSION,
            served: None,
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

    /// The same downstream, caching artifacts in `store`.
    #[mvl::total]
    pub fn with_store(self, store: Store) -> Downstream {
        Downstream {
            store: Some(store),
            ..self
        }
    }

    /// Answer a package manager: `config.json` locally for cargo, artifacts
    /// verified (from the store when current metadata references them),
    /// everything else through the gate.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        let path = request.path.clone();
        let is_head = request.method == "HEAD";
        let response = harden_data_plane(self.respond(request));
        if !is_head {
            self.record_served(&path, &response);
        }
        response
    }

    /// One line in `served.jsonl` for an artifact that went to a package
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
        served.record(&id, &Sha256::of(&response.body), cache, self.offline);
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
            self.references.observe(registry, rest, &response.body);
            if let Some(error) = self.keep_offline_copy(&request.path, &response.body) {
                response
                    .headers
                    .push((STORE_ERROR_HEADER.to_string(), error));
            }
        }
        response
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

    /// An artifact: from the store if current metadata references a verified
    /// entry, else through the gate, verified here and then stored.
    #[mvl::partial]
    fn artifact(&self, registry: Registry, key: &ArtifactKey, request: &RequestHead) -> Response {
        let mut store_error: Option<String> = None;
        let expected = self.references.expected(key, |path| {
            let metadata = self.through_gate(
                registry,
                path,
                &forward_headers_as(&get(path), self.protocol),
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
        let verified = match self.fetch_verified(registry, key, expected.as_ref(), request) {
            Ok(verified) => verified,
            Err(response) => return response,
        };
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

    /// The artifact through the gate, verified against `expected`; or the
    /// response to send instead (the gate's own error, or a refusal).
    #[mvl::partial]
    fn fetch_verified(
        &self,
        registry: Registry,
        key: &ArtifactKey,
        expected: Option<&NativeHash>,
        request: &RequestHead,
    ) -> Result<VerifiedBytes, Response> {
        let response = self.through_gate(
            registry,
            &request.path,
            &forward_headers_as(request, self.protocol),
        );
        if response.status != 200 {
            return Err(response);
        }
        let Some(native) = expected else {
            return Err(
                Refusal::unverifiable("sluis", &describe(key)).into_response_for(Some(registry))
            );
        };
        verify(received(response.body), native).map_err(|mismatch| {
            Refusal::integrity_mismatch(
                "sluis",
                &describe(key),
                &mismatch.expected.describe(),
                &mismatch.actual.describe(),
            )
            .into_response_for(Some(registry))
        })
    }

    #[mvl::partial]
    fn through_gate(
        &self,
        registry: Registry,
        path: &str,
        headers: &[(String, String)],
    ) -> Response {
        // The gate requires the same per-user token layer 3 does.
        let token = self.guard.as_ref().map(Guard::token);
        let headers = with_authorization(headers, token);
        match fetch_plain(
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

/// A plain GET for `path`.
#[mvl::total]
fn get(path: &str) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: Vec::new(),
    }
}
