//! Layer 3, downstream (ADR-0003): what package managers talk to, on loopback.
//! It never contacts a registry itself (spec 001, Req 6): every request goes
//! to layer 2.
//!
//! It keeps the content-addressed cache (spec 001, Req 3). An artifact is
//! served from the store only for the native hash that *current* metadata
//! gives it (see [`crate::references`]), so a poisoned or extra entry in a
//! restored cache is never asked for. Bytes from the gate are `Tainted` too
//! (ADR-0004): they are verified here again before they're stored or served.

use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::model::NativeHash;
use crate::protocol::{LayerAddr, for_client, forward_headers, require_get};
use crate::references::{ArtifactKey, References, artifact_key, describe};
use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::store::Store;
use crate::verified::{VerifiedBytes, into_served, received, verify};

/// The response header that tells the log whether an artifact came from the
/// store (`hit`) or through the gate (`miss`). Package managers ignore it.
pub const CACHE_HEADER: &str = "Sluis-Cache";

/// Layer 3.
#[derive(Debug, Clone)]
pub struct Downstream {
    gate: LayerAddr,
    /// This downstream's own address, for the cargo adapter's `config.json`.
    public: LayerAddr,
    limits: Limits,
    store: Option<Store>,
    references: References,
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
                let response =
                    self.through_gate(registry, &request.path, &forward_headers(&request));
                if response.status == 200 {
                    self.references.observe(registry, rest, &response.body);
                }
                response
            }
        }
    }

    /// An artifact: from the store if current metadata references a verified
    /// entry, else through the gate, verified here and then stored.
    #[mvl::partial]
    fn artifact(&self, registry: Registry, key: &ArtifactKey, request: &RequestHead) -> Response {
        let expected = self.references.expected(key, |path| {
            let metadata = self.through_gate(registry, path, &forward_headers(&get(path)));
            (metadata.status == 200).then_some(metadata.body)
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
        match (&self.store, &expected) {
            (Some(store), Some(native)) => match store.put(native, verified) {
                Ok(stored) => artifact_response(stored, "miss"),
                // A failed write costs one more verified fetch, never a wrong
                // answer: the bytes went into the attempt, so fetch them again.
                Err(_) => match self.fetch_verified(registry, key, Some(native), request) {
                    Ok(verified) => artifact_response(verified, "miss"),
                    Err(response) => response,
                },
            },
            _ => artifact_response(verified, "miss"),
        }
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
        let response = self.through_gate(registry, &request.path, &forward_headers(request));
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
        match fetch_plain(&self.gate.host, self.gate.port, path, headers, &self.limits) {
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
