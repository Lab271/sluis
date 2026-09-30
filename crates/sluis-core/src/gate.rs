//! Layer 2, the gate (ADR-0003). It verifies every artifact against the hash
//! its registry publishes before passing it on (ADR-0004, E2-S3): bytes from
//! layer 1 are `Tainted`, and only [`verify`] makes them `Verified`. A
//! mismatch, or an artifact without a published hash, is refused with an
//! explanation and flagged as an integrity incident. Everything verified is
//! released; the quarantine, facts and baseline arrive in E3 and E4.

use crate::guard::with_authorization;
use crate::hash::Sha256;
use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::mirror::Mirror;
use crate::protocol::{
    LayerAddr, PROTOCOL_VERSION, check_version_as, forward_headers_as, pass_back, require_get,
};
use crate::references::{ArtifactKey, References, artifact_key, describe};
use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::verified::{into_served, received, verify};

/// The header on a response the gate refused for integrity, so `sluis dev`
/// can log the incident. Never forwarded to a package manager.
pub const INCIDENT_HEADER: &str = "Sluis-Incident";

/// Layer 2.
#[derive(Debug, Clone)]
pub struct Gate {
    upstream: LayerAddr,
    limits: Limits,
    references: References,
    /// The per-user token, presented to layer 1 (spec 001, Req 5).
    token: Option<String>,
    /// The protocol version this layer speaks (see [`Gate::with_protocol_version`]).
    protocol: u32,
    /// Layer 1's mirror, from which an artifact that failed verification is
    /// removed, so it is fetched again rather than served again (E3-S4).
    mirror: Option<Mirror>,
}

impl Gate {
    /// A gate in front of layer 1 at `upstream`.
    #[mvl::total]
    pub fn in_front_of(upstream: LayerAddr, limits: Limits) -> Gate {
        Gate {
            upstream,
            limits,
            references: References::default(),
            token: None,
            protocol: PROTOCOL_VERSION,
            mirror: None,
        }
    }

    /// The same gate, removing artifacts that fail verification from `mirror`.
    #[mvl::total]
    pub fn with_mirror(self, mirror: Mirror) -> Gate {
        Gate {
            mirror: Some(mirror),
            ..self
        }
    }

    /// The same gate, presenting `token` to layer 1, which requires it.
    #[mvl::total]
    pub fn with_token(self, token: String) -> Gate {
        Gate {
            token: Some(token),
            ..self
        }
    }

    /// The same gate, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> Gate {
        Gate { protocol, ..self }
    }

    /// Answer a request from layer 3: artifacts verified, metadata passed
    /// through and remembered for the hashes it publishes.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        if let Err(refusal) =
            require_get(&request).and_then(|()| check_version_as(&request, self.protocol))
        {
            return refusal;
        }
        let response = match self.fetch(&request.path, &forward_headers_as(&request, self.protocol))
        {
            Ok(response) => pass_back(response),
            Err(refusal) => return refusal,
        };
        let Some((registry, rest)) = Registry::from_path(&request.path) else {
            return response;
        };
        if response.status != 200 {
            return response;
        }
        match artifact_key(registry, rest) {
            Some(key) => self.verified(registry, &key, response),
            None => {
                self.references.observe(registry, rest, &response.body);
                response
            }
        }
    }

    /// An artifact from layer 1, passed on only if it matches the hash
    /// current metadata publishes for it.
    #[mvl::partial]
    fn verified(&self, registry: Registry, key: &ArtifactKey, response: Response) -> Response {
        let Some(native) = self.references.expected(key, |path| {
            self.fetch(
                path,
                &forward_headers_as(&metadata_request(path), self.protocol),
            )
            .ok()
            .filter(|r| r.status == 200)
            .map(|r| r.body)
        }) else {
            return incident(
                Refusal::unverifiable("sluis gate", &describe(key)),
                registry,
            );
        };
        let Response {
            status,
            reason,
            headers,
            body,
        } = response;
        let sluis_hash = Sha256::of(&body);
        match verify(received(body), &native) {
            Ok(bytes) => Response {
                status,
                reason,
                headers,
                body: into_served(bytes),
            },
            Err(mismatch) => {
                self.discard(&sluis_hash);
                incident(
                    Refusal::integrity_mismatch(
                        "sluis gate",
                        &describe(key),
                        &mismatch.expected.describe(),
                        &mismatch.actual.describe(),
                    ),
                    registry,
                )
            }
        }
    }

    /// Remove bytes that failed verification from the mirror. A failure to
    /// remove them changes nothing for the client (the refusal stands); the
    /// bytes are never served either way.
    #[mvl::partial]
    fn discard(&self, digest: &Sha256) {
        if let Some(mirror) = &self.mirror {
            match mirror.discard(digest) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    /// GET `path` from layer 1, or the refusal explaining why it failed.
    #[mvl::partial]
    fn fetch(&self, path: &str, headers: &[(String, String)]) -> Result<Response, Response> {
        let headers = with_authorization(headers, self.token.as_deref());
        fetch_plain(
            &self.upstream.host,
            self.upstream.port,
            path,
            &headers,
            &self.limits,
        )
        .map_err(|e| {
            Refusal::unreachable(
                "sluis gate",
                "the upstream layer",
                &format!("{}:{}", self.upstream.host, self.upstream.port),
                &e,
            )
            .into_response()
        })
    }
}

/// A plain GET for `path`, carrying only the protocol header.
#[mvl::total]
fn metadata_request(path: &str) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: Vec::new(),
    }
}

/// A refusal flagged as an integrity incident for the log.
#[mvl::total]
fn incident(refusal: Refusal, registry: Registry) -> Response {
    let message = refusal.message.trim_end().to_string();
    let mut response = refusal.into_response_for(Some(registry));
    response
        .headers
        .push((INCIDENT_HEADER.to_string(), message));
    response
}
