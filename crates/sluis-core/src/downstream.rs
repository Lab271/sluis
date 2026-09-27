//! Layer 3, downstream (ADR-0003): what package managers talk to, on loopback.
//! It never contacts a registry itself (spec 001, Req 6): every request goes
//! to layer 2.

use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::text;
use crate::protocol::{LayerAddr, for_client, forward_headers, require_get};
use crate::registry::Registry;
use crate::registry::cargo;

/// Layer 3.
#[derive(Debug, Clone)]
pub struct Downstream {
    gate: LayerAddr,
    /// This downstream's own address, for the cargo adapter's `config.json`.
    public: LayerAddr,
    limits: Limits,
}

impl Downstream {
    /// A downstream at `public`, in front of the gate at `gate`.
    #[mvl::total]
    pub fn in_front_of(gate: LayerAddr, public: LayerAddr, limits: Limits) -> Downstream {
        Downstream {
            gate,
            public,
            limits,
        }
    }

    /// Answer a package manager: `config.json` locally for cargo, everything
    /// else forwarded to the gate.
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
            return text(
                404,
                "Not Found",
                &format!(
                    "sluis: {} is not a registry path; sluis serves {}\n",
                    request.path,
                    prefixes.join(" and ")
                ),
            );
        };
        if registry == Registry::Cargo && cargo::route(rest) == Some(cargo::Route::Config) {
            return Response {
                status: 200,
                reason: "OK".to_string(),
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: cargo::config_json(&self.public).into_bytes(),
            };
        }
        match fetch_plain(
            &self.gate.host,
            self.gate.port,
            &request.path,
            &forward_headers(&request),
            &self.limits,
        ) {
            Ok(response) => for_client(response),
            Err(e) => text(
                502,
                "Bad Gateway",
                &format!(
                    "sluis: the gate at {}:{} is unreachable: {e:?}\n",
                    self.gate.host, self.gate.port
                ),
            ),
        }
    }
}
