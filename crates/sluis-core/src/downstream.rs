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

/// Layer 3.
#[derive(Debug, Clone)]
pub struct Downstream {
    gate: LayerAddr,
    limits: Limits,
}

impl Downstream {
    /// A downstream in front of the gate at `gate`.
    #[mvl::total]
    pub fn in_front_of(gate: LayerAddr, limits: Limits) -> Downstream {
        Downstream { gate, limits }
    }

    /// Answer a package manager: forward registry paths to the gate.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        if let Err(refusal) = require_get(&request) {
            return refusal;
        }
        if Registry::from_path(&request.path).is_none() {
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
