//! Layer 2, the gate (ADR-0003). In MVP 1 a pass-through that releases
//! everything; the quarantine, facts and baseline arrive in E3 and E4.

use crate::http::Limits;
use crate::http::client::fetch_plain;
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::server::text;
use crate::protocol::{LayerAddr, check_version, forward_headers, pass_back, require_get};

/// Layer 2.
#[derive(Debug, Clone)]
pub struct Gate {
    upstream: LayerAddr,
    limits: Limits,
}

impl Gate {
    /// A gate in front of layer 1 at `upstream`.
    #[mvl::total]
    pub fn in_front_of(upstream: LayerAddr, limits: Limits) -> Gate {
        Gate { upstream, limits }
    }

    /// Answer a request from layer 3: pass it through to layer 1.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        if let Err(refusal) = require_get(&request).and_then(|()| check_version(&request)) {
            return refusal;
        }
        match fetch_plain(
            &self.upstream.host,
            self.upstream.port,
            &request.path,
            &forward_headers(&request),
            &self.limits,
        ) {
            Ok(response) => pass_back(response),
            Err(e) => text(
                502,
                "Bad Gateway",
                &format!(
                    "sluis gate: the upstream layer at {}:{} is unreachable: {e:?}\n",
                    self.upstream.host, self.upstream.port
                ),
            ),
        }
    }
}
