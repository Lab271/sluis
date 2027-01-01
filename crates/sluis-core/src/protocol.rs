//! The protocol between layers (ADR-0003): each layer is a registry to the one
//! below, speaking the native protocol plus sluis's own headers. Layers use it
//! the same way whether they run in one process (`sluis dev`) or on different
//! machines (spec 002, Req 18).

pub mod version;

use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::refusal::Refusal;
use crate::registry::Registry;
use version::{Negotiation, negotiate, upgrade_message};

/// The version of the inter-layer protocol this build speaks.
pub const PROTOCOL_VERSION: u32 = 1;

/// Where the gate answers what it knows of one package: every version's
/// state and the reason it stands there (`GET`, `/-/sluis/explain/<registry>/<package>`).
pub const EXPLAIN_PATH: &str = "/-/sluis/explain/";

/// The gate's answer with the policy in force, as text. A server audit
/// applies the org's policy to its local checks (allowed git owners and
/// sources), so the list on the server is the one list; `--policy`
/// overrides it for a reproducible audit.
pub const POLICY_PATH: &str = "/-/sluis/policy";

/// Where the gate answers what OSV's data says about versions of a package
/// (E4-S5): `{ADVISORIES_PATH}npm/<name as in a packument path>?versions=a,b`.
/// A GET, like everything between the layers; layer 3 builds its answer to
/// `npm audit` from it.
pub const ADVISORIES_PATH: &str = "/-/sluis/advisories/";

/// Where the gate answers the release state of versions of a package
/// (ADR-0013): `{STATE_PATH}<registry>/<name as in a packument path>?versions=a,b`,
/// for `sluis audit --server`.
pub const STATE_PATH: &str = "/-/sluis/state/";

/// The header that carries the protocol version on every inter-layer request.
pub const PROTOCOL_HEADER: &str = "Sluis-Protocol";

/// Request headers a layer passes on to the layer above.
pub const FORWARDED_REQUEST_HEADERS: [&str; 3] = ["accept", "if-none-match", "if-modified-since"];

/// The header on a gate's answer for a Go module of an internal namespace:
/// the native hash the artifact was verified against, which no registry
/// publishes for it (the hash of its first fetch, ADR-0017). Layer 3 checks
/// the bytes against it. Never forwarded to a package manager.
pub const NATIVE_HEADER: &str = "Sluis-Native";

/// Response headers a layer passes back to the layer below.
pub const FORWARDED_RESPONSE_HEADERS: [&str; 7] = [
    "content-type",
    "etag",
    "last-modified",
    "cache-control",
    PROTOCOL_HEADER,
    NATIVE_HEADER,
    crate::upstream::MIRROR_HEADER,
];

/// Check that a request from the layer below speaks a protocol version this
/// build works with (see [`negotiate`]). Returns the refusal to send when it
/// doesn't.
#[mvl::total]
pub fn check_version(request: &RequestHead) -> Result<(), Response> {
    check_version_as(request, PROTOCOL_VERSION)
}

/// [`check_version`] for a layer speaking `ours`.
#[mvl::total]
pub fn check_version_as(request: &RequestHead, ours: u32) -> Result<(), Response> {
    // The registry decides the body's shape: npm shows only JSON messages.
    let registry = Registry::from_path(&request.path).map(|(r, _)| r);
    let refuse =
        |message: String| Refusal::protocol_version_mismatch(message).into_response_for(registry);
    match request.header(PROTOCOL_HEADER) {
        Some(v) => match v.trim().parse::<u32>() {
            Ok(theirs) => match negotiate(ours, theirs) {
                Negotiation::Compatible(_) => Ok(()),
                Negotiation::Incompatible { older } => {
                    Err(refuse(upgrade_message(ours, theirs, older)))
                }
            },
            Err(_) => Err(refuse(format!(
                "sluis: protocol version mismatch: this server speaks {PROTOCOL_HEADER}: {ours}, the request says {}, which is not a version number; upgrade the proxy\n",
                v.trim()
            ))),
        },
        None => Err(refuse(format!(
            "sluis: missing {PROTOCOL_HEADER} header; this endpoint only serves another sluis layer\n"
        ))),
    }
}

/// Where a neighbouring layer listens. On one machine this is loopback; across
/// machines it becomes the server's address (E3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerAddr {
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

/// Layers 1 and 2 answer the layer in front of them with `GET` only.
#[mvl::total]
pub fn require_get(request: &RequestHead) -> Result<(), Response> {
    if request.method == "GET" {
        Ok(())
    } else {
        Err(Refusal::method_not_allowed(format!(
            "sluis: {} is not served here; the data plane only answers GET\n",
            request.method
        ))
        .into_response())
    }
}

/// The data plane is read-only (ADR-0008): layer 3 answers `GET` and `HEAD`
/// and refuses every other method, so no request from a package manager
/// changes anything.
#[mvl::total]
pub fn require_read(request: &RequestHead) -> Result<(), Response> {
    match request.method.as_str() {
        "GET" | "HEAD" => Ok(()),
        other => Err(Refusal::method_not_allowed(format!(
            "sluis: {other} is not served here; the data plane only answers GET and HEAD\n"
        ))
        .into_response()),
    }
}

/// The headers to send to a public registry: only the forwarded ones, never
/// sluis's own.
#[mvl::total]
pub fn registry_headers(request: &RequestHead) -> Vec<(String, String)> {
    FORWARDED_REQUEST_HEADERS
        .iter()
        .filter_map(|name| {
            request
                .header(name)
                .map(|v| (name.to_string(), v.to_string()))
        })
        .collect()
}

/// The headers to send to the layer above: the forwarded ones from the
/// request, plus the protocol version.
#[mvl::total]
pub fn forward_headers(request: &RequestHead) -> Vec<(String, String)> {
    forward_headers_as(request, PROTOCOL_VERSION)
}

/// [`forward_headers`] for a layer speaking `version`.
#[mvl::total]
pub fn forward_headers_as(request: &RequestHead, version: u32) -> Vec<(String, String)> {
    let mut headers = registry_headers(request);
    headers.push((PROTOCOL_HEADER.to_string(), version.to_string()));
    headers
}

/// A response for a package manager: like [`pass_back`], without sluis's own
/// protocol header.
#[mvl::total]
pub fn for_client(upstream: Response) -> Response {
    let passed = pass_back(upstream);
    let headers = passed
        .headers
        .into_iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case(PROTOCOL_HEADER))
        .collect();
    Response { headers, ..passed }
}

/// A response from the layer above, reduced to what is passed back down.
#[mvl::total]
pub fn pass_back(upstream: Response) -> Response {
    let headers = upstream
        .headers
        .into_iter()
        .filter(|(k, _)| {
            FORWARDED_RESPONSE_HEADERS
                .iter()
                .any(|f| k.eq_ignore_ascii_case(f))
        })
        .collect();
    Response {
        headers,
        ..upstream
    }
}

/// Whether a `Content-Type` value names an HTML document.
#[mvl::total]
fn is_html(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(mime.as_str(), "text/html" | "application/xhtml+xml")
}

/// The data plane's last step (ADR-0008): a response sets no cookies and is
/// never HTML, whatever a registry sent. An HTML body (an error page from a
/// proxy in front of a registry, say) is relabelled plain text, and browsers
/// are told not to sniff it back into HTML.
#[mvl::total]
pub fn harden_data_plane(response: Response) -> Response {
    let mut headers: Vec<(String, String)> = response
        .headers
        .into_iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"))
        .map(
            |(k, v)| match (k.eq_ignore_ascii_case("content-type"), is_html(&v)) {
                (true, true) => (k, "text/plain; charset=utf-8".to_string()),
                _ => (k, v),
            },
        )
        .collect();
    headers.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
    Response {
        headers,
        ..response
    }
}
