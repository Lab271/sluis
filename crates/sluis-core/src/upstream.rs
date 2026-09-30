//! Layer 1, upstream (ADR-0003): the only layer that talks to the outside
//! world. In MVP 1 it forwards a registry path to that registry's origin; the
//! registry-specific mapping arrives with the adapters (E1-S4, E1-S5), and
//! the mirror, retention and kill switch in E3 and E4.

use crate::http::Limits;
use crate::http::client::{fetch, fetch_plain};
use crate::http::request::RequestHead;
use crate::http::response::Response;
use crate::http::tls::TlsClient;
use crate::protocol::{
    PROTOCOL_HEADER, PROTOCOL_VERSION, check_version_as, pass_back, registry_headers, require_get,
};
use crate::refusal::Refusal;
use crate::registry::Registry;
use crate::registry::cargo;
use crate::registry::npm;

/// Where a registry is fetched from: `https://index.crates.io`, or a plain
/// `http://` origin for tests and internal registries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Whether to use TLS.
    pub tls: bool,
    /// Host name.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Origin {
    /// Parse `https://host[:port]` or `http://host[:port]`, without a path.
    #[mvl::total]
    pub fn parse(url: &str) -> Result<Origin, String> {
        let (tls, rest, default_port) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest, 443)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest, 80)
        } else {
            return Err(format!("origin must start with https:// or http://: {url}"));
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() || rest.contains('/') {
            return Err(format!(
                "origin must be scheme://host[:port] without a path: {url}"
            ));
        }
        let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
            let (host, after) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("unterminated IPv6 literal in origin: {url}"))?;
            let port = match after.strip_prefix(':') {
                Some(port) => port
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in origin: {url}"))?,
                None if after.is_empty() => default_port,
                None => return Err(format!("invalid origin: {url}")),
            };
            (host, port)
        } else {
            match rest.rsplit_once(':') {
                Some((host, port)) => (
                    host,
                    port.parse::<u16>()
                        .map_err(|_| format!("invalid port in origin: {url}"))?,
                ),
                None => (rest, default_port),
            }
        };
        if host.is_empty() {
            return Err(format!("origin without a host: {url}"));
        }
        Ok(Origin {
            tls,
            host: host.to_string(),
            port,
        })
    }

    /// The public origin of each registry.
    #[mvl::total]
    pub fn default_for(registry: Registry) -> Origin {
        let host = match registry {
            Registry::Cargo => "index.crates.io",
            Registry::Npm => "registry.npmjs.org",
        };
        Origin {
            tls: true,
            host: host.to_string(),
            port: 443,
        }
    }

    /// The origin as a URL, for logs and messages.
    #[mvl::total]
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        if self.host.contains(':') {
            format!("{scheme}://[{}]:{}", self.host, self.port)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }
}

/// Layer 1.
#[derive(Clone)]
pub struct Upstream {
    origins: Vec<(Registry, Origin)>,
    tls: TlsClient,
    limits: Limits,
    /// The protocol version this layer speaks.
    protocol: u32,
}

impl Upstream {
    /// Layer 1 with every registry at its public origin.
    #[mvl::total]
    pub fn public(tls: TlsClient, limits: Limits) -> Upstream {
        let origins = Registry::ALL
            .iter()
            .map(|r| (*r, Origin::default_for(*r)))
            .collect();
        Upstream {
            origins,
            tls,
            limits,
            protocol: PROTOCOL_VERSION,
        }
    }

    /// The same layer, speaking another protocol version: for testing how
    /// adjacent versions work together (E3-S2).
    #[mvl::total]
    pub fn with_protocol_version(self, protocol: u32) -> Upstream {
        Upstream { protocol, ..self }
    }

    /// Point one registry at another origin.
    #[mvl::total]
    pub fn with_origin(mut self, registry: Registry, origin: Origin) -> Upstream {
        self.origins.retain(|(r, _)| *r != registry);
        self.origins.push((registry, origin));
        self
    }

    /// The origin a registry is fetched from.
    #[mvl::total]
    pub fn origin(&self, registry: Registry) -> Origin {
        self.origins
            .iter()
            .find(|(r, _)| *r == registry)
            .map(|(_, o)| o.clone())
            .unwrap_or_else(|| Origin::default_for(registry))
    }

    /// Where crate files are fetched from: static.crates.io, unless cargo was
    /// pointed at another origin, which then serves downloads as well as the
    /// index (a test server, or an internal registry).
    #[mvl::total]
    fn cargo_download_origin(&self) -> Origin {
        let origin = self.origin(Registry::Cargo);
        if origin == Origin::default_for(Registry::Cargo) {
            Origin {
                tls: true,
                host: cargo::DOWNLOAD_HOST.to_string(),
                port: 443,
            }
        } else {
            origin
        }
    }

    /// Answer a request from layer 2.
    #[mvl::partial]
    pub fn handle(&self, request: RequestHead) -> Response {
        if let Err(refusal) =
            require_get(&request).and_then(|()| check_version_as(&request, self.protocol))
        {
            return refusal;
        }
        let Some((registry, rest)) = Registry::from_path(&request.path) else {
            return Refusal::not_found("sluis upstream: not a registry path\n".to_string())
                .into_response();
        };
        match registry {
            Registry::Cargo => match cargo::route(rest) {
                Some(cargo::Route::Index(path)) => {
                    self.fetch_from(registry, &self.origin(registry), &path, &request)
                }
                Some(cargo::Route::Download(path)) => {
                    self.fetch_from(registry, &self.cargo_download_origin(), &path, &request)
                }
                // `config.json` is answered by the downstream layer, which
                // knows its own address; it never reaches layer 1.
                Some(cargo::Route::Config) | None => {
                    Refusal::not_found("sluis upstream: not a cargo path\n".to_string())
                        .into_response_for(Some(registry))
                }
            },
            Registry::Npm => match npm::route(rest) {
                Some(npm::Route::Packument(path) | npm::Route::Tarball(path)) => {
                    self.fetch_from(registry, &self.origin(registry), &path, &request)
                }
                None => Refusal::not_found("sluis upstream: not an npm path\n".to_string())
                    .into_response_for(Some(registry)),
            },
        }
    }

    /// Fetch `path` from `origin` and pass the response back to layer 2.
    #[mvl::partial]
    fn fetch_from(
        &self,
        registry: Registry,
        origin: &Origin,
        path: &str,
        request: &RequestHead,
    ) -> Response {
        let headers = registry_headers(request);
        let result = if origin.tls {
            fetch(
                &self.tls,
                &origin.host,
                origin.port,
                path,
                &headers,
                &self.limits,
            )
        } else {
            fetch_plain(&origin.host, origin.port, path, &headers, &self.limits)
        };
        match result {
            Ok(response) if response.status >= 500 => Refusal::upstream_error(
                "sluis upstream",
                &format!("the {} registry", registry.name()),
                &origin.url(),
                response.status,
                &response.reason,
            )
            .into_response_for(Some(registry)),
            Ok(response) => {
                let mut response = pass_back(response);
                response
                    .headers
                    .push((PROTOCOL_HEADER.to_string(), self.protocol.to_string()));
                response
            }
            Err(e) => Refusal::unreachable(
                "sluis upstream",
                &format!("the {} registry", registry.name()),
                &origin.url(),
                &e,
            )
            .into_response_for(Some(registry)),
        }
    }
}
