//! Limits and timeouts for every HTTP exchange.

use std::time::Duration;

/// Bounds on what sluis reads from a peer, and how long it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of a request or response head, in bytes.
    pub max_head_bytes: usize,
    /// Maximum number of header lines.
    pub max_headers: usize,
    /// Maximum size of a body, in bytes.
    pub max_body_bytes: usize,
    /// How long to wait for a TCP connection.
    pub connect_timeout: Duration,
    /// How long a single read or write may block.
    pub io_timeout: Duration,
    /// How long a whole upstream exchange may take.
    pub total_timeout: Duration,
    /// How many connections a listener serves at once; further ones get a
    /// quick `503`, so a flood on one listener can't exhaust the machine.
    pub max_connections: usize,
    /// How many requests one connection serves before it is closed.
    pub max_requests_per_connection: usize,
    /// How long an idle connection waits for its next request. Short, since
    /// an idle connection holds one of `max_connections`.
    pub idle_timeout: Duration,
    /// How long one request may take to arrive, from its first byte to its
    /// last (head and body), however the peer paces it: `io_timeout` is per
    /// read, so a peer sending a byte every few seconds never trips it. `None`
    /// sets no deadline (the listeners of the machines sluis trusts).
    pub request_timeout: Option<Duration>,
}

impl Limits {
    /// The defaults: generous for real registries, short enough that a stalled
    /// peer fails within seconds.
    #[mvl::total]
    pub fn standard() -> Limits {
        Limits {
            max_head_bytes: 16 * 1024,
            max_headers: 100,
            max_body_bytes: 256 * 1024 * 1024,
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(10),
            total_timeout: Duration::from_secs(120),
            max_connections: 256,
            max_requests_per_connection: 100,
            idle_timeout: Duration::from_secs(5),
            request_timeout: None,
        }
    }

    /// The limits of the web listener (#316): a page and a few forms for a
    /// handful of people, reached through a proxy, so a small body (the forms
    /// are under 8 KiB), short timeouts, a deadline on the whole request and
    /// few connections. The cap is low because the listener shares the
    /// process's file descriptors and threads with the data plane, which a
    /// flood on the page must not starve; it does not make the page
    /// flood-proof (rate limiting lives at the proxy, docs/web.md).
    #[mvl::total]
    pub fn web() -> Limits {
        Limits {
            max_body_bytes: 64 * 1024,
            io_timeout: Duration::from_secs(5),
            max_connections: 32,
            request_timeout: Some(Duration::from_secs(10)),
            ..Limits::standard()
        }
    }

    /// The limits of the control plane (ADR-0008): machine calls only, so a
    /// small body, short timeouts and few connections. Independent of the
    /// data plane's limits, so a flood on one doesn't starve the other.
    #[mvl::total]
    pub fn control() -> Limits {
        Limits {
            max_body_bytes: 16 * 1024 * 1024,
            io_timeout: Duration::from_secs(5),
            total_timeout: Duration::from_secs(30),
            max_connections: 8,
            max_requests_per_connection: 100,
            idle_timeout: Duration::from_secs(5),
            ..Limits::standard()
        }
    }
}

/// How much longer a layer waits than the layer behind it.
const LAYER_MARGIN: Duration = Duration::from_secs(5);

impl Limits {
    /// The limits for a layer in front of one using `self`: the same bounds,
    /// with timeouts [`LAYER_MARGIN`] longer, so the inner layer times out
    /// first and its explaining refusal reaches the client instead of the
    /// outer layer's own (E2-S4).
    #[mvl::total]
    pub fn in_front(&self) -> Limits {
        Limits {
            io_timeout: self.io_timeout.saturating_add(LAYER_MARGIN),
            total_timeout: self.total_timeout.saturating_add(LAYER_MARGIN),
            ..*self
        }
    }
}

impl Default for Limits {
    #[mvl::total]
    fn default() -> Limits {
        Limits::standard()
    }
}
