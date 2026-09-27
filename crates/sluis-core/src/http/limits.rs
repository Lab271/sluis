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
        }
    }
}

impl Default for Limits {
    #[mvl::total]
    fn default() -> Limits {
        Limits::standard()
    }
}
