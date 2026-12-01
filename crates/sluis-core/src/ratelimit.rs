//! A per-peer limit on how often something may be tried (#139): the
//! redemption of an enrollment code. A 256-bit secret can't be guessed, but
//! the endpoint is open to anyone who can connect, so each address gets a
//! few tries per window and the table can't grow without bound.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// The most addresses tracked at once. Past that (after dropping the
/// expired ones) a new address is refused: failing closed under a flood from
/// many addresses beats growing without bound.
const MAX_PEERS: usize = 4096;

/// At most `max` tries per peer address in each window of `window` seconds.
#[derive(Debug)]
pub struct Limiter {
    max: u32,
    window: i64,
    peers: Mutex<HashMap<IpAddr, (i64, u32)>>,
}

impl Limiter {
    #[mvl::partial]
    pub fn new(max: u32, window: i64) -> Self {
        Self {
            max,
            window,
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Count a try by `peer` at `now` (seconds): whether it may go ahead.
    /// A poisoned lock refuses.
    #[mvl::total]
    pub fn allow(&self, peer: IpAddr, now: i64) -> bool {
        let Ok(mut peers) = self.peers.lock() else {
            return false;
        };
        let window = self.window;
        let full = [!peers.contains_key(&peer), peers.len() >= MAX_PEERS];
        if !full.contains(&false) {
            peers.retain(|_, (start, _)| now.saturating_sub(*start) < window);
            if peers.len() >= MAX_PEERS {
                return false;
            }
        }
        let (start, count) = peers.entry(peer).or_insert((now, 0));
        if [now.saturating_sub(*start) >= window, now < *start].contains(&true) {
            *start = now;
            *count = 0;
        }
        *count = count.saturating_add(1);
        *count <= self.max
    }
}
