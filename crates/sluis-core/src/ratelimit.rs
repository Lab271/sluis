//! A limit on how often something may be tried per key (#139, #476): the
//! redemption of an enrollment code, keyed by its invitation, and a global
//! ceiling on failed ones. Keys are not peer addresses: behind the edge's NLB
//! every client shares one address, so an address-keyed limit would let one
//! client throttle all the others. A 256-bit secret can't be guessed, but the
//! endpoint is open to anyone who can connect, so each key gets a few tries
//! per window and the table can't grow without bound.

use std::collections::HashMap;
use std::sync::Mutex;

/// The most keys tracked at once. Past that (after dropping the expired
/// ones) a new key is refused: failing closed under a flood of keys beats
/// growing without bound.
const MAX_PEERS: usize = 4096;

/// At most `max` tries per key in each window of `window` seconds.
#[derive(Debug)]
pub struct Limiter {
    max: u32,
    window: i64,
    peers: Mutex<HashMap<String, (i64, u32)>>,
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

    /// Count a try under `key` at `now` (seconds): whether it may go ahead.
    /// A poisoned lock refuses.
    #[mvl::total]
    pub fn allow(&self, key: &str, now: i64) -> bool {
        let Ok(mut peers) = self.peers.lock() else {
            return false;
        };
        let window = self.window;
        let full = [!peers.contains_key(key), peers.len() >= MAX_PEERS];
        if !full.contains(&false) {
            peers.retain(|_, (start, _)| now.saturating_sub(*start) < window);
            if peers.len() >= MAX_PEERS {
                return false;
            }
        }
        let (start, count) = peers.entry(key.to_string()).or_insert((now, 0));
        if [now.saturating_sub(*start) >= window, now < *start].contains(&true) {
            *start = now;
            *count = 0;
        }
        *count = count.saturating_add(1);
        *count <= self.max
    }

    /// Whether a try under `key` at `now` would go ahead, without counting
    /// it. A poisoned lock refuses.
    #[mvl::total]
    pub fn allowed(&self, key: &str, now: i64) -> bool {
        let Ok(peers) = self.peers.lock() else {
            return false;
        };
        match peers.get(key) {
            Some((start, count)) if now >= *start && now.saturating_sub(*start) < self.window => {
                *count < self.max
            }
            Some(_) => true,
            None => peers.len() < MAX_PEERS,
        }
    }
}
