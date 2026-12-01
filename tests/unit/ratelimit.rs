//! The per-peer limit on enrollment redemption (#139).

use sluis_core::ratelimit::Limiter;
use std::net::IpAddr;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

#[test]
fn a_peer_gets_a_few_tries_per_window_then_a_fresh_window() {
    let limiter = Limiter::new(3, 600);
    let peer = ip("192.0.2.1");
    assert!([0, 1, 2].iter().all(|t| limiter.allow(peer, 1000 + t)));
    assert!(!limiter.allow(peer, 1003));
    assert!(!limiter.allow(peer, 1599));
    assert!(limiter.allow(peer, 1600));
}

#[test]
fn one_peer_does_not_use_up_another() {
    let limiter = Limiter::new(1, 600);
    assert!(limiter.allow(ip("192.0.2.1"), 0));
    assert!(!limiter.allow(ip("192.0.2.1"), 1));
    assert!(limiter.allow(ip("192.0.2.2"), 1));
    assert!(limiter.allow(ip("2001:db8::1"), 1));
}

#[test]
fn a_clock_that_goes_back_does_not_lock_a_peer_out() {
    let limiter = Limiter::new(1, 600);
    assert!(limiter.allow(ip("192.0.2.1"), 5000));
    assert!(!limiter.allow(ip("192.0.2.1"), 5001));
    assert!(limiter.allow(ip("192.0.2.1"), 100));
}

#[test]
fn a_flood_of_addresses_cannot_grow_the_table_and_is_refused() {
    let limiter = Limiter::new(5, 600);
    let addr = |n: u32| IpAddr::from(n.to_be_bytes());
    let admitted = (0..5000u32).filter(|n| limiter.allow(addr(*n), 0)).count();
    assert_eq!(admitted, 4096);
    // Once the windows have passed, room is made again.
    assert!(limiter.allow(addr(9999), 601));
}
