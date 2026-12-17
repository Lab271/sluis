//! The per-key limit on enrollment redemption (#139, #476).

use sluis_core::ratelimit::Limiter;

#[test]
fn a_key_gets_a_few_tries_per_window_then_a_fresh_window() {
    let limiter = Limiter::new(3, 600);
    assert!([0, 1, 2].iter().all(|t| limiter.allow("a", 1000 + t)));
    assert!(!limiter.allow("a", 1003));
    assert!(!limiter.allow("a", 1599));
    assert!(limiter.allow("a", 1600));
}

#[test]
fn one_key_does_not_use_up_another() {
    let limiter = Limiter::new(1, 600);
    assert!(limiter.allow("invitation-1", 0));
    assert!(!limiter.allow("invitation-1", 1));
    assert!(limiter.allow("invitation-2", 1));
    assert!(limiter.allow("invitation-3", 1));
}

#[test]
fn a_check_does_not_count_a_try() {
    let limiter = Limiter::new(2, 600);
    assert!(limiter.allowed("failed", 0));
    assert!(limiter.allowed("failed", 0));
    assert!(limiter.allow("failed", 0));
    assert!(limiter.allowed("failed", 0));
    assert!(limiter.allow("failed", 0));
    assert!(!limiter.allowed("failed", 0));
    assert!(!limiter.allow("failed", 1));
    // A window that has passed is open again.
    assert!(limiter.allowed("failed", 600));
}

#[test]
fn a_clock_that_goes_back_does_not_lock_a_key_out() {
    let limiter = Limiter::new(1, 600);
    assert!(limiter.allow("a", 5000));
    assert!(!limiter.allow("a", 5001));
    // A clock behind the window's start counts as a fresh window.
    assert!(limiter.allowed("a", 100));
    assert!(limiter.allow("a", 100));
    assert!(!limiter.allowed("a", 100));
}

#[test]
fn a_flood_of_keys_cannot_grow_the_table_and_is_refused() {
    let limiter = Limiter::new(5, 600);
    let key = |n: u32| n.to_string();
    let admitted = (0..5000u32).filter(|n| limiter.allow(&key(*n), 0)).count();
    assert_eq!(admitted, 4096);
    assert!(!limiter.allowed("never-seen", 0));
    // Once the windows have passed, room is made again.
    assert!(limiter.allow("9999", 601));
}
