//! The cargo adapter: the sparse index and crate downloads, translated to and
//! from the generic model. Publish time from `pubtime` (spike 003), native hash
//! from `cksum` (spike 001). Filled in by E1-S4.

/// The registry's short name.
pub const NAME: &str = "cargo";
