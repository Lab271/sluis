//! The npm adapter: packuments and tarballs, translated to and from the generic
//! model. Publish time from the full packument's `time` map, native hash from
//! `integrity`; tarball URLs are left unchanged (spike 002). Filled in by E1-S5.

/// The registry's short name.
pub const NAME: &str = "npm";
