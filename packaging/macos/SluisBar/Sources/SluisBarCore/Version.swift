/// The version of sluis-bar. Kept equal to `version` in the workspace
/// Cargo.toml: both change in one release commit, and `tests/unit/version.rs`
/// fails if they drift. (A literal: SwiftPM has no `env!`.)
public let version = "0.61.0"
