use sluis_core::VERSION;

#[test]
fn version_constant_matches_cargo_toml() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
}
