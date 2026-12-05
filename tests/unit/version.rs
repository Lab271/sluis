use sluis_core::VERSION;

#[test]
fn version_constant_matches_cargo_toml() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
}

/// `sluis-bar` (the macOS menu bar app) carries its own literal, bumped in the
/// same release commit.
#[test]
fn sluis_bar_version_matches_cargo_toml() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/packaging/macos/SluisBar/Sources/SluisBarCore/Version.swift"
    );
    let source = match std::fs::read_to_string(path) {
        Ok(source) => source,
        Err(e) => unreachable!("cannot read {path}: {e}"),
    };
    let expected = format!("public let version = \"{}\"", env!("CARGO_PKG_VERSION"));
    assert!(
        source.contains(&expected),
        "expected `{expected}` in {path}"
    );
}
