use sluis_core::registry::Registry;

#[test]
fn every_registry_has_a_distinct_name() {
    let names: Vec<&str> = Registry::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(names, ["cargo", "npm"]);
}

#[test]
fn downstream_paths_map_to_registries() {
    assert_eq!(
        Registry::from_path("/cargo/it/oa/itoa"),
        Some((Registry::Cargo, "/it/oa/itoa"))
    );
    assert_eq!(Registry::from_path("/npm/ms"), Some((Registry::Npm, "/ms")));
    assert_eq!(Registry::from_path("/npm"), Some((Registry::Npm, "")));
    for other in ["/", "/cargox/a", "/pypi/simple", "cargo/a", ""] {
        assert_eq!(Registry::from_path(other), None, "path {other:?}");
    }
    assert_eq!(Registry::from_name("npm"), Some(Registry::Npm));
    assert_eq!(Registry::from_name("pypi"), None);
}
