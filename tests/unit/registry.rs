use sluis_core::registry::Registry;

#[test]
fn every_registry_has_a_distinct_name() {
    let names: Vec<&str> = Registry::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(names, ["cargo", "npm"]);
}
