use sluis_core::registry::Registry;

#[test]
fn every_registry_has_a_distinct_name() {
    let names: Vec<&str> = Registry::ALL.iter().map(|r| r.name()).collect();
    assert_eq!(names, ["cargo", "npm", "pypi", "go"]);
}

#[test]
fn downstream_paths_map_to_registries() {
    assert_eq!(
        Registry::from_path("/cargo/it/oa/itoa"),
        Some((Registry::Cargo, "/it/oa/itoa"))
    );
    assert_eq!(Registry::from_path("/npm/ms"), Some((Registry::Npm, "/ms")));
    assert_eq!(Registry::from_path("/npm"), Some((Registry::Npm, "")));
    assert_eq!(
        Registry::from_path("/pypi/simple/ms/"),
        Some((Registry::Pypi, "/simple/ms/"))
    );
    for other in ["/", "/cargox/a", "/pypix/simple", "/gems/x", "cargo/a", ""] {
        assert_eq!(Registry::from_path(other), None, "path {other:?}");
    }
    assert_eq!(Registry::from_name("npm"), Some(Registry::Npm));
    assert_eq!(Registry::from_name("pypi"), Some(Registry::Pypi));
    assert_eq!(Registry::from_name("go"), Some(Registry::Go));
    assert_eq!(Registry::from_name("rubygems"), None);
}

// == native hashes from real metadata (E2-S1) ===============================

const CFG_IF_INDEX: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if.index");
const CFG_IF_CRATE: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if-1.0.0.crate");
const MS_PACKUMENT: &[u8] = include_bytes!("../fixtures/registry/npm/ms.json");
const MS_TARBALL: &[u8] = include_bytes!("../fixtures/registry/npm/ms-2.1.3.tgz");

#[test]
fn the_cargo_adapter_reads_cksum_from_a_real_index_line() {
    use sluis_core::model::NativeHash;
    use sluis_core::registry::cargo::version_cksum;
    let native = version_cksum(CFG_IF_INDEX, "1.0.0");
    assert!(
        matches!(&native, Ok(Some(NativeHash::Cargo(_)))),
        "{native:?}"
    );
    assert!(matches!(native, Ok(Some(h)) if h.verify(CFG_IF_CRATE)));
    assert_eq!(version_cksum(CFG_IF_INDEX, "9.9.9"), Ok(None));
}

#[test]
fn the_cargo_adapter_refuses_a_corrupt_index() {
    use sluis_core::registry::cargo::{IndexError, version_cksum};
    let mut corrupt = CFG_IF_INDEX.to_vec();
    corrupt.extend_from_slice(b"{not json\n");
    assert!(matches!(
        version_cksum(&corrupt, "1.0.0"),
        Err(IndexError::Json(_))
    ));
    let bad_cksum = br#"{"name":"x","vers":"1.0.0","cksum":"abc"}"#;
    assert!(matches!(
        version_cksum(bad_cksum, "1.0.0"),
        Err(IndexError::Hash(_))
    ));
}

#[test]
fn the_npm_adapter_reads_integrity_from_a_real_packument() {
    use sluis_core::model::NativeHash;
    use sluis_core::registry::npm::version_integrity;
    let packument = match sluis_core::json::parse(MS_PACKUMENT) {
        Ok(p) => p,
        Err(e) => unreachable!("fixture packument doesn't parse: {e:?}"),
    };
    let native = version_integrity(&packument, "2.1.3");
    assert!(
        matches!(&native, Ok(Some(NativeHash::Npm(_)))),
        "{native:?}"
    );
    assert!(matches!(native, Ok(Some(h)) if h.verify(MS_TARBALL)));
    assert_eq!(version_integrity(&packument, "0.0.1"), Ok(None));
}

#[test]
fn a_version_s_cksum_comes_from_its_first_line_only() {
    use sluis_core::hash::Sha256;
    use sluis_core::model::NativeHash;
    use sluis_core::registry::cargo::version_cksum;
    let a = "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd";
    let b = a.replacen('b', "c", 1);
    let line = |vers: &str, cksum: &str| {
        format!("{{\"name\":\"x\",\"vers\":\"{vers}\",\"cksum\":\"{cksum}\"}}\n")
    };
    let file = format!(
        "{}{}{}",
        line("0.1.0", &b),
        line("1.0.0", a),
        line("1.0.0", &b)
    );
    let expected = Sha256::from_hex(a).map(NativeHash::Cargo).ok();
    assert_eq!(
        version_cksum(file.as_bytes(), "1.0.0"),
        Ok(expected),
        "a later duplicate is ignored"
    );
    assert_eq!(version_cksum(file.as_bytes(), "2.0.0"), Ok(None));
}

#[test]
fn an_npm_package_has_one_name_whatever_the_escaping() {
    use sluis_core::registry::npm;
    // Only a scope's slash may be escaped; any other escape could name the
    // same package a second way and slip past a record kept under its name.
    assert_eq!(npm::route("/%40scope/ms/-/ms-1.0.0.tgz"), None);
    assert_eq!(npm::route("/@sc%6fpe/ms/-/ms-1.0.0.tgz"), None);
    assert_eq!(npm::route("/%40scope%2fms"), None);
    assert_eq!(
        npm::tarball_target("/@scope%2fms/-/ms-1.0.0.tgz"),
        Some(("@scope/ms".to_string(), "ms-1.0.0.tgz".to_string()))
    );
    assert_eq!(
        npm::tarball_target("/@scope/ms/-/ms-1.0.0.tgz"),
        Some(("@scope/ms".to_string(), "ms-1.0.0.tgz".to_string()))
    );
    assert_eq!(
        npm::packument_name("/@scope%2Fms"),
        Some("@scope/ms".to_string())
    );
}

#[test]
fn a_tarball_url_names_its_file_unless_it_ends_in_a_slash() {
    use sluis_core::registry::npm;
    assert_eq!(
        npm::tarball_name_from_url("https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"),
        Some("ms-2.1.3.tgz")
    );
    assert_eq!(
        npm::tarball_name_from_url("ms-2.1.3.tgz"),
        Some("ms-2.1.3.tgz")
    );
    assert_eq!(npm::tarball_name_from_url("https://example.org/ms/"), None);
    assert_eq!(npm::tarball_name_from_url(""), None);
}
