//! Which hash current metadata gives an artifact (spec 001, Req 3 and 14):
//! keys, metadata paths, and the references file.

use sluis_core::model::NativeHash;
use sluis_core::references::{ArtifactKey, References, artifact_key, describe, metadata_path};
use sluis_core::registry::Registry;
use std::fs;
use std::path::PathBuf;

const CFG_IF_INDEX: &[u8] = include_bytes!("../fixtures/registry/cargo/cfg-if.index");
const MS_PACKUMENT: &[u8] = include_bytes!("../fixtures/registry/npm/ms.json");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn some<T>(o: Option<T>) -> T {
    match o {
        Some(v) => v,
        None => unreachable!("expected a value"),
    }
}

fn temp(tag: &str) -> PathBuf {
    ok(std::env::temp_dir().canonicalize()).join(format!("sluis-refs-{tag}-{}", std::process::id()))
}

#[test]
fn names_artifacts_and_their_metadata() {
    let cargo = some(artifact_key(Registry::Cargo, "/dl/Cfg-If/1.0.0/download"));
    assert_eq!(
        cargo,
        ArtifactKey {
            registry: Registry::Cargo,
            package: "cfg-if".to_string(),
            artifact: "1.0.0".to_string(),
        }
    );
    assert_eq!(metadata_path(&cargo), "/cargo/index/cf/g-/cfg-if");
    assert_eq!(describe(&cargo), "cfg-if 1.0.0 from the cargo registry");
    let scoped = some(artifact_key(Registry::Npm, "/@a/b/-/b-1.0.0.tgz"));
    assert_eq!(scoped.package, "@a/b");
    assert_eq!(metadata_path(&scoped), "/npm/@a%2fb");
    assert_eq!(artifact_key(Registry::Npm, "/ms"), None);
    assert_eq!(artifact_key(Registry::Cargo, "/index/x"), None);
}

#[test]
fn observes_metadata_and_ignores_what_does_not_parse() {
    let refs = References::default();
    refs.observe(Registry::Cargo, "/index/cf/g-/cfg-if", CFG_IF_INDEX);
    refs.observe(Registry::Npm, "/ms", MS_PACKUMENT);
    assert_eq!(refs.entries().len(), 2);

    let none = References::default();
    none.observe(Registry::Cargo, "/index/cf/g-/cfg-if", b"{not json");
    none.observe(Registry::Cargo, "/dl/cfg-if/1.0.0/download", CFG_IF_INDEX);
    none.observe(Registry::Npm, "/ms", b"[[");
    none.observe(Registry::Npm, "/ms/-/ms-2.1.3.tgz", MS_PACKUMENT);
    assert!(none.entries().is_empty());
}

#[test]
fn expected_uses_a_record_before_asking_for_metadata() {
    let key = ArtifactKey {
        registry: Registry::Npm,
        package: "ms".to_string(),
        artifact: "ms-2.1.3.tgz".to_string(),
    };
    let refs = References::default();
    assert!(refs.expected(&key, |_| None).is_none());
    assert!(refs.lookup(&key).is_none());
    let native = some(refs.expected(&key, |path| {
        assert_eq!(path, "/npm/ms");
        Some(MS_PACKUMENT.to_vec())
    }));
    assert_eq!(refs.lookup(&key), Some(native.clone()));
    assert_eq!(
        refs.expected(&key, |_| unreachable!("recorded already")),
        Some(native)
    );
}

#[test]
fn saves_and_loads_references_skipping_bad_lines() {
    let dir = temp("save");
    let path = dir.join("state").join("references");
    let refs = References::default();
    refs.observe(Registry::Npm, "/ms", MS_PACKUMENT);
    refs.observe(Registry::Cargo, "/index/cf/g-/cfg-if", CFG_IF_INDEX);
    ok(refs.save(&path));
    let loaded = ok(References::load(&path));
    assert_eq!(loaded.entries(), refs.entries());

    let hash = some(refs.entries().first().map(|(_, h)| h.describe()));
    ok(fs::write(
        &path,
        format!(
            "too\tfew\nunknown\tp\ta\t{hash}\nnpm\tp\ta\tnot-a-hash\nnpm\tms\tms-2.1.3.tgz\t{hash}\n"
        ),
    ));
    let partial = ok(References::load(&path));
    assert_eq!(partial.entries().len(), 1);
    assert!(NativeHash::from_description(&hash).is_some());

    assert!(
        ok(References::load(&dir.join("absent")))
            .entries()
            .is_empty()
    );
    assert!(References::load(&dir).is_err(), "a directory can't be read");
    assert!(
        refs.save(&PathBuf::from("/")).is_err(),
        "no parent directory"
    );
    ok(fs::remove_dir_all(&dir));
}

#[test]
fn metadata_that_no_longer_lists_a_version_drops_its_reference() {
    use sluis_core::references::References;
    use sluis_core::registry::Registry;
    let refs = References::default();
    let index = |versions: &[(&str, &str)]| {
        versions
            .iter()
            .map(|(v, c)| {
                format!(
                    "{{\"name\":\"x\",\"vers\":\"{v}\",\"cksum\":\"{}\"}}\n",
                    c.repeat(64)
                )
            })
            .collect::<String>()
    };
    refs.observe(
        Registry::Cargo,
        "/index/1/x",
        index(&[("1.0.0", "a"), ("1.1.0", "b")]).as_bytes(),
    );
    let key = |v: &str| ArtifactKey {
        registry: Registry::Cargo,
        package: "x".to_string(),
        artifact: v.to_string(),
    };
    assert!(refs.lookup(&key("1.0.0")).is_some() && refs.lookup(&key("1.1.0")).is_some());
    // 1.1.0 was recalled: the metadata leaves it out, and it is no longer served.
    refs.observe(
        Registry::Cargo,
        "/index/1/x",
        index(&[("1.0.0", "a")]).as_bytes(),
    );
    assert!(refs.lookup(&key("1.0.0")).is_some());
    assert!(refs.lookup(&key("1.1.0")).is_none());
}
