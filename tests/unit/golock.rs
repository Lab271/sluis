//! `go.sum` and the `replace` directives of `go.mod` for the audit (E6-S6).

use sluis_core::audit::lockfiles::discover;
use sluis_core::lockfile::{LockError, go_mod, go_sum};
use sluis_core::model::{GoDocument, LockSource, NativeHash};
use sluis_core::registry::Registry;

const ZIP: &str = "h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=";
const MOD: &str = "h1:1PQX3PQCTSLmC0Te0lhrf6lEdhjhPdh+cAdXyv/CpD0=";

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

#[test]
fn a_go_sum_pins_a_zip_and_a_go_mod_per_version() {
    let text = format!(
        "example.com/m v1.0.0 {ZIP}\nexample.com/m v1.0.0/go.mod {MOD}\nexample.com/n v0.2.0/go.mod {MOD}\n\n"
    );
    let entries = ok(go_sum(&text));
    let [m, n] = entries.as_slice() else {
        unreachable!("two versions: {entries:?}")
    };
    assert_eq!(
        (m.name.as_str(), m.version.as_str()),
        ("example.com/m", "v1.0.0")
    );
    assert_eq!(m.native_hash, None);
    assert_eq!(
        m.hashes
            .iter()
            .map(NativeHash::describe)
            .collect::<Vec<_>>(),
        [ZIP.to_string(), format!("{MOD} go.mod")]
    );
    assert!(matches!(&m.source, LockSource::Registry { .. }));
    // Only the go.mod was ever read for this one.
    assert!(
        matches!(n.hashes.as_slice(), [NativeHash::Go(sum)] if sum.document == GoDocument::Mod)
    );
}

#[test]
fn a_hostile_go_sum_is_an_error_not_a_panic() {
    for bad in [
        "example.com/m v1.0.0\n",
        "example.com/m v1.0.0 h1:AAAA\n",
        "example.com/m v1.0.0 sha256:abc\n",
        "../m v1.0.0 h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=\n",
        "example.com/m 1.0.0 h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=\n",
        "example.com/m v1.0.0 h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag= extra\n",
    ] {
        assert!(
            matches!(go_sum(bad), Err(LockError::Syntax { line: 1, .. })),
            "{bad:?}"
        );
    }
}

#[test]
fn replace_directives_are_sources_that_bypass_every_registry() {
    let text = "module example.test/app\n\ngo 1.20\n\nrequire example.com/m v1.0.0\n\n// replace in a comment => nowhere\nreplace example.com/m => ../m\nreplace example.com/o v1.1.0 => ./vendored/o\nreplace (\n\texample.com/n v1.2.0 => github.com/fork/n v1.2.1 // a fork\n\t\"example.com/q\" => \"/abs/q\"\n)\nreplacement := 1\n";
    let entries = ok(go_mod(text));
    let described: Vec<(String, String, String)> = entries
        .iter()
        .map(|e| {
            let LockSource::NonRegistry { source } = &e.source else {
                unreachable!("{e:?}");
            };
            (e.name.clone(), e.version.clone(), source.clone())
        })
        .collect();
    assert_eq!(
        described,
        [
            (
                "example.com/m".to_string(),
                "*".to_string(),
                "replaced by a local path, ../m".to_string()
            ),
            (
                "example.com/o".to_string(),
                "v1.1.0".to_string(),
                "replaced by a local path, ./vendored/o".to_string()
            ),
            (
                "example.com/n".to_string(),
                "v1.2.0".to_string(),
                "replaced by another module, github.com/fork/n v1.2.1".to_string()
            ),
            (
                "example.com/q".to_string(),
                "*".to_string(),
                "replaced by a local path, /abs/q".to_string()
            ),
        ]
    );
    assert!(
        go_mod("module x\n\nrequire a.io/b v1.0.0\n")
            .map(|e| e.is_empty())
            .unwrap_or(false)
    );
    for bad in [
        "replace example.com/m\n",
        "replace (\nexample.com/m => ../m\n",
        "replace a b c => d\n",
    ] {
        assert!(go_mod(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn go_files_are_found_and_vendored_ones_are_not() {
    let dir = std::env::temp_dir().join(format!("sluis-golock-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(dir.join("vendor/x.io/dep")).ok();
    std::fs::create_dir_all(dir.join("svc")).ok();
    for file in [
        "go.sum",
        "go.mod",
        "svc/go.sum",
        "vendor/x.io/dep/go.sum",
        "vendor/x.io/dep/go.mod",
    ] {
        std::fs::write(dir.join(file), "").ok();
    }
    let found = ok(discover(std::slice::from_ref(&dir)));
    let names: Vec<String> = found
        .iter()
        .map(|f| {
            f.path
                .strip_prefix(&dir)
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(names, ["go.mod", "go.sum", "svc/go.sum"]);
    assert!(found.iter().all(|f| f.registry == Registry::Go));
    std::fs::remove_dir_all(&dir).ok();
}
