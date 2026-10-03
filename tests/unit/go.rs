//! The Go adapter (E6-S1): escaping, routes, hostile paths, and the token
//! in the GOPROXY path.

use sluis_core::guard::Guard;
use sluis_core::http::request::RequestHead;
use sluis_core::references::{artifact_id, artifact_key};
use sluis_core::registry::Registry;
use sluis_core::registry::go::{
    Route, artifact_target, artifact_version, escape, in_namespace, module_name, route, unescape,
    upstream_path, valid_module, valid_namespace, valid_version,
};

const TOKEN: &str = "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11";

#[test]
fn uppercase_is_escaped_with_a_bang_and_back() {
    assert_eq!(
        escape("github.com/Azure/go-sdk"),
        "github.com/!azure/go-sdk"
    );
    assert_eq!(
        unescape("github.com/!azure/go-sdk").as_deref(),
        Some("github.com/Azure/go-sdk")
    );
    assert_eq!(unescape("github.com/Azure"), None, "a bare capital");
    assert_eq!(
        unescape("github.com/!1"),
        None,
        "a bang before a non-letter"
    );
    assert_eq!(unescape("github.com/x!"), None, "a trailing bang");
}

#[test]
fn routes_name_the_five_documents() {
    assert_eq!(
        route("/golang.org/x/text/@v/list"),
        Some(Route::List("golang.org/x/text".to_string()))
    );
    assert_eq!(
        route("/golang.org/x/text/@latest"),
        Some(Route::Latest("golang.org/x/text".to_string()))
    );
    assert_eq!(
        route("/github.com/!azure/x/@v/v1.2.3-pre.1.info"),
        Some(Route::Info(
            "github.com/Azure/x".to_string(),
            "v1.2.3-pre.1".to_string()
        ))
    );
    assert_eq!(
        route("/a.io/m/@v/v1.0.0+incompatible.mod"),
        Some(Route::Mod(
            "a.io/m".to_string(),
            "v1.0.0+incompatible".to_string()
        ))
    );
    assert_eq!(
        route("/a.io/m/@v/v1.0.0.zip"),
        Some(Route::Zip("a.io/m".to_string(), "v1.0.0".to_string()))
    );
}

#[test]
fn upstream_paths_are_rebuilt_in_canonical_form() {
    for rest in [
        "/github.com/!azure/x/@v/v1.2.3.zip",
        "/a.io/m/@v/list",
        "/a.io/m/@latest",
        "/a.io/m/@v/v1.0.0.info",
    ] {
        let parsed = route(rest).unwrap_or_else(|| unreachable!("{rest}"));
        assert_eq!(upstream_path(&parsed), rest);
    }
}

#[test]
fn hostile_paths_are_not_routes() {
    for rest in [
        "",
        "/",
        "/a.io/m/@v/",
        "/a.io/../m/@v/list",
        "/a.io//m/@v/list",
        "/a.io/m/@v/v1.0.0.zip?x=1",
        "/a.io/m/@v/v1.0.0.tar",
        "/a.io/m/@v/1.0.0.zip",
        "/a.io/m/@v/v1/../x.zip",
        "/a.io/m%2f..%2fx/@v/list",
        "/a.io/M/@v/list",
        "/.hidden/m/@v/list",
        "/a.io/m./@v/list",
        "/a.io/m/@v/v1.0.0.zip/extra",
    ] {
        assert_eq!(route(rest), None, "{rest}");
    }
}

#[test]
fn module_paths_and_versions_are_validated() {
    assert!(valid_module("gopkg.in/yaml.v3"));
    assert!(valid_module("example.com/~user/x_y-z"));
    assert!(!valid_module(""));
    assert!(!valid_module("a/b/"));
    assert!(!valid_module("a/../b"));
    assert!(!valid_module("a b"));
    assert!(valid_version("v0.0.0-20200101000000-abcdefabcdef"));
    assert!(!valid_version("1.2.3"));
    assert!(!valid_version("v"));
    assert!(!valid_version("v1/2"));
    assert!(!valid_version(&format!("v{}", "1".repeat(100))));
}

#[test]
fn artifacts_are_the_mod_and_the_zip_not_the_info() {
    assert_eq!(
        artifact_target("/a.io/m/@v/v1.0.0.zip"),
        Some(("a.io/m".to_string(), "v1.0.0.zip".to_string()))
    );
    assert_eq!(
        artifact_target("/a.io/m/@v/v1.0.0.mod"),
        Some(("a.io/m".to_string(), "v1.0.0.mod".to_string()))
    );
    assert_eq!(artifact_target("/a.io/m/@v/v1.0.0.info"), None);
    assert_eq!(artifact_target("/a.io/m/@v/list"), None);
    assert_eq!(artifact_version("v1.0.0.zip").as_deref(), Some("v1.0.0"));
    assert_eq!(artifact_version("v1.0.0.mod").as_deref(), Some("v1.0.0"));
    assert_eq!(artifact_version("v1.0.0.tar"), None);
    assert_eq!(module_name("/a.io/m/@latest").as_deref(), Some("a.io/m"));
}

#[test]
fn the_registry_knows_go() {
    assert_eq!(Registry::from_name("go"), Some(Registry::Go));
    let (registry, rest) = Registry::from_path("/go/a.io/m/@v/v1.0.0.zip")
        .unwrap_or_else(|| unreachable!("a go path"));
    assert_eq!(registry, Registry::Go);
    let key = artifact_key(registry, rest).unwrap_or_else(|| unreachable!("a key"));
    assert_eq!(
        (key.package.as_str(), key.artifact.as_str()),
        ("a.io/m", "v1.0.0.zip")
    );
    assert!(artifact_id(&key).is_some());
}

#[test]
fn namespaces_are_module_path_prefixes() {
    assert!(in_namespace("corp.example", "corp.example"));
    assert!(in_namespace("corp.example/", "corp.example/tools/x"));
    assert!(!in_namespace("corp.example", "corp.example.evil/x"));
    assert!(valid_namespace("corp.example/"));
    assert!(!valid_namespace("corp example"));
}

fn get(path: &str) -> RequestHead {
    RequestHead {
        method: "GET".to_string(),
        path: path.to_string(),
        headers: vec![("Host".to_string(), "127.0.0.1:7271".to_string())],
    }
}

#[test]
fn the_token_in_the_path_is_stripped_and_presented_as_authorization() {
    let guard = Guard::new(TOKEN.to_string());
    let admitted = guard.admit_path_token(get(&format!("/go/{TOKEN}/a.io/m/@v/list")));
    assert_eq!(admitted.path, "/go/a.io/m/@v/list");
    assert!(!admitted.path.contains(TOKEN));
    assert!(guard.check(&admitted, Some(Registry::Go)).is_ok());
}

#[test]
fn a_wrong_or_missing_path_token_is_refused() {
    let guard = Guard::new(TOKEN.to_string());
    for path in [
        "/go/a.io/m/@v/list".to_string(),
        "/go/wrong/a.io/m/@v/list".to_string(),
        format!("/go/{}x/a.io/m/@v/list", TOKEN),
        format!("/npm/{TOKEN}/left-pad"),
    ] {
        let admitted = guard.admit_path_token(get(&path));
        assert_eq!(admitted.path, path, "left as it came");
        let refused = guard.check(&admitted, Registry::from_path(&path).map(|(r, _)| r));
        assert_eq!(refused.err().map(|r| r.status), Some(401), "{path}");
    }
}

#[test]
fn the_go_command_percent_encodes_the_bang_and_nothing_else_is_decoded() {
    assert_eq!(
        route("/github.com/%21burnt%21sushi/toml/@v/v1.4.0.zip"),
        Some(Route::Zip(
            "github.com/BurntSushi/toml".to_string(),
            "v1.4.0".to_string()
        ))
    );
    assert_eq!(
        artifact_target("/github.com/%21burnt%21sushi/toml/@v/v1.4.0.mod"),
        Some((
            "github.com/BurntSushi/toml".to_string(),
            "v1.4.0.mod".to_string()
        ))
    );
    for hostile in [
        "/a.io/m%2f..%2fx/@v/list",
        "/a.io/%2e%2e/m/@v/list",
        "/a.io/m%00/@v/list",
        "/a.io/m%25/@v/list",
    ] {
        assert_eq!(route(hostile), None, "{hostile}");
    }
}
