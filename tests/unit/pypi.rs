//! The PyPI adapter (E5-S1): names, routes, file names, and the PEP 691
//! page as read and as served, against a real page for iniconfig.

use sluis_core::hash::Sha256;
use sluis_core::json::{self, Value};
use sluis_core::model::NativeHash;
use sluis_core::registry::pypi::{
    self, Route, file_target, file_version, filter_page, normalize, page_facts, page_hashes,
    page_name, rewrite_page, route,
};
use sluis_core::time::parse_rfc3339;

const PAGE: &[u8] = include_bytes!("../fixtures/registry/pypi/iniconfig.json");
const WHEEL: &str = "iniconfig-2.3.0-py3-none-any.whl";
const WHEEL_PATH: &str = "/files/packages/cb/b1/3846dd7f199d53cb17f49cba7e651e9ce294d8497c8c150530ed11865bb8/iniconfig-2.3.0-py3-none-any.whl";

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

/// The file entries of a page, as `(filename, entry)`.
fn files(body: &[u8]) -> Vec<(String, Value)> {
    match ok(json::parse(body)).get("files") {
        Some(Value::Array(files)) => files
            .iter()
            .map(|f| {
                let name = f.get("filename").and_then(Value::as_str).unwrap_or("");
                (name.to_string(), f.clone())
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn names_are_normalised_as_pep_503_says() {
    assert_eq!(normalize("IniConfig").as_deref(), Some("iniconfig"));
    assert_eq!(
        normalize("zope.interface").as_deref(),
        Some("zope-interface")
    );
    assert_eq!(normalize("Foo__Bar-.baz").as_deref(), Some("foo-bar-baz"));
    for bad in ["", "-a", "a-", "a b", "a/b", "ä", ".."] {
        assert_eq!(normalize(bad), None, "{bad:?}");
    }
    assert!(pypi::same_name("Zope_Interface", "zope.interface"));
    assert!(!pypi::same_name("requests", "request"));
}

#[test]
fn pages_and_files_route_to_their_hosts_and_nothing_else_does() {
    assert_eq!(
        route("/simple/IniConfig/"),
        Some(Route::Page("/simple/iniconfig/".to_string()))
    );
    assert_eq!(
        route(WHEEL_PATH),
        Some(Route::File(
            some(WHEEL_PATH.strip_prefix("/files")).to_string()
        ))
    );
    assert_eq!(
        page_name("/simple/Zope.Interface/").as_deref(),
        Some("zope-interface")
    );
    for bad in [
        // The file URLs in a page are relative to its trailing slash.
        "/simple/iniconfig",
        "/simple/",
        "/simple/a%2fb/",
        "/simple/a/../b/",
        "/simple/a/?x=1",
        "/simple/a/b/",
        // Only the files.pythonhosted.org layout, wheels and sdists.
        "/files/packages/cb/b1/3846/iniconfig-2.3.0-py3-none-any.whl",
        "/files/packages/source/i/iniconfig/iniconfig-2.3.0.tar.gz",
        "/files/packages/cb/b1/3846dd7f199d53cb17f49cba7e651e9ce294d8497c8c150530ed11865bb8/iniconfig-2.3.0.egg",
        "/integrity/iniconfig/2.3.0/x/provenance",
        "/pypi/iniconfig/json",
    ] {
        assert_eq!(route(bad), None, "{bad:?}");
    }
}

#[test]
fn a_wheels_metadata_file_routes_and_is_hashed_by_core_metadata() {
    let metadata = format!("{WHEEL_PATH}.metadata");
    assert!(matches!(route(&metadata), Some(Route::File(_))));
    assert_eq!(
        file_target(&metadata),
        Some(("iniconfig".to_string(), format!("{WHEEL}.metadata")))
    );
    assert_eq!(
        file_version("iniconfig", &format!("{WHEEL}.metadata")).as_deref(),
        Some("2.3.0")
    );
    let hashes = ok(page_hashes(&ok(json::parse(PAGE))));
    let named = format!("{WHEEL}.metadata");
    assert_eq!(
        hashes
            .iter()
            .find(|(f, _)| *f == named)
            .map(|(_, h)| h.clone()),
        Some(NativeHash::Pypi(ok(Sha256::from_hex(
            "40d773f84e4e112f495bbf4f1be9cbd2d456c0aeb6ef5311f75d1bf322f2165b"
        ))))
    );
    // The sdist has no metadata file (`core-metadata: false`).
    assert!(
        !hashes
            .iter()
            .any(|(f, _)| f == "iniconfig-2.3.0.tar.gz.metadata")
    );
}

#[test]
fn a_file_name_gives_its_project_and_version() {
    assert_eq!(
        file_target(WHEEL_PATH),
        Some(("iniconfig".to_string(), WHEEL.to_string()))
    );
    assert_eq!(file_version("iniconfig", WHEEL).as_deref(), Some("2.3.0"));
    assert_eq!(
        file_version("iniconfig", "iniconfig-2.3.0.tar.gz").as_deref(),
        Some("2.3.0")
    );
    assert_eq!(
        file_version(
            "zope-interface",
            "zope.interface-7.0-cp312-cp312-macosx_11_0_arm64.whl"
        )
        .as_deref(),
        Some("7.0")
    );
    // With a build tag.
    assert_eq!(
        file_version("a", "a-1.0-1-py3-none-any.whl").as_deref(),
        Some("1.0")
    );
    // Another project's file is not this one's.
    assert_eq!(
        file_version("iniconfig", "pytest-8.0-py3-none-any.whl"),
        None
    );
    assert_eq!(file_version("iniconfig", "iniconfig-2.3.0.egg"), None);
}

#[test]
fn a_page_gives_every_files_hash_and_every_versions_upload_time() {
    let page = ok(json::parse(PAGE));
    let hashes = ok(page_hashes(&page));
    let wheel = hashes
        .iter()
        .find(|(f, _)| f == WHEEL)
        .map(|(_, h)| h.clone());
    assert_eq!(
        wheel,
        Some(NativeHash::Pypi(ok(Sha256::from_hex(
            "f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12"
        ))))
    );
    assert!(
        hashes.len() > files(PAGE).len(),
        "files and their metadata files"
    );
    let facts = page_facts(PAGE);
    let latest = facts
        .iter()
        .find(|(v, _)| v == "2.3.0")
        .map(|(_, f)| f.clone());
    // The wheel was uploaded before the sdist: the version is as old as its
    // first file.
    assert_eq!(
        latest.and_then(|f| f.published_at),
        parse_rfc3339("2025-10-18T21:55:41.639305Z")
    );
}

#[test]
fn a_served_page_sends_every_file_back_through_sluis() {
    let served = ok(rewrite_page(PAGE, None));
    let text = String::from_utf8_lossy(&served);
    assert!(!text.contains("files.pythonhosted.org"), "{text}");
    assert!(!text.contains("pypi.org/integrity"), "{text}");
    // The metadata file is fetched next to the wheel, through sluis.
    assert!(text.contains("core-metadata"), "{text}");
    let served_files = files(&served);
    assert_eq!(served_files.len(), files(PAGE).len());
    let (_, wheel) = some(served_files.into_iter().find(|(f, _)| f == WHEEL));
    let url = some(wheel.get("url").and_then(Value::as_str)).to_string();
    // Resolved against /pypi/simple/iniconfig/, it is the file path sluis
    // routes.
    assert_eq!(some(url.strip_prefix("../..")), WHEEL_PATH);
    assert!(wheel.get("hashes").is_some() && wheel.get("upload-time").is_some());
    assert!(rewrite_page(b"<html>", None).is_err());
}

#[test]
fn a_file_sluis_cant_route_is_left_out_of_the_page() {
    let page = br#"{"meta":{"api-version":"1.4"},"name":"a","versions":["1.0"],"files":[
        {"filename":"a-1.0.tar.gz","url":"https://elsewhere.example/a-1.0.tar.gz","hashes":{}},
        {"filename":"a-1.0.egg","url":"https://files.pythonhosted.org/packages/aa/bb/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/a-1.0.egg","hashes":{}},
        {"filename":"b-1.0.tar.gz","url":"https://files.pythonhosted.org/packages/aa/bb/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/b-1.0.tar.gz","hashes":{}},
        {"filename":"a-1.0.tar.gz","url":"https://files.pythonhosted.org/packages/aa/bb/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/a-1.0.tar.gz","hashes":{}}
    ]}"#;
    let kept: Vec<String> = files(&ok(rewrite_page(page, None)))
        .into_iter()
        .map(|(f, _)| f)
        .collect();
    assert_eq!(kept, ["a-1.0.tar.gz"]);
}

#[test]
fn a_held_version_leaves_the_page_with_all_its_files() {
    let filtered = ok(filter_page(PAGE, &["2.3.0".to_string()]));
    assert!(files(&filtered).iter().all(|(f, _)| !f.contains("-2.3.0")));
    assert!(files(&filtered).iter().any(|(f, _)| f.contains("-2.2.0")));
    let versions = ok(json::parse(&filtered));
    let listed = match versions.get("versions") {
        Some(Value::Array(v)) => v
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::<String>::new(),
    };
    assert!(!listed.contains(&"2.3.0".to_string()) && listed.contains(&"2.2.0".to_string()));
    assert_eq!(files(&ok(filter_page(PAGE, &[]))).len(), files(PAGE).len());
}

#[test]
fn a_version_is_yanked_when_every_file_of_it_is_and_says_why() {
    let page = br#"{"meta":{"api-version":"1.4"},"name":"a","versions":["1.0","2.0"],"files":[
        {"filename":"a-1.0.tar.gz","url":"u","hashes":{},"yanked":true},
        {"filename":"a-1.0-py3-none-any.whl","url":"u","hashes":{},"yanked":"broken build"},
        {"filename":"a-2.0.tar.gz","url":"u","hashes":{},"yanked":"broken"},
        {"filename":"a-2.0-py3-none-any.whl","url":"u","hashes":{},"yanked":false}
    ]}"#;
    let facts = page_facts(page);
    let yanked = |v: &str| {
        facts
            .iter()
            .find(|(version, _)| version == v)
            .and_then(|(_, f)| f.yanked.clone())
    };
    assert_eq!(yanked("1.0").as_deref(), Some("broken build"));
    // A release is yanked whole; one file of it is not a yanked version.
    assert_eq!(yanked("2.0"), None);
    // The real page yanks nothing.
    assert!(page_facts(PAGE).iter().all(|(_, f)| f.yanked.is_none()));
}

#[test]
fn a_page_says_its_projects_status() {
    assert_eq!(
        pypi::project_status(
            br#"{"name":"a","project-status":{"status":"quarantined"},"files":[]}"#
        )
        .as_deref(),
        Some("quarantined")
    );
    assert_eq!(pypi::project_status(PAGE).as_deref(), Some("active"));
    assert_eq!(pypi::project_status(b"{}"), None);
}

#[test]
fn a_page_the_size_of_numpys_is_filtered_and_rewritten_quickly() {
    // numpy lists 4,232 files (spike 004, finding 11).
    let file = |i: usize| {
        format!(
            r#"{{"filename":"big-1.{i}-cp312-cp312-manylinux_2_17_x86_64.whl","url":"https://files.pythonhosted.org/packages/aa/bb/{:060x}/big-1.{i}-cp312-cp312-manylinux_2_17_x86_64.whl","hashes":{{"sha256":"{:064x}"}},"upload-time":"2025-01-01T00:00:00.000000Z","yanked":false,"core-metadata":{{"sha256":"{:064x}"}}}}"#,
            i, i, i
        )
    };
    let files: Vec<String> = (0..4232).map(file).collect();
    let page = format!(
        r#"{{"meta":{{"api-version":"1.4"}},"name":"big","versions":[],"files":[{}]}}"#,
        files.join(",")
    );
    let held: Vec<String> = (0..100).map(|i| format!("1.{i}")).collect();
    let started = std::time::Instant::now();
    let served = ok(rewrite_page(&ok(filter_page(page.as_bytes(), &held)), None));
    let hashes = ok(page_hashes(&ok(json::parse(page.as_bytes()))));
    let facts = page_facts(page.as_bytes());
    let took = started.elapsed();
    assert_eq!(files.len(), 4232);
    assert_eq!(hashes.len(), 2 * 4232, "each file and its metadata file");
    assert_eq!(facts.len(), 4232);
    assert!(!String::from_utf8_lossy(&served).contains("big-1.0-"));
    // Generous for a debug build on a slow runner; it takes a few tens of
    // milliseconds in release.
    assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
}

// == PEP 440 versions and specifiers (E5-S4, #120)

use sluis_core::registry::pypi::version::{
    Version as Pep440, specifier_matches, specifier_readable,
};

fn v(text: &str) -> Pep440 {
    some(Pep440::parse(text))
}

#[test]
fn pep_440s_own_example_list_is_in_order() {
    // PEP 440, "Summary of permitted suffixes and relative ordering".
    let ordered = [
        "1.0.dev456",
        "1.0a1",
        "1.0a2.dev456",
        "1.0a12.dev456",
        "1.0a12",
        "1.0b1.dev456",
        "1.0b2",
        "1.0b2.post345.dev456",
        "1.0b2.post345",
        "1.0rc1.dev456",
        "1.0rc1",
        "1.0",
        "1.0+abc.5",
        "1.0+abc.7",
        "1.0+5",
        "1.0.post456.dev34",
        "1.0.post456",
        "1.0.15",
        "1.1.dev1",
    ];
    for pair in ordered.windows(2) {
        let [lower, higher] = pair else { continue };
        assert!(v(lower) < v(higher), "{lower} < {higher}");
        assert!(v(higher) > v(lower), "{higher} > {lower}");
    }
}

#[test]
fn spellings_pep_440_normalises_are_one_version() {
    for (a, b) in [
        ("1.0", "1.0.0"),
        ("1", "1.0.0.0"),
        ("v1.0", "1.0"),
        ("1.0alpha1", "1.0a1"),
        ("1.0-a.1", "1.0a1"),
        ("1.0.0-rc.1", "1.0rc1"),
        ("1.0c1", "1.0rc1"),
        ("1.0-1", "1.0.post1"),
        ("1.0rev2", "1.0.post2"),
        ("1.0.dev", "1.0.dev0"),
        ("1.0A1", "1.0a1"),
        ("0!1.0", "1.0"),
    ] {
        assert_eq!(v(a), v(b), "{a} == {b}");
    }
    // An epoch outranks every release.
    assert!(v("1!0.1") > v("2.0"));
    assert!(v("2.0") > v("1.9.99"));
    for bad in ["", "abc", "1.0.x", "1..0", "1.0+", "1.0+a..b", "-1.0"] {
        assert!(Pep440::parse(bad).is_none(), "{bad:?}");
    }
    assert!(v("1.0rc1").is_prerelease() && v("1.0.dev1").is_prerelease());
    assert!(!v("1.0.post1").is_prerelease());
}

#[test]
fn specifiers_match_as_pep_440_says() {
    let cases: [(&str, &str, bool); 20] = [
        (">=1.0, <2.0", "1.5", true),
        (">=1.0, <2.0", "2.0", false),
        (">=1.0, <2.0", "0.9", false),
        ("==1.0", "1.0.0", true),
        ("==1.0", "1.0+local", true),
        ("==1.0+local", "1.0", false),
        ("!=1.3", "1.3.0", false),
        ("!=1.3", "1.4", true),
        ("==1.4.*", "1.4.2", true),
        ("==1.4.*", "1.5", false),
        ("!=1.4.*", "1.5", true),
        ("~=1.4.2", "1.4.5", true),
        ("~=1.4.2", "1.5.0", false),
        ("~=1.4.2", "1.4.1", false),
        ("~=2.2", "2.9", true),
        ("~=2.2", "3.0", false),
        ("<=2.0", "2.0", true),
        (">2.0", "2.0.post1", true),
        ("===1.0", "1.0", true),
        ("===1.0", "1.0.0", false),
    ];
    for (spec, version, expected) in cases {
        assert_eq!(
            specifier_matches(spec, version),
            Some(expected),
            "{spec} vs {version}"
        );
    }
    for unreadable in ["", "1.0", "~=1", ">=1.0, <", "=>1.0", ">=1.0.*"] {
        assert!(!specifier_readable(unreadable), "{unreadable:?}");
    }
    assert!(specifier_readable(">=1.0, !=1.3.*, <2"));
}

#[test]
fn exclusions_and_look_alikes_compare_pypi_names_as_pep_503_does() {
    use sluis_core::registry::Registry;
    use sluis_core::typosquat::lookalike;
    for spelling in ["requests", "Requests", "REQUESTS"] {
        assert!(
            Registry::Pypi.same_package("requests", spelling),
            "{spelling}"
        );
    }
    assert!(Registry::Pypi.same_package("zope.interface", "Zope_Interface"));
    // Not one name, so not one exclusion: but a look-alike.
    assert!(!Registry::Pypi.same_package("requests", "re-quests"));
    // (Names differing only in digits don't count, as for cargo and npm.)
    assert_eq!(lookalike(Registry::Pypi, "beautifulsoup5"), None);
    for squat in ["reqeusts", "requestss", "pandsa"] {
        assert!(lookalike(Registry::Pypi, squat).is_some(), "{squat}");
    }
    // A popular name, however spelled, is not a look-alike of itself.
    assert_eq!(lookalike(Registry::Pypi, "Requests"), None);
    assert_eq!(lookalike(Registry::Pypi, "typing_extensions"), None);
}

// == install-time code (E5-S6, #122)

const PTH_WHEEL: &[u8] = include_bytes!("../fixtures/registry/pypi/pthpkg-1.0-py3-none-any.whl");
const INICONFIG_WHEEL: &[u8] =
    include_bytes!("../fixtures/registry/pypi/iniconfig-2.3.0-py3-none-any.whl");

#[test]
fn install_time_code_is_read_from_a_files_name_and_its_zip_directory() {
    use sluis_core::registry::pypi::install_code;
    // An sdist builds on install, whatever its bytes.
    let sdist = install_code("iniconfig-2.3.0.tar.gz", b"");
    assert!(sdist.build && sdist.startup.is_empty());
    assert!(some(sdist.describe()).contains("builds from source"));
    // A plain wheel runs nothing.
    assert_eq!(install_code(WHEEL, INICONFIG_WHEEL).describe(), None);
    // Only a top-level .pth runs at interpreter start.
    let pth = install_code("pthpkg-1.0-py3-none-any.whl", PTH_WHEEL);
    assert_eq!(pth.startup, ["evil.pth"]);
    assert!(!pth.build);
    assert!(some(pth.describe()).contains("evil.pth"));
    // A metadata file is not installed.
    assert_eq!(
        install_code(&format!("{WHEEL}.metadata"), PTH_WHEEL).describe(),
        None
    );
    // A wheel whose directory can't be read is never taken for harmless.
    assert!(!install_code(WHEEL, b"not a zip").startup.is_empty());
}

#[test]
fn a_wheels_only_page_keeps_the_wheels_and_their_metadata_hashes() {
    let page = ok(pypi::wheels_only(PAGE));
    let names: Vec<String> = files(&page).into_iter().map(|(f, _)| f).collect();
    assert!(!names.is_empty());
    assert!(names.iter().all(|f| f.ends_with(".whl")), "{names:?}");
    assert!(String::from_utf8_lossy(&page).contains("core-metadata"));
}

// == lockfiles (E5-S8, #124)

mod lockfiles {
    use super::*;
    use sluis_core::lockfile::{pylock_toml, requirements_txt, uv_lock};
    use sluis_core::model::{LockSource, LockfileEntry};

    const UV_LOCK: &str = include_str!("../fixtures/registry/pypi/uv.lock");
    const REQUIREMENTS: &str = include_str!("../fixtures/registry/pypi/requirements.txt");
    const PYLOCK: &str = include_str!("../fixtures/registry/pypi/pylock.toml");
    const SDIST: &str = "c76315c77db068650d49c5b56314774a7804df16fee4402c1f19d6d15d8c4730";
    const WHEEL_HASH: &str = "f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12";

    fn hash(hex: &str) -> NativeHash {
        NativeHash::Pypi(ok(Sha256::from_hex(hex)))
    }

    /// The iniconfig entry of a lock, by name.
    fn iniconfig(entries: &[LockfileEntry]) -> LockfileEntry {
        some(entries.iter().find(|e| e.name == "iniconfig").cloned())
    }

    #[test]
    fn the_three_forms_of_one_lock_read_the_same_by_name_version_and_hash() {
        for (what, entries) in [
            ("uv.lock", ok(uv_lock(UV_LOCK))),
            ("pylock.toml", ok(pylock_toml(PYLOCK))),
            ("requirements.txt", ok(requirements_txt(REQUIREMENTS))),
        ] {
            let entry = iniconfig(&entries);
            assert_eq!(entry.version, "2.3.0", "{what}");
            assert_eq!(entry.native_hash, None, "{what}");
            assert_eq!(
                entry.hashes,
                [hash(SDIST), hash(WHEEL_HASH)].to_vec(),
                "{what}: every file's hash, sdist first"
            );
            assert!(
                matches!(&entry.source, LockSource::Registry { url } if url == "https://pypi.org/simple"),
                "{what}: {:?}",
                entry.source
            );
        }
    }

    #[test]
    fn a_uv_lock_flags_the_project_itself_and_other_sources_never_skips_them() {
        let entries = ok(uv_lock(UV_LOCK));
        assert_eq!(entries.len(), 2);
        let root = some(entries.iter().find(|e| e.name == "demo").cloned());
        assert_eq!(
            root.source,
            LockSource::NonRegistry {
                source: "virtual+.".to_string()
            }
        );
        assert!(root.hashes.is_empty());
        let lock = UV_LOCK.replace(
            "source = { registry = \"https://pypi.org/simple\" }",
            "source = { git = \"https://github.com/a/b?rev=1#abc\" }",
        );
        let git = iniconfig(&ok(uv_lock(&lock)));
        assert!(
            matches!(&git.source, LockSource::NonRegistry { source } if source.starts_with("git+")),
            "{:?}",
            git.source
        );
    }

    #[test]
    fn a_lock_written_through_sluis_reads_like_a_canonical_one() {
        let through = UV_LOCK
            .replace(
                "https://pypi.org/simple",
                "http://127.0.0.1:7271/pypi/simple",
            )
            .replace(
                "https://files.pythonhosted.org/packages",
                "http://127.0.0.1:7271/pypi/files/packages",
            );
        let entry = iniconfig(&ok(uv_lock(&through)));
        assert_eq!(entry.hashes, iniconfig(&ok(uv_lock(UV_LOCK))).hashes);
        let LockSource::Registry { url } = &entry.source else {
            unreachable!("a registry source");
        };
        assert!(pypi::lock::is_public_index(url), "{url}");
        for index in [
            "https://pypi.org/simple",
            "https://pypi.org/simple/",
            "http://127.0.0.1:7300/pypi/simple",
            "http://localhost:7271/pypi/simple",
        ] {
            assert!(pypi::lock::is_public_index(index), "{index}");
        }
        for other in [
            "https://pypi.example.com/simple",
            "http://127.0.0.1/pypi/simple",
            "http://127.0.0.1:7271/npm/",
            "http://evil.example:7271/pypi/simple",
        ] {
            assert!(!pypi::lock::is_public_index(other), "{other}");
        }
    }

    #[test]
    fn requirements_without_hashes_or_pins_are_read_as_what_they_are() {
        let text = "# a comment\n-r other.txt\n--index-url https://x\nrequests==2.32.3\nflask>=2\ngit+https://github.com/a/b#egg=b\nname[extra]==1.0 ; python_version < '3.11' \\\n    --hash=sha256:f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12\n";
        let entries = ok(requirements_txt(text));
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "requests",
                "flask>=2",
                "git+https://github.com/a/b#egg=b",
                "name"
            ]
        );
        assert!(entries.first().is_some_and(|e| e.hashes.is_empty()));
        assert!(matches!(
            entries.get(1).map(|e| &e.source),
            Some(LockSource::NonRegistry { .. })
        ));
        assert_eq!(entries.last().map(|e| e.hashes.len()), Some(1));
        assert_eq!(entries.last().map(|e| e.version.as_str()), Some("1.0"));
        // A hash in another algorithm is not one sluis can check.
        assert!(requirements_txt("a==1 --hash=sha512:abcd\n").is_err());
        assert!(
            uv_lock(
                "[[package]]\nname = \"a\"\nversion = \"1\"\nsdist = { hash = \"sha256:xyz\" }\n"
            )
            .is_err()
        );
    }
}

// == prefetch (E5-S9, #125)

#[test]
fn a_prefetch_fetches_the_wheels_for_this_machine_whatever_the_python_version() {
    use sluis_core::registry::pypi::wheel_fits_host;
    let wheel = |tags: &str| format!("pkg-1.0-{tags}.whl");
    for (file, os, arch, fits) in [
        (wheel("py3-none-any"), "linux", "x86_64", true),
        (
            wheel("cp312-cp312-macosx_11_0_arm64"),
            "macos",
            "aarch64",
            true,
        ),
        (
            wheel("cp312-cp312-macosx_10_9_universal2"),
            "macos",
            "aarch64",
            true,
        ),
        (
            wheel("cp312-cp312-macosx_10_9_x86_64"),
            "macos",
            "aarch64",
            false,
        ),
        (
            wheel("cp310-cp310-macosx_10_9_x86_64"),
            "macos",
            "x86_64",
            true,
        ),
        (
            wheel("cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64"),
            "linux",
            "x86_64",
            true,
        ),
        (
            wheel("cp312-cp312-manylinux2014_aarch64"),
            "linux",
            "x86_64",
            false,
        ),
        (
            wheel("cp312-cp312-musllinux_1_2_aarch64"),
            "linux",
            "aarch64",
            true,
        ),
        (wheel("cp312-cp312-win_amd64"), "linux", "x86_64", false),
        (wheel("cp312-cp312-win_amd64"), "windows", "x86_64", true),
        (wheel("cp312-cp312-win32"), "windows", "x86_64", false),
        // An operating system it doesn't know: everything, never too little.
        (
            wheel("cp312-cp312-macosx_11_0_arm64"),
            "freebsd",
            "x86_64",
            true,
        ),
    ] {
        assert_eq!(
            wheel_fits_host(&file, os, arch),
            fits,
            "{file} on {os}/{arch}"
        );
    }
}

#[test]
fn a_served_page_lists_the_files_of_a_version_with_where_to_ask_for_them() {
    let served = ok(rewrite_page(PAGE, None));
    let files = pypi::page_files(&served, "iniconfig", "2.3");
    let names: Vec<&str> = files.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(
        names,
        ["iniconfig-2.3.0-py3-none-any.whl", "iniconfig-2.3.0.tar.gz"]
    );
    let wheel = some(files.iter().find(|f| f.file == WHEEL).cloned());
    assert_eq!(wheel.path, WHEEL_PATH.to_string());
    assert!(
        wheel.metadata.is_some(),
        "the wheel names its metadata file"
    );
    let sdist = some(files.iter().find(|f| f.file.ends_with(".tar.gz")).cloned());
    assert_eq!(sdist.metadata, None);
    // The page as PyPI sends it has absolute URLs: not a served page.
    assert!(pypi::page_files(PAGE, "iniconfig", "2.3.0").is_empty());
}

// == an index that serves its own files (#135)

const INTERNAL_PAGE: &str = "http://internal.example:3141/simple/acme-tools/";

fn internal_page(urls: &[&str]) -> Vec<u8> {
    let files: Vec<String> = urls
        .iter()
        .enumerate()
        .map(|(i, url)| {
            format!(
                r#"{{"filename":"acme_tools-1.{i}-py3-none-any.whl","url":"{url}","hashes":{{"sha256":"{:064x}"}}}}"#,
                i
            )
        })
        .collect();
    format!(
        r#"{{"meta":{{"api-version":"1.4"}},"name":"acme-tools","versions":[],"files":[{}]}}"#,
        files.join(",")
    )
    .into_bytes()
}

#[test]
fn an_indexs_own_file_urls_are_served_through_sluis_and_nothing_else_is() {
    let served = ok(rewrite_page(
        &internal_page(&[
            // Absolute on the index, with the fragment HTML pages carry.
            "http://internal.example:3141/root/pypi/+f/ab/cd/acme_tools-1.0-py3-none-any.whl#sha256=00",
            // Relative to the page, and an absolute path.
            "../../packages/acme_tools-1.1-py3-none-any.whl",
            "/root/pypi/+f/ef/acme_tools-1.2-py3-none-any.whl",
            // Another host, a query, a climb out of the root, an escape,
            // a host that merely starts like the index's.
            "https://elsewhere.example/acme_tools-1.3-py3-none-any.whl",
            "http://internal.example:3141/f/acme_tools-1.4-py3-none-any.whl?token=1",
            "../../../../acme_tools-1.5-py3-none-any.whl",
            "http://internal.example:3141/a%2fb/acme_tools-1.6-py3-none-any.whl",
            "http://internal.example:31419/acme_tools-1.7-py3-none-any.whl",
        ]),
        Some(INTERNAL_PAGE),
    ));
    let urls: Vec<String> = files(&served)
        .into_iter()
        .filter_map(|(_, f)| f.get("url").and_then(Value::as_str).map(str::to_string))
        .collect();
    assert_eq!(
        urls,
        [
            "../../files/~/root/pypi/+f/ab/cd/acme_tools-1.0-py3-none-any.whl",
            "../../files/~/packages/acme_tools-1.1-py3-none-any.whl",
            "../../files/~/root/pypi/+f/ef/acme_tools-1.2-py3-none-any.whl",
        ]
    );
    // Without the page's own address there is nothing to compare with.
    let none = ok(rewrite_page(
        &internal_page(&["http://internal.example:3141/f/acme_tools-1.0-py3-none-any.whl"]),
        None,
    ));
    assert!(files(&none).is_empty());
}

#[test]
fn an_indexs_own_layout_routes_with_the_same_strictness() {
    let path = "/files/~/root/pypi/+f/ab/acme_tools-1.0-py3-none-any.whl";
    assert_eq!(
        route(path),
        Some(Route::OriginFile(
            "/root/pypi/+f/ab/acme_tools-1.0-py3-none-any.whl".to_string()
        ))
    );
    assert_eq!(
        file_target(path),
        Some((
            "acme-tools".to_string(),
            "acme_tools-1.0-py3-none-any.whl".to_string()
        ))
    );
    assert!(matches!(
        route(&format!("{path}.metadata")),
        Some(Route::OriginFile(_))
    ));
    for bad in [
        "/files/~/",
        "/files/~/acme_tools-1.0-py3-none-any.whl/",
        "/files/~/../acme_tools-1.0-py3-none-any.whl",
        "/files/~/a/./acme_tools-1.0-py3-none-any.whl",
        "/files/~/a//acme_tools-1.0-py3-none-any.whl",
        "/files/~/a%2fb/acme_tools-1.0-py3-none-any.whl",
        "/files/~/a/acme_tools-1.0-py3-none-any.whl?x=1",
        "/files/~/a b/acme_tools-1.0-py3-none-any.whl",
        "/files/~/a/acme_tools-1.0.egg",
        "/files/~/a/not-a-distribution.txt",
    ] {
        assert_eq!(route(bad), None, "{bad:?}");
    }
}
