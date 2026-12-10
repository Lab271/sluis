//! Reviewing an SBOM (E10 story 3, #215): reading CycloneDX and SPDX, reading
//! package URLs as sluis's records name packages, and what is reported.

use sluis_core::json;
use sluis_core::osv::Advisory;
use sluis_core::policy::Severity;
use sluis_core::record::State;
use sluis_core::registry::Registry;
use sluis_core::review::{
    Assessment, Known, Now, Target, answer, failed, findings, purls, target, text,
};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn package(registry: Registry, name: &str, version: &str) -> Target {
    Target::Package {
        registry,
        name: name.to_string(),
        version: version.to_string(),
    }
}

#[test]
fn cyclonedx_components_are_read_nested_and_once() {
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
        {"name":"a","purl":"pkg:npm/ms@2.1.3","components":[{"purl":"pkg:cargo/cfg-if@1.0.0"}]},
        {"name":"no purl"},
        {"purl":"pkg:npm/ms@2.1.3"}]}"#;
    assert_eq!(
        ok(purls(sbom)),
        ["pkg:cargo/cfg-if@1.0.0", "pkg:npm/ms@2.1.3"]
    );
}

#[test]
fn spdx_packages_are_read_by_their_purl_references() {
    let sbom = br#"{"spdxVersion":"SPDX-2.3","packages":[
        {"name":"ms","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/ms@2.1.3"},
                                     {"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:ms"}]},
        {"name":"no refs"}]}"#;
    assert_eq!(ok(purls(sbom)), ["pkg:npm/ms@2.1.3"]);
}

#[test]
fn what_is_not_an_sbom_is_an_error() {
    for bad in [&b"not json"[..], b"{}", b"[]", b"{\"bomFormat\":\"Other\"}"] {
        assert!(purls(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn package_urls_name_packages_as_the_records_do() {
    assert_eq!(
        target("pkg:cargo/Cfg-If@1.0.0"),
        package(Registry::Cargo, "cfg-if", "1.0.0")
    );
    assert_eq!(
        target("pkg:npm/%40vue/reactivity@3.4.0"),
        package(Registry::Npm, "@vue/reactivity", "3.4.0")
    );
    assert_eq!(
        target("pkg:pypi/IniConfig@2.3.0?file_name=x.whl"),
        package(Registry::Pypi, "iniconfig", "2.3.0")
    );
    assert_eq!(
        target("pkg:golang/github.com/pkg/errors@v0.9.1#sub"),
        package(Registry::Go, "github.com/pkg/errors", "v0.9.1")
    );
    assert_eq!(
        target("pkg:maven/org.example/x@1.0"),
        Target::Other("maven".to_string())
    );
    for bad in [
        "",
        "npm/ms@1",
        "pkg:npm/ms",
        "pkg:npm/@1.0.0",
        "pkg:npm/ms@",
        "pkg:npm/m%zzs@1",
        "pkg:pypi/-bad-@1",
    ] {
        assert_eq!(target(bad), Target::Unreadable, "{bad}");
    }
}

fn known(state: State, then: &[&str]) -> Known {
    Known {
        state,
        reason: format!("because {}", state.name()),
        first_seen: 1_700_000_000,
        advisories_then: then.iter().map(|s| s.to_string()).collect(),
        files: 1,
    }
}

fn advisory(id: &str) -> Advisory {
    Advisory {
        id: id.to_string(),
        severity: Some(Severity::High),
        withdrawn: false,
        informational: None,
        summary: format!("about {id}"),
    }
}

fn assess(target: Target, known: Option<Known>, now: Option<Now>) -> Assessment {
    Assessment {
        purl: "pkg:x/y@1".to_string(),
        target,
        known,
        now,
        users: 2,
    }
}

#[test]
fn what_fails_and_what_warns() {
    let ms = package(Registry::Npm, "ms", "2.1.3");
    let rules = |a: &Assessment| -> Vec<(&'static str, bool)> {
        findings(a).iter().map(|f| (f.rule, f.fails)).collect()
    };
    // Released, nothing now: nothing to say.
    let clean = assess(
        ms.clone(),
        Some(known(State::Released, &[])),
        Some(Now::Checked(vec![])),
    );
    assert!(rules(&clean).is_empty());
    // Never through sluis.
    assert_eq!(rules(&assess(ms.clone(), None, None)), [("unknown", true)]);
    // Recalled and blocked fail, held warns.
    for (state, rule, fails) in [
        (State::Recalled, "recalled", true),
        (State::Blocked, "blocked", true),
        (State::Quarantined, "held", false),
    ] {
        let a = assess(
            ms.clone(),
            Some(known(state, &[])),
            Some(Now::Checked(vec![])),
        );
        assert_eq!(rules(&a), [(rule, fails)], "{state:?}");
    }
    // Malware now fails; a CVE warns, and says when it is new.
    let now = Some(Now::Checked(vec![
        advisory("MAL-2026-1"),
        advisory("GHSA-x"),
        advisory("GHSA-y"),
    ]));
    let a = assess(ms.clone(), Some(known(State::Released, &["GHSA-x"])), now);
    assert_eq!(
        rules(&a),
        [("malware", true), ("advisory", false), ("advisory", false)]
    );
    let details: Vec<String> = findings(&a).into_iter().map(|f| f.detail).collect();
    let [_, known_cve, new_cve] = details.as_slice() else {
        unreachable!("three findings: {details:?}")
    };
    assert!(!known_cve.contains("new since"), "{details:?}");
    assert!(
        new_cve.contains("new since it was first fetched"),
        "{details:?}"
    );
    // No data warns; other types and unreadable URLs aren't checked.
    let a = assess(
        ms,
        Some(known(State::Released, &[])),
        Some(Now::Unavailable("stale".to_string())),
    );
    assert_eq!(rules(&a), [("not-checked", false)]);
    assert_eq!(
        rules(&assess(Target::Other("maven".to_string()), None, None)),
        [("not-checked", false)]
    );
    assert_eq!(
        rules(&assess(Target::Unreadable, None, None)),
        [("not-checked", false)]
    );
}

#[test]
fn the_answer_and_its_text_say_the_same() {
    let list = [
        assess(
            package(Registry::Cargo, "cfg-if", "1.0.0"),
            Some(known(State::Recalled, &[])),
            Some(Now::Checked(vec![])),
        ),
        assess(
            package(Registry::Npm, "ms", "2.1.3"),
            Some(known(State::Released, &[])),
            Some(Now::Checked(vec![advisory("GHSA-x")])),
        ),
        assess(package(Registry::Npm, "left-pad", "1.3.0"), None, None),
    ];
    let value = answer(&list);
    // The JSON reads back.
    let value = ok(json::parse(value.to_json().as_bytes()));
    assert!(failed(&value));
    let report = text(&value, false);
    assert!(
        report.contains("FAIL cargo:cfg-if@1.0.0 recalled: because recalled"),
        "{report}"
    );
    assert!(
        report.contains("FAIL npm:left-pad@1.3.0 unknown:"),
        "{report}"
    );
    assert!(
        report.contains("warn npm:ms@2.1.3 advisory: GHSA-x"),
        "{report}"
    );
    assert!(
        report.ends_with("sluis sbom: 3 components · 2 through sluis · FAILED (2 findings)\n"),
        "{report}"
    );
    let quiet = text(&value, true);
    assert!(!quiet.contains("warn"), "{quiet}");

    let fine = answer(&[assess(
        package(Registry::Npm, "ms", "2.1.3"),
        Some(known(State::Released, &[])),
        Some(Now::Checked(vec![])),
    )]);
    assert!(!failed(&fine));
    assert_eq!(
        text(&fine, false),
        "sluis sbom: 1 components · 1 through sluis · ok\n"
    );
    assert_eq!(text(&fine, true), "");
}

#[test]
fn a_gates_answer_round_trips_into_the_same_assessment() {
    let purl = "pkg:npm/ms@2.1.3";
    let before = Assessment {
        purl: purl.to_string(),
        target: target(purl),
        known: Some(Known {
            state: State::Recalled,
            reason: "MAL-1".to_string(),
            first_seen: 1_700_000_000,
            advisories_then: vec!["GHSA-a".to_string()],
            files: 2,
        }),
        now: Some(Now::Checked(vec![Advisory {
            id: "GHSA-b".to_string(),
            severity: Some(Severity::High),
            withdrawn: false,
            informational: None,
            summary: "bad".to_string(),
        }])),
        users: 3,
    };
    let wire = ok(json::parse(
        sluis_core::review::facts_json(&before).to_json().as_bytes(),
    ));
    assert_eq!(sluis_core::review::assessment(purl, &wire), before);
    // Nothing known: the component never came through the gate.
    let empty = sluis_core::review::assessment(purl, &json::Value::Object(Vec::new()));
    assert!(empty.known.is_none() && empty.now.is_none() && empty.users == 0);
}

#[test]
fn a_package_url_survives_the_query() {
    let purl = "pkg:npm/%40scope/a%2Bb@1.0.0?x=1,2#sub";
    assert_eq!(
        sluis_core::review::decode(&sluis_core::review::encode(purl)).as_deref(),
        Some(purl)
    );
    assert!(!sluis_core::review::encode(purl).contains(','));
}

#[test]
fn git_components_are_read_from_vcs_url_and_the_github_type() {
    use sluis_core::review::{Target, target};
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let vcs =
        format!("pkg:cargo/lib@0.1.0?vcs_url=git%2Bhttps%3A%2F%2Fgithub.com%2Fgood%2Flib%40{sha}");
    let want = Target::Git {
        repo: "git+https://github.com/good/lib".to_string(),
        commit: sha.to_string(),
        judged: None,
    };
    assert_eq!(target(&vcs), want);
    assert_eq!(target(&format!("pkg:github/good/lib@{sha}")), want);
    // Without the qualifier a purl reads as before.
    assert!(matches!(
        target("pkg:cargo/lib@0.1.0"),
        Target::Package { .. }
    ));
}

#[test]
fn git_findings_follow_the_owner_verdict() {
    use sluis_core::review::{Assessment, GitJudged, Target, findings};
    let find = |judged| {
        let a = Assessment {
            purl: "p".to_string(),
            target: Target::Git {
                repo: "git+https://github.com/o/r".to_string(),
                commit: "abc".to_string(),
                judged: Some(judged),
            },
            known: None,
            now: None,
            users: 0,
        };
        findings(&a).remove(0)
    };
    let ok = find(GitJudged::Allowed("ours".to_string()));
    assert_eq!((ok.rule, ok.fails), ("allowed", false));
    assert!(ok.detail.contains("github.com/o/r") && ok.detail.contains("abc"));
    assert_eq!(find(GitJudged::Denied("x".to_string())).rule, "git-denied");
    assert_eq!(find(GitJudged::Unlisted).rule, "git-unlisted");
    assert!(find(GitJudged::Unpinned).fails);
}

/// #410: an informational advisory says its kind where a severity would be.
#[test]
fn an_informational_advisory_names_its_kind() {
    let notice = Advisory {
        id: "RUSTSEC-2026-0192".to_string(),
        severity: None,
        withdrawn: false,
        informational: Some("unmaintained".to_string()),
        summary: "ttf-parser is unmaintained".to_string(),
    };
    let a = assess(
        package(Registry::Cargo, "ttf-parser", "0.25.1"),
        Some(known(State::Released, &["RUSTSEC-2026-0192"])),
        Some(Now::Checked(vec![notice])),
    );
    let details: Vec<String> = findings(&a).into_iter().map(|f| f.detail).collect();
    assert_eq!(
        details,
        ["RUSTSEC-2026-0192 (unmaintained): ttf-parser is unmaintained"],
        "{details:?}"
    );
}
