//! The audit's JSON carries an informational advisory's kind (#410).

use sluis_core::audit::report::json;
use sluis_core::audit::{Finding, Report};
use sluis_core::registry::Registry;

fn finding(kind: Option<&str>) -> Finding {
    Finding {
        rule: "advisory",
        registry: Registry::Cargo,
        name: "paste".to_string(),
        version: "1.0.0".to_string(),
        fails: false,
        detail: "RUSTSEC-2024-0436 (unmaintained)".to_string(),
        advice: "look for a replacement".to_string(),
        kind: kind.map(str::to_string),
    }
}

fn report(findings: Vec<Finding>) -> Report {
    Report {
        lockfiles: 1,
        packages: 1,
        delay_days: 3,
        findings,
        images: Vec::new(),
        newer: Vec::new(),
        locations: Default::default(),
    }
}

#[test]
fn the_kind_appears_only_on_an_informational_advisory() {
    let with = json(&report(vec![finding(Some("unmaintained"))]));
    assert!(with.contains("\"kind\":\"unmaintained\""), "{with}");
    let without = json(&report(vec![finding(None)]));
    assert!(!without.contains("\"kind\""), "{without}");
}

#[test]
fn the_informational_query_keeps_only_the_asked_kind() {
    let other = Finding {
        kind: None,
        name: "ms".to_string(),
        ..finding(None)
    };
    let notice = finding(Some("notice"));
    let unmaintained = finding(Some("unmaintained"));
    let all = report(vec![other.clone(), notice.clone(), unmaintained.clone()]);
    assert_eq!(
        all.clone().informational_only(None).findings,
        [notice.clone(), unmaintained.clone()]
    );
    assert_eq!(all.informational_only(Some("notice")).findings, [notice]);
}

/// Newer versions are reported apart from the findings: in a section of
/// their own, never as a warning or a failure, and left out by `quiet`.
#[test]
fn newer_versions_are_reported_apart_from_the_findings() {
    use sluis_core::audit::NEWER;
    use sluis_core::audit::report::{text, text_pretty};
    let newer = Finding {
        rule: NEWER,
        name: "libsqlite3-sys".to_string(),
        version: "0.38.2".to_string(),
        detail: "0.41.0".to_string(),
        advice: "move to it when your requirements allow".to_string(),
        ..finding(None)
    };
    let mut report = report(Vec::new());
    report.newer = vec![newer];
    assert!(!report.failed());

    let plain = text(&report, false);
    assert!(
        plain.contains(
            "newer cargo:libsqlite3-sys@0.38.2 newer-version: 0.41.0; move to it when your requirements allow\n"
        ),
        "{plain}"
    );
    // Not a warning: the summary says plain ok.
    assert!(plain.ends_with("ok\n"), "{plain}");
    assert!(!text(&report, true).contains("newer-version"));

    let pretty = text_pretty(&report, false);
    assert!(pretty.contains("newer versions"), "{pretty}");
    assert!(pretty.contains("cargo:libsqlite3-sys@0.38.2"), "{pretty}");

    let out = json(&report);
    assert!(out.contains("\"newer\":[{"), "{out}");
    assert!(out.contains("\"detail\":\"0.41.0\""), "{out}");
    // Not among the findings.
    assert!(!out.contains("\"findings\":[{"), "{out}");
}
