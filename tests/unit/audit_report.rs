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
