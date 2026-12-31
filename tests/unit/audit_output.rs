//! What the audit's text and JSON say about a finding (#450): the advice on a
//! warning, the lockfiles it comes from, and a summary that counts both.

use std::path::PathBuf;

use sluis_core::audit::report::{json, text, text_pretty};
use sluis_core::audit::{Finding, Report};
use sluis_core::registry::Registry;

fn finding(name: &str, rule: &'static str, fails: bool) -> Finding {
    Finding {
        rule,
        registry: Registry::Cargo,
        name: name.to_string(),
        version: "1.0.0".to_string(),
        fails,
        detail: format!("{rule} detail"),
        advice: format!("{rule} advice"),
        kind: None,
    }
}

fn report(findings: Vec<Finding>) -> Report {
    Report {
        lockfiles: 2,
        packages: 2,
        delay_days: 3,
        findings,
        images: Vec::new(),
        newer: Vec::new(),
        locations: Default::default(),
    }
}

fn located(mut r: Report, name: &str, files: &[&str]) -> Report {
    r.locations.insert(
        ("cargo".to_string(), name.to_string(), "1.0.0".to_string()),
        files.iter().map(PathBuf::from).collect(),
    );
    r
}

#[test]
fn a_warning_carries_its_advice_in_both_text_forms() {
    let r = report(vec![finding("a", "yanked", false)]);
    assert!(text(&r, false).contains("warn cargo:a@1.0.0 yanked: yanked detail; yanked advice"));
    assert!(text_pretty(&r, false).contains("→ yanked advice"));
}

#[test]
fn quiet_still_leaves_warnings_out() {
    let r = report(vec![finding("a", "yanked", false)]);
    assert_eq!(text(&r, true), "");
    assert_eq!(text_pretty(&r, true), "");
}

#[test]
fn the_failing_summary_counts_failures_and_warnings() {
    let r = report(vec![
        finding("a", "hash", true),
        finding("b", "yanked", false),
        finding("c", "yanked", false),
    ]);
    for out in [text(&r, false), text_pretty(&r, false)] {
        assert!(out.contains("FAILED (1 failure · 2 warnings)"), "{out}");
    }
    let one = report(vec![
        finding("a", "hash", true),
        finding("a", "source", true),
    ]);
    assert!(text(&one, true).contains("FAILED (2 failures · 0 warnings)"));
}

#[test]
fn a_finding_names_the_lockfiles_that_lock_its_package() {
    let r = located(
        report(vec![
            finding("a", "hash", true),
            finding("b", "yanked", false),
        ]),
        "a",
        &["Cargo.lock", "web/Cargo.lock"],
    );
    let plain = text(&r, false);
    assert!(
        plain.contains("hash advice (in Cargo.lock, web/Cargo.lock)\n"),
        "{plain}"
    );
    assert!(!plain.contains("yanked advice (in"), "{plain}");
    assert!(text_pretty(&r, false).contains("in Cargo.lock, web/Cargo.lock"));
    let doc = json(&r);
    assert!(
        doc.contains("\"lockfiles\":[\"Cargo.lock\",\"web/Cargo.lock\"]"),
        "{doc}"
    );
    assert!(doc.contains("\"lockfiles\":[]"), "{doc}");
}
