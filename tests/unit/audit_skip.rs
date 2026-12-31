//! `[[audit_skip]]` leaves directories out of the audit (#445), and the
//! terminal report groups by package.

use std::path::PathBuf;

use sluis_core::audit::lockfiles::{Found, without_skipped};
use sluis_core::audit::report::{text, text_pretty};
use sluis_core::audit::{Finding, Report};
use sluis_core::policy::parse;
use sluis_core::registry::Registry;

fn found(path: &str) -> Found {
    Found {
        path: PathBuf::from(path),
        registry: Registry::Cargo,
    }
}

fn skips() -> Vec<sluis_core::policy::AuditSkip> {
    match parse("[[audit_skip]]\npath = \"tests/fixtures/\"\nreason = \"on purpose\"\n") {
        Ok(p) => p.audit_skips,
        Err(e) => unreachable!("{e:?}"),
    }
}

#[test]
fn a_skip_leaves_out_what_is_below_it_under_the_root() {
    let roots = [PathBuf::from(".")];
    let all = vec![
        found("./Cargo.lock"),
        found("./tests/fixtures/a/Cargo.lock"),
        found("./crates/x/tests/fixtures/Cargo.lock"),
    ];
    let kept = without_skipped(all, &roots, &skips());
    let paths: Vec<_> = kept.iter().map(|f| f.path.display().to_string()).collect();
    assert_eq!(
        paths,
        ["./Cargo.lock", "./crates/x/tests/fixtures/Cargo.lock"]
    );
}

#[test]
fn no_skips_leave_everything() {
    let roots = [PathBuf::from(".")];
    let all = vec![found("./tests/fixtures/a/Cargo.lock")];
    assert_eq!(without_skipped(all.clone(), &roots, &[]), all);
}

#[test]
fn a_skip_path_must_stay_under_the_root() {
    for bad in ["", "/", "../x", "a/../b", "a//b", "."] {
        let text = format!("[[audit_skip]]\npath = \"{bad}\"\nreason = \"r\"\n");
        assert!(parse(&text).is_err(), "{bad:?} accepted");
    }
    assert!(
        parse("[[audit_skip]]\npath = \"tests\"\n").is_err(),
        "reason is required"
    );
    assert!(parse("[audit_skip]\npath = \"tests\"\nreason = \"r\"\n").is_err());
}

fn finding(name: &str, rule: &'static str, fails: bool) -> Finding {
    Finding {
        rule,
        registry: Registry::Cargo,
        name: name.to_string(),
        version: "1.0.0".to_string(),
        fails,
        detail: format!("{rule} detail"),
        advice: "do this".to_string(),
        kind: None,
    }
}

fn report(findings: Vec<Finding>) -> Report {
    Report {
        lockfiles: 1,
        packages: 2,
        delay_days: 3,
        findings,
        images: Vec::new(),
        newer: Vec::new(),
        locations: Default::default(),
    }
}

#[test]
fn the_terminal_report_lists_failures_first_and_a_package_once() {
    let r = report(vec![
        finding("a", "advisory", false),
        finding("a", "yanked", false),
        finding("b", "hash", true),
    ]);
    let out = text_pretty(&r, false);
    assert!(
        matches!((out.find("FAIL"), out.find("warn")), (Some(f), Some(w)) if f < w),
        "{out}"
    );
    assert_eq!(out.matches("cargo:a@1.0.0").count(), 1, "{out}");
    assert!(out.contains("advisory: advisory detail"), "{out}");
    assert!(out.contains("yanked: yanked detail"), "{out}");
    assert!(out.contains("→ do this"), "{out}");
    assert!(out.contains("FAILED (1 failure · 2 warnings)"), "{out}");
}

#[test]
fn quiet_keeps_the_terminal_report_to_failures_and_a_failing_summary() {
    let ok = report(vec![finding("a", "yanked", false)]);
    assert_eq!(text_pretty(&ok, true), "");
    let bad = report(vec![
        finding("a", "yanked", false),
        finding("b", "hash", true),
    ]);
    let out = text_pretty(&bad, true);
    assert!(
        out.contains("cargo:b@1.0.0") && !out.contains("cargo:a@1.0.0"),
        "{out}"
    );
}

#[test]
fn the_plain_report_has_no_escape_codes() {
    let r = report(vec![
        finding("b", "hash", true),
        finding("a", "yanked", false),
    ]);
    assert!(!text(&r, false).contains('\x1b'));
    assert!(text_pretty(&r, false).contains('\x1b'));
}
