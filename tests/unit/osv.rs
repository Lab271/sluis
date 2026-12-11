//! The OSV rules (E2b-S3): what an advisory means for the audit, and reading
//! one, whichever mode it came from.

use sluis_core::osv::{Advisory, OsvError, Verdict, judge, parse_advisory};
use sluis_core::policy::Severity;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn advisory(id: &str, severity: Option<Severity>, withdrawn: bool) -> Advisory {
    Advisory {
        id: id.to_string(),
        severity,
        withdrawn,
        informational: None,
        summary: String::new(),
    }
}

#[test]
fn malware_always_fails_and_withdrawn_is_ignored() {
    for threshold in [None, Some(Severity::Critical)] {
        assert_eq!(
            judge(&advisory("MAL-2026-1", None, false), threshold),
            Verdict::Fails
        );
        assert_eq!(
            judge(
                &advisory("GHSA-x", Some(Severity::Critical), true),
                threshold
            ),
            Verdict::Ignored
        );
        assert_eq!(
            judge(&advisory("MAL-2026-1", None, true), threshold),
            Verdict::Ignored,
            "a withdrawn malware report was wrong"
        );
    }
}

#[test]
fn a_cve_fails_at_or_above_the_threshold_only() {
    let high = advisory("GHSA-x", Some(Severity::High), false);
    assert_eq!(judge(&high, None), Verdict::Reported);
    assert_eq!(judge(&high, Some(Severity::Critical)), Verdict::Reported);
    assert_eq!(judge(&high, Some(Severity::High)), Verdict::Fails);
    assert_eq!(judge(&high, Some(Severity::Low)), Verdict::Fails);
}

#[test]
fn an_unknown_severity_fails_once_a_threshold_is_set() {
    let unknown = advisory("GHSA-x", None, false);
    assert_eq!(judge(&unknown, Some(Severity::Low)), Verdict::Fails);
    assert_eq!(judge(&unknown, None), Verdict::Reported);
}

#[test]
fn advisories_are_read_from_osv_json() {
    let doc = br#"{"id":"GHSA-a-b-c","summary":"s","database_specific":{"severity":"MODERATE"}}"#;
    let parsed = ok(parse_advisory(doc));
    assert_eq!(parsed.severity, Some(Severity::Medium));
    assert!(!parsed.withdrawn);
    let withdrawn = parse_advisory(br#"{"id":"GHSA-a","withdrawn":"2026-01-01T00:00:00Z"}"#);
    assert!(ok(withdrawn).withdrawn);
    let unlabeled =
        parse_advisory(br#"{"id":"CVE-2026-1","database_specific":{"severity":"weird"}}"#);
    assert_eq!(ok(unlabeled).severity, None);
}

#[test]
fn hostile_advisories_are_errors() {
    for doc in [
        &b"{"[..],
        b"{}",
        br#"{"id":""}"#,
        br#"{"id":"../../etc/passwd"}"#,
        br#"{"id":7}"#,
    ] {
        assert!(
            matches!(parse_advisory(doc), Err(OsvError::Malformed(_))),
            "{}",
            String::from_utf8_lossy(doc)
        );
    }
}

#[test]
fn changed_packages_are_those_whose_advisories_differ() {
    let old = b"ms\tGHSA-a\nevil\tMAL-1\nsame\tGHSA-s\n";
    let new = b"ms\tGHSA-a\nms\tGHSA-b\nsame\tGHSA-s\nnew\tMAL-2\n";
    assert_eq!(
        sluis_core::osv::db::changed_packages(old, new),
        ["evil", "ms", "new"]
    );
    assert!(sluis_core::osv::db::changed_packages(new, new).is_empty());
}

/// A fresh manifest over a deleted archive is neither usable nor described
/// as current (#225): the refresh fetches it again, the banner says so.
#[test]
fn data_missing_its_archive_is_unusable_and_described_so() {
    use crate::tmp::TempDir;
    use sluis_core::osv::db::{self, Advisories};
    use sluis_core::registry::Registry;
    let dir = TempDir::new("osv-incomplete");
    ok(db::install(
        dir.path(),
        Registry::Npm,
        include_bytes!("../fixtures/osv/npm/all.zip"),
        "",
    ));
    let advisories = Advisories::at(dir.path().to_path_buf());
    assert!(advisories.check(Registry::Npm).is_ok());
    assert_eq!(advisories.describe(Registry::Npm), Ok(0));
    assert_eq!(
        advisories.describe(Registry::Cargo),
        Err("missing".to_string())
    );
    assert!(advisories.check(Registry::Cargo).is_err());

    ok(std::fs::remove_file(
        db::ecosystem_dir(dir.path(), Registry::Npm).join("all.zip"),
    ));
    // A second Advisories: the first keeps its archive open, as a running
    // gate does until its next restart.
    let reopened = Advisories::at(dir.path().to_path_buf());
    assert!(matches!(
        reopened.check(Registry::Npm),
        Err(OsvError::Database(_) | OsvError::NoDatabase(_))
    ));
    assert_eq!(
        reopened.describe(Registry::Npm),
        Err("incomplete (no all.zip)".to_string())
    );
}

const TTF_PARSER_ADVISORY: &[u8] = br#"{"id":"RUSTSEC-2026-0192","summary":"`ttf-parser` is unmaintained","database_specific":{"informational":"unmaintained"}}"#;

#[test]
fn an_informational_advisory_is_reported_whatever_the_threshold() {
    let notice = ok(parse_advisory(TTF_PARSER_ADVISORY));
    assert_eq!(notice.informational.as_deref(), Some("unmaintained"));
    assert_eq!(notice.severity, None);
    for threshold in [None, Some(Severity::Low), Some(Severity::High)] {
        assert_eq!(judge(&notice, threshold), Verdict::Reported);
    }
    // The same advisory without the field still fails under a threshold.
    let plain = Advisory {
        informational: None,
        ..notice.clone()
    };
    assert_eq!(judge(&plain, Some(Severity::High)), Verdict::Fails);
    // `unsound` is a real bug and keeps failing; so does an unknown kind.
    for kind in ["unsound", "something-new"] {
        let other = Advisory {
            informational: Some(kind.to_string()),
            ..notice.clone()
        };
        assert_eq!(judge(&other, Some(Severity::High)), Verdict::Fails);
    }
    // Malware is never informational.
    let mal = Advisory {
        id: "MAL-2026-1".to_string(),
        ..notice
    };
    assert_eq!(judge(&mal, Some(Severity::High)), Verdict::Fails);
}

#[test]
fn block_informational_fails_a_notice_but_not_a_cve() {
    use sluis_core::osv::enforce;
    let notice = ok(parse_advisory(
        br#"{"id":"RUSTSEC-2026-0192","database_specific":{"informational":"unmaintained"}}"#,
    ));
    assert_eq!(
        enforce(Verdict::Reported, &notice, false),
        Verdict::Reported
    );
    assert_eq!(enforce(Verdict::Reported, &notice, true), Verdict::Fails);
    let cve = advisory("GHSA-1", Some(Severity::Low), false);
    assert_eq!(enforce(Verdict::Reported, &cve, true), Verdict::Reported);
}

#[test]
fn a_failed_refresh_is_retried_soon_with_backoff_up_to_the_interval() {
    use std::time::Duration;
    let day = Duration::from_secs(86_400);
    let m = |n: u64| Duration::from_secs(n * 60);
    assert_eq!(sluis_core::osv::db::retry_delay(1, day), m(10));
    assert_eq!(sluis_core::osv::db::retry_delay(2, day), m(20));
    assert_eq!(sluis_core::osv::db::retry_delay(3, day), m(40));
    assert_eq!(sluis_core::osv::db::retry_delay(9, day), day);
    assert_eq!(sluis_core::osv::db::retry_delay(u32::MAX, day), day);
    // Never longer than the interval, even a short one.
    assert_eq!(sluis_core::osv::db::retry_delay(1, m(5)), m(5));
}
