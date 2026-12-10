//! The baseline gates in the gate (E4; spec 002, Req 4), against the split
//! `sluis server` with the test server as the registry: here the delay rule
//! as the quarantine period (E4-S2, #89) and OSV advisories at fetch time
//! (E4-S5, #92).

use crate::dev::{XdgSandbox, ok};
use crate::harness::{body, get};
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, record_of, sluis, text};
use crate::upstream_server::{
    CARGO_CRATE, CARGO_INDEX, NPM_PACKUMENT, NPM_TARBALL, UpstreamServer, fixture,
};
use sluis_core::record::State;
use sluis_core::time::format_rfc3339;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const YOUNG_CRATE: &str = "/cargo/dl/cfg-if/1.0.1/download";
pub(crate) const YOUNG_TARBALL: &str = "/npm/ms/-/ms-2.1.4.tgz";

fn now() -> i64 {
    let secs = ok(SystemTime::now().duration_since(UNIX_EPOCH)).as_secs();
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// A policy file in its own sandbox.
pub(crate) fn policy(holder: &XdgSandbox, text: &str) -> Vec<String> {
    let path: PathBuf = holder.root.join("sluis-policy.toml");
    ok(fs::write(&path, text));
    vec!["--policy".to_string(), path.display().to_string()]
}

/// cfg-if gets a 1.0.1 and ms a 2.1.4, published `age` seconds ago (or,
/// for cargo, with no `pubtime` at all), with the bytes of the real 1.0.0
/// and 2.1.3 so they verify. ms's `latest` points at the young version.
pub(crate) fn young_versions(upstream: &UpstreamServer, age: Option<i64>) {
    let when = age.map(|a| format_rfc3339(now().saturating_sub(a)));
    let genuine = String::from_utf8_lossy(fixture(CARGO_INDEX))
        .trim()
        .to_string();
    let young = match &when {
        Some(t) => genuine
            .replace("\"vers\":\"1.0.0\"", "\"vers\":\"1.0.1\"")
            .replace("2020-10-06T18:44:12Z", t),
        None => genuine
            .replace("\"vers\":\"1.0.0\"", "\"vers\":\"1.0.1\"")
            .replace(",\"pubtime\":\"2020-10-06T18:44:12Z\"", ""),
    };
    upstream.set_body(
        CARGO_INDEX,
        "text/plain",
        format!("{genuine}\n{young}\n").into_bytes(),
    );
    upstream.set_body(
        "/crates/cfg-if/cfg-if-1.0.1.crate",
        "application/octet-stream",
        fixture(CARGO_CRATE).to_vec(),
    );

    let dist = |v: &str| {
        format!(
            r#"{{"name":"ms","version":"{v}","dist":{{"shasum":"574c8138ce1d2b5861f0b44579dbadd60c6615b2","tarball":"https://registry.npmjs.org/ms/-/ms-{v}.tgz","integrity":"sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="}}}}"#
        )
    };
    let time = when.unwrap_or_else(|| format_rfc3339(now()));
    let packument = format!(
        r#"{{"name":"ms","dist-tags":{{"latest":"2.1.4"}},"versions":{{"2.1.3":{},"2.1.4":{}}},"time":{{"2.1.3":"2020-12-08T13:54:35.223Z","2.1.4":"{time}"}}}}"#,
        dist("2.1.3"),
        dist("2.1.4")
    );
    upstream.set_body(NPM_PACKUMENT, "application/json", packument.into_bytes());
    upstream.set_body(
        "/ms/-/ms-2.1.4.tgz",
        "application/octet-stream",
        fixture(NPM_TARBALL).to_vec(),
    );
}

#[test]
fn delay_hides_young_version() {
    let holder = XdgSandbox::new("gates-delay-policy");
    let stack = Stack::start_with("gates-delay", &policy(&holder, "delay_days = 3\n"));
    young_versions(&stack.upstream, Some(86_400));
    let proxy = stack.proxy(0);

    // cargo resolves from the index: only 1.0.0 is listed.
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(index.status, 200);
    assert!(
        body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );
    assert!(
        !body(&index).contains("\"vers\":\"1.0.1\""),
        "{}",
        body(&index)
    );

    // npm resolves `latest` from the packument: it moves back to 2.1.3.
    let packument = get(proxy.port, "/npm/ms");
    assert_eq!(packument.status, 200);
    let text = body(&packument);
    assert!(text.contains(r#""latest":"2.1.3""#), "{text}");
    assert!(!text.contains("2.1.4"), "{text}");

    // Asked for directly, the young versions are held in quarantine, and say until when.
    for (path, purl) in [
        (YOUNG_CRATE, "pkg:cargo/cfg-if@1.0.1"),
        (YOUNG_TARBALL, "pkg:npm/ms@2.1.4"),
    ] {
        let r = get(proxy.port, path);
        assert_eq!(r.status, 403, "{path}: {}", body(&r));
        assert!(body(&r).contains("is quarantined"), "{}", body(&r));
        assert!(
            body(&r).contains("younger than the 3-day delay"),
            "{}",
            body(&r)
        );
        assert!(body(&r).contains("it is released from"), "{}", body(&r));
        let record = record_of(&stack.xdg, purl);
        assert_eq!(record.state, State::Quarantined, "{purl}");
        assert!(record.by_policy(), "{}", record.reason);
    }

    // The old versions are served as before.
    for path in ["/cargo/dl/cfg-if/1.0.0/download", "/npm/ms/-/ms-2.1.3.tgz"] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
}

#[test]
fn a_held_version_is_released_once_the_delay_no_longer_holds_it() {
    let holder = XdgSandbox::new("gates-release-policy");
    let stack = Stack::start_with("gates-release", &policy(&holder, "delay_days = 3\n"));
    young_versions(&stack.upstream, Some(86_400));
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, YOUNG_CRATE).status, 403);

    // A shorter delay stands in for the days passing.
    let stack = stack.restart_with(&policy(&holder, "delay_days = 0\n"));
    let proxy = stack.proxy(1);
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        body(&index).contains("\"vers\":\"1.0.1\""),
        "{}",
        body(&index)
    );
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    let record = record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1");
    assert_eq!(record.state, State::Released);
    assert!(!record.by_policy(), "{}", record.reason);
}

/// `[security_fixes]` (#190): a young version an advisory names as its fix
/// waits an hour, not the 3-day delay, in the index and the packument as on
/// download, and its record says why. cfg-if 1.0.1 fixes the fixture's
/// RUSTSEC-2026-9001 and ms 2.1.4 the npm fixture's GHSA-ms00-high0-0001,
/// both HIGH.
#[test]
fn a_security_fix_waits_hours_not_the_delay() {
    let holder = XdgSandbox::new("gates-fix-policy");
    let stack = Stack::start_with(
        "gates-fix",
        &policy(
            &holder,
            "delay_days = 3\n\n[security_fixes]\ndelay_hours = 1\nmin_severity = \"high\"\n",
        ),
    );
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/fix/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    young_versions(&stack.upstream, Some(2 * 3_600));
    let proxy = stack.proxy(0);
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        body(&index).contains("\"vers\":\"1.0.1\""),
        "{}",
        body(&index)
    );
    let packument = get(proxy.port, "/npm/ms");
    assert!(
        body(&packument).contains("\"2.1.4\":{"),
        "{}",
        body(&packument)
    );
    for (path, purl, advisory) in [
        (YOUNG_CRATE, "pkg:cargo/cfg-if@1.0.1", "RUSTSEC-2026-9001"),
        (YOUNG_TARBALL, "pkg:npm/ms@2.1.4", "GHSA-ms00-high0-0001"),
    ] {
        let r = get(proxy.port, path);
        assert_eq!(r.status, 200, "{path}: {}", body(&r));
        let record = record_of(&stack.xdg, purl);
        assert_eq!(record.state, State::Released);
        assert!(
            record
                .reason
                .contains(&format!("it fixes {advisory} (high) ([security_fixes])")),
            "{}",
            record.reason
        );
    }
}

/// The same versions under a policy whose minimum is above their advisories'
/// severity: the full delay holds them.
#[test]
fn a_fix_below_the_minimum_severity_waits_the_delay() {
    let holder = XdgSandbox::new("gates-fix-min-policy");
    let stack = Stack::start_with(
        "gates-fix-min",
        &policy(
            &holder,
            "[security_fixes]\ndelay_hours = 1\nmin_severity = \"critical\"\n",
        ),
    );
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/fix/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    young_versions(&stack.upstream, Some(2 * 3_600));
    let proxy = stack.proxy(0);
    let packument = get(proxy.port, "/npm/ms");
    assert!(
        !body(&packument).contains("\"2.1.4\":{"),
        "{}",
        body(&packument)
    );
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(
        body(&r).contains("younger than the 3-day delay"),
        "{}",
        body(&r)
    );
}

/// Younger than its hours, a fix is held, and says until when.
#[test]
fn a_security_fix_is_held_for_its_hours() {
    let holder = XdgSandbox::new("gates-fix-young-policy");
    let stack = Stack::start_with(
        "gates-fix-young",
        &policy(&holder, "[security_fixes]\ndelay_hours = 6\n"),
    );
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/fix/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    young_versions(&stack.upstream, Some(2 * 3_600));
    let proxy = stack.proxy(0);
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(
        body(&r).contains("younger than the 6-hour wait for a fix of RUSTSEC-2026-9001 (high)"),
        "{}",
        body(&r)
    );
}

/// #426: with every affected version blocked and the fix inside the delay,
/// nothing resolves, and the dashboard still shows both held, though no
/// file was asked for.
#[test]
fn versions_hidden_from_the_index_are_recorded_without_a_download() {
    let holder = XdgSandbox::new("gates-hidden-policy");
    let stack = Stack::start_with("gates-hidden", &policy(&holder, "delay_days = 3\n"));
    install_gate_advisories(&stack.xdg);
    young_versions(&stack.upstream, Some(86_400));
    let proxy = stack.proxy(0);
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        !body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );
    assert!(
        !body(&index).contains("\"vers\":\"1.0.1\""),
        "{}",
        body(&index)
    );
    let blocked = record_of(&stack.xdg, CRATE_PURL);
    // Hidden and not fetched: in quarantine, where an administrator looks.
    assert_eq!(blocked.state, State::Quarantined);
    assert_eq!(blocked.advisories, ["MAL-2026-0100"]);
    let young = record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1");
    assert_eq!(young.state, State::Quarantined);
    assert!(young.reason.contains("3-day delay"), "{}", young.reason);
    // Asked again, nothing is rewritten.
    let _ = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(
        record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1").revision,
        young.revision
    );
    // The download then completes the record rather than trusting the stub.
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
}

#[test]
fn without_a_publish_time_the_delay_counts_from_first_seen() {
    let holder = XdgSandbox::new("gates-seen-policy");
    let stack = Stack::start_with("gates-seen", &policy(&holder, "delay_days = 3\n"));
    young_versions(&stack.upstream, None);
    let proxy = stack.proxy(0);
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        !body(&index).contains("\"vers\":\"1.0.1\""),
        "{}",
        body(&index)
    );
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(
        body(&r).contains("first seen by this sluis server"),
        "{}",
        body(&r)
    );
}

#[test]
fn metadata_is_served_no_cache() {
    let stack = Stack::start("gates-no-cache");
    let proxy = stack.proxy(0);
    for path in ["/cargo/index/cf/g-/cfg-if", "/npm/ms"] {
        let r = get(proxy.port, path);
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.header("cache-control"), Some("no-cache"), "{path}");
    }
}

/// The committed npm fixture data, and for crates.io one advisory: malware
/// in cfg-if 1.0.0.
fn install_gate_advisories(xdg: &XdgSandbox) {
    xdg.install_advisories(
        include_bytes!("../fixtures/osv/gate/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
}

/// #409: an informational advisory (unmaintained, no severity, every version
/// affected, as RUSTSEC-2026-0192 is for `ttf-parser`) only warns under
/// `cve_threshold`: the version stays in the served index and downloads.
#[test]
fn an_informational_advisory_leaves_every_version_served_under_a_threshold() {
    let holder = XdgSandbox::new("gates-informational-policy");
    let stack = Stack::start_with(
        "gates-informational",
        &policy(&holder, "cve_threshold = \"high\"\n"),
    );
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/informational/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    let proxy = stack.proxy(0);
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(record.advisories, ["RUSTSEC-2026-0192"]);
    assert_eq!(
        record
            .informational
            .get("RUSTSEC-2026-0192")
            .map(String::as_str),
        Some("unmaintained")
    );
    assert_ne!(record.state, State::Blocked);
}

/// #410: `informational = "block"` makes the same notice block the version.
#[test]
fn informational_block_refuses_an_unmaintained_crate() {
    let holder = XdgSandbox::new("gates-informational-block-policy");
    let stack = Stack::start_with(
        "gates-informational-block",
        &policy(&holder, "informational = \"block\"\n"),
    );
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/informational/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    let proxy = stack.proxy(0);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(
        body(&r).contains("OSV advisory RUSTSEC-2026-0192 (unmaintained)"),
        "{}",
        body(&r)
    );
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Blocked);
}

#[test]
fn a_malware_advisory_blocks_and_hides_the_version() {
    let stack = Stack::start("gates-malware");
    install_gate_advisories(&stack.xdg);
    let proxy = stack.proxy(0);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("is blocked"), "{}", body(&r));
    assert!(
        body(&r).contains("OSV advisory MAL-2026-0100 (malware)"),
        "{}",
        body(&r)
    );
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        !body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );
    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(record.state, State::Blocked);
    assert_eq!(record.advisories, ["MAL-2026-0100"]);
}

/// #408: the served index follows the book, as the download does: a version
/// the baseline blocked is listed once an administrator has released it.
#[test]
fn an_admin_release_of_a_blocked_version_is_listed_in_the_index() {
    let stack = Stack::start("gates-release-blocked");
    install_gate_advisories(&stack.xdg);
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 403);
    let hidden = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(!body(&hidden).contains("\"vers\":\"1.0.0\""));

    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert!(out.status.success(), "{}", text(&out));
    let index = get(stack.proxy(1).port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );
}

/// #430: a version held only by the delay is served once an administrator
/// has released it, and the release is not overwritten by the download.
#[test]
fn an_admin_release_of_a_delay_held_version_is_served() {
    let holder = XdgSandbox::new("gates-release-delay-policy");
    let stack = Stack::start_with("gates-release-delay", &policy(&holder, "delay_days = 3\n"));
    young_versions(&stack.upstream, Some(86_400));
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, YOUNG_CRATE).status, 403);

    let out = sluis(&stack.xdg, &["server", "release", "pkg:cargo/cfg-if@1.0.1"]);
    assert!(out.status.success(), "{}", text(&out));
    let proxy = stack.proxy(1);
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    let record = record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1");
    assert_eq!(record.state, State::Released);
    assert!(!record.by_policy(), "{}", record.reason);

    // The release survives a restart and the next download: no revision is
    // written by the baseline.
    let stack = stack.restart();
    let r = get(stack.proxy(2).port, YOUNG_CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    let after = record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1");
    assert_eq!(after.state, State::Released);
    assert!(!after.by_policy(), "{}", after.reason);
    assert_eq!(after.state_at, record.state_at);
}

/// #438: a version only listed, hidden and never fetched, has a record
/// without bytes; releasing it is accepted and the first download is served
/// and keeps its bytes.
#[test]
fn an_admin_release_of_a_hidden_unfetched_version_is_served() {
    let holder = XdgSandbox::new("gates-release-hidden-policy");
    let stack = Stack::start_with("gates-release-hidden", &policy(&holder, "delay_days = 3\n"));
    young_versions(&stack.upstream, Some(86_400));
    let proxy = stack.proxy(0);
    let _ = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    let hidden = record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1");
    assert!(hidden.sluis_sha256.is_none());

    let out = sluis(&stack.xdg, &["server", "release", "pkg:cargo/cfg-if@1.0.1"]);
    assert!(out.status.success(), "{}", text(&out));
    let proxy = stack.proxy(1);
    let r = get(proxy.port, YOUNG_CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    let record = record_of(&stack.xdg, "pkg:cargo/cfg-if@1.0.1");
    assert_eq!(record.state, State::Released);
    assert!(record.sluis_sha256.is_some());
    assert!(record.released_by_admin(), "{}", record.reason);
}

/// #430: an administrator's recall after a release still refuses the
/// download: the release does not outrank a later recall.
#[test]
fn a_recall_after_an_admin_release_refuses_the_download() {
    let holder = XdgSandbox::new("gates-release-recall-policy");
    let stack = Stack::start_with("gates-release-recall", &policy(&holder, "delay_days = 3\n"));
    young_versions(&stack.upstream, Some(86_400));
    assert_eq!(get(stack.proxy(0).port, YOUNG_CRATE).status, 403);
    let purl = "pkg:cargo/cfg-if@1.0.1";

    let out = sluis(&stack.xdg, &["server", "release", purl]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(get(stack.proxy(1).port, YOUNG_CRATE).status, 200);

    let out = sluis(&stack.xdg, &["server", "recall", purl]);
    assert!(out.status.success(), "{}", text(&out));
    let r = get(stack.proxy(2).port, YOUNG_CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert_eq!(record_of(&stack.xdg, purl).state, State::Recalled);
}

/// #430: a version an advisory blocked is served once an administrator has
/// released it, and stays released.
#[test]
fn an_admin_release_of_an_advisory_blocked_version_is_served() {
    let stack = Stack::start("gates-release-advisory");
    install_gate_advisories(&stack.xdg);
    assert_eq!(get(stack.proxy(0).port, CRATE).status, 403);

    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert!(out.status.success(), "{}", text(&out));
    let r = get(stack.proxy(1).port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(record.state, State::Released);
    assert!(!record.by_policy(), "{}", record.reason);
}

#[test]
fn a_cve_is_recorded_and_blocks_only_above_the_threshold() {
    // No threshold: ms 2.1.3's HIGH advisory is recorded, and it is served.
    let stack = Stack::start("gates-cve-none");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, TARBALL).status, 200);
    let record = record_of(&stack.xdg, TARBALL_PURL);
    assert_eq!(record.state, State::Released);
    assert_eq!(record.advisories, ["GHSA-ms00-high0-0001"]);

    let holder = XdgSandbox::new("gates-cve-policy");
    let stack = Stack::start_with(
        "gates-cve-high",
        &policy(&holder, "cve_threshold = \"high\"\n"),
    );
    let proxy = stack.proxy(0);
    let r = get(proxy.port, TARBALL);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(
        body(&r).contains("OSV advisory GHSA-ms00-high0-0001 (high)"),
        "{}",
        body(&r)
    );
}

#[test]
fn without_advisory_data_artifacts_are_held() {
    let stack = Stack::start("gates-no-data");
    ok(fs::remove_dir_all(
        stack.xdg.root.join("xdg-cache/sluis/osv"),
    ));
    let proxy = stack.proxy(0);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("is quarantined"), "{}", body(&r));
    assert!(
        body(&r).contains("its advisories can't be checked"),
        "{}",
        body(&r)
    );
    // The metadata still lists it: the hold is explained when it is asked for.
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );

    // The data arrives: it is released at the next request.
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
}

/// POST `body` to a proxy's npm audit endpoint, as npm does.
fn npm_audit(port: u16, body: &[u8], gzip: bool) -> sluis_core::http::response::Response {
    let mut headers = crate::dev::auth();
    headers.push(("Content-Type".to_string(), "application/json".to_string()));
    if gzip {
        headers.push(("Content-Encoding".to_string(), "gzip".to_string()));
    }
    ok(sluis_core::http::client::post_plain(
        "127.0.0.1",
        port,
        "/npm/-/npm/v1/security/advisories/bulk",
        &headers,
        body,
        &sluis_core::http::Limits::standard(),
    ))
}

#[test]
fn npm_audit_is_answered_without_the_public_registry() {
    let stack = Stack::start("gates-npm-audit");
    let proxy = stack.proxy(0);
    let asked = br#"{"ms":["2.1.3","2.1.4"],"left-pad":["1.3.0"]}"#;
    let r = npm_audit(proxy.port, asked, false);
    assert_eq!(r.status, 200, "{}", body(&r));
    let doc = ok(sluis_core::json::parse(&r.body));
    let Some(sluis_core::json::Value::Array(ms)) = doc.get("ms") else {
        unreachable!("no ms in {}", body(&r))
    };
    assert_eq!(ms.len(), 1, "{}", body(&r));
    let field = |name: &str| {
        ms.first()
            .and_then(|a| a.get(name))
            .and_then(sluis_core::json::Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(field("severity"), "high");
    assert_eq!(field("vulnerable_versions"), "2.1.3");
    assert!(
        field("url").ends_with("/GHSA-ms00-high0-0001"),
        "{}",
        field("url")
    );
    assert!(doc.get("left-pad").is_none(), "{}", body(&r));

    // The same body gzipped, as npm sends it.
    let gzipped = include_bytes!("../fixtures/npm-audit/bulk.json.gz");
    let r = npm_audit(proxy.port, gzipped, true);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("GHSA-ms00-high0-0001"), "{}", body(&r));

    // Nothing went to the registry.
    assert_eq!(stack.upstream.total_requests(), 0);
}

#[test]
fn npm_audit_without_advisory_data_fails_rather_than_pass() {
    let stack = Stack::start("gates-npm-audit-none");
    ok(fs::remove_dir_all(
        stack.xdg.root.join("xdg-cache/sluis/osv"),
    ));
    let proxy = stack.proxy(0);
    let r = npm_audit(proxy.port, br#"{"ms":["2.1.3"]}"#, false);
    assert_eq!(r.status, 503, "{}", body(&r));
    assert!(body(&r).contains("can't be checked"), "{}", body(&r));
}

/// `cfg_iff`, one edit from the popular `cfg-if`, with cfg-if's bytes.
fn serve_lookalike(upstream: &UpstreamServer) {
    let line = String::from_utf8_lossy(fixture(CARGO_INDEX))
        .trim()
        .replace("\"name\":\"cfg-if\"", "\"name\":\"cfg_iff\"");
    upstream.set_body(
        "/cf/g_/cfg_iff",
        "text/plain",
        format!("{line}\n").into_bytes(),
    );
    upstream.set_body(
        "/crates/cfg_iff/cfg_iff-1.0.0.crate",
        "application/octet-stream",
        fixture(CARGO_CRATE).to_vec(),
    );
}

#[test]
fn a_lookalike_name_is_held_until_the_policy_allows_it() {
    let holder = XdgSandbox::new("gates-typosquat-policy");
    let args = policy(&holder, "");
    let stack = Stack::start_with("gates-typosquat", &args);
    serve_lookalike(&stack.upstream);
    let proxy = stack.proxy(0);
    let r = get(proxy.port, "/cargo/dl/cfg_iff/1.0.0/download");
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("is quarantined"), "{}", body(&r));
    assert!(
        body(&r).contains("cfg_iff looks like the popular cfg-if (1 edit away)"),
        "{}",
        body(&r)
    );

    policy(
        &holder,
        "[[allow_name]]\nregistry = \"cargo\"\nname = \"cfg_iff\"\nreason = \"our fork\"\n",
    );
    let r = get(proxy.port, "/cargo/dl/cfg_iff/1.0.0/download");
    assert_eq!(r.status, 200, "{}", body(&r));
}
