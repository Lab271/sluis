//! Rescans and recall (E4-S7, #94; spec 002, Req 2): when the advisory data
//! changes, a released artifact a new advisory affects is recalled, however
//! long ago it was released; when the advisory goes, the rescan's own recall
//! is lifted, an administrator's is not.

use crate::dev::XdgSandbox;
use crate::harness::{body, get};
use crate::record::{CRATE, CRATE_PURL, Stack, record_of, sluis, text};
use sluis_core::record::State;

fn with_malware(xdg: &XdgSandbox) {
    xdg.install_advisories(
        include_bytes!("../fixtures/osv/gate/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
}

fn without_malware(xdg: &XdgSandbox) {
    xdg.install_advisories(
        include_bytes!("../fixtures/osv/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
}

fn rescan(stack: &Stack) -> String {
    let out = sluis(&stack.xdg, &["server", "rescan"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    text(&out)
}

#[test]
fn advisory_recalls_cached() {
    let stack = Stack::start("recall-advisory");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Released);

    // A malware advisory for cfg-if 1.0.0 appears, and the rescan runs.
    with_malware(&stack.xdg);
    let out = rescan(&stack);
    assert!(
        out.contains(&format!("event=recalled purl={CRATE_PURL}")),
        "{out}"
    );
    assert!(out.contains("1 recalled"), "{out}");

    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(record.state, State::Recalled);
    assert!(record.by_policy(), "{}", record.reason);
    assert!(record.reason.contains("MAL-2026-0100"), "{}", record.reason);
    assert_eq!(record.advisories, ["MAL-2026-0100"]);

    // The server refuses it, and no longer lists it.
    let proxy = stack.proxy(1);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("is recalled"), "{}", body(&r));
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        !body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );

    // The advisory is withdrawn: the next rescan releases it again.
    without_malware(&stack.xdg);
    let out = rescan(&stack);
    assert!(
        out.contains(&format!("event=released-again purl={CRATE_PURL}")),
        "{out}"
    );
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Released);
    let proxy = stack.proxy(2);
    assert_eq!(get(proxy.port, CRATE).status, 200);
}

#[test]
fn an_administrators_recall_is_not_lifted_by_a_rescan() {
    let stack = Stack::start("recall-admin");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "by hand"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let out = rescan(&stack);
    assert!(out.contains("recalled=0 released-again=0"), "{out}");
    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(record.state, State::Recalled);
    assert_eq!(record.reason, "by hand");
}

#[test]
fn a_rescan_without_advisory_data_changes_nothing_and_says_so() {
    let stack = Stack::start("recall-no-data");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    crate::dev::ok(std::fs::remove_dir_all(
        stack.xdg.root.join("xdg-cache/sluis/osv"),
    ));
    let out = sluis(&stack.xdg, &["server", "rescan"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("event=rescan-unchecked"),
        "{}",
        text(&out)
    );
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Released);
}
