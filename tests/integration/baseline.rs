//! The security baseline in the gate (E4-S1, #88; spec 002, Req 3): loaded
//! from the policy file, the same for every downstream, and applied both to
//! artifacts and to the versions metadata lists.

use crate::dev::{XdgSandbox, ok};
use crate::harness::{body, dev_with, get};
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, record_of, sluis, text};
use crate::upstream_server::UpstreamServer;
use sluis_core::record::State;
use std::fs;
use std::path::PathBuf;

const EXCLUDING: &str = r#"
[[exclude]]
registry = "cargo"
name = "cfg-if"
versions = "=1.0.0"
reason = "test exclusion"
date = 2026-09-30

[[exclude]]
registry = "npm"
name = "ms"
reason = "every version, test exclusion"
date = 2026-09-30
"#;

/// A policy file in its own directory, outside every sandbox.
fn policy_file(xdg: &XdgSandbox, text: &str) -> PathBuf {
    let path = xdg.root.join("sluis-policy.toml");
    ok(fs::write(&path, text));
    path
}

#[test]
fn baseline_for_everyone() {
    let holder = XdgSandbox::new("baseline-policy");
    let policy = policy_file(&holder, EXCLUDING);
    let stack = Stack::start_with(
        "baseline-everyone",
        &["--policy".to_string(), policy.display().to_string()],
    );
    let (a, b) = (stack.proxy(0), stack.proxy(1));

    for proxy in [&a, &b] {
        for (path, what) in [(CRATE, "cfg-if 1.0.0"), (TARBALL, "ms")] {
            let r = get(proxy.port, path);
            assert_eq!(r.status, 403, "{path}: {}", body(&r));
            let text = body(&r);
            assert!(text.contains(what), "{text}");
            assert!(text.contains("is blocked"), "{text}");
            assert!(
                text.contains("on the exclusion list since 2026-09-30"),
                "{text}"
            );
        }
        // Neither is listed in the metadata either.
        let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
        assert_eq!(index.status, 200);
        assert!(
            !body(&index).contains("\"vers\":\"1.0.0\""),
            "{}",
            body(&index)
        );
        let packument = get(proxy.port, "/npm/ms");
        assert_eq!(packument.status, 200);
        assert!(
            !body(&packument).contains("\"2.1.3\""),
            "{}",
            body(&packument)
        );
    }

    for purl in [CRATE_PURL, TARBALL_PURL] {
        let record = record_of(&stack.xdg, purl);
        assert_eq!(record.state, State::Blocked, "{purl}");
        assert!(
            record.reason.starts_with("policy: on the exclusion list"),
            "{}",
            record.reason
        );
    }
}

#[test]
fn without_a_policy_file_nothing_old_is_refused() {
    let stack = Stack::start("baseline-default");
    let proxy = stack.proxy(0);
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
}

#[test]
fn sluis_dev_enforces_the_baseline_too() {
    let upstream = UpstreamServer::start();
    let xdg = XdgSandbox::new("baseline-dev");
    let policy = policy_file(&xdg, EXCLUDING);
    let dev = dev_with(&upstream, xdg, &["--policy", &policy.display().to_string()]);
    let r = get(dev.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("on the exclusion list"), "{}", body(&r));
}

#[test]
fn a_policy_that_does_not_parse_stops_the_server() {
    let xdg = XdgSandbox::new("baseline-bad");
    let policy = policy_file(&xdg, "delay_days = \"soon\"\n");
    let out = sluis(
        &xdg,
        &[
            "server",
            "--listen",
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:0",
            "--web",
            "127.0.0.1:0",
            "--policy",
            &policy.display().to_string(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("sluis-policy.toml:1:"),
        "{}",
        text(&out)
    );
    assert!(text(&out).contains("delay_days"), "{}", text(&out));
}
