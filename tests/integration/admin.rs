//! `sluis admin` and the exclusion list (E4-S3, #90; spec 002, Req 4): the
//! security team edits the policy file, and the running server follows it
//! at the next request, both ways.

use crate::dev::{XdgSandbox, ok};
use crate::harness::{body, get};
use crate::record::{CRATE, CRATE_PURL, Stack, decisions, field, record_of, sluis, text};
use sluis_core::record::State;
use std::fs;
use std::path::Path;

fn admin(xdg: &XdgSandbox, policy: &Path, args: &[&str]) -> std::process::Output {
    let mut all = vec!["admin"];
    all.extend_from_slice(args);
    let path = policy.display().to_string();
    all.extend_from_slice(&["--policy", &path]);
    sluis(xdg, &all)
}

#[test]
fn exclude_and_unexclude_on_a_running_server() {
    let holder = XdgSandbox::new("admin-policy");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(
        &policy,
        "# the security team's policy\ndelay_days = 3\n",
    ));
    let stack = Stack::start_with(
        "admin-exclude",
        &["--policy".to_string(), policy.display().to_string()],
    );
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);

    let out = admin(
        &holder,
        &policy,
        &[
            "exclude",
            "cargo",
            "cfg-if",
            "--versions",
            "=1.0.0",
            "--reason",
            "compromised maintainer account",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let written = ok(fs::read_to_string(&policy));
    assert!(
        written.starts_with("# the security team's policy\ndelay_days = 3\n"),
        "{written}"
    );

    // A fresh proxy, so the answer comes from the server, not a cache.
    let proxy = stack.proxy(1);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(
        body(&r).contains("compromised maintainer account"),
        "{}",
        body(&r)
    );
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert!(
        !body(&index).contains("\"vers\":\"1.0.0\""),
        "{}",
        body(&index)
    );
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Blocked);

    let listed = admin(&holder, &policy, &["exclusions"]);
    assert!(
        text(&listed).contains("cargo cfg-if =1.0.0"),
        "{}",
        text(&listed)
    );

    let out = admin(
        &holder,
        &policy,
        &["unexclude", "cargo", "cfg-if", "--versions", "=1.0.0"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        ok(fs::read_to_string(&policy)),
        "# the security team's policy\ndelay_days = 3\n"
    );

    // Released again by the policy, without an administrator's release.
    let proxy = stack.proxy(2);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Released);

    let reloads: Vec<String> = decisions(&stack.xdg)
        .iter()
        .filter(|l| field(l, "event") == "policy")
        .map(|l| field(l, "outcome"))
        .collect();
    assert_eq!(reloads, ["loaded", "loaded"], "{reloads:?}");
}

#[test]
fn a_broken_edit_leaves_the_policy_in_force() {
    let holder = XdgSandbox::new("admin-broken-policy");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, ""));
    let stack = Stack::start_with(
        "admin-broken",
        &["--policy".to_string(), policy.display().to_string()],
    );
    let out = admin(
        &holder,
        &policy,
        &["exclude", "cargo", "cfg-if", "--reason", "bad"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 403);

    // A typo by hand: the server keeps the exclusion it had.
    let mut edited = ok(fs::read_to_string(&policy));
    edited.push_str("delay_dayz = 1\n");
    ok(fs::write(&policy, edited));
    let proxy = stack.proxy(1);
    assert_eq!(get(proxy.port, CRATE).status, 403);
    let refused = decisions(&stack.xdg)
        .into_iter()
        .find(|l| field(l, "event") == "policy" && field(l, "outcome").starts_with("refused"));
    let Some(refused) = refused else {
        unreachable!("no refused reload in {:?}", decisions(&stack.xdg))
    };
    assert!(
        field(&refused, "what").contains("unknown key `delay_dayz`"),
        "{refused:?}"
    );
}

#[test]
fn an_administrators_block_is_not_lifted_by_the_policy() {
    let holder = XdgSandbox::new("admin-block-policy");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, ""));
    let stack = Stack::start_with(
        "admin-block",
        &["--policy".to_string(), policy.display().to_string()],
    );
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let out = sluis(
        &stack.xdg,
        &["server", "block", CRATE_PURL, "--reason", "by hand"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    // Nothing in the policy blocks it, and it stays blocked.
    let proxy = stack.proxy(1);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 403, "{}", body(&r));
    assert!(body(&r).contains("by hand"), "{}", body(&r));
}

#[test]
fn a_block_is_permanent_and_only_an_approved_exception_lifts_it() {
    let holder = XdgSandbox::new("admin-block-exception");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, ""));
    let stack = Stack::start_with(
        "admin-exception",
        &["--policy".to_string(), policy.display().to_string()],
    );
    assert_eq!(get(stack.proxy(0).port, CRATE).status, 200);
    let out = sluis(
        &stack.xdg,
        &["server", "block", CRATE_PURL, "--reason", "by hand"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    // `release` no longer undoes a block, and names the way out.
    let out = sluis(&stack.xdg, &["server", "release", CRATE_PURL]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("permanent"), "{}", text(&out));
    assert!(
        text(&out).contains("--exception-approved-by"),
        "{}",
        text(&out)
    );
    assert_eq!(get(stack.proxy(1).port, CRATE).status, 403);
    // An exception needs a reason.
    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "release",
            CRATE_PURL,
            "--exception-approved-by",
            "ilja",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    // Only `release` takes an approver.
    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "recall",
            CRATE_PURL,
            "--exception-approved-by",
            "ilja",
            "--reason",
            "x",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    // An advisory still affecting the version refuses the exception.
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/gate/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "release",
            CRATE_PURL,
            "--exception-approved-by",
            "ilja",
            "--reason",
            "vendor fix verified",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("still affected"), "{}", text(&out));
    assert_eq!(get(stack.proxy(1).port, CRATE).status, 403);
    // Without one, the exception lifts the block, and says who.
    stack.xdg.install_advisories(
        include_bytes!("../fixtures/osv/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "release",
            CRATE_PURL,
            "--exception-approved-by",
            "ilja",
            "--reason",
            "vendor fix verified",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("exception approved by ilja: vendor fix verified"),
        "{}",
        text(&out)
    );
    assert_eq!(get(stack.proxy(2).port, CRATE).status, 200);
}

#[test]
fn exclude_needs_a_reason() {
    let holder = XdgSandbox::new("admin-reason");
    let policy = holder.root.join("sluis-policy.toml");
    let out = admin(&holder, &policy, &["exclude", "npm", "left-pad"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        text(&out).contains("--reason is required"),
        "{}",
        text(&out)
    );
    assert!(!policy.exists());
}

#[test]
fn allowances_are_added_listed_and_removed() {
    let holder = XdgSandbox::new("admin-allow");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, "# kept\ndelay_days = 3\n"));

    let out = admin(
        &holder,
        &policy,
        &["allow-name", "npm", "crossenv", "--reason", "ours"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let source = "git+https://example.com/tool#abc";
    let out = admin(
        &holder,
        &policy,
        &["allow-source", "tool", source, "--reason", "pinned"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    let names = admin(&holder, &policy, &["allowed-names"]);
    assert!(
        text(&names).contains("npm crossenv: ours"),
        "{}",
        text(&names)
    );
    let sources = admin(&holder, &policy, &["allowed-sources"]);
    assert!(text(&sources).contains("tool from"), "{}", text(&sources));

    // Twice is refused, and a missing reason writes nothing.
    let again = admin(
        &holder,
        &policy,
        &["allow-name", "npm", "crossenv", "--reason", "ours"],
    );
    assert_eq!(again.status.code(), Some(1), "{}", text(&again));
    let bare = admin(&holder, &policy, &["allow-source", "tool", "path"]);
    assert_eq!(bare.status.code(), Some(2), "{}", text(&bare));

    for args in [
        ["unallow-name", "npm", "crossenv"],
        ["unallow-source", "tool", source],
    ] {
        let out = admin(&holder, &policy, &args);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    }
    assert_eq!(ok(fs::read_to_string(&policy)), "# kept\ndelay_days = 3\n");
}

#[test]
fn git_owners_are_allowed_denied_listed_and_removed() {
    let holder = XdgSandbox::new("admin-git");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, "# kept\ndelay_days = 3\n"));

    let steps: [&[&str]; 2] = [
        &["allow-git", "Lab271", "--reason", "ours"],
        &["deny-git", "evil", "--repo", "tool", "--reason", "bad"],
    ];
    for args in steps {
        let out = admin(&holder, &policy, args);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    }
    let allowed = admin(&holder, &policy, &["allowed-git"]);
    assert!(text(&allowed).contains("lab271"), "{}", text(&allowed));
    let denied = admin(&holder, &policy, &["denied-git"]);
    assert!(text(&denied).contains("evil"), "{}", text(&denied));

    // Twice is refused, and a missing reason writes nothing.
    let again = admin(&holder, &policy, &["allow-git", "lab271", "--reason", "x"]);
    assert_eq!(again.status.code(), Some(1), "{}", text(&again));
    let bare = admin(&holder, &policy, &["allow-git", "other"]);
    assert_eq!(bare.status.code(), Some(2), "{}", text(&bare));

    for args in [
        &["unallow-git", "lab271"][..],
        &["undeny-git", "evil", "--repo", "tool"][..],
    ] {
        let out = admin(&holder, &policy, args);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    }
    assert_eq!(ok(fs::read_to_string(&policy)), "# kept\ndelay_days = 3\n");
}
