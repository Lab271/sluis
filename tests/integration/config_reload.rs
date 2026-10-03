//! Configuration files as the source of truth (E7-S2, #138; ADR-0008, access
//! level 0; spec 002, Req 15): an operator edits the policy file on the
//! server and runs `sluis server reload`. The server reads it again at once,
//! through the control plane, logs the change with a diff, and the next
//! snapshot carries it. A broken file is refused with its line, and the
//! policy in force stays.

use crate::dev::{XdgSandbox, control_port, ok};
use crate::harness::{body, get};
use crate::record::{Stack, decisions, field, gate_get, sluis, text};
use sluis_core::json::Value;
use sluis_core::snapshot::SNAPSHOT_PATH;
use std::fs;
use std::path::PathBuf;

const CUT_NPM: &str = "[[cut]]\nregistry = \"npm\"\nreason = \"exit drill\"\n";

/// A stack whose server enforces the policy file it returns, with `text` in
/// it to begin with.
fn stack_with_policy(tag: &str, text: &str) -> (Stack, XdgSandbox, PathBuf) {
    let holder = XdgSandbox::new(&format!("{tag}-policy"));
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, text));
    let stack = Stack::start_with(tag, &["--policy".to_string(), policy.display().to_string()]);
    (stack, holder, policy)
}

fn reload(stack: &Stack) -> std::process::Output {
    let control = format!("127.0.0.1:{}", control_port(&stack.server));
    sluis(&stack.xdg, &["server", "reload", "--control", &control])
}

/// The policy lines in `decisions.jsonl`.
fn policy_events(stack: &Stack) -> Vec<Value> {
    decisions(&stack.xdg)
        .into_iter()
        .filter(|l| field(l, "event") == "policy")
        .collect()
}

/// The snapshot's sequence, from its ETag (`"sluis-snapshot-N"`).
fn snapshot_etag(stack: &Stack) -> String {
    let r = gate_get(stack.server.port, SNAPSHOT_PATH);
    assert_eq!(r.status, 200, "{}", body(&r));
    r.header("etag").unwrap_or("").to_string()
}

#[test]
fn kill_switch_by_file() {
    let (stack, _holder, policy) = stack_with_policy("reload-cut", "# the baseline\n");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, "/npm/ms").status, 200);
    let before = snapshot_etag(&stack);
    assert!(before.contains("sluis-snapshot-1"), "{before}");
    // A running proxy polls for snapshots, and the gate notices a changed
    // file at any request: stopped, so the reload is what reads it.
    drop(proxy);

    // The operator cuts npm in the file and reloads.
    ok(fs::write(&policy, format!("# the baseline\n{CUT_NPM}")));
    let out = reload(&stack);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("+registry = \"npm\""),
        "the diff is printed: {}",
        text(&out)
    );

    // Logged with its diff by the reload itself, before any request came.
    let events = policy_events(&stack);
    let [event] = events.as_slice() else {
        unreachable!("one policy event, not {events:?}")
    };
    assert_eq!(field(event, "outcome"), "loaded");
    assert_eq!(
        field(event, "diff"),
        "+[[cut]]\n+registry = \"npm\"\n+reason = \"exit drill\"\n"
    );

    // The upstream is cut: what was kept still resolves, nothing new is
    // fetched.
    let asked = stack.upstream.total_requests();
    let proxy = stack.proxy(1);
    assert_eq!(get(proxy.port, "/npm/ms").status, 200);
    let r = get(proxy.port, "/npm/left-pad");
    assert_eq!(r.status, 502, "{}", body(&r));
    assert!(body(&r).contains("cut off by the kill switch (exit drill)"));
    assert_eq!(stack.upstream.total_requests(), asked);

    // Downstreams see it in the next snapshot.
    let after = snapshot_etag(&stack);
    assert!(after.contains("sluis-snapshot-2"), "{after}");

    // Reloading a file that didn't change changes nothing.
    let again = reload(&stack);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again));
    assert!(text(&again).contains("unchanged"), "{}", text(&again));
    assert_eq!(snapshot_etag(&stack), after);
}

#[test]
fn a_broken_file_is_refused_with_its_line() {
    let (stack, _holder, policy) = stack_with_policy("reload-broken", CUT_NPM);
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, "/npm/left-pad").status, 502);
    drop(proxy);

    // A typo on line 3: the reload fails naming it...
    ok(fs::write(
        &policy,
        "[[cut]]\nregistry = \"npm\"\nreasn = \"exit drill\"\n",
    ));
    let out = reload(&stack);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("sluis-policy.toml:3:"),
        "{}",
        text(&out)
    );
    assert!(text(&out).contains("the policy in force stays"));
    let events = policy_events(&stack);
    let [event] = events.as_slice() else {
        unreachable!("one policy event, not {events:?}")
    };
    assert!(field(event, "outcome").starts_with("refused"));

    // ...and the previous configuration keeps serving: npm stays cut.
    let proxy = stack.proxy(1);
    let r = get(proxy.port, "/npm/left-pad");
    assert_eq!(r.status, 502, "{}", body(&r));
    assert!(body(&r).contains("kill switch"));
}

#[test]
fn reload_without_a_server_says_so() {
    let xdg = XdgSandbox::new("reload-nobody");
    // A port nothing listens on.
    let port = ok(std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr())).port();
    let out = sluis(
        &xdg,
        &[
            "server",
            "reload",
            "--control",
            &format!("127.0.0.1:{port}"),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("is sluis server running?"),
        "{}",
        text(&out)
    );
}
