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

/// The policy events in the `decisions` table.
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

// == checking the files before they are used (#205)

fn check(xdg: &XdgSandbox, args: &[&str]) -> std::process::Output {
    let mut all = vec!["server", "check"];
    all.extend_from_slice(args);
    sluis(xdg, &all)
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn check_passes_valid_files_and_absent_defaults() {
    let xdg = XdgSandbox::new("check-valid");
    // Nothing in the default places: the defaults apply, which is valid.
    let out = check(&xdg, &[]);
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out), stderr(&out));
    assert!(
        text(&out).contains("absent: the defaults apply"),
        "{}",
        text(&out)
    );

    let policy = xdg.root.join("policy.toml");
    ok(fs::write(
        &policy,
        "delay_days = 2\n\n[[cut]]\nregistry = \"npm\"\nreason = \"drill\"\n",
    ));
    let config = xdg.root.join("server.toml");
    ok(fs::write(&config, "metadata-ttl-secs = 5\n"));
    let out = check(
        &xdg,
        &[
            "--policy",
            &policy.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out), stderr(&out));
    assert!(text(&out).contains("ok, delay 2 days"), "{}", text(&out));
    assert!(text(&out).contains("1 cuts"), "{}", text(&out));
}

#[test]
fn check_names_the_file_and_line_of_what_is_wrong() {
    let xdg = XdgSandbox::new("check-invalid");
    let policy = xdg.root.join("policy.toml");
    ok(fs::write(
        &policy,
        "delay_days = 2\n[[exclude]]\nregistry = \"npm\"\nname = \"x\"\n",
    ));
    let config = xdg.root.join("server.toml");
    ok(fs::write(&config, "metadata-ttl-secs = 5\nbogus = 1\n"));
    let out = check(
        &xdg,
        &[
            "--policy",
            &policy.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}{}", text(&out), stderr(&out));
    let said = stderr(&out);
    assert!(
        said.contains(&format!("{}:2: missing `date`", policy.display())),
        "{said}"
    );
    assert!(
        said.contains(&format!("{}:2: unknown key bogus", config.display())),
        "{said}"
    );

    // A file that was named must exist.
    let missing = xdg.root.join("nowhere.toml");
    let out = check(&xdg, &["--config", &missing.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(check(&xdg, &["--bogus"]).status.code(), Some(2));
}

/// Advisory data missing its archive shows in the banner, before a request
/// needs it (#225). Refresh is off, so the test fetches nothing.
#[test]
fn the_banner_names_advisory_data_that_cannot_be_used() {
    let xdg = XdgSandbox::new("banner-advisories");
    ok(fs::remove_file(
        xdg.root.join("xdg-cache/sluis/osv/npm/all.zip"),
    ));
    let config = xdg.root.join("no-refresh.toml");
    ok(fs::write(
        &config,
        "metadata-ttl-secs = 0\nosv-refresh-secs = 0\n",
    ));
    let server = crate::dev::spawn_server(
        &xdg,
        &[
            "--config".to_string(),
            config.to_string_lossy().into_owned(),
        ],
    );
    let banner = ok(server.log.lock().map(|l| l.join("\n")));
    let line = banner
        .lines()
        .find(|l| l.trim_start().starts_with("advisories:"))
        .unwrap_or_default();
    assert_eq!(
        line.trim(),
        "advisories: cargo 0d, npm incomplete (no all.zip), pypi 0d, go 0d; \
         run `sluis audit update-db`",
        "{banner}"
    );
}

#[test]
fn the_server_reads_the_config_it_is_given() {
    let xdg = XdgSandbox::new("check-config-flag");
    let config = xdg.root.join("elsewhere.toml");
    ok(fs::write(&config, "metadata-ttl-secs = 0\n"));
    let server = crate::dev::spawn_server(
        &xdg,
        &[
            "--config".to_string(),
            config.to_string_lossy().into_owned(),
        ],
    );
    let banner = ok(server.log.lock().map(|l| l.join("\n")));
    let line = banner
        .lines()
        .find(|l| l.trim_start().starts_with("config:"))
        .unwrap_or_default();
    // The file it was given, which exists: not the defaults.
    assert_eq!(
        line.trim(),
        format!("config:   {}", config.display()),
        "{banner}"
    );
}

#[test]
fn check_reaches_the_blob_store_and_names_the_one_it_cannot() {
    let xdg = XdgSandbox::new("check-storage");
    let config = xdg.root.join("server.toml");
    // Nothing listens on port 1: the bucket is unreachable.
    ok(fs::write(
        &config,
        "blob-store = \"s3://sluis?endpoint=http://127.0.0.1:1&region=test\"\n",
    ));
    let out = ok(std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["server", "check", "--config", &config.to_string_lossy()])
        .envs(xdg.env())
        .env("AWS_ACCESS_KEY_ID", "AKTEST")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .output());
    assert_eq!(out.status.code(), Some(1), "{}{}", text(&out), stderr(&out));
    assert!(
        stderr(&out).contains("blob-store: cannot use s3://sluis"),
        "{}",
        stderr(&out)
    );
}
