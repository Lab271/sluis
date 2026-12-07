//! `sluis sbom check` (E10 story 3, #215, #268), a read on the data plane: an SBOM reviewed against a sluis
//! server, per component: came through sluis, its state, the advisories then
//! and now, and how many users were served it.

use crate::dev::{Spawned, XdgSandbox, ok, spawn_proxy, spawn_server_at};
use crate::harness::get;
use crate::mtls;
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, sluis, text};
use crate::split::upstream_args;
use crate::upstream_server::UpstreamServer;
use sluis_core::json::{self, Value};
use std::fs;
use std::time::Duration;

/// A CycloneDX SBOM with these package URLs.
fn sbom(purls: &[&str]) -> String {
    let components: Vec<String> = purls
        .iter()
        .map(|p| format!("{{\"type\":\"library\",\"purl\":\"{p}\"}}"))
        .collect();
    format!(
        "{{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{}]}}",
        components.join(",")
    )
}

/// A server over mTLS, the only way `sluis sbom check` reaches one.
pub(crate) struct Tls {
    _upstream: UpstreamServer,
    pub(crate) xdg: XdgSandbox,
    pub(crate) listen: u16,
    _server: Spawned,
}

impl Tls {
    pub(crate) fn start(tag: &str) -> Tls {
        Tls::start_with_policy(tag, "")
    }

    /// The same, the server enforcing `policy` (the file's text).
    pub(crate) fn start_with_policy(tag: &str, policy: &str) -> Tls {
        let upstream = UpstreamServer::start();
        let xdg = mtls::tls_server_sandbox(tag);
        if !policy.is_empty() {
            ok(fs::write(
                xdg.root.join("xdg-config/sluis/sluis-policy.toml"),
                policy,
            ));
        }
        let (listen, control) = (mtls::free_port(), mtls::free_port());
        let server = spawn_server_at(&xdg, listen, control, &upstream_args(&upstream));
        let gate = format!("gate:     https://127.0.0.1:{listen}");
        let announced = || server.log.lock().map(|l| l.join("\n")).unwrap_or_default();
        mtls::wait_until("the gate's https line", || announced().contains(&gate));
        Tls {
            _upstream: upstream,
            xdg,
            listen,
            _server: server,
        }
    }

    /// A proxy resolving through the server as the certificate `who`.
    pub(crate) fn proxy(&self, tag: &str, who: &str) -> Spawned {
        spawn_proxy(
            &XdgSandbox::new(tag),
            self.listen,
            &mtls::over_mtls(self.listen, who),
        )
    }
}

fn check(
    stack: &Tls,
    client: &XdgSandbox,
    file: &std::path::Path,
    extra: &[&str],
) -> std::process::Output {
    let server = format!("https://127.0.0.1:{}", stack.listen);
    let file = file.to_string_lossy();
    let (ca, cert, key) = (
        mtls::mtls("ca.pem"),
        mtls::mtls("client.pem"),
        mtls::mtls("client.key"),
    );
    let mut args = vec![
        "sbom",
        "check",
        &file,
        "--server",
        &server,
        "--server-ca",
        &ca,
        "--client-cert",
        &cert,
        "--client-key",
        &key,
    ];
    args.extend_from_slice(extra);
    sluis(client, &args)
}

/// Wait until the gate's `downloads` table has `purl`.
fn wait_for_download(stack: &Tls, purl: &str) {
    for _ in 0..100 {
        let downloads = crate::record::log_events(&stack.xdg.root, "downloads");
        if downloads
            .iter()
            .any(|e| crate::record::field(e, "purl").starts_with(purl))
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unreachable!("the gate never logged {purl}");
}

#[test]
fn an_sbom_is_reviewed_against_what_the_server_knows() {
    let stack = Tls::start("sbom-review");
    // A proxy: the gate logs what it hands it, by its certificate (ADR-0023).
    let proxy = stack.proxy("sbom-review-proxy", "client");
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "MAL-2026-0100"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for_download(&stack, TARBALL_PURL);

    let client = XdgSandbox::new("sbom-review-client");
    let file = client.root.join("sbom.json");
    ok(fs::write(
        &file,
        sbom(&[
            CRATE_PURL,
            TARBALL_PURL,
            "pkg:npm/left-pad@1.3.0",
            "pkg:maven/org.example/thing@1.0",
        ]),
    ));

    let out = check(&stack, &client, &file, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("FAIL cargo:cfg-if@1.0.0 recalled:"), "{said}");
    assert!(said.contains("MAL-2026-0100"), "{said}");
    assert!(
        said.contains("FAIL npm:left-pad@1.3.0 unknown: not known to the sluis server"),
        "{said}"
    );
    assert!(
        said.contains("warn pkg:maven/org.example/thing@1.0 not-checked"),
        "{said}"
    );
    assert!(
        said.contains("4 components · 2 through sluis · FAILED"),
        "{said}"
    );

    // The JSON says the same, with the facts behind it.
    let out = check(&stack, &client, &file, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let doc = ok(json::parse(&out.stdout));
    let Some(Value::Array(components)) = doc.get("components") else {
        unreachable!("no components in {}", text(&out));
    };
    let ms = components
        .iter()
        .find(|c| c.get("purl").and_then(Value::as_str) == Some(TARBALL_PURL))
        .unwrap_or_else(|| unreachable!("no ms in {}", text(&out)));
    assert_eq!(ms.get("state").and_then(Value::as_str), Some("released"));
    assert_eq!(ms.get("through_sluis"), Some(&Value::Bool(true)));
    assert!(ms.get("first_seen").and_then(Value::as_str).is_some());
    assert_eq!(ms.get("users"), Some(&Value::Number(1.0)), "{}", text(&out));
}

#[test]
fn the_proxy_relays_the_review_to_the_server() {
    // `sluis mcp` asks here: the proxy, not the machine, holds the link.
    let stack = Tls::start("review-relay");
    let proxy = stack.proxy("review-relay-proxy", "client");
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "MAL-2026-0100"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let path = format!(
        "{}?purls={}",
        sluis_core::review::REVIEW_PATH,
        sluis_core::review::encode(CRATE_PURL)
    );
    let r = get(proxy.port, &path);
    assert_eq!(r.status, 200);
    let body = String::from_utf8_lossy(&r.body).to_string();
    assert!(
        body.contains("recalled") && body.contains("MAL-2026-0100"),
        "{body}"
    );
}

#[test]
fn an_sbom_that_came_entirely_through_sluis_passes() {
    let stack = Tls::start("sbom-pass");
    let proxy = stack.proxy("sbom-pass-proxy", "client");
    assert_eq!(get(proxy.port, CRATE).status, 200);
    let client = XdgSandbox::new("sbom-pass-client");
    let file = client.root.join("sbom.json");
    ok(fs::write(&file, sbom(&[CRATE_PURL])));
    let out = check(&stack, &client, &file, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("1 components · 1 through sluis · ok"),
        "{}",
        text(&out)
    );
}

#[test]
fn what_cant_be_reviewed_says_why() {
    let stack = Tls::start("sbom-bad");
    let client = XdgSandbox::new("sbom-bad-client");
    let file = client.root.join("sbom.json");
    ok(fs::write(&file, "{\"not\":\"an sbom\"}"));
    let out = check(&stack, &client, &file, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("not an SBOM"), "{}", text(&out));
    let missing = client.root.join("nowhere.json");
    assert_eq!(check(&stack, &client, &missing, &[]).status.code(), Some(2));
    assert_eq!(sluis(&client, &["sbom"]).status.code(), Some(2));
}

#[test]
fn the_review_is_a_get_on_the_data_plane() {
    let stack = Stack::start("sbom-get");
    let path = format!(
        "{}?purls={}",
        sluis_core::review::REVIEW_PATH,
        "pkg%3Anpm%2Fms%402.1.3"
    );
    let to_gate = [
        ("Authorization", crate::dev::TEST_TOKEN),
        (sluis_core::protocol::PROTOCOL_HEADER, "1"),
    ];
    let r = crate::listeners::raw_request(stack.server.port, "GET", &path, &to_gate, b"");
    assert_eq!(r.status, 200);
    assert!(
        String::from_utf8_lossy(&r.body).contains("\"pkg:npm/ms@2.1.3\""),
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    // Too many package URLs in one request are refused.
    let many: Vec<String> = (0..=sluis_core::review::MAX_PURLS)
        .map(|i| format!("pkg%3Anpm%2Fa%40{i}"))
        .collect();
    let path = format!(
        "{}?purls={}",
        sluis_core::review::REVIEW_PATH,
        many.join(",")
    );
    let r = crate::listeners::raw_request(stack.server.port, "GET", &path, &to_gate, b"");
    assert_eq!(r.status, 400);
    // A POST is refused on the data plane, and the control plane has no route.
    let r = crate::listeners::raw_request(
        stack.server.port,
        "POST",
        sluis_core::review::REVIEW_PATH,
        &to_gate,
        b"{}",
    );
    assert_ne!(r.status, 200);
    let r = crate::listeners::raw_request(
        crate::dev::control_port(&stack.server),
        "POST",
        "/control/v1/sbom",
        &[("Authorization", crate::dev::TEST_TOKEN)],
        b"{}",
    );
    assert_eq!(r.status, 404);
}

#[test]
fn a_large_sbom_is_asked_in_batches() {
    let stack = Tls::start("sbom-batches");
    let client = XdgSandbox::new("sbom-batches-client");
    let file = client.root.join("sbom.json");
    let purls: Vec<String> = (0..130)
        .map(|i| format!("pkg:npm/left-pad@1.0.{i}"))
        .collect();
    let refs: Vec<&str> = purls.iter().map(String::as_str).collect();
    ok(fs::write(&file, sbom(&refs)));
    let out = check(&stack, &client, &file, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("130 components · 0 through sluis"),
        "{}",
        text(&out)
    );
}

#[test]
fn it_wants_a_server_and_mtls() {
    let client = XdgSandbox::new("sbom-nohttp-client");
    let file = client.root.join("sbom.json");
    ok(fs::write(&file, sbom(&[CRATE_PURL])));
    let file = file.to_string_lossy().into_owned();
    // No server given: no default to fall back to.
    let out = sluis(&client, &["sbom", "check", &file]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    // The token never travels in the clear, not even on loopback.
    for server in ["http://127.0.0.1:7272", "http://server.example:7272"] {
        let out = sluis(&client, &["sbom", "check", &file, "--server", server]);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        assert!(text(&out).contains("must be https://"), "{}", text(&out));
    }
}

#[test]
fn a_workspace_member_is_left_out() {
    let stack = Tls::start("sbom-member");
    let client = XdgSandbox::new("sbom-member-client");
    let root = &client.root;
    ok(fs::create_dir_all(root.join("crates/mine")));
    ok(fs::write(
        root.join("crates/mine/Cargo.toml"),
        "[package]\nname = \"mine\"\nversion = \"0.1.0\"\n",
    ));
    let lock = root.join("Cargo.lock");
    ok(fs::write(
        &lock,
        "[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n",
    ));
    let file = root.join("sbom.json");
    ok(fs::write(&file, sbom(&["pkg:cargo/mine@0.1.0"])));
    let lock_arg = lock.to_string_lossy().to_string();
    // Without the lockfile the member is unknown to the server.
    let out = check(&stack, &client, &file, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let out = check(&stack, &client, &file, &["--lockfile", &lock_arg]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("0 components"), "{}", text(&out));
}

#[test]
fn an_allowed_git_source_is_allowed_by_policy() {
    let stack = Tls::start("sbom-allowed");
    let client = XdgSandbox::new("sbom-allowed-client");
    let policy = client.root.join("sluis-policy.toml");
    ok(fs::write(
        &policy,
        "[[allow_source]]\nname = \"db-core\"\nsource = \"git+https://github.com/t-rust-db/db-core\"\nreason = \"our own engine\"\n",
    ));
    let file = client.root.join("sbom.json");
    ok(fs::write(&file, sbom(&["pkg:cargo/db-core@0.3.0"])));
    let policy_arg = policy.to_string_lossy().to_string();
    let out = check(&stack, &client, &file, &["--policy", &policy_arg]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("allowed by policy: our own engine"),
        "{}",
        text(&out)
    );
    assert!(!text(&out).contains("never came through"), "{}", text(&out));
}

const COMMIT: &str = "a8ac84b537de98a94d9a07938efda09fd2db76db";

fn git_purl(owner: &str, commit: &str) -> String {
    format!("pkg:cargo/dep@0.1.0?vcs_url=git%2Bhttps://github.com/{owner}/dep%40{commit}")
}

/// #413: with no `--policy` (and no policy file in the working directory),
/// the server's policy judges git components.
#[test]
fn the_server_judges_git_owners() {
    let stack = Tls::start_with_policy(
        "sbom-git-server",
        "[[allow_git]]\nowner = \"t-rust-db\"\nreason = \"our engine\"\n\n[[deny_git]]\nowner = \"evil\"\nreason = \"no\"\n",
    );
    let client = XdgSandbox::new("sbom-git-server-client");
    let file = client.root.join("sbom.json");
    let run = |purl: String| {
        ok(fs::write(&file, sbom(&[&purl])));
        check(&stack, &client, &file, &[])
    };
    let out = run(git_purl("t-rust-db", COMMIT));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("our engine"), "{}", text(&out));
    let out = run(git_purl("t-rust-db", "main"));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let out = run(git_purl("stranger", COMMIT));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("git-unlisted"), "{}", text(&out));
    let out = run(git_purl("evil", COMMIT));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("git-denied"), "{}", text(&out));
}

/// #413: a package the server's `[[allow_source]]` names is allowed.
#[test]
fn the_server_allows_a_listed_source() {
    let stack = Tls::start_with_policy(
        "sbom-source-server",
        "[[allow_source]]\nname = \"db-core\"\nsource = \"git+https://github.com/t-rust-db/db-core\"\nreason = \"our own engine\"\n",
    );
    let client = XdgSandbox::new("sbom-source-server-client");
    let file = client.root.join("sbom.json");
    ok(fs::write(&file, sbom(&["pkg:cargo/db-core@0.3.0"])));
    let out = check(&stack, &client, &file, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("allowed by policy: our own engine"),
        "{}",
        text(&out)
    );
}

/// #416: a policy-allowed component is information, not a warning.
#[test]
fn an_allowed_component_is_info_not_a_warning() {
    let stack = Tls::start_with_policy(
        "sbom-info",
        "[[allow_source]]\nname = \"db-core\"\nsource = \"git+https://github.com/t-rust-db/db-core\"\nreason = \"our own engine\"\n",
    );
    let client = XdgSandbox::new("sbom-info-client");
    let file = client.root.join("sbom.json");
    ok(fs::write(&file, sbom(&["pkg:cargo/db-core@0.3.0"])));
    let out = check(&stack, &client, &file, &[]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(
        said.contains("info pkg:cargo/db-core@0.3.0 allowed"),
        "{said}"
    );
    assert!(!said.contains("warn "), "{said}");
    assert!(said.contains("· ok\n"), "{said}");
    // -q hides it; the JSON names the level and counts no warning.
    let out = check(&stack, &client, &file, &["-q"]);
    assert_eq!(text(&out), "", "{}", text(&out));
    let out = check(&stack, &client, &file, &["--format", "json"]);
    let doc = ok(json::parse(text(&out).as_bytes()));
    let summary = doc.get("summary");
    assert_eq!(
        summary.and_then(|s| s.get("warnings")),
        Some(&Value::Number(0.0)),
        "{}",
        text(&out)
    );
    assert!(text(&out).contains("\"level\":\"info\""), "{}", text(&out));
}

/// #416: with no `--lockfile`, the `Cargo.lock` of the working directory
/// names the workspace members to leave out.
#[test]
fn the_lockfile_of_the_working_directory_is_the_default() {
    let stack = Tls::start("sbom-default-lock");
    let client = XdgSandbox::new("sbom-default-lock-client");
    let root = &client.root;
    ok(fs::create_dir_all(root.join("crates/mine")));
    ok(fs::write(
        root.join("crates/mine/Cargo.toml"),
        "[package]\nname = \"mine\"\nversion = \"0.1.0\"\n",
    ));
    ok(fs::write(
        root.join("Cargo.lock"),
        "[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n",
    ));
    let file = root.join("sbom.json");
    ok(fs::write(&file, sbom(&["pkg:cargo/mine@0.1.0"])));
    let server = format!("https://127.0.0.1:{}", stack.listen);
    let run = |extra: &[&str]| {
        ok(std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
            .current_dir(root)
            .args(["sbom", "check", "sbom.json", "--server", &server])
            .args(["--server-ca", &mtls::mtls("ca.pem")])
            .args(["--client-cert", &mtls::mtls("client.pem")])
            .args(["--client-key", &mtls::mtls("client.key")])
            .args(extra)
            .envs(client.env())
            .output())
    };
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("0 components"), "{}", text(&out));
    // An explicit --lockfile replaces the default: this one names nothing.
    ok(fs::create_dir_all(root.join("other")));
    ok(fs::write(root.join("other/Cargo.lock"), ""));
    let out = run(&["--lockfile", "other/Cargo.lock"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
}
