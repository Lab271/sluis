//! `sluis preflight` (#387): the locked closure asked about up front, with
//! nothing changed on the server.

use crate::dev::{XdgSandbox, ok};
use crate::harness::get;
use crate::mtls;
use crate::record::{CRATE, CRATE_PURL, TARBALL, sluis, text};
use crate::sbom::Tls;
use std::fs;

const LOCK: &str = "version = 3\n\n\
[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd\"\n\n\
[[package]]\nname = \"left-pad\"\nversion = \"1.3.0\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\n\
[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n";

fn preflight(stack: &Tls, client: &XdgSandbox, extra: &[&str]) -> std::process::Output {
    let server = format!("https://127.0.0.1:{}", stack.listen);
    let (ca, cert, key) = (
        mtls::mtls("ca.pem"),
        mtls::mtls("client.pem"),
        mtls::mtls("client.key"),
    );
    let mut args = vec![
        "preflight",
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

#[test]
fn a_recalled_version_in_the_lockfile_fails_and_a_new_one_is_noted() {
    let stack = Tls::start("preflight");
    let proxy = stack.proxy("preflight-proxy", "client");
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "MAL-2026-0100"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    let client = XdgSandbox::new("preflight-client");
    let project = client.root.join("project");
    ok(fs::create_dir_all(&project));
    ok(fs::write(project.join("Cargo.lock"), LOCK));
    let dir = project.to_string_lossy().to_string();

    let out = preflight(&stack, &client, &[&dir]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("FAIL cargo:cfg-if@1.0.0 recalled:"), "{said}");
    assert!(said.contains("MAL-2026-0100"), "{said}");
    assert!(said.contains("new  cargo:left-pad@1.3.0"), "{said}");
    // The path package is not sluis's to serve.
    assert!(!said.contains("mine"), "{said}");
    assert!(
        said.contains("2 packages · 0 released · 1 new · 1 withheld · BLOCKED"),
        "{said}"
    );
}

#[test]
fn a_closure_of_released_and_new_versions_passes_and_changes_nothing() {
    let stack = Tls::start("preflight-pass");
    let client = XdgSandbox::new("preflight-pass-client");
    let out = preflight(&stack, &client, &["--purl", "pkg:npm/left-pad@1.3.0"]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("new  npm:left-pad@1.3.0"), "{said}");
    // Asking did not make the server fetch or record it.
    let again = preflight(&stack, &client, &["--purl", "pkg:npm/left-pad@1.3.0"]);
    assert!(text(&again).contains("1 new"), "{}", text(&again));
}

#[test]
fn what_cant_be_asked_says_why() {
    let stack = Tls::start("preflight-bad");
    let client = XdgSandbox::new("preflight-bad-client");
    let empty = client.root.join("empty");
    ok(fs::create_dir_all(&empty));
    let dir = empty.to_string_lossy().to_string();
    // No lockfile: nothing to ask about is not a failure.
    assert_eq!(preflight(&stack, &client, &[&dir]).status.code(), Some(0));
    assert_eq!(sluis(&client, &["preflight"]).status.code(), Some(2));
    assert_eq!(
        sluis(&client, &["preflight", "--server", "http://x:1"])
            .status
            .code(),
        Some(2)
    );
}
