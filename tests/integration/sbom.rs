//! `sluis sbom check` (E10 story 3, #215): an SBOM reviewed against a sluis
//! server, per component: came through sluis, its state, the advisories then
//! and now, and how many users were served it.

use crate::dev::{XdgSandbox, control_port, ok};
use crate::harness::get;
use crate::record::{CRATE, CRATE_PURL, Stack, TARBALL, TARBALL_PURL, sluis, text};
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

fn check(
    stack: &Stack,
    client: &XdgSandbox,
    file: &std::path::Path,
    extra: &[&str],
) -> std::process::Output {
    let control = format!("http://127.0.0.1:{}", control_port(&stack.server));
    let file = file.to_string_lossy();
    let mut args = vec!["sbom", "check", &file, "--control", &control];
    args.extend_from_slice(extra);
    sluis(client, &args)
}

/// Wait until the server has the proxy's served lines for `purl`.
fn wait_for_upload(stack: &Stack, purl: &str) {
    let received = stack
        .xdg
        .root
        .join("xdg-state/sluis/log/received/served.jsonl");
    for _ in 0..100 {
        if fs::read_to_string(&received).is_ok_and(|t| t.contains(purl)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unreachable!("the proxy never uploaded {purl}");
}

#[test]
fn an_sbom_is_reviewed_against_what_the_server_knows() {
    let stack = Stack::start("sbom-review");
    // A proxy that uploads its served log to the server's control plane soon.
    let proxy = crate::dev::spawn_proxy(
        &XdgSandbox::new("sbom-review-proxy"),
        stack.server.port,
        &[
            "--control".to_string(),
            format!("http://127.0.0.1:{}", control_port(&stack.server)),
            "--upload-interval-ms".to_string(),
            "100".to_string(),
        ],
    );
    for path in [CRATE, TARBALL] {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    let out = sluis(
        &stack.xdg,
        &["server", "recall", CRATE_PURL, "--reason", "MAL-2026-0100"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    wait_for_upload(&stack, TARBALL_PURL);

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
fn an_sbom_that_came_entirely_through_sluis_passes() {
    let stack = Stack::start("sbom-pass");
    let proxy = stack.proxy(0);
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
    let stack = Stack::start("sbom-bad");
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
