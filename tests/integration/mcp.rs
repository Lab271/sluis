//! `sluis mcp` as a child process over stdio, on a machine that is not enrolled.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn an_unenrolled_machine_is_told_to_run_sluis_login() {
    let home = std::env::temp_dir().join(format!("sluis-mcp-home-{}", std::process::id()));
    assert!(std::fs::create_dir_all(&home).is_ok());
    let Ok(mut child) = Command::new(env!("CARGO_BIN_EXE_sluis"))
        .arg("mcp")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("c"))
        .env("XDG_STATE_HOME", home.join("s"))
        .env("XDG_CACHE_HOME", home.join("k"))
        .env("XDG_DATA_HOME", home.join("d"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        unreachable!("cannot run the sluis binary");
    };
    if let Some(mut stdin) = child.stdin.take() {
        let ok = stdin.write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"dependency_graph\"}}\n",
        );
        assert!(ok.is_ok());
    }
    let Ok(out) = child.wait_with_output() else {
        unreachable!("cannot wait for sluis mcp");
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("\"serverInfo\""), "{stdout}");
    assert!(stdout.contains("sluis login"), "{stdout}");
}

/// `sluis mcp` asks the server through the local proxy: the proxy relays
/// the review (ADR-0030), so the answer is the server's, not a 404.
#[test]
fn the_proxy_relays_the_review_the_mcp_server_asks_for() {
    use crate::dev::XdgSandbox;
    use crate::harness::{body, dev_against, get};
    use crate::upstream_server::UpstreamServer;

    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("mcp-review-relay"));
    let path = format!(
        "{}?purls={}",
        sluis_core::review::REVIEW_PATH,
        "pkg%3Anpm%2Fms%402.1.3"
    );
    let r = get(dev.port, &path);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("\"pkg:npm/ms@2.1.3\""), "{}", body(&r));
}
