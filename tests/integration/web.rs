//! The statistics page (#240): `sluis server --web` and `sluis dev --web`
//! answer `GET /` and `GET /stats.json` with aggregate numbers, read-only.

use crate::dev::{
    Spawned, TEST_TOKEN, Topology, XdgSandbox, announced_port, ok, sluis_dev, spawn_dev,
    spawn_server, topology,
};
use sluis_core::http::Limits;
use sluis_core::http::response::{Response, read_response};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// The port of the `web:` line the process printed.
fn web_port(process: &Spawned) -> u16 {
    let started = Instant::now();
    loop {
        let found = process
            .log
            .lock()
            .map(|log| log.iter().find_map(|l| announced_port(l, "web:")))
            .unwrap_or(None);
        if let Some(port) = found {
            return port;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no web: line");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn request(port: u16, method: &str, path: &str, auth: Option<&str>) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let auth = auth.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    ok(stream.write_all(
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Connection: close\r\n\r\n")
            .as_bytes(),
    ));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        method == "HEAD",
    ))
}

fn text(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[test]
fn the_server_serves_its_numbers_read_only() {
    let server = spawn_server(&XdgSandbox::new("web-server"), &[]);
    let port = web_port(&server);
    let page = request(port, "GET", "/", None);
    assert_eq!(page.status, 200);
    assert!(text(&page).contains("Placeholder"));
    for header in [
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
    ] {
        assert!(page.header(header).is_some(), "{header}");
    }
    let json = request(port, "GET", "/stats.json", None);
    assert_eq!(json.status, 200);
    let body = text(&json);
    for key in [
        "artifacts_by_state",
        "quarantined",
        "refused_24h",
        "policy",
        "kill_switch",
    ] {
        assert!(body.contains(key), "{key} in {body}");
    }
    assert_eq!(request(port, "POST", "/", None).status, 405);
    assert_eq!(request(port, "GET", "/nope", None).status, 404);
    assert!(request(port, "HEAD", "/", None).body.is_empty());
}

#[test]
fn a_non_loopback_web_address_is_refused() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["server", "--web", "0.0.0.0:0"])
        .output();
    let out = ok(out);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback only"));
}

#[test]
fn dev_serves_the_page_only_with_the_token() {
    if topology() == Topology::Split {
        // Split runs a server, which has no token on its page.
        return;
    }
    let xdg = XdgSandbox::new("web-dev");
    let mut command = sluis_dev(&[]);
    command.envs(xdg.env());
    let dev = spawn_dev(command);
    let port = web_port(&dev);
    assert_eq!(request(port, "GET", "/", None).status, 401);
    assert_eq!(
        request(port, "GET", "/stats.json", Some("wrong")).status,
        401
    );
    let by_header = request(port, "GET", "/stats.json", Some(TEST_TOKEN));
    assert_eq!(by_header.status, 200);
    let by_path = request(port, "GET", &format!("/{TEST_TOKEN}/"), None);
    assert_eq!(by_path.status, 200);
    assert!(!text(&by_path).contains(TEST_TOKEN));
}
