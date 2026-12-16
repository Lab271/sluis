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
pub(crate) fn web_port(process: &Spawned) -> u16 {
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

fn request(port: u16, method: &str, path: &str) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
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
    let page = request(port, "GET", "/");
    assert_eq!(page.status, 200);
    assert!(text(&page).contains("Placeholder"));
    for header in [
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
    ] {
        assert!(page.header(header).is_some(), "{header}");
    }
    let json = request(port, "GET", "/stats.json");
    assert_eq!(json.status, 200);
    let body = text(&json);
    for key in [
        "packages_by_state",
        "artifacts_by_state",
        "quarantined",
        "refused_24h",
        "policy",
        "kill_switch",
    ] {
        assert!(body.contains(key), "{key} in {body}");
    }
    assert_eq!(request(port, "POST", "/").status, 405);
    assert_eq!(request(port, "GET", "/nope").status, 404);
    // The probes need no sign-in; the scraper's /metrics is not on the page's
    // listener, even with --metrics on (#451).
    assert_eq!(request(port, "GET", "/health").status, 200);
    assert_eq!(request(port, "GET", "/metrics").status, 404);
    assert!(request(port, "HEAD", "/").body.is_empty());
    // The server shows the served and query screens too (ADR-0022, amended
    // by #295): behind the proxy's login and the network, not on the page itself.
    assert_eq!(request(port, "GET", "/served").status, 200);
    assert_eq!(request(port, "GET", "/served.json").status, 200);
    assert_eq!(request(port, "GET", "/query").status, 200);
    assert!(text(&page).contains("href=\"/served\""));
    assert!(text(&page).contains("href=\"/query\""));
}

/// #301: with no sign-in the server says so on the console and on every HTML
/// screen, but not on JSON.
#[test]
fn the_server_warns_that_sign_in_is_off() {
    let server = spawn_server(&XdgSandbox::new("web-open"), &[]);
    let port = web_port(&server);
    for path in ["/", "/served", "/query"] {
        assert!(
            text(&request(port, "GET", path)).contains("Sign-in is off"),
            "{path}"
        );
    }
    assert!(!text(&request(port, "GET", "/stats.json")).contains("Sign-in is off"));
    let warned = server
        .log
        .lock()
        .map(|log| log.iter().any(|l| l.contains("web sign-in is off")))
        .unwrap_or(false);
    assert!(warned, "no startup warning");
}

/// `sluis dev` keeps its page on loopback: its token is the only gate.
#[test]
fn dev_refuses_a_non_loopback_web_address() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["dev", "--web", "0.0.0.0:0"])
        .output();
    let out = ok(out);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback only"));
}

/// #451: `sluis server --web` takes a private address, for a load balancer
/// in front of it; the security group is the boundary.
#[test]
fn the_server_web_listens_on_the_address_it_is_given() {
    let server = spawn_server(
        &XdgSandbox::new("web-private"),
        &["--web".to_string(), "0.0.0.0:0".to_string()],
    );
    let port = web_port(&server);
    assert_eq!(request(port, "GET", "/").status, 200);
}

/// #451: `--web` and `--metrics` on one port would fail at the second bind
/// with a bare "address in use"; the refusal says why.
#[test]
fn the_web_and_metrics_ports_must_differ() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args([
            "server",
            "--web",
            "127.0.0.1:7274",
            "--metrics",
            "127.0.0.1:7274",
        ])
        .output();
    let out = ok(out);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("need different ports"));
}

#[test]
fn dev_serves_the_page_without_a_token() {
    if topology() == Topology::Split {
        // Split runs a server, which this test does not start.
        return;
    }
    let xdg = XdgSandbox::new("web-dev");
    let mut command = sluis_dev(&[]);
    command.envs(xdg.env());
    let dev = spawn_dev(command);
    let port = web_port(&dev);
    // #279: the banner gives the address that works, not `/<token>/`.
    let banner = ok(dev.log.lock().map(|l| l.join("\n")));
    assert!(
        banner.contains(&format!("http://127.0.0.1:{port}/ (statistics page")),
        "{banner}"
    );
    assert!(!banner.contains("<token>"), "{banner}");
    let page = request(port, "GET", "/");
    assert_eq!(page.status, 200);
    assert!(!text(&page).contains(TEST_TOKEN));
    assert!(!text(&page).contains("Sign-in is off"));
    assert_eq!(request(port, "GET", "/stats.json").status, 200);
    assert_eq!(request(port, "POST", "/").status, 405);
}

#[test]
fn dev_serves_the_served_screen() {
    if topology() == Topology::Split {
        // Split runs a server, which this test does not start.
        return;
    }
    let xdg = XdgSandbox::new("web-dev-served");
    let mut command = sluis_dev(&[]);
    command.envs(xdg.env());
    let dev = spawn_dev(command);
    let port = web_port(&dev);
    assert!(text(&request(port, "GET", "/")).contains("href=\"/served\""));
    let page = request(port, "GET", "/served");
    assert_eq!(page.status, 200);
    assert!(page.header("content-security-policy").is_some());
    let json = request(port, "GET", "/served.json?limit=5");
    assert_eq!(json.status, 200);
    assert!(text(&json).contains("\"served\""));
    assert_eq!(request(port, "POST", "/served").status, 405);
    assert!(request(port, "HEAD", "/served").body.is_empty());
}

#[test]
fn dev_serves_the_query_screen() {
    if topology() == Topology::Split {
        // Split runs a server, which this test does not start.
        return;
    }
    let xdg = XdgSandbox::new("web-dev-query");
    let mut command = sluis_dev(&[]);
    command.envs(xdg.env());
    let dev = spawn_dev(command);
    let port = web_port(&dev);
    assert!(text(&request(port, "GET", "/")).contains("href=\"/query\""));
    let form = request(port, "GET", "/query");
    assert_eq!(form.status, 200);
    assert!(text(&form).contains("<textarea"));
    assert!(form.header("content-security-policy").is_some());
    let rows = request(
        port,
        "GET",
        "/query.json?table=decisions&sql=SELECT+%22at%22+FROM+decisions+LIMIT+1",
    );
    assert_eq!(rows.status, 200, "{}", text(&rows));
    assert!(text(&rows).contains("\"columns\""));
    let refused = request(
        port,
        "GET",
        "/query.json?table=decisions&sql=DROP+TABLE+decisions",
    );
    assert_eq!(refused.status, 400);
    assert_eq!(request(port, "POST", "/query").status, 405);
}

/// #358: `/ready` says whether the server can do its job, where `/health`
/// only says it is up. Advisory data is fresh from the fixtures, so every
/// check holds; the answer is public JSON with no cookie and no version.
#[test]
fn ready_answers_200_when_the_server_can_do_its_job() {
    let server = spawn_server(&XdgSandbox::new("web-ready"), &[]);
    let port = web_port(&server);
    let ready = request(port, "GET", "/ready");
    assert_eq!(ready.status, 200, "{}", text(&ready));
    assert_eq!(text(&ready), "{\"status\":\"ready\"}");
    assert_eq!(ready.header("content-type"), Some("application/json"));
    assert!(ready.header("set-cookie").is_none());
    assert!(ready.header("content-security-policy").is_some());
    assert!(request(port, "HEAD", "/ready").body.is_empty());
    assert_eq!(request(port, "HEAD", "/ready").status, 200);
    assert_eq!(request(port, "POST", "/ready").status, 405);
    assert_eq!(request(port, "GET", "/ready?x=1").status, 200);
    assert_eq!(request(port, "GET", "/readyz").status, 404);
    // Liveness stays as it was.
    assert_eq!(request(port, "GET", "/health").status, 200);
}

/// #358: a store that cannot be written is not ready, and the answer names
/// the check, not the path. A directory where the probe file goes fails the
/// write on every platform and for every user, root included.
#[test]
fn ready_answers_503_when_the_store_cannot_be_written() {
    let xdg = XdgSandbox::new("web-ready-store");
    ok(std::fs::create_dir_all(
        xdg.root.join("xdg-data/sluis/.ready-probe"),
    ));
    let server = spawn_server(&xdg, &[]);
    let port = web_port(&server);
    let ready = request(port, "GET", "/ready");
    assert_eq!(ready.status, 503, "{}", text(&ready));
    assert_eq!(
        text(&ready),
        "{\"status\":\"not_ready\",\"failing\":[\"store\"]}"
    );
    assert!(!text(&ready).contains(&xdg.root.to_string_lossy().into_owned()));
    assert_eq!(request(port, "HEAD", "/ready").status, 503);
    // Up is not the same as ready: liveness still says 200.
    assert_eq!(request(port, "GET", "/health").status, 200);
}

/// #358: with refresh off nothing keeps the advisory data current, so its age
/// is no measure of health and the check is off with it. (The late-data case
/// is in the unit tests: the refresh thread would fetch from the network.)
#[test]
fn ready_ignores_advisory_age_when_refresh_is_off() {
    let xdg = XdgSandbox::new("web-ready-no-refresh");
    ok(std::fs::remove_file(xdg.store().join("osv/npm/manifest")));
    let config = xdg.root.join("no-refresh.toml");
    ok(std::fs::write(
        &config,
        "metadata-ttl-secs = 0\nosv-refresh-secs = 0\n",
    ));
    let server = spawn_server(
        &xdg,
        &[
            "--config".to_string(),
            config.to_string_lossy().into_owned(),
        ],
    );
    let ready = request(web_port(&server), "GET", "/ready");
    assert_eq!(ready.status, 200, "{}", text(&ready));
}
