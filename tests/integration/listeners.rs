//! The two listeners (E3-S3, #50; E7-S1, #137; ADR-0008): the data plane is
//! read-only, and the control plane takes machine calls only, with limits and
//! threads of its own so a flood on one doesn't starve the other. The data
//! plane is checked on both sides: the server's proxy port (the gate, which
//! E8 puts on the network) and layer 3 on the developer's machine.

use crate::dev::{TEST_TOKEN, XdgSandbox, control_port, ok, spawn_proxy, spawn_server};
use crate::harness::{body, get};
use crate::split::upstream_args;
use crate::upstream_server::{NPM_PACKUMENT, UpstreamServer};
use sluis_core::control::{AUDIT_LOG_PATH, IDEMPOTENCY_HEADER, original_line};
use sluis_core::http::Limits;
use sluis_core::http::response::{Response, read_response};
use sluis_core::http::server::{serve, text};
use sluis_core::protocol::PROTOCOL_HEADER;
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// A request written by hand, so a test controls the method and every header.
pub(crate) fn raw_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    request_body: &[u8],
) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", request_body.len()));
    ok(stream.write_all(head.as_bytes()));
    ok(stream.write_all(request_body));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        method == "HEAD",
    ))
}

const AUTH: (&str, &str) = ("Authorization", TEST_TOKEN);

/// What a layer 3 sends the server's proxy port: the token and the protocol.
const TO_SERVER: [(&str, &str); 2] = [AUTH, (PROTOCOL_HEADER, "1")];

#[test]
fn data_plane_refuses_writes() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(
        &XdgSandbox::new("listeners-server"),
        &upstream_args(&upstream),
    );
    let proxy_xdg = XdgSandbox::new("listeners-proxy");
    let proxy = spawn_proxy(&proxy_xdg, server.port, &[]);

    for (port, headers) in [(server.port, &TO_SERVER[..]), (proxy.port, &[AUTH][..])] {
        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            for path in [
                "/npm/ms",
                "/npm/ms/-/ms-2.1.3.tgz",
                "/cargo/index/cf/g-/cfg-if",
            ] {
                let r = raw_request(port, method, path, headers, b"{}");
                assert_eq!(r.status, 405, "{method} {path} on :{port}");
                assert!(body(&r).contains("only answers GET and HEAD"));
            }
        }
    }
    assert_eq!(
        upstream.total_requests(),
        0,
        "a refused write reaches no registry"
    );
    assert!(
        !proxy_xdg
            .store()
            .join("sha256")
            .read_dir()
            .is_ok_and(|mut d| d.next().is_some()),
        "and stores nothing"
    );

    // HEAD is a read: the head of the GET answer, without its body.
    let head = raw_request(proxy.port, "HEAD", "/npm/ms", &[AUTH], b"");
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    let full = get(proxy.port, "/npm/ms");
    assert_eq!(
        head.header("content-length"),
        Some(full.body.len().to_string().as_str())
    );

    // The same on the server's proxy port.
    let head = raw_request(server.port, "HEAD", "/npm/ms", &TO_SERVER, b"");
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    let full = raw_request(server.port, "GET", "/npm/ms", &TO_SERVER, b"");
    assert_eq!(
        head.header("content-length"),
        Some(full.body.len().to_string().as_str())
    );
}

#[test]
fn data_plane_sets_no_cookies_and_serves_no_html() {
    // A registry that misbehaves: a cookie, and an HTML body.
    let listener = ok(std::net::TcpListener::bind("127.0.0.1:0"));
    let registry = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), |_| {
            let mut r = text(200, "OK", "<html><script>alert(1)</script></html>");
            r.headers = vec![
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("Set-Cookie".to_string(), "session=abc; Path=/".to_string()),
            ];
            r
        })
    });
    let server = spawn_server(
        &XdgSandbox::new("listeners-html-server"),
        &[
            "--upstream".to_string(),
            format!("npm=http://127.0.0.1:{registry}"),
        ],
    );
    let proxy = spawn_proxy(&XdgSandbox::new("listeners-html-proxy"), server.port, &[]);
    for r in [
        raw_request(server.port, "GET", "/npm/ms", &TO_SERVER, b""),
        get(proxy.port, "/npm/ms"),
    ] {
        assert_eq!(r.status, 200);
        assert_eq!(r.header("set-cookie"), None);
        assert!(
            r.header("content-type")
                .is_some_and(|c| c.starts_with("text/plain")),
            "{:?}",
            r.header("content-type")
        );
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    }
}

/// [`upload`] that gives up quietly if the connection is reset.
fn try_upload(port: u16, key: Option<&str>, lines: &str) -> Option<Response> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let head = format!(
        "POST {AUDIT_LOG_PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {TEST_TOKEN}\r\n{PROTOCOL_HEADER}: 1\r\n{IDEMPOTENCY_HEADER}: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{lines}",
        key.unwrap_or("none"),
        lines.len()
    );
    stream.write_all(head.as_bytes()).ok()?;
    read_response(&mut BufReader::new(stream), &Limits::standard(), false).ok()
}

fn upload(port: u16, key: Option<&str>, lines: &str) -> Response {
    let mut headers = vec![AUTH, (PROTOCOL_HEADER, "1")];
    if let Some(key) = key {
        headers.push((IDEMPOTENCY_HEADER, key));
    }
    raw_request(port, "POST", AUDIT_LOG_PATH, &headers, lines.as_bytes())
}

#[test]
fn flood_does_not_starve() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(
        &XdgSandbox::new("listeners-flood-s"),
        &upstream_args(&upstream),
    );
    let proxy = spawn_proxy(&XdgSandbox::new("listeners-flood-p"), server.port, &[]);
    let control = control_port(&server);

    let started = Instant::now();
    assert_eq!(get(proxy.port, "/npm/ms").status, 200);
    let normal = started.elapsed();

    // Saturate the management port: connections that start a request and
    // never finish it, far more than it serves at once.
    let mut flood = Vec::new();
    for _ in 0..64 {
        let mut stream = ok(TcpStream::connect(("127.0.0.1", control)));
        ok(stream.write_all(b"POST /control/v1/audit-log HTTP/1.1\r\nHost: 127.0.0.1\r\n"));
        flood.push(stream);
    }
    // The control plane is full: it turns further callers away quickly (with
    // a 503, or a reset if the caller was still writing)...
    let refused = try_upload(control, Some("k1"), "{\"schema\":1}\n");
    assert!(
        refused.as_ref().is_none_or(|r| r.status == 503),
        "{refused:?}"
    );

    // ...and the proxy fetch costs about what it did.
    let started = Instant::now();
    assert_eq!(get(proxy.port, "/npm/ms/-/ms-2.1.3.tgz").status, 200);
    assert_eq!(
        get(proxy.port, "/cargo/dl/cfg-if/1.0.0/download").status,
        200
    );
    let flooded = started.elapsed();
    assert!(
        flooded < normal.saturating_mul(10).max(Duration::from_secs(1)),
        "normal {normal:?}, with the management port saturated {flooded:?}"
    );
    drop(flood);
}

#[test]
fn data_plane_flood_does_not_starve_control() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(
        &XdgSandbox::new("listeners-dflood"),
        &upstream_args(&upstream),
    );
    let control = control_port(&server);

    // Saturate the server's proxy port: more half-written requests than it
    // serves at once.
    let mut flood = Vec::new();
    for _ in 0..Limits::standard().max_connections.saturating_add(16) {
        let mut stream = ok(TcpStream::connect(("127.0.0.1", server.port)));
        ok(stream.write_all(b"GET /npm/ms HTTP/1.1\r\nHost: 127.0.0.1\r\n"));
        flood.push(stream);
    }
    // The proxy port is full: a 503, or a reset if the caller was still
    // writing.
    let refused = TcpStream::connect(("127.0.0.1", server.port))
        .ok()
        .and_then(|mut stream| {
            stream
                .write_all(b"GET /npm/ms HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .ok()?;
            read_response(&mut BufReader::new(stream), &Limits::standard(), false).ok()
        });
    assert!(
        refused.as_ref().is_none_or(|r| r.status == 503),
        "{refused:?}"
    );

    // The management port still takes a machine call, quickly.
    let started = Instant::now();
    let r = upload(control, Some("during-flood"), "{\"schema\":1}\n");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    drop(flood);
}

#[test]
fn control_plane_takes_machine_calls_only() {
    let upstream = UpstreamServer::start();
    let xdg = XdgSandbox::new("listeners-control");
    let server = spawn_server(&xdg, &upstream_args(&upstream));
    let control = control_port(&server);
    let received = xdg.root.join("xdg-state/sluis/log/received/served.jsonl");
    let stored = |path: &std::path::Path| -> String {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        text.lines()
            .map(|l| format!("{}\n", original_line(l)))
            .collect()
    };

    // A batch is stored.
    let batch = "{\"schema\":1,\"what\":\"a\"}\n{\"schema\":1,\"what\":\"b\"}\n";
    let r = upload(control, Some("batch-1"), batch);
    assert_eq!(
        (r.status, body(&r)),
        (200, "{\"accepted\":2,\"duplicate\":false}\n".to_string())
    );
    assert_eq!(stored(&received), batch);

    // The same key again is stored once.
    let again = upload(control, Some("batch-1"), batch);
    assert_eq!(body(&again), "{\"accepted\":0,\"duplicate\":true}\n");
    assert_eq!(stored(&received), batch);

    // What the plane refuses.
    assert_eq!(
        upload(control, None, batch).status,
        400,
        "no idempotency key"
    );
    assert_eq!(
        upload(control, Some("bad key!"), batch).status,
        400,
        "a key with odd characters"
    );
    assert_eq!(upload(control, Some("k2"), "not json\n").status, 400);
    assert_eq!(
        upload(control, Some("k3"), "{\"no\":\"schema\"}\n").status,
        400
    );
    assert_eq!(upload(control, Some("k4"), "").status, 400);
    let big = format!(
        "{{\"schema\":1,\"pad\":\"{}\"}}\n",
        "x".repeat(2 * 1024 * 1024)
    );
    assert_eq!(
        upload(control, Some("k5"), &big).status,
        413,
        "over the request-size limit"
    );
    assert_eq!(
        raw_request(control, "GET", AUDIT_LOG_PATH, &[AUTH], b"").status,
        405
    );
    assert_eq!(
        raw_request(control, "POST", "/control/v1/other", &[AUTH], b"").status,
        404
    );
    assert_eq!(
        raw_request(
            control,
            "POST",
            AUDIT_LOG_PATH,
            &[(IDEMPOTENCY_HEADER, "k6"), (PROTOCOL_HEADER, "1")],
            batch.as_bytes()
        )
        .status,
        401,
        "no token"
    );
    assert_eq!(
        raw_request(
            control,
            "POST",
            AUDIT_LOG_PATH,
            &[AUTH, (IDEMPOTENCY_HEADER, "k7")],
            batch.as_bytes()
        )
        .status,
        400,
        "no protocol version"
    );
    assert_eq!(stored(&received), batch, "none of that was stored");

    // The keys survive a restart of the server.
    drop(server);
    let restarted = spawn_server(&xdg, &upstream_args(&upstream));
    let after = upload(control_port(&restarted), Some("batch-1"), batch);
    assert_eq!(body(&after), "{\"accepted\":0,\"duplicate\":true}\n");
    assert_eq!(stored(&received), batch);
}

#[test]
fn control_plane_serves_no_html_and_no_cookies() {
    let upstream = UpstreamServer::start();
    let server = spawn_server(
        &XdgSandbox::new("listeners-nohtml"),
        &upstream_args(&upstream),
    );
    let control = control_port(&server);
    for (method, path) in [("GET", "/"), ("GET", "/login"), ("POST", AUDIT_LOG_PATH)] {
        let r = raw_request(control, method, path, &[AUTH], b"");
        assert_eq!(r.header("set-cookie"), None, "{method} {path}");
        assert!(
            !r.header("content-type").unwrap_or("").contains("html"),
            "{method} {path}"
        );
    }
    let _ = NPM_PACKUMENT;
}
