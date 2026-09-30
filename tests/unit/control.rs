//! The control plane's audit-log endpoint (E3-S3), the request-body reader
//! and the data plane's last step, without sockets.

use crate::tmp::TempDir;
use sluis_core::control::{AUDIT_LOG_PATH, ControlPlane, IDEMPOTENCY_HEADER, original_line};
use sluis_core::http::Limits;
use sluis_core::http::request::{BodyError, RequestHead, read_request_body};
use sluis_core::http::response::Response;
use sluis_core::http::server::Request;
use sluis_core::protocol::{PROTOCOL_HEADER, harden_data_plane, require_read};
use std::io::Cursor;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn head(method: &str, path: &str, headers: &[(&str, &str)]) -> RequestHead {
    RequestHead {
        method: method.to_string(),
        path: path.to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

fn upload(plane: &ControlPlane, key: &str, body: &str) -> Response {
    plane.handle(Request {
        head: head(
            "POST",
            AUDIT_LOG_PATH,
            &[(IDEMPOTENCY_HEADER, key), (PROTOCOL_HEADER, "1")],
        ),
        body: body.as_bytes().to_vec(),
    })
}

/// What the plane stored, as the downstream wrote it.
fn stored(plane: &ControlPlane) -> String {
    let text = std::fs::read_to_string(plane.received_path()).unwrap_or_default();
    text.lines()
        .map(|l| format!("{}\n", original_line(l)))
        .collect()
}

fn body_text(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

#[test]
fn a_batch_is_appended_once_per_key() {
    let dir = TempDir::new("control");
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    let batch = "{\"schema\":1,\"a\":1}\n{\"schema\":1,\"a\":2}\n";
    assert_eq!(
        body_text(&upload(&plane, "k1", batch)),
        "{\"accepted\":2,\"duplicate\":false}\n"
    );
    assert_eq!(
        body_text(&upload(&plane, "k1", batch)),
        "{\"accepted\":0,\"duplicate\":true}\n"
    );
    let second = "{\"schema\":1,\"a\":3}\n";
    assert_eq!(upload(&plane, "k2", second).status, 200);
    assert_eq!(stored(&plane), format!("{batch}{second}"));
}

#[test]
fn keys_are_remembered_across_a_restart() {
    let dir = TempDir::new("control-restart");
    let batch = "{\"schema\":1}\n";
    {
        let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
        assert_eq!(upload(&plane, "once", batch).status, 200);
    }
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    assert!(body_text(&upload(&plane, "once", batch)).contains("\"duplicate\":true"));
    assert_eq!(stored(&plane), batch);
}

#[test]
fn bad_batches_are_refused_and_stored_nowhere() {
    let dir = TempDir::new("control-bad");
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    for (key, batch) in [
        ("a", ""),
        ("b", "\n\n"),
        ("c", "not json\n"),
        ("d", "[1]\n"),
        ("e", "{\"no\":1}\n"),
        ("f", "{\"schema\":\"1\"}\n"),
        ("g", "{\"schema\":1}\nnot json\n"),
        ("h", "{\"schema\":1,\"upload\":{\"batch\":\"forged\"}}\n"),
    ] {
        assert_eq!(upload(&plane, key, batch).status, 400, "{batch:?}");
    }
    assert!(!plane.received_path().exists());
    // A refused batch doesn't burn its key.
    assert_eq!(upload(&plane, "g", "{\"schema\":1}\n").status, 200);
}

#[test]
fn only_the_audit_log_endpoint_exists() {
    let dir = TempDir::new("control-routes");
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    let call = |method: &str, path: &str| {
        plane
            .handle(Request {
                head: head(method, path, &[]),
                body: Vec::new(),
            })
            .status
    };
    assert_eq!(call("GET", AUDIT_LOG_PATH), 405);
    assert_eq!(call("PUT", AUDIT_LOG_PATH), 405);
    assert_eq!(call("POST", "/"), 404);
    assert_eq!(call("POST", "/control/v1/other"), 404);
}

#[test]
fn key_shapes() {
    let dir = TempDir::new("control-keys");
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    let batch = "{\"schema\":1}\n";
    for key in ["", "has space", "new\nline", &"k".repeat(129)] {
        assert_eq!(upload(&plane, key, batch).status, 400, "{key:?}");
    }
    for key in ["a", "a.b_c:d-e", &"k".repeat(128)] {
        assert_eq!(upload(&plane, key, batch).status, 200, "{key:?}");
    }
}

#[test]
fn request_bodies_are_read_by_content_length_within_the_limit() {
    let limits = Limits {
        max_body_bytes: 8,
        ..Limits::standard()
    };
    let post = |headers: &[(&str, &str)], data: &[u8]| {
        read_request_body(
            &mut Cursor::new(data.to_vec()),
            &head("POST", "/x", headers),
            &limits,
        )
    };
    assert_eq!(ok(post(&[("Content-Length", "3")], b"abcdef")), b"abc");
    assert_eq!(ok(post(&[("Content-Length", "0")], b"")), b"");
    assert_eq!(post(&[], b"abc"), Err(BodyError::LengthRequired));
    assert_eq!(
        post(&[("Content-Length", "9")], b"123456789"),
        Err(BodyError::TooLarge)
    );
    assert!(matches!(
        post(&[("Content-Length", "x")], b""),
        Err(BodyError::BadLength(_))
    ));
    assert_eq!(
        post(&[("Transfer-Encoding", "chunked")], b""),
        Err(BodyError::ChunkedUnsupported)
    );
    assert!(matches!(
        post(&[("Content-Length", "5")], b"ab"),
        Err(BodyError::Io(_))
    ));
    let get = head("GET", "/x", &[]);
    assert_eq!(
        ok(read_request_body(
            &mut Cursor::new(Vec::new()),
            &get,
            &limits
        )),
        b""
    );
}

#[test]
fn the_data_plane_answers_get_and_head_only() {
    for method in ["GET", "HEAD"] {
        assert!(require_read(&head(method, "/npm/ms", &[])).is_ok());
    }
    for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get"] {
        let Err(refusal) = require_read(&head(method, "/npm/ms", &[])) else {
            unreachable!("{method} should be refused");
        };
        assert_eq!(refusal.status, 405);
    }
}

#[test]
fn the_data_plane_drops_cookies_and_relabels_html() {
    let response = |content_type: &str| Response {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Set-Cookie".to_string(), "a=b".to_string()),
            ("ETag".to_string(), "\"x\"".to_string()),
        ],
        body: b"<html>".to_vec(),
    };
    for html in [
        "text/html",
        "TEXT/HTML; charset=utf-8",
        "application/xhtml+xml",
    ] {
        let hardened = harden_data_plane(response(html));
        assert_eq!(hardened.header("set-cookie"), None);
        assert_eq!(
            hardened.header("content-type"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(hardened.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(hardened.header("etag"), Some("\"x\""));
    }
    let json = harden_data_plane(response("application/json"));
    assert_eq!(json.header("content-type"), Some("application/json"));
}

#[test]
fn every_stored_line_says_which_batch_it_came_from() {
    let dir = TempDir::new("control-upload-member");
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    upload(
        &plane,
        "b1",
        "{\"schema\":1,\"a\":1}\n{\"schema\":1,\"a\":2}\n",
    );
    let text = ok(std::fs::read_to_string(plane.received_path()));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    for (index, line) in lines.iter().enumerate() {
        let doc = ok(sluis_core::json::parse(line.as_bytes()));
        let upload = doc.get("upload");
        assert_eq!(
            upload
                .and_then(|u| u.get("batch"))
                .and_then(sluis_core::json::Value::as_str),
            Some("b1")
        );
        assert_eq!(
            upload.and_then(|u| u.get("index")),
            Some(&sluis_core::json::Value::Number(index as f64))
        );
        assert_eq!(
            upload.and_then(|u| u.get("of")),
            Some(&sluis_core::json::Value::Number(2.0))
        );
        assert!(upload.and_then(|u| u.get("received")).is_some());
    }
    assert_eq!(
        original_line(lines.first().copied().unwrap_or("")),
        "{\"schema\":1,\"a\":1}"
    );
}

#[test]
fn a_batch_cut_short_by_a_crash_is_removed_so_its_retry_is_stored_whole() {
    let dir = TempDir::new("control-torn");
    let batch = "{\"schema\":1,\"n\":1}\n{\"schema\":1,\"n\":2}\n{\"schema\":1,\"n\":3}\n";
    let path = {
        let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
        assert_eq!(
            upload(&plane, "whole", "{\"schema\":1,\"n\":0}\n").status,
            200
        );
        assert_eq!(upload(&plane, "torn", batch).status, 200);
        plane.received_path()
    };
    // The write of the second batch was cut in the middle of its second line.
    let text = ok(std::fs::read_to_string(&path));
    let cut = text.match_indices('\n').nth(2).map_or(0, |(i, _)| i) + 10;
    ok(std::fs::write(&path, text.get(..cut).unwrap_or("")));

    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    // The whole batch is still known; the torn one is not, and its lines are gone.
    assert!(
        body_text(&upload(&plane, "whole", "{\"schema\":1,\"n\":0}\n"))
            .contains("\"duplicate\":true")
    );
    assert_eq!(stored(&plane), "{\"schema\":1,\"n\":0}\n");
    let retry = upload(&plane, "torn", batch);
    assert!(
        body_text(&retry).contains("\"accepted\":3"),
        "{}",
        body_text(&retry)
    );
    assert_eq!(stored(&plane), format!("{{\"schema\":1,\"n\":0}}\n{batch}"));
    // And now that one is known too.
    assert!(body_text(&upload(&plane, "torn", batch)).contains("\"duplicate\":true"));
}

#[test]
fn an_unfinished_last_line_is_cut_at_startup() {
    let dir = TempDir::new("control-fragment");
    let path = {
        let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
        upload(&plane, "b", "{\"schema\":1,\"n\":1}\n");
        plane.received_path()
    };
    let mut text = ok(std::fs::read_to_string(&path));
    text.push_str("{\"schema\":1,\"n\":2,\"up");
    ok(std::fs::write(&path, text));
    let plane = ok(ControlPlane::open(dir.path().to_path_buf()));
    assert_eq!(stored(&plane), "{\"schema\":1,\"n\":1}\n");
    assert_eq!(upload(&plane, "c", "{\"schema\":1,\"n\":3}\n").status, 200);
    assert_eq!(
        stored(&plane),
        "{\"schema\":1,\"n\":1}\n{\"schema\":1,\"n\":3}\n"
    );
}
