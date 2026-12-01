//! The sign-in-is-off strip (#301): added to HTML screens, never to JSON or
//! errors.

use sluis_core::http::response::Response;
use sluis_core::web;

fn response(kind: &str, body: &str) -> Response {
    Response {
        status: 200,
        reason: "OK".to_string(),
        headers: vec![("Content-Type".to_string(), kind.to_string())],
        body: body.as_bytes().to_vec(),
    }
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[test]
fn an_html_screen_gets_the_strip_first_in_main() {
    let page = web::with_open_notice(response(
        "text/html; charset=utf-8",
        "<body><main><h1>x</h1></main></body>",
    ));
    let text = body(&page);
    assert!(text.contains("<main><p class=\"open\" role=\"alert\"><strong>Sign-in is off."));
    assert_eq!(text.matches("Sign-in is off").count(), 1);
    assert!(text.contains("<h1>x</h1>"));
}

#[test]
fn json_is_left_alone() {
    let json = "{\"a\":1}";
    let page = web::with_open_notice(response("application/json", json));
    assert_eq!(body(&page), json);
}

#[test]
fn a_response_without_a_content_type_is_left_alone() {
    let mut r = response("text/html", "<main></main>");
    r.headers.clear();
    assert_eq!(body(&web::with_open_notice(r)), "<main></main>");
}
