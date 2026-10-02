//! Go modules through the three layers (E6-S1, #159): the proxy protocol's
//! documents reach `sluis dev` as GOPROXY asks for them, with the token in
//! the path. The artifacts stay refused until their hashes are checked
//! against the checksum database (E6-S2).

use crate::dev::{TEST_TOKEN, XdgSandbox};
use crate::harness::{body, dev_against};
use crate::upstream_server::UpstreamServer;
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;

const LIST: &str = "/github.com/!azure/x/@v/list";
const MOD: &str = "/github.com/!azure/x/@v/v1.0.0.mod";

/// A request the way `go` sends it: the token is in the URL's path and
/// nothing else is presented.
fn go_get(port: u16, path: &str) -> sluis_core::http::response::Response {
    let client = Limits::standard();
    match fetch_plain("127.0.0.1", port, path, &[], &client) {
        Ok(r) => r,
        Err(e) => unreachable!("request failed: {e:?}"),
    }
}

#[test]
fn the_module_list_comes_through_with_the_token_in_the_path() {
    let server = UpstreamServer::start();
    server.set_body(
        LIST,
        "text/plain; charset=utf-8",
        b"v1.0.0\nv1.1.0\n".to_vec(),
    );
    let dev = dev_against(&server, XdgSandbox::new("e6-list"));
    let list = go_get(dev.port, &format!("/go/{TEST_TOKEN}{LIST}"));
    assert_eq!(list.status, 200, "{}", body(&list));
    assert_eq!(body(&list), "v1.0.0\nv1.1.0\n");
    assert_eq!(server.requests(LIST), 1);
    let log = dev.log().join("\n");
    assert!(
        !log.contains(TEST_TOKEN),
        "the token reached the log:\n{log}"
    );
}

#[test]
fn without_the_token_nothing_is_served() {
    let server = UpstreamServer::start();
    server.set_body(LIST, "text/plain; charset=utf-8", b"v1.0.0\n".to_vec());
    let dev = dev_against(&server, XdgSandbox::new("e6-notoken"));
    for path in [format!("/go{LIST}"), format!("/go/not-the-token{LIST}")] {
        let refused = go_get(dev.port, &path);
        assert_eq!(refused.status, 401, "{path}: {}", body(&refused));
    }
    assert_eq!(server.total_requests(), 0);
}

#[test]
fn an_unknown_module_is_a_404_go_understands() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("e6-404"));
    let missing = go_get(
        dev.port,
        &format!("/go/{TEST_TOKEN}/github.com/nobody/@v/list"),
    );
    assert_eq!(missing.status, 404, "{}", body(&missing));
}

#[test]
fn an_artifact_is_refused_until_its_hash_can_be_checked() {
    let server = UpstreamServer::start();
    server.set_body(
        MOD,
        "text/plain; charset=utf-8",
        b"module github.com/Azure/x\n".to_vec(),
    );
    let dev = dev_against(&server, XdgSandbox::new("e6-failclosed"));
    let refused = go_get(dev.port, &format!("/go/{TEST_TOKEN}{MOD}"));
    assert_ne!(refused.status, 200, "{}", body(&refused));
}
