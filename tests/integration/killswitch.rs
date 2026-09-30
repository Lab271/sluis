//! The kill switch (E4-S8, #95; spec 002, Req 8): an upstream, a host or a
//! jurisdiction cut, and the exit drill: everything already used still
//! resolves from the mirror, nothing new is fetched, and a request for what
//! isn't kept is refused naming the kill switch.

use crate::adversarial::{body, get};
use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server};
use crate::record::Stack;
use crate::upstream_server::UpstreamServer;
use std::fs;

const PATHS: [&str; 4] = [
    "/cargo/index/cf/g-/cfg-if",
    "/cargo/dl/cfg-if/1.0.0/download",
    "/npm/ms",
    "/npm/ms/-/ms-2.1.3.tgz",
];

#[test]
fn all_upstreams_cut() {
    let holder = XdgSandbox::new("killswitch-policy");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, ""));
    let stack = Stack::start_with(
        "killswitch-all",
        &["--policy".to_string(), policy.display().to_string()],
    );
    let proxy = stack.proxy(0);
    for path in PATHS {
        assert_eq!(get(proxy.port, path).status, 200, "{path}");
    }
    ok(fs::write(
        &policy,
        "[[cut]]\nregistry = \"cargo\"\nreason = \"exit drill\"\n\n[[cut]]\nregistry = \"npm\"\nreason = \"exit drill\"\n",
    ));
    let asked = stack.upstream.total_requests();

    // A fresh proxy, so everything comes from the server: all of it builds.
    let proxy = stack.proxy(1);
    for path in PATHS {
        let r = get(proxy.port, path);
        assert_eq!(r.status, 200, "{path}: {}", body(&r));
    }
    // What isn't kept is refused, naming the kill switch.
    for path in ["/cargo/index/se/rd/serde", "/npm/left-pad"] {
        let r = get(proxy.port, path);
        assert_eq!(r.status, 502, "{path}: {}", body(&r));
        assert!(
            body(&r).contains("cut off by the kill switch (exit drill)"),
            "{}",
            body(&r)
        );
    }
    assert_eq!(
        stack.upstream.total_requests(),
        asked,
        "a cut upstream was asked"
    );
}

#[test]
fn cutting_one_host_leaves_the_others() {
    let upstream = UpstreamServer::start();
    let xdg = XdgSandbox::new("killswitch-host-server");
    let policy = xdg.root.join("sluis-policy.toml");
    ok(fs::write(
        &policy,
        "[[cut]]\nhost = \"127.0.0.1\"\nreason = \"host drill\"\n",
    ));
    // cargo by address, npm by name: two hosts, one server.
    let server = spawn_server(
        &xdg,
        &[
            "--upstream".to_string(),
            format!("cargo=http://127.0.0.1:{}", upstream.port()),
            "--upstream".to_string(),
            format!("npm=http://localhost:{}", upstream.port()),
            "--policy".to_string(),
            policy.display().to_string(),
        ],
    );
    let proxy = spawn_proxy(&XdgSandbox::new("killswitch-host-proxy"), server.port, &[]);
    let r = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(r.status, 502, "{}", body(&r));
    assert!(body(&r).contains("host drill"), "{}", body(&r));
    assert_eq!(get(proxy.port, "/npm/ms").status, 200);
    assert_eq!(upstream.requests("/cf/g-/cfg-if"), 0);
}
