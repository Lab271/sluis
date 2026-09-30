//! Internal registries (E4-S4, #91; spec 002, Req 4 and 20): a name in an
//! internal namespace resolves from its internal registry only, never from
//! the public one, and passes the same quarantine and record. Two test
//! servers stand in for the public registry and the internal one.

use crate::adversarial::{body, get};
use crate::dev::{XdgSandbox, ok, spawn_proxy, spawn_server};
use crate::record::record_of;
use crate::split::upstream_args;
use crate::upstream_server::{CARGO_INDEX, NPM_TARBALL, UpstreamServer, fixture};
use sluis_core::record::State;
use std::fs;
use std::path::PathBuf;

const PACKUMENT: &str = "/@acme%2futils";
const TARBALL: &str = "/@acme/utils/-/utils-1.0.0.tgz";

/// An `@acme/utils` packument at `version`, whose tarball is ms 2.1.3's bytes.
fn scoped_packument(version: &str) -> Vec<u8> {
    format!(
        r#"{{"name":"@acme/utils","dist-tags":{{"latest":"{version}"}},"versions":{{"{version}":{{"name":"@acme/utils","version":"{version}","dist":{{"tarball":"https://registry.example/@acme/utils/-/utils-{version}.tgz","integrity":"sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="}}}}}},"time":{{"{version}":"2020-12-08T13:54:35.223Z"}}}}"#
    )
    .into_bytes()
}

/// A server whose registries are `public`, with `internal` owning `acme-`
/// (cargo) and `@acme` (npm), and `cfg-` for cargo when `cfg` is set.
struct Setup {
    public: UpstreamServer,
    internal: UpstreamServer,
    server: crate::dev::Spawned,
    xdg: XdgSandbox,
    policy: PathBuf,
    tag: String,
}

fn policy_text(internal: &UpstreamServer, cfg: bool) -> String {
    let mut text = format!(
        "delay_days = 0\n\n[[internal]]\nregistry = \"cargo\"\nnamespace = \"acme-\"\norigin = \"{0}\"\n\n[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"{0}\"\n",
        internal.origin()
    );
    if cfg {
        text.push_str(&format!(
            "\n[[internal]]\nregistry = \"cargo\"\nnamespace = \"cfg-\"\norigin = \"{}\"\n",
            internal.origin()
        ));
    }
    text
}

fn setup(tag: &str, cfg: bool) -> Setup {
    let public = UpstreamServer::start();
    let internal = UpstreamServer::start();
    let xdg = XdgSandbox::new(&format!("{tag}-server"));
    let policy = xdg.root.join("sluis-policy.toml");
    ok(fs::write(&policy, policy_text(&internal, cfg)));
    let mut args = upstream_args(&public);
    args.extend(["--policy".to_string(), policy.display().to_string()]);
    let server = spawn_server(&xdg, &args);
    Setup {
        public,
        internal,
        server,
        xdg,
        policy,
        tag: tag.to_string(),
    }
}

impl Setup {
    fn proxy(&self, n: usize) -> crate::dev::Spawned {
        spawn_proxy(
            &XdgSandbox::new(&format!("{}-proxy{n}", self.tag)),
            self.server.port,
            &[],
        )
    }
}

#[test]
fn internal_namespace_wins() {
    let s = setup("internal-wins", true);
    s.internal
        .set_body(PACKUMENT, "application/json", scoped_packument("1.0.0"));
    s.internal.set_body(
        TARBALL,
        "application/octet-stream",
        fixture(NPM_TARBALL).to_vec(),
    );
    // The public registry has an `@acme/utils` too: a higher version, never fetched.
    s.public
        .set_body(PACKUMENT, "application/json", scoped_packument("9.9.9"));
    let proxy = s.proxy(0);

    let packument = get(proxy.port, &format!("/npm{PACKUMENT}"));
    assert_eq!(packument.status, 200, "{}", body(&packument));
    assert!(
        body(&packument).contains("\"1.0.0\""),
        "{}",
        body(&packument)
    );
    assert!(!body(&packument).contains("9.9.9"), "{}", body(&packument));
    let tarball = get(proxy.port, &format!("/npm{TARBALL}"));
    assert_eq!(tarball.status, 200, "{}", body(&tarball));
    assert_eq!(tarball.body, fixture(NPM_TARBALL));

    // cfg-if is internal here too: its index comes from the internal registry.
    let index = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(index.status, 200);
    assert_eq!(index.body, fixture(CARGO_INDEX));

    assert_eq!(
        s.public.total_requests(),
        0,
        "the public registry was asked"
    );
    assert!(s.internal.requests(PACKUMENT) >= 1);
    assert!(s.internal.requests(CARGO_INDEX) >= 1);

    // It passes the same quarantine and record, with the internal origin.
    let record = record_of(&s.xdg, "pkg:npm/%40acme/utils@1.0.0");
    assert_eq!(record.state, State::Released);
    assert!(
        record.upstream_url.starts_with(&s.internal.origin()),
        "{}",
        record.upstream_url
    );
}

#[test]
fn dependency_confusion() {
    let s = setup("internal-confusion", false);
    // Only the public registry has `acme-tools`; the internal one doesn't.
    s.public.set_body(
        "/ac/me/acme-tools",
        "text/plain",
        b"{\"name\":\"acme-tools\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"00\",\"features\":{},\"yanked\":false}\n".to_vec(),
    );
    s.public
        .set_body(PACKUMENT, "application/json", scoped_packument("1.0.0"));
    let proxy = s.proxy(0);
    for path in ["/cargo/index/ac/me/acme-tools", &format!("/npm{PACKUMENT}")] {
        for _ in 0..2 {
            let r = get(proxy.port, path);
            assert_eq!(r.status, 404, "{path}: {}", body(&r));
        }
    }
    assert_eq!(
        s.public.total_requests(),
        0,
        "the public registry was asked"
    );
    // An internal registry's "not found" is asked again every time: it may
    // publish it any moment.
    assert_eq!(s.internal.requests("/ac/me/acme-tools"), 2);
}

#[test]
fn a_copy_kept_from_the_public_registry_never_stands_in() {
    let s = setup("internal-kept", false);
    let proxy = s.proxy(0);
    // Before cfg- is internal, cfg-if comes from the public registry and is kept.
    assert_eq!(get(proxy.port, "/cargo/index/cf/g-/cfg-if").status, 200);
    assert_eq!(s.public.requests(CARGO_INDEX), 1);

    // Now it is internal, and the internal registry is down.
    ok(fs::write(&s.policy, policy_text(&s.internal, true)));
    s.internal
        .set(CARGO_INDEX, crate::upstream_server::Scenario::Status(503));
    let proxy = s.proxy(1);
    let r = get(proxy.port, "/cargo/index/cf/g-/cfg-if");
    assert_eq!(r.status, 502, "{}", body(&r));
    assert_eq!(
        s.public.requests(CARGO_INDEX),
        1,
        "the public registry was asked again"
    );
}

#[test]
fn a_public_not_found_is_believed_for_a_while() {
    let s = setup("internal-negative", false);
    let proxy = s.proxy(0);
    for _ in 0..3 {
        assert_eq!(get(proxy.port, "/npm/no-such-package").status, 404);
    }
    assert_eq!(s.public.requests("/no-such-package"), 1);
}
