//! Install-time code as a fact (E5-S6, #122; spec 002, Req 12): what a PyPI
//! file runs on install or at interpreter start is recorded in its record,
//! and the policy can refuse sdists and `.pth` files.

use crate::dev::{XdgSandbox, ok};
use crate::harness::{body, get};
use crate::record::{Stack, record_of};
use crate::upstream_server::UpstreamServer;
use sluis_core::hash::Sha256;
use sluis_core::registry::pypi::PAGE_TYPE;
use std::fs;

const WHEEL: &[u8] = include_bytes!("../fixtures/registry/pypi/pthpkg-1.0-py3-none-any.whl");
const SDIST: &[u8] = b"pthpkg 1.0, as an sdist would be: built on install";
const DIR: &str = "/packages/aa/bb/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

const WHEEL_PURL: &str = "pkg:pypi/pthpkg@1.0?file_name=pthpkg-1.0-py3-none-any.whl";
const SDIST_PURL: &str = "pkg:pypi/pthpkg@1.0?file_name=pthpkg-1.0.tar.gz";

/// `pthpkg` 1.0 on the test index: a wheel with a top-level `.pth` file and
/// an sdist, each with its real hash.
fn publish(upstream: &UpstreamServer) {
    let file = |name: &str, bytes: &[u8]| {
        format!(
            r#"{{"filename":"{name}","url":"https://files.pythonhosted.org{DIR}/{name}","hashes":{{"sha256":"{}"}},"upload-time":"2025-01-01T00:00:00Z","yanked":false}}"#,
            Sha256::of(bytes).hex()
        )
    };
    upstream.set_body(
        "/simple/pthpkg/",
        PAGE_TYPE,
        format!(
            r#"{{"meta":{{"api-version":"1.4"}},"name":"pthpkg","versions":["1.0"],"files":[{},{}]}}"#,
            file("pthpkg-1.0-py3-none-any.whl", WHEEL),
            file("pthpkg-1.0.tar.gz", SDIST)
        )
        .into_bytes(),
    );
    upstream.set_body(
        &format!("{DIR}/pthpkg-1.0-py3-none-any.whl"),
        "application/octet-stream",
        WHEEL.to_vec(),
    );
    upstream.set_body(
        &format!("{DIR}/pthpkg-1.0.tar.gz"),
        "application/octet-stream",
        SDIST.to_vec(),
    );
}

fn path(name: &str) -> String {
    format!("/pypi/files{DIR}/{name}")
}

/// A stack whose server reads `policy`.
fn stack(tag: &str, policy: &str) -> (Stack, XdgSandbox) {
    let holder = XdgSandbox::new(&format!("{tag}-policy"));
    let file = holder.root.join("sluis-policy.toml");
    ok(fs::write(&file, policy));
    let args = ["--policy".to_string(), file.display().to_string()];
    (Stack::start_with(tag, &args), holder)
}

#[test]
fn pth_file_detected() {
    let (stack, _policy) = stack("facts-pth", "delay_days = 0\n");
    publish(&stack.upstream);
    let proxy = stack.proxy(0);
    // Recorded, and by default still served.
    assert_eq!(
        get(proxy.port, &path("pthpkg-1.0-py3-none-any.whl")).status,
        200
    );
    assert_eq!(get(proxy.port, &path("pthpkg-1.0.tar.gz")).status, 200);
    let wheel = record_of(&stack.xdg, WHEEL_PURL);
    let code = wheel.install_code.unwrap_or_default();
    assert!(
        code.contains("runs at interpreter start: evil.pth"),
        "{code}"
    );
    assert!(
        !code.contains("inner.pth"),
        "only a top-level .pth runs: {code}"
    );
    let sdist = record_of(&stack.xdg, SDIST_PURL);
    assert!(
        sdist
            .install_code
            .unwrap_or_default()
            .contains("builds from source"),
        "the sdist's record says it builds"
    );
}

#[test]
fn the_policy_refuses_pth_files_and_sdists_and_the_page_offers_wheels_only() {
    let (stack, _policy) = stack(
        "facts-refuse",
        "delay_days = 0\npth_files = \"refuse\"\nsdists = \"refuse\"\n",
    );
    publish(&stack.upstream);
    let proxy = stack.proxy(0);
    let page = body(&get(proxy.port, "/pypi/simple/pthpkg/"));
    assert!(!page.contains("pthpkg-1.0.tar.gz"), "{page}");
    assert!(page.contains("pthpkg-1.0-py3-none-any.whl"), "{page}");

    let wheel = get(proxy.port, &path("pthpkg-1.0-py3-none-any.whl"));
    assert_eq!(wheel.status, 403, "{}", body(&wheel));
    assert!(body(&wheel).contains("evil.pth"), "{}", body(&wheel));
    let sdist = get(proxy.port, &path("pthpkg-1.0.tar.gz"));
    assert_eq!(sdist.status, 403, "{}", body(&sdist));
    assert!(body(&sdist).contains("refuses sdists"), "{}", body(&sdist));
}
