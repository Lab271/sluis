//! Real package managers through `sluis proxy` against a remote `sluis server`
//! over mTLS (E8-S1, #141): cargo, npm, uv and pip each resolve and fetch a
//! small dependency from the fixture upstream, with every leg between the
//! proxy and the server on the client certificate and no token. The tools
//! present the proxy's local token, as with `sluis dev`. The server's
//! `downloads` log names the proxy by that certificate, which shows the
//! artifact came over the mTLS leg. `mtls.rs` covers the same legs with plain
//! HTTP clients.

use crate::dev::{
    Spawned, TEST_TOKEN, XdgSandbox, cargo_token_env, ok, spawn_proxy, spawn_server_at,
};
use crate::mtls::{free_port, over_mtls, tls_server_sandbox, wait_until};
use crate::split::upstream_args;
use crate::upstream_server::UpstreamServer;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The fixture upstream, an mTLS server in front of it and a proxy in front
/// of that, plus a directory for the client's own files.
struct Stack {
    _upstream: UpstreamServer,
    _server: Spawned,
    _proxy: Spawned,
    server_xdg: XdgSandbox,
    port: u16,
    root: PathBuf,
}

impl Stack {
    fn start(tag: &str) -> Stack {
        let upstream = UpstreamServer::start();
        let server_xdg = tls_server_sandbox(&format!("{tag}-server"));
        let (listen, control) = (free_port(), free_port());
        let server = spawn_server_at(&server_xdg, listen, control, &upstream_args(&upstream));
        let gate = format!("gate:     https://127.0.0.1:{listen}");
        let announced = || server.log.lock().map(|l| l.join("\n")).unwrap_or_default();
        wait_until("the gate's https line", || announced().contains(&gate));
        let proxy_xdg = XdgSandbox::new(&format!("{tag}-proxy"));
        let proxy = spawn_proxy(&proxy_xdg, listen, &over_mtls(listen, "client"));
        let root = proxy_xdg.root.join("client");
        ok(fs::create_dir_all(&root));
        Stack {
            _upstream: upstream,
            _server: server,
            port: proxy.port,
            _proxy: proxy,
            server_xdg,
            root,
        }
    }

    /// A project directory for a client.
    fn project(&self, files: &[(&str, &str)]) -> PathBuf {
        let project = self.root.join("project");
        for (name, text) in files {
            let file = project.join(name);
            if let Some(parent) = file.parent() {
                ok(fs::create_dir_all(parent));
            }
            ok(fs::write(file, text));
        }
        project
    }

    /// The environment of a client: its home and caches inside the sandbox,
    /// and HTTPS to anywhere sent to a closed port, so a request that went
    /// around the proxy fails.
    fn env(&self) -> Vec<(&'static str, PathBuf)> {
        let closed = PathBuf::from("http://127.0.0.1:1");
        vec![
            ("HOME", self.root.join("home")),
            ("CARGO_HOME", self.root.join("cargo-home")),
            ("npm_config_cache", self.root.join("npm-cache")),
            ("UV_CACHE_DIR", self.root.join("uv-cache")),
            ("UV_PYTHON_DOWNLOADS", PathBuf::from("never")),
            ("UV_NO_CONFIG", PathBuf::from("1")),
            ("PIP_CONFIG_FILE", PathBuf::from("/dev/null")),
            ("PIP_DISABLE_PIP_VERSION_CHECK", PathBuf::from("1")),
            ("PIP_NO_CACHE_DIR", PathBuf::from("1")),
            ("HTTPS_PROXY", closed.clone()),
            ("https_proxy", closed),
            // The proxy itself is on loopback: some tools send plain HTTP to
            // HTTPS_PROXY too.
            ("NO_PROXY", PathBuf::from("127.0.0.1,localhost")),
            ("no_proxy", PathBuf::from("127.0.0.1,localhost")),
        ]
    }

    fn run(&self, program: &str, args: &[&str], dir: &Path, extra: &[(&str, String)]) -> Output {
        ok(fs::create_dir_all(self.root.join("home")));
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(dir)
            .envs(self.env())
            .envs(extra.iter().map(|(k, v)| (*k, v.as_str())))
            .env_remove("CARGO_NET_OFFLINE");
        ok(command.output())
    }

    /// The server logged a download of `purl_prefix` by the proxy's
    /// certificate: the artifact came over the mTLS leg.
    fn assert_downloaded(&self, what: &str, purl_prefix: &str) {
        let purls = || -> Vec<(String, String)> {
            crate::record::log_events(&self.server_xdg.root, "downloads")
                .iter()
                .map(|e| {
                    (
                        crate::record::field(e, "name"),
                        crate::record::field(e, "purl"),
                    )
                })
                .collect()
        };
        wait_until(&format!("{what}'s download in the log"), || {
            purls().iter().any(|(_, p)| p.starts_with(purl_prefix))
        });
        let seen = purls();
        assert!(
            seen.iter()
                .filter(|(_, p)| p.starts_with(purl_prefix))
                .all(|(who, _)| who == "client"),
            "{what}: {seen:?}"
        );
    }
}

fn assert_ok(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn path(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn cargo_fetches_through_the_proxy_over_mtls() {
    let stack = Stack::start("mtls-cargo");
    let project = stack.project(&[
        (
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\ncfg-if = \"=1.0.0\"\n",
        ),
        ("src/main.rs", "fn main() {}\n"),
        (
            ".cargo/config.toml",
            &format!(
                "[source.crates-io]\nreplace-with = \"sluis\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:{}/cargo/index/\"\n",
                stack.port
            ),
        ),
    ]);
    let token = cargo_token_env(stack.port);
    assert_ok(
        "cargo fetch",
        &stack.run("cargo", &["fetch"], &project, &token),
    );
    stack.assert_downloaded("cargo fetch", "pkg:cargo/cfg-if@1.0.0");
}

#[test]
fn npm_installs_through_the_proxy_over_mtls() {
    let stack = Stack::start("mtls-npm");
    let project = stack.project(&[
        (
            "package.json",
            "{\"name\":\"demo\",\"version\":\"0.1.0\",\"private\":true,\"dependencies\":{\"ms\":\"2.1.3\"}}\n",
        ),
        (
            ".npmrc",
            &format!(
                "registry=http://127.0.0.1:{p}/npm/\n//127.0.0.1:{p}/npm/:_authToken={TEST_TOKEN}\naudit=false\nfund=false\nupdate-notifier=false\n",
                p = stack.port
            ),
        ),
    ]);
    assert_ok(
        "npm install",
        &stack.run("npm", &["install", "--no-audit"], &project, &[]),
    );
    stack.assert_downloaded("npm install", "pkg:npm/ms@2.1.3");
}

fn index(port: u16) -> String {
    format!("http://__token__:{TEST_TOKEN}@127.0.0.1:{port}/pypi/simple")
}

#[test]
fn uv_syncs_through_the_proxy_over_mtls() {
    let stack = Stack::start("mtls-uv");
    let project = stack.project(&[(
        "pyproject.toml",
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.10\"\ndependencies = [\"iniconfig==2.3.0\"]\n",
    )]);
    let extra = [("UV_DEFAULT_INDEX", index(stack.port))];
    assert_ok("uv sync", &stack.run("uv", &["sync"], &project, &extra));
    stack.assert_downloaded("uv sync", "pkg:pypi/iniconfig@2.3.0");
}

#[test]
fn pip_installs_through_the_proxy_over_mtls() {
    let stack = Stack::start("mtls-pip");
    let project = stack.project(&[]);
    ok(fs::create_dir_all(&project));
    let venv = stack.root.join("venv");
    assert_ok(
        "python3 -m venv",
        &stack.run("python3", &["-m", "venv", &path(&venv)], &project, &[]),
    );
    let pip = path(&venv.join("bin/pip"));
    let extra = [("PIP_INDEX_URL", index(stack.port))];
    assert_ok(
        "pip install",
        &stack.run(&pip, &["install", "iniconfig==2.3.0"], &project, &extra),
    );
    stack.assert_downloaded("pip install", "pkg:pypi/iniconfig@2.3.0");
}
