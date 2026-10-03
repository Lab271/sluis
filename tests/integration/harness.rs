//! Shared by the integration tests: a running `sluis dev` against the test
//! server, HTTP and file helpers, one way to run a package manager, and the
//! fixtures several stories use (the demo project, the `ms` lockfile).

use crate::dev::{Running, Spawned, XdgSandbox, auth, ok, sluis_dev, spawn_dev};
use crate::upstream_server::UpstreamServer;
use sluis_core::hash::Sha256;
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::response::Response;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// npm's integrity for `ms@2.1.3`, as its lockfile records it.
pub(crate) const MS_INTEGRITY: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";

/// A running `sluis dev`, pointed at a test server, with its log.
pub(crate) struct Dev {
    _running: Running,
    pub(crate) port: u16,
    pub(crate) xdg: XdgSandbox,
    log: Arc<Mutex<Vec<String>>>,
}

impl Dev {
    /// Every line logged since the last call.
    pub(crate) fn log(&self) -> Vec<String> {
        // sluis prints before the response is written, but the reader thread
        // may be a scheduling tick behind.
        std::thread::sleep(Duration::from_millis(200));
        self.log
            .lock()
            .map(|mut l| std::mem::take(&mut *l))
            .unwrap_or_default()
    }

    /// Stop `sluis dev` and keep its directories, so it can be started again
    /// on the same store and state.
    pub(crate) fn stop(self) -> XdgSandbox {
        let Dev { _running, xdg, .. } = self;
        drop(_running);
        xdg
    }
}

/// `sluis dev` with cargo, npm and pypi all pointed at `server`, using `xdg` for
/// its directories (so a test can prepare the store first).
pub(crate) fn dev_against(server: &UpstreamServer, xdg: XdgSandbox) -> Dev {
    dev_with(server, xdg, &[])
}

/// [`dev_against`] with extra `sluis dev` arguments, such as `--offline`.
pub(crate) fn dev_with(server: &UpstreamServer, xdg: XdgSandbox, extra: &[&str]) -> Dev {
    let cargo = format!("cargo={}", server.origin());
    let npm = format!("npm={}", server.origin());
    let pypi = format!("pypi={}", server.origin());
    let go = format!("go={}", server.origin());
    let mut command = sluis_dev(&[
        "--upstream",
        &cargo,
        "--upstream",
        &npm,
        "--upstream",
        &pypi,
        "--upstream",
        &go,
    ]);
    command.args(extra).envs(xdg.env());
    let Spawned { running, port, log } = spawn_dev(command);
    Dev {
        _running: running,
        port,
        xdg,
        log,
    }
}

/// A client like a package manager: it waits longer than layer 3 does
/// (cargo's `http.timeout` is 30s, npm's `fetch-timeout` 5 minutes).
pub(crate) fn get(port: u16, path: &str) -> Response {
    let client = Limits::standard().in_front().in_front().in_front();
    ok(fetch_plain("127.0.0.1", port, path, &auth(), &client))
}

pub(crate) fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

pub(crate) fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        ok(fs::create_dir_all(parent));
    }
    ok(fs::write(path, bytes));
}

/// A blob's path in the store, by its sluis SHA-256.
pub(crate) fn blob(store: &Path, digest: &Sha256) -> PathBuf {
    let hex = digest.hex();
    store
        .join("sha256")
        .join(hex.get(..2).unwrap_or_default())
        .join(hex)
}

/// `bytes` with the last byte flipped.
pub(crate) fn tampered(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(last) = out.last_mut() {
        *last ^= 0xff;
    }
    out
}

/// Run a program with only `env` deciding where cargo and npm keep their
/// config: the developer's own CARGO_HOME and npm userconfig are removed
/// first, so no test ever touches them.
pub(crate) fn run<V: AsRef<OsStr>>(
    program: &str,
    args: &[&str],
    dir: &Path,
    env: &[(&str, V)],
) -> Output {
    ok(Command::new(program)
        .args(args)
        .current_dir(dir)
        .env_remove("CARGO_HOME")
        .env_remove("NPM_CONFIG_USERCONFIG")
        .env_remove("npm_config_userconfig")
        .env_remove("CARGO_NET_OFFLINE")
        // uv's and pip's user config: under the sandbox's HOME, never the
        // developer's.
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("UV_CONFIG_FILE")
        .env_remove("PIP_CONFIG_FILE")
        .envs(env.iter().map(|(k, v)| (*k, v.as_ref())))
        .output())
}

pub(crate) fn succeeded(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A `Cargo.toml` for a package called `name` with one `dependency` line.
pub(crate) fn cargo_toml(name: &str, dependency: &str) -> Vec<u8> {
    format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\n{dependency}\n"
    )
    .into_bytes()
}

/// Point `project`'s cargo at sluis on `port`.
pub(crate) fn cargo_config(project: &Path, port: u16) {
    write(
        &project.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"sluis\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:{port}/cargo/index/\"\n"
        )
        .as_bytes(),
    );
}

/// A `package-lock.json` for `name` depending on `ms@2.1.3`.
pub(crate) fn ms_lock(name: &str, integrity: &str) -> String {
    format!(
        r#"{{"name":"{name}","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"{name}","version":"1.0.0","dependencies":{{"ms":"2.1.3"}}}},"node_modules/ms":{{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz","integrity":"{integrity}"}}}}}}"#
    )
}
