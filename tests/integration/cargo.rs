//! The cargo sparse protocol, straight through (E1-S4, issue #9): a real
//! `cargo fetch` and `cargo build` of a small project through `sluis dev`,
//! against real crates.io, with a temporary `HOME` and `XDG_*` directories.

use crate::dev::{cargo_token_env, in_xdg_dirs, install_test_token};
use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// Kills the child process when the test ends, pass or fail.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.kill().is_ok() && self.0.wait().is_err() {}
    }
}

fn free_port() -> u16 {
    ok(ok(TcpListener::bind("127.0.0.1:0")).local_addr()).port()
}

fn wait_until_listening(port: u16) {
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "sluis dev didn't start listening on {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A sandboxed `HOME`, its XDG directories, a separate `CARGO_HOME`, and a
/// small project configured to fetch through sluis at `port`.
struct Sandbox {
    root: PathBuf,
    project: PathBuf,
    cargo_home: PathBuf,
    port: u16,
}

impl Sandbox {
    fn new(port: u16) -> Sandbox {
        let root = ok(std::env::temp_dir().canonicalize()).join(format!(
            "sluis-e1-s4-{}-{}",
            std::process::id(),
            port
        ));
        let project = root.join("project");
        let cargo_home = root.join("cargo-home");
        for dir in [
            root.join("home"),
            root.join("xdg-config"),
            root.join("xdg-cache"),
            root.join("xdg-state"),
            root.join("xdg-data"),
            root.join("xdg-runtime"),
            project.join("src"),
            project.join(".cargo"),
            cargo_home.clone(),
        ] {
            ok(fs::create_dir_all(dir));
        }
        ok(fs::write(
            project.join("Cargo.toml"),
            "[package]\nname = \"e1-s4-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\nitoa = \"1\"\n",
        ));
        ok(fs::write(
            project.join("src/main.rs"),
            "fn main() {\n    let mut buf = itoa::Buffer::new();\n    println!(\"{}\", buf.format(271));\n}\n",
        ));
        ok(fs::write(
            project.join(".cargo/config.toml"),
            format!(
                "[source.crates-io]\nreplace-with = \"sluis\"\n\n[source.sluis]\nregistry = \"sparse+http://127.0.0.1:{port}/cargo/index/\"\n"
            ),
        ));
        install_test_token(&root.join("xdg-data"));
        Sandbox {
            root,
            project,
            cargo_home,
            port,
        }
    }

    /// Env vars for the `sluis dev` process: every XDG variable pointed
    /// inside this sandbox (spec 001, Req 13).
    fn sluis_env(&self) -> Vec<(&'static str, String)> {
        vec![
            ("HOME", path(&self.root.join("home"))),
            ("XDG_CONFIG_HOME", path(&self.root.join("xdg-config"))),
            ("XDG_CACHE_HOME", path(&self.root.join("xdg-cache"))),
            ("XDG_STATE_HOME", path(&self.root.join("xdg-state"))),
            ("XDG_DATA_HOME", path(&self.root.join("xdg-data"))),
            ("XDG_RUNTIME_DIR", path(&self.root.join("xdg-runtime"))),
        ]
    }

    /// Env vars for the `cargo` process: its own home, away from the real one.
    fn cargo_env(&self) -> Vec<(&'static str, String)> {
        let mut env = vec![
            ("HOME", path(&self.root.join("home"))),
            ("CARGO_HOME", path(&self.cargo_home)),
        ];
        env.extend(cargo_token_env(self.port));
        env
    }

    /// Every file outside the project, cargo's own home and the XDG
    /// directories: anything found there is a file sluis wrote outside XDG.
    fn unexpected_files(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        walk(&self.root, &mut found);
        found
            .into_iter()
            .filter(|p| {
                !p.starts_with(&self.project)
                    && !p.starts_with(&self.cargo_home)
                    && !in_xdg_dirs(&self.root, p)
            })
            .collect()
    }
}

fn path(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, found);
        } else {
            found.push(path);
        }
    }
}

/// Every line sluis dev has logged, taken since the last drain (a background
/// thread appends as the child process writes, so a test never blocks on it).
fn drain_log(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    // sluis dev prints a request's log line before its response reaches
    // cargo, but the reader thread may still be a scheduling tick behind.
    std::thread::sleep(Duration::from_millis(200));
    match log.lock() {
        Ok(mut lines) => std::mem::take(&mut *lines),
        Err(_) => Vec::new(),
    }
}

fn cargo(sandbox: &Sandbox, args: &[&str]) -> std::process::Output {
    ok(Command::new("cargo")
        .args(args)
        .current_dir(&sandbox.project)
        .envs(sandbox.cargo_env())
        .env_remove("CARGO_NET_OFFLINE")
        .output())
}

#[test]
fn a_real_cargo_fetch_and_build_go_through_sluis_dev() {
    let port = free_port();
    let sandbox = Sandbox::new(port);

    let mut dev = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["dev", "--port", &port.to_string()])
        .envs(sandbox.sluis_env())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn());
    let stdout = match dev.stdout.take() {
        Some(s) => s,
        None => unreachable!("sluis dev was spawned without a piped stdout"),
    };
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&log);
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(mut lines) = recorder.lock() {
                lines.push(line);
            }
        }
    });
    let _dev = Running(dev);
    wait_until_listening(port);

    // config.json has no `api` field: publishing is out of scope (issue #9).
    let config = ok(fetch_plain(
        "127.0.0.1",
        port,
        "/cargo/index/config.json",
        &[],
        &Limits::standard(),
    ));
    let body = String::from_utf8_lossy(&config.body).into_owned();
    assert_eq!(config.status, 200);
    assert!(body.contains("\"dl\""));
    assert!(!body.contains("\"api\""));

    // A cold build: cargo resolves, fetches the index and downloads itoa.
    let build = cargo(&sandbox, &["build"]);
    assert!(
        build.status.success(),
        "cargo build failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let cold_log = drain_log(&log);
    assert!(
        cold_log.iter().any(|l| l.contains("/cargo/index/")),
        "no index lookup in sluis's log:\n{}",
        cold_log.join("\n")
    );
    assert!(
        cold_log.iter().any(|l| l.contains("/cargo/dl/")),
        "no download in sluis's log:\n{}",
        cold_log.join("\n")
    );

    // A warm re-run: drop the lockfile so cargo re-resolves, but its own
    // download cache in CARGO_HOME stays warm. The index comes back 304 and
    // nothing is downloaded again (spike 001, finding 12).
    ok(fs::remove_file(sandbox.project.join("Cargo.lock")));
    let warm = cargo(&sandbox, &["fetch"]);
    assert!(
        warm.status.success(),
        "cargo fetch (warm) failed:\n{}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let warm_log = drain_log(&log);
    assert!(
        warm_log
            .iter()
            .any(|l| l.contains("/cargo/index/") && l.contains("304")),
        "no 304 on the warm index lookup:\n{}",
        warm_log.join("\n")
    );
    assert!(
        !warm_log.iter().any(|l| l.contains("/cargo/dl/")),
        "a warm re-run should not download again:\n{}",
        warm_log.join("\n")
    );

    // Only the project and cargo's own home were written to; sluis itself
    // created nothing outside the XDG directories (spec 001, Req 13).
    let unexpected = sandbox.unexpected_files();
    assert!(
        unexpected.is_empty(),
        "sluis wrote outside the XDG directories: {unexpected:?}"
    );

    ok(fs::remove_dir_all(&sandbox.root));
}

/// Refusals that explain (E1-S7, issue #12): with crates.io unreachable,
/// sluis's own explanation (not a debug dump) reaches cargo's error output
/// (spike 001, finding 16).
#[test]
#[cfg(target_os = "macos")]
#[ignore = "slow: ~60s fail-fast timeout via sandbox-exec; run with make test-slow"]
fn cargo_shows_sluis_explanation_when_the_upstream_is_unreachable() {
    let port = free_port();
    let sandbox = Sandbox::new(port);

    // sandbox-exec denies outbound TLS, so sluis can reach cargo on loopback
    // but never crates.io.
    let dev = ok(Command::new("sandbox-exec")
        .args([
            "-p",
            "(version 1)(allow default)(deny network-outbound (remote tcp \"*:443\"))",
            env!("CARGO_BIN_EXE_sluis"),
            "dev",
            "--port",
            &port.to_string(),
        ])
        .envs(sandbox.sluis_env())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn());
    let _dev = Running(dev);
    wait_until_listening(port);

    let fetch = cargo(&sandbox, &["fetch"]);
    assert!(
        !fetch.status.success(),
        "cargo fetch should fail when sluis can't reach crates.io"
    );
    let stderr = String::from_utf8_lossy(&fetch.stderr);
    assert!(
        stderr.contains("is unreachable"),
        "cargo's error should carry sluis's explanation, not just a status code:\n{stderr}"
    );

    ok(fs::remove_dir_all(&sandbox.root));
}

/// Refusals that explain (E1-S7, issue #12): a genuinely nonexistent crate is
/// a clean, explained negative answer, not a crash (spike 001, finding 15).
#[test]
fn cargo_reports_a_nonexistent_crate_cleanly() {
    let port = free_port();
    let sandbox = Sandbox::new(port);
    ok(fs::write(
        sandbox.project.join("Cargo.toml"),
        "[package]\nname = \"e1-s7-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n\n[dependencies]\nthis-crate-definitely-does-not-exist-e1-s7 = \"1\"\n",
    ));

    let dev = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["dev", "--port", &port.to_string()])
        .envs(sandbox.sluis_env())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn());
    let _dev = Running(dev);
    wait_until_listening(port);

    let fetch = cargo(&sandbox, &["fetch"]);
    assert!(
        !fetch.status.success(),
        "cargo fetch should fail for a nonexistent crate"
    );
    let stderr = String::from_utf8_lossy(&fetch.stderr);
    assert!(
        stderr.contains("this-crate-definitely-does-not-exist-e1-s7"),
        "cargo's error should name the missing crate:\n{stderr}"
    );

    ok(fs::remove_dir_all(&sandbox.root));
}
