//! The npm registry protocol, straight through (E1-S5, issue #10): a real
//! `npm ci` of a small project with a scoped dependency, through `sluis dev`
//! against the real npm registry, with a temporary `HOME` and `XDG_*`
//! directories.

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

/// A sandboxed `HOME`, its XDG directories, a separate npm cache, and a small
/// project with a scoped dependency, configured to install through sluis at
/// `port`.
struct Sandbox {
    root: PathBuf,
    project: PathBuf,
    npm_cache: PathBuf,
}

impl Sandbox {
    fn new(port: u16) -> Sandbox {
        let root = ok(std::env::temp_dir().canonicalize()).join(format!(
            "sluis-e1-s5-{}-{}",
            std::process::id(),
            port
        ));
        let project = root.join("project");
        let npm_cache = root.join("npm-cache");
        for dir in [
            root.join("home"),
            root.join("xdg-config"),
            root.join("xdg-cache"),
            root.join("xdg-state"),
            root.join("xdg-data"),
            root.join("xdg-runtime"),
            project.clone(),
            npm_cache.clone(),
        ] {
            ok(fs::create_dir_all(dir));
        }
        ok(fs::write(
            project.join("package.json"),
            r#"{
  "name": "e1-s5-demo",
  "version": "0.1.0",
  "private": true,
  "dependencies": {
    "@types/semver": "7.5.8"
  }
}
"#,
        ));
        ok(fs::write(
            project.join(".npmrc"),
            format!(
                "registry=http://127.0.0.1:{port}/npm/\naudit=false\nfund=false\nupdate-notifier=false\n"
            ),
        ));
        Sandbox {
            root,
            project,
            npm_cache,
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

    /// Env vars for the `npm` process: its own home and cache, away from the
    /// real ones.
    fn npm_env(&self) -> Vec<(&'static str, String)> {
        vec![
            ("HOME", path(&self.root.join("home"))),
            ("npm_config_cache", path(&self.npm_cache)),
        ]
    }

    /// Every file this sandbox did not create itself: the project and npm's
    /// own cache. Anything else found under `root` would be a file sluis
    /// wrote outside the XDG directories.
    fn unexpected_files(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        walk(&self.root, &mut found);
        found
            .into_iter()
            .filter(|p| !p.starts_with(&self.project) && !p.starts_with(&self.npm_cache))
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
    std::thread::sleep(Duration::from_millis(200));
    match log.lock() {
        Ok(mut lines) => std::mem::take(&mut *lines),
        Err(_) => Vec::new(),
    }
}

fn npm(sandbox: &Sandbox, args: &[&str]) -> std::process::Output {
    ok(Command::new("npm")
        .args(args)
        .current_dir(&sandbox.project)
        .envs(sandbox.npm_env())
        .output())
}

#[test]
fn a_real_npm_ci_with_a_scoped_dependency_goes_through_sluis_dev() {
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

    // A cold install: npm resolves the scoped dependency, writes the
    // lockfile, and fetches its tarball, all through sluis.
    let install = npm(&sandbox, &["install", "--no-audit"]);
    assert!(
        install.status.success(),
        "npm install failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let cold_log = drain_log(&log);
    assert!(
        cold_log
            .iter()
            .any(|l| l.contains("/npm/@types%2fsemver") || l.contains("/npm/@types/semver")),
        "no packument lookup in sluis's log:\n{}",
        cold_log.join("\n")
    );
    assert!(
        cold_log
            .iter()
            .any(|l| l.contains("/-/") && l.contains(".tgz")),
        "no tarball download in sluis's log:\n{}",
        cold_log.join("\n")
    );

    // Lockfile portability (spike 002, finding 3): npm's own
    // `replace-registry-host` means the lockfile still records
    // `registry.npmjs.org`, not sluis's own address, so it installs the
    // same way with or without sluis.
    let lockfile = ok(fs::read_to_string(
        sandbox.project.join("package-lock.json"),
    ));
    assert!(
        lockfile.contains("https://registry.npmjs.org/"),
        "package-lock.json does not record registry.npmjs.org URLs:\n{lockfile}"
    );
    assert!(
        !lockfile.contains(&format!("127.0.0.1:{port}")),
        "package-lock.json leaked sluis's own address"
    );

    // A warm re-run: `npm ci` from the lockfile, straight through sluis.
    // npm's own tarball cache is cleared first, so this actually refetches
    // over the network rather than being served from npm's local cache.
    ok(fs::remove_dir_all(sandbox.project.join("node_modules")));
    let clean = npm(&sandbox, &["cache", "clean", "--force"]);
    assert!(
        clean.status.success(),
        "npm cache clean failed:\n{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let ci = npm(&sandbox, &["ci", "--no-audit"]);
    assert!(
        ci.status.success(),
        "npm ci failed:\n{}",
        String::from_utf8_lossy(&ci.stderr)
    );
    let warm_log = drain_log(&log);
    assert!(
        warm_log
            .iter()
            .any(|l| l.contains("/-/") && l.contains(".tgz")),
        "npm ci did not fetch the tarball through sluis:\n{}",
        warm_log.join("\n")
    );

    // Only the project and npm's own cache were written to; sluis itself
    // created nothing outside the XDG directories (spec 001, Req 13).
    let unexpected = sandbox.unexpected_files();
    assert!(
        unexpected.is_empty(),
        "sluis wrote outside the XDG directories: {unexpected:?}"
    );

    ok(fs::remove_dir_all(&sandbox.root));
}
