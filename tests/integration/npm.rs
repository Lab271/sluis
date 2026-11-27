//! The npm registry protocol, straight through (E1-S5, issue #10): a real
//! `npm ci` of a small project with a scoped dependency, through `sluis dev`
//! against the real npm registry, with a temporary `HOME` and `XDG_*`
//! directories.

use crate::dev::{
    Spawned, TEST_TOKEN, in_xdg_dirs, install_fixture_advisories, install_test_token, sluis_dev,
    spawn_dev, unique,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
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
    fn new() -> Sandbox {
        let root = ok(std::env::temp_dir().canonicalize()).join(unique("e1-s5"));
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
        install_test_token(&root.join("xdg-data"));
        install_fixture_advisories(&root.join("xdg-cache"));
        Sandbox {
            root,
            project,
            npm_cache,
        }
    }

    /// Point the project at sluis on `port`.
    fn configure(&self, port: u16) {
        ok(fs::write(
            self.project.join(".npmrc"),
            format!(
                "registry=http://127.0.0.1:{port}/npm/\n//127.0.0.1:{port}/npm/:_authToken={TEST_TOKEN}\naudit=false\nfund=false\nupdate-notifier=false\n"
            ),
        ));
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

    /// Every file outside the project, npm's own cache and the XDG
    /// directories: anything found there is a file sluis wrote outside XDG.
    fn unexpected_files(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        walk(&self.root, &mut found);
        found
            .into_iter()
            .filter(|p| {
                !p.starts_with(&self.project)
                    && !p.starts_with(&self.npm_cache)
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
    let sandbox = Sandbox::new();
    let mut command = sluis_dev(&[]);
    command.envs(sandbox.sluis_env());
    let Spawned {
        running: dev_process,
        port,
        log,
    } = spawn_dev(command);
    sandbox.configure(port);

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

    drop(dev_process);
    ok(fs::remove_dir_all(&sandbox.root));
}

/// Refusals that explain (E1-S7, issue #12): with the npm registry
/// unreachable, sluis's own explanation (not a debug dump) reaches npm's
/// error output (spike 001, finding 16).
#[test]
#[cfg(target_os = "macos")]
#[ignore = "slow: ~60s fail-fast timeout via sandbox-exec; run with make test-slow"]
fn npm_shows_sluis_explanation_when_the_upstream_is_unreachable() {
    let sandbox = Sandbox::new();

    // sandbox-exec denies outbound TLS, so sluis can reach npm on loopback
    // but never registry.npmjs.org.
    let mut command = Command::new("sandbox-exec");
    command
        .args([
            "-p",
            "(version 1)(allow default)(deny network-outbound (remote tcp \"*:443\"))",
            env!("CARGO_BIN_EXE_sluis"),
            "dev",
            "--port",
            "0",
        ])
        .envs(sandbox.sluis_env());
    let dev = spawn_dev(command);
    sandbox.configure(dev.port);

    let install = npm(&sandbox, &["install", "--no-audit"]);
    assert!(
        !install.status.success(),
        "npm install should fail when sluis can't reach the npm registry"
    );
    // npm's registry client only surfaces an error body it can parse as
    // JSON (unlike cargo, which shows plain text verbatim), so sluis's
    // explanation reaches npm via the debug log's captured response body,
    // not the raw stderr.
    let log = ok(fs::read_to_string(find_latest_log(&sandbox.npm_cache)));
    assert!(
        log.contains("is unreachable"),
        "npm's captured error body should carry sluis's explanation:\n{log}"
    );

    drop(dev);
    ok(fs::remove_dir_all(&sandbox.root));
}

/// The most recently written npm debug log under `npm_cache/_logs`.
#[cfg(target_os = "macos")]
fn find_latest_log(npm_cache: &Path) -> PathBuf {
    let logs_dir = npm_cache.join("_logs");
    let mut logs: Vec<PathBuf> = ok(fs::read_dir(&logs_dir))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "log"))
        .collect();
    logs.sort();
    match logs.pop() {
        Some(log) => log,
        None => unreachable!("no npm debug log found under {logs_dir:?}"),
    }
}

/// Refusals that explain (E1-S7, issue #12): a genuinely nonexistent package
/// is a clean, explained negative answer, not a crash (spike 001, finding 15).
#[test]
fn npm_reports_a_nonexistent_package_cleanly() {
    let sandbox = Sandbox::new();
    ok(fs::write(
        sandbox.project.join("package.json"),
        r#"{
  "name": "e1-s7-demo",
  "version": "0.1.0",
  "private": true,
  "dependencies": {
    "this-package-definitely-does-not-exist-e1-s7": "1.0.0"
  }
}
"#,
    ));

    let mut command = sluis_dev(&[]);
    command.envs(sandbox.sluis_env());
    let dev = spawn_dev(command);
    sandbox.configure(dev.port);

    let install = npm(&sandbox, &["install", "--no-audit"]);
    assert!(
        !install.status.success(),
        "npm install should fail for a nonexistent package"
    );
    let stderr = String::from_utf8_lossy(&install.stderr);
    assert!(
        stderr.contains("this-package-definitely-does-not-exist-e1-s7"),
        "npm's error should name the missing package:\n{stderr}"
    );

    drop(dev);
    ok(fs::remove_dir_all(&sandbox.root));
}

#[test]
fn npm_audit_is_answered_by_sluis() {
    let sandbox = Sandbox::new();
    // ms 2.1.3 has a (fixture) HIGH advisory in the test data.
    ok(fs::write(
        sandbox.project.join("package.json"),
        r#"{"name": "e4-s5-audit", "version": "0.1.0", "private": true, "dependencies": {"ms": "2.1.3"}}"#,
    ));
    let mut command = sluis_dev(&[]);
    command.envs(sandbox.sluis_env());
    let Spawned {
        running: _dev,
        port,
        log,
    } = spawn_dev(command);
    sandbox.configure(port);
    let install = npm(&sandbox, &["install", "--no-audit"]);
    assert!(
        install.status.success(),
        "npm install failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    drain_log(&log);

    let audit = npm(&sandbox, &["audit", "--json"]);
    let report = String::from_utf8_lossy(&audit.stdout);
    // Findings: npm exits 1, and names the advisory sluis gave it.
    assert_eq!(
        audit.status.code(),
        Some(1),
        "{report}\n{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    assert!(report.contains("GHSA-ms00-high0-0001"), "{report}");
    assert!(report.contains("\"high\""), "{report}");
    let lines = drain_log(&log);
    assert!(
        lines.iter().any(|l| l.contains("method=POST")
            && l.contains("path=/npm/-/npm/v1/security/advisories/bulk")
            && l.contains("status=200")),
        "npm audit didn't go through sluis:\n{}",
        lines.join("\n")
    );
}

/// The exit drill (E4-S8, spec 002, Req 8), for npm: once a project's
/// dependencies are stored, `npm ci` works with every upstream cut.
#[test]
fn the_exit_drill_installs_with_every_upstream_cut() {
    let sandbox = Sandbox::new();
    let policy = sandbox.root.join("xdg-config/sluis/sluis-policy.toml");
    ok(fs::create_dir_all(sandbox.root.join("xdg-config/sluis")));
    ok(fs::write(&policy, ""));
    let mut command = sluis_dev(&[]);
    command.envs(sandbox.sluis_env());
    let Spawned {
        running: _dev,
        port,
        log,
    } = spawn_dev(command);
    sandbox.configure(port);
    let install = npm(&sandbox, &["install", "--no-audit"]);
    assert!(
        install.status.success(),
        "npm install failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    drain_log(&log);

    ok(fs::write(
        &policy,
        "[[cut]]\nregistry = \"cargo\"\nreason = \"exit drill\"\n\n[[cut]]\nregistry = \"npm\"\nreason = \"exit drill\"\n",
    ));
    let fetches = || {
        fs::read_to_string(sandbox.root.join("xdg-state/sluis/log/upstream.jsonl"))
            .unwrap_or_default()
            .lines()
            .count()
    };
    let before = fetches();
    ok(fs::remove_dir_all(sandbox.project.join("node_modules")));
    let clean = npm(&sandbox, &["cache", "clean", "--force"]);
    assert!(clean.status.success());
    let again = npm(&sandbox, &["ci", "--no-audit"]);
    assert!(
        again.status.success(),
        "npm ci with every upstream cut failed:\n{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert_eq!(fetches(), before, "a cut upstream was asked");
}
