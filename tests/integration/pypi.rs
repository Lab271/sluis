//! The PyPI simple API, straight through (E5-S1, #117 and #132): real `uv`
//! and `pip` installs of a small project through `sluis dev` against the
//! real index, with a temporary `HOME` and `XDG_*` directories.

use crate::dev::{Spawned, TEST_TOKEN, XdgSandbox, ok, sluis_dev, spawn_dev};
use crate::harness::{body, dev_against, get};
use crate::upstream_server::{PYPI_PAGE, PYPI_WHEEL, Scenario, UpstreamServer, fixture};
use sluis_core::registry::pypi::PAGE_TYPE;
use sluis_core::time::format_rfc3339;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

/// The project every test installs: one small, pure-Python dependency.
const DEPENDENCY: &str = "iniconfig==2.3.0";

/// A sandbox for sluis and the client, with a project directory and the
/// clients' own caches inside it.
struct Python {
    xdg: XdgSandbox,
    project: PathBuf,
}

impl Python {
    fn new(tag: &str) -> Python {
        let xdg = XdgSandbox::new(tag);
        let project = xdg.root.join("project");
        ok(fs::create_dir_all(&project));
        Python { xdg, project }
    }

    /// `sluis dev` in this sandbox.
    fn sluis(&self) -> Spawned {
        let mut command = sluis_dev(&[]);
        command.envs(self.xdg.env());
        spawn_dev(command)
    }

    /// The index URL a client is given: the token as the password, the way
    /// uv and pip send credentials (as `Basic`).
    fn index(port: u16) -> String {
        format!("http://__token__:{TEST_TOKEN}@127.0.0.1:{port}/pypi/simple")
    }

    /// Env for a client: its home, caches and config inside the sandbox, no
    /// downloads of Python itself, and HTTPS to anywhere sent to a closed
    /// port, so anything that went around sluis fails.
    fn client_env(&self) -> Vec<(&'static str, PathBuf)> {
        let root = &self.xdg.root;
        vec![
            ("HOME", root.join("home")),
            ("XDG_CONFIG_HOME", root.join("client-config")),
            ("XDG_CACHE_HOME", root.join("client-cache")),
            ("UV_CACHE_DIR", root.join("uv-cache")),
            ("UV_PYTHON_DOWNLOADS", PathBuf::from("never")),
            ("UV_NO_CONFIG", PathBuf::from("1")),
            ("PIP_CONFIG_FILE", PathBuf::from("/dev/null")),
            ("PIP_DISABLE_PIP_VERSION_CHECK", PathBuf::from("1")),
            ("PIP_NO_CACHE_DIR", PathBuf::from("1")),
            ("HTTPS_PROXY", PathBuf::from("http://127.0.0.1:1")),
            ("https_proxy", PathBuf::from("http://127.0.0.1:1")),
        ]
    }

    fn run(&self, program: &str, args: &[&str], extra: &[(&str, String)]) -> Output {
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(&self.project)
            .envs(self.client_env())
            .envs(extra.iter().map(|(k, v)| (*k, v.as_str())));
        ok(command.output())
    }

    fn write(&self, name: &str, text: &str) {
        ok(fs::write(self.project.join(name), text));
    }
}

fn drain(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock()
        .map(|mut l| std::mem::take(&mut *l))
        .unwrap_or_default()
}

fn assert_ok(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Whether sluis's log shows the project page and a file download.
fn assert_through_sluis(what: &str, log: &[String]) {
    assert!(
        log.iter().any(|l| l.contains("/pypi/simple/iniconfig/")),
        "{what}: no project page in sluis's log:\n{}",
        log.join("\n")
    );
    assert!(
        log.iter()
            .any(|l| l.contains("/pypi/files/packages/") && l.contains("iniconfig-2.3.0")),
        "{what}: no file download in sluis's log:\n{}",
        log.join("\n")
    );
}

fn path(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn uv_sync_through_sluis() {
    let py = Python::new("e5-uv");
    let Spawned {
        running: _sluis,
        port,
        log,
    } = py.sluis();
    py.write(
        "pyproject.toml",
        &format!(
            "[project]\nname = \"e5-demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.10\"\ndependencies = [\"{DEPENDENCY}\"]\n"
        ),
    );
    let index = [("UV_DEFAULT_INDEX", Python::index(port))];

    let sync = py.run("uv", &["sync"], &index);
    assert_ok("uv sync", &sync);
    assert_through_sluis("uv sync", &drain(&log));

    // ADR-0014: the lockfile records sluis's fixed index URL, never the
    // file host, and never the token.
    let lock = ok(fs::read_to_string(py.project.join("uv.lock")));
    assert!(lock.contains(&format!("127.0.0.1:{port}/pypi/")), "{lock}");
    assert!(!lock.contains("files.pythonhosted.org"), "{lock}");
    assert!(
        !lock.contains(TEST_TOKEN),
        "uv.lock holds the token:\n{lock}"
    );

    // `--frozen` installs from the lockfile's URLs, which point at sluis, so
    // it goes through the gate too (ADR-0014, point 3).
    ok(fs::remove_dir_all(py.project.join(".venv")));
    ok(fs::remove_dir_all(py.xdg.root.join("uv-cache")));
    let frozen = py.run("uv", &["sync", "--frozen"], &index);
    assert_ok("uv sync --frozen", &frozen);
    let warm = drain(&log);
    assert!(
        warm.iter()
            .any(|l| l.contains("/pypi/files/packages/") && l.contains("iniconfig-2.3.0")),
        "uv sync --frozen did not fetch through sluis:\n{}",
        warm.join("\n")
    );
}

#[test]
fn pip_install_through_sluis() {
    let py = Python::new("e5-pip");
    let Spawned {
        running: _sluis,
        port,
        log,
    } = py.sluis();
    let venv = py.xdg.root.join("venv");
    assert_ok(
        "python3 -m venv",
        &py.run("python3", &["-m", "venv", &path(&venv)], &[]),
    );
    let pip = path(&venv.join("bin/pip"));
    let index = [("PIP_INDEX_URL", Python::index(port))];

    let install = py.run(&pip, &["install", DEPENDENCY], &index);
    assert_ok("pip install", &install);
    assert_through_sluis("pip install", &drain(&log));

    // The portable form (ADR-0014, point 6): names, versions and hashes, no
    // URLs, fetched through the index.
    py.write(
        "requirements.txt",
        "iniconfig==2.3.0 \\\n    --hash=sha256:f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12\n",
    );
    let pinned = py.run(
        &pip,
        &[
            "install",
            "--force-reinstall",
            "--require-hashes",
            "-r",
            "requirements.txt",
        ],
        &index,
    );
    assert_ok("pip install --require-hashes", &pinned);
    assert_through_sluis("pip install --require-hashes", &drain(&log));
}

// == against the test server (E2-S4): what the real index can't do on demand

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

/// The wheel as a client asks sluis for it.
fn wheel_path() -> String {
    format!("/pypi/files{PYPI_WHEEL}")
}

#[test]
fn a_page_and_its_wheel_come_through_the_test_server() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("e5-ts"));
    // Any spelling of the name: sluis normalises it, so the index never
    // answers with a redirect sluis would have to follow.
    let page = get(dev.port, "/pypi/simple/IniConfig/");
    assert_eq!(page.status, 200, "{}", body(&page));
    assert_eq!(page.header("content-type"), Some(PAGE_TYPE));
    assert!(
        !body(&page).contains("files.pythonhosted.org"),
        "{}",
        body(&page)
    );
    assert!(server.requests(PYPI_PAGE) >= 1);
    let wheel = get(dev.port, &wheel_path());
    assert_eq!(wheel.status, 200, "{}", body(&wheel));
    assert_eq!(wheel.body, fixture(PYPI_WHEEL));
}

#[test]
fn a_tampered_wheel_is_refused() {
    let server = UpstreamServer::start();
    server.set(PYPI_WHEEL, Scenario::Tampered);
    let dev = dev_against(&server, XdgSandbox::new("e5-tamper"));
    let wheel = get(dev.port, &wheel_path());
    assert_eq!(wheel.status, 502, "{}", body(&wheel));
    assert!(
        body(&wheel).contains("doesn't match its published hash"),
        "{}",
        body(&wheel)
    );
}

#[test]
fn a_version_younger_than_the_delay_leaves_the_page_with_its_files() {
    let server = UpstreamServer::start();
    let young = format_rfc3339(now().saturating_sub(3600));
    let page = String::from_utf8_lossy(fixture(PYPI_PAGE))
        .replace("2025-10-18T21:55:41.639305Z", &young)
        .replace("2025-10-18T21:55:43.219048Z", &young);
    server.set_body(PYPI_PAGE, PAGE_TYPE, page.into_bytes());
    let dev = dev_against(&server, XdgSandbox::new("e5-young"));

    let served = get(dev.port, "/pypi/simple/iniconfig/");
    assert_eq!(served.status, 200, "{}", body(&served));
    let text = body(&served);
    assert!(!text.contains("iniconfig-2.3.0"), "{text}");
    assert!(!text.contains("\"2.3.0\""), "{text}");
    assert!(text.contains("iniconfig-2.2.0"), "{text}");
    // Asked for anyway, the file is held, not served.
    let wheel = get(dev.port, &wheel_path());
    assert_eq!(wheel.status, 403, "{}", body(&wheel));
}
