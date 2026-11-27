//! The PyPI simple API, straight through (E5-S1, #117 and #132): real `uv`
//! and `pip` installs of a small project through `sluis dev` against the
//! real index, with a temporary `HOME` and `XDG_*` directories.

use crate::dev::{Spawned, TEST_TOKEN, XdgSandbox, ok, sluis_dev, spawn_dev};
use crate::harness::{body, dev_against, dev_with, get};
use crate::record::{Stack, record_of, sluis, text};
use crate::upstream_server::{
    PYPI_METADATA, PYPI_PAGE, PYPI_WHEEL, Scenario, UpstreamServer, fixture,
};
use sluis_core::record::State;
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
    let cold = drain(&log);
    assert_through_sluis("uv sync", &cold);
    // uv resolves from the PEP 658 metadata file, which comes through sluis
    // too (E5-S2).
    assert!(
        cold.iter().any(|l| l.contains(".whl.metadata")),
        "uv fetched no metadata file through sluis:\n{}",
        cold.join("\n")
    );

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

    // uv picks "latest" itself, from the page: it resolves the version
    // before (E5-S3, #119).
    let py = Python::new("e5-young-uv");
    py.write("requirements.in", "iniconfig\n");
    let compiled = py.run(
        "uv",
        &["pip", "compile", "requirements.in", "--no-header"],
        &[("UV_DEFAULT_INDEX", Python::index(dev.port))],
    );
    assert_ok("uv pip compile", &compiled);
    let resolved = String::from_utf8_lossy(&compiled.stdout);
    assert!(resolved.contains("iniconfig==2.2.0"), "{resolved}");
}

// == PEP 792 project status (E5-S3, #119)

#[test]
fn a_project_pypi_quarantines_is_refused_and_what_was_released_is_recalled() {
    let stack = Stack::start("e5-quarantined");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, &wheel_path()).status, 200);
    assert_eq!(record_of(&stack.xdg, WHEEL_PURL).state, State::Released);

    // PyPI quarantines it: the page lists no files and says why.
    stack.upstream.set_body(
        PYPI_PAGE,
        PAGE_TYPE,
        br#"{"meta":{"api-version":"1.4"},"name":"iniconfig","project-status":{"status":"quarantined"},"versions":[],"files":[]}"#.to_vec(),
    );
    let page = get(proxy.port, "/pypi/simple/iniconfig/");
    assert_eq!(page.status, 403, "{}", body(&page));
    assert!(
        body(&page).contains("quarantined by PyPI"),
        "{}",
        body(&page)
    );
    let record = record_of(&stack.xdg, WHEEL_PURL);
    assert_eq!(record.state, State::Recalled);
    assert!(record.reason.contains("PEP 792"), "{}", record.reason);
    // Recalled, it is refused even where it is cached.
    assert_ne!(get(stack.proxy(1).port, &wheel_path()).status, 200);
}

// == PEP 658 metadata files (E5-S2, #118)

const WHEEL_PURL: &str = "pkg:pypi/iniconfig@2.3.0?file_name=iniconfig-2.3.0-py3-none-any.whl";
const METADATA_PURL: &str =
    "pkg:pypi/iniconfig@2.3.0?file_name=iniconfig-2.3.0-py3-none-any.whl.metadata";

fn metadata_path() -> String {
    format!("/pypi/files{PYPI_METADATA}")
}

#[test]
fn a_wheels_metadata_file_comes_through_and_a_tampered_one_is_refused() {
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("e5-meta"));
    let metadata = get(dev.port, &metadata_path());
    assert_eq!(metadata.status, 200, "{}", body(&metadata));
    assert_eq!(metadata.body, fixture(PYPI_METADATA));

    let server = UpstreamServer::start();
    server.set(PYPI_METADATA, Scenario::Tampered);
    let dev = dev_against(&server, XdgSandbox::new("e5-meta-tamper"));
    let metadata = get(dev.port, &metadata_path());
    assert_eq!(metadata.status, 502, "{}", body(&metadata));
    assert!(
        body(&metadata).contains("doesn't match its published hash"),
        "{}",
        body(&metadata)
    );
}

#[test]
fn every_file_of_a_version_has_its_record_and_a_recall_reaches_them_all() {
    let stack = Stack::start("e5-records");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, &wheel_path()).status, 200);
    assert_eq!(get(proxy.port, &metadata_path()).status, 200);
    for purl in [WHEEL_PURL, METADATA_PURL] {
        assert_eq!(record_of(&stack.xdg, purl).state, State::Released, "{purl}");
    }
    // A second fetch costs the index nothing: the mirror has it.
    let fetched = stack.upstream.requests(PYPI_WHEEL);
    assert_eq!(get(stack.proxy(1).port, &wheel_path()).status, 200);
    assert_eq!(stack.upstream.requests(PYPI_WHEEL), fetched);

    // The version's purl, without a file name, names every file of it.
    let out = sluis(
        &stack.xdg,
        &[
            "server",
            "recall",
            "pkg:pypi/iniconfig@2.3.0",
            "--reason",
            "by hand",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    for purl in [WHEEL_PURL, METADATA_PURL] {
        assert_eq!(record_of(&stack.xdg, purl).state, State::Recalled, "{purl}");
        assert!(text(&out).contains(purl), "{}", text(&out));
    }
    let proxy = stack.proxy(2);
    assert_ne!(get(proxy.port, &wheel_path()).status, 200);
    assert_ne!(get(proxy.port, &metadata_path()).status, 200);
}

// == configured by sluis setup (E5-S7, #123)

impl Python {
    /// `sluis setup --port <port>`, writing uv's and pip's config where they
    /// read it in this sandbox, with the token sluis on `port` uses.
    fn setup(&self, port: u16) {
        let root = &self.xdg.root;
        let out = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(["setup", "--port", &port.to_string()])
            .env("HOME", root.join("home"))
            .env("XDG_CONFIG_HOME", root.join("client-config"))
            .env("XDG_DATA_HOME", root.join("xdg-data"))
            .env("XDG_STATE_HOME", root.join("setup-state"))
            .env("CARGO_HOME", root.join("cargo-home"))
            .env("NPM_CONFIG_USERCONFIG", root.join("npmrc"))
            .env_remove("npm_config_userconfig")
            .env_remove("UV_CONFIG_FILE")
            .env_remove("PIP_CONFIG_FILE")
            .output());
        assert_ok("sluis setup", &out);
    }

    /// A client configured only by what `sluis setup` wrote: no index in the
    /// environment, config files read.
    fn run_configured(&self, program: &str, args: &[&str]) -> Output {
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(&self.project)
            .envs(self.client_env())
            .env_remove("UV_NO_CONFIG")
            .env_remove("UV_CONFIG_FILE")
            .env_remove("PIP_CONFIG_FILE")
            .env_remove("UV_DEFAULT_INDEX")
            .env_remove("UV_INDEX_URL")
            .env_remove("PIP_INDEX_URL");
        ok(command.output())
    }
}

#[test]
fn uv_and_pip_configured_by_sluis_setup_go_through_sluis() {
    let py = Python::new("e5-setup");
    let Spawned {
        running: _sluis,
        port,
        log,
    } = py.sluis();
    py.setup(port);
    py.write(
        "pyproject.toml",
        &format!(
            "[project]\nname = \"e5-demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.10\"\ndependencies = [\"{DEPENDENCY}\"]\n"
        ),
    );
    assert_ok("uv sync", &py.run_configured("uv", &["sync"]));
    assert_through_sluis("uv sync", &drain(&log));
    let lock = ok(fs::read_to_string(py.project.join("uv.lock")));
    assert!(lock.contains(&format!("127.0.0.1:{port}/pypi/")), "{lock}");
    assert!(
        !lock.contains(TEST_TOKEN),
        "uv.lock holds the token:\n{lock}"
    );

    let venv = py.xdg.root.join("venv");
    assert_ok(
        "python3 -m venv",
        &py.run("python3", &["-m", "venv", &path(&venv)], &[]),
    );
    let pip = path(&venv.join("bin/pip"));
    assert_ok(
        "pip install",
        &py.run_configured(&pip, &["install", DEPENDENCY]),
    );
    assert_through_sluis("pip install", &drain(&log));
}

// == OSV advisories for PyPI (E5-S4, #120)

/// A malware advisory for iniconfig 2.3.0rc1 through 2.3.0, under the name
/// as PyPI spells it (`IniConfig`).
const MALWARE: &[u8] = include_bytes!("../fixtures/osv/gate/PyPI/all.zip");

#[test]
fn a_pypi_malware_advisory_refuses_the_version_at_fetch_time() {
    let stack = Stack::start("e5-osv-fetch");
    stack.xdg.install_pypi_advisories(MALWARE);
    let proxy = stack.proxy(0);
    let wheel = get(proxy.port, &wheel_path());
    assert_eq!(wheel.status, 403, "{}", body(&wheel));
    assert!(body(&wheel).contains("MAL-2026-0102"), "{}", body(&wheel));
    // The page leaves the version out, so a resolver picks 2.2.0.
    let page = body(&get(proxy.port, "/pypi/simple/iniconfig/"));
    assert!(!page.contains("iniconfig-2.3.0"), "{page}");
    assert!(page.contains("iniconfig-2.2.0"), "{page}");
}

#[test]
fn a_new_pypi_advisory_recalls_a_cached_file() {
    let stack = Stack::start("e5-osv-recall");
    let proxy = stack.proxy(0);
    assert_eq!(get(proxy.port, &wheel_path()).status, 200);
    assert_eq!(record_of(&stack.xdg, WHEEL_PURL).state, State::Released);

    stack.xdg.install_pypi_advisories(MALWARE);
    let out = sluis(&stack.xdg, &["server", "rescan"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains(&format!("event=recalled purl=\"{WHEEL_PURL}\"")),
        "{}",
        text(&out)
    );
    assert_eq!(record_of(&stack.xdg, WHEEL_PURL).state, State::Recalled);
    assert_ne!(get(stack.proxy(1).port, &wheel_path()).status, 200);
}

// == exclusions, dependency confusion, look-alikes (E5-S5, #121)

/// A PEP 691 page for `name` with no files: enough to see where it came from.
fn bare_page(name: &str) -> Vec<u8> {
    format!(r#"{{"meta":{{"api-version":"1.4"}},"name":"{name}","versions":[],"files":[]}}"#)
        .into_bytes()
}

#[test]
fn an_internal_pypi_name_resolves_from_its_index_and_never_from_pypi() {
    let public = UpstreamServer::start();
    let internal = UpstreamServer::start();
    internal.set_body("/simple/acme-tools/", PAGE_TYPE, bare_page("acme-tools"));
    let xdg = XdgSandbox::new("e5-internal-server");
    let policy = xdg.root.join("sluis-policy.toml");
    ok(fs::write(
        &policy,
        format!(
            "delay_days = 0\n\n[[internal]]\nregistry = \"pypi\"\nnamespace = \"acme\"\norigin = \"{}\"\n",
            internal.origin()
        ),
    ));
    let mut args = crate::split::upstream_args(&public);
    args.extend(["--policy".to_string(), path(&policy)]);
    let server = crate::dev::spawn_server(&xdg, &args);
    let proxy = crate::dev::spawn_proxy(&XdgSandbox::new("e5-internal-proxy"), server.port, &[]);

    // Any spelling: PEP 503 names, so `ACME.Tools` is in the namespace too.
    let page = get(proxy.port, "/pypi/simple/ACME.Tools/");
    assert_eq!(page.status, 200, "{}", body(&page));
    assert!(internal.requests("/simple/acme-tools/") >= 1);
    // Missing internally, it is missing: never looked up publicly.
    assert_ne!(get(proxy.port, "/pypi/simple/acme-other/").status, 200);
    assert_eq!(
        public.total_requests(),
        0,
        "a namespaced name reached the public index"
    );
    // A public name still resolves publicly.
    assert_eq!(get(proxy.port, "/pypi/simple/iniconfig/").status, 200);
}

#[test]
fn a_lookalike_of_a_popular_pypi_name_is_held() {
    let stack = Stack::start("e5-typosquat");
    // `reqeusts`, one swap from the popular `requests`, with iniconfig's
    // wheel bytes and their real hash: only the name is wrong.
    let hex = "f631c04d2c48c52b84d0d0549c99ff3859c98df65b3101406327ecc7d53fbf12";
    let file = "/packages/aa/bb/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/reqeusts-1.0-py3-none-any.whl";
    stack.upstream.set_body(
        "/simple/reqeusts/",
        PAGE_TYPE,
        format!(
            r#"{{"meta":{{"api-version":"1.4"}},"name":"reqeusts","versions":["1.0"],"files":[{{"filename":"reqeusts-1.0-py3-none-any.whl","url":"https://files.pythonhosted.org{file}","hashes":{{"sha256":"{hex}"}},"upload-time":"2025-01-01T00:00:00Z","yanked":false}}]}}"#
        )
        .into_bytes(),
    );
    stack.upstream.set_body(
        file,
        "application/octet-stream",
        fixture(PYPI_WHEEL).to_vec(),
    );
    let proxy = stack.proxy(0);
    let wheel = get(proxy.port, &format!("/pypi/files{file}"));
    assert_eq!(wheel.status, 403, "{}", body(&wheel));
    assert!(
        body(&wheel).contains("reqeusts looks like the popular requests"),
        "{}",
        body(&wheel)
    );
}

// == prefetch and offline (E5-S9, #125)

#[test]
fn a_prefetched_python_project_installs_offline() {
    // Online: lock the project through sluis, export it hash-pinned, prefetch.
    let server = UpstreamServer::start();
    let dev = dev_against(&server, XdgSandbox::new("e5-offline"));
    let py = Python {
        xdg: dev.xdg.clone(),
        project: dev.xdg.root.join("project"),
    };
    ok(fs::create_dir_all(&py.project));
    py.write(
        "pyproject.toml",
        &format!(
            "[project]\nname = \"e5-demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.10\"\ndependencies = [\"{DEPENDENCY}\"]\n"
        ),
    );
    let online = [("UV_DEFAULT_INDEX", Python::index(dev.port))];
    assert_ok("uv lock", &py.run("uv", &["lock"], &online));
    let exported = py.run(
        "uv",
        &[
            "export",
            "--format",
            "requirements-txt",
            "--no-emit-project",
            "--no-header",
        ],
        &online,
    );
    assert_ok("uv export", &exported);
    py.write(
        "requirements.txt",
        &String::from_utf8_lossy(&exported.stdout),
    );

    let prefetch = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args(["prefetch", "--port", &dev.port.to_string()])
        .arg(&py.project)
        .envs(dev.xdg.env())
        .output());
    assert_ok("sluis prefetch", &prefetch);
    let said = String::from_utf8_lossy(&prefetch.stdout);
    // uv.lock and requirements.txt each pin iniconfig.
    assert!(said.contains("2 of 2 locked artifacts cached"), "{said}");

    // Offline: the index is gone, sluis restarts in offline mode, and a
    // fresh test server stands where it was, to catch any connection.
    let xdg = dev.stop();
    drop(server);
    let upstream = UpstreamServer::start();
    let offline = dev_with(&upstream, xdg, &["--offline"]);
    let offline_index = [("UV_DEFAULT_INDEX", Python::index(offline.port))];

    // Empty caches: everything has to come from sluis.
    ok(fs::remove_dir_all(py.xdg.root.join("uv-cache")));
    assert_ok("uv venv", &py.run("uv", &["venv"], &offline_index));
    let installed = py.run(
        "uv",
        &[
            "pip",
            "install",
            "--require-hashes",
            "-r",
            "requirements.txt",
        ],
        &offline_index,
    );
    assert_ok("uv pip install (offline)", &installed);
    let venv = py.xdg.root.join("venv");
    assert_ok(
        "python3 -m venv",
        &py.run("python3", &["-m", "venv", &path(&venv)], &[]),
    );
    let pip = path(&venv.join("bin/pip"));
    let pip_index = [("PIP_INDEX_URL", Python::index(offline.port))];
    assert_ok(
        "pip install (offline)",
        &py.run(
            &pip,
            &["install", "--require-hashes", "-r", "requirements.txt"],
            &pip_index,
        ),
    );

    assert_eq!(
        upstream.total_requests(),
        0,
        "offline, layer 1 made no connection"
    );
    let log = offline.log();
    assert!(
        log.iter()
            .any(|l| l.contains("iniconfig-2.3.0-py3-none-any.whl")
                && l.contains("source=cache")
                && l.contains("mode=offline")),
        "the wheel should be served offline from the cache:\n{}",
        log.join("\n")
    );
}

// == the exit drill (E5-S10, #126; spec 002, Req 8)

#[test]
fn the_exit_drill_installs_with_the_index_cut() {
    let holder = XdgSandbox::new("e5-drill-policy");
    let policy = holder.root.join("sluis-policy.toml");
    ok(fs::write(&policy, ""));
    let stack = Stack::start_with("e5-drill", &["--policy".to_string(), path(&policy)]);
    let py = Python::new("e5-drill-client");

    // Used once, through a proxy: the server keeps what it served.
    let first = stack.proxy(0);
    assert_ok("uv venv", &py.run("uv", &["venv"], &[]));
    let used = py.run(
        "uv",
        &["pip", "install", DEPENDENCY],
        &[("UV_DEFAULT_INDEX", Python::index(first.port))],
    );
    assert_ok("uv pip install", &used);

    // The security team cuts PyPI.
    ok(fs::write(
        &policy,
        "[[cut]]\nregistry = \"pypi\"\nreason = \"exit drill\"\n",
    ));
    let asked = stack.upstream.total_requests();

    // A fresh proxy, an empty uv cache and a new environment: everything
    // already used still installs, from the server alone.
    let second = stack.proxy(1);
    ok(fs::remove_dir_all(py.xdg.root.join("uv-cache")));
    ok(fs::remove_dir_all(py.project.join(".venv")));
    assert_ok("uv venv", &py.run("uv", &["venv"], &[]));
    let again = py.run(
        "uv",
        &["pip", "install", DEPENDENCY],
        &[("UV_DEFAULT_INDEX", Python::index(second.port))],
    );
    assert_ok("uv pip install (PyPI cut)", &again);

    // What isn't kept is refused, naming the kill switch.
    let new = get(second.port, "/pypi/simple/requests/");
    assert_eq!(new.status, 502, "{}", body(&new));
    assert!(
        body(&new).contains("cut off by the kill switch (exit drill)"),
        "{}",
        body(&new)
    );
    assert_eq!(
        stack.upstream.total_requests(),
        asked,
        "a cut index was asked"
    );
}

// == an index that serves its own files (#135) =================================

const ACME_WHEEL: &[u8] =
    include_bytes!("../fixtures/registry/pypi/acme_tools-1.0-py3-none-any.whl");

/// `acme-tools` 1.0 on an internal index, its wheel at `file_url`.
fn publish_internal(internal: &UpstreamServer, file_url: &str) {
    internal.set_body(
        "/simple/acme-tools/",
        PAGE_TYPE,
        format!(
            r#"{{"meta":{{"api-version":"1.4"}},"name":"acme-tools","versions":["1.0"],"files":[{{"filename":"acme_tools-1.0-py3-none-any.whl","url":"{file_url}","hashes":{{"sha256":"{}"}},"upload-time":"2025-01-01T00:00:00Z","yanked":false}}]}}"#,
            sluis_core::hash::Sha256::of(ACME_WHEEL).hex()
        )
        .into_bytes(),
    );
    internal.set_body(
        "/packages/acme_tools-1.0-py3-none-any.whl",
        "application/octet-stream",
        ACME_WHEEL.to_vec(),
    );
}

#[test]
fn an_internal_index_serves_its_own_files_through_sluis_to_uv_and_pip() {
    let public = UpstreamServer::start();
    let internal = UpstreamServer::start();
    let xdg = XdgSandbox::new("e5-own-files-server");
    let policy = xdg.root.join("sluis-policy.toml");
    ok(fs::write(
        &policy,
        format!(
            "delay_days = 0\n\n[[internal]]\nregistry = \"pypi\"\nnamespace = \"acme\"\norigin = \"{}\"\n",
            internal.origin()
        ),
    ));
    let mut args = crate::split::upstream_args(&public);
    args.extend(["--policy".to_string(), path(&policy)]);
    let server = crate::dev::spawn_server(&xdg, &args);
    let proxy = crate::dev::spawn_proxy(&XdgSandbox::new("e5-own-files-proxy"), server.port, &[]);
    let py = Python::new("e5-own-files-client");

    // Absolute on the index, as devpi writes it, with a fragment.
    publish_internal(
        &internal,
        &format!(
            "{}/packages/acme_tools-1.0-py3-none-any.whl#sha256=00",
            internal.origin()
        ),
    );
    let page = get(proxy.port, "/pypi/simple/acme-tools/");
    assert_eq!(page.status, 200, "{}", body(&page));
    assert!(
        body(&page).contains("../../files/~/packages/acme_tools-1.0-py3-none-any.whl"),
        "{}",
        body(&page)
    );
    assert_ok("uv venv", &py.run("uv", &["venv"], &[]));
    let installed = py.run(
        "uv",
        &["pip", "install", "acme-tools"],
        &[("UV_DEFAULT_INDEX", Python::index(proxy.port))],
    );
    assert_ok("uv pip install acme-tools", &installed);

    // Relative to the page, as a plain directory index writes it; a second
    // proxy, so nothing comes from a cache of the first.
    publish_internal(&internal, "../../packages/acme_tools-1.0-py3-none-any.whl");
    let second = crate::dev::spawn_proxy(&XdgSandbox::new("e5-own-files-proxy2"), server.port, &[]);
    let venv = py.xdg.root.join("venv");
    assert_ok(
        "python3 -m venv",
        &py.run("python3", &["-m", "venv", &path(&venv)], &[]),
    );
    let pip = path(&venv.join("bin/pip"));
    let installed = py.run(
        &pip,
        &["install", "acme-tools"],
        &[("PIP_INDEX_URL", Python::index(second.port))],
    );
    assert_ok("pip install acme-tools", &installed);

    assert!(internal.requests("/packages/acme_tools-1.0-py3-none-any.whl") >= 1);
    assert_eq!(
        public.total_requests(),
        0,
        "an internal name reached the public index"
    );
    // (That a path of its own is no way to reach pypi.org is a unit test of
    // layer 1: here the "public" index is a test origin, which may serve its
    // own paths.)
}
