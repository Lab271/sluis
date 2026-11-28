//! `sluis dev` (E1-S3): the real binary, with all three layers in one process,
//! forwarding a request from layer 3 through layers 2 and 1 to an origin.

use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::request::RequestHead;
use sluis_core::http::server::{serve, text};
use sluis_core::protocol::PROTOCOL_HEADER;
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// Kills the child processes when the test ends, pass or fail: one for
/// `sluis dev`, two (server, then proxy) in the split topology.
pub(crate) struct Running(
    pub(crate) Vec<Child>,
    pub(crate) Vec<Arc<Mutex<String>>>,
    /// The sandboxes the processes run in, alive as long as they are.
    pub(crate) Vec<XdgSandbox>,
);

impl Drop for Running {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // A failing test says how its sluis processes were doing.
            for (child, errors) in self.0.iter_mut().zip(&self.1) {
                let status = child.try_wait();
                let stderr = errors.lock().map(|e| e.clone()).unwrap_or_default();
                if !matches!(status, Ok(None)) || !stderr.is_empty() {
                    eprintln!(
                        "sluis process {}: {status:?}, stderr:\n{stderr}",
                        child.id()
                    );
                }
            }
        }
        // Proxy first, so it isn't left talking to a server that is gone.
        for child in self.0.iter_mut().rev() {
            if exits_when_stdin_closes(child) {
                continue;
            }
            if child.kill().is_ok() {
                // Reap it, so no zombie outlives the test.
                if child.wait().is_err() {}
            }
        }
    }
}

/// Close `child`'s stdin and wait a few seconds for it to exit on its own,
/// which unlike a kill lets it write its coverage profile (#75). False if it
/// has no piped stdin or is still running after the wait.
fn exits_when_stdin_closes(child: &mut Child) -> bool {
    if child.stdin.take().is_none() {
        return false;
    }
    for _ in 0..100 {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    false
}

/// How a test's sluis is run: all layers in `sluis dev`, or the layers split
/// into `sluis server` and `sluis proxy` (E3-S1). The E1 and E2 suites run in
/// both: `SLUIS_TOPOLOGY=split make test-split` runs them split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Topology {
    Dev,
    Split,
}

pub(crate) fn topology() -> Topology {
    match std::env::var("SLUIS_TOPOLOGY").as_deref() {
        Ok("split") => Topology::Split,
        _ => Topology::Dev,
    }
}

/// The per-user token every test sandbox gets before sluis starts (sluis
/// reads it instead of generating one), so test clients can present it.
pub(crate) const TEST_TOKEN: &str =
    "5e11755e11755e11755e11755e11755e11755e11755e11755e11755e11755e11";

/// Put [`TEST_TOKEN`] where sluis looks for it under `xdg_data`, user-only.
pub(crate) fn install_test_token(xdg_data: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let dir = xdg_data.join("sluis");
    ok(std::fs::create_dir_all(&dir));
    let token = dir.join("token");
    ok(std::fs::write(&token, TEST_TOKEN));
    ok(std::fs::set_permissions(
        &token,
        std::fs::Permissions::from_mode(0o600),
    ));
}

/// The committed PyPI advisory data, installed with every other set.
pub(crate) const PYPI_ADVISORIES: &[u8] = include_bytes!("../fixtures/osv/PyPI/all.zip");

/// The committed Go advisory data, installed with every other set.
pub(crate) const GO_ADVISORIES: &[u8] = include_bytes!("../fixtures/osv/Go/all.zip");

/// Install OSV `all.zip` archives as advisory data under `xdg_cache`,
/// where `sluis audit update-db` would put them, with the PyPI fixture.
pub(crate) fn install_advisories(xdg_cache: &Path, cargo: &[u8], npm: &[u8]) {
    use sluis_core::osv::db;
    use sluis_core::registry::Registry;
    let root = xdg_cache.join("sluis/osv");
    ok(db::install(&root, Registry::Cargo, cargo, ""));
    ok(db::install(&root, Registry::Npm, npm, ""));
    ok(db::install(&root, Registry::Pypi, PYPI_ADVISORIES, ""));
    ok(db::install(&root, Registry::Go, GO_ADVISORIES, ""));
}

/// [`install_advisories`] with the committed fixture data.
pub(crate) fn install_fixture_advisories(xdg_cache: &Path) {
    install_advisories(
        xdg_cache,
        include_bytes!("../fixtures/osv/crates.io/all.zip"),
        include_bytes!("../fixtures/osv/npm/all.zip"),
    );
}

/// The header a test client sends to layer 3.
pub(crate) fn auth() -> Vec<(String, String)> {
    vec![("Authorization".to_string(), TEST_TOKEN.to_string())]
}

/// Env vars that make cargo send [`TEST_TOKEN`] to sluis on `port`: the
/// replaced source's index as a registry, with the `cargo:token` provider.
pub(crate) fn cargo_token_env(port: u16) -> Vec<(&'static str, String)> {
    vec![
        (
            "CARGO_REGISTRIES_SLUIS_INDEX",
            format!("sparse+http://127.0.0.1:{port}/cargo/index/"),
        ),
        (
            "CARGO_REGISTRIES_SLUIS_CREDENTIAL_PROVIDER",
            "cargo:token".to_string(),
        ),
        ("CARGO_REGISTRIES_SLUIS_TOKEN", TEST_TOKEN.to_string()),
    ]
}

/// `env` for a cargo run, plus [`cargo_token_env`] for sluis on `port`.
pub(crate) fn with_token(
    port: u16,
    env: Vec<(&'static str, OsString)>,
) -> Vec<(&'static str, OsString)> {
    let mut env = env;
    env.extend(
        cargo_token_env(port)
            .into_iter()
            .map(|(k, v)| (k, OsString::from(v))),
    );
    env
}

/// A project `.npmrc` for sluis on `port`, with [`TEST_TOKEN`].
pub(crate) fn npmrc(port: u16) -> String {
    format!(
        "registry=http://127.0.0.1:{port}/npm/\n//127.0.0.1:{port}/npm/:_authToken={TEST_TOKEN}\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"
    )
}

/// The XDG directory names every sandbox uses under its root.
const XDG_DIRS: [(&str, &str); 5] = [
    ("XDG_CONFIG_HOME", "xdg-config"),
    ("XDG_CACHE_HOME", "xdg-cache"),
    ("XDG_STATE_HOME", "xdg-state"),
    ("XDG_DATA_HOME", "xdg-data"),
    ("XDG_RUNTIME_DIR", "xdg-runtime"),
];

/// Whether `p` lies in one of the sandbox's XDG directories: the only places
/// sluis may write (spec 001, Req 13).
pub(crate) fn in_xdg_dirs(root: &Path, p: &Path) -> bool {
    XDG_DIRS
        .iter()
        .any(|(_, dir)| p.starts_with(root.join(dir)))
}

/// A temporary `HOME` and XDG directories for a `sluis dev` process, so no
/// test touches the real `~/.cache`. Removed on drop.
#[derive(Clone)]
pub(crate) struct XdgSandbox {
    pub(crate) root: PathBuf,
    /// Removes the directory when the last clone goes: a `sluis` process
    /// keeps its sandbox alive as long as it runs.
    _remover: Arc<Remover>,
}

struct Remover(PathBuf);

impl Drop for Remover {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {}
    }
}

/// Whether the blobs are in a bucket this run (`SLUIS_TEST_STORAGE=s3`): a
/// test that reads or alters a blob file on disk has nothing to read then.
pub(crate) fn blobs_in_bucket() -> bool {
    std::env::var("SLUIS_TEST_STORAGE").as_deref() == Ok("s3")
}

/// `SLUIS_TEST_STORAGE=s3` (`make e2e-container`): the sandbox's server keeps
/// its blobs in Garage, a quarantine and a released bucket (ADR-0021), under a
/// prefix of its own. Credentials come from the environment.
pub(crate) fn storage_settings(root: &std::path::Path) -> String {
    if !blobs_in_bucket() {
        return String::new();
    }
    let endpoint = std::env::var("SLUIS_TEST_S3_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:3900".to_string());
    let prefix = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let location =
        |bucket: &str| format!("s3://{bucket}/{prefix}?endpoint={endpoint}&region=garage");
    format!(
        "blob-store = \"{}\"\nreleased-blob-store = \"{}\"\n",
        location("sluis-quarantine"),
        location("sluis-released")
    )
}

impl XdgSandbox {
    /// A sandbox with the test token and the fixture advisory data (a gate
    /// holds everything without advisory data).
    pub(crate) fn new(tag: &str) -> XdgSandbox {
        let sandbox = XdgSandbox::without_advisories(tag);
        install_fixture_advisories(&sandbox.root.join("xdg-cache"));
        sandbox
    }

    /// A sandbox with the test token only: no advisory data.
    pub(crate) fn without_advisories(tag: &str) -> XdgSandbox {
        let root = ok(std::env::temp_dir().canonicalize()).join(unique(tag));
        ok(std::fs::create_dir_all(root.join("home")));
        install_test_token(&root.join("xdg-data"));
        // Tests change what a registry says between requests: revalidate every
        // time unless a test says otherwise (metadata-ttl-secs, E3-S13).
        let config = root.join("xdg-config/sluis");
        ok(std::fs::create_dir_all(&config));
        ok(std::fs::write(
            config.join("server.toml"),
            format!("metadata-ttl-secs = 0\n{}", storage_settings(&root)),
        ));
        XdgSandbox {
            _remover: Arc::new(Remover(root.clone())),
            root,
        }
    }

    /// Install OSV `all.zip` archives as this sandbox's advisory data, where
    /// `sluis audit update-db` would put it.
    pub(crate) fn install_advisories(&self, cargo: &[u8], npm: &[u8]) {
        install_advisories(&self.root.join("xdg-cache"), cargo, npm);
    }

    /// Install `zip` as this sandbox's Go advisory data, in place of the
    /// fixture [`install_advisories`] puts there.
    pub(crate) fn install_go_advisories(&self, zip: &[u8]) {
        let root = self.root.join("xdg-cache/sluis/osv");
        ok(sluis_core::osv::db::install(
            &root,
            sluis_core::registry::Registry::Go,
            zip,
            "",
        ));
    }

    /// Install `zip` as this sandbox's PyPI advisory data, in place of the
    /// fixture [`install_advisories`] puts there.
    pub(crate) fn install_pypi_advisories(&self, zip: &[u8]) {
        let root = self.root.join("xdg-cache/sluis/osv");
        ok(sluis_core::osv::db::install(
            &root,
            sluis_core::registry::Registry::Pypi,
            zip,
            "",
        ));
    }

    /// Env vars for `sluis dev`: `HOME` and every XDG variable inside the
    /// sandbox, and cargo's and npm's config where they would be under that
    /// `HOME`. The developer's own `CARGO_HOME` and npm userconfig are
    /// overridden, never inherited, so a test that runs `sluis setup` with
    /// this env alone can't rewrite the real ones.
    pub(crate) fn env(&self) -> Vec<(&'static str, PathBuf)> {
        let home = self.root.join("home");
        let mut env = vec![
            ("CARGO_HOME", home.join(".cargo")),
            ("NPM_CONFIG_USERCONFIG", home.join(".npmrc")),
            ("npm_config_userconfig", home.join(".npmrc")),
            ("HOME", home),
        ];
        env.extend(
            XDG_DIRS
                .iter()
                .map(|(var, dir)| (*var, self.root.join(dir))),
        );
        env
    }

    /// Where sluis's store lives in this sandbox.
    pub(crate) fn store(&self) -> PathBuf {
        self.root.join("xdg-cache").join("sluis")
    }
}

/// A unique name for a test's temporary directory: never a port, which a
/// parallel test could draw too.
pub(crate) fn unique(tag: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!(
        "sluis-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// `sluis dev --port 0 <extra>`: the system picks a free port, and the child
/// says which one. Tests never pick a port themselves, since a port picked
/// and released could be taken by a parallel test's sluis in between.
pub(crate) fn sluis_dev(extra: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sluis"));
    command
        .args(["dev", "--port", "0", "--web", "127.0.0.1:0"])
        .args(extra);
    command
}

/// A `sluis dev` a test started, on the port that very process bound, with
/// everything it has logged so far.
pub(crate) struct Spawned {
    pub(crate) running: Running,
    pub(crate) port: u16,
    pub(crate) log: Arc<Mutex<Vec<String>>>,
}

impl Spawned {
    /// The sandbox this server or proxy runs in.
    pub(crate) fn xdg(&self) -> &XdgSandbox {
        match self.running.2.first() {
            Some(xdg) => xdg,
            None => unreachable!("this process was not started in a sandbox of its own"),
        }
    }
}

/// The port in a startup line that starts with `label`: `  proxy:    http://127.0.0.1:P …`
/// for layer 3, `  gate:     http://127.0.0.1:P …` for a server's gate.
pub(crate) fn announced_port(line: &str, label: &str) -> Option<u16> {
    line.trim_start()
        .strip_prefix(label)?
        .split_once("127.0.0.1:")
        .or_else(|| line.split_once("0.0.0.0:"))?
        .1
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

const LAYER3_MARKER: &str = "proxy:";
const SERVER_MARKER: &str = "gate:";

/// One spawned process: its stdout goes to `log` (and the first line with
/// `marker` sends its port), its stderr is kept for a failure message.
struct Piped {
    child: Child,
    ports: mpsc::Receiver<u16>,
    errors: Arc<Mutex<String>>,
}

fn spawn_piped(
    command: &mut Command,
    marker: &'static str,
    log: &Arc<Mutex<Vec<String>>>,
) -> Piped {
    let mut child = ok(command
        .env("SLUIS_EXIT_ON_STDIN_EOF", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn());
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        unreachable!("sluis was spawned without piped output");
    };
    let (port_tx, ports) = mpsc::channel();
    let recorder = Arc::clone(log);
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(port) = announced_port(&line, marker)
                && port_tx.send(port).is_err()
            {}
            if let Ok(mut lines) = recorder.lock() {
                lines.push(line);
            }
        }
    });
    let errors: Arc<Mutex<String>> = Arc::default();
    let error_recorder = Arc::clone(&errors);
    let error_lines = Arc::clone(log);
    std::thread::spawn(move || {
        // Error-level log lines are on stderr (ADR-0018); tests look for
        // them in the same log as the rest, and keep the whole text for
        // failure messages.
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Ok(mut e) = error_recorder.lock() {
                e.push_str(&line);
                e.push('\n');
            }
            if let Ok(mut lines) = error_lines.lock() {
                lines.push(line);
            }
        }
    });
    Piped {
        child,
        ports,
        errors,
    }
}

/// Wait until `piped` announces its port. A child that exits first fails the
/// test with its own stderr. `others` are killed by their `Running` drop.
fn await_port(piped: &mut Piped, what: &str) -> u16 {
    let started = Instant::now();
    loop {
        match piped.ports.recv_timeout(Duration::from_millis(100)) {
            Ok(port) => return port,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(200));
                let stderr = piped.errors.lock().map(|e| e.clone()).unwrap_or_default();
                unreachable!("{what} exited before listening:\n{stderr}");
            }
        }
        if let Ok(Some(status)) = piped.child.try_wait() {
            std::thread::sleep(Duration::from_millis(200));
            let stderr = piped.errors.lock().map(|e| e.clone()).unwrap_or_default();
            unreachable!("{what} exited ({status}) before listening:\n{stderr}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{what} didn't announce a port within 10s"
        );
    }
}

/// Start `command` (a [`sluis_dev`], possibly wrapped, e.g. in
/// `sandbox-exec`) and wait until this child announces its port. A child
/// that exits first fails the test with its own stderr. In the split
/// topology a plain `sluis dev` command becomes a `sluis server` and a
/// `sluis proxy` with the same environment; `--offline` starts the proxy alone.
pub(crate) fn spawn_dev(mut command: Command) -> Spawned {
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    if topology() == Topology::Split && is_plain_dev(&command) {
        return spawn_split(&command, log);
    }
    let mut piped = spawn_piped(&mut command, LAYER3_MARKER, &log);
    let port = await_port(&mut piped, "sluis dev");
    Spawned {
        running: Running(vec![piped.child], vec![piped.errors], Vec::new()),
        port,
        log,
    }
}

/// Whether `command` is `sluis dev …` itself, not a wrapper around it.
fn is_plain_dev(command: &Command) -> bool {
    command.get_program() == env!("CARGO_BIN_EXE_sluis")
        && command.get_args().next().is_some_and(|a| a == "dev")
}

/// The split-topology equivalent of a `sluis dev` command: `--upstream`
/// pairs and `--policy` go to the server, `--offline` and `--port` to the proxy.
fn spawn_split(dev: &Command, log: Arc<Mutex<Vec<String>>>) -> Spawned {
    let args: Vec<String> = dev
        .get_args()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let offline = args.iter().any(|a| a == "--offline");
    let mut server_args = vec![
        "server".to_string(),
        "--listen".into(),
        "127.0.0.1:0".into(),
        "--control".into(),
        "127.0.0.1:0".into(),
        "--web".into(),
        "127.0.0.1:0".into(),
    ];
    let mut proxy_args = vec!["proxy".to_string()];
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            // Both halves read server.toml.
            "--config" => {
                let value = iter.next().cloned().unwrap_or_default();
                for target in [&mut server_args, &mut proxy_args] {
                    target.push(arg.clone());
                    target.push(value.clone());
                }
            }
            "--upstream"
            | "--web"
            | "--policy"
            | "--sumdb-key"
            | "--port"
            | "--snapshot-interval-ms"
            | "--snapshot-max-age-secs" => {
                let value = iter.next().cloned().unwrap_or_default();
                let to_proxy = matches!(
                    arg.as_str(),
                    "--port" | "--snapshot-interval-ms" | "--snapshot-max-age-secs"
                );
                let target = if to_proxy {
                    &mut proxy_args
                } else {
                    &mut server_args
                };
                target.push(arg.clone());
                target.push(value);
            }
            "--offline" => proxy_args.push(arg.clone()),
            other => unreachable!("no split equivalent for sluis dev {other}"),
        }
    }
    let envs: Vec<(String, Option<String>)> = dev
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    let mut children = Vec::new();
    let mut errors = Vec::new();
    let mut server_port = None;
    if !offline {
        let (child, port, stderr) = launch(&server_args, &envs, SERVER_MARKER, &log);
        server_port = Some(port);
        children.push(child);
        errors.push(stderr);
    }
    let mut running = Running(children, errors, Vec::new());
    if let Some(p) = server_port {
        proxy_args.push("--server".to_string());
        proxy_args.push(format!("http://127.0.0.1:{p}"));
    }
    let (child, port, proxy_errors) = launch(&proxy_args, &envs, LAYER3_MARKER, &log);
    running.0.push(child);
    running.1.push(proxy_errors);
    Spawned { running, port, log }
}

/// Start `sluis <args>` with `envs` and wait for the port it announces.
fn launch(
    args: &[String],
    envs: &[(String, Option<String>)],
    marker: &'static str,
    log: &Arc<Mutex<Vec<String>>>,
) -> (Child, u16, Arc<Mutex<String>>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sluis"));
    command.args(args);
    for (key, value) in envs {
        match value {
            Some(value) => command.env(key, value),
            None => command.env_remove(key),
        };
    }
    let mut piped = spawn_piped(&mut command, marker, log);
    let what = format!("sluis {}", args.first().map_or("", String::as_str));
    let port = await_port(&mut piped, &what);
    (piped.child, port, piped.errors)
}

/// A `sluis server` on a free loopback port, in the sandbox `xdg`, with
/// `extra` arguments (`--upstream …`).
pub(crate) fn spawn_server(xdg: &XdgSandbox, extra: &[String]) -> Spawned {
    spawn_server_at(xdg, 0, 0, extra)
}

/// [`spawn_server`] on given ports (0: any free one), so that a restarted
/// server can be found where the first one was.
pub(crate) fn spawn_server_at(
    xdg: &XdgSandbox,
    listen: u16,
    control: u16,
    extra: &[String],
) -> Spawned {
    let mut args = vec![
        "server".to_string(),
        "--listen".to_string(),
        format!("127.0.0.1:{listen}"),
        "--control".to_string(),
        format!("127.0.0.1:{control}"),
        "--web".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    args.extend_from_slice(extra);
    let envs = sandbox_envs(xdg);
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let (child, port, errors) = launch(&args, &envs, SERVER_MARKER, &log);
    Spawned {
        running: Running(vec![child], vec![errors], vec![xdg.clone()]),
        port,
        log,
    }
}

/// A `sluis proxy` on a free loopback port in front of the server on
/// `server_port`, in the sandbox `xdg`.
pub(crate) fn spawn_proxy(xdg: &XdgSandbox, server_port: u16, extra: &[String]) -> Spawned {
    let mut args = vec![
        "proxy".to_string(),
        "--port".to_string(),
        "0".to_string(),
        "--server".to_string(),
        format!("http://127.0.0.1:{server_port}"),
    ];
    args.extend_from_slice(extra);
    let envs = sandbox_envs(xdg);
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let (child, port, errors) = launch(&args, &envs, LAYER3_MARKER, &log);
    Spawned {
        running: Running(vec![child], vec![errors], vec![xdg.clone()]),
        port,
        log,
    }
}

/// A refused request's log line says why (#224): here, the proxy's server
/// isn't running, which a bare `-> 502` doesn't tell.
#[test]
fn the_proxy_logs_why_it_refused() {
    let xdg = XdgSandbox::new("log-refusal");
    // A port nothing listens on any more.
    let dead = ok(ok(TcpListener::bind("127.0.0.1:0")).local_addr()).port();
    let proxy = spawn_proxy(&xdg, dead, &[]);
    let response = crate::harness::get(proxy.port, "/cargo/index/ra/nd/rand");
    assert_eq!(response.status, 502);
    let started = Instant::now();
    let line = loop {
        let lines = proxy.log.lock().map(|l| l.clone()).unwrap_or_default();
        if let Some(line) = lines.iter().find(|l| l.contains("/cargo/index/ra/nd/rand")) {
            break line.clone();
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no log line for the request in:\n{}",
            lines.join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        line.contains("layer=3 event=request")
            && line.contains("path=/cargo/index/ra/nd/rand")
            && line.contains("status=502")
            && line.contains(&format!(
                "reason=\"sluis: the gate at 127.0.0.1:{dead} is unreachable"
            )),
        "{line}"
    );
}

fn sandbox_envs(xdg: &XdgSandbox) -> Vec<(String, Option<String>)> {
    xdg.env()
        .into_iter()
        .map(|(k, v)| (k.to_string(), Some(v.to_string_lossy().into_owned())))
        .collect()
}

#[test]
fn sluis_dev_forwards_through_all_three_layers() {
    // The origin stand-in: records what reaches it.
    let origin = ok(TcpListener::bind("127.0.0.1:0"));
    let origin_port = ok(origin.local_addr()).port();
    let seen: Arc<Mutex<Vec<RequestHead>>> = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        serve(origin, Limits::standard(), move |req| {
            if let Ok(mut s) = record.lock() {
                s.push(req);
            }
            text(200, "OK", "from the origin")
        })
    });

    let xdg = XdgSandbox::new("dev");
    let mut command = sluis_dev(&[
        "--upstream",
        &format!("cargo=http://127.0.0.1:{origin_port}"),
    ]);
    command.envs(xdg.env());
    let dev = spawn_dev(command);
    let port = dev.port;

    let r = ok(fetch_plain(
        "127.0.0.1",
        port,
        "/cargo/index/it/oa/itoa",
        &auth(),
        &Limits::standard(),
    ));
    assert_eq!(
        (r.status, String::from_utf8_lossy(&r.body).as_ref()),
        (200, "from the origin")
    );
    assert_eq!(r.header(PROTOCOL_HEADER), None);

    let got = ok(seen.lock()).clone();
    let first = got.first().map(|g| {
        (
            g.path.as_str(),
            g.header(PROTOCOL_HEADER),
            g.header("authorization"),
        )
    });
    assert_eq!(
        first,
        Some(("/it/oa/itoa", None, None)),
        "layer 1 maps the cargo adapter's index path and drops sluis's headers, token included"
    );
}

/// One request is followed by its id through the proxy's, the gate's and
/// layer 1's lines (#202, ADR-0018).
#[test]
fn one_request_id_runs_through_all_three_layers() {
    let origin = ok(TcpListener::bind("127.0.0.1:0"));
    let origin_port = ok(origin.local_addr()).port();
    std::thread::spawn(move || {
        serve(origin, Limits::standard(), move |_| {
            text(200, "OK", "from the origin")
        })
    });
    let xdg = XdgSandbox::new("request-id");
    let mut command = sluis_dev(&[
        "--upstream",
        &format!("cargo=http://127.0.0.1:{origin_port}"),
    ]);
    command.envs(xdg.env());
    let dev = spawn_dev(command);
    let r = ok(fetch_plain(
        "127.0.0.1",
        dev.port,
        "/cargo/index/it/oa/itoa",
        &auth(),
        &Limits::standard(),
    ));
    assert_eq!(r.status, 200);
    let started = Instant::now();
    let ids = loop {
        let lines = dev.log.lock().map(|l| l.clone()).unwrap_or_default();
        let id_of = |layer: &str| {
            lines
                .iter()
                .find(|l| l.contains(&format!("layer={layer} ")) && l.contains("itoa"))
                .and_then(|l| l.split(" req=").nth(1))
                .and_then(|rest| rest.split(' ').next())
                .map(str::to_string)
        };
        if let (Some(one), Some(two), Some(three)) = (id_of("1"), id_of("2"), id_of("3")) {
            break (one, two, three);
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no line from each layer in:\n{}",
            lines.join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(ids.0, ids.1);
    assert_eq!(ids.1, ids.2);
    assert_eq!(ids.0.len(), 16, "{}", ids.0);
}

#[test]
fn sluis_dev_rejects_bad_arguments() {
    for args in [
        &["dev", "--port"][..],
        &["dev", "--upstream", "rubygems=http://x"],
        &["dev", "--bogus"],
    ] {
        let out = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(args)
            .output());
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("sluis dev: "));
    }
}

/// The control-plane port a `sluis server` announced (`  control: on
/// http://127.0.0.1:P`), from its startup log.
pub(crate) fn control_port(server: &Spawned) -> u16 {
    let lines = server.log.lock().map(|l| l.clone()).unwrap_or_default();
    lines
        .iter()
        .find_map(|line| announced_port(line, "control:"))
        .unwrap_or_else(|| unreachable!("no control line in:\n{}", lines.join("\n")))
}
