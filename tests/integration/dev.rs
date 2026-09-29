//! `sluis dev` (E1-S3): the real binary, with all three layers in one process,
//! forwarding a request from layer 3 through layers 2 and 1 to an origin.

use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::request::RequestHead;
use sluis_core::http::server::{serve, text};
use sluis_core::protocol::PROTOCOL_HEADER;
use std::io::{BufRead, BufReader, Read};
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

/// Kills the child process when the test ends, pass or fail.
pub(crate) struct Running(pub(crate) Child);

impl Drop for Running {
    fn drop(&mut self) {
        if self.0.kill().is_ok() {
            // Reap it, so no zombie outlives the test.
            if self.0.wait().is_err() {}
        }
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
    env: Vec<(&'static str, PathBuf)>,
) -> Vec<(&'static str, PathBuf)> {
    let mut env = env;
    env.extend(
        cargo_token_env(port)
            .into_iter()
            .map(|(k, v)| (k, PathBuf::from(v))),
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
pub(crate) struct XdgSandbox {
    pub(crate) root: PathBuf,
}

impl XdgSandbox {
    pub(crate) fn new(tag: &str) -> XdgSandbox {
        let root = ok(std::env::temp_dir().canonicalize()).join(unique(tag));
        ok(std::fs::create_dir_all(root.join("home")));
        install_test_token(&root.join("xdg-data"));
        XdgSandbox { root }
    }

    /// Env vars for `sluis dev`: `HOME` and every XDG variable inside the sandbox.
    pub(crate) fn env(&self) -> Vec<(&'static str, PathBuf)> {
        let mut env = vec![("HOME", self.root.join("home"))];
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

impl Drop for XdgSandbox {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.root).is_err() {}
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
    command.args(["dev", "--port", "0"]).args(extra);
    command
}

/// A `sluis dev` a test started, on the port that very process bound, with
/// everything it has logged so far.
pub(crate) struct Spawned {
    pub(crate) running: Running,
    pub(crate) port: u16,
    pub(crate) log: Arc<Mutex<Vec<String>>>,
}

/// The layer-3 port in `sluis dev`'s startup line, `  layers: 3 on :P…`.
fn announced_port(line: &str) -> Option<u16> {
    line.trim_start()
        .strip_prefix("layers: 3 on :")?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Start `command` (a [`sluis_dev`], possibly wrapped, e.g. in
/// `sandbox-exec`) and wait until this child announces its port. A child
/// that exits first fails the test with its own stderr.
pub(crate) fn spawn_dev(mut command: Command) -> Spawned {
    let mut child = ok(command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn());
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        unreachable!("sluis dev was spawned without piped output");
    };
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let (port_tx, port_rx) = mpsc::channel();
    let recorder = Arc::clone(&log);
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(port) = announced_port(&line) {
                if port_tx.send(port).is_err() {}
            }
            if let Ok(mut lines) = recorder.lock() {
                lines.push(line);
            }
        }
    });
    let errors: Arc<Mutex<String>> = Arc::default();
    let error_recorder = Arc::clone(&errors);
    std::thread::spawn(move || {
        let mut text = String::new();
        if BufReader::new(stderr).read_to_string(&mut text).is_ok() {
            if let Ok(mut e) = error_recorder.lock() {
                e.push_str(&text);
            }
        }
    });
    let mut running = Running(child);
    let started = Instant::now();
    loop {
        match port_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(port) => {
                return Spawned { running, port, log };
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(200));
                let stderr = errors.lock().map(|e| e.clone()).unwrap_or_default();
                unreachable!("sluis dev exited before listening:\n{stderr}");
            }
        }
        if let Ok(Some(status)) = running.0.try_wait() {
            std::thread::sleep(Duration::from_millis(200));
            let stderr = errors.lock().map(|e| e.clone()).unwrap_or_default();
            unreachable!("sluis dev exited ({status}) before listening:\n{stderr}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "sluis dev didn't announce a port within 10s"
        );
    }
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

#[test]
fn sluis_dev_rejects_bad_arguments() {
    for args in [
        &["dev", "--port"][..],
        &["dev", "--upstream", "pypi=http://x"],
        &["dev", "--bogus"],
    ] {
        let out = ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
            .args(args)
            .output());
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("sluis dev: "));
    }
}
