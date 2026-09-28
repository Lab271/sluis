//! `sluis dev` (E1-S3): the real binary, with all three layers in one process,
//! forwarding a request from layer 3 through layers 2 and 1 to an origin.

use sluis_core::http::Limits;
use sluis_core::http::client::fetch_plain;
use sluis_core::http::request::RequestHead;
use sluis_core::http::server::{serve, text};
use sluis_core::protocol::PROTOCOL_HEADER;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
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

pub(crate) fn free_port() -> u16 {
    ok(ok(TcpListener::bind("127.0.0.1:0")).local_addr()).port()
}

pub(crate) fn wait_until_listening(port: u16) {
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "sluis dev didn't start listening on {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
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

    let port = free_port();
    let _dev = Running(ok(Command::new(env!("CARGO_BIN_EXE_sluis"))
        .args([
            "dev",
            "--port",
            &port.to_string(),
            "--upstream",
            &format!("cargo=http://127.0.0.1:{origin_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()));
    wait_until_listening(port);

    let r = ok(fetch_plain(
        "127.0.0.1",
        port,
        "/cargo/index/it/oa/itoa",
        &[],
        &Limits::standard(),
    ));
    assert_eq!(
        (r.status, String::from_utf8_lossy(&r.body).as_ref()),
        (200, "from the origin")
    );
    assert_eq!(r.header(PROTOCOL_HEADER), None);

    let got = ok(seen.lock()).clone();
    let first = got
        .first()
        .map(|g| (g.path.as_str(), g.header(PROTOCOL_HEADER)));
    assert_eq!(
        first,
        Some(("/it/oa/itoa", None)),
        "layer 1 maps the cargo adapter's index path and drops sluis's headers"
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
