//! The malware scan (#373): with `clamd` set in `server.toml`, every fetched
//! artifact is scanned after its hash checks and before it is judged. A
//! detection is a permanent block, a scan with no answer fails closed, and
//! without the key nothing changes. Against the split `sluis server`, with a
//! fake `clamd` on loopback.

use crate::dev::ok;
use crate::harness::{body, get};
use crate::record::{CRATE, CRATE_PURL, Stack, decisions, field, record_of};
use crate::upstream_server::{CARGO_CRATE, fixture};
use sluis_core::record::State;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// What the fake `clamd` answers.
#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Clean,
    Found,
    /// Closes the connection without an answer.
    Silent,
}

/// A loopback `clamd` and the artifacts streamed to it.
pub(crate) struct FakeClamd {
    pub(crate) address: String,
    mode: Arc<Mutex<Mode>>,
    scanned: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl FakeClamd {
    pub(crate) fn start(mode: Mode) -> FakeClamd {
        let listener = ok(TcpListener::bind("127.0.0.1:0"));
        let address = ok(listener.local_addr()).to_string();
        let mode = Arc::new(Mutex::new(mode));
        let scanned: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let (m, s) = (Arc::clone(&mode), Arc::clone(&scanned));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let mut conn = conn;
                let mut command = [0u8; 10];
                if conn.read_exact(&mut command).is_err() || &command != b"zINSTREAM\0" {
                    continue;
                }
                let mut received = Vec::new();
                loop {
                    let mut length = [0u8; 4];
                    if conn.read_exact(&mut length).is_err() {
                        break;
                    }
                    let length = u32::from_be_bytes(length) as usize;
                    if length == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; length];
                    if conn.read_exact(&mut chunk).is_err() {
                        break;
                    }
                    received.extend_from_slice(&chunk);
                }
                if let Ok(mut s) = s.lock() {
                    s.push(received);
                }
                let mode = m.lock().map(|m| *m).unwrap_or(Mode::Silent);
                match match mode {
                    Mode::Clean => conn.write_all(b"stream: OK\0"),
                    Mode::Found => conn.write_all(b"stream: Eicar-Test-Signature FOUND\0"),
                    Mode::Silent => Ok(()),
                } {
                    Ok(()) | Err(_) => {}
                }
            }
        });
        FakeClamd {
            address,
            mode,
            scanned,
        }
    }

    pub(crate) fn set(&self, mode: Mode) {
        if let Ok(mut m) = self.mode.lock() {
            *m = mode;
        }
    }

    pub(crate) fn scanned(&self) -> Vec<Vec<u8>> {
        self.scanned.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

/// A server whose `server.toml` names `clamd`.
fn stack(tag: &str, clamd: &FakeClamd) -> Stack {
    let dir = std::env::temp_dir().join(format!("sluis-{tag}-{}", std::process::id()));
    ok(std::fs::create_dir_all(&dir));
    let config = dir.join("server.toml");
    ok(std::fs::write(
        &config,
        format!("clamd = \"{}\"\n", clamd.address),
    ));
    Stack::start_with(
        tag,
        &["--config".to_string(), config.to_string_lossy().to_string()],
    )
}

#[test]
fn a_clean_artifact_is_scanned_and_released() {
    let clamd = FakeClamd::start(Mode::Clean);
    let stack = stack("clamav-clean", &clamd);
    let proxy = stack.proxy(0);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(r.body, fixture(CARGO_CRATE));
    assert_eq!(clamd.scanned(), vec![fixture(CARGO_CRATE).to_vec()]);
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Released);
    assert!(
        stack.server.log.lock().is_ok_and(|l| l
            .iter()
            .any(|line| line.contains("av scan:") && line.contains(&clamd.address))),
        "the banner says the scan is on"
    );
}

#[test]
fn a_detection_blocks_the_artifact_for_good() {
    let clamd = FakeClamd::start(Mode::Found);
    let stack = stack("clamav-found", &clamd);
    let proxy = stack.proxy(0);
    let r = get(proxy.port, CRATE);
    assert_ne!(r.status, 200);
    assert!(
        body(&r).contains("ClamAV found Eicar-Test-Signature"),
        "{}",
        body(&r)
    );
    assert_ne!(r.body, fixture(CARGO_CRATE));
    let record = record_of(&stack.xdg, CRATE_PURL);
    assert_eq!(record.state, State::Blocked);
    assert_eq!(record.reason, "malware: ClamAV found Eicar-Test-Signature");
    assert!(!record.by_policy(), "the baseline must not re-judge it");

    // Even once the scanner calls it clean, the block stays: only an
    // administrator releases it.
    clamd.set(Mode::Clean);
    let again = get(proxy.port, CRATE);
    assert_ne!(again.status, 200, "{}", body(&again));
    assert_eq!(record_of(&stack.xdg, CRATE_PURL).state, State::Blocked);

    std::thread::sleep(std::time::Duration::from_millis(200));
    let lines = decisions(&stack.xdg);
    assert!(
        lines.iter().any(|l| field(l, "event") == "state"
            && field(l, "to") == "blocked"
            && field(l, "reason").starts_with("malware: ")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| field(l, "event") == "incident" && field(l, "what").contains("malware: ")),
        "{lines:?}"
    );
}

#[test]
fn a_scan_with_no_answer_fails_closed_and_is_tried_again() {
    let clamd = FakeClamd::start(Mode::Silent);
    let stack = stack("clamav-silent", &clamd);
    let proxy = stack.proxy(0);
    let r = get(proxy.port, CRATE);
    assert_ne!(r.status, 200);
    assert!(
        body(&r).contains("malware scan gave no answer"),
        "{}",
        body(&r)
    );
    assert_ne!(r.body, fixture(CARGO_CRATE));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let lines = decisions(&stack.xdg);
    assert!(
        lines
            .iter()
            .any(|l| field(l, "event") == "incident"
                && field(l, "what").contains("malware scan failed")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| field(l, "event") == "state" && field(l, "to") == "released"),
        "nothing was released: {lines:?}"
    );

    // Nothing was recorded as blocked, so once clamd answers, it is released.
    clamd.set(Mode::Clean);
    let r = get(proxy.port, CRATE);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(r.body, fixture(CARGO_CRATE));
}
