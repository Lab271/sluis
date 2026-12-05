//! The clamd client (#373), against a fake `clamd` on loopback.

use sluis_core::clamd::{Clamd, Scan, ScanError};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

/// Bytes per INSTREAM chunk the client sends.
const CHUNK: usize = 64 * 1024;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(e) => unreachable!("{e:?}"),
    }
}

/// A fake `clamd` that reads one INSTREAM and answers `reply`; returns
/// its address and the bytes it was sent.
fn fake(reply: &'static [u8]) -> (String, std::thread::JoinHandle<Vec<u8>>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let address = ok(listener.local_addr()).to_string();
    let handle = std::thread::spawn(move || {
        let (mut conn, _) = ok(listener.accept());
        let mut command = [0u8; 10];
        ok(conn.read_exact(&mut command));
        assert_eq!(&command, b"zINSTREAM\0");
        let mut received = Vec::new();
        loop {
            let mut length = [0u8; 4];
            ok(conn.read_exact(&mut length));
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                break;
            }
            let mut chunk = vec![0u8; length];
            ok(conn.read_exact(&mut chunk));
            received.extend_from_slice(&chunk);
        }
        ok(conn.write_all(reply));
        received
    });
    (address, handle)
}

#[test]
fn a_clean_answer_is_clean_and_every_byte_is_streamed() {
    let (address, server) = fake(b"stream: OK\0");
    let bytes = vec![7u8; CHUNK * 2 + 5];
    assert_eq!(Clamd::at(&address).scan(&bytes), Ok(Scan::Clean));
    assert_eq!(ok(server.join()), bytes);
}

#[test]
fn a_found_answer_names_the_signature() {
    let (address, server) = fake(b"stream: Eicar-Test-Signature FOUND\0");
    assert_eq!(
        Clamd::at(&address).scan(b"x"),
        Ok(Scan::Found("Eicar-Test-Signature".to_string()))
    );
    ok(server.join());
}

#[test]
fn an_error_answer_is_an_error() {
    let (address, server) = fake(b"INSTREAM size limit exceeded. ERROR\n");
    // No "stream: " prefix: clamd's size-limit message is malformed to us
    // and still fails closed.
    assert!(matches!(
        Clamd::at(&address).scan(b"x"),
        Err(ScanError::Malformed(_))
    ));
    ok(server.join());
    let (address, server) = fake(b"stream: lstat() failed ERROR\0");
    assert_eq!(
        Clamd::at(&address).scan(b"x"),
        Err(ScanError::Refused("lstat() failed".to_string()))
    );
    ok(server.join());
}

#[test]
fn nothing_listening_is_a_network_error() {
    let address = {
        let listener = ok(TcpListener::bind("127.0.0.1:0"));
        ok(listener.local_addr()).to_string()
    };
    assert!(matches!(
        Clamd::at(&address).scan(b"x"),
        Err(ScanError::Network(_))
    ));
}

#[test]
fn a_silent_clamd_times_out() {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let address = ok(listener.local_addr()).to_string();
    let _hold = std::thread::spawn(move || {
        let (conn, _) = ok(listener.accept());
        std::thread::sleep(Duration::from_secs(2));
        drop(conn);
    });
    let client =
        Clamd::at(&address).with_timeouts(Duration::from_secs(1), Duration::from_millis(200));
    assert!(matches!(client.scan(b"x"), Err(ScanError::Network(_))));
}

/// The standard antivirus test file: harmless, and every scanner flags it.
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[test]
fn the_eicar_string_reaches_clamd_whole_and_its_detection_is_reported() {
    let (address, server) = fake(b"stream: Eicar-Test-Signature FOUND\0");
    assert_eq!(
        Clamd::at(&address).scan(EICAR),
        Ok(Scan::Found("Eicar-Test-Signature".to_string()))
    );
    assert_eq!(ok(server.join()), EICAR);
}
