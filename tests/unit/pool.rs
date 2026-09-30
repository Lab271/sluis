//! The keep-alive pool for upstream connections (E3-S4; spike 001, finding
//! 9): connections are reused, closed ones are replaced, and responses that
//! can't share a connection don't.

use sluis_core::http::Limits;
use sluis_core::http::client::Pool;
use sluis_core::http::request::{parse_request_head, read_request_head};
use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

/// How the test server treats a connection after answering.
#[derive(Clone, Copy)]
enum After {
    /// Keep serving requests on it.
    KeepOpen,
    /// Say `Connection: close`, and close.
    SayClose,
    /// Close without saying so (a server's idle timeout).
    CloseSilently,
}

/// A server on a free port that answers every GET with `hello` and counts
/// the connections it accepted.
fn server(after: After) -> (u16, Arc<AtomicUsize>) {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counter.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let limits = Limits::standard();
                let mut writer = ok(stream.try_clone());
                let mut reader = BufReader::new(stream);
                while let Ok(head) = read_request_head(&mut reader, &limits) {
                    if parse_request_head(&head, &limits).is_err() {
                        return;
                    }
                    let connection = match after {
                        After::SayClose => "Connection: close\r\n",
                        _ => "",
                    };
                    let answer =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n{connection}\r\nhello");
                    if writer.write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                    if matches!(after, After::SayClose | After::CloseSilently) {
                        return;
                    }
                }
            });
        }
    });
    (port, connections)
}

fn get(pool: &Pool, port: u16) -> Vec<u8> {
    let response = ok(pool.get(None, "127.0.0.1", port, "/x", &[], &Limits::standard()));
    assert_eq!(response.status, 200);
    response.body
}

#[test]
fn requests_share_one_connection() {
    let (port, accepted) = server(After::KeepOpen);
    let pool = Pool::empty();
    for _ in 0..4 {
        assert_eq!(get(&pool, port), b"hello");
    }
    assert_eq!(pool.opened(), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn a_connection_the_server_closes_is_not_reused() {
    let (port, accepted) = server(After::SayClose);
    let pool = Pool::empty();
    for _ in 0..3 {
        assert_eq!(get(&pool, port), b"hello");
    }
    assert_eq!(pool.opened(), 3);
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[test]
fn a_connection_closed_silently_is_replaced_on_first_use() {
    let (port, _) = server(After::CloseSilently);
    let pool = Pool::empty();
    for _ in 0..3 {
        assert_eq!(get(&pool, port), b"hello");
    }
    // Each request after the first found its idle connection dead and opened
    // a fresh one; none of them failed.
    assert_eq!(pool.opened(), 3);
}

#[test]
fn pools_are_per_origin() {
    let (a, _) = server(After::KeepOpen);
    let (b, _) = server(After::KeepOpen);
    let pool = Pool::empty();
    get(&pool, a);
    get(&pool, b);
    get(&pool, a);
    get(&pool, b);
    assert_eq!(pool.opened(), 2);
}

#[test]
fn an_unreachable_origin_is_an_error() {
    let port = {
        let listener = ok(TcpListener::bind("127.0.0.1:0"));
        ok(listener.local_addr()).port()
    };
    let pool = Pool::empty();
    assert!(
        pool.get(None, "127.0.0.1", port, "/x", &[], &Limits::standard())
            .is_err()
    );
    assert_eq!(pool.opened(), 0);
}

#[test]
fn idle_connections_are_kept_a_minute_under_what_the_registries_allow() {
    use sluis_core::http::client::IDLE_TTL;
    assert_eq!(IDLE_TTL, Duration::from_secs(60));
    // Spike 005 measured both registries keeping an idle connection open for
    // at least 95 s; staying under that means a reused connection is live.
    assert!(IDLE_TTL < Duration::from_secs(95));
}

#[test]
fn a_default_pool_starts_empty_and_works() {
    let (port, accepted) = server(After::KeepOpen);
    let pool = Pool::default();
    assert_eq!(pool.opened(), 0);
    assert_eq!(get(&pool, port), b"hello");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn a_reused_connection_that_stops_answering_is_a_timeout_not_a_retry() {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counter.fetch_add(1, Ordering::SeqCst);
            let limits = Limits::standard();
            let mut writer = ok(stream.try_clone());
            let mut reader = BufReader::new(stream);
            // Answer the first request, then hold the connection and say nothing.
            if read_request_head(&mut reader, &limits).is_ok() {
                ok(writer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"));
            }
            if read_request_head(&mut reader, &limits).is_ok() {
                std::thread::sleep(Duration::from_secs(10));
            }
        }
    });
    let pool = Pool::empty();
    // The socket's timeout is set when the connection is opened.
    let impatient = Limits {
        io_timeout: Duration::from_millis(200),
        total_timeout: Duration::from_millis(500),
        ..Limits::standard()
    };
    let first = ok(pool.get(None, "127.0.0.1", port, "/x", &[], &impatient));
    assert_eq!(first.body, b"hello");
    let second = pool.get(None, "127.0.0.1", port, "/x", &[], &impatient);
    assert_eq!(second, Err(sluis_core::http::client::FetchError::Timeout));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
