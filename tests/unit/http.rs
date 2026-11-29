//! HTTP core (E1-S2): parsers, limits, chunked decoding, the server loop, and
//! fail-fast behaviour against a stalled upstream.

use sluis_core::http::Limits;
use sluis_core::http::chunked::decode_chunked;
use sluis_core::http::client::{FetchError, fetch, fetch_plain, post_json};
use sluis_core::http::request::{HeadError, parse_request_head, read_request_head};
use sluis_core::http::response::{Response, parse_status_line, read_response, write_response};
use sluis_core::http::server::{serve, text};
use sluis_core::http::tls::TlsClient;
use std::io::{BufReader, Cursor, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

// == request heads ==========================================================

#[test]
fn parses_a_cargo_request_head() {
    let head = "GET /index/it/oa/itoa HTTP/1.1\r\nHost: 127.0.0.1:7271\r\nIf-None-Match: \"abc\"";
    let r = ok(parse_request_head(head, &Limits::standard()));
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("GET", "/index/it/oa/itoa")
    );
    assert_eq!(r.header("if-none-match"), Some("\"abc\""));
    assert_eq!(r.header("HOST"), Some("127.0.0.1:7271"));
    assert_eq!(r.header("absent"), None);
}

#[test]
fn rejects_malformed_request_heads() {
    let limits = Limits::standard();
    for head in [
        "",
        "GET",
        "GET index HTTP/1.1",
        "GET / HTTP/2",
        "GET / HTTP/1.1 extra",
        "G(T / HTTP/1.1",
        "GET / HTTP/1.1\r\nnocolon",
        "GET / HTTP/1.1\r\nbad name: x",
        "GET / HTTP/1.1\r\n: empty",
    ] {
        assert!(
            parse_request_head(head, &limits).is_err(),
            "head {head:?} should be rejected"
        );
    }
}

#[test]
fn limits_the_number_of_headers() {
    let limits = Limits {
        max_headers: 2,
        ..Limits::standard()
    };
    let head = "GET / HTTP/1.1\r\na: 1\r\nb: 2\r\nc: 3";
    assert_eq!(
        parse_request_head(head, &limits),
        Err(HeadError::TooManyHeaders)
    );
}

#[test]
fn request_head_reading_is_bounded() {
    let limits = Limits::standard();
    let big = format!(
        "GET / HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(limits.max_head_bytes)
    );
    assert_eq!(
        read_request_head(&mut Cursor::new(big), &limits),
        Err(HeadError::TooLarge)
    );
    let fine = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_eq!(
        ok(read_request_head(&mut Cursor::new(fine), &limits)),
        "GET / HTTP/1.1\r\nHost: x"
    );
    assert_eq!(
        read_request_head(&mut Cursor::new("GET / HTTP/1.1\r\n"), &limits),
        Err(HeadError::Closed)
    );
}

// == chunked bodies =========================================================

#[test]
fn decodes_chunked_bodies() {
    let raw = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nTrailer: x\r\n\r\n";
    assert_eq!(
        ok(decode_chunked(&mut Cursor::new(&raw[..]), 1024)),
        b"Wikipedia"
    );
}

#[test]
fn rejects_bad_and_oversized_chunks() {
    assert!(decode_chunked(&mut Cursor::new(&b"zz\r\n"[..]), 1024).is_err());
    assert!(decode_chunked(&mut Cursor::new(&b"4\r\nWikiXX"[..]), 1024).is_err());
    assert!(decode_chunked(&mut Cursor::new(&b"4\r\nWiki\r\n0\r\n\r\n"[..]), 3).is_err());
    assert!(decode_chunked(&mut Cursor::new(&b"ffffffffffffffffff\r\n"[..]), 1024).is_err());
}

#[test]
fn rejects_an_overlong_chunk_size_line_and_too_many_trailers() {
    let huge_extension = ";".to_string() + &"a".repeat(4096);
    let overlong_size_line = format!("4{huge_extension}\r\nWiki\r\n0\r\n\r\n");
    assert!(decode_chunked(&mut Cursor::new(overlong_size_line.as_bytes()), 1024).is_err());

    let mut too_many_trailers = "0\r\n".to_string();
    for i in 0..200 {
        too_many_trailers.push_str(&format!("X-Trailer-{i}: v\r\n"));
    }
    too_many_trailers.push_str("\r\n");
    assert!(decode_chunked(&mut Cursor::new(too_many_trailers.as_bytes()), 1024).is_err());
}

// == responses ==============================================================

#[test]
fn parses_status_lines() {
    assert_eq!(
        ok(parse_status_line("HTTP/1.1 200 OK\r\n")),
        (200, "OK".to_string())
    );
    assert_eq!(
        ok(parse_status_line("HTTP/1.1 304 Not Modified")),
        (304, "Not Modified".to_string())
    );
    for bad in [
        "",
        "HTTP/2 200 OK",
        "HTTP/1.1 abc OK",
        "HTTP/1.1 42 Low",
        "FTP 200",
    ] {
        assert!(
            parse_status_line(bad).is_err(),
            "status line {bad:?} should be rejected"
        );
    }
}

#[test]
fn reads_responses_by_length_chunked_close_and_304() {
    let limits = Limits::standard();
    let by_len = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"e\"\r\n\r\nhello";
    let r = ok(read_response(&mut Cursor::new(&by_len[..]), &limits, false));
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
    assert_eq!(r.header("etag"), Some("\"e\""));

    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    assert_eq!(
        ok(read_response(
            &mut Cursor::new(&chunked[..]),
            &limits,
            false
        ))
        .body,
        b"abc"
    );

    let to_close = b"HTTP/1.1 200 OK\r\n\r\nuntil the end";
    assert_eq!(
        ok(read_response(
            &mut Cursor::new(&to_close[..]),
            &limits,
            false
        ))
        .body,
        b"until the end"
    );

    let not_modified = b"HTTP/1.1 304 Not Modified\r\nETag: \"e\"\r\n\r\n";
    let r = ok(read_response(
        &mut Cursor::new(&not_modified[..]),
        &limits,
        false,
    ));
    assert_eq!((r.status, r.body.len()), (304, 0));
}

#[test]
fn rejects_response_smuggling() {
    let limits = Limits::standard();
    let cl_and_te =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello";
    assert!(read_response(&mut Cursor::new(&cl_and_te[..]), &limits, false).is_err());

    let duplicate_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!";
    assert!(read_response(&mut Cursor::new(&duplicate_cl[..]), &limits, false).is_err());

    let repeated_same_cl =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
    assert_eq!(
        ok(read_response(
            &mut Cursor::new(&repeated_same_cl[..]),
            &limits,
            false
        ))
        .body,
        b"hello"
    );
}

#[test]
fn response_bodies_are_bounded() {
    let limits = Limits {
        max_body_bytes: 4,
        ..Limits::standard()
    };
    let by_len = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    assert!(read_response(&mut Cursor::new(&by_len[..]), &limits, false).is_err());
    let to_close = b"HTTP/1.1 200 OK\r\n\r\nhello";
    assert!(read_response(&mut Cursor::new(&to_close[..]), &limits, false).is_err());
}

#[test]
fn writes_responses_with_length_and_close() {
    let mut out = Vec::new();
    ok(write_response(&mut out, &text(404, "Not Found", "nope\n")));
    let written = String::from_utf8_lossy(&out);
    assert!(written.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(written.contains("Content-Length: 5\r\n"));
    assert!(written.contains("Connection: close\r\n"));
    assert!(written.ends_with("\r\n\r\nnope\n"));
}

// == server loop ============================================================

fn start_server() -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        serve(listener, Limits::standard(), |req| {
            text(200, "OK", &format!("{} {}", req.method, req.path))
        })
    });
    port
}

fn raw_request(port: u16, request: &[u8]) -> Response {
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(request));
    ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ))
}

#[test]
fn server_answers_through_the_handler() {
    let port = start_server();
    let r = raw_request(
        port,
        b"GET /index/config.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, &b"GET /index/config.json"[..])
    );
}

#[test]
fn server_refuses_malformed_and_oversized_heads() {
    let port = start_server();
    assert_eq!(raw_request(port, b"GARBAGE\r\n\r\n").status, 400);
    let big = format!(
        "GET / HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(Limits::standard().max_head_bytes)
    );
    assert_eq!(raw_request(port, big.as_bytes()).status, 431);
}

// == fail fast ==============================================================

#[test]
fn a_stalled_upstream_fails_within_the_timeout() {
    // Accepts the connection and never answers, like a suspended process.
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        let held: Vec<TcpStream> = listener.incoming().flatten().collect();
        drop(held);
    });
    let limits = Limits {
        io_timeout: Duration::from_millis(300),
        total_timeout: Duration::from_secs(2),
        ..Limits::standard()
    };
    let tls = ok(TlsClient::with_mozilla_roots());
    let started = Instant::now();
    let result = fetch(&tls, "localhost", port, "/", &[], &limits);
    assert_eq!(result, Err(FetchError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "took {:?}",
        started.elapsed()
    );
}

#[test]
fn an_unreachable_upstream_fails_to_connect() {
    // Nothing listens on port 1. A port bound and dropped here could be taken
    // by a parallel test in between, which then resets the connection.
    let tls = ok(TlsClient::with_mozilla_roots());
    let result = fetch(&tls, "127.0.0.1", 1, "/", &[], &Limits::standard());
    assert!(
        matches!(result, Err(FetchError::Connect(_))),
        "got {result:?}"
    );
}

#[test]
fn each_layer_in_front_waits_longer_than_the_one_behind() {
    let inner = Limits::standard();
    let outer = inner.in_front();
    assert!(outer.io_timeout > inner.io_timeout);
    assert!(outer.total_timeout > inner.total_timeout);
    assert_eq!(
        (
            outer.max_head_bytes,
            outer.max_headers,
            outer.max_body_bytes,
            outer.connect_timeout
        ),
        (
            inner.max_head_bytes,
            inner.max_headers,
            inner.max_body_bytes,
            inner.connect_timeout
        ),
        "only the waiting changes"
    );
}

#[test]
fn chunked_decoding_rejects_truncated_and_oversized_framing() {
    let eof = decode_chunked(&mut Cursor::new(&b""[..]), 1024);
    assert_eq!(
        eof.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::UnexpectedEof)
    );
    let long_trailer = format!("0\r\n{}\r\n\r\n", "x".repeat(4096));
    assert!(decode_chunked(&mut Cursor::new(long_trailer.into_bytes()), 1024).is_err());
}

#[test]
fn a_tls_session_needs_a_valid_server_name() {
    let tls = ok(TlsClient::with_mozilla_roots());
    let sock = ok(TcpListener::bind("127.0.0.1:0"));
    let stream = ok(TcpStream::connect(ok(sock.local_addr())));
    assert!(tls.connect("not a host name!", stream).is_err());
}

#[test]
fn a_post_to_a_closed_port_fails_to_connect() {
    let port = ok(ok(TcpListener::bind("127.0.0.1:0")).local_addr()).port();
    let tls = ok(TlsClient::with_mozilla_roots());
    let result = post_json(&tls, "127.0.0.1", port, "/q", b"{}", &Limits::standard());
    assert!(
        matches!(result, Err(FetchError::Connect(_))),
        "got {result:?}"
    );
}

#[test]
fn a_peer_that_trickles_bytes_hits_the_overall_deadline() {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            // One header byte at a time, each inside the I/O timeout.
            for byte in b"HTTP/1.1 200 OK\r\nX-Slow: yes\r\nX-Slower: yes\r\n".iter() {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }
    });
    let limits = Limits {
        io_timeout: Duration::from_millis(400),
        total_timeout: Duration::from_millis(300),
        ..Limits::standard()
    };
    let result = fetch_plain("127.0.0.1", port, "/", &[], &limits);
    assert!(result.is_err(), "got {result:?}");
}

// == keep-alive on the listeners (E8-S1, spike 005 P11) =====================

fn keepalive_server(limits: Limits) -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || serve(listener, limits, |req| text(200, "OK", &req.path)));
    port
}

/// Send one request and read its answer: the body, and whether the server
/// left the connection open for another.
fn exchange(
    stream: &mut BufReader<TcpStream>,
    request: &str,
    limits: &Limits,
) -> std::io::Result<(String, bool)> {
    stream.get_mut().write_all(request.as_bytes())?;
    let (response, reusable) =
        sluis_core::http::response::read_response_reusable(stream, limits, false)?;
    Ok((
        String::from_utf8_lossy(&response.body).into_owned(),
        reusable,
    ))
}

#[test]
fn a_connection_serves_several_requests() {
    let limits = Limits::standard();
    let port = keepalive_server(limits);
    let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
    for path in ["/a", "/b", "/c"] {
        let (body, open) = ok(exchange(
            &mut conn,
            &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"),
            &limits,
        ));
        assert_eq!((body.as_str(), open), (path, true));
    }
}

#[test]
fn pipelined_requests_are_each_answered() {
    let limits = Limits::standard();
    let port = keepalive_server(limits);
    let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
    ok(conn
        .get_mut()
        .write_all(b"GET /one HTTP/1.1\r\nHost: x\r\n\r\nGET /two HTTP/1.1\r\nHost: x\r\n\r\n"));
    for path in ["/one", "/two"] {
        let (r, _) = ok(sluis_core::http::response::read_response_reusable(
            &mut conn, &limits, false,
        ));
        assert_eq!(r.body, path.as_bytes());
    }
}

#[test]
fn the_request_cap_closes_the_connection() {
    let limits = Limits {
        max_requests_per_conn: 2,
        ..Limits::standard()
    };
    let port = keepalive_server(limits);
    let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
    let request = "GET /x HTTP/1.1\r\nHost: x\r\n\r\n";
    assert!(ok(exchange(&mut conn, request, &limits)).1);
    assert!(
        !ok(exchange(&mut conn, request, &limits)).1,
        "second is the last"
    );
    assert!(exchange(&mut conn, request, &limits).is_err());
}

#[test]
fn connection_close_and_http_1_0_end_the_connection() {
    let limits = Limits::standard();
    let port = keepalive_server(limits);
    for request in [
        "GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        "GET /x HTTP/1.0\r\n\r\n",
    ] {
        let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
        assert!(!ok(exchange(&mut conn, request, &limits)).1, "{request}");
    }
    let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
    let kept = "GET /x HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n";
    assert!(ok(exchange(&mut conn, kept, &limits)).1);
}

#[test]
fn a_refused_request_closes_the_connection() {
    let limits = Limits::standard();
    let port = keepalive_server(limits);
    let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
    let (_, open) = ok(exchange(&mut conn, "NONSENSE\r\n\r\n", &limits));
    assert!(!open);
}

#[test]
fn an_idle_connection_is_closed_after_the_idle_timeout() {
    let limits = Limits {
        keepalive_idle: Duration::from_millis(300),
        ..Limits::standard()
    };
    let port = keepalive_server(limits);
    let mut conn = BufReader::new(ok(TcpStream::connect(("127.0.0.1", port))));
    assert!(
        ok(exchange(
            &mut conn,
            "GET /x HTTP/1.1\r\nHost: x\r\n\r\n",
            &limits
        ))
        .1
    );
    std::thread::sleep(Duration::from_millis(900));
    let mut rest = Vec::new();
    // The server closed: a read ends at once, with nothing more to say.
    ok(std::io::Read::read_to_end(&mut conn, &mut rest));
    assert!(rest.is_empty());
}
