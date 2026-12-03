//! HTTP core (E1-S2): parsers, limits, chunked decoding, the server loop, and
//! fail-fast behaviour against a stalled upstream.

use sluis_core::http::Limits;
use sluis_core::http::chunked::decode_chunked;
use sluis_core::http::client::{FetchError, fetch, fetch_plain, post_json};
use sluis_core::http::request::{HeadError, parse_request_head, read_request_head};
use sluis_core::http::response::{Response, parse_status_line, read_response, write_response};
use sluis_core::http::server::{serve, text};
use sluis_core::http::tls::TlsClient;
use std::io::{BufReader, Cursor, Read, Write};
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

fn server_with(limits: Limits) -> u16 {
    let listener = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(listener.local_addr()).port();
    std::thread::spawn(move || {
        serve(listener, limits, |req| {
            text(200, "OK", &format!("{} {}", req.method, req.path))
        })
    });
    port
}

fn connection_header(r: &Response) -> Option<&str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .map(|(_, v)| v.as_str())
}

#[test]
fn keep_alive_serves_several_requests_on_one_connection() {
    let port = start_server();
    let stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let mut writer = ok(stream.try_clone());
    let mut reader = BufReader::new(stream);
    for path in ["/a", "/b", "/c"] {
        ok(writer.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()));
        let r = ok(read_response(&mut reader, &Limits::standard(), false));
        assert_eq!(r.body, format!("GET {path}").into_bytes());
        assert_eq!(connection_header(&r), Some("keep-alive"));
    }
}

#[test]
fn keep_alive_ends_on_connection_close_http_1_0_and_the_request_cap() {
    let port = start_server();
    let r = raw_request(port, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert_eq!(connection_header(&r), Some("close"));
    let r = raw_request(port, b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(connection_header(&r), Some("close"));

    let port = server_with(Limits {
        max_requests_per_connection: 2,
        ..Limits::standard()
    });
    let stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let mut writer = ok(stream.try_clone());
    let mut reader = BufReader::new(stream);
    let mut seen = Vec::new();
    for _ in 0..2 {
        ok(writer.write_all(b"GET / HTTP/1.1\r\n\r\n"));
        let r = ok(read_response(&mut reader, &Limits::standard(), false));
        seen.push(connection_header(&r).map(str::to_string));
    }
    assert_eq!(
        seen,
        vec![Some("keep-alive".to_string()), Some("close".to_string())]
    );
}

#[test]
fn an_idle_keep_alive_connection_is_closed() {
    let port = server_with(Limits {
        idle_timeout: Duration::from_millis(200),
        ..Limits::standard()
    });
    let stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let mut writer = ok(stream.try_clone());
    let mut reader = BufReader::new(stream);
    ok(writer.write_all(b"GET / HTTP/1.1\r\n\r\n"));
    ok(read_response(&mut reader, &Limits::standard(), false));
    let mut rest = Vec::new();
    ok(reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(3))));
    // The server closes without another answer.
    assert_eq!(ok(reader.read_to_end(&mut rest)), 0);
}

// == the request deadline and the line bound (#316) ==========================

/// Read what the server sends back until it closes or `within` passes; the
/// time taken, and whether the server was the one to close.
fn until_closed(stream: &mut TcpStream, within: Duration) -> (Duration, bool, String) {
    let started = Instant::now();
    ok(stream.set_read_timeout(Some(Duration::from_millis(100))));
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while started.elapsed() < within {
        match stream.read(&mut buf) {
            Ok(0) => {
                let text = String::from_utf8_lossy(&got).into_owned();
                return (started.elapsed(), true, text);
            }
            Ok(n) => got.extend_from_slice(buf.get(..n).unwrap_or_default()),
            Err(_) => {}
        }
    }
    (
        started.elapsed(),
        false,
        String::from_utf8_lossy(&got).into_owned(),
    )
}

#[test]
fn a_request_dripped_in_slowly_is_cut_at_the_deadline() {
    // Each read is well inside `io_timeout`, so only the deadline can end this.
    let port = server_with(Limits {
        io_timeout: Duration::from_millis(500),
        request_timeout: Some(Duration::from_millis(400)),
        ..Limits::standard()
    });
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(b"GET / HTTP/1.1\r\nX-Slow: "));
    let started = Instant::now();
    let mut cut = false;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(100));
        if stream.write_all(b"a").is_err() {
            cut = true;
            break;
        }
        let mut probe = [0u8; 1];
        ok(stream.set_read_timeout(Some(Duration::from_millis(1))));
        if matches!(stream.read(&mut probe), Ok(0)) {
            cut = true;
            break;
        }
    }
    assert!(cut, "the server never let go of a dripping request");
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "cut after {:?}",
        started.elapsed()
    );
}

#[test]
fn with_no_deadline_a_drip_is_not_cut() {
    // What `Limits::standard()` has always done: the proxy listeners keep it.
    let port = server_with(Limits {
        io_timeout: Duration::from_millis(500),
        ..Limits::standard()
    });
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    ok(stream.write_all(b"GET / HTTP/1.1\r\nX-Slow: "));
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(100));
        ok(stream.write_all(b"a"));
    }
    ok(stream.write_all(b"\r\n\r\n"));
    let r = ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ));
    assert_eq!(r.status, 200);
}

#[test]
fn a_request_that_arrives_within_the_deadline_is_served() {
    let port = server_with(Limits {
        request_timeout: Some(Duration::from_secs(5)),
        ..Limits::standard()
    });
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    for part in [&b"GET /slow HT"[..], b"TP/1.1\r\nHo", b"st: x\r\n\r\n"] {
        ok(stream.write_all(part));
        std::thread::sleep(Duration::from_millis(100));
    }
    let r = ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ));
    assert_eq!((r.status, r.body), (200, b"GET /slow".to_vec()));
}

#[test]
fn the_deadline_runs_from_a_requests_first_byte_not_from_the_connection() {
    // Idle between requests for longer than the deadline: the second request
    // still gets its own full deadline, and the idle wait is `idle_timeout`'s.
    let port = server_with(Limits {
        request_timeout: Some(Duration::from_millis(400)),
        idle_timeout: Duration::from_secs(5),
        ..Limits::standard()
    });
    let stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let mut writer = ok(stream.try_clone());
    let mut reader = BufReader::new(stream);
    for path in ["/a", "/b"] {
        ok(writer.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()));
        let r = ok(read_response(&mut reader, &Limits::standard(), false));
        assert_eq!(r.body, format!("GET {path}").into_bytes());
        std::thread::sleep(Duration::from_millis(700));
    }
}

#[test]
fn a_connection_that_sends_nothing_is_closed_without_an_answer() {
    let port = server_with(Limits {
        io_timeout: Duration::from_millis(200),
        request_timeout: Some(Duration::from_secs(5)),
        ..Limits::standard()
    });
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    let (took, closed, said) = until_closed(&mut stream, Duration::from_secs(3));
    assert!(closed, "still open after {took:?}");
    assert!(said.is_empty(), "{said}");
}

#[test]
fn one_endless_header_line_is_refused_at_the_head_bound() {
    let port = server_with(Limits {
        max_head_bytes: 1024,
        ..Limits::standard()
    });
    let mut stream = ok(TcpStream::connect(("127.0.0.1", port)));
    // No newline, far past the bound: the server answers once it has seen
    // the bound, without waiting for the line to end.
    ok(stream.write_all(b"GET /"));
    ok(stream.write_all(&vec![b'A'; 4096]));
    let r = ok(read_response(
        &mut BufReader::new(stream),
        &Limits::standard(),
        false,
    ));
    assert_eq!(r.status, 431);
}

#[test]
fn a_head_line_exactly_at_the_bound_still_parses() {
    // "GET / HTTP/1.1\r\n" is 16 bytes and the blank line ends the head at 18.
    let limits = Limits {
        max_head_bytes: 18,
        ..Limits::standard()
    };
    let at = ok(read_request_head(
        &mut Cursor::new(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        &limits,
    ));
    assert_eq!(at, "GET / HTTP/1.1");
    let over = read_request_head(
        &mut Cursor::new(b"GET /x HTTP/1.1\r\n\r\n".to_vec()),
        &limits,
    );
    assert_eq!(over, Err(HeadError::TooLarge));
}

#[test]
fn the_web_listener_is_small_and_bounded() {
    let web = Limits::web();
    let standard = Limits::standard();
    assert!(web.request_timeout.is_some());
    assert!(standard.request_timeout.is_none());
    assert!(web.max_body_bytes < standard.max_body_bytes);
    assert!(web.max_connections < standard.max_connections);
    assert!(web.io_timeout <= standard.io_timeout);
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
