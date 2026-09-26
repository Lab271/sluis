//! Spike 001: a cargo pass-through proxy (issue #1).
//!
//! cargo talks plain HTTP to this proxy on 127.0.0.1; the proxy forwards to the
//! regular crates.io sources over TLS (rustls with the ring provider, webpki
//! roots, ADR-0001). No cache, no policy, no central: the point is to learn the
//! sparse protocol and prove that cargo really goes through the proxy.
//!
//! Routes:
//!   GET /index/config.json                  -> served locally, `dl` points back here
//!   GET /index/<path>                       -> https://index.crates.io/<path>
//!   GET /crates/<name>/<version>/download   -> https://static.crates.io/crates/<name>/<name>-<version>.crate
//!
//! Throwaway by design: one file, one thread per connection, `Connection: close`.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Instant;

const INDEX_HOST: &str = "index.crates.io";
const STATIC_HOST: &str = "static.crates.io";
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
/// Request headers from cargo that are forwarded upstream unchanged.
const FORWARD_REQUEST_HEADERS: [&str; 2] = ["if-none-match", "if-modified-since"];
/// Response headers from upstream that are passed back to cargo.
const FORWARD_RESPONSE_HEADERS: [&str; 4] = ["content-type", "etag", "last-modified", "cache-control"];

// == request parsing ===========================================================

#[derive(Debug, PartialEq)]
struct RequestHead {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.headers, name)
    }
}

fn header_value<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Parse an HTTP/1.x request head (request line + headers, without the final blank line).
fn parse_request_head(head: &str) -> Result<RequestHead, String> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or("empty request")?;
    let mut parts = request_line.split(' ');
    let method = parts.next().filter(|m| !m.is_empty()).ok_or("missing method")?;
    let path = parts.next().filter(|p| p.starts_with('/')).ok_or("missing or invalid path")?;
    let version = parts.next().ok_or("missing HTTP version")?;
    if parts.next().is_some() || !(version == "HTTP/1.1" || version == "HTTP/1.0") {
        return Err(format!("unsupported request line: {request_line}"));
    }
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if headers.len() == MAX_HEADERS {
            return Err("too many headers".into());
        }
        let (name, value) = line.split_once(':').ok_or_else(|| format!("malformed header: {line}"))?;
        if name.is_empty() || name.contains(' ') {
            return Err(format!("malformed header name: {name}"));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(RequestHead { method: method.to_string(), path: path.to_string(), headers })
}

/// Read a request head from a client, bounded by MAX_HEAD_BYTES.
fn read_request_head<R: BufRead>(reader: &mut R) -> Result<String, String> {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before end of request head".into());
        }
        if head.len() + line.len() > MAX_HEAD_BYTES {
            return Err("request head too large".into());
        }
        if line == "\r\n" || line == "\n" {
            return Ok(head.trim_end().to_string());
        }
        head.push_str(&line);
    }
}

// == routing ===================================================================

#[derive(Debug, PartialEq)]
enum Route {
    /// The sparse registry's config.json, served locally.
    Config,
    /// An upstream fetch: host and path.
    Upstream { host: &'static str, path: String },
    NotFound,
}

fn is_index_path_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '/'
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn is_version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+'
}

/// Map a request path to a route. Only a strict character set is accepted, so
/// nothing like `..`, `%2e` or a query string can reach the upstream URL.
fn route(path: &str) -> Route {
    if path == "/index/config.json" {
        return Route::Config;
    }
    if let Some(rest) = path.strip_prefix("/index/") {
        let valid = !rest.is_empty()
            && rest.chars().all(is_index_path_char)
            && rest.split('/').all(|seg| !seg.is_empty());
        if valid {
            return Route::Upstream { host: INDEX_HOST, path: format!("/{rest}") };
        }
        return Route::NotFound;
    }
    if let Some(rest) = path.strip_prefix("/crates/") {
        let segs: Vec<&str> = rest.split('/').collect();
        if let [name, version, "download"] = segs.as_slice() {
            let valid = !name.is_empty()
                && !version.is_empty()
                && name.chars().all(is_name_char)
                && version.chars().all(is_version_char)
                && !version.starts_with('.');
            if valid {
                return Route::Upstream {
                    host: STATIC_HOST,
                    path: format!("/crates/{name}/{name}-{version}.crate"),
                };
            }
        }
    }
    Route::NotFound
}

/// The sparse registry config: downloads come back to this proxy, `api` stays crates.io.
fn config_json(port: u16) -> String {
    format!(r#"{{"dl":"http://127.0.0.1:{port}/crates","api":"https://crates.io"}}"#)
}

// == upstream client ===========================================================

struct UpstreamResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Parse a response status line like `HTTP/1.1 200 OK`.
fn parse_status_line(line: &str) -> Result<(u16, String), String> {
    let mut parts = line.trim_end().splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unexpected status line: {line}"));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad status code in: {line}"))?;
    Ok((status, parts.next().unwrap_or("").to_string()))
}

/// Decode a chunked transfer-encoded body (RFC 9112 §7.1). Trailers are read and ignored.
fn decode_chunked<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in chunk size"));
        }
        let size_hex = size_line.trim_end().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("bad chunk size: {size_hex:?}")))?;
        if size == 0 {
            // Trailer section: lines until an empty one.
            loop {
                let mut trailer = String::new();
                if reader.read_line(&mut trailer)? == 0 || trailer.trim_end().is_empty() {
                    return Ok(body);
                }
            }
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..])?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing CRLF after chunk"));
        }
    }
}

/// Read a response body until EOF, tolerating a peer that closes without close_notify.
fn read_to_close<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    match reader.read_to_end(&mut body) {
        Ok(_) => Ok(body),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(body),
        Err(e) => Err(e),
    }
}

fn read_response<R: BufRead>(reader: &mut R, head_only: bool) -> Result<UpstreamResponse, String> {
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|e| e.to_string())?;
    let (status, reason) = parse_status_line(&status_line)?;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("eof in response headers".into());
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.to_string(), v.trim().to_string()));
        }
    }
    let no_body = head_only || status == 304 || status == 204 || (100..200).contains(&status);
    let body = if no_body {
        Vec::new()
    } else if header_value(&headers, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        decode_chunked(reader).map_err(|e| e.to_string())?
    } else if let Some(len) = header_value(&headers, "content-length") {
        let len: usize = len.parse().map_err(|_| format!("bad content-length: {len}"))?;
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
        body
    } else {
        read_to_close(reader).map_err(|e| e.to_string())?
    };
    Ok(UpstreamResponse { status, reason, headers, body })
}

fn fetch_upstream(
    tls: &Arc<rustls::ClientConfig>,
    host: &'static str,
    path: &str,
    forward: &[(String, String)],
) -> Result<UpstreamResponse, String> {
    let server_name = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::clone(tls), server_name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect((host, 443)).map_err(|e| format!("connect {host}: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sluis-spike-001\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    for (k, v) in forward {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(|e| format!("write {host}: {e}"))?;
    let mut reader = BufReader::new(stream);
    read_response(&mut reader, false)
}

// == serving ===================================================================

fn write_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
    client.write_all(head.as_bytes())?;
    client.write_all(body)?;
    client.flush()
}

fn handle(mut client: TcpStream, tls: Arc<rustls::ClientConfig>, port: u16, verbose: bool) {
    let started = Instant::now();
    let head = {
        let mut reader = BufReader::new(&client);
        read_request_head(&mut reader)
    };
    let request = match head.and_then(|h| parse_request_head(&h)) {
        Ok(r) => r,
        Err(e) => {
            println!("--- bad request: {e}");
            let _ = write_response(&mut client, 400, "Bad Request", &[], b"bad request\n");
            return;
        }
    };
    if verbose {
        for (k, v) in &request.headers {
            println!("    > {k}: {v}");
        }
    }
    if request.method != "GET" {
        println!("{} {} -> 405", request.method, request.path);
        let _ = write_response(&mut client, 405, "Method Not Allowed", &[], b"only GET\n");
        return;
    }
    match route(&request.path) {
        Route::Config => {
            let body = config_json(port);
            let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            let _ = write_response(&mut client, 200, "OK", &headers, body.as_bytes());
            println!("GET {} -> 200 local {}B {}ms", request.path, body.len(), started.elapsed().as_millis());
        }
        Route::Upstream { host, path } => {
            let forward: Vec<(String, String)> = FORWARD_REQUEST_HEADERS
                .iter()
                .filter_map(|name| request.header(name).map(|v| (name.to_string(), v.to_string())))
                .collect();
            match fetch_upstream(&tls, host, &path, &forward) {
                Ok(resp) => {
                    if verbose {
                        for (k, v) in &resp.headers {
                            println!("    < {k}: {v}");
                        }
                    }
                    let headers: Vec<(String, String)> = resp
                        .headers
                        .iter()
                        .filter(|(k, _)| FORWARD_RESPONSE_HEADERS.iter().any(|f| k.eq_ignore_ascii_case(f)))
                        .cloned()
                        .collect();
                    let _ = write_response(&mut client, resp.status, &resp.reason, &headers, &resp.body);
                    println!(
                        "GET {} -> {} https://{host}{path} {}B {}ms",
                        request.path,
                        resp.status,
                        resp.body.len(),
                        started.elapsed().as_millis()
                    );
                }
                Err(e) => {
                    println!("GET {} -> 502 https://{host}{path}: {e}", request.path);
                    let _ = write_response(&mut client, 502, "Bad Gateway", &[], b"upstream error\n");
                }
            }
        }
        Route::NotFound => {
            println!("GET {} -> 404", request.path);
            let _ = write_response(&mut client, 404, "Not Found", &[], b"not found\n");
        }
    }
}

// == main ======================================================================

fn parse_args(args: &[String]) -> Result<(u16, bool), String> {
    let mut port = 7271;
    let mut verbose = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let value = args.get(i + 1).ok_or("--port needs a value")?;
                port = value.parse().map_err(|_| format!("invalid port: {value}"))?;
                i += 2;
            }
            "--verbose" | "-v" => {
                verbose = true;
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok((port, verbose))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (port, verbose) = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("spike-001-proxy: {e}\nusage: spike-001-proxy [--port N] [--verbose]");
            std::process::exit(2);
        }
    };
    let tls = match tls_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("spike-001-proxy: tls setup failed: {e}");
            std::process::exit(1);
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("spike-001-proxy: cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    println!("spike-001-proxy listening on http://127.0.0.1:{port}/index/ (Ctrl-C to stop)");
    for stream in listener.incoming() {
        match stream {
            Ok(client) => {
                let tls = Arc::clone(&tls);
                std::thread::spawn(move || handle(client, tls, port, verbose));
            }
            Err(e) => println!("--- accept failed: {e}"),
        }
    }
}

// == tests =====================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn config_route_is_local() {
        assert_eq!(route("/index/config.json"), Route::Config);
        assert_eq!(config_json(7271), r#"{"dl":"http://127.0.0.1:7271/crates","api":"https://crates.io"}"#);
    }

    #[test]
    fn index_paths_map_to_index_host() {
        assert_eq!(route("/index/it/oa/itoa"), Route::Upstream { host: INDEX_HOST, path: "/it/oa/itoa".into() });
        assert_eq!(route("/index/1/a"), Route::Upstream { host: INDEX_HOST, path: "/1/a".into() });
        assert_eq!(route("/index/3/c/cfg"), Route::Upstream { host: INDEX_HOST, path: "/3/c/cfg".into() });
    }

    #[test]
    fn downloads_map_to_static_host() {
        assert_eq!(
            route("/crates/cfg-if/1.0.0/download"),
            Route::Upstream { host: STATIC_HOST, path: "/crates/cfg-if/cfg-if-1.0.0.crate".into() }
        );
        assert_eq!(
            route("/crates/foo/1.2.3-rc.1+build.5/download"),
            Route::Upstream { host: STATIC_HOST, path: "/crates/foo/foo-1.2.3-rc.1+build.5.crate".into() }
        );
    }

    #[test]
    fn hostile_paths_are_not_found() {
        for p in [
            "/index/",
            "/index/../etc/passwd",
            "/index/it//itoa",
            "/index/it/oa/itoa?x=1",
            "/index/%2e%2e/x",
            "/index/IT/OA/ITOA",
            "/crates/foo/../download",
            "/crates/foo/1.0.0/download/extra",
            "/crates//1.0.0/download",
            "/crates/foo/.1/download",
            "/other",
        ] {
            assert_eq!(route(p), Route::NotFound, "path {p} should be refused");
        }
    }

    #[test]
    fn parses_a_cargo_request_head() {
        let head = "GET /index/it/oa/itoa HTTP/1.1\r\nHost: 127.0.0.1:7271\r\nIf-None-Match: \"abc\"";
        let r = parse_request_head(head).unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/index/it/oa/itoa");
        assert_eq!(r.header("if-none-match"), Some("\"abc\""));
        assert_eq!(r.header("HOST"), Some("127.0.0.1:7271"));
    }

    #[test]
    fn rejects_malformed_request_heads() {
        for head in ["", "GET", "GET index HTTP/1.1", "GET / HTTP/2", "GET / HTTP/1.1 extra", "GET / HTTP/1.1\r\nnocolon"] {
            assert!(parse_request_head(head).is_err(), "head {head:?} should be rejected");
        }
    }

    #[test]
    fn request_head_is_bounded() {
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD_BYTES));
        assert!(read_request_head(&mut Cursor::new(big)).is_err());
        let ok = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(read_request_head(&mut Cursor::new(ok)).unwrap(), "GET / HTTP/1.1\r\nHost: x");
    }

    #[test]
    fn decodes_chunked_bodies() {
        let raw = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nTrailer: x\r\n\r\n";
        assert_eq!(decode_chunked(&mut Cursor::new(&raw[..])).unwrap(), b"Wikipedia");
        assert!(decode_chunked(&mut Cursor::new(&b"zz\r\n"[..])).is_err());
        assert!(decode_chunked(&mut Cursor::new(&b"4\r\nWikiXX"[..])).is_err());
    }

    #[test]
    fn reads_responses_by_length_chunked_and_304() {
        let by_len = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"e\"\r\n\r\nhello";
        let r = read_response(&mut Cursor::new(&by_len[..]), false).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
        assert_eq!(header_value(&r.headers, "etag"), Some("\"e\""));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert_eq!(read_response(&mut Cursor::new(&chunked[..]), false).unwrap().body, b"abc");

        let not_modified = b"HTTP/1.1 304 Not Modified\r\nETag: \"e\"\r\n\r\n";
        let r = read_response(&mut Cursor::new(&not_modified[..]), false).unwrap();
        assert_eq!((r.status, r.body.len()), (304, 0));
    }

    #[test]
    fn parses_arguments() {
        assert_eq!(parse_args(&[]).unwrap(), (7271, false));
        let args: Vec<String> = ["--port", "8000", "-v"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_args(&args).unwrap(), (8000, true));
        assert!(parse_args(&["--port".to_string()]).is_err());
        assert!(parse_args(&["--bogus".to_string()]).is_err());
    }
}
