//! Spike 002: an npm pass-through proxy (issue #16).
//!
//! npm talks plain HTTP to this proxy on 127.0.0.1; the proxy forwards to
//! registry.npmjs.org over TLS (rustls with the ring provider, webpki roots,
//! ADR-0001). No cache, no policy: the point is to learn what npm needs that
//! cargo didn't, above all rewriting the tarball URLs in the metadata.
//!
//! Routes (everything is forwarded to https://registry.npmjs.org/<same path>):
//!   GET /<name>                       metadata (packument), tarball URLs rewritten
//!   GET /@scope%2f<name> or /@scope/<name>   scoped metadata, rewritten
//!   GET /<name>/-/<file>.tgz          tarball, passed through unchanged
//!   anything else (e.g. npm audit's POST) is logged and refused
//!
//! Throwaway by design: one file, one thread per connection, `Connection: close`.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Instant;

const UPSTREAM_HOST: &str = "registry.npmjs.org";
const UPSTREAM_BASE: &[u8] = b"https://registry.npmjs.org/";
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
/// Request headers from npm that are forwarded upstream unchanged.
const FORWARD_REQUEST_HEADERS: [&str; 3] = ["accept", "if-none-match", "if-modified-since"];
/// Response headers from upstream that are passed back to npm.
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
    /// Package metadata (packument): forwarded, tarball URLs rewritten on the way back.
    Metadata { upstream_path: String },
    /// A tarball: forwarded unchanged.
    Tarball { upstream_path: String },
    NotFound,
}

/// Characters npm package names may contain, plus the scope marker.
fn is_name_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.' || c == '_' || c == '~'
}

/// A package name: `name` or `@scope/name`, with the slash possibly encoded as `%2f`.
/// Returns the canonical upstream form (`@scope%2fname`, as the registry expects).
fn parse_package_name(raw: &str) -> Option<String> {
    let decoded = raw.replace("%2f", "/").replace("%2F", "/");
    let (scope, name) = match decoded.strip_prefix('@') {
        Some(rest) => {
            let (scope, name) = rest.split_once('/')?;
            (Some(scope), name)
        }
        None => (None, decoded.as_str()),
    };
    let valid = |s: &str| !s.is_empty() && !s.starts_with('.') && s.chars().all(is_name_char);
    if !valid(name) || scope.is_some_and(|s| !valid(s)) {
        return None;
    }
    Some(match scope {
        Some(s) => format!("@{s}%2f{name}"),
        None => name.to_string(),
    })
}

/// Map a request path to a route. Only strict package names and tarball file names
/// are accepted, so nothing like `..`, a query string or an arbitrary path reaches upstream.
fn route(path: &str) -> Route {
    let Some(rest) = path.strip_prefix('/') else { return Route::NotFound };
    if rest.is_empty() || rest.contains('?') || rest.contains("..") {
        return Route::NotFound;
    }
    // Tarball: <name>/-/<file>.tgz, or @scope/<name>/-/<file>.tgz
    if let Some((pkg, file)) = rest.split_once("/-/") {
        let file_ok = file.ends_with(".tgz")
            && !file.contains('/')
            && file.chars().all(|c| is_name_char(c) || c == '+');
        return match (parse_package_name(pkg), file_ok) {
            // The registry serves scoped tarballs under the unencoded `@scope/name` path.
            (Some(name), true) => Route::Tarball {
                upstream_path: format!("/{}/-/{file}", name.replace("%2f", "/")),
            },
            _ => Route::NotFound,
        };
    }
    match parse_package_name(rest) {
        Some(name) => Route::Metadata { upstream_path: format!("/{name}") },
        None => Route::NotFound,
    }
}

/// Rewrite every `https://registry.npmjs.org/` in a metadata body to point at this proxy.
/// Plain byte replacement: no JSON parser needed (ADR-0001). Returns the new body and the
/// number of replacements made.
fn rewrite_registry_urls(body: &[u8], proxy_base: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(body.len());
    let mut count = 0;
    let mut i = 0;
    while i < body.len() {
        if body[i..].starts_with(UPSTREAM_BASE) {
            out.extend_from_slice(proxy_base);
            i += UPSTREAM_BASE.len();
            count += 1;
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    (out, count)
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

fn read_response<R: BufRead>(reader: &mut R) -> Result<UpstreamResponse, String> {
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
    let no_body = status == 304 || status == 204 || (100..200).contains(&status);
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
    path: &str,
    forward: &[(String, String)],
) -> Result<UpstreamResponse, String> {
    let server_name = rustls::pki_types::ServerName::try_from(UPSTREAM_HOST).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::clone(tls), server_name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect((UPSTREAM_HOST, 443)).map_err(|e| format!("connect {UPSTREAM_HOST}: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {UPSTREAM_HOST}\r\nUser-Agent: sluis-spike-002\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    for (k, v) in forward {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(|e| format!("write {UPSTREAM_HOST}: {e}"))?;
    let mut reader = BufReader::new(stream);
    read_response(&mut reader)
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

fn handle(mut client: TcpStream, tls: Arc<rustls::ClientConfig>, port: u16, verbose: bool, rewrite_urls: bool) {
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
        // npm audit POSTs to /-/npm/v1/security/advisories/bulk: logged, not forwarded.
        println!("{} {} -> 405 (not forwarded)", request.method, request.path);
        let _ = write_response(&mut client, 405, "Method Not Allowed", &[], b"spike 002 forwards GET only\n");
        return;
    }
    let (upstream_path, rewrite) = match route(&request.path) {
        Route::Metadata { upstream_path } => (upstream_path, true),
        Route::Tarball { upstream_path } => (upstream_path, false),
        Route::NotFound => {
            println!("GET {} -> 404", request.path);
            let _ = write_response(&mut client, 404, "Not Found", &[], b"not found\n");
            return;
        }
    };
    let forward: Vec<(String, String)> = FORWARD_REQUEST_HEADERS
        .iter()
        .filter_map(|name| request.header(name).map(|v| (name.to_string(), v.to_string())))
        .collect();
    match fetch_upstream(&tls, &upstream_path, &forward) {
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
            let proxy_base = format!("http://127.0.0.1:{port}/");
            let (body, rewrites) = if rewrite && rewrite_urls && resp.status == 200 {
                rewrite_registry_urls(&resp.body, proxy_base.as_bytes())
            } else {
                (resp.body, 0)
            };
            let _ = write_response(&mut client, resp.status, &resp.reason, &headers, &body);
            let kind = if rewrite { "meta" } else { "tgz " };
            let accept = request.header("accept").map(abbreviate_accept).unwrap_or("-");
            println!(
                "GET {} -> {} {kind} https://{UPSTREAM_HOST}{upstream_path} {}B {} rewrites accept={accept} {}ms",
                request.path,
                resp.status,
                body.len(),
                rewrites,
                started.elapsed().as_millis()
            );
        }
        Err(e) => {
            println!("GET {} -> 502 https://{UPSTREAM_HOST}{upstream_path}: {e}", request.path);
            let _ = write_response(&mut client, 502, "Bad Gateway", &[], b"upstream error\n");
        }
    }
}

/// Short label for the Accept header npm sent, for the log.
fn abbreviate_accept(accept: &str) -> &str {
    if accept.contains("application/vnd.npm.install-v1+json") {
        "abbreviated"
    } else {
        "full"
    }
}

// == main ======================================================================

/// Command-line options: port, verbose logging, and whether to rewrite tarball URLs.
#[derive(Debug, PartialEq)]
struct Options {
    port: u16,
    verbose: bool,
    rewrite_urls: bool,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut port = 7272;
    let mut verbose = false;
    let mut rewrite_urls = true;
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
            "--no-rewrite" => {
                rewrite_urls = false;
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Options { port, verbose, rewrite_urls })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Options { port, verbose, rewrite_urls } = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("spike-002-npm-proxy: {e}\nusage: spike-002-npm-proxy [--port N] [--verbose] [--no-rewrite]");
            std::process::exit(2);
        }
    };
    let tls = match tls_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("spike-002-npm-proxy: tls setup failed: {e}");
            std::process::exit(1);
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("spike-002-npm-proxy: cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    let mode = if rewrite_urls { "rewriting tarball URLs" } else { "not rewriting (--no-rewrite)" };
    println!("spike-002-npm-proxy listening on http://127.0.0.1:{port}/, {mode} (Ctrl-C to stop)");
    for stream in listener.incoming() {
        match stream {
            Ok(client) => {
                let tls = Arc::clone(&tls);
                std::thread::spawn(move || handle(client, tls, port, verbose, rewrite_urls));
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
    fn plain_and_scoped_metadata_routes() {
        assert_eq!(route("/ms"), Route::Metadata { upstream_path: "/ms".into() });
        assert_eq!(
            route("/@isaacs%2fstring-locale-compare"),
            Route::Metadata { upstream_path: "/@isaacs%2fstring-locale-compare".into() }
        );
        // Unencoded and upper-case-encoded slashes normalize to the registry's form.
        assert_eq!(route("/@isaacs/string-locale-compare"), route("/@isaacs%2fstring-locale-compare"));
        assert_eq!(route("/@isaacs%2Fstring-locale-compare"), route("/@isaacs%2fstring-locale-compare"));
    }

    #[test]
    fn tarball_routes() {
        assert_eq!(route("/ms/-/ms-2.1.3.tgz"), Route::Tarball { upstream_path: "/ms/-/ms-2.1.3.tgz".into() });
        assert_eq!(
            route("/@isaacs/string-locale-compare/-/string-locale-compare-1.1.0.tgz"),
            Route::Tarball {
                upstream_path: "/@isaacs/string-locale-compare/-/string-locale-compare-1.1.0.tgz".into()
            }
        );
        assert_eq!(
            route("/foo/-/foo-1.0.0-rc.1+build.5.tgz"),
            Route::Tarball { upstream_path: "/foo/-/foo-1.0.0-rc.1+build.5.tgz".into() }
        );
    }

    #[test]
    fn hostile_paths_are_not_found() {
        for p in [
            "/",
            "/../etc/passwd",
            "/ms?write=true",
            "/MS",
            "/.hidden",
            "/@/name",
            "/@scope/",
            "/@scope%2f",
            "/ms/-/../../x.tgz",
            "/ms/-/ms-2.1.3.zip",
            "/ms/-/sub/ms-2.1.3.tgz",
            "/-/npm/v1/security/advisories/bulk",
            "/a/b",
        ] {
            assert_eq!(route(p), Route::NotFound, "path {p} should be refused");
        }
    }

    #[test]
    fn rewrites_every_registry_url() {
        let body = br#"{"dist":{"tarball":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"},"x":"https://registry.npmjs.org/"}"#;
        let (out, n) = rewrite_registry_urls(body, b"http://127.0.0.1:7272/");
        assert_eq!(n, 2);
        assert_eq!(
            out,
            br#"{"dist":{"tarball":"http://127.0.0.1:7272/ms/-/ms-2.1.3.tgz"},"x":"http://127.0.0.1:7272/"}"#.to_vec()
        );
        let (same, none) = rewrite_registry_urls(b"https://example.org/x", b"http://127.0.0.1:7272/");
        assert_eq!((same, none), (b"https://example.org/x".to_vec(), 0));
    }

    #[test]
    fn parses_an_npm_request_head() {
        let head = "GET /ms HTTP/1.1\r\nAccept: application/vnd.npm.install-v1+json; q=1.0\r\nHost: 127.0.0.1:7272";
        let r = parse_request_head(head).unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), ("GET", "/ms"));
        assert_eq!(abbreviate_accept(r.header("accept").unwrap()), "abbreviated");
    }

    #[test]
    fn rejects_malformed_request_heads_and_bounds_size() {
        for head in ["", "GET", "GET ms HTTP/1.1", "GET / HTTP/2", "GET / HTTP/1.1\r\nnocolon"] {
            assert!(parse_request_head(head).is_err(), "head {head:?} should be rejected");
        }
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD_BYTES));
        assert!(read_request_head(&mut Cursor::new(big)).is_err());
    }

    #[test]
    fn reads_responses_by_length_chunked_and_304() {
        let by_len = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(read_response(&mut Cursor::new(&by_len[..])).unwrap().body, b"hello");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert_eq!(read_response(&mut Cursor::new(&chunked[..])).unwrap().body, b"abc");
        let not_modified = b"HTTP/1.1 304 Not Modified\r\nETag: \"e\"\r\n\r\n";
        assert_eq!(read_response(&mut Cursor::new(&not_modified[..])).unwrap().status, 304);
    }

    #[test]
    fn parses_arguments() {
        assert_eq!(parse_args(&[]).unwrap(), Options { port: 7272, verbose: false, rewrite_urls: true });
        let args: Vec<String> = ["--port", "8000", "-v", "--no-rewrite"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_args(&args).unwrap(), Options { port: 8000, verbose: true, rewrite_urls: false });
        assert!(parse_args(&["--bogus".to_string()]).is_err());
    }
}
