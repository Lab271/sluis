//! Spike 005: a PyPI pass-through proxy for uv and pip (issue #43).
//!
//! uv and pip talk plain HTTP to this proxy on 127.0.0.1; the proxy forwards to
//! pypi.org (the Simple API) and files.pythonhosted.org (the files) over TLS
//! (rustls with the ring provider, webpki roots, ADR-0001). No cache, no policy:
//! the point is to learn what Python needs that cargo and npm didn't, above all
//! rewriting the absolute file URLs, which live on a second host.
//!
//! Routes:
//!   GET /simple/<name>/                 project page (JSON, PEP 691, or HTML, PEP 503),
//!                                       forwarded to https://pypi.org/simple/<normalized>/,
//!                                       file URLs rewritten to /files/…
//!   GET /files/packages/<aa>/<bb>/<hash>/<file>
//!                                       a wheel, sdist or `.metadata` file (PEP 658),
//!                                       forwarded to https://files.pythonhosted.org/packages/…
//!   anything else is logged and refused
//!
//! Throwaway by design: one file, one thread per connection, `Connection: close`.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Instant;

const INDEX_HOST: &str = "pypi.org";
const FILES_HOST: &str = "files.pythonhosted.org";
const FILES_BASE: &[u8] = b"https://files.pythonhosted.org/";
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
/// Request headers from uv/pip that are forwarded upstream unchanged.
const FORWARD_REQUEST_HEADERS: [&str; 3] = ["accept", "if-none-match", "if-modified-since"];
/// Response headers from upstream that are passed back to uv/pip.
const FORWARD_RESPONSE_HEADERS: [&str; 4] = ["content-type", "etag", "last-modified", "cache-control"];
/// File suffixes the Simple API links to: wheels and sdists.
const DIST_SUFFIXES: [&str; 3] = [".whl", ".tar.gz", ".zip"];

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
    // A CONNECT target is `host:port`, not a path: accepted only so the log can
    // name the host a client tried to tunnel to (HTTPS_PROXY); never forwarded.
    let path = parts
        .next()
        .filter(|p| p.starts_with('/') || (method == "CONNECT" && !p.is_empty()))
        .ok_or("missing or invalid path")?;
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
    /// A project page on pypi.org: forwarded, file URLs rewritten on the way back.
    Index { upstream_path: String },
    /// A file on files.pythonhosted.org: forwarded unchanged. `metadata` marks a
    /// PEP 658 `.metadata` file rather than the distribution itself.
    File { upstream_path: String, metadata: bool },
    NotFound,
}

/// A project name normalized per PEP 503: lower case, runs of `-`, `_` and `.`
/// collapsed to one `-`. Refuses anything that isn't a valid PEP 508 name
/// (ASCII letters, digits, `-`, `_`, `.`, starting and ending alphanumeric).
fn normalize_name(raw: &str) -> Option<String> {
    let valid_chars = raw.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let ends_ok = raw.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && raw.chars().last().is_some_and(|c| c.is_ascii_alphanumeric());
    if !valid_chars || !ends_ok {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut in_separator = false;
    for c in raw.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !in_separator {
                out.push('-');
            }
            in_separator = true;
        } else {
            out.push(c.to_ascii_lowercase());
            in_separator = false;
        }
    }
    Some(out)
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.chars().all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
}

/// A distribution file name as the Simple API links it: a wheel, sdist or zip,
/// optionally with PEP 658's `.metadata` suffix. Returns whether it's metadata.
fn parse_file_name(file: &str) -> Option<bool> {
    let chars_ok = !file.starts_with('.')
        && file.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if !chars_ok {
        return None;
    }
    let (dist, metadata) = match file.strip_suffix(".metadata") {
        Some(dist) => (dist, true),
        None => (file, false),
    };
    DIST_SUFFIXES
        .iter()
        .any(|s| dist.len() > s.len() && dist.ends_with(s))
        .then_some(metadata)
}

/// Map a request path to a route. Only strict project names and PyPI's hashed
/// file layout (`packages/<2 hex>/<2 hex>/<60 hex>/<file>`) are accepted, so
/// nothing like `..`, a query string or an arbitrary path reaches upstream.
fn route(path: &str) -> Route {
    if path.contains('?') || path.contains('%') || path.contains("..") {
        return Route::NotFound;
    }
    if let Some(rest) = path.strip_prefix("/simple/") {
        let name = rest.strip_suffix('/').unwrap_or(rest);
        return match normalize_name(name) {
            Some(n) => Route::Index { upstream_path: format!("/simple/{n}/") },
            None => Route::NotFound,
        };
    }
    if let Some(rest) = path.strip_prefix("/files/packages/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if let [a, b, hash, file] = parts.as_slice() {
            if is_hex(a, 2) && is_hex(b, 2) && is_hex(hash, 60) {
                if let Some(metadata) = parse_file_name(file) {
                    return Route::File { upstream_path: format!("/packages/{rest}"), metadata };
                }
            }
        }
    }
    Route::NotFound
}

/// Rewrite every `https://files.pythonhosted.org/` in a project page to point at
/// this proxy's `/files/` route. Plain byte replacement, the same for JSON and
/// HTML: no parser needed (ADR-0001). Returns the new body and the number of
/// replacements made.
fn rewrite_file_urls(body: &[u8], proxy_base: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(body.len());
    let mut count = 0;
    let mut i = 0;
    while i < body.len() {
        if body[i..].starts_with(FILES_BASE) {
            out.extend_from_slice(proxy_base);
            i += FILES_BASE.len();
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
    host: &'static str,
    path: &str,
    forward: &[(String, String)],
) -> Result<UpstreamResponse, String> {
    let server_name = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::clone(tls), server_name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect((host, 443)).map_err(|e| format!("connect {host}: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sluis-spike-005\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    for (k, v) in forward {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(|e| format!("write {host}: {e}"))?;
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
        println!("{} {} -> 405 (not forwarded)", request.method, request.path);
        let _ = write_response(&mut client, 405, "Method Not Allowed", &[], b"spike 005 forwards GET only\n");
        return;
    }
    let (host, upstream_path, kind) = match route(&request.path) {
        Route::Index { upstream_path } => (INDEX_HOST, upstream_path, "index"),
        Route::File { upstream_path, metadata: true } => (FILES_HOST, upstream_path, "meta "),
        Route::File { upstream_path, metadata: false } => (FILES_HOST, upstream_path, "file "),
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
    match fetch_upstream(&tls, host, &upstream_path, &forward) {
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
            let proxy_base = format!("http://127.0.0.1:{port}/files/");
            let (body, rewrites) = if host == INDEX_HOST && rewrite_urls && resp.status == 200 {
                rewrite_file_urls(&resp.body, proxy_base.as_bytes())
            } else {
                (resp.body, 0)
            };
            let _ = write_response(&mut client, resp.status, &resp.reason, &headers, &body);
            let accept = request.header("accept").map(abbreviate_accept).unwrap_or("-");
            let served = header_value(&resp.headers, "content-type").map(abbreviate_content_type).unwrap_or("-");
            println!(
                "GET {} -> {} {kind} https://{host}{upstream_path} {}B {} rewrites accept={accept} served={served} {}ms",
                request.path,
                resp.status,
                body.len(),
                rewrites,
                started.elapsed().as_millis()
            );
        }
        Err(e) => {
            println!("GET {} -> 502 https://{host}{upstream_path}: {e}", request.path);
            let _ = write_response(&mut client, 502, "Bad Gateway", &[], b"upstream error\n");
        }
    }
}

/// Short label for the Accept header a client sent: `json` if it names the
/// PEP 691 JSON type (even alongside HTML), `html` if only HTML, else `other`.
fn abbreviate_accept(accept: &str) -> &str {
    if accept.contains("application/vnd.pypi.simple.v1+json") {
        "json"
    } else if accept.contains("text/html") || accept.contains("application/vnd.pypi.simple.v1+html") {
        "html"
    } else {
        "other"
    }
}

/// Short label for the Content-Type upstream answered with.
fn abbreviate_content_type(content_type: &str) -> &str {
    if content_type.contains("json") {
        "json"
    } else if content_type.contains("html") {
        "html"
    } else {
        "bytes"
    }
}

// == main ======================================================================

/// Command-line options: port, verbose logging, and whether to rewrite file URLs.
#[derive(Debug, PartialEq)]
struct Options {
    port: u16,
    verbose: bool,
    rewrite_urls: bool,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut port = 7275;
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
            eprintln!("spike-005-python-proxy: {e}\nusage: spike-005-python-proxy [--port N] [--verbose] [--no-rewrite]");
            std::process::exit(2);
        }
    };
    let tls = match tls_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("spike-005-python-proxy: tls setup failed: {e}");
            std::process::exit(1);
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("spike-005-python-proxy: cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    let mode = if rewrite_urls { "rewriting file URLs" } else { "not rewriting (--no-rewrite)" };
    println!("spike-005-python-proxy listening on http://127.0.0.1:{port}/simple/, {mode} (Ctrl-C to stop)");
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

    const HASH: &str = "3846dd7f199d53cb17f49cba7e651e9ce294d8497c8c150530ed11865bb8";

    #[test]
    fn project_names_normalize_per_pep_503() {
        for (raw, normalized) in [
            ("iniconfig", "iniconfig"),
            ("Friendly-Bard", "friendly-bard"),
            ("FRIENDLY-BARD", "friendly-bard"),
            ("friendly.bard", "friendly-bard"),
            ("friendly_bard", "friendly-bard"),
            ("friendly--bard", "friendly-bard"),
            ("FrIeNdLy-._.-bArD", "friendly-bard"),
            ("a", "a"),
            ("zope.interface", "zope-interface"),
        ] {
            assert_eq!(normalize_name(raw).as_deref(), Some(normalized), "name {raw}");
        }
    }

    #[test]
    fn index_routes_forward_the_normalized_name() {
        assert_eq!(route("/simple/iniconfig/"), Route::Index { upstream_path: "/simple/iniconfig/".into() });
        // Without the trailing slash, and in any spelling, the same canonical page.
        assert_eq!(route("/simple/iniconfig"), route("/simple/iniconfig/"));
        assert_eq!(route("/simple/Zope.Interface/"), Route::Index { upstream_path: "/simple/zope-interface/".into() });
    }

    #[test]
    fn file_routes_accept_dists_and_pep_658_metadata() {
        let wheel = format!("/files/packages/cb/b1/{HASH}/iniconfig-2.3.0-py3-none-any.whl");
        assert_eq!(
            route(&wheel),
            Route::File { upstream_path: wheel.trim_start_matches("/files").into(), metadata: false }
        );
        let meta = format!("{wheel}.metadata");
        assert_eq!(route(&meta), Route::File { upstream_path: meta.trim_start_matches("/files").into(), metadata: true });
        for dist in ["iniconfig-2.3.0.tar.gz", "pkg-1.0.zip", "torch-2.0.0+cpu-cp312-cp312-linux_x86_64.whl"] {
            let path = format!("/files/packages/72/34/{HASH}/{dist}");
            assert!(matches!(route(&path), Route::File { metadata: false, .. }), "path {path}");
        }
    }

    #[test]
    fn hostile_paths_are_not_found() {
        let ok_dir = format!("/files/packages/cb/b1/{HASH}");
        for p in [
            "/".to_string(),
            "/simple/".to_string(),
            "/simple".to_string(),
            "/simple/../etc/passwd".to_string(),
            "/simple/-leading/".to_string(),
            "/simple/trailing-/".to_string(),
            "/simple/.hidden/".to_string(),
            "/simple/a/b/".to_string(),
            "/simple/a%2fb/".to_string(),
            "/simple/iniconfig/?format=json".to_string(),
            "/simple/ini config/".to_string(),
            "/pypi/iniconfig/json".to_string(),
            "/packages/cb/b1/x/iniconfig-2.3.0.tar.gz".to_string(),
            "/files/".to_string(),
            "/files/packages/".to_string(),
            format!("{ok_dir}/../../../../etc/passwd.whl"),
            format!("{ok_dir}/.whl"),
            format!("{ok_dir}/.hidden.whl"),
            format!("{ok_dir}/iniconfig-2.3.0.exe"),
            format!("{ok_dir}/iniconfig-2.3.0.whl.asc"),
            format!("{ok_dir}/sub/iniconfig-2.3.0.whl"),
            format!("{ok_dir}/iniconfig%2e.whl"),
            format!("/files/packages/CB/b1/{HASH}/iniconfig-2.3.0.whl"),
            format!("/files/packages/cb/b1/{}/iniconfig-2.3.0.whl", &HASH[1..]),
            "/files/packages/source/i/iniconfig/iniconfig-2.3.0.tar.gz".to_string(),
            "/integrity/iniconfig/2.3.0/iniconfig-2.3.0.tar.gz/provenance".to_string(),
        ] {
            assert_eq!(route(&p), Route::NotFound, "path {p} should be refused");
        }
    }

    #[test]
    fn rewrites_file_urls_in_json_pages() {
        let body = br#"{"files":[{"url":"https://files.pythonhosted.org/packages/cb/b1/h/x.whl","provenance":"https://pypi.org/integrity/x/1/x.whl/provenance"}]}"#;
        let (out, n) = rewrite_file_urls(body, b"http://127.0.0.1:7275/files/");
        assert_eq!(n, 1);
        assert_eq!(
            out,
            br#"{"files":[{"url":"http://127.0.0.1:7275/files/packages/cb/b1/h/x.whl","provenance":"https://pypi.org/integrity/x/1/x.whl/provenance"}]}"#.to_vec()
        );
    }

    #[test]
    fn rewrites_file_urls_in_html_pages() {
        let body = br#"<a href="https://files.pythonhosted.org/packages/72/34/h/x-1.tar.gz#sha256=ab" data-requires-python="&gt;=3.10">x-1.tar.gz</a><br />
<a href="https://files.pythonhosted.org/packages/cb/b1/h/x-1-py3-none-any.whl#sha256=cd">x-1-py3-none-any.whl</a>"#;
        let (out, n) = rewrite_file_urls(body, b"http://127.0.0.1:7275/files/");
        assert_eq!(n, 2);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(r#"href="http://127.0.0.1:7275/files/packages/72/34/h/x-1.tar.gz#sha256=ab""#));
        assert!(!out.contains("files.pythonhosted.org"));
        let (same, none) = rewrite_file_urls(b"https://example.org/files.pythonhosted.org/", b"http://x/");
        assert_eq!((same, none), (b"https://example.org/files.pythonhosted.org/".to_vec(), 0));
    }

    #[test]
    fn labels_accept_and_content_types() {
        assert_eq!(abbreviate_accept("application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01"), "json");
        assert_eq!(abbreviate_accept("text/html"), "html");
        assert_eq!(abbreviate_accept("*/*"), "other");
        assert_eq!(abbreviate_content_type("application/vnd.pypi.simple.v1+json"), "json");
        assert_eq!(abbreviate_content_type("text/html; charset=utf-8"), "html");
        assert_eq!(abbreviate_content_type("binary/octet-stream"), "bytes");
    }

    #[test]
    fn rejects_malformed_request_heads_and_bounds_size() {
        for head in ["", "GET", "GET simple HTTP/1.1", "GET / HTTP/2", "GET / HTTP/1.1\r\nnocolon", "GET pypi.org:443 HTTP/1.1"] {
            assert!(parse_request_head(head).is_err(), "head {head:?} should be rejected");
        }
        let connect = parse_request_head("CONNECT files.pythonhosted.org:443 HTTP/1.1\r\nHost: files.pythonhosted.org:443").unwrap();
        assert_eq!((connect.method.as_str(), connect.path.as_str()), ("CONNECT", "files.pythonhosted.org:443"));
        assert_eq!(route(&connect.path), Route::NotFound);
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
        assert_eq!(parse_args(&[]).unwrap(), Options { port: 7275, verbose: false, rewrite_urls: true });
        let args: Vec<String> = ["--port", "8000", "-v", "--no-rewrite"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_args(&args).unwrap(), Options { port: 8000, verbose: true, rewrite_urls: false });
        assert!(parse_args(&["--bogus".to_string()]).is_err());
    }
}
