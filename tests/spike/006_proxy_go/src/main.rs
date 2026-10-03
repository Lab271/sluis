//! Spike 006: a Go module proxy pass-through for the go command (issue #168).
//!
//! The go command talks plain HTTP to this proxy on 127.0.0.1 (`GOPROXY`); the
//! proxy forwards to proxy.golang.org over TLS (rustls with the ring provider,
//! webpki roots, ADR-0001), and to sum.golang.org for the checksum database. No cache, no
//! policy: the point is to learn what Go needs that cargo, npm and PyPI didn't,
//! above all the `h1:` hash, which is computed over a zip's contents rather
//! than its bytes. The proxy computes it for every `.zip` and `.mod` it passes
//! on, with sluis-core's in-tree zip reader, and can write the results as
//! `go.sum` lines (`--sums FILE`) so the demo can compare them with go's own.
//!
//! Routes (GOPROXY=http://127.0.0.1:<port>/mod):
//!   GET /mod/<module>/@v/list                 known versions
//!   GET /mod/<module>/@v/<version>.info       {"Version", "Time", "Origin"}
//!   GET /mod/<module>/@v/<version>.mod        the version's go.mod
//!   GET /mod/<module>/@v/<version>.zip        the module zip
//!   GET /mod/<module>/@latest                 the latest version's .info
//!   GET /mod/sumdb/sum.golang.org/...         forwarded to https://sum.golang.org/...
//!   CONNECT host:port                         logged and refused (HTTPS_PROXY)
//!   anything else is logged and refused
//!
//! `<module>` is in the proxy's case-encoded form: an upper-case letter is `!`
//! and the lower-case letter, so paths are the same on case-insensitive disks.
//!
//! Throwaway by design: one file, one thread per connection, `Connection: close`.

#![forbid(unsafe_code)]

use sluis_core::hash::{Sha256, from_hex_bytes};
use sluis_core::zip::Archive;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const UPSTREAM: &str = "proxy.golang.org";
/// The checksum database. proxy.golang.org answers 404 on
/// `/sumdb/sum.golang.org/supported`, so the proxy goes to it directly.
const SUMDB: &str = "sum.golang.org";
/// Hosts a redirect from upstream may lead to; anything else is a 502.
const REDIRECT_HOSTS: [&str; 3] = [UPSTREAM, SUMDB, "storage.googleapis.com"];
const MAX_REDIRECTS: usize = 3;
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
/// Request headers from the go command that are forwarded upstream unchanged.
const FORWARD_REQUEST_HEADERS: [&str; 3] = ["accept", "if-none-match", "if-modified-since"];
/// Response headers from upstream that are passed back to the go command.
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

// == module paths and versions =================================================

/// Undo the proxy's case encoding (`!x` is `X`). Refuses anything that isn't a
/// valid escaped module path: lower-case ASCII letters, digits and `-._~/`,
/// `!` only before a lower-case letter, non-empty elements that don't start
/// or end with a dot, and a first element with a dot in it (a domain).
fn unescape_module(escaped: &str) -> Option<String> {
    let elements: Vec<&str> = escaped.split('/').collect();
    let elements_ok = elements
        .iter()
        .all(|e| !e.is_empty() && !e.starts_with('.') && !e.ends_with('.'));
    if !elements_ok || !elements[0].contains('.') || elements[0].contains('!') {
        return None;
    }
    unescape(escaped, true)
}

/// Undo the case encoding of a version (`v1.0.0-RC1` is `v1.0.0-!r!c1`): the
/// same alphabet without `/`, and `+` for build metadata (`+incompatible`).
fn unescape_version(escaped: &str) -> Option<String> {
    if escaped.is_empty() || escaped.starts_with('.') {
        return None;
    }
    unescape(escaped, false)
}

fn unescape(escaped: &str, is_path: bool) -> Option<String> {
    let mut out = String::with_capacity(escaped.len());
    let mut bang = false;
    for c in escaped.chars() {
        if bang {
            if !c.is_ascii_lowercase() {
                return None;
            }
            out.push(c.to_ascii_uppercase());
            bang = false;
            continue;
        }
        match c {
            '!' => bang = true,
            'a'..='z' | '0'..='9' | '-' | '.' | '_' | '~' => out.push(c),
            '/' if is_path => out.push(c),
            '+' if !is_path => out.push(c),
            _ => return None,
        }
    }
    (!bang).then_some(out)
}

/// What a module request asks for.
#[derive(Debug, PartialEq)]
enum Ask {
    List,
    Info(String),
    Mod(String),
    Zip(String),
    Latest,
}

#[derive(Debug, PartialEq)]
enum Route {
    /// A module request: `module` is unescaped, `upstream_path` the escaped
    /// path on proxy.golang.org.
    Module { module: String, ask: Ask, upstream_path: String },
    /// A checksum-database request, proxied as GOPROXY's `/sumdb/<name>/`
    /// allows; `upstream_path` is the path on sum.golang.org itself.
    SumDb { upstream_path: String },
    NotFound,
}

/// A sumdb path below `/sumdb/sum.golang.org/`: `supported`, `latest`,
/// `lookup/<module>@<version>` or `tile/<H>/<L>/<N>[.p/<W>]`.
fn valid_sumdb_path(rest: &str) -> bool {
    if rest == "supported" || rest == "latest" {
        return true;
    }
    if let Some(lookup) = rest.strip_prefix("lookup/") {
        return lookup
            .rsplit_once('@')
            .is_some_and(|(m, v)| unescape_module(m).is_some() && unescape_version(v).is_some());
    }
    if let Some(tile) = rest.strip_prefix("tile/") {
        let segments_ok = tile.split('/').all(|s| {
            !s.is_empty()
                && (s == "data"
                    || s.chars().all(|c| c.is_ascii_digit())
                    || s.strip_prefix('x').is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
                    || s.strip_suffix(".p").is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit())))
        });
        return segments_ok && tile.split('/').count() >= 3;
    }
    false
}

/// Map a request path to a route. Only the GOPROXY protocol's own shapes are
/// accepted, so nothing like `..`, a query string or an arbitrary path reaches
/// upstream. The go command sends the case encoding's `!` percent-encoded
/// (`%21`); that is the one escape decoded, any other `%` is refused.
fn route(raw: &str) -> Route {
    let path = raw.replace("%21", "!");
    let path = path.as_str();
    if path.contains('?') || path.contains('%') || path.contains("..") || path.contains("//") {
        return Route::NotFound;
    }
    let Some(rest) = path.strip_prefix("/mod/") else {
        return Route::NotFound;
    };
    if let Some(sumdb) = rest.strip_prefix(&format!("sumdb/{SUMDB}/")) {
        return if valid_sumdb_path(sumdb) {
            Route::SumDb { upstream_path: format!("/{sumdb}") }
        } else {
            Route::NotFound
        };
    }
    let (escaped, ask) = if let Some(m) = rest.strip_suffix("/@latest") {
        (m, Some(Ask::Latest))
    } else if let Some((m, file)) = rest.split_once("/@v/") {
        let ask = if file == "list" {
            Some(Ask::List)
        } else {
            [(".info", Ask::Info as fn(String) -> Ask), (".mod", Ask::Mod), (".zip", Ask::Zip)]
                .into_iter()
                .find_map(|(suffix, make)| file.strip_suffix(suffix).and_then(unescape_version).map(make))
        };
        (m, ask)
    } else {
        (rest, None)
    };
    match (unescape_module(escaped), ask) {
        (Some(module), Some(ask)) => Route::Module { module, ask, upstream_path: format!("/{rest}") },
        _ => Route::NotFound,
    }
}

// == h1: the go.sum hash =======================================================

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(BASE64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// golang.org/x/mod/sumdb/dirhash `Hash1`: SHA-256 over the sorted lines
/// `<hex sha256 of the file>  <name>\n`, base64-encoded, prefixed `h1:`.
fn hash1(mut files: Vec<(String, Vec<u8>)>) -> Result<String, String> {
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut summary = String::new();
    for (name, content) in &files {
        if name.contains('\n') {
            return Err(format!("file name with a newline: {name:?}"));
        }
        summary.push_str(&format!("{}  {name}\n", Sha256::of(content).hex()));
    }
    let digest = from_hex_bytes(Sha256::of(summary.as_bytes()).hex()).ok_or("bad digest")?;
    Ok(format!("h1:{}", base64(&digest)))
}

/// `h1:` of a module zip: `Hash1` over its entries, named as in the zip
/// (`<module>@<version>/<path>`). Also checks every entry has that prefix,
/// which the go command requires of a module zip.
fn hash_zip(zip: &[u8], module: &str, version: &str) -> Result<(String, usize), String> {
    let mut archive = Archive::open(Cursor::new(zip)).map_err(|e| format!("{e:?}"))?;
    let prefix = format!("{module}@{version}/");
    let entries = archive.entries().to_vec();
    let mut files = Vec::with_capacity(entries.len());
    for entry in &entries {
        if !entry.name.starts_with(&prefix) {
            return Err(format!("entry outside {prefix}: {}", entry.name));
        }
        let content = archive.read(entry).map_err(|e| format!("{}: {e:?}", entry.name))?;
        files.push((entry.name.clone(), content));
    }
    Ok((hash1(files)?, entries.len()))
}

/// `h1:` of a go.mod file, as go.sum records it on the `<version>/go.mod` line.
fn hash_go_mod(content: &[u8]) -> Result<String, String> {
    hash1(vec![("go.mod".to_string(), content.to_vec())])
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

fn fetch_once(
    tls: &Arc<rustls::ClientConfig>,
    host: &str,
    path: &str,
    forward: &[(String, String)],
) -> Result<UpstreamResponse, String> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::clone(tls), server_name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect((host, 443)).map_err(|e| format!("connect {host}: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sluis-spike-006\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    for (k, v) in forward {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(|e| format!("write {host}: {e}"))?;
    let mut reader = BufReader::new(stream);
    read_response(&mut reader)
}

/// An `https://host/path` Location, split, if the host is one a redirect may lead to.
fn redirect_target(location: &str) -> Option<(&str, &str)> {
    let rest = location.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    REDIRECT_HOSTS.contains(&host).then_some((host, path))
}

/// Fetch from upstream, following redirects server-side (so the go
/// command never sees another host), and say which hosts were visited.
fn fetch_upstream(
    tls: &Arc<rustls::ClientConfig>,
    host: &str,
    path: &str,
    forward: &[(String, String)],
) -> Result<(UpstreamResponse, Vec<String>), String> {
    let mut host = host.to_string();
    let mut path = path.to_string();
    let mut hops = Vec::new();
    for _ in 0..=MAX_REDIRECTS {
        let resp = fetch_once(tls, &host, &path, forward)?;
        if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            return Ok((resp, hops));
        }
        let location = header_value(&resp.headers, "location").ok_or("redirect without a Location")?;
        let (h, p) = redirect_target(location).ok_or_else(|| format!("redirect to a host not allowed: {location}"))?;
        hops.push(format!("{} -> {h}", resp.status));
        host = h.to_string();
        path = p.to_string();
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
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

/// What the proxy notes about a 200 response, for the log and the sums file.
fn observe(module: &str, ask: &Ask, body: &[u8]) -> (String, Option<String>) {
    match ask {
        Ask::Zip(version) => match hash_zip(body, module, version) {
            Ok((h1, files)) => (format!("{h1} ({files} files)"), Some(format!("{module} {version} {h1}"))),
            Err(e) => (format!("h1 failed: {e}"), None),
        },
        Ask::Mod(version) => match hash_go_mod(body) {
            Ok(h1) => (h1.clone(), Some(format!("{module} {version}/go.mod {h1}"))),
            Err(e) => (format!("h1 failed: {e}"), None),
        },
        Ask::Info(_) | Ask::Latest => (String::from_utf8_lossy(body).trim().to_string(), None),
        Ask::List => (format!("{} versions", body.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count()), None),
    }
}

struct Config {
    tls: Arc<rustls::ClientConfig>,
    verbose: bool,
    /// Where `go.sum` lines for what passed through are appended, if anywhere.
    sums: Option<Mutex<std::fs::File>>,
}

fn handle(mut client: TcpStream, config: Arc<Config>) {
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
    if config.verbose {
        for (k, v) in &request.headers {
            println!("    > {k}: {v}");
        }
    }
    if request.method == "CONNECT" {
        println!("CONNECT {} -> 403 refused: a tunnel would go around the proxy", request.path);
        let _ = write_response(&mut client, 403, "Forbidden", &[], b"spike 006 does not tunnel\n");
        return;
    }
    if request.method != "GET" {
        println!("{} {} -> 405 (not forwarded)", request.method, request.path);
        let _ = write_response(&mut client, 405, "Method Not Allowed", &[], b"spike 006 forwards GET only\n");
        return;
    }
    let (host, upstream_path, module_ask, kind) = match route(&request.path) {
        Route::Module { module, ask, upstream_path } => {
            let kind = match ask {
                Ask::List => "list  ",
                Ask::Info(_) => "info  ",
                Ask::Mod(_) => "mod   ",
                Ask::Zip(_) => "zip   ",
                Ask::Latest => "latest",
            };
            (UPSTREAM, upstream_path, Some((module, ask)), kind)
        }
        // `supported` is the proxy's answer, not the database's: 200 tells the
        // go command to send every lookup and tile through this proxy.
        Route::SumDb { upstream_path } if upstream_path == "/supported" => {
            println!("GET {} -> 200 sumdb  supported (answered by the proxy)", request.path);
            let _ = write_response(&mut client, 200, "OK", &[], b"");
            return;
        }
        Route::SumDb { upstream_path } => (SUMDB, upstream_path, None, "sumdb "),
        Route::NotFound => {
            println!("GET {} -> 404 (not a GOPROXY path)", request.path);
            let _ = write_response(&mut client, 404, "Not Found", &[], b"not found\n");
            return;
        }
    };
    let forward: Vec<(String, String)> = FORWARD_REQUEST_HEADERS
        .iter()
        .filter_map(|name| request.header(name).map(|v| (name.to_string(), v.to_string())))
        .collect();
    match fetch_upstream(&config.tls, host, &upstream_path, &forward) {
        Ok((resp, hops)) => {
            if config.verbose {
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
            let note = match (&module_ask, resp.status) {
                (Some((module, ask)), 200) => {
                    let (note, sum) = observe(module, ask, &resp.body);
                    if let (Some(sum), Some(file)) = (sum, &config.sums) {
                        if let Ok(mut f) = file.lock() {
                            let _ = writeln!(f, "{sum}");
                        }
                    }
                    note
                }
                (_, 200) => String::new(),
                _ => String::from_utf8_lossy(&resp.body).lines().next().unwrap_or("").to_string(),
            };
            let via = if hops.is_empty() { String::new() } else { format!(" via [{}]", hops.join(", ")) };
            println!(
                "GET {} -> {} {kind} {}B{via} {}ms {note}",
                request.path,
                resp.status,
                resp.body.len(),
                started.elapsed().as_millis()
            );
        }
        Err(e) => {
            println!("GET {} -> 502 https://{host}{upstream_path}: {e}", request.path);
            let _ = write_response(&mut client, 502, "Bad Gateway", &[], b"upstream error\n");
        }
    }
}

// == main ======================================================================

/// Command-line options: port, verbose logging, and the sums file.
#[derive(Debug, PartialEq)]
struct Options {
    port: u16,
    verbose: bool,
    sums: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut options = Options { port: 7276, verbose: false, sums: None };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let value = args.get(i + 1).ok_or("--port needs a value")?;
                options.port = value.parse().map_err(|_| format!("invalid port: {value}"))?;
                i += 2;
            }
            "--sums" => {
                options.sums = Some(args.get(i + 1).ok_or("--sums needs a file")?.clone());
                i += 2;
            }
            "--verbose" | "-v" => {
                options.verbose = true;
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(options)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("spike-006-go-proxy: {e}\nusage: spike-006-go-proxy [--port N] [--verbose] [--sums FILE]");
            std::process::exit(2);
        }
    };
    let tls = match tls_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("spike-006-go-proxy: tls setup failed: {e}");
            std::process::exit(1);
        }
    };
    let sums = match &options.sums {
        Some(path) => match OpenOptions::new().create(true).append(true).open(path) {
            Ok(f) => Some(Mutex::new(f)),
            Err(e) => {
                eprintln!("spike-006-go-proxy: cannot open {path}: {e}");
                std::process::exit(1);
            }
        },
        None => None,
    };
    let port = options.port;
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("spike-006-go-proxy: cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    println!("spike-006-go-proxy listening on GOPROXY=http://127.0.0.1:{port}/mod (Ctrl-C to stop)");
    let config = Arc::new(Config { tls, verbose: options.verbose, sums });
    for stream in listener.incoming() {
        match stream {
            Ok(client) => {
                let config = Arc::clone(&config);
                std::thread::spawn(move || handle(client, config));
            }
            Err(e) => println!("--- accept failed: {e}"),
        }
    }
}

// == tests =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_paths_unescape_case() {
        for (escaped, module) in [
            ("github.com/!burnt!sushi/toml", "github.com/BurntSushi/toml"),
            ("golang.org/x/text", "golang.org/x/text"),
            ("gopkg.in/yaml.v3", "gopkg.in/yaml.v3"),
            ("github.com/!azure/azure-sdk-for-go", "github.com/Azure/azure-sdk-for-go"),
            ("example.com/a_b~c", "example.com/a_b~c"),
        ] {
            assert_eq!(unescape_module(escaped).as_deref(), Some(module), "path {escaped}");
        }
    }

    #[test]
    fn invalid_module_paths_are_refused() {
        for escaped in [
            "",
            "github.com/BurntSushi/toml", // upper case is never sent escaped
            "github.com/!/toml",
            "github.com/!1x",
            "github.com/x!",
            "localhost/x",                // no dot in the first element
            "!github.com/x",
            "github.com//x",
            "github.com/.hidden",
            "github.com/x./y",
            "github.com/x y",
            "github.com/x+y",
            "github.com/x@v1",
        ] {
            assert_eq!(unescape_module(escaped), None, "path {escaped:?} should be refused");
        }
    }

    #[test]
    fn versions_unescape_case_and_keep_build_metadata() {
        assert_eq!(unescape_version("v1.4.0").as_deref(), Some("v1.4.0"));
        assert_eq!(unescape_version("v1.0.0-!r!c1").as_deref(), Some("v1.0.0-RC1"));
        assert_eq!(unescape_version("v2.0.0+incompatible").as_deref(), Some("v2.0.0+incompatible"));
        assert_eq!(
            unescape_version("v0.0.0-20240101000000-abcdef123456").as_deref(),
            Some("v0.0.0-20240101000000-abcdef123456")
        );
        for bad in ["", ".v1", "v1/2", "V1.0.0", "v1!", "v1 0"] {
            assert_eq!(unescape_version(bad), None, "version {bad:?}");
        }
    }

    #[test]
    fn routes_follow_the_goproxy_protocol() {
        let m = "github.com/BurntSushi/toml".to_string();
        assert_eq!(
            route("/mod/github.com/!burnt!sushi/toml/@v/list"),
            Route::Module { module: m.clone(), ask: Ask::List, upstream_path: "/github.com/!burnt!sushi/toml/@v/list".into() }
        );
        for (suffix, ask) in [
            ("v1.4.0.info", Ask::Info("v1.4.0".into())),
            ("v1.4.0.mod", Ask::Mod("v1.4.0".into())),
            ("v1.4.0.zip", Ask::Zip("v1.4.0".into())),
            ("master.info", Ask::Info("master".into())),
        ] {
            let path = format!("/mod/github.com/!burnt!sushi/toml/@v/{suffix}");
            assert!(matches!(route(&path), Route::Module { ask: a, .. } if a == ask), "path {path}");
        }
        assert!(matches!(route("/mod/golang.org/x/text/@latest"), Route::Module { ask: Ask::Latest, .. }));
        // The go command percent-encodes the case encoding's `!`.
        assert_eq!(route("/mod/github.com/%21burnt%21sushi/toml/@v/list"), route("/mod/github.com/!burnt!sushi/toml/@v/list"));
        assert_eq!(
            route("/mod/sumdb/sum.golang.org/lookup/github.com/%21burnt%21sushi/toml@v1.4.0"),
            Route::SumDb { upstream_path: "/lookup/github.com/!burnt!sushi/toml@v1.4.0".into() }
        );
    }

    #[test]
    fn sumdb_routes_are_proxied() {
        for rest in [
            "supported",
            "latest",
            "lookup/github.com/!burnt!sushi/toml@v1.4.0",
            "tile/8/0/x123/456",
            "tile/8/1/000.p/5",
            "tile/8/data/x001/234",
        ] {
            let path = format!("/mod/sumdb/sum.golang.org/{rest}");
            assert_eq!(
                route(&path),
                Route::SumDb { upstream_path: format!("/{rest}") },
                "path {path}"
            );
        }
    }

    #[test]
    fn hostile_paths_are_not_found() {
        for p in [
            "/",
            "/mod/",
            "/github.com/x/y/@v/list",
            "/mod/github.com/x/y",
            "/mod/github.com/x/y/@v/",
            "/mod/github.com/x/y/@v/v1.0.0.exe",
            "/mod/github.com/x/y/@v/v1.0.0.zip/extra",
            "/mod/github.com/x/../../etc/passwd/@v/list",
            "/mod/github.com/x/y/@v/list?go-get=1",
            "/mod/github.com/x%2fy/@v/list",
            "/mod/github.com/x%2e%2e/y/@v/list",
            "/mod/github.com/%2521x/@v/list",
            "/mod/github.com//y/@v/list",
            "/mod/sumdb/sum.golang.org/",
            "/mod/sumdb/sum.golang.org/lookup/github.com/x/y",
            "/mod/sumdb/sum.golang.org/tile/8/0/../../x",
            "/mod/sumdb/sum.golang.org/tile/8/0/abc",
            "/mod/sumdb/sum.golang.org/../../etc/passwd",
            "/mod/sumdb/evil.example.com/supported",
            "/mod/sumdb/sum.golang.org/supported/extra",
        ] {
            assert_eq!(route(p), Route::NotFound, "path {p} should be refused");
        }
    }

    #[test]
    fn base64_matches_the_standard_alphabet() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    /// The go.mod of github.com/BurntSushi/toml v1.4.0, and the hash go.sum
    /// records for it (`go mod download -json`, GoModSum).
    #[test]
    fn go_mod_hash_matches_go_sum() {
        assert_eq!(
            hash_go_mod(b"module github.com/BurntSushi/toml\n\ngo 1.18\n").unwrap(),
            "h1:ukJfTF/6rtPPRCnwkur4qwRxa8vTRFBF0uk2lLoLwho="
        );
    }

    #[test]
    fn hash1_sorts_by_name_and_refuses_newlines() {
        let a = hash1(vec![("b".into(), b"2".to_vec()), ("a".into(), b"1".to_vec())]).unwrap();
        let b = hash1(vec![("a".into(), b"1".to_vec()), ("b".into(), b"2".to_vec())]).unwrap();
        assert_eq!(a, b);
        assert!(hash1(vec![("a\nb".into(), vec![])]).is_err());
    }

    #[test]
    fn redirects_only_to_allowed_hosts() {
        assert_eq!(
            redirect_target("https://storage.googleapis.com/proxy-golang-org-prod/abc"),
            Some(("storage.googleapis.com", "/proxy-golang-org-prod/abc"))
        );
        for bad in ["http://storage.googleapis.com/x", "https://evil.example.com/x", "/relative", "https://proxy.golang.org"] {
            assert_eq!(redirect_target(bad), None, "location {bad}");
        }
    }

    #[test]
    fn rejects_malformed_request_heads_and_bounds_size() {
        for head in ["", "GET", "GET mod HTTP/1.1", "GET / HTTP/2", "GET / HTTP/1.1\r\nnocolon"] {
            assert!(parse_request_head(head).is_err(), "head {head:?} should be rejected");
        }
        let connect = parse_request_head("CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443").unwrap();
        assert_eq!((connect.method.as_str(), connect.path.as_str()), ("CONNECT", "github.com:443"));
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD_BYTES));
        assert!(read_request_head(&mut Cursor::new(big)).is_err());
    }

    #[test]
    fn parses_arguments() {
        assert_eq!(parse_args(&[]).unwrap(), Options { port: 7276, verbose: false, sums: None });
        let args: Vec<String> = ["--port", "8000", "-v", "--sums", "s.txt"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_args(&args).unwrap(), Options { port: 8000, verbose: true, sums: Some("s.txt".into()) });
        assert!(parse_args(&["--bogus".to_string()]).is_err());
    }
}
