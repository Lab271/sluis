//! The upstream client: a GET over TLS with a connect, per-read and overall
//! timeout, so a stalled upstream fails within seconds (spike 001, finding 11).

use super::Limits;
use super::response::{Response, read_response, read_response_reusable};
use super::tls::{TlsClient, TlsStream};
use std::collections::HashMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Why an upstream request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The host name didn't resolve.
    Resolve(String),
    /// No address accepted a connection in time.
    Connect(String),
    /// The TLS session couldn't be set up.
    Tls(String),
    /// The upstream didn't answer within the timeouts.
    Timeout,
    /// A read or write failed, or the response was malformed.
    Io(String),
}

/// A reader that fails once an overall deadline has passed, so a peer that
/// trickles bytes can't stretch an exchange beyond `total_timeout`.
struct Deadline<R> {
    inner: R,
    deadline: Instant,
}

impl<R: Read> Read for Deadline<R> {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() > self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "overall deadline passed",
            ));
        }
        self.inner.read(buf)
    }
}

/// `GET https://{host}:{port}{path}` with the given extra headers.
#[mvl::partial]
pub fn fetch(
    tls: &TlsClient,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(Some(tls), "GET", host, port, path, headers, &[], limits)
}

/// `GET http://{host}:{port}{path}` without TLS: for the loopback hops between
/// sluis layers, and for test stand-ins. Same timeouts as [`fetch`].
#[mvl::partial]
pub fn fetch_plain(
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(None, "GET", host, port, path, headers, &[], limits)
}

/// `GET` to another sluis layer: over mTLS with `tls` (a remote server,
/// E8-S1), plain HTTP without (loopback).
#[mvl::partial]
pub fn fetch_via(
    tls: Option<&TlsClient>,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(tls, "GET", host, port, path, headers, &[], limits)
}

/// [`post_plain`], over mTLS when `tls` is given.
#[mvl::partial]
pub fn post_via(
    tls: Option<&TlsClient>,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(tls, "POST", host, port, path, headers, body, limits)
}

/// `POST https://{host}:{port}{path}` with a JSON body (E2b-S3: OSV's
/// `querybatch`). `Content-Type` and `Content-Length` are set here.
#[mvl::partial]
pub fn post_json(
    tls: &TlsClient,
    host: &str,
    port: u16,
    path: &str,
    body: &[u8],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(Some(tls), "POST", host, port, path, &[], body, limits)
}

/// [`post_json`] without TLS, for test stand-ins.
#[mvl::partial]
pub fn post_json_plain(
    host: &str,
    port: u16,
    path: &str,
    body: &[u8],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(None, "POST", host, port, path, &[], body, limits)
}

/// One request and its response, over TLS if `tls` is given.
/// A `POST` of `body` (JSON lines or JSON) over plain HTTP with extra
/// `headers`: for the calls between sluis's own layers.
#[mvl::partial]
pub fn post_plain(
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    limits: &Limits,
) -> Result<Response, FetchError> {
    exchange(None, "POST", host, port, path, headers, body, limits)
}

#[mvl::partial]
#[allow(clippy::too_many_arguments)]
fn exchange(
    tls: Option<&TlsClient>,
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    limits: &Limits,
) -> Result<Response, FetchError> {
    let deadline = Instant::now()
        .checked_add(limits.total_timeout)
        .ok_or_else(|| FetchError::Io("total timeout too large".to_string()))?;
    let sock = connect(host, port, limits)?;
    let head = request_head(method, host, path, headers, body.len(), false);
    match tls {
        Some(tls) => {
            let stream = tls.connect(host, sock).map_err(FetchError::Tls)?;
            send_and_read(stream, &head, body, deadline, limits)
        }
        None => send_and_read(sock, &head, body, deadline, limits),
    }
}

#[mvl::partial]
fn send_and_read<S: Read + Write>(
    mut stream: S,
    head: &str,
    body: &[u8],
    deadline: Instant,
    limits: &Limits,
) -> Result<Response, FetchError> {
    stream.write_all(head.as_bytes()).map_err(io_error)?;
    stream.write_all(body).map_err(io_error)?;
    let mut reader = BufReader::new(Deadline {
        inner: stream,
        deadline,
    });
    read_response(&mut reader, limits, false).map_err(io_error)
}

/// The request head sluis sends upstream. A `POST` carries a JSON body of
/// `body_len` bytes.
#[mvl::total]
fn request_head(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body_len: usize,
    keep_alive: bool,
) -> String {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    // Identity unless the caller asks for a coding (metadata, which it then
    // decodes within a size cap).
    let coding = if headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
    {
        ""
    } else {
        "Accept-Encoding: identity\r\n"
    };
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sluis/{}\r\n{coding}Connection: {connection}\r\n",
        crate::VERSION
    );
    if method == "POST" {
        // JSON unless the caller names its own type (a form post): two
        // Content-Type headers are a 400 at most servers.
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            request.push_str("Content-Type: application/json\r\n");
        }
        request.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    request
}

/// Connect to the first address of `host` that accepts within the connect
/// timeout, and set the per-read and per-write timeouts.
#[mvl::partial]
fn connect(host: &str, port: u16, limits: &Limits) -> Result<TcpStream, FetchError> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| FetchError::Resolve(format!("{host}: {e}")))?;
    let mut last = format!("{host}: no addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, limits.connect_timeout) {
            Ok(sock) => {
                // A request is written in pieces (head, then body): without
                // this, the second piece waits for the first to be
                // acknowledged, which costs up to 40 ms a request.
                sock.set_nodelay(true).map_err(io_error)?;
                sock.set_read_timeout(Some(limits.io_timeout))
                    .map_err(io_error)?;
                sock.set_write_timeout(Some(limits.io_timeout))
                    .map_err(io_error)?;
                return Ok(sock);
            }
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(FetchError::Connect(last))
}

/// Map an I/O error, turning timeouts into [`FetchError::Timeout`].
#[mvl::total]
fn io_error(e: io::Error) -> FetchError {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => FetchError::Timeout,
        _ => FetchError::Io(e.to_string()),
    }
}

/// A connection to an origin, TLS or plain.
enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

impl Read for Conn {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    #[mvl::partial]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }

    #[mvl::partial]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

/// Where a pooled connection goes: TLS or not, host and port.
type PoolKey = (bool, String, u16);

struct Idle {
    conn: Conn,
    since: Instant,
}

/// Keep-alive connections to upstream origins (spike 001, finding 9: a new
/// TLS handshake costs 30 to 140 ms). Layer 1 takes an idle connection to an
/// origin when it has one, opens one when it doesn't, and puts a healthy one
/// back after the response. A connection the origin closed meanwhile is
/// noticed on its first use and replaced. The pool holds no request state,
/// so it doesn't change what any response contains (E3-S4).
#[derive(Clone)]
pub struct Pool {
    idle: Arc<Mutex<HashMap<PoolKey, Vec<Idle>>>>,
    opened: Arc<AtomicUsize>,
}

/// How long a connection may sit idle before it's dropped rather than reused:
/// a minute, under the 95 s or more that crates.io and registry.npmjs.org kept
/// idle connections in spike 005, and each reuse saves a 27 to 40 ms handshake.
pub const IDLE_TTL: Duration = Duration::from_secs(60);

/// How many idle connections are kept per origin.
const MAX_IDLE_PER_ORIGIN: usize = 8;

impl Pool {
    #[mvl::total]
    pub fn empty() -> Pool {
        Pool {
            idle: Arc::new(Mutex::new(HashMap::new())),
            opened: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// How many connections this pool has opened so far.
    #[mvl::total]
    pub fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    /// A GET like [`fetch`] (with `tls`) or [`fetch_plain`] (without), over a
    /// pooled connection.
    #[mvl::partial]
    pub fn get(
        &self,
        tls: Option<&TlsClient>,
        host: &str,
        port: u16,
        path: &str,
        headers: &[(String, String)],
        limits: &Limits,
    ) -> Result<Response, FetchError> {
        let key: PoolKey = (tls.is_some(), host.to_string(), port);
        if let Some(conn) = self.take(&key) {
            match self.exchange(conn, &key, host, path, headers, limits) {
                Ok(response) => return Ok(response),
                // An idle connection can be closed under us; that says
                // nothing about the origin. Once more on a fresh one.
                Err(FetchError::Io(_)) => {}
                Err(other) => return Err(other),
            }
        }
        let conn = self.connect(tls, host, port, limits)?;
        self.exchange(conn, &key, host, path, headers, limits)
    }

    #[mvl::partial]
    fn take(&self, key: &PoolKey) -> Option<Conn> {
        let mut idle = self.idle.lock().ok()?;
        let conns = idle.get_mut(key)?;
        while let Some(candidate) = conns.pop() {
            if candidate.since.elapsed() < IDLE_TTL {
                return Some(candidate.conn);
            }
        }
        None
    }

    #[mvl::partial]
    fn connect(
        &self,
        tls: Option<&TlsClient>,
        host: &str,
        port: u16,
        limits: &Limits,
    ) -> Result<Conn, FetchError> {
        let sock = connect(host, port, limits)?;
        let conn = match tls {
            Some(tls) => Conn::Tls(Box::new(tls.connect(host, sock).map_err(FetchError::Tls)?)),
            None => Conn::Plain(sock),
        };
        self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(conn)
    }

    /// One request and response on `conn`; a healthy connection goes back
    /// into the pool.
    #[mvl::partial]
    fn exchange(
        &self,
        mut conn: Conn,
        key: &PoolKey,
        host: &str,
        path: &str,
        headers: &[(String, String)],
        limits: &Limits,
    ) -> Result<Response, FetchError> {
        let deadline = Instant::now()
            .checked_add(limits.total_timeout)
            .ok_or_else(|| FetchError::Io("total timeout too large".to_string()))?;
        let head = request_head("GET", host, path, headers, 0, true);
        conn.write_all(head.as_bytes()).map_err(io_error)?;
        let mut reader = BufReader::new(Deadline {
            inner: conn,
            deadline,
        });
        let (response, reusable) =
            read_response_reusable(&mut reader, limits, false).map_err(io_error)?;
        // Bytes left in the buffer would belong to a response nobody asked
        // for: such a connection is closed, not reused.
        if let (true, true) = (reusable, reader.buffer().is_empty()) {
            self.put(key.clone(), reader.into_inner().inner);
        }
        Ok(response)
    }

    #[mvl::partial]
    fn put(&self, key: PoolKey, conn: Conn) {
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        let conns = idle.entry(key).or_default();
        conns.retain(|c| c.since.elapsed() < IDLE_TTL);
        if conns.len() < MAX_IDLE_PER_ORIGIN {
            conns.push(Idle {
                conn,
                since: Instant::now(),
            });
        }
    }
}

impl Default for Pool {
    #[mvl::total]
    fn default() -> Pool {
        Pool::empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn a_post_names_one_content_type() {
        let json = request_head("POST", "h", "/p", &[], 2, false);
        assert_eq!(json.matches("Content-Type").count(), 1);
        assert!(json.contains("Content-Type: application/json"));
        let form = [(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let head = request_head("POST", "h", "/p", &form, 2, false);
        assert_eq!(head.matches("Content-Type").count(), 1);
        assert!(head.contains("x-www-form-urlencoded"));
        assert!(head.contains("Content-Length: 2"));
    }
}
