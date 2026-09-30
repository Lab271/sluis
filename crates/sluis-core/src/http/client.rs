//! The upstream client: a GET over TLS with a connect, per-read and overall
//! timeout, so a stalled upstream fails within seconds (spike 001, finding 11).

use super::Limits;
use super::response::{Response, read_response};
use super::tls::TlsClient;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Instant;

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
    let head = request_head(method, host, path, headers, body.len());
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
) -> String {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sluis/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        crate::VERSION
    );
    if method == "POST" {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {body_len}\r\n"
        ));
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
