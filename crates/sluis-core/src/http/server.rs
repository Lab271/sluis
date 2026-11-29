//! The server loop: one thread per connection, each request head read within
//! limits and a read timeout, answered by a handler; the connection is kept
//! alive for a bounded number of requests, then closed. A listener
//! serves at most `Limits::max_connections` connections at once; further ones
//! get a quick `503`, so a flood on one listener can't starve another
//! (ADR-0008: the data plane and the control plane are separate listeners).
//! A listener of a sluis server can require mTLS ([`serve_tls`], E8-S1).

use super::Limits;
use super::request::{
    BodyError, HeadError, RequestHead, parse_request_head, read_request_body, read_request_head,
};
use super::response::{Response, write_response, write_response_with};
use super::tls::{Refresh, TlsNote, TlsServer, TlsServerStream};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A request with its body (for listeners that take one, the control plane)
/// and who sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub head: RequestHead,
    pub body: Vec<u8>,
    pub peer: Peer,
}

/// Who is at the other end of a connection: its address and, over mTLS, the
/// common name of the certificate it presented. The gate's `downloads` log
/// records both (ADR-0023).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub addr: Option<SocketAddr>,
    pub subject: Option<String>,
}

impl Peer {
    /// Who, for a log: the certificate's common name when there is one, else
    /// the peer's IP address, else `unknown`.
    #[mvl::total]
    pub fn who(&self) -> String {
        match (&self.subject, self.addr) {
            (Some(subject), _) => subject.clone(),
            (None, Some(addr)) => addr.ip().to_string(),
            (None, None) => "unknown".to_string(),
        }
    }
}

/// A plain-text response with the given status.
#[mvl::total]
pub fn text(status: u16, reason: &str, body: &str) -> Response {
    Response {
        status,
        reason: reason.to_string(),
        headers: vec![(
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        )],
        body: body.as_bytes().to_vec(),
    }
}

/// Accept connections forever, answering each request with `handler`. Request
/// bodies are not read: this is for listeners that only answer `GET` and
/// `HEAD` (a `HEAD` gets the head of the `GET` answer).
#[mvl::partial]
pub fn serve<F>(listener: TcpListener, limits: Limits, handler: F)
where
    F: Fn(RequestHead) -> Response + Send + Sync + 'static,
{
    serve_with(listener, limits, false, move |request: Request| {
        handler(request.head)
    });
}

/// Like [`serve`], for listeners that take request bodies: `handler` gets the
/// head and the body (at most `limits.max_body_bytes`, by `Content-Length`).
#[mvl::partial]
pub fn serve_requests<F>(listener: TcpListener, limits: Limits, handler: F)
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    serve_with(listener, limits, true, handler);
}

/// Like [`serve_requests`] (or [`serve`], with `with_body` false), over
/// mTLS: a connection whose client presents no valid certificate fails the
/// handshake and reaches no handler (ADR-0007). The TLS files are read again
/// when one changes, before the next connection is accepted. `note` hears
/// what came of that, and of every refused handshake, at most once per peer
/// per report interval (#221). Listeners that share `tls` share its reloads:
/// the one that notices a change reports it.
#[mvl::partial]
pub fn serve_tls<F, N>(
    listener: TcpListener,
    limits: Limits,
    with_body: bool,
    tls: Arc<TlsServer>,
    note: N,
    handler: F,
) where
    F: Fn(Request) -> Response + Send + Sync + 'static,
    N: Fn(TlsNote) + Send + Sync + 'static,
{
    let note = Arc::new(note);
    let files_note = Arc::clone(&note);
    let on_files = move |refresh| files_note(TlsNote::Files(refresh));
    accept_loop(
        listener,
        limits,
        Some((tls, on_files)),
        move |stream, tls| {
            let Some(tls) = tls else {
                return;
            };
            let peer = stream.peer_addr().ok();
            match tls.accept(stream, limits.io_timeout) {
                Ok(stream) => {
                    let who = Peer {
                        addr: peer,
                        subject: stream.client_subject(),
                    };
                    handle(stream, &limits, with_body, who, &handler)
                }
                Err(reason) => {
                    let Some(peer) = peer else {
                        return;
                    };
                    if let Some(left_out) = tls.refused(peer.ip()) {
                        note(TlsNote::Handshake {
                            peer: peer.to_string(),
                            reason,
                            left_out,
                        });
                    }
                }
            }
        },
    );
}

/// Like [`serve_requests`], reading the body only `with_body`: for a plain
/// listener whose handler wants the whole [`Request`] (its peer, for the
/// gate's `downloads` log) but takes no body.
#[mvl::partial]
pub fn serve_with<F>(listener: TcpListener, limits: Limits, with_body: bool, handler: F)
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    accept_loop(
        listener,
        limits,
        None::<(Arc<TlsServer>, fn(Refresh))>,
        move |stream, _| {
            let peer = Peer {
                addr: stream.peer_addr().ok(),
                subject: None,
            };
            handle(stream, &limits, with_body, peer, &handler)
        },
    );
}

/// Accept connections forever, each in a thread of its own with its
/// timeouts set, up to `limits.max_connections` at once.
#[mvl::partial]
fn accept_loop<C, N>(
    listener: TcpListener,
    limits: Limits,
    tls: Option<(Arc<TlsServer>, N)>,
    connection: C,
) where
    C: Fn(TcpStream, Option<&TlsServer>) + Send + Sync + 'static,
    N: Fn(Refresh),
{
    let connection = Arc::new(connection);
    let active = Arc::new(AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        if let Some((tls, note)) = &tls {
            match tls.refresh() {
                Refresh::Unchanged => {}
                other => note(other),
            }
        }
        if active.fetch_add(1, Ordering::SeqCst) >= limits.max_connections {
            active.fetch_sub(1, Ordering::SeqCst);
            // A TLS client can't read a plain answer: it is only closed.
            if tls.is_none() {
                refuse_busy(&mut stream);
            }
            continue;
        }
        let connection = Arc::clone(&connection);
        let active = Arc::clone(&active);
        let tls = tls.as_ref().map(|(tls, _)| Arc::clone(tls));
        std::thread::spawn(move || {
            if prepare(&stream, &limits).is_ok() {
                connection(stream, tls.as_deref());
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// A connection the server loop answers on: a plain socket, or TLS over one.
pub trait Connection: Read + Write {
    /// The socket underneath, for its timeouts.
    fn socket(&self) -> &TcpStream;
    /// Signal the end of the answer.
    fn finish_writing(&mut self) -> io::Result<()>;
}

impl Connection for TcpStream {
    #[mvl::total]
    fn socket(&self) -> &TcpStream {
        self
    }

    #[mvl::partial]
    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

impl Connection for TlsServerStream {
    #[mvl::total]
    fn socket(&self) -> &TcpStream {
        self.tcp()
    }

    #[mvl::partial]
    fn finish_writing(&mut self) -> io::Result<()> {
        self.close_write()
    }
}

/// Set a fresh connection's options and timeouts, which bound the TLS
/// handshake as much as the request.
#[mvl::partial]
fn prepare(stream: &TcpStream, limits: &Limits) -> io::Result<()> {
    // The answer is written as a head and a body: don't hold the body back
    // for the head's acknowledgement.
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(limits.io_timeout))?;
    stream.set_write_timeout(Some(limits.io_timeout))
}

/// Tell a client that the listener is at its connection limit.
#[mvl::partial]
fn refuse_busy(stream: &mut TcpStream) {
    if stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .is_err()
    {
        return;
    }
    let busy = text(
        503,
        "Service Unavailable",
        "sluis: this listener is at its connection limit; try again shortly\n",
    );
    if write_response(stream, &busy).is_err() {
        // The client went away; nothing left to do for this connection.
    }
}

/// Answer one connection: for each request on it, read and parse the head
/// (and the body, if the listener takes one), call the handler, write the
/// response. The connection is kept alive (spike 005, P11: a handshake costs
/// 13 to 26 ms and a resolve is many small requests) for at most
/// `limits.max_requests_per_conn` requests, waiting `limits.keepalive_idle`
/// for the next one. It is closed after a malformed or oversized head or
/// body (a 400, 431 or other 4xx: the framing can't be trusted any more),
/// when the client asks (`Connection: close`, or HTTP/1.0 without
/// `keep-alive`), and after the last request allowed.
#[mvl::partial]
fn handle<S, F>(mut stream: S, limits: &Limits, with_body: bool, peer: Peer, handler: &F)
where
    S: Connection,
    F: Fn(Request) -> Response,
{
    {
        let mut reader = BufReader::new(&mut stream);
        let allowed = limits.max_requests_per_conn.max(1);
        for served in 1..=allowed {
            if !await_next_request(&mut reader, limits, served == 1) {
                return;
            }
            let mut head_only = false;
            let mut keep = served < allowed;
            let response = match read_request_head(&mut reader, limits) {
                Ok(text_head) => {
                    let http10 = text_head
                        .lines()
                        .next()
                        .is_some_and(|line| line.ends_with("HTTP/1.0"));
                    match parse_request_head(&text_head, limits) {
                        Ok(head) => {
                            head_only = head.method == "HEAD";
                            keep = keep && wants_keep_alive(&head, http10);
                            let body = if with_body {
                                read_request_body(&mut reader, &head, limits)
                            } else {
                                Ok(Vec::new())
                            };
                            match body {
                                Ok(body) => handler(Request {
                                    head,
                                    body,
                                    peer: peer.clone(),
                                }),
                                Err(e) => {
                                    keep = false;
                                    body_refusal(&e)
                                }
                            }
                        }
                        Err(e) => {
                            keep = false;
                            head_refusal(&e)
                        }
                    }
                }
                Err(HeadError::Closed | HeadError::Io(_)) => return,
                Err(e) => {
                    keep = false;
                    head_refusal(&e)
                }
            };
            if write_response_with(reader.get_mut(), &response, !head_only, keep).is_err() {
                // The client went away; nothing left to do for this connection.
                return;
            }
            if !keep {
                break;
            }
        }
    }
    linger(&mut stream, limits);
}

/// Whether the client wants the connection kept for another request:
/// HTTP/1.1 unless it says `Connection: close`, HTTP/1.0 only if it says
/// `keep-alive`.
#[mvl::total]
fn wants_keep_alive(head: &RequestHead, http10: bool) -> bool {
    let tokens = head.header("connection").unwrap_or("");
    let has = |wanted: &str| {
        tokens
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case(wanted))
    };
    if http10 {
        has("keep-alive") && !has("close")
    } else {
        !has("close")
    }
}

/// Wait up to `limits.keepalive_idle` for the first byte of the next request
/// on a kept-alive connection; false if the client closed or stayed silent.
/// Afterwards reads are bounded by `io_timeout` again. The `first` request
/// of a connection needs no waiting for.
#[mvl::partial]
fn await_next_request<S: Connection>(
    reader: &mut BufReader<&mut S>,
    limits: &Limits,
    first: bool,
) -> bool {
    if first {
        return true;
    }
    if reader
        .get_ref()
        .socket()
        .set_read_timeout(Some(limits.keepalive_idle))
        .is_err()
    {
        return false;
    }
    let arrived = matches!(reader.fill_buf(), Ok(buffered) if !buffered.is_empty());
    arrived
        && reader
            .get_ref()
            .socket()
            .set_read_timeout(Some(limits.io_timeout))
            .is_ok()
}

/// The answer to a request head that couldn't be read or parsed.
#[mvl::total]
fn head_refusal(error: &HeadError) -> Response {
    match error {
        HeadError::TooLarge | HeadError::TooManyHeaders => text(
            431,
            "Request Header Fields Too Large",
            "request head too large\n",
        ),
        e => text(400, "Bad Request", &format!("bad request: {e:?}\n")),
    }
}

/// How long a finished connection waits for the client to stop sending.
const LINGER: Duration = Duration::from_secs(1);

/// Close politely: signal the end of the answer, then read (and drop) what
/// the client is still sending, within a time and size bound. Closing with
/// unread input makes the kernel reset the connection, and a reset can
/// destroy the answer (a `413` to a client still uploading) before the
/// client reads it.
#[mvl::partial]
fn linger<S: Connection>(stream: &mut S, limits: &Limits) {
    if stream.finish_writing().is_err() {
        return;
    }
    if stream
        .socket()
        .set_read_timeout(Some(Duration::from_millis(200)))
        .is_err()
    {
        return;
    }
    let Some(deadline) = Instant::now().checked_add(LINGER) else {
        return;
    };
    let mut chunk = [0u8; 16 * 1024];
    // A bound on the number of reads, which bounds the bytes too.
    let reads = limits
        .max_body_bytes
        .saturating_mul(4)
        .min(64 * 1024 * 1024)
        .div_euclid(chunk.len());
    for _ in 0..reads {
        if Instant::now() >= deadline {
            return;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// The answer to a request whose body couldn't be read.
#[mvl::total]
fn body_refusal(error: &BodyError) -> Response {
    match error {
        BodyError::LengthRequired => text(
            411,
            "Length Required",
            "sluis: a request with a body needs Content-Length\n",
        ),
        BodyError::BadLength(value) => text(
            400,
            "Bad Request",
            &format!("sluis: Content-Length is not a number: {value}\n"),
        ),
        BodyError::TooLarge => text(
            413,
            "Content Too Large",
            "sluis: the request body is larger than this listener accepts\n",
        ),
        BodyError::ChunkedUnsupported => text(
            501,
            "Not Implemented",
            "sluis: chunked request bodies are not accepted; send Content-Length\n",
        ),
        BodyError::Io(_) => text(
            400,
            "Bad Request",
            "sluis: the request body did not arrive\n",
        ),
    }
}
