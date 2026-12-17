//! The server loop: one thread per connection, each request head read within
//! limits and a read timeout, answered by a handler, then kept open for the next request or closed. A listener
//! serves at most `Limits::max_connections` connections at once; further ones
//! get a quick `503`, so a flood on one listener can't starve another
//! (ADR-0008: the data plane and the control plane are separate listeners).
//! A listener of a sluis server can require mTLS ([`serve_tls`], E8-S1).

use super::Limits;
use super::request::{
    BodyError, HeadError, RequestHead, parse_request_head, read_request_body, read_request_head,
};
use super::response::{Response, write_response, write_response_keep};
use super::tls::{Refresh, TlsNote, TlsServer, TlsServerStream, refusal_key};
use crate::identity::{ClientCert, Identity};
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
/// certificate it presented and the enrolment that was issued under. The
/// address is for in-memory decisions only (rate limits, the balancers'
/// `X-Forwarded-For`): no log row carries it (#472, ADR-0036).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub addr: Option<SocketAddr>,
    pub client: Option<ClientCert>,
    /// The enrolment the certificate was issued under, when on record.
    pub enrolment_id: Option<String>,
}

impl Peer {
    /// The common name of the client certificate, if one was presented.
    #[mvl::total]
    pub fn subject(&self) -> Option<&str> {
        self.client.as_ref()?.name.as_deref()
    }

    /// Who, for a log row: the machine its certificate names, or anonymous.
    #[mvl::total]
    pub fn identity(&self) -> Identity {
        match &self.client {
            Some(cert) => Identity::Machine {
                cert: cert.clone(),
                enrolment_id: self.enrolment_id.clone(),
            },
            None => Identity::Anonymous,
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
                    let client = stream.client();
                    let enrolment_id = client.as_ref().and_then(|c| tls.enrolment_of(c));
                    let who = Peer {
                        addr: peer,
                        client,
                        enrolment_id,
                    };
                    handle(stream, &limits, with_body, who, &handler)
                }
                Err(reason) => {
                    let client = tls.take_refused_client();
                    let Some(peer) = peer else {
                        return;
                    };
                    let key = refusal_key(&reason, client.as_ref());
                    if let Some(left_out) = tls.refused(&key) {
                        let enrolment_id = client.as_ref().and_then(|c| tls.enrolment_of(c));
                        note(TlsNote::Handshake {
                            peer: peer.to_string(),
                            reason,
                            left_out,
                            client,
                            enrolment_id,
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
                ..Peer::default()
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

/// A connection as it is read: the connection itself, except that while a
/// request is arriving no read may block past that request's deadline.
/// `Limits::io_timeout` bounds each read alone, so a peer sending a byte every
/// few seconds would never trip it (#316).
struct Within<S> {
    stream: S,
    /// When the request being read must be complete; `None` between requests.
    deadline: Option<Instant>,
    io_timeout: Duration,
}

impl<S: Connection> Read for Within<S> {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let wait = left.min(self.io_timeout);
            self.stream.socket().set_read_timeout(Some(wait))?;
        }
        self.stream.read(buf)
    }
}

/// Wait for the first byte of the next request, then start its clock
/// (`limits.request_timeout`). The wait is `idle_timeout` after a request that
/// was answered, `io_timeout` before the first. False when the peer closed,
/// the wait ran out (a connection that sends nothing is not a request), or the
/// socket refused a timeout.
#[mvl::partial]
fn begin_request<S: Connection>(
    reader: &mut BufReader<Within<S>>,
    limits: &Limits,
    served: usize,
) -> bool {
    reader.get_mut().deadline = None;
    let wait = if served > 0 {
        limits.idle_timeout
    } else {
        limits.io_timeout
    };
    if reader
        .get_ref()
        .stream
        .socket()
        .set_read_timeout(Some(wait))
        .is_err()
    {
        return false;
    }
    if !reader.fill_buf().is_ok_and(|first| !first.is_empty()) {
        return false;
    }
    reader.get_mut().deadline = limits
        .request_timeout
        .and_then(|within| Instant::now().checked_add(within));
    // The rest of the request is read under io_timeout.
    reader
        .get_ref()
        .stream
        .socket()
        .set_read_timeout(Some(limits.io_timeout))
        .is_ok()
}

/// Answer a connection: for each request read and parse the head (and the
/// body, if the listener takes one), call the handler, write the response.
/// The connection stays open for the next request (keep-alive, spike 005
/// P11) until the client says `Connection: close`, speaks HTTP/1.0, has had
/// `limits.max_requests_per_connection` answers, or is idle for
/// `limits.idle_timeout`. A malformed or oversized head gets a 400 or 431,
/// a bad or oversized body a 4xx, and the connection is closed after it.
#[mvl::partial]
fn handle<S, F>(stream: S, limits: &Limits, with_body: bool, peer: Peer, handler: &F)
where
    S: Connection,
    F: Fn(Request) -> Response,
{
    let mut reader = BufReader::new(Within {
        stream,
        deadline: None,
        io_timeout: limits.io_timeout,
    });
    let mut served = 0usize;
    loop {
        // A next request waits under the idle timeout, so the slot isn't held long.
        if !begin_request(&mut reader, limits, served) {
            return;
        }
        let head_text = read_request_head(&mut reader, limits);
        let mut head_only = false;
        let mut keep = false;
        let response = match head_text.and_then(|h| {
            let http11 = h.lines().next().is_some_and(|l| l.ends_with("HTTP/1.1"));
            parse_request_head(&h, limits).map(|head| (head, http11))
        }) {
            Ok((head, http11)) => {
                head_only = head.method == "HEAD";
                let wants_close = head
                    .header("connection")
                    .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
                let body = if with_body {
                    read_request_body(&mut reader, &head, limits)
                } else {
                    Ok(Vec::new())
                };
                match body {
                    Ok(body) => {
                        served = served.saturating_add(1);
                        keep =
                            http11 && !wants_close && served < limits.max_requests_per_connection;
                        handler(Request {
                            head,
                            body,
                            peer: peer.clone(),
                        })
                    }
                    Err(e) => body_refusal(&e),
                }
            }
            Err(HeadError::TooLarge | HeadError::TooManyHeaders) => text(
                431,
                "Request Header Fields Too Large",
                "request head too large\n",
            ),
            Err(HeadError::Closed | HeadError::Io(_)) => return,
            Err(e) => text(400, "Bad Request", &format!("bad request: {e:?}\n")),
        };
        if write_response_keep(&mut reader.get_mut().stream, &response, !head_only, keep).is_err() {
            // The client went away; nothing left to do for this connection.
            return;
        }
        if !keep {
            break;
        }
    }
    // What the reader still buffered is dropped with it, as before.
    let mut within = reader.into_inner();
    linger(&mut within.stream, limits);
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
