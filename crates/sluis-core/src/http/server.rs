//! The server loop: one thread per connection, each request head read within
//! limits and a read timeout, answered by a handler, then closed. A listener
//! serves at most `Limits::max_connections` connections at once; further ones
//! get a quick `503`, so a flood on one listener can't starve another
//! (ADR-0008: the data plane and the control plane are separate listeners).

use super::Limits;
use super::request::{
    BodyError, HeadError, RequestHead, parse_request_head, read_request_body, read_request_head,
};
use super::response::{Response, write_response, write_response_as};
use std::io::{BufReader, Read};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A request with its body, for listeners that take one (the control plane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub head: RequestHead,
    pub body: Vec<u8>,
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

#[mvl::partial]
fn serve_with<F>(listener: TcpListener, limits: Limits, with_body: bool, handler: F)
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let active = Arc::new(AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        if active.fetch_add(1, Ordering::SeqCst) >= limits.max_connections {
            active.fetch_sub(1, Ordering::SeqCst);
            refuse_busy(&mut stream);
            continue;
        }
        let handler = Arc::clone(&handler);
        let active = Arc::clone(&active);
        std::thread::spawn(move || {
            handle(stream, &limits, with_body, handler.as_ref());
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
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

/// Answer one connection: read and parse the head (and the body, if the
/// listener takes one), call the handler, write the response. A malformed or
/// oversized head gets a 400 or 431, a bad or oversized body a 4xx.
#[mvl::partial]
fn handle<F>(mut stream: TcpStream, limits: &Limits, with_body: bool, handler: &F)
where
    F: Fn(Request) -> Response,
{
    // The answer is written as a head and a body: don't hold the body back
    // for the head's acknowledgement.
    if stream.set_nodelay(true).is_err() {
        return;
    }
    if stream.set_read_timeout(Some(limits.io_timeout)).is_err() {
        return;
    }
    if stream.set_write_timeout(Some(limits.io_timeout)).is_err() {
        return;
    }
    let mut head_only = false;
    let response = {
        let mut reader = BufReader::new(&stream);
        match read_request_head(&mut reader, limits).and_then(|h| parse_request_head(&h, limits)) {
            Ok(head) => {
                head_only = head.method == "HEAD";
                let body = if with_body {
                    read_request_body(&mut reader, &head, limits)
                } else {
                    Ok(Vec::new())
                };
                match body {
                    Ok(body) => handler(Request { head, body }),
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
        }
    };
    if write_response_as(&mut stream, &response, !head_only).is_err() {
        // The client went away; nothing left to do for this connection.
        return;
    }
    linger(&mut stream, limits);
}

/// How long a finished connection waits for the client to stop sending.
const LINGER: Duration = Duration::from_secs(1);

/// Close politely: signal the end of the answer, then read (and drop) what
/// the client is still sending, within a time and size bound. Closing with
/// unread input makes the kernel reset the connection, and a reset can
/// destroy the answer (a `413` to a client still uploading) before the
/// client reads it.
#[mvl::partial]
fn linger(stream: &mut TcpStream, limits: &Limits) {
    if stream.shutdown(Shutdown::Write).is_err() {
        return;
    }
    if stream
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
