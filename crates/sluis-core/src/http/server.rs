//! The server loop: one thread per connection, each request head read within
//! limits and a read timeout, answered by a handler, then closed.

use super::Limits;
use super::request::{HeadError, RequestHead, parse_request_head, read_request_head};
use super::response::{Response, write_response};
use std::io::BufReader;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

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

/// Accept connections forever, answering each request with `handler`.
#[mvl::partial]
pub fn serve<F>(listener: TcpListener, limits: Limits, handler: F)
where
    F: Fn(RequestHead) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    for stream in listener.incoming().flatten() {
        let handler = Arc::clone(&handler);
        std::thread::spawn(move || handle(stream, &limits, handler.as_ref()));
    }
}

/// Answer one connection: read and parse the head, call the handler, write
/// the response. A malformed or oversized head gets a 400 or 431.
#[mvl::partial]
fn handle<F>(mut stream: TcpStream, limits: &Limits, handler: &F)
where
    F: Fn(RequestHead) -> Response,
{
    if stream.set_read_timeout(Some(limits.io_timeout)).is_err() {
        return;
    }
    if stream.set_write_timeout(Some(limits.io_timeout)).is_err() {
        return;
    }
    let head = {
        let mut reader = BufReader::new(&stream);
        read_request_head(&mut reader, limits)
    };
    let response = match head.and_then(|h| parse_request_head(&h, limits)) {
        Ok(request) => handler(request),
        Err(HeadError::TooLarge | HeadError::TooManyHeaders) => text(
            431,
            "Request Header Fields Too Large",
            "request head too large\n",
        ),
        Err(HeadError::Closed | HeadError::Io(_)) => return,
        Err(e) => text(400, "Bad Request", &format!("bad request: {e:?}\n")),
    };
    if write_response(&mut stream, &response).is_err() {
        // The client went away; nothing left to do for this connection.
    }
}
