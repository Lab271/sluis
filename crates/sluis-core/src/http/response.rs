//! Responses: parsing a status line, reading a response (by length, chunked,
//! or to close) within limits, and writing one.

use super::Limits;
use super::chunked::decode_chunked;
use std::io::{self, BufRead, Read, Write};

/// A response read from a peer, or to be written to one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The reason phrase.
    pub reason: String,
    /// Header lines in order.
    pub headers: Vec<(String, String)>,
    /// The body, decoded from its transfer coding.
    pub body: Vec<u8>,
}

impl Response {
    /// The value of the first header with this name, case-insensitively.
    #[mvl::total]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parse a status line like `HTTP/1.1 200 OK`.
#[mvl::total]
pub fn parse_status_line(line: &str) -> io::Result<(u16, String)> {
    let mut parts = line.trim_end().splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(invalid(format!("unexpected status line: {line}")));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..=999).contains(s))
        .ok_or_else(|| invalid(format!("bad status code in: {line}")))?;
    Ok((status, parts.next().unwrap_or("").to_string()))
}

/// Read a response. `head_only` is for responses to `HEAD` requests, which
/// have no body whatever their headers say.
#[mvl::partial]
pub fn read_response<R: BufRead>(
    reader: &mut R,
    limits: &Limits,
    head_only: bool,
) -> io::Result<Response> {
    read_response_reusable(reader, limits, head_only).map(|(response, _)| response)
}

/// Like [`read_response`], and says whether the connection can carry another
/// request: the body was framed by its length, by chunks, or absent, and the
/// server didn't ask to close.
#[mvl::partial]
pub fn read_response_reusable<R: BufRead>(
    reader: &mut R,
    limits: &Limits,
    head_only: bool,
) -> io::Result<(Response, bool)> {
    let mut status_line = String::new();
    if reader.read_line(&mut status_line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "eof before status line",
        ));
    }
    let (status, reason) = parse_status_line(&status_line)?;
    let headers = read_headers(reader, limits)?;
    reject_smuggling(&headers)?;
    let response = Response {
        status,
        reason,
        headers,
        body: Vec::new(),
    };
    let no_body = head_only || status == 304 || status == 204 || (100..200).contains(&status);
    let keep_alive = !response
        .header("connection")
        .is_some_and(|v| v.eq_ignore_ascii_case("close"));
    if no_body {
        return Ok((response, keep_alive));
    }
    let framed = response.header("transfer-encoding").is_some()
        || response.header("content-length").is_some();
    let body = if response
        .header("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
    {
        decode_chunked(reader, limits.max_body_bytes)?
    } else if let Some(len) = response.header("content-length") {
        let len: usize = len
            .trim()
            .parse()
            .map_err(|_| invalid(format!("bad content-length: {len}")))?;
        if len > limits.max_body_bytes {
            return Err(invalid(format!("body of {len} bytes exceeds the limit")));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body)?;
        body
    } else {
        read_to_close(reader, limits.max_body_bytes)?
    };
    Ok((Response { body, ..response }, framed && keep_alive))
}

/// Reject a response smuggling attempt (RFC 9112 section 6.3): both
/// `Content-Length` and `Transfer-Encoding` present, or multiple
/// `Content-Length` headers with different values.
#[mvl::total]
fn reject_smuggling(headers: &[(String, String)]) -> io::Result<()> {
    let has_transfer_encoding = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    let mut content_lengths = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.trim());
    let Some(first) = content_lengths.next() else {
        return Ok(());
    };
    if has_transfer_encoding {
        return Err(invalid(
            "response carries both Content-Length and Transfer-Encoding".to_string(),
        ));
    }
    if content_lengths.any(|v| v != first) {
        return Err(invalid(
            "response carries multiple different Content-Length values".to_string(),
        ));
    }
    Ok(())
}

/// Read header lines up to the blank line, within the head limits.
#[mvl::partial]
fn read_headers<R: BufRead>(reader: &mut R, limits: &Limits) -> io::Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    let mut bytes: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof in response headers",
            ));
        }
        bytes = bytes
            .checked_add(line.len())
            .filter(|b| *b <= limits.max_head_bytes)
            .ok_or_else(|| invalid("response head too large".to_string()))?;
        let line = line.trim_end();
        if line.is_empty() {
            return Ok(headers);
        }
        if headers.len() >= limits.max_headers {
            return Err(invalid("too many response headers".to_string()));
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.to_string(), v.trim().to_string()));
        }
    }
}

/// Read a body until the peer closes, within the limit. Tolerates a TLS peer
/// that closes without close_notify.
#[mvl::partial]
fn read_to_close<R: Read>(reader: &mut R, max_body_bytes: usize) -> io::Result<Vec<u8>> {
    let limit = u64::try_from(max_body_bytes)
        .ok()
        .and_then(|m| m.checked_add(1))
        .ok_or_else(|| invalid("body limit too large".to_string()))?;
    let mut body = Vec::new();
    match reader.take(limit).read_to_end(&mut body) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e),
    }
    if body.len() > max_body_bytes {
        return Err(invalid("body exceeds the limit".to_string()));
    }
    Ok(body)
}

/// Write a response with `Content-Length` and `Connection: close`.
#[mvl::partial]
pub fn write_response<W: Write>(writer: &mut W, response: &Response) -> io::Result<()> {
    write_response_as(writer, response, true)
}

/// Write `response`; with `include_body` false only the head (a `HEAD`
/// request's answer), still with the `Content-Length` the body would have.
/// Always `Connection: close`; see [`write_response_keep`].
#[mvl::partial]
pub fn write_response_as<W: Write>(
    writer: &mut W,
    response: &Response,
    include_body: bool,
) -> io::Result<()> {
    write_response_keep(writer, response, include_body, false)
}

/// Like [`write_response_as`], saying `Connection: keep-alive` when
/// `keep_alive` and `Connection: close` otherwise.
#[mvl::partial]
pub fn write_response_keep<W: Write>(
    writer: &mut W,
    response: &Response,
    include_body: bool,
    keep_alive: bool,
) -> io::Result<()> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason);
    for (k, v) in &response.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: {connection}\r\n\r\n",
        response.body.len()
    ));
    writer.write_all(head.as_bytes())?;
    if include_body {
        writer.write_all(&response.body)?;
    }
    writer.flush()
}

#[mvl::total]
fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
