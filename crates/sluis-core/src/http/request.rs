//! Request heads: reading them from a client, bounded, and parsing them.

use super::Limits;
use std::io::{BufRead, Read};

/// A parsed HTTP/1.x request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    /// The method, e.g. `GET`.
    pub method: String,
    /// The request target, always starting with `/`.
    pub path: String,
    /// Header lines in order, names as sent.
    pub headers: Vec<(String, String)>,
}

impl RequestHead {
    /// A plain GET for `path`, with no headers.
    #[mvl::total]
    pub fn get(path: &str) -> RequestHead {
        RequestHead {
            method: "GET".to_string(),
            path: path.to_string(),
            headers: Vec::new(),
        }
    }

    /// The value of the first header with this name, case-insensitively.
    #[mvl::total]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Why a request head was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadError {
    /// The request line was empty.
    Empty,
    /// The request line had no method.
    MissingMethod,
    /// The request target was missing or didn't start with `/`.
    BadPath,
    /// Not HTTP/1.0 or HTTP/1.1, or trailing garbage on the request line.
    UnsupportedRequestLine(String),
    /// More header lines than the limit allows.
    TooManyHeaders,
    /// A header line without a colon, or with an invalid name.
    MalformedHeader(String),
    /// The head exceeded the size limit.
    TooLarge,
    /// Both `Content-Length` and `Transfer-Encoding` were present, or
    /// `Content-Length` was repeated with different values (RFC 9112 section
    /// 6.3): a request smuggling attempt.
    Smuggling,
    /// The peer closed the connection before the head ended.
    Closed,
    /// A read failed.
    Io(String),
}

/// Characters allowed in a header name (RFC 9110 `tchar`).
#[mvl::total]
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// Parse a request head: the request line and header lines, without the final
/// blank line, as returned by [`read_request_head`].
#[mvl::total]
pub fn parse_request_head(head: &str, limits: &Limits) -> Result<RequestHead, HeadError> {
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or(HeadError::Empty)?;
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|m| !m.is_empty() && m.chars().all(is_token_char))
        .ok_or(HeadError::MissingMethod)?;
    let path = parts
        .next()
        .filter(|p| p.starts_with('/'))
        .ok_or(HeadError::BadPath)?;
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || !(version == "HTTP/1.1" || version == "HTTP/1.0") {
        return Err(HeadError::UnsupportedRequestLine(request_line.to_string()));
    }
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if headers.len() >= limits.max_headers {
            return Err(HeadError::TooManyHeaders);
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| HeadError::MalformedHeader(line.to_string()))?;
        if name.is_empty() || !name.chars().all(is_token_char) {
            return Err(HeadError::MalformedHeader(line.to_string()));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    reject_smuggling(&headers)?;
    Ok(RequestHead {
        method: method.to_string(),
        path: path.to_string(),
        headers,
    })
}

/// Reject a request smuggling attempt (RFC 9112 section 6.3): both
/// `Content-Length` and `Transfer-Encoding` present, or multiple
/// `Content-Length` headers with different values.
#[mvl::total]
fn reject_smuggling(headers: &[(String, String)]) -> Result<(), HeadError> {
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
    if has_transfer_encoding || content_lengths.any(|v| v != first) {
        return Err(HeadError::Smuggling);
    }
    Ok(())
}

/// Read a request head from a client, up to and excluding the blank line that
/// ends it, bounded by `limits.max_head_bytes`. A line is read no further than
/// the bound either: a peer sending one endless line without a newline is
/// refused after `max_head_bytes`, not buffered until it stops (#316).
#[mvl::partial]
pub fn read_request_head<R: BufRead>(reader: &mut R, limits: &Limits) -> Result<String, HeadError> {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        // One byte past what is left, so that a line which uses it all is seen
        // to be over the bound.
        let room = limits
            .max_head_bytes
            .saturating_sub(head.len())
            .saturating_add(1);
        let n = reader
            .by_ref()
            .take(u64::try_from(room).unwrap_or(u64::MAX))
            .read_line(&mut line)
            .map_err(|e| HeadError::Io(e.to_string()))?;
        if n == 0 {
            return Err(HeadError::Closed);
        }
        let total = head
            .len()
            .checked_add(line.len())
            .ok_or(HeadError::TooLarge)?;
        if total > limits.max_head_bytes {
            return Err(HeadError::TooLarge);
        }
        if line == "\r\n" || line == "\n" {
            return Ok(head.trim_end().to_string());
        }
        head.push_str(&line);
    }
}

/// Why a request body wasn't read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError {
    /// A body-carrying request without a `Content-Length`.
    LengthRequired,
    /// `Content-Length` isn't a number.
    BadLength(String),
    /// The body is larger than the listener's limit.
    TooLarge,
    /// `Transfer-Encoding` on a request: chunked request bodies aren't accepted.
    ChunkedUnsupported,
    /// The connection ended or failed before the whole body arrived.
    Io(String),
}

/// Read a request's body: exactly `Content-Length` bytes, at most
/// `limits.max_body_bytes`. No `Content-Length` means no body when `head`
/// is a `GET` or `HEAD`, and [`BodyError::LengthRequired`] for other methods.
#[mvl::partial]
pub fn read_request_body<R: std::io::Read>(
    reader: &mut R,
    head: &RequestHead,
    limits: &Limits,
) -> Result<Vec<u8>, BodyError> {
    if head.header("transfer-encoding").is_some() {
        return Err(BodyError::ChunkedUnsupported);
    }
    let Some(length) = head.header("content-length") else {
        return match head.method.as_str() {
            "GET" | "HEAD" => Ok(Vec::new()),
            _ => Err(BodyError::LengthRequired),
        };
    };
    let length: usize = length
        .trim()
        .parse()
        .map_err(|_| BodyError::BadLength(length.to_string()))?;
    if length > limits.max_body_bytes {
        return Err(BodyError::TooLarge);
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|e| BodyError::Io(e.to_string()))?;
    Ok(body)
}
