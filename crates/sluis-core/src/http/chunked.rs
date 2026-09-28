//! Chunked transfer coding (RFC 9112, section 7.1), decoded with a size limit.

use std::io::{self, BufRead};

/// Longest a chunk-size line (including any chunk extension) may be, so a
/// hostile peer can't force unbounded buffering with one `read_line` call.
const MAX_SIZE_LINE_BYTES: usize = 2 * 1024;

/// Longest a single trailer line may be, for the same reason.
const MAX_TRAILER_LINE_BYTES: usize = 2 * 1024;

/// Most trailer lines a chunked body may carry.
const MAX_TRAILERS: usize = 100;

/// Decode a chunked body. Chunk extensions and trailers are read and ignored.
/// Fails if the body would exceed `max_body_bytes`.
#[mvl::partial]
pub fn decode_chunked<R: BufRead>(reader: &mut R, max_body_bytes: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof in chunk size",
            ));
        }
        if size_line.len() > MAX_SIZE_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk size line too large",
            ));
        }
        let size_hex = size_line.trim_end().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad chunk size: {size_hex:?}"),
            )
        })?;
        if size == 0 {
            skip_trailers(reader)?;
            return Ok(body);
        }
        let new_len = body
            .len()
            .checked_add(size)
            .filter(|len| *len <= max_body_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunked body too large"))?;
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk)?;
        body.extend_from_slice(&chunk);
        if body.len() != new_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short chunk"));
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk",
            ));
        }
    }
}

/// Read trailer lines until the empty line that ends the message, bounded in
/// both count and per-line length.
#[mvl::partial]
fn skip_trailers<R: BufRead>(reader: &mut R) -> io::Result<()> {
    for _ in 0..MAX_TRAILERS {
        let mut trailer = String::new();
        if reader.read_line(&mut trailer)? == 0 || trailer.trim_end().is_empty() {
            return Ok(());
        }
        if trailer.len() > MAX_TRAILER_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailer line too large",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "too many trailer lines",
    ))
}
