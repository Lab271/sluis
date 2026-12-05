//! A malware scan of fetched artifacts by ClamAV's `clamd` (#373).
//!
//! The gate streams the bytes to `clamd` over TCP with the `INSTREAM`
//! command: `zINSTREAM\0`, then chunks of a 4-byte big-endian length and
//! that many bytes, then a zero length. The answer is one line:
//! `stream: OK`, `stream: <signature> FOUND` or `stream: <why> ERROR`.
//!
//! Anything but a clear `OK` or `FOUND` is a [`ScanError`]: the gate fails
//! closed and never treats "couldn't scan" as "clean".

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Bytes per `INSTREAM` chunk.
const CHUNK: usize = 64 * 1024;

/// The longest answer read; a real one is a line.
const MAX_ANSWER: u64 = 4096;

/// What a scan found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    Clean,
    /// A signature matched; the name is what `clamd` reports.
    Found(String),
}

/// Why a scan gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// Resolve, connect, read, write or timeout failed.
    Network(String),
    /// `clamd` answered with an error (its size limit among them).
    Refused(String),
    /// The answer isn't one `clamd` documents.
    Malformed(String),
}

impl std::fmt::Display for ScanError {
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::Network(why) => write!(f, "clamd unreachable: {why}"),
            ScanError::Refused(why) => write!(f, "clamd refused the scan: {why}"),
            ScanError::Malformed(answer) => write!(f, "clamd gave an unexpected answer: {answer}"),
        }
    }
}

/// A `clamd` on a TCP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clamd {
    address: String,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl Clamd {
    /// A client for `host:port`, with timeouts of 5 s to connect and 60 s per
    /// read or write (scanning a large artifact takes a while).
    #[mvl::total]
    pub fn at(address: &str) -> Clamd {
        Clamd {
            address: address.to_string(),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(60),
        }
    }

    /// The same client with other timeouts.
    #[mvl::total]
    pub fn with_timeouts(self, connect_timeout: Duration, io_timeout: Duration) -> Clamd {
        Clamd {
            connect_timeout,
            io_timeout,
            ..self
        }
    }

    /// The `host:port` this client asks.
    #[mvl::total]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Scan `bytes`.
    #[mvl::partial]
    #[mvl::effect(Net)]
    pub fn scan(&self, bytes: &[u8]) -> Result<Scan, ScanError> {
        let net = |e: std::io::Error| ScanError::Network(e.to_string());
        let target = self
            .address
            .to_socket_addrs()
            .map_err(net)?
            .next()
            .ok_or_else(|| ScanError::Network(format!("{} doesn't resolve", self.address)))?;
        let mut stream = TcpStream::connect_timeout(&target, self.connect_timeout).map_err(net)?;
        stream
            .set_read_timeout(Some(self.io_timeout))
            .map_err(net)?;
        stream
            .set_write_timeout(Some(self.io_timeout))
            .map_err(net)?;
        stream.write_all(b"zINSTREAM\0").map_err(net)?;
        // clamd may answer early (its size limit) and close, so a failed
        // write isn't final: the answer read below decides.
        match send_chunks(&mut stream, bytes) {
            Ok(()) | Err(_) => {}
        }
        let mut answer = Vec::new();
        stream
            .take(MAX_ANSWER)
            .read_to_end(&mut answer)
            .map_err(net)?;
        parse(&answer)
    }
}

/// Send `bytes` as `INSTREAM` chunks, then the zero length that ends them.
#[mvl::partial]
#[mvl::effect(Net)]
fn send_chunks(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    for chunk in bytes.chunks(CHUNK) {
        let length =
            u32::try_from(chunk.len()).map_err(|_| std::io::Error::other("chunk too long"))?;
        stream.write_all(&length.to_be_bytes())?;
        stream.write_all(chunk)?;
    }
    stream.write_all(&0u32.to_be_bytes())
}

/// Read `clamd`'s answer line.
#[mvl::partial]
fn parse(answer: &[u8]) -> Result<Scan, ScanError> {
    let text = String::from_utf8_lossy(answer);
    let line = text.trim_end_matches(['\0', '\n', '\r', ' ']);
    let Some(rest) = line.strip_prefix("stream: ") else {
        return Err(ScanError::Malformed(line.to_string()));
    };
    if rest == "OK" {
        return Ok(Scan::Clean);
    }
    if let Some(signature) = rest.strip_suffix(" FOUND") {
        return Ok(Scan::Found(signature.to_string()));
    }
    if let Some(why) = rest.strip_suffix(" ERROR") {
        return Err(ScanError::Refused(why.to_string()));
    }
    Err(ScanError::Malformed(line.to_string()))
}
