//! HTTP/1.1, written in-tree (ADR-0001): the request and response parsers, a
//! bounded chunked decoder, the upstream client and the server loop.
//!
//! Every parser of untrusted input is total: it returns an error and never
//! panics (ADR-0004). Every read is bounded by [`limits::Limits`], and every
//! upstream call has a connect, read and overall timeout, so a stalled peer
//! fails fast instead of hanging a build (spike 001, finding 11).

pub mod chunked;
pub mod client;
pub mod limits;
pub mod proxy;
pub mod request;
pub mod response;
pub mod server;
pub mod tls;

pub use limits::Limits;
