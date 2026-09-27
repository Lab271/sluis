//! The TLS boundary (ADR-0004): the one module that touches rustls. rustls uses
//! trait objects internally, but this module's own code writes none, so it
//! passes rust-limit without the exemption ADR-0004 allowed for. Every other
//! module uses the concrete wrappers below.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

/// A TLS client configuration: rustls with the ring provider and the Mozilla
/// roots from webpki-roots (ADR-0001).
#[derive(Clone)]
pub struct TlsClient {
    config: Arc<rustls::ClientConfig>,
}

/// An established client TLS connection over TCP.
pub struct TlsStream {
    inner: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
}

impl TlsClient {
    /// Build the client configuration with the Mozilla roots. (Not named `new`:
    /// rust-total's recursion check matches the callee name, and this body
    /// calls rustls constructors named `new`.)
    #[mvl::total]
    pub fn with_mozilla_roots() -> Result<TlsClient, String> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(TlsClient {
            config: Arc::new(config),
        })
    }

    /// Start a TLS session to `host` over an already connected socket. The
    /// handshake itself happens on the first read or write, so it is bounded by
    /// the socket's timeouts.
    #[mvl::total]
    pub fn connect(&self, host: &str, sock: TcpStream) -> Result<TlsStream, String> {
        let name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let conn = rustls::ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|e| e.to_string())?;
        Ok(TlsStream {
            inner: rustls::StreamOwned::new(conn, sock),
        })
    }
}

impl Read for TlsStream {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsStream {
    #[mvl::partial]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    #[mvl::partial]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
