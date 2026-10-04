//! The TLS boundary (ADR-0004): the one module that touches rustls. rustls uses
//! trait objects internally, but this module's own code writes none, so it
//! passes rust-limit without the exemption ADR-0004 allowed for. Every other
//! module uses the concrete wrappers below.
//!
//! Two kinds of peer: the registries, verified against the Mozilla roots,
//! and sluis's own server, where both ends present a certificate from
//! sluis's CA (mTLS, E8-S1, ADR-0007). The CA, its certificates and its CRL
//! are made by hand for now (docs/mtls.md); issuing them in code is #210.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// A TLS client configuration: rustls with the ring provider and the Mozilla
/// roots from webpki-roots (ADR-0001), or sluis's CA and a client
/// certificate.
#[derive(Clone, Debug)]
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

    /// The configuration for talking to a sluis server: trust only the CA
    /// in `files.server_ca` (pinned, not the Mozilla roots) and present the
    /// client certificate and key.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn with_pinned_ca(files: &ClientFiles) -> Result<TlsClient, String> {
        let roots = read_roots(&files.server_ca)?;
        let certs = read_certs(&files.cert)?;
        let key = read_key(&files.key)?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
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

/// The files a downstream talks to a sluis server with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientFiles {
    /// The CA the server's certificate must chain to.
    pub server_ca: PathBuf,
    /// This machine's certificate (PEM, the chain if there is one).
    pub cert: PathBuf,
    /// Its private key (PEM, PKCS#8 or SEC1).
    pub key: PathBuf,
}

/// The files a sluis server's listeners take TLS from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFiles {
    /// The server's certificate chain (PEM).
    pub cert: PathBuf,
    /// Its private key (PEM).
    pub key: PathBuf,
    /// The CA every client certificate must chain to.
    pub client_ca: PathBuf,
    /// That CA's certificate revocation list (PEM): a revoked client is
    /// refused in the handshake.
    pub client_crl: PathBuf,
}

/// A file's modification time and size, to notice that it changed.
type Stamp = Option<(SystemTime, u64)>;

/// The TLS side of a sluis server listener: every client must present a
/// certificate from the client CA that its CRL doesn't revoke, or the
/// handshake fails before a byte of HTTP is read (ADR-0007, reject early).
#[derive(Debug)]
pub struct TlsServer {
    files: ServerFiles,
    state: Mutex<(Vec<Stamp>, Arc<rustls::ServerConfig>)>,
}

/// What [`TlsServer::refresh`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refresh {
    /// No file changed.
    Unchanged,
    /// A file changed and the new configuration is in force (a new CRL,
    /// say), for every connection from now on.
    Loaded,
    /// A file changed and can't be used: the configuration in force stays,
    /// and this says why.
    Refused(String),
}

impl TlsServer {
    /// Read the files. Any that's missing or unusable is an error: a server
    /// configured for TLS never starts without it.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn load(files: ServerFiles) -> Result<TlsServer, String> {
        let stamps = stamps(&files);
        let config = server_config(&files)?;
        Ok(TlsServer {
            files,
            state: Mutex::new((stamps, config)),
        })
    }

    /// Read the files again if one changed since they were last read: a new
    /// CRL takes effect at the next connection, without a restart, the way
    /// the policy file does (ADR-0008). A change that doesn't load leaves the
    /// configuration in force, and is reported once.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn refresh(&self) -> Refresh {
        let now = stamps(&self.files);
        let Ok(mut state) = self.state.lock() else {
            return Refresh::Refused("the TLS configuration lock was poisoned".to_string());
        };
        if now == state.0 {
            return Refresh::Unchanged;
        }
        state.0 = now;
        match server_config(&self.files) {
            Ok(config) => {
                state.1 = config;
                Refresh::Loaded
            }
            Err(e) => Refresh::Refused(e),
        }
    }

    /// The handshake on an accepted socket, finished within `within` in
    /// all: a client that trickles its handshake a byte at a time can't hold
    /// a connection (and a thread) longer than that, whatever the socket's
    /// per-read timeout. A client without a valid certificate fails here.
    #[mvl::partial]
    pub fn accept(&self, sock: TcpStream, within: Duration) -> Result<TlsServerStream, String> {
        let config = self
            .state
            .lock()
            .map(|state| Arc::clone(&state.1))
            .map_err(|_| "the TLS configuration lock was poisoned".to_string())?;
        let mut conn = rustls::ServerConnection::new(config).map_err(|e| e.to_string())?;
        let deadline = Instant::now()
            .checked_add(within)
            .ok_or_else(|| "handshake timeout too large".to_string())?;
        let read_timeout = sock.read_timeout().map_err(|e| e.to_string())?;
        // A second handle on the same socket: the handshake reads through it,
        // and the connection keeps the first.
        let mut bounded = Bounded {
            sock: sock.try_clone().map_err(|e| e.to_string())?,
            deadline,
        };
        // Each round trip moves the handshake on, or fails; a TLS 1.3
        // handshake with a client certificate takes two.
        for _ in 0..16 {
            if !conn.is_handshaking() {
                sock.set_read_timeout(read_timeout)
                    .map_err(|e| e.to_string())?;
                return Ok(TlsServerStream {
                    inner: rustls::StreamOwned::new(conn, sock),
                });
            }
            conn.complete_io(&mut bounded).map_err(|e| e.to_string())?;
        }
        Err("the TLS handshake did not finish".to_string())
    }
}

/// A socket whose every read must finish by `deadline`: each read waits at
/// most the time left.
struct Bounded {
    sock: TcpStream,
    deadline: Instant,
}

impl Read for Bounded {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "handshake deadline passed"))?;
        self.sock.set_read_timeout(Some(left))?;
        self.sock.read(buf)
    }
}

impl Write for Bounded {
    #[mvl::partial]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.write(buf)
    }

    #[mvl::partial]
    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// An established server TLS connection over TCP, with a verified client.
pub struct TlsServerStream {
    inner: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
}

impl TlsServerStream {
    /// The socket underneath, for its timeouts.
    #[mvl::total]
    pub fn tcp(&self) -> &TcpStream {
        &self.inner.sock
    }

    /// End the answer: `close_notify`, then the socket's write side.
    #[mvl::partial]
    pub fn close_write(&mut self) -> io::Result<()> {
        self.inner.conn.send_close_notify();
        self.inner.flush()?;
        self.inner.sock.shutdown(Shutdown::Write)
    }
}

impl Read for TlsServerStream {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsServerStream {
    #[mvl::partial]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    #[mvl::partial]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The server configuration from `files`: mandatory client certificates
/// from the client CA, checked against its CRL.
#[mvl::partial]
#[mvl::effect(Fs)]
fn server_config(files: &ServerFiles) -> Result<Arc<rustls::ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = read_roots(&files.client_ca)?;
    let crls = read_crls(&files.client_crl)?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .with_crls(crls)
    .build()
    .map_err(|e| format!("{}: {e}", files.client_crl.display()))?;
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(read_certs(&files.cert)?, read_key(&files.key)?)
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
    Ok(Arc::new(config))
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn stamps(files: &ServerFiles) -> Vec<Stamp> {
    [&files.cert, &files.key, &files.client_ca, &files.client_crl]
        .iter()
        .map(|path| {
            fs::metadata(path)
                .ok()
                .and_then(|m| Some((m.modified().ok()?, m.len())))
        })
        .collect()
}

/// Every certificate in a PEM file; at least one.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate in the file", path.display()));
    }
    Ok(certs)
}

/// The CA certificates in a PEM file, as the only roots to trust.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_roots(path: &Path) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in read_certs(path)? {
        roots
            .add(cert)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(roots)
}

/// The private key in a PEM file.
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Every CRL in a PEM file; at least one, so revocation is never off by
/// accident (a CA with nothing revoked still has a CRL, an empty one).
#[mvl::partial]
#[mvl::effect(Fs)]
fn read_crls(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let crls = CertificateRevocationListDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if crls.is_empty() {
        return Err(format!("{}: no CRL in the file", path.display()));
    }
    Ok(crls)
}
