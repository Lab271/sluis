//! The TLS boundary (ADR-0004): the one module that touches rustls. rustls uses
//! trait objects internally, but this module's own code writes none, so it
//! passes rust-limit without the exemption ADR-0004 allowed for. Every other
//! module uses the concrete wrappers below.
//!
//! Two kinds of peer: the registries, verified against the Mozilla roots,
//! and sluis's own server, where both ends present a certificate from
//! sluis's CA (mTLS, E8-S1, ADR-0007). The CA, its certificates and its CRL
//! are made by hand for now (docs/mtls.md); issuing them in code is #210.

use crate::enroll::Enrollments;
use crate::hash::{Sha256, to_hex};
use crate::identity::ClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;
use std::time::{Duration, Instant, SystemTime};

/// A TLS client configuration: rustls with the ring provider and the Mozilla
/// roots from webpki-roots (ADR-0001), or sluis's CA and a client
/// certificate.
#[derive(Clone, Debug)]
pub struct TlsClient {
    /// Behind a lock so a renewed certificate takes effect for every clone
    /// of this client at its next connection (`reload`).
    config: Arc<RwLock<Arc<rustls::ClientConfig>>>,
}

/// The CA certificates in PEM text, as the only roots to trust.
#[mvl::partial]
fn roots_from_pem(root_pem: &str) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(root_pem.as_bytes()) {
        let cert = cert.map_err(|e| format!("the CA certificate: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("the CA certificate: {e}"))?;
    }
    if roots.is_empty() {
        return Err("no certificate in the CA".to_string());
    }
    Ok(roots)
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
        Ok(TlsClient::from_config(config))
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
        Ok(TlsClient::from_config(config))
    }

    /// The same, from PEM text held in memory: what a `--no-cache` proxy
    /// enrolled with, which never reaches a file (#338).
    #[mvl::partial]
    pub fn with_pem(root_pem: &str, cert_pem: &str, key_pem: &str) -> Result<TlsClient, String> {
        let roots = roots_from_pem(root_pem)?;
        let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("the client certificate: {e}"))?;
        if certs.is_empty() {
            return Err("no certificate in the client certificate".to_string());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| format!("the client key: {e}"))?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("the client certificate: {e}"))?;
        Ok(TlsClient::from_config(config))
    }

    #[mvl::total]
    fn from_config(config: rustls::ClientConfig) -> TlsClient {
        TlsClient {
            config: Arc::new(RwLock::new(Arc::new(config))),
        }
    }

    /// Take up the certificate and key now in `files`: every clone of this
    /// client uses them from its next connection on. Keeps the old ones if
    /// the files can't be read.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn reload(&self, files: &ClientFiles) -> Result<(), String> {
        self.replace(&TlsClient::with_pinned_ca(files)?);
        Ok(())
    }

    /// Take up `fresh`'s configuration: every clone of this client uses it
    /// from its next connection on.
    #[mvl::total]
    pub fn replace(&self, fresh: &TlsClient) {
        let current = fresh.current();
        match self.config.write() {
            Ok(mut slot) => *slot = current,
            Err(poisoned) => *poisoned.into_inner() = current,
        }
    }

    #[mvl::total]
    fn current(&self) -> Arc<rustls::ClientConfig> {
        match self.config.read() {
            Ok(slot) => Arc::clone(&slot),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Trust only the CA certificate(s) in `root_pem`, and present no client
    /// certificate: what a client does to redeem an invitation, before it
    /// has one.
    #[mvl::partial]
    pub fn trusting(root_pem: &str) -> Result<TlsClient, String> {
        let roots = roots_from_pem(root_pem)?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(TlsClient::from_config(config))
    }

    /// A client that accepts any server certificate. Only for fetching what
    /// is public and checked afterwards: the CA certificate an invitation
    /// names by its fingerprint. Never send a secret over it.
    #[mvl::partial]
    pub fn unverified() -> Result<TlsClient, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = AnyServer {
            algorithms: provider.signature_verification_algorithms,
        };
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(TlsClient::from_config(config))
    }

    /// Start a TLS session to `host` over an already connected socket. The
    /// handshake itself happens on the first read or write, so it is bounded by
    /// the socket's timeouts.
    #[mvl::total]
    pub fn connect(&self, host: &str, sock: TcpStream) -> Result<TlsStream, String> {
        let name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let conn =
            rustls::ClientConnection::new(self.current(), name).map_err(|e| e.to_string())?;
        Ok(TlsStream {
            inner: rustls::StreamOwned::new(conn, sock),
        })
    }
}

/// Accepts every server certificate, and still checks that the handshake
/// signatures are good. See [`TlsClient::unverified`].
#[derive(Debug)]
struct AnyServer {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for AnyServer {
    #[mvl::total]
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    #[mvl::partial]
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    #[mvl::partial]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    #[mvl::total]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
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
    /// A client may connect without a certificate (enrollment, #139): the
    /// handler then sees no subject and decides what it may do. One that
    /// does present a certificate must still have a valid one.
    optional_client: bool,
    state: Mutex<State>,
    /// How often one peer's refused handshakes, or a refused change to the
    /// files, are reported at most.
    report_every: Duration,
    /// Per refusal key (see [`refusal_key`]): when it was last reported, and
    /// how many have been left out since.
    refusals: Mutex<HashMap<String, (Instant, u64)>>,
    /// The enrolment records, to name the enrolment a client certificate
    /// was issued under (#472); `None` on a server that doesn't enrol.
    enrollments: Option<Enrollments>,
}

/// The configuration in force, the stamps of the files it was read from,
/// and a change that was refused (why, and when it was last reported).
#[derive(Debug)]
struct State {
    stamps: Vec<Stamp>,
    config: Arc<rustls::ServerConfig>,
    /// The client CA certificates the configuration trusts: where a client
    /// certificate's issuer is looked up when its chain doesn't carry it.
    issuers: Arc<Vec<CertificateDer<'static>>>,
    refused: Option<(String, Instant)>,
}

/// The client certificate each serving thread's handshake refused, until
/// [`TlsServer::take_refused_client`] takes it: a refused handshake leaves
/// no certificate on the connection, and a revoked one must still be named
/// by its fingerprint (#472). One entry per thread at most; a plain list,
/// as `thread_local!` is outside the qualified subset (ADR-0004).
static REFUSED: Mutex<Vec<(ThreadId, ClientCert)>> = Mutex::new(Vec::new());

/// How often a refusal is reported at most, unless set otherwise.
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// The most peers whose refusals are counted at once: past that, a refusal
/// from a new peer goes unreported, so a flood from many addresses can't
/// grow the table or the log without bound.
const MAX_PEERS: usize = 4096;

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

/// What a TLS listener has to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsNote {
    /// A change to the files, from [`TlsServer::refresh`].
    Files(Refresh),
    /// A client was refused in the handshake: its address, why (`revoked`,
    /// `unknown CA`, `no certificate`, `timeout`, …), how many refusals
    /// from that address were left out since the last one reported, and the
    /// certificate it presented, if it got that far. Behind the edge's NLB
    /// the address is the balancer's: the certificate is what names the
    /// client (#472).
    Handshake {
        peer: String,
        reason: String,
        left_out: u64,
        client: Option<ClientCert>,
        /// The enrolment that certificate was issued under, when on record.
        enrolment_id: Option<String>,
    },
}

impl TlsServer {
    /// Read the files. Any that's missing or unusable is an error: a server
    /// configured for TLS never starts without it.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn load(files: ServerFiles) -> Result<TlsServer, String> {
        TlsServer::load_with(files, false)
    }

    /// Like [`TlsServer::load`], but a client without a certificate is let
    /// through the handshake, for the one listener where a stranger redeems
    /// an enrollment code. The handler must refuse what needs a subject.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn load_optional(files: ServerFiles) -> Result<TlsServer, String> {
        TlsServer::load_with(files, true)
    }

    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn load_with(files: ServerFiles, optional_client: bool) -> Result<TlsServer, String> {
        let stamps = stamps(&files);
        let (config, issuers) = server_config(&files, optional_client)?;
        Ok(TlsServer {
            files,
            optional_client,
            state: Mutex::new(State {
                stamps,
                config,
                issuers,
                refused: None,
            }),
            report_every: REPORT_EVERY,
            refusals: Mutex::new(HashMap::new()),
            enrollments: None,
        })
    }

    /// The same server, naming each client's enrolment from `enrollments`.
    #[mvl::total]
    pub fn with_enrollments(self, enrollments: Enrollments) -> TlsServer {
        TlsServer {
            enrollments: Some(enrollments),
            ..self
        }
    }

    /// The enrolment `client` was issued under, when this server enrols its
    /// clients and has the certificate on record.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn enrolment_of(&self, client: &ClientCert) -> Option<String> {
        self.enrollments.as_ref()?.enrolment_of(client)
    }

    /// The certificate this thread's last handshake refused, if it got as
    /// far as presenting one; taken, so a later handshake starts clean.
    #[mvl::partial]
    pub fn take_refused_client(&self) -> Option<ClientCert> {
        take_refused()
    }

    /// The same server, reporting a refusal at most every `every`.
    #[mvl::total]
    pub fn with_report_interval(self, every: Duration) -> TlsServer {
        TlsServer {
            report_every: every,
            ..self
        }
    }

    /// Read the files again if one changed since they were last read: a new
    /// CRL takes effect at the next connection, without a restart, the way
    /// the policy file does (ADR-0008). A change that doesn't load leaves the
    /// configuration in force, and is reported again at most every report
    /// interval until the files change: a CRL that didn't take is a
    /// revocation that isn't in force, and one missed line mustn't hide that.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn refresh(&self) -> Refresh {
        let now = stamps(&self.files);
        let Ok(mut state) = self.state.lock() else {
            return Refresh::Refused("the TLS configuration lock was poisoned".to_string());
        };
        if now == state.stamps {
            return match &mut state.refused {
                Some((why, reported)) if reported.elapsed() >= self.report_every => {
                    *reported = Instant::now();
                    Refresh::Refused(why.clone())
                }
                _ => Refresh::Unchanged,
            };
        }
        state.stamps = now;
        match server_config(&self.files, self.optional_client) {
            Ok((config, issuers)) => {
                state.config = config;
                state.issuers = issuers;
                state.refused = None;
                Refresh::Loaded
            }
            Err(e) => {
                state.refused = Some((e.clone(), Instant::now()));
                Refresh::Refused(e)
            }
        }
    }

    /// Note a refused handshake under `key` (see [`refusal_key`]): the number
    /// of refusals left out since its last report when this one is to be
    /// reported, `None` when it is left out (one report per key per interval).
    #[mvl::partial]
    pub fn refused(&self, key: &str) -> Option<u64> {
        let mut seen = self.refusals.lock().ok()?;
        if let Some((reported, left_out)) = seen.get_mut(key) {
            if reported.elapsed() < self.report_every {
                *left_out = left_out.saturating_add(1);
                return None;
            }
            let earlier = *left_out;
            *reported = Instant::now();
            *left_out = 0;
            return Some(earlier);
        }
        if seen.len() >= MAX_PEERS {
            let every = self.report_every;
            seen.retain(|_, (reported, _)| reported.elapsed() < every);
            if seen.len() >= MAX_PEERS {
                return None;
            }
        }
        seen.insert(key.to_string(), (Instant::now(), 0));
        Some(0)
    }

    /// The handshake on an accepted socket, finished within `within` in
    /// all: a client that trickles its handshake a byte at a time can't hold
    /// a connection (and a thread) longer than that, whatever the socket's
    /// per-read timeout. A client without a valid certificate fails here.
    #[mvl::partial]
    pub fn accept(&self, sock: TcpStream, within: Duration) -> Result<TlsServerStream, String> {
        let (config, issuers) = self
            .state
            .lock()
            .map(|state| (Arc::clone(&state.config), Arc::clone(&state.issuers)))
            .map_err(|_| "the TLS configuration lock was poisoned".to_string())?;
        take_refused();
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
                let client = conn
                    .peer_certificates()
                    .and_then(|certs| client_cert(certs, &issuers));
                return Ok(TlsServerStream {
                    inner: rustls::StreamOwned::new(conn, sock),
                    client,
                });
            }
            conn.complete_io(&mut bounded)
                .map_err(|e| why_refused(&e))?;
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
    /// The certificate the client presented, read once after the handshake.
    client: Option<ClientCert>,
}

impl TlsServerStream {
    /// The socket underneath, for its timeouts.
    #[mvl::total]
    pub fn tcp(&self) -> &TcpStream {
        &self.inner.sock
    }

    /// The certificate the client presented: its fingerprint, its issuer's,
    /// its common name and serial (#472). `None` without one.
    #[mvl::total]
    pub fn client(&self) -> Option<ClientCert> {
        self.client.clone()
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

/// The key a refused handshake is reported under: its reason and the
/// certificate it presented, so one client's refusals don't fold into
/// another's behind the NLB's shared address (#476). A client that presented
/// no certificate is keyed by the reason alone.
#[mvl::total]
pub fn refusal_key(reason: &str, client: Option<&ClientCert>) -> String {
    match client {
        Some(client) => format!("{reason}|{}", client.fingerprint),
        None => reason.to_string(),
    }
}

/// Why a handshake failed, in the words an operator looks for: a refused
/// certificate by its reason, a stalled or vanished client by what it did,
/// anything else as rustls or the socket put it.
#[mvl::total]
fn why_refused(error: &io::Error) -> String {
    use rustls::{CertificateError, Error};
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    {
        Some(Error::NoCertificatesPresented) => "no certificate".to_string(),
        Some(Error::InvalidCertificate(CertificateError::Revoked)) => "revoked".to_string(),
        Some(Error::InvalidCertificate(CertificateError::UnknownIssuer)) => {
            "unknown CA".to_string()
        }
        Some(Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        )) => "expired".to_string(),
        Some(other) => other.to_string(),
        None => match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout".to_string(),
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe => "closed during the handshake".to_string(),
            _ => error.to_string(),
        },
    }
}

/// The server configuration from `files`: client certificates from the
/// client CA, checked against its CRL, mandatory unless `optional_client`.
#[mvl::partial]
#[mvl::effect(Fs)]
fn server_config(
    files: &ServerFiles,
    optional_client: bool,
) -> Result<(Arc<rustls::ServerConfig>, Arc<Vec<CertificateDer<'static>>>), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let issuers = Arc::new(read_certs(&files.client_ca)?);
    let roots = read_roots(&files.client_ca)?;
    let crls = read_crls(&files.client_crl)?;
    let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .with_crls(crls);
    let builder = if optional_client {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    let verifier = builder
        .build()
        .map_err(|e| format!("{}: {e}", files.client_crl.display()))?;
    let verifier = Arc::new(Noting {
        inner: verifier,
        issuers: Arc::clone(&issuers),
    });
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(read_certs(&files.cert)?, read_key(&files.key)?)
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
    Ok((Arc::new(config), issuers))
}

/// A client certificate verifier that notes, for the thread doing the
/// handshake, the certificate it refused (see [`REFUSED`]); otherwise it is
/// the verifier it wraps. Generic over the pointer it holds, so this module
/// names no trait object (ADR-0004).
#[derive(Debug)]
struct Noting<V> {
    inner: V,
    issuers: Arc<Vec<CertificateDer<'static>>>,
}

impl<V> rustls::server::danger::ClientCertVerifier for Noting<V>
where
    V: std::ops::Deref + std::fmt::Debug + Send + Sync,
    V::Target: rustls::server::danger::ClientCertVerifier,
{
    #[mvl::total]
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    #[mvl::total]
    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    #[mvl::total]
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    #[mvl::partial]
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let verdict = self
            .inner
            .verify_client_cert(end_entity, intermediates, now);
        if verdict.is_err() {
            let chain: Vec<CertificateDer<'_>> = std::iter::once(end_entity.clone())
                .chain(intermediates.iter().cloned())
                .collect();
            if let Some(client) = client_cert(&chain, &self.issuers) {
                note_refused(client);
            }
        }
        verdict
    }

    #[mvl::partial]
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    #[mvl::partial]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    #[mvl::total]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Note `client` as the certificate this thread's handshake refused.
#[mvl::partial]
fn note_refused(client: ClientCert) {
    let me = std::thread::current().id();
    if let Ok(mut refused) = REFUSED.lock() {
        refused.retain(|(thread, _)| *thread != me);
        refused.push((me, client));
    }
}

/// Take the certificate this thread's handshake refused, if any.
#[mvl::partial]
fn take_refused() -> Option<ClientCert> {
    let me = std::thread::current().id();
    let mut refused = REFUSED.lock().ok()?;
    let at = refused.iter().position(|(thread, _)| *thread == me)?;
    Some(refused.swap_remove(at).1)
}

/// A client certificate as a row names it, from the chain the client
/// presented (its own certificate first): the fingerprint of its DER, and
/// that of the CA certificate that issued it, looked for in the rest of the
/// chain and then among `issuers`, the CAs the server trusts. A CA issued
/// it when its subject is the certificate's issuer and its key verifies the
/// certificate's signature; two CAs of one name (a rotated root) are told
/// apart by the key. The chain has been verified (or is being refused);
/// this only reads it.
#[mvl::total]
pub fn client_cert(
    chain: &[CertificateDer<'_>],
    issuers: &[CertificateDer<'_>],
) -> Option<ClientCert> {
    let (leaf, rest) = chain.split_first()?;
    let leaf = leaf.as_ref();
    let (issuer_name, _, _) = tbs_names(leaf)?;
    let issuer = rest
        .iter()
        .chain(issuers.iter())
        .map(AsRef::<[u8]>::as_ref)
        .filter(|ca| tbs_names(ca).is_some_and(|(_, subject, _)| subject == issuer_name))
        .find(|ca| signed_by(leaf, ca));
    Some(ClientCert {
        fingerprint: Sha256::of(leaf).hex().to_string(),
        issuer_fingerprint: issuer.map(|ca| Sha256::of(ca).hex().to_string()),
        name: subject_common_name(leaf),
        serial: certificate_serial(leaf),
    })
}

/// What a DER certificate names: its issuer and its subject, each as the
/// whole DER `Name` element (to compare one certificate's issuer with
/// another's subject byte for byte), and its public key.
#[mvl::total]
fn tbs_names(certificate: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (0x30, certificate, _) = der_element(certificate)? else {
        return None;
    };
    let (0x30, tbs, _) = der_element(certificate)? else {
        return None;
    };
    let mut rest = tbs;
    if let Some((0xa0, _, after)) = der_element(rest) {
        rest = after;
    }
    // Serial, signature algorithm; then issuer, validity; then subject.
    let issuer = skip(rest, 2)?;
    let subject = skip(issuer, 2)?;
    let key = public_key(skip(subject, 1)?)?;
    Some((element_bytes(issuer)?, element_bytes(subject)?, key))
}

/// `input` after its first `count` DER elements.
#[mvl::total]
fn skip(input: &[u8], count: usize) -> Option<&[u8]> {
    let mut rest = input;
    for _ in 0..count {
        let (_, _, after) = der_element(rest)?;
        rest = after;
    }
    Some(rest)
}

/// The key in the `SubjectPublicKeyInfo` that starts `input`.
#[mvl::total]
fn public_key(input: &[u8]) -> Option<&[u8]> {
    let (0x30, info, _) = der_element(input)? else {
        return None;
    };
    bit_string(skip(info, 1)?)
}

/// Whether the key of the CA certificate `ca` verifies the signature of
/// `certificate`: ECDSA (what sluis's CAs and its fixtures use) or RSA.
#[mvl::total]
fn signed_by(certificate: &[u8], ca: &[u8]) -> bool {
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, RSA_PKCS1_2048_8192_SHA256,
    };
    let Some((_, _, key)) = tbs_names(ca) else {
        return false;
    };
    let Some((0x30, outer, _)) = der_element(certificate) else {
        return false;
    };
    let Some((tbs, signature)) = element_bytes(outer).zip(signature_of(outer)) else {
        return false;
    };
    let signed = (key, tbs, signature);
    [
        verifies(&ECDSA_P256_SHA256_ASN1, signed),
        verifies(&ECDSA_P384_SHA384_ASN1, signed),
        verifies(&RSA_PKCS1_2048_8192_SHA256, signed),
    ]
    .contains(&true)
}

/// Whether `key` signed `message` as `signature` under `algorithm`.
#[mvl::total]
fn verifies<A: ring::signature::VerificationAlgorithm>(
    algorithm: &'static A,
    (key, message, signature): (&[u8], &[u8], &[u8]),
) -> bool {
    ring::signature::UnparsedPublicKey::new(algorithm, key)
        .verify(message, signature)
        .is_ok()
}

/// The signature of a certificate, from the inside of its outer SEQUENCE:
/// the BIT STRING after the to-be-signed part and the algorithm.
#[mvl::total]
fn signature_of(outer: &[u8]) -> Option<&[u8]> {
    let (_, _, after) = der_element(outer)?;
    let (_, _, after) = der_element(after)?;
    bit_string(after)
}

/// The bits of the BIT STRING that starts `input`, whole bytes only.
#[mvl::total]
fn bit_string(input: &[u8]) -> Option<&[u8]> {
    let (0x03, [0, bits @ ..], _) = der_element(input)? else {
        return None;
    };
    Some(bits)
}

/// The bytes of the first DER element of `input`, tag and length included.
#[mvl::total]
fn element_bytes(input: &[u8]) -> Option<&[u8]> {
    let (_, _, after) = der_element(input)?;
    input.get(..input.len().checked_sub(after.len())?)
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

/// The serial number of a DER certificate, in hex: the INTEGER after the
/// optional version in `tbsCertificate`, without a sign byte. `None` for
/// anything else.
#[mvl::total]
pub fn certificate_serial(certificate: &[u8]) -> Option<String> {
    let (0x30, certificate, _) = der_element(certificate)? else {
        return None;
    };
    let (0x30, tbs, _) = der_element(certificate)? else {
        return None;
    };
    let mut rest = tbs;
    if let Some((0xa0, _, after)) = der_element(rest) {
        rest = after;
    }
    let (0x02, serial, _) = der_element(rest)? else {
        return None;
    };
    let digits: Vec<u8> = serial.iter().copied().skip_while(|b| *b == 0).collect();
    (!digits.is_empty()).then(|| to_hex(&digits))
}

/// The common name (OID 2.5.4.3) in the subject of a DER certificate: the
/// sixth element of `tbsCertificate` (after the optional version, the
/// serial, the signature algorithm, the issuer and the validity). Enough
/// DER for that, and no more: `None` for anything else, never a panic. The
/// certificate has already been verified by rustls; this only reads it.
#[mvl::total]
pub fn subject_common_name(certificate: &[u8]) -> Option<String> {
    let (0x30, certificate, _) = der_element(certificate)? else {
        return None;
    };
    let (0x30, tbs, _) = der_element(certificate)? else {
        return None;
    };
    let mut rest = tbs;
    if let Some((0xa0, _, after)) = der_element(rest) {
        rest = after;
    }
    // Serial, signature algorithm, issuer, validity.
    for _ in 0..4 {
        let (_, _, after) = der_element(rest)?;
        rest = after;
    }
    let (0x30, mut name, _) = der_element(rest)? else {
        return None;
    };
    // Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value string }. Each
    // element takes at least two bytes, so `name.len()` rounds is a bound.
    for _ in 0..name.len() {
        if name.is_empty() {
            return None;
        }
        let (_, set, after) = der_element(name)?;
        name = after;
        let (_, pair, _) = der_element(set)?;
        let (0x06, oid, value) = der_element(pair)? else {
            continue;
        };
        if oid == [0x55, 0x04, 0x03] {
            let (_, text, _) = der_element(value)?;
            return String::from_utf8(text.to_vec()).ok();
        }
    }
    None
}

/// One DER element: its tag, its contents, and what follows it.
#[mvl::total]
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let len = bytes.iter().try_fold(0usize, |len, &b| {
            len.checked_mul(256)?.checked_add(usize::from(b))
        })?;
        (len, rest)
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    Some((tag, contents, rest))
}
