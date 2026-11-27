//! The object store behind `log-store` (ADR-0023): where the log tables keep
//! their manifest and Parquet files, a local directory or an S3 bucket
//! (`s3://bucket/prefix`, laid out as ADR-0021 says), as FRANK does it.
//!
//! db-core signs and speaks S3 itself (SigV4, no SDK); its own transport is
//! plain `http://`, which is enough for Garage on a private network. An
//! `https://` endpoint (and AWS's own, when the URI names none) goes through
//! [`Https`]: sluis's own rustls client with the Mozilla roots (ADR-0001),
//! carrying db-core's HTTP/1.1 exchange, so no HTTP library is added.
//!
//! Credentials and endpoint come from the environment, as the AWS tools
//! take them: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `AWS_SESSION_TOKEN`, `AWS_ENDPOINT_URL`, `AWS_REGION`; or from the URI's
//! query (`?endpoint=http://garage:3900&region=garage`).

use crate::http::tls::TlsClient;
use db_core::storage::ingest::Store;
use db_core::storage::ingest::store::s3::{
    Credentials, HttpRequest, HttpResponse, S3Config, S3Store, Transport, exchange,
};
use std::io;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// How long a connect, read or write to the store may take.
const TIMEOUT: Duration = Duration::from_secs(60);

/// The store at `location`: an `s3://bucket/prefix?…` URI or a local
/// directory.
#[mvl::partial]
#[mvl::effect(Fs, Net)]
pub fn open(location: &str) -> io::Result<Store> {
    if !location.starts_with("s3://") {
        return Store::at(location);
    }
    let config = S3Config::from_uri(location, Credentials::from_chain()?)?;
    refuse_plaintext(&config.endpoint)?;
    if !config.endpoint.starts_with("https://") {
        return Store::at(location);
    }
    let tls = TlsClient::with_mozilla_roots().map_err(io::Error::other)?;
    S3Store::with_transport(config, Arc::new(Https { tls })).map(Store::S3)
}

/// A plain `http://` endpoint carries the artifacts and the signed requests
/// in the clear: only on this machine is that acceptable.
#[mvl::total]
pub fn refuse_plaintext(endpoint: &str) -> io::Result<()> {
    let Some(rest) = endpoint.strip_prefix("http://") else {
        return Ok(());
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    match matches!(host, "localhost" | "127.0.0.1" | "::1") {
        true => Ok(()),
        false => Err(io::Error::other(format!(
            "{endpoint} is plain http: use https, or a loopback address"
        ))),
    }
}

/// Reach the store at `location` as the server would: list it, write a
/// marker object and delete it again (`sluis server check`).
#[mvl::partial]
#[mvl::effect(Fs, Net)]
pub fn probe(location: &str) -> io::Result<()> {
    use db_core::storage::ingest::TableStore;
    let store = open(location)?;
    store.list("")?;
    store.put(".sluis-check", b"sluis server check")?;
    store.delete(".sluis-check")
}

/// db-core's [`Transport`] over HTTPS: one connection per request.
pub struct Https {
    tls: TlsClient,
}

impl Https {
    /// A transport that trusts `tls`'s roots (a private CA in tests).
    #[mvl::total]
    pub fn new(tls: TlsClient) -> Https {
        Https { tls }
    }
}

impl Transport for Https {
    #[mvl::partial]
    #[mvl::effect(Net)]
    fn send(&self, request: &HttpRequest) -> io::Result<HttpResponse> {
        let endpoint = &request.endpoint;
        let sock = TcpStream::connect((endpoint.host.as_str(), endpoint.port))?;
        sock.set_read_timeout(Some(TIMEOUT))?;
        sock.set_write_timeout(Some(TIMEOUT))?;
        let mut stream = self
            .tls
            .connect(&endpoint.host, sock)
            .map_err(io::Error::other)?;
        exchange(&mut stream, request)
    }
}
