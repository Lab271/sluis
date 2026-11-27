//! The server's configuration, `$XDG_CONFIG_HOME/sluis/server.toml` (ADR-0012:
//! configuration is TOML, edited by humans, kept in git). Every key is
//! optional; a missing file is the defaults; anything the reader doesn't
//! understand is an error with its line, never a guess.
//!
//! ```toml
//! verify-interval-secs = 86400          # re-hash every stored artifact this often
//! verify-rate-bytes-per-sec = 20971520  # ...reading at most this fast
//! log-retention-days = 30               # log days older than this are dropped (ADR-0023)
//! log-store = "s3://sluis/logs"         # where the log tables live (default: the log directory)
//! blob-store = "s3://sluis/blobs"      # where artifact blobs live (default: the data directory)
//! released-blob-store = "s3://sluis/released"  # with blob-store: the blobs of released artifacts (ADR-0021)
//! metadata-ttl-secs = 30                # index files and packuments confirmed this recently are current (0: always ask)
//! osv-refresh-secs = 86400              # fetch OSV's advisory data this often (0: never)
//!
//! # mTLS on both listeners (E8-S1): all four, or none for plain loopback
//! tls-cert = "tls/server.pem"           # the server's certificate chain
//! tls-key = "tls/server.key"            # ...and its key
//! client-ca = "tls/ca.pem"              # client certificates must chain to this CA
//! client-crl = "tls/ca.crl"             # ...and not be revoked by this CRL
//! ```
//!
//! A relative path is relative to the directory `server.toml` is in.

use crate::http::tls::ServerFiles;
use crate::toml::{self, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The keys that configure mTLS, in the order of [`ServerFiles`]' fields.
const TLS_KEYS: [&str; 4] = ["tls-cert", "tls-key", "client-ca", "client-crl"];

/// What the server reads from `server.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// How often the background job re-hashes every stored artifact (0: never).
    pub verify_interval_secs: u64,
    /// The most bytes per second that job reads, so it doesn't starve the
    /// data plane.
    pub verify_rate_bytes_per_sec: u64,
    /// Days of the log tables older than this are dropped at compaction.
    pub log_retention_days: u32,
    /// Where the log tables keep their Parquet files: a directory or an
    /// `s3://bucket/prefix` URI (ADR-0023); `None` is the log directory.
    pub log_store: Option<String>,
    /// Where the artifact blobs live: an `s3://bucket/prefix` URI (#145);
    /// `None` is the data directory.
    pub blob_store: Option<String>,
    /// Where released artifacts' blobs live; `blob-store` is then the quarantine.
    pub released_blob_store: Option<String>,
    /// How long metadata confirmed against its registry counts as current.
    pub metadata_ttl_secs: u64,
    /// How often the server fetches OSV's advisory data (0: never, for a
    /// server that gets it by `sluis audit update-db` elsewhere).
    pub osv_refresh_secs: u64,
    /// The files both listeners take mTLS from; `None` is plain HTTP, and
    /// then the listeners stay on loopback.
    pub tls: Option<ServerFiles>,
}

impl Default for ServerConfig {
    #[mvl::total]
    fn default() -> ServerConfig {
        ServerConfig {
            verify_interval_secs: 86_400,
            verify_rate_bytes_per_sec: 20 * 1024 * 1024,
            log_retention_days: 30,
            log_store: None,
            blob_store: None,
            released_blob_store: None,
            metadata_ttl_secs: 30,
            osv_refresh_secs: 86_400,
            tls: None,
        }
    }
}

impl ServerConfig {
    /// The configuration in `path`, or the defaults if there is no file.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn load(path: &Path) -> Result<ServerConfig, String> {
        match fs::read_to_string(path) {
            Ok(text) => ServerConfig::parse(&text)
                .map(|config| config.relative_to(path.parent().unwrap_or(Path::new(""))))
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ServerConfig::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    /// Read a configuration from text.
    #[mvl::total]
    pub fn parse(text: &str) -> Result<ServerConfig, String> {
        let tables = toml::read(text).map_err(|e| format!("line {}: {}", e.line, e.what))?;
        let mut config = ServerConfig::default();
        let mut tls: [Option<PathBuf>; 4] = Default::default();
        for table in &tables {
            if !table.name.is_empty() {
                let (open, close) = if table.array {
                    ("[[", "]]")
                } else {
                    ("[", "]")
                };
                return Err(format!(
                    "line {}: unknown section {open}{}{close}",
                    table.line, table.name
                ));
            }
            for field in &table.fields {
                if let Some(slot) = TLS_KEYS
                    .iter()
                    .position(|k| *k == field.key)
                    .and_then(|i| tls.get_mut(i))
                {
                    let Value::Str(file) = &field.value else {
                        return Err(format!("line {}: {} takes a path", field.line, field.key));
                    };
                    *slot = Some(PathBuf::from(file));
                    continue;
                }
                if matches!(field.key.as_str(), "blob-store" | "released-blob-store") {
                    let Value::Str(location) = &field.value else {
                        return Err(format!(
                            "line {}: {} takes an s3:// location",
                            field.line, field.key
                        ));
                    };
                    if !location.starts_with("s3://") {
                        return Err(format!(
                            "line {}: {} takes an s3:// location",
                            field.line, field.key
                        ));
                    }
                    if field.key == "blob-store" {
                        config.blob_store = Some(location.clone());
                    } else {
                        config.released_blob_store = Some(location.clone());
                    }
                    continue;
                }
                if field.key == "log-store" {
                    let Value::Str(location) = &field.value else {
                        return Err(format!(
                            "line {}: {} takes a location",
                            field.line, field.key
                        ));
                    };
                    config.log_store = Some(location.clone());
                    continue;
                }
                let Value::Int(number) = &field.value else {
                    return Err(format!("line {}: {} takes a number", field.line, field.key));
                };
                let unsigned = u64::try_from(*number)
                    .map_err(|_| format!("line {}: {} can't be negative", field.line, field.key))?;
                match field.key.as_str() {
                    "verify-interval-secs" => config.verify_interval_secs = unsigned,
                    "osv-refresh-secs" => config.osv_refresh_secs = unsigned,
                    "verify-rate-bytes-per-sec" if unsigned > 0 => {
                        config.verify_rate_bytes_per_sec = unsigned;
                    }
                    "verify-rate-bytes-per-sec" => {
                        return Err(format!(
                            "line {}: {} must be above 0",
                            field.line, field.key
                        ));
                    }
                    "metadata-ttl-secs" => config.metadata_ttl_secs = unsigned,
                    "log-retention-days" => {
                        config.log_retention_days = u32::try_from(unsigned).map_err(|_| {
                            format!("line {}: {} is too large", field.line, field.key)
                        })?;
                    }
                    other => return Err(format!("line {}: unknown key {other}", field.line)),
                }
            }
        }
        config.tls = match tls {
            [Some(cert), Some(key), Some(client_ca), Some(client_crl)] => Some(ServerFiles {
                cert,
                key,
                client_ca,
                client_crl,
            }),
            [None, None, None, None] => None,
            given => {
                let missing: Vec<&str> = TLS_KEYS
                    .iter()
                    .zip(given.iter())
                    .filter(|(_, file)| file.is_none())
                    .map(|(key, _)| *key)
                    .collect();
                return Err(format!(
                    "{} go together; missing {}",
                    TLS_KEYS.join(", "),
                    missing.join(", ")
                ));
            }
        };
        if let (Some(_), None) = (&config.released_blob_store, &config.blob_store) {
            return Err("released-blob-store needs blob-store (the quarantine)".to_string());
        }
        Ok(config)
    }

    /// The same configuration, with relative TLS paths taken from `dir`.
    #[mvl::total]
    pub fn relative_to(self, dir: &Path) -> ServerConfig {
        let tls = self.tls.map(|files| ServerFiles {
            cert: dir.join(files.cert),
            key: dir.join(files.key),
            client_ca: dir.join(files.client_ca),
            client_crl: dir.join(files.client_crl),
        });
        // A local log store is a path too; an `s3://` URI is not.
        let log_store = self.log_store.map(|location| {
            if location.starts_with("s3://") {
                location
            } else {
                dir.join(location).to_string_lossy().into_owned()
            }
        });
        ServerConfig {
            tls,
            log_store,
            ..self
        }
    }
}
