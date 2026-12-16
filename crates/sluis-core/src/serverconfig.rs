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
//! clamd = "127.0.0.1:3310"             # scan every fetched artifact with ClamAV's clamd (#373); default: no scan
//! git-origin = "https://"               # where git mirrors are fetched from, then host/owner/repo (ADR-0032); default: https://
//! released-blob-store = "s3://sluis/released"  # with blob-store: the blobs of released artifacts (ADR-0021)
//! metadata-ttl-secs = 30                # index files and packuments confirmed this recently are current (0: always ask)
//! osv-refresh-secs = 86400              # fetch OSV's advisory data this often (0: never)
//! web-trusted-proxy = "10.0.0.0/24"     # the load balancer's network: its X-Forwarded-For is believed (#451)
//!
//! # mTLS on both listeners (E8-S1): all four, or none for plain loopback
//! tls-cert = "tls/server.pem"           # the server's certificate chain
//! tls-key = "tls/server.key"            # ...and its key
//! client-ca = "tls/ca.pem"              # client certificates must chain to this CA
//! client-crl = "tls/ca.crl"             # ...and not be revoked by this CRL
//!
//! # Enrollment by one-time code (#139): both, and only with the four above
//! enroll-ca = "tls/enroll-ca.pem"       # an intermediate CA, signed by the CA above
//! enroll-ca-key = "tls/enroll-ca.key"   # ...and its key: the CA's own key stays offline
//!
//! # Okta sign-in for the web screens (#236): the first four together, or none
//! sso-issuer = "https://org.okta-emea.com/oauth2/default"
//! sso-client-id = "0oa..."
//! sso-client-secret-file = "sso-client-secret"   # the secret itself is never in this file
//! sso-redirect-url = "https://sluis.example.org/sso/callback"
//! sso-admin-group = "sluis-admins"      # the group that may sign in (default shown)
//! ```
//!
//! A relative path is relative to the directory `server.toml` is in.

use crate::http::proxy::TrustedProxy;
use crate::http::tls::ServerFiles;
use crate::toml::{self, Field, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The keys that configure mTLS, in the order of [`ServerFiles`]' fields.
const TLS_KEYS: [&str; 4] = ["tls-cert", "tls-key", "client-ca", "client-crl"];

/// The keys that configure enrollment, in the order of [`EnrollFiles`]' fields.
const ENROLL_KEYS: [&str; 2] = ["enroll-ca", "enroll-ca-key"];

/// The keys that configure Okta sign-in, in the order of [`SsoSettings`]' fields.
const SSO_KEYS: [&str; 5] = [
    "sso-issuer",
    "sso-client-id",
    "sso-client-secret-file",
    "sso-redirect-url",
    "sso-admin-group",
];

/// The group that may sign in when `sso-admin-group` is not given.
pub const DEFAULT_ADMIN_GROUP: &str = "sluis-admins";

/// Okta sign-in as `server.toml` names it; the secret is read from its file
/// when the server starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoSettings {
    pub issuer: String,
    pub client_id: String,
    pub secret_file: PathBuf,
    pub redirect_url: String,
    pub admin_group: String,
}

/// The intermediate CA that signs the certificates of enrolled clients: its
/// certificate and its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollFiles {
    pub ca: PathBuf,
    pub key: PathBuf,
}

/// Whether `text` is `host:port` with a nonempty host and a port number.
#[mvl::total]
fn is_host_port(text: &str) -> bool {
    text.rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
}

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
    /// The `host:port` of a `clamd` that scans every fetched artifact
    /// (#373); `None` is no scan.
    pub clamd: Option<String>,
    /// Where git mirrors are fetched from, followed by `host/owner/repo`;
    /// `None` is `https://` (ADR-0032).
    pub git_origin: Option<String>,
    /// How long metadata confirmed against its registry counts as current.
    pub metadata_ttl_secs: u64,
    /// How often the server fetches OSV's advisory data (0: never, for a
    /// server that gets it by `sluis audit update-db` elsewhere).
    pub osv_refresh_secs: u64,
    /// The network a load balancer in front of the web listener connects
    /// from (`web-trusted-proxy`, or `--web-trusted-proxy`): its
    /// `X-Forwarded-For` names the client. `None` trusts no header.
    pub web_trusted_proxy: Option<TrustedProxy>,
    /// The files both listeners take mTLS from; `None` is plain HTTP, and
    /// then the listeners stay on loopback.
    pub tls: Option<ServerFiles>,
    /// Enrollment by one-time code; needs `tls`.
    pub enroll: Option<EnrollFiles>,
    /// Okta sign-in for the web screens; `None` leaves the page to the
    /// proxy in front of it.
    pub sso: Option<SsoSettings>,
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
            clamd: None,
            git_origin: None,
            metadata_ttl_secs: 30,
            osv_refresh_secs: 86_400,
            web_trusted_proxy: None,
            tls: None,
            enroll: None,
            sso: None,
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
        let mut sso: [Option<String>; 5] = Default::default();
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
                config.apply(field, &mut tls, &mut sso)?;
            }
        }
        config.tls = tls_files(tls)?;
        config.sso = sso_settings(sso)?;
        config.enroll = enroll_files(&tables)?;
        if let (Some(_), None) = (&config.enroll, &config.tls) {
            return Err("enroll-ca and enroll-ca-key need the TLS keys (tls-cert, tls-key, client-ca, client-crl)".to_string());
        }
        if let (Some(_), None) = (&config.released_blob_store, &config.blob_store) {
            return Err("released-blob-store needs blob-store (the quarantine)".to_string());
        }
        Ok(config)
    }

    /// Set what one `key = value` line names; a TLS file goes into `tls`.
    #[mvl::total]
    fn apply(
        &mut self,
        field: &Field,
        tls: &mut [Option<PathBuf>; 4],
        sso: &mut [Option<String>; 5],
    ) -> Result<(), String> {
        if let Some(slot) = SSO_KEYS
            .iter()
            .position(|k| *k == field.key)
            .and_then(|i| sso.get_mut(i))
        {
            let Value::Str(text) = &field.value else {
                return Err(format!("line {}: {} takes a string", field.line, field.key));
            };
            *slot = Some(text.clone());
            return Ok(());
        }
        if ENROLL_KEYS.contains(&field.key.as_str()) {
            // Read together by `enroll_files`.
            let Value::Str(_) = &field.value else {
                return Err(format!("line {}: {} takes a path", field.line, field.key));
            };
            return Ok(());
        }
        if let Some(slot) = TLS_KEYS
            .iter()
            .position(|k| *k == field.key)
            .and_then(|i| tls.get_mut(i))
        {
            let Value::Str(file) = &field.value else {
                return Err(format!("line {}: {} takes a path", field.line, field.key));
            };
            *slot = Some(PathBuf::from(file));
            return Ok(());
        }
        if matches!(field.key.as_str(), "blob-store" | "released-blob-store") {
            return self.apply_blob_store(field);
        }
        if field.key == "clamd" {
            return self.apply_clamd(field);
        }
        if field.key == "git-origin" {
            let Value::Str(origin) = &field.value else {
                return Err(format!("line {}: git-origin takes a location", field.line));
            };
            self.git_origin = Some(origin.clone());
            return Ok(());
        }
        if field.key == "web-trusted-proxy" {
            return self.apply_web_trusted_proxy(field);
        }
        if field.key == "log-store" {
            let Value::Str(location) = &field.value else {
                return Err(format!(
                    "line {}: {} takes a location",
                    field.line, field.key
                ));
            };
            self.log_store = Some(location.clone());
            return Ok(());
        }
        self.apply_number(field)
    }

    /// Set `web-trusted-proxy`, a network such as `10.0.0.0/24`.
    #[mvl::total]
    fn apply_web_trusted_proxy(&mut self, field: &Field) -> Result<(), String> {
        let Value::Str(text) = &field.value else {
            return Err(format!(
                "line {}: {} takes a network",
                field.line, field.key
            ));
        };
        self.web_trusted_proxy =
            Some(TrustedProxy::parse(text).map_err(|e| format!("line {}: {e}", field.line))?);
        Ok(())
    }

    /// Set `blob-store` or `released-blob-store`, which take an `s3://` location.
    #[mvl::total]
    fn apply_blob_store(&mut self, field: &Field) -> Result<(), String> {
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
            self.blob_store = Some(location.clone());
        } else {
            self.released_blob_store = Some(location.clone());
        }
        Ok(())
    }

    /// Set `clamd`, which takes a `host:port`.
    #[mvl::total]
    fn apply_clamd(&mut self, field: &Field) -> Result<(), String> {
        match &field.value {
            Value::Str(address) if is_host_port(address) => {
                self.clamd = Some(address.clone());
                Ok(())
            }
            _ => Err(format!(
                "line {}: clamd takes a \"host:port\" address",
                field.line
            )),
        }
    }

    /// Set a numeric key.
    #[mvl::total]
    fn apply_number(&mut self, field: &Field) -> Result<(), String> {
        let Value::Int(number) = &field.value else {
            return Err(format!("line {}: {} takes a number", field.line, field.key));
        };
        let unsigned = u64::try_from(*number)
            .map_err(|_| format!("line {}: {} can't be negative", field.line, field.key))?;
        match field.key.as_str() {
            "verify-interval-secs" => self.verify_interval_secs = unsigned,
            "osv-refresh-secs" => self.osv_refresh_secs = unsigned,
            "verify-rate-bytes-per-sec" if unsigned > 0 => {
                self.verify_rate_bytes_per_sec = unsigned;
            }
            "verify-rate-bytes-per-sec" => {
                return Err(format!(
                    "line {}: {} must be above 0",
                    field.line, field.key
                ));
            }
            "metadata-ttl-secs" => self.metadata_ttl_secs = unsigned,
            "log-retention-days" => {
                self.log_retention_days = u32::try_from(unsigned)
                    .map_err(|_| format!("line {}: {} is too large", field.line, field.key))?;
            }
            other => return Err(format!("line {}: unknown key {other}", field.line)),
        }
        Ok(())
    }

    /// The same configuration, with relative TLS paths taken from `dir`.
    #[mvl::total]
    pub fn relative_to(self, dir: &Path) -> ServerConfig {
        let enroll = self.enroll.map(|files| EnrollFiles {
            ca: dir.join(files.ca),
            key: dir.join(files.key),
        });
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
        let sso = self.sso.map(|s| SsoSettings {
            secret_file: dir.join(s.secret_file),
            ..s
        });
        ServerConfig {
            tls,
            enroll,
            log_store,
            sso,
            ..self
        }
    }
}

/// The enrollment CA's files: both keys, or neither.
#[mvl::total]
fn enroll_files(tables: &[toml::Table]) -> Result<Option<EnrollFiles>, String> {
    let find = |key: &str| {
        tables
            .iter()
            .flat_map(|table| table.fields.iter())
            .find(|field| field.key == key)
            .and_then(|field| match &field.value {
                Value::Str(path) => Some(PathBuf::from(path)),
                _ => None,
            })
    };
    match (find("enroll-ca"), find("enroll-ca-key")) {
        (Some(ca), Some(key)) => Ok(Some(EnrollFiles { ca, key })),
        (None, None) => Ok(None),
        _ => Err(format!("{} go together", ENROLL_KEYS.join(", "))),
    }
}

/// The four TLS files: all given, or none.
#[mvl::total]
fn tls_files(tls: [Option<PathBuf>; 4]) -> Result<Option<ServerFiles>, String> {
    match tls {
        [Some(cert), Some(key), Some(client_ca), Some(client_crl)] => Ok(Some(ServerFiles {
            cert,
            key,
            client_ca,
            client_crl,
        })),
        [None, None, None, None] => Ok(None),
        given => {
            let missing: Vec<&str> = TLS_KEYS
                .iter()
                .zip(given.iter())
                .filter(|(_, file)| file.is_none())
                .map(|(key, _)| *key)
                .collect();
            Err(format!(
                "{} go together; missing {}",
                TLS_KEYS.join(", "),
                missing.join(", ")
            ))
        }
    }
}

/// The sign-in settings: the first four keys together, or none; the group
/// only with them.
#[mvl::total]
fn sso_settings(given: [Option<String>; 5]) -> Result<Option<SsoSettings>, String> {
    match given {
        [
            Some(issuer),
            Some(client_id),
            Some(secret_file),
            Some(redirect_url),
            group,
        ] => Ok(Some(SsoSettings {
            issuer,
            client_id,
            secret_file: PathBuf::from(secret_file),
            redirect_url,
            admin_group: group.unwrap_or_else(|| DEFAULT_ADMIN_GROUP.to_string()),
        })),
        [None, None, None, None, None] => Ok(None),
        given => {
            let missing: Vec<&str> = SSO_KEYS
                .iter()
                .zip(given.iter())
                .take(4)
                .filter(|(_, v)| v.is_none())
                .map(|(key, _)| *key)
                .collect();
            Err(format!(
                "the sso keys go together; missing {}",
                missing.join(", ")
            ))
        }
    }
}
