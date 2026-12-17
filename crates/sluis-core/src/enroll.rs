//! Enrollment state (#139, spec 002 Req 15): the invitations an admin mints,
//! and the clients enrolled with them. Plain files under one directory, no
//! database (ADR-0012), each step an atomic file operation:
//!
//! - `invites/<hash>.json`: a pending invitation, named by the SHA-256 of
//!   its secret. The secret itself is never stored.
//! - `used/<hash>.json`: the same file after it was redeemed. Redeeming is
//!   a `rename`, so of two racing redemptions exactly one succeeds.
//! - `clients/<name>.json`: an enrolled client, created with `create_new`, so
//!   a name is enrolled once among the live ones.
//! - `revoked/<serial>`: one file per revoked certificate serial, from which
//!   the CRL is written. It outlives a re-enrollment of the same name.
//! - `retired/<enrolment-id>.json`: a revoked client's record as it was when
//!   its name enrolled again, so a log row's `enrolment-id` still leads to
//!   the certificates it covered (#472).
//!
//! An enrolment has one id (a UUID) from the moment it is claimed: every
//! renewal keeps it and adds a certificate, with its fingerprint, to the
//! record; a re-enrollment after a revocation starts a new one (ADR-0036).
//!
//! Every failure to redeem is the same [`Refused`], so a caller learns
//! nothing about whether a secret was unknown, used or expired.

use crate::fsutil::{create_private_dir, read_if_present, remove_if_present, write_atomic};
use crate::hash::{Sha256, from_hex_bytes, to_hex};
use crate::identity::ClientCert;
use crate::json::{self, Value};
use crate::x509::Revoked;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// What an invitation string starts with.
pub const INVITE_PREFIX: &str = "sluis-invite:";
/// How long an invitation lives unless the admin says otherwise: 6 hours.
pub const DEFAULT_TTL_SECONDS: i64 = 6 * 3600;
/// The longest an invitation may live: a day.
pub const MAX_TTL_SECONDS: i64 = 24 * 3600;
/// An invitation's secret: 256 random bits.
const SECRET_BYTES: usize = 32;
/// The longest a client name may be (a certificate common name, RFC 5280).
const MAX_NAME: usize = 64;
/// The longest server URL an invitation may carry.
const MAX_URL: usize = 512;

/// Why a redemption failed. One answer for every reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl std::fmt::Display for Refused {
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "this invitation is not valid")
    }
}

/// A client name: lower-case letters, digits, `.`, `_` and `-`, starting with
/// a letter or digit, at most 64 characters. It becomes a certificate common
/// name and a file name, so nothing else gets in.
#[mvl::total]
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    let first = chars
        .next()
        .is_some_and(|c| matches!(c, 'a'..='z' | '0'..='9'));
    let rest = chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '_' | '-'));
    ![name.len() <= MAX_NAME, first, rest].contains(&false)
}

/// What an invitation string holds: where the server is, the fingerprint of
/// its CA (so a client checks the server before it sends the secret), and
/// the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub url: String,
    pub fingerprint: String,
    pub secret: String,
}

impl Invitation {
    /// `sluis-invite:<url>#<ca-fingerprint>:<secret>`.
    #[mvl::total]
    pub fn render(&self) -> String {
        format!(
            "{INVITE_PREFIX}{}#{}:{}",
            self.url, self.fingerprint, self.secret
        )
    }

    /// The parts of an invitation string, or `None` if it isn't one: an
    /// http(s) URL, a 64-digit hex fingerprint and a 64-digit hex secret.
    #[mvl::total]
    pub fn parse(text: &str) -> Option<Invitation> {
        let body = text.trim().strip_prefix(INVITE_PREFIX)?;
        let (url, tail) = body.rsplit_once('#')?;
        let (fingerprint, secret) = tail.split_once(':')?;
        let valid = [
            ["https://", "http://"].iter().any(|p| url.starts_with(p)),
            url.len() <= MAX_URL,
            !url.chars().any(char::is_whitespace),
            !url.chars().any(char::is_control),
            is_hex(fingerprint, 32),
            is_hex(secret, SECRET_BYTES),
        ];
        if valid.contains(&false) {
            return None;
        }
        Some(Invitation {
            url: url.to_string(),
            fingerprint: fingerprint.to_ascii_lowercase(),
            secret: secret.to_ascii_lowercase(),
        })
    }
}

/// `text` is `bytes` bytes written in hex.
#[mvl::total]
fn is_hex(text: &str, bytes: usize) -> bool {
    from_hex_bytes(text).is_some_and(|decoded| decoded.len() == bytes)
}

/// An invitation that was redeemed: who it was for and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redeemed {
    pub name: String,
    pub minter: String,
    /// The first 16 hex digits of the secret's hash: names the invitation in
    /// logs and records without being able to redeem it.
    pub id: String,
    /// The admin said a revoked name may enroll again with it.
    pub reenroll: bool,
}

/// A client enrolled under a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub name: String,
    /// The enrolment: a UUID made when the name was claimed, kept by every
    /// renewal. A record from before #472 has one derived from its
    /// invitation, so it is stable without rewriting the file.
    pub enrolment_id: String,
    /// False once revoked.
    pub live: bool,
    /// When it was revoked (Unix seconds).
    pub revoked: Option<i64>,
    /// The invitation it enrolled with (`Redeemed::id`).
    pub invitation: String,
    pub enrolled: i64,
    /// When a certificate was last issued to it: its enrollment, then each
    /// renewal. The nearest thing to "last seen" the server keeps, since a
    /// proxy renews at half-life.
    pub renewed: i64,
    /// The certificates issued to it, in order.
    pub certificates: Vec<Held>,
}

/// A certificate issued to a client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    /// Its serial (hex).
    pub serial: String,
    /// When it expires (Unix seconds).
    pub expires: i64,
    /// SHA-256 of its DER; `None` for one issued before #472.
    pub fingerprint: Option<String>,
    /// SHA-256 of the DER of the CA certificate that signed it.
    pub issuer_fingerprint: Option<String>,
}

impl Held {
    /// Whether `cert` is this certificate: by fingerprint, or by serial for
    /// one recorded before fingerprints were.
    #[mvl::total]
    fn is(&self, cert: &ClientCert) -> bool {
        match &self.fingerprint {
            Some(fingerprint) => *fingerprint == cert.fingerprint,
            None => cert.serial.as_deref() == Some(self.serial.as_str()),
        }
    }
}

/// An enrolment id: a random UUID (version 4), or, from `seed`, a stable
/// one for a record that predates enrolment ids.
#[mvl::partial]
fn enrolment_id(seed: Option<&str>) -> String {
    let mut bytes = [0u8; 16];
    match seed {
        Some(seed) => {
            let digest = Sha256::of(format!("sluis-enrolment:{seed}").as_bytes());
            let derived = from_hex_bytes(digest.hex()).unwrap_or_default();
            for (to, from) in bytes.iter_mut().zip(derived) {
                *to = from;
            }
        }
        None => {
            if SystemRandom::new().fill(&mut bytes).is_err() {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                bytes = now.to_be_bytes();
            }
        }
    }
    // Version 4 and the RFC 4122 variant.
    if let Some(b) = bytes.get_mut(6) {
        *b = (*b & 0x0f) | 0x40;
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    let hex = to_hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        hex.get(..8).unwrap_or(""),
        hex.get(8..12).unwrap_or(""),
        hex.get(12..16).unwrap_or(""),
        hex.get(16..20).unwrap_or(""),
        hex.get(20..32).unwrap_or("")
    )
}

impl Client {
    /// When its last certificate expires (0 if it holds none).
    #[mvl::total]
    pub fn expires(&self) -> i64 {
        self.certificates
            .iter()
            .map(|c| c.expires)
            .max()
            .unwrap_or(0)
    }
}

/// Where an invitation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteState {
    Pending,
    Used,
    Expired,
}

impl InviteState {
    #[mvl::total]
    pub fn label(self) -> &'static str {
        match self {
            InviteState::Pending => "pending",
            InviteState::Used => "used",
            InviteState::Expired => "expired",
        }
    }
}

/// An invitation as a list shows it: never its secret, only the id (the
/// first 16 hex digits of the secret's hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRow {
    pub id: String,
    pub name: String,
    pub minter: String,
    pub created: i64,
    pub expires: i64,
    pub state: InviteState,
}

/// An enrolled client and who enrolled it, when that is still on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    pub client: Client,
    pub minter: Option<String>,
}

/// The enrollment state under one directory.
#[derive(Debug, Clone)]
pub struct Enrollments {
    dir: PathBuf,
}

#[mvl::total]
fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

#[mvl::total]
fn number(n: i64) -> Value {
    Value::Number(n as f64)
}

#[mvl::partial]
#[mvl::effect(Fs)]
fn read_json(path: &Path) -> Option<Value> {
    let bytes = read_if_present(path).ok()??;
    json::parse(&bytes).ok()
}

#[mvl::total]
fn int(value: &Value, key: &str) -> Option<i64> {
    match value.get(key) {
        Some(Value::Number(n)) => Some(*n as i64),
        _ => None,
    }
}

#[mvl::total]
fn string(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_string)
}

impl Client {
    #[mvl::total]
    fn to_json(&self) -> String {
        let maybe = |s: &Option<String>| s.as_deref().map_or(Value::Null, text);
        let serials = self
            .certificates
            .iter()
            .map(|held| {
                Value::Object(vec![
                    ("serial".to_string(), text(&held.serial)),
                    ("expires".to_string(), number(held.expires)),
                    ("fingerprint".to_string(), maybe(&held.fingerprint)),
                    (
                        "issuer-fingerprint".to_string(),
                        maybe(&held.issuer_fingerprint),
                    ),
                ])
            })
            .collect();
        Value::Object(vec![
            ("name".to_string(), text(&self.name)),
            ("enrolment-id".to_string(), text(&self.enrolment_id)),
            ("live".to_string(), Value::Bool(self.live)),
            (
                "revoked".to_string(),
                self.revoked.map_or(Value::Null, number),
            ),
            ("invitation".to_string(), text(&self.invitation)),
            ("enrolled".to_string(), number(self.enrolled)),
            ("renewed".to_string(), number(self.renewed)),
            ("serials".to_string(), Value::Array(serials)),
        ])
        .to_json()
    }

    #[mvl::partial]
    fn from_json(value: &Value) -> Option<Client> {
        let live = matches!(value.get("live"), Some(Value::Bool(true)));
        let Some(Value::Array(items)) = value.get("serials") else {
            return None;
        };
        let certificates = items
            .iter()
            .map(|item| {
                Some(Held {
                    serial: string(item, "serial")?,
                    expires: int(item, "expires")?,
                    fingerprint: string(item, "fingerprint"),
                    issuer_fingerprint: string(item, "issuer-fingerprint"),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let enrolled = int(value, "enrolled")?;
        let invitation = string(value, "invitation")?;
        Some(Client {
            name: string(value, "name")?,
            enrolment_id: string(value, "enrolment-id")
                .unwrap_or_else(|| enrolment_id(Some(&invitation))),
            live,
            revoked: int(value, "revoked"),
            invitation,
            enrolled,
            renewed: int(value, "renewed").unwrap_or(enrolled),
            certificates,
        })
    }
}

impl Enrollments {
    /// The state under `dir`, created (user-only) if it isn't there yet.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(dir: &Path) -> std::io::Result<Enrollments> {
        for sub in ["invites", "used", "clients", "revoked", "retired"] {
            create_private_dir(&dir.join(sub))?;
        }
        Ok(Enrollments {
            dir: dir.to_path_buf(),
        })
    }

    #[mvl::total]
    fn path(&self, sub: &str, file: &str) -> PathBuf {
        self.dir.join(sub).join(file)
    }

    /// The enrolled client called `name`, if there is one (live or revoked).
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn client(&self, name: &str) -> Option<Client> {
        if !valid_name(name) {
            return None;
        }
        let value = read_json(&self.path("clients", &format!("{name}.json")))?;
        Client::from_json(&value)
    }

    /// The enrolment a client certificate was issued under: the record of
    /// the name it carries, when that record holds the certificate.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn enrolment_of(&self, cert: &ClientCert) -> Option<String> {
        let client = self.client(cert.name.as_deref()?)?;
        client
            .certificates
            .iter()
            .any(|held| held.is(cert))
            .then_some(client.enrolment_id)
    }

    /// A retired enrolment: the record a revoked name had before it
    /// enrolled again.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn retired(&self, enrolment_id: &str) -> Option<Client> {
        let valid = enrolment_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-');
        if !valid {
            return None;
        }
        let value = read_json(&self.path("retired", &format!("{enrolment_id}.json")))?;
        Client::from_json(&value)
    }

    /// Mint an invitation for `name`, good for `ttl` seconds (at most
    /// `MAX_TTL_SECONDS`) from `now`, and return its secret: the one time
    /// it exists in the clear. Refuses a name already enrolled, a name
    /// with an unexpired invitation, and a revoked name unless `reenroll`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn mint(
        &self,
        name: &str,
        minter: &str,
        (now, ttl): (i64, i64),
        reenroll: bool,
    ) -> Result<String, String> {
        if !valid_name(name) {
            return Err(format!(
                "{name:?} is not a client name: lower-case letters, digits, '.', '_' and '-', \
                 starting with a letter or digit, at most {MAX_NAME} characters"
            ));
        }
        if !(1..=MAX_TTL_SECONDS).contains(&ttl) {
            return Err(format!(
                "an invitation lasts 1 to {MAX_TTL_SECONDS} seconds, not {ttl}"
            ));
        }
        match self.client(name) {
            Some(client) if client.live => return Err(format!("{name} is already enrolled")),
            Some(_) if !reenroll => {
                return Err(format!(
                    "{name} was revoked: enroll it again only on purpose (--reenroll)"
                ));
            }
            _ => {}
        }
        if self.pending(now).iter().any(|(pending, _)| pending == name) {
            return Err(format!("{name} already has an unexpired invitation"));
        }
        let mut secret = [0u8; SECRET_BYTES];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| "no system randomness for a secret".to_string())?;
        let record = Value::Object(vec![
            ("name".to_string(), text(name)),
            ("minter".to_string(), text(minter)),
            ("created".to_string(), number(now)),
            ("expires".to_string(), number(now.saturating_add(ttl))),
            ("reenroll".to_string(), Value::Bool(reenroll)),
        ]);
        let file = format!("{}.json", Sha256::of(&secret).hex());
        write_atomic(&self.path("invites", &file), record.to_json().as_bytes())
            .map_err(|e| format!("cannot write the invitation: {e}"))?;
        Ok(to_hex(&secret))
    }

    /// The names with an unexpired invitation, with when each expires.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn pending(&self, now: i64) -> Vec<(String, i64)> {
        let Ok(entries) = fs::read_dir(self.dir.join("invites")) else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| read_json(&entry.path()))
            .filter_map(|v| Some((string(&v, "name")?, int(&v, "expires")?)))
            .filter(|(_, expires)| *expires > now)
            .collect()
    }

    /// Every invitation on record, newest first: pending, expired (never
    /// redeemed) and used.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn invitations(&self, now: i64) -> Vec<InviteRow> {
        let mut rows = Vec::new();
        for (sub, unused) in [("invites", true), ("used", false)] {
            let Ok(entries) = fs::read_dir(self.dir.join(sub)) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                let Some(record) = read_json(&entry.path()) else {
                    continue;
                };
                let id: String = entry
                    .file_name()
                    .to_string_lossy()
                    .chars()
                    .take(16)
                    .collect();
                let (Some(name), Some(minter), Some(created), Some(expires)) = (
                    string(&record, "name"),
                    string(&record, "minter"),
                    int(&record, "created"),
                    int(&record, "expires"),
                ) else {
                    continue;
                };
                let state = match (unused, expires > now) {
                    (false, _) => InviteState::Used,
                    (true, true) => InviteState::Pending,
                    (true, false) => InviteState::Expired,
                };
                rows.push(InviteRow {
                    id,
                    name,
                    minter,
                    created,
                    expires,
                    state,
                });
            }
        }
        rows.sort_by(|a, b| (b.created, &b.id).cmp(&(a.created, &a.id)));
        rows
    }

    /// Withdraw the unused invitation `id` (16 hex digits, as a list shows
    /// it): redeeming its secret fails from then on. Returns the name it
    /// was for.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn revoke_invite(&self, id: &str) -> Result<String, String> {
        let valid = [id.len() == 16, id.chars().all(|c| c.is_ascii_hexdigit())];
        if valid.contains(&false) {
            return Err(format!("{id:?} is not an invitation id (16 hex digits)"));
        }
        let id = id.to_ascii_lowercase();
        let find = |sub: &str| {
            fs::read_dir(self.dir.join(sub))
                .ok()?
                .filter_map(Result::ok)
                .find(|e| e.file_name().to_string_lossy().starts_with(&id))
        };
        if let Some(entry) = find("invites") {
            let name = read_json(&entry.path()).and_then(|v| string(&v, "name"));
            // Gone, or consumed by a redemption that won the race: both end
            // the same way for the caller, so only a real failure is an error.
            fs::remove_file(entry.path()).map_err(|e| format!("cannot withdraw {id}: {e}"))?;
            return Ok(name.unwrap_or_default());
        }
        if find("used").is_some() {
            return Err(format!("invitation {id} was already used"));
        }
        Err(format!("no invitation {id}"))
    }

    /// Every enrolled client, live or revoked, by name, with who enrolled it.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn clients(&self) -> Vec<ClientRow> {
        let Ok(entries) = fs::read_dir(self.dir.join("clients")) else {
            return Vec::new();
        };
        let mut rows: Vec<ClientRow> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| Client::from_json(&read_json(&entry.path())?))
            .map(|client| {
                let minter = self.minter_of(&client.invitation);
                ClientRow { client, minter }
            })
            .collect();
        rows.sort_by(|a, b| a.client.name.cmp(&b.client.name));
        rows
    }

    /// Who minted the (used) invitation `id`.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn minter_of(&self, id: &str) -> Option<String> {
        let entry = fs::read_dir(self.dir.join("used"))
            .ok()?
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().starts_with(id))?;
        string(&read_json(&entry.path())?, "minter")
    }

    /// The id of the invitation `secret` (hex) would redeem: the same id an
    /// invitation list shows. `None` for a malformed secret; the id is what
    /// a per-invitation limit is keyed by (#476).
    #[mvl::total]
    pub fn invitation_id(secret: &str) -> Option<String> {
        let bytes = from_hex_bytes(secret).filter(|bytes| bytes.len() == SECRET_BYTES)?;
        Some(Sha256::of(&bytes).hex().chars().take(16).collect())
    }

    /// Redeem `secret` (hex) at `now`: the invitation is consumed, whatever
    /// happens next. Fails the same way for a malformed, unknown, used or
    /// expired secret.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn redeem(&self, secret: &str, now: i64) -> Result<Redeemed, Refused> {
        let bytes = from_hex_bytes(secret)
            .filter(|bytes| bytes.len() == SECRET_BYTES)
            .ok_or(Refused)?;
        let file = format!("{}.json", Sha256::of(&bytes).hex());
        let used = self.path("used", &file);
        // The one step that decides a race: a second rename finds no file.
        fs::rename(self.path("invites", &file), &used).map_err(|_| Refused)?;
        let record = read_json(&used).ok_or(Refused)?;
        if int(&record, "expires").ok_or(Refused)? <= now {
            return Err(Refused);
        }
        Ok(Redeemed {
            name: string(&record, "name").ok_or(Refused)?,
            minter: string(&record, "minter").ok_or(Refused)?,
            id: file.chars().take(16).collect(),
            reenroll: matches!(record.get("reenroll"), Some(Value::Bool(true))),
        })
    }

    /// Enroll the client a redemption was for, at `now`. The name is taken
    /// once among the live ones; a revoked name only again with an
    /// invitation minted for that.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn claim(&self, redeemed: &Redeemed, now: i64) -> Result<(), String> {
        let client = Client {
            name: redeemed.name.clone(),
            enrolment_id: enrolment_id(None),
            live: true,
            revoked: None,
            invitation: redeemed.id.clone(),
            enrolled: now,
            renewed: now,
            certificates: Vec::new(),
        };
        let path = self.path("clients", &format!("{}.json", redeemed.name));
        let created = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path);
        match created {
            Ok(mut file) => file
                .write_all(client.to_json().as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("cannot record {}: {e}", redeemed.name)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let before = self.client(&redeemed.name);
                let revoked = before.as_ref().is_some_and(|c| !c.live);
                if [revoked, redeemed.reenroll].contains(&false) {
                    return Err(format!("{} is already enrolled", redeemed.name));
                }
                if let Some(before) = before {
                    let retired = self.path("retired", &format!("{}.json", before.enrolment_id));
                    write_atomic(&retired, before.to_json().as_bytes())
                        .map_err(|e| format!("cannot retire {}: {e}", redeemed.name))?;
                }
                write_atomic(&path, client.to_json().as_bytes())
                    .map_err(|e| format!("cannot record {}: {e}", redeemed.name))
            }
            Err(e) => Err(format!("cannot record {}: {e}", redeemed.name)),
        }
    }

    /// Note a certificate issued to `name`: its serial, expiry and
    /// fingerprints, under the enrolment it already has. If the name was
    /// revoked meanwhile (a renewal racing a revocation), the new
    /// certificate is revoked too and this fails.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn issued(&self, name: &str, held: Held, now: i64) -> Result<(), String> {
        if !is_serial(&held.serial) {
            return Err(format!("{:?} is not a serial number", held.serial));
        }
        let mut client = self
            .client(name)
            .ok_or_else(|| format!("{name} is not enrolled"))?;
        client.certificates.push(held.clone());
        client.renewed = now;
        if !client.live {
            self.write_revoked(name, &held, now)?;
            return Err(format!("{name} was revoked"));
        }
        let path = self.path("clients", &format!("{name}.json"));
        write_atomic(&path, client.to_json().as_bytes())
            .map_err(|e| format!("cannot record {name}: {e}"))?;
        // A revocation between the read and the write is caught here.
        if self.client(name).is_some_and(|c| !c.live) {
            self.write_revoked(name, &held, now)?;
            return Err(format!("{name} was revoked"));
        }
        Ok(())
    }

    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn write_revoked(&self, name: &str, held: &Held, at: i64) -> Result<(), String> {
        let record = Value::Object(vec![
            ("name".to_string(), text(name)),
            ("at".to_string(), number(at)),
            ("expires".to_string(), number(held.expires)),
            (
                "fingerprint".to_string(),
                held.fingerprint.as_deref().map_or(Value::Null, text),
            ),
        ]);
        write_atomic(
            &self.path("revoked", &held.serial),
            record.to_json().as_bytes(),
        )
        .map_err(|e| format!("cannot revoke {}: {e}", held.serial))
    }

    /// Revoke the client `name` at `now`: every certificate it holds joins
    /// the revoked ones, and it can't renew. Returns how many certificates.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn revoke(&self, name: &str, now: i64) -> Result<usize, String> {
        let mut client = self
            .client(name)
            .ok_or_else(|| format!("{name} is not enrolled"))?;
        for held in &client.certificates {
            self.write_revoked(name, held, now)?;
        }
        let count = client.certificates.len();
        client.live = false;
        client.revoked = Some(now);
        write_atomic(
            &self.path("clients", &format!("{name}.json")),
            client.to_json().as_bytes(),
        )
        .map_err(|e| format!("cannot revoke {name}: {e}"))?;
        Ok(count)
    }

    /// The certificates the CRL must name at `now`: every revoked serial
    /// that hasn't expired anyway. Those that have are removed.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn revoked(&self, now: i64) -> Vec<Revoked> {
        let Ok(entries) = fs::read_dir(self.dir.join("revoked")) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.filter_map(Result::ok) {
            let serial = entry.file_name().to_string_lossy().to_string();
            let Some(record) = read_json(&entry.path()) else {
                continue;
            };
            let (Some(at), Some(expires)) = (int(&record, "at"), int(&record, "expires")) else {
                continue;
            };
            if expires < now.saturating_sub(86_400) {
                remove_if_present(&entry.path()).ok();
            } else if is_serial(&serial) {
                out.push(Revoked { serial, at });
            }
        }
        out.sort_by(|a, b| a.serial.cmp(&b.serial));
        out
    }
}

/// A certificate serial as this module writes it: hex, at most 20 bytes.
#[mvl::total]
fn is_serial(text: &str) -> bool {
    from_hex_bytes(text).is_some_and(|bytes| (1..=20).contains(&bytes.len()))
}
