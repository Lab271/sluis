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
//!
//! Every failure to redeem is the same [`Refused`], so a caller learns
//! nothing about whether a secret was unknown, used or expired.

use crate::fsutil::{create_private_dir, read_if_present, remove_if_present, write_atomic};
use crate::hash::{Sha256, from_hex_bytes, to_hex};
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
    /// False once revoked.
    pub live: bool,
    /// The invitation it enrolled with (`Redeemed::id`).
    pub invitation: String,
    pub enrolled: i64,
    /// The certificates issued to it that haven't been revoked, with their
    /// expiry: the serial (hex) and Unix seconds.
    pub serials: Vec<(String, i64)>,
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
        let serials = self
            .serials
            .iter()
            .map(|(serial, expires)| {
                Value::Object(vec![
                    ("serial".to_string(), text(serial)),
                    ("expires".to_string(), number(*expires)),
                ])
            })
            .collect();
        Value::Object(vec![
            ("name".to_string(), text(&self.name)),
            ("live".to_string(), Value::Bool(self.live)),
            ("invitation".to_string(), text(&self.invitation)),
            ("enrolled".to_string(), number(self.enrolled)),
            ("serials".to_string(), Value::Array(serials)),
        ])
        .to_json()
    }

    #[mvl::total]
    fn from_json(value: &Value) -> Option<Client> {
        let live = matches!(value.get("live"), Some(Value::Bool(true)));
        let Some(Value::Array(items)) = value.get("serials") else {
            return None;
        };
        let serials = items
            .iter()
            .map(|item| Some((string(item, "serial")?, int(item, "expires")?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Client {
            name: string(value, "name")?,
            live,
            invitation: string(value, "invitation")?,
            enrolled: int(value, "enrolled")?,
            serials,
        })
    }
}

impl Enrollments {
    /// The state under `dir`, created (user-only) if it isn't there yet.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn open(dir: &Path) -> std::io::Result<Enrollments> {
        for sub in ["invites", "used", "clients", "revoked"] {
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
            live: true,
            invitation: redeemed.id.clone(),
            enrolled: now,
            serials: Vec::new(),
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
                let revoked = self.client(&redeemed.name).is_some_and(|c| !c.live);
                if [revoked, redeemed.reenroll].contains(&false) {
                    return Err(format!("{} is already enrolled", redeemed.name));
                }
                write_atomic(&path, client.to_json().as_bytes())
                    .map_err(|e| format!("cannot record {}: {e}", redeemed.name))
            }
            Err(e) => Err(format!("cannot record {}: {e}", redeemed.name)),
        }
    }

    /// Note a certificate issued to `name` (its serial in hex, and its
    /// expiry). If the name was revoked meanwhile (a renewal racing a
    /// revocation), the new certificate is revoked too and this fails.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn issued(&self, name: &str, serial: &str, expires: i64, now: i64) -> Result<(), String> {
        if !is_serial(serial) {
            return Err(format!("{serial:?} is not a serial number"));
        }
        let mut client = self
            .client(name)
            .ok_or_else(|| format!("{name} is not enrolled"))?;
        client.serials.push((serial.to_string(), expires));
        if !client.live {
            self.write_revoked(name, serial, (expires, now))?;
            return Err(format!("{name} was revoked"));
        }
        let path = self.path("clients", &format!("{name}.json"));
        write_atomic(&path, client.to_json().as_bytes())
            .map_err(|e| format!("cannot record {name}: {e}"))?;
        // A revocation between the read and the write is caught here.
        if self.client(name).is_some_and(|c| !c.live) {
            self.write_revoked(name, serial, (expires, now))?;
            return Err(format!("{name} was revoked"));
        }
        Ok(())
    }

    #[mvl::partial]
    #[mvl::effect(Fs)]
    fn write_revoked(
        &self,
        name: &str,
        serial: &str,
        (expires, at): (i64, i64),
    ) -> Result<(), String> {
        let record = Value::Object(vec![
            ("name".to_string(), text(name)),
            ("at".to_string(), number(at)),
            ("expires".to_string(), number(expires)),
        ]);
        write_atomic(&self.path("revoked", serial), record.to_json().as_bytes())
            .map_err(|e| format!("cannot revoke {serial}: {e}"))
    }

    /// Revoke the client `name` at `now`: every certificate it holds joins
    /// the revoked ones, and it can't renew. Returns how many certificates.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn revoke(&self, name: &str, now: i64) -> Result<usize, String> {
        let mut client = self
            .client(name)
            .ok_or_else(|| format!("{name} is not enrolled"))?;
        for (serial, expires) in &client.serials {
            self.write_revoked(name, serial, (*expires, now))?;
        }
        let count = client.serials.len();
        client.live = false;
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
