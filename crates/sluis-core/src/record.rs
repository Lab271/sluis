//! The artifact record (spec 002, Req 6; ADR-0012; E3-S6): one CycloneDX
//! document per artifact, the *sidecar* next to the stored blob, signed by
//! the server. There is no database; this file is the record.
//!
//! What it holds, as CycloneDX 1.6:
//! - **identity**, which never changes: the package URL (purl), sluis's
//!   SHA-256 of the bytes (`hashes`), the native hash, the origin and the
//!   time first seen;
//! - **upstream facts**: publish time and licence, where the registry says;
//! - **advisories**: the OSV advisories that affect it, as CycloneDX
//!   `vulnerabilities`, when the gate checked them;
//! - **state**: `quarantined`, `released`, `recalled` or `blocked`, with the
//!   reason and the time. "Available" means `released`.
//!
//! sluis-specific fields are CycloneDX `properties` under the `sluis:`
//! namespace. The signature is Ed25519 over the document without its
//! `signature` member, written as that member's `value` in hex; a record is
//! rewritten and re-signed at every change, and a document whose signature
//! doesn't verify is never trusted.

use crate::hash::{Sha256, from_hex_bytes};
use crate::json::{self, Value};
use crate::keys::ServerKey;
use crate::model::NativeHash;
use crate::registry::Registry;
use crate::time::{format_rfc3339, parse_rfc3339};
use std::collections::BTreeMap;

/// Where an artifact stands. Only `Released` bytes cross to layer 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Fetched, and not (or no longer) cleared for release.
    Quarantined,
    /// Cleared: integrity checked (E4 adds the delay rule, exclusions and
    /// advisories as further conditions).
    Released,
    /// Withdrawn after release: kept, never served.
    Recalled,
    /// Refused by policy: kept, never served.
    Blocked,
}

impl State {
    #[mvl::total]
    pub fn name(self) -> &'static str {
        match self {
            State::Quarantined => "quarantined",
            State::Released => "released",
            State::Recalled => "recalled",
            State::Blocked => "blocked",
        }
    }

    #[mvl::total]
    pub fn from_name(name: &str) -> Option<State> {
        match name {
            "quarantined" => Some(State::Quarantined),
            "released" => Some(State::Released),
            "recalled" => Some(State::Recalled),
            "blocked" => Some(State::Blocked),
            _ => None,
        }
    }
}

/// The start of the reason on a record the security baseline wrote: the
/// gate judges such a record again at every request, and lifts it itself
/// once the policy no longer holds the version (E4).
pub const BY_POLICY: &str = "policy: ";

/// The start of the reason on a release an administrator made (#430): the
/// baseline's own release has none, so the gate tells them apart, and an
/// administrator's release is not judged again.
pub const BY_ADMIN: &str = "admin: ";

/// One artifact's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub registry: Registry,
    /// The package name (`cfg-if`, `@scope/name`).
    pub package: String,
    pub version: String,
    /// The artifact's file name, for registries with several artifacts per
    /// version (PyPI's wheels and sdist); none for cargo and npm, whose one
    /// artifact per version the version names.
    pub file: Option<String>,
    /// sluis's SHA-256 of the bytes; `None` for an artifact whose bytes were
    /// refused and not kept.
    pub sluis_sha256: Option<Sha256>,
    /// The hash its registry publishes.
    pub native: NativeHash,
    /// Where it was fetched from.
    pub upstream_url: String,
    /// Unix seconds.
    pub first_seen: i64,
    pub published_at: Option<i64>,
    pub licence: Option<String>,
    /// The registry withdrew it, and why if it said: a fact, not a state
    /// (PyPI yanks, PEP 592). `sluis:yanked` in the sidecar when set.
    pub yanked: Option<String>,
    /// The code it runs on install or at interpreter start, as sluis found
    /// it (an sdist's build, a wheel's `.pth` files): a fact for the policy
    /// and for whoever reads the record. `sluis:install-code` when set.
    pub install_code: Option<String>,
    /// The OSV advisories that affect it, by ID, as last checked.
    pub advisories: Vec<String>,
    /// The informational kind (`unmaintained`, `notice`, `unsound`) of those
    /// advisories that have one, by ID; the rest are vulnerabilities. A
    /// `sluis:informational` property on the vulnerability; a record from
    /// before it was kept has none.
    pub informational: BTreeMap<String, String>,
    pub state: State,
    /// Why it is in this state.
    pub reason: String,
    /// Unix seconds of the last state change.
    pub state_at: i64,
    /// Counts rewrites: 1 for the first record.
    pub revision: u32,
}

/// The package URL of an artifact (`pkg:cargo/cfg-if@1.0.0`,
/// `pkg:npm/%40scope/name@1.0.0`).
#[mvl::total]
pub fn package_url(registry: Registry, package: &str, version: &str) -> String {
    let package = match package.strip_prefix('@') {
        Some(rest) => format!("%40{rest}"),
        None => package.to_string(),
    };
    format!("pkg:{}/{package}@{version}", registry.purl_type())
}

/// [`package_url`] for one artifact of a version: with the `file_name`
/// qualifier when the version has several (`…@1.0?file_name=x-1.0.tar.gz`).
#[mvl::total]
pub fn artifact_url(
    registry: Registry,
    package: &str,
    version: &str,
    file: Option<&str>,
) -> String {
    let base = package_url(registry, package, version);
    match file {
        Some(file) => format!("{base}?file_name={}", encode_qualifier(file)),
        None => base,
    }
}

/// A qualifier value as a purl writes it: anything but letters, digits and
/// `.-_` percent-encoded.
#[mvl::total]
fn encode_qualifier(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' => (b as char).to_string(),
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// The inverse of [`encode_qualifier`]; none for a malformed escape.
#[mvl::total]
fn decode_qualifier(value: &str) -> Option<String> {
    let mut parts = value.split('%');
    let mut out: Vec<u8> = parts.next()?.as_bytes().to_vec();
    for part in parts {
        out.push(u8::from_str_radix(part.get(..2)?, 16).ok()?);
        out.extend_from_slice(part.get(2..)?.as_bytes());
    }
    String::from_utf8(out).ok()
}

/// The artifact a package URL names: the inverse of [`artifact_url`], for
/// the URLs sluis writes. Only the `file_name` qualifier is understood.
#[mvl::total]
pub fn parse_package_url(text: &str) -> Option<(Registry, String, String, Option<String>)> {
    let rest = text.strip_prefix("pkg:")?;
    let (rest, file) = match rest.split_once('?') {
        Some((rest, qualifiers)) => {
            let value = qualifiers.strip_prefix("file_name=")?;
            (
                rest,
                Some(decode_qualifier(value).filter(|f| !f.is_empty())?),
            )
        }
        None => (rest, None),
    };
    let (registry, rest) = rest.split_once('/')?;
    let registry = Registry::from_purl_type(registry)?;
    // The version follows the last `@` that isn't a scope's (`%40`).
    let (package, version) = rest.rsplit_once('@')?;
    let package = package.replace("%40", "@");
    let valid = ![package.is_empty(), version.is_empty()].contains(&true);
    valid.then(|| (registry, package, version.to_string(), file))
}

/// Why a document isn't a trusted record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// Not JSON, or not the shape a record has.
    Malformed(String),
    /// No `signature` member.
    Unsigned,
    /// The signature doesn't verify against the server's key.
    BadSignature,
}

const SIGNATURE_MARKER: &str = ",\"signature\":{";

impl Record {
    /// Whether the security baseline, not integrity or an administrator,
    /// put this record in its state.
    #[mvl::total]
    pub fn by_policy(&self) -> bool {
        self.reason.starts_with(BY_POLICY)
    }

    /// Whether an administrator released this record, over whatever the
    /// baseline says of it (#430).
    #[mvl::total]
    pub fn released_by_admin(&self) -> bool {
        self.state == State::Released && self.reason.starts_with(BY_ADMIN)
    }

    /// Whether this record is a block that never lifts: one an administrator
    /// or a failed check made. A block the baseline made is judged again by
    /// the gate, as ever (#260).
    #[mvl::total]
    pub fn permanent(&self) -> bool {
        self.state == State::Blocked && !self.by_policy()
    }

    /// The book's identity of this record's artifact.
    #[mvl::total]
    pub fn id(&self) -> crate::book::Id {
        (
            self.registry,
            self.package.clone(),
            self.version.clone(),
            self.file.clone(),
        )
    }

    /// The purl of this record's artifact.
    #[mvl::total]
    pub fn purl(&self) -> String {
        artifact_url(
            self.registry,
            &self.package,
            &self.version,
            self.file.as_deref(),
        )
    }

    /// The signed document as text: the CycloneDX JSON, then the signature.
    #[mvl::total]
    pub fn to_signed_json(&self, key: &ServerKey) -> String {
        let body = self.to_document().to_json();
        let signature = key.sign(body.as_bytes());
        let head = body.strip_suffix('}').unwrap_or(&body);
        format!(
            "{head}{SIGNATURE_MARKER}\"algorithm\":\"Ed25519\",\"keyId\":{},\"value\":\"{signature}\"}}}}",
            json::quote(&key.key_id())
        )
    }

    /// The CycloneDX document, without its signature.
    #[mvl::total]
    fn to_document(&self) -> Value {
        let text = |s: &str| Value::String(s.to_string());
        let property = |name: &str, value: String| {
            Value::Object(vec![
                ("name".to_string(), Value::String(format!("sluis:{name}"))),
                ("value".to_string(), Value::String(value)),
            ])
        };
        let mut properties = vec![
            property("registry", self.registry.name().to_string()),
            property("native-hash", self.native.describe()),
            property("first-seen", format_rfc3339(self.first_seen)),
            property("state", self.state.name().to_string()),
            property("state-reason", self.reason.clone()),
            property("state-time", format_rfc3339(self.state_at)),
            property("revision", self.revision.to_string()),
            property("upstream-url", self.upstream_url.clone()),
        ];
        if let Some(published) = self.published_at {
            properties.push(property("published", format_rfc3339(published)));
        }
        if let Some(file) = &self.file {
            properties.push(property("file", file.clone()));
        }
        if let Some(why) = &self.yanked {
            properties.push(property("yanked", why.clone()));
        }
        if let Some(code) = &self.install_code {
            properties.push(property("install-code", code.clone()));
        }
        let purl = self.purl();
        let vulnerabilities: Vec<Value> = self
            .advisories
            .iter()
            .map(|id| {
                let mut vulnerability = vec![
                    ("id".to_string(), text(id)),
                    (
                        "source".to_string(),
                        Value::Object(vec![
                            ("name".to_string(), text("OSV")),
                            (
                                "url".to_string(),
                                text(&format!("https://osv.dev/vulnerability/{id}")),
                            ),
                        ]),
                    ),
                    (
                        "affects".to_string(),
                        Value::Array(vec![Value::Object(vec![("ref".to_string(), text(&purl))])]),
                    ),
                ];
                if let Some(kind) = self.informational.get(id) {
                    vulnerability.push((
                        "properties".to_string(),
                        Value::Array(vec![property("informational", kind.clone())]),
                    ));
                }
                Value::Object(vulnerability)
            })
            .collect();
        let mut component = vec![
            ("type".to_string(), text("library")),
            ("bom-ref".to_string(), text(&purl)),
            ("name".to_string(), text(&self.package)),
            ("version".to_string(), text(&self.version)),
            ("purl".to_string(), text(&purl)),
        ];
        if let Some(sha) = &self.sluis_sha256 {
            component.push((
                "hashes".to_string(),
                Value::Array(vec![Value::Object(vec![
                    ("alg".to_string(), text("SHA-256")),
                    ("content".to_string(), text(sha.hex())),
                ])]),
            ));
        }
        if let Some(licence) = &self.licence {
            component.push((
                "licenses".to_string(),
                Value::Array(vec![Value::Object(vec![(
                    "license".to_string(),
                    Value::Object(vec![("name".to_string(), text(licence))]),
                )])]),
            ));
        }
        component.push((
            "externalReferences".to_string(),
            Value::Array(vec![Value::Object(vec![
                ("type".to_string(), text("distribution")),
                ("url".to_string(), text(&self.upstream_url)),
            ])]),
        ));
        component.push(("properties".to_string(), Value::Array(properties)));
        let mut document = vec![
            ("bomFormat".to_string(), text("CycloneDX")),
            ("specVersion".to_string(), text("1.6")),
            ("serialNumber".to_string(), text(&serial_number(&purl))),
            (
                "version".to_string(),
                Value::Number(f64::from(self.revision)),
            ),
            (
                "metadata".to_string(),
                Value::Object(vec![
                    (
                        "timestamp".to_string(),
                        text(&format_rfc3339(self.state_at)),
                    ),
                    (
                        "tools".to_string(),
                        Value::Object(vec![(
                            "components".to_string(),
                            Value::Array(vec![Value::Object(vec![
                                ("type".to_string(), text("application")),
                                ("name".to_string(), text("sluis")),
                                ("version".to_string(), text(crate::VERSION)),
                            ])]),
                        )]),
                    ),
                ]),
            ),
            (
                "components".to_string(),
                Value::Array(vec![Value::Object(component)]),
            ),
        ];
        if !vulnerabilities.is_empty() {
            document.push(("vulnerabilities".to_string(), Value::Array(vulnerabilities)));
        }
        Value::Object(document)
    }

    /// Read a record from a signed document, trusting it only if its
    /// signature verifies against `public_hex`.
    #[mvl::total]
    pub fn from_signed_json(text: &str, public_hex: &str) -> Result<Record, ReadError> {
        let index = text.rfind(SIGNATURE_MARKER).ok_or(ReadError::Unsigned)?;
        let signed = format!("{}}}", text.get(..index).unwrap_or(""));
        let document =
            json::parse(text.as_bytes()).map_err(|e| ReadError::Malformed(format!("{e:?}")))?;
        let signature = document
            .get("signature")
            .and_then(|s| s.get("value"))
            .and_then(Value::as_str)
            .ok_or(ReadError::Unsigned)?;
        if !ServerKey::verify(public_hex, signed.as_bytes(), signature) {
            return Err(ReadError::BadSignature);
        }
        Record::from_document(&document)
    }

    /// What a document says, without checking any signature: for naming an
    /// artifact whose record couldn't be trusted (never for deciding to
    /// serve it).
    #[mvl::total]
    pub fn from_unverified_json(text: &str) -> Result<Record, ReadError> {
        let document =
            json::parse(text.as_bytes()).map_err(|e| ReadError::Malformed(format!("{e:?}")))?;
        Record::from_document(&document)
    }

    #[mvl::total]
    fn from_document(document: &Value) -> Result<Record, ReadError> {
        let bad = |what: &str| ReadError::Malformed(what.to_string());
        if document.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
            return Err(bad("not a CycloneDX document"));
        }
        let Some(Value::Array(components)) = document.get("components") else {
            return Err(bad("no components"));
        };
        let component = components.first().ok_or_else(|| bad("no component"))?;
        let field = |name: &str| component.get(name).and_then(Value::as_str);
        let properties = match component.get("properties") {
            Some(Value::Array(properties)) => properties.as_slice(),
            _ => &[],
        };
        let property = |name: &str| {
            let wanted = format!("sluis:{name}");
            properties.iter().find_map(|p| {
                (p.get("name").and_then(Value::as_str) == Some(wanted.as_str()))
                    .then(|| p.get("value").and_then(Value::as_str))
                    .flatten()
            })
        };
        let registry = property("registry")
            .and_then(Registry::from_name)
            .ok_or_else(|| bad("no sluis:registry"))?;
        let sluis_sha256 = match component.get("hashes") {
            Some(Value::Array(hashes)) => hashes
                .iter()
                .find(|h| h.get("alg").and_then(Value::as_str) == Some("SHA-256"))
                .and_then(|h| h.get("content").and_then(Value::as_str))
                .and_then(|hex| Sha256::from_hex(hex).ok()),
            _ => None,
        };
        let seconds = |name: &str| property(name).and_then(parse_rfc3339);
        let licence = match component.get("licenses") {
            Some(Value::Array(licences)) => licences.first().and_then(|l| {
                let license = l.get("license")?;
                license
                    .get("name")
                    .or_else(|| license.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            }),
            _ => None,
        };
        let informational = informational_kinds(document);
        let advisories = match document.get("vulnerabilities") {
            Some(Value::Array(found)) => found
                .iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        Ok(Record {
            registry,
            package: field("name").ok_or_else(|| bad("no name"))?.to_string(),
            version: field("version")
                .ok_or_else(|| bad("no version"))?
                .to_string(),
            file: property("file").map(str::to_string),
            sluis_sha256,
            native: property("native-hash")
                .and_then(NativeHash::from_description)
                .ok_or_else(|| bad("no sluis:native-hash"))?,
            upstream_url: property("upstream-url").unwrap_or("").to_string(),
            first_seen: seconds("first-seen").ok_or_else(|| bad("no sluis:first-seen"))?,
            published_at: seconds("published"),
            licence,
            yanked: property("yanked").map(str::to_string),
            install_code: property("install-code").map(str::to_string),
            advisories,
            informational,
            state: property("state")
                .and_then(State::from_name)
                .ok_or_else(|| bad("no sluis:state"))?,
            reason: property("state-reason").unwrap_or("").to_string(),
            state_at: seconds("state-time").ok_or_else(|| bad("no sluis:state-time"))?,
            revision: property("revision")
                .and_then(|r| r.parse().ok())
                .ok_or_else(|| bad("no sluis:revision"))?,
        })
    }
}

/// A stable `urn:uuid:` for an artifact's records, derived from its purl, so
/// every revision of one artifact's record is the same BOM at a higher
/// `version`.
#[mvl::total]
fn serial_number(purl: &str) -> String {
    let digest = Sha256::of(purl.as_bytes());
    let bytes = from_hex_bytes(digest.hex()).unwrap_or_default();
    let byte = |i: usize| bytes.get(i).copied().unwrap_or(0);
    // Version 4 and RFC 4122 variant bits, as the CycloneDX schema expects.
    let hex: String = (0..16)
        .map(|i| {
            let b = match i {
                6 => (byte(6) & 0x0f) | 0x40,
                8 => (byte(8) & 0x3f) | 0x80,
                i => byte(i),
            };
            format!("{b:02x}")
        })
        .collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        hex.get(..8).unwrap_or(""),
        hex.get(8..12).unwrap_or(""),
        hex.get(12..16).unwrap_or(""),
        hex.get(16..20).unwrap_or(""),
        hex.get(20..32).unwrap_or("")
    )
}

/// The informational kind of each vulnerability of `document` that has one,
/// by ID (the `sluis:informational` property).
#[mvl::total]
fn informational_kinds(document: &Value) -> BTreeMap<String, String> {
    let Some(Value::Array(found)) = document.get("vulnerabilities") else {
        return BTreeMap::new();
    };
    found
        .iter()
        .filter_map(|v| {
            let id = v.get("id").and_then(Value::as_str)?;
            let Some(Value::Array(props)) = v.get("properties") else {
                return None;
            };
            let kind = props.iter().find_map(|p| {
                if p.get("name").and_then(Value::as_str) == Some("sluis:informational") {
                    p.get("value").and_then(Value::as_str)
                } else {
                    None
                }
            })?;
            Some((id.to_string(), kind.to_string()))
        })
        .collect()
}
