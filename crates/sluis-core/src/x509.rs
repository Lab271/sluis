//! X.509 certificates and CRLs, encoded in-tree and signed by `ring`
//! (ADR-0020). This is the first slice of the module ADR-0020 describes: the
//! CA, the server certificate and an empty CRL, which is what
//! `sluis server init-tls` writes. Client certificates and CSRs belong to
//! enrollment (#139).
//!
//! ECDSA P-256 with SHA-256 only, the key type the Secure Enclave supports
//! (#209). Every certificate carries a bounded lifetime. `ring` does every
//! cryptographic step: key generation and signing. This file only writes DER.

mod parse;

pub use parse::{MAX_REQUEST, parse_request, pem_der};

use crate::hash::{from_hex_bytes, to_base64, to_hex};
use crate::time::format_rfc3339;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use std::net::IpAddr;

/// How long the CA's certificate is valid. It outlives every certificate it
/// signs; moving to a new CA means every proxy gets a new `ca.pem`.
pub const CA_DAYS: i64 = 1825;
/// How long a server certificate is valid: one year, the longest a server
/// certificate here gets (ADR-0020's per-profile cap).
pub const SERVER_DAYS: i64 = 365;
/// How long a client certificate is valid: 30 days at most (ADR-0008).
pub const CLIENT_DAYS: i64 = 30;
/// How long an enrolled client's certificate is valid (#139): the proxy
/// renews it itself, at about half of this.
pub const ENROLLED_DAYS: i64 = 7;
/// How long the online intermediate CA that signs enrolled clients is valid.
pub const INTERMEDIATE_DAYS: i64 = 730;
/// The longest PEM text read back (a certificate, a key or a request).
const MAX_PEM: usize = 16 * 1024;
/// How long an empty CRL claims to be current. The listeners don't refuse a
/// CRL past its `nextUpdate` (docs/mtls.md), so this is a hint for others.
pub const CRL_DAYS: i64 = 365;
/// `notBefore` this far back, for clock skew between machines.
const BACKDATE_SECONDS: i64 = 300;
const DAY_SECONDS: i64 = 86_400;
/// The longest a certificate's common name may be (RFC 5280, `ub-common-name`).
const MAX_COMMON_NAME: usize = 64;
/// The longest a DNS name may be (RFC 1035).
const MAX_DNS_NAME: usize = 253;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BOOLEAN: u8 = 0x01;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
/// `[0]` constructed, context-specific: the version, the extensions of a CRL.
const CONTEXT_0: u8 = 0xa0;
/// `[3]` constructed, context-specific: the extensions of a certificate.
const CONTEXT_3: u8 = 0xa3;
/// `[0]` primitive: the key identifier in an authority key identifier.
const KEY_ID: u8 = 0x80;
/// `[2]` primitive: a `dNSName`.
const DNS_NAME: u8 = 0x82;
/// `[7]` primitive: an `iPAddress`.
const IP_ADDRESS: u8 = 0x87;

// Object identifiers, the content bytes only.
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// A tag, the length and the content.
#[mvl::total]
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let significant: Vec<u8> = length
                .to_be_bytes()
                .iter()
                .copied()
                .skip_while(|byte| *byte == 0)
                .collect();
            out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
            out.extend(significant);
        }
    }
    out.extend_from_slice(content);
    out
}

/// The parts joined, in a SEQUENCE.
#[mvl::total]
fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    der(SEQUENCE, &parts.concat())
}

/// An OBJECT IDENTIFIER from its content bytes.
#[mvl::total]
fn oid(content: &[u8]) -> Vec<u8> {
    der(OBJECT_IDENTIFIER, content)
}

/// An INTEGER from a positive big-endian value with no leading zero and the
/// top bit clear, which is all this module writes.
#[mvl::total]
fn integer(value: &[u8]) -> Vec<u8> {
    der(INTEGER, value)
}

/// `ecdsa-with-SHA256`, the algorithm every signature here uses.
#[mvl::total]
fn signature_algorithm() -> Vec<u8> {
    sequence(&[oid(OID_ECDSA_SHA256)])
}

/// A name that is a single common name.
#[mvl::total]
fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[
        oid(OID_COMMON_NAME),
        der(UTF8_STRING, common_name.as_bytes()),
    ]);
    sequence(&[der(SET, &attribute)])
}

/// A time as RFC 5280 writes it: UTCTime before 2050, GeneralizedTime from
/// then on.
#[mvl::total]
fn time(seconds: i64) -> Vec<u8> {
    let digits: String = format_rfc3339(seconds)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let year: i64 = digits
        .get(..4)
        .and_then(|year| year.parse().ok())
        .unwrap_or(0);
    match (year < 2050, digits.get(2..)) {
        (true, Some(short)) => der(UTC_TIME, format!("{short}Z").as_bytes()),
        _ => der(GENERALIZED_TIME, format!("{digits}Z").as_bytes()),
    }
}

/// The instant `days` days after `seconds`.
#[mvl::total]
fn after_days(seconds: i64, days: i64) -> i64 {
    seconds.saturating_add(days.saturating_mul(DAY_SECONDS))
}

/// An extension: its identifier, whether it's critical, and its value (DER).
#[mvl::total]
fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if critical {
        parts.push(der(BOOLEAN, &[0xff]));
    }
    parts.push(der(OCTET_STRING, value));
    sequence(&parts)
}

/// A key identifier: the first 20 bytes of the SHA-256 of the public key
/// (RFC 5280 leaves the method open).
#[mvl::total]
fn key_identifier(public_key: &[u8]) -> Vec<u8> {
    digest(&SHA256, public_key)
        .as_ref()
        .iter()
        .copied()
        .take(20)
        .collect()
}

#[mvl::total]
fn subject_key_id_extension(key_id: &[u8]) -> Vec<u8> {
    extension(OID_SUBJECT_KEY_ID, false, &der(OCTET_STRING, key_id))
}

#[mvl::total]
fn authority_key_id_extension(key_id: &[u8]) -> Vec<u8> {
    extension(
        OID_AUTHORITY_KEY_ID,
        false,
        &sequence(&[der(KEY_ID, key_id)]),
    )
}

/// The SubjectPublicKeyInfo of an uncompressed P-256 point.
#[mvl::total]
fn public_key_info(point: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend_from_slice(point);
    sequence(&[
        sequence(&[oid(OID_EC_PUBLIC_KEY), oid(OID_PRIME256V1)]),
        der(BIT_STRING, &bits),
    ])
}

/// What was signed, the algorithm and the signature.
#[mvl::partial]
fn signed(to_be_signed: &[u8], pair: &EcdsaKeyPair, rng: &SystemRandom) -> Result<Vec<u8>, String> {
    let signature = pair
        .sign(rng, to_be_signed)
        .map_err(|_| "signing failed".to_string())?;
    let mut bits = vec![0u8];
    bits.extend_from_slice(signature.as_ref());
    Ok(sequence(&[
        to_be_signed.to_vec(),
        signature_algorithm(),
        der(BIT_STRING, &bits),
    ]))
}

/// A certificate serial: 16 random bytes, positive, with a non-zero first
/// byte so the DER INTEGER is minimal.
#[mvl::partial]
fn serial(rng: &SystemRandom) -> Result<Vec<u8>, String> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| "no system randomness for a serial number".to_string())?;
    if let Some(first) = bytes.first_mut() {
        *first = (*first & 0x3f) | 0x40;
    }
    Ok(bytes.to_vec())
}

/// `-----BEGIN LABEL-----`, the base64 in 64-character lines, `-----END`.
#[mvl::total]
pub fn pem(label: &str, content: &[u8]) -> String {
    let body = to_base64(content);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// One `--name`: an IP address or a DNS name, as a subjectAltName entry.
#[mvl::total]
fn alt_name(host: &str) -> Result<Vec<u8>, String> {
    if let Ok(address) = host.parse::<IpAddr>() {
        let octets = match address {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        return Ok(der(IP_ADDRESS, &octets));
    }
    let body = host.strip_prefix("*.").unwrap_or(host);
    let valid = [
        !body.is_empty(),
        host.len() <= MAX_DNS_NAME,
        body.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.')),
        !body.starts_with(['.', '-']),
        !body.ends_with(['.', '-']),
        !body.contains(".."),
    ];
    if valid.contains(&false) {
        return Err(format!("{host} is not a DNS name or an IP address"));
    }
    Ok(der(DNS_NAME, host.as_bytes()))
}

/// A certificate authority: its key, and its self-signed certificate.
pub struct Ca {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    pkcs8: Vec<u8>,
    certificate: Vec<u8>,
    subject: Vec<u8>,
    key_id: Vec<u8>,
}

impl std::fmt::Debug for Ca {
    // Never prints the key.
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ca")
    }
}

/// A server's certificate and its key, in PEM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub certificate_pem: String,
    pub key_pem: String,
}

/// A fresh P-256 key: its PKCS #8 document and the key pair.
#[mvl::partial]
fn new_key(rng: &SystemRandom) -> Result<(Vec<u8>, EcdsaKeyPair), String> {
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .map_err(|_| "no system randomness for a key".to_string())?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref(), rng)
        .map_err(|_| "ring refused its own key".to_string())?;
    Ok((document.as_ref().to_vec(), pair))
}

impl Ca {
    /// A new CA named `common_name`, valid from `now` (Unix seconds) for
    /// `CA_DAYS`.
    #[mvl::partial]
    pub fn generate(common_name: &str, now: i64) -> Result<Ca, String> {
        let rng = SystemRandom::new();
        let (pkcs8, pair) = new_key(&rng)?;
        let point = pair.public_key().as_ref().to_vec();
        let key_id = key_identifier(&point);
        let subject = name(common_name);
        let extensions = sequence(&[
            extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &sequence(&[der(BOOLEAN, &[0xff])]),
            ),
            // keyCertSign and cRLSign: bits 5 and 6, one unused bit.
            extension(OID_KEY_USAGE, true, &der(BIT_STRING, &[0x01, 0x06])),
            subject_key_id_extension(&key_id),
        ]);
        let to_be_signed = sequence(&[
            der(CONTEXT_0, &integer(&[2])),
            integer(&serial(&rng)?),
            signature_algorithm(),
            subject.clone(),
            sequence(&[
                time(now.saturating_sub(BACKDATE_SECONDS)),
                time(after_days(now, CA_DAYS)),
            ]),
            subject.clone(),
            public_key_info(&point),
            der(CONTEXT_3, &extensions),
        ]);
        let certificate = signed(&to_be_signed, &pair, &rng)?;
        Ok(Ca {
            pair,
            rng,
            pkcs8,
            certificate,
            subject,
            key_id,
        })
    }

    /// The CA's certificate, PEM. Public: every server and proxy gets it.
    #[mvl::total]
    pub fn certificate_pem(&self) -> String {
        pem("CERTIFICATE", &self.certificate)
    }

    /// The CA's private key, PEM (PKCS #8). It signs every certificate and
    /// CRL, and stays off the server.
    #[mvl::total]
    pub fn key_pem(&self) -> String {
        pem("PRIVATE KEY", &self.pkcs8)
    }

    /// A certificate for `point` (an uncompressed P-256 public key) named
    /// `common_name`, with `usage` and the `extra` extensions, valid from
    /// `now` for `days`, signed by this CA.
    #[mvl::partial]
    fn issue_leaf(
        &self,
        common_name: &str,
        point: &[u8],
        usage: (&[u8], &[u8]),
        extra: Vec<Vec<u8>>,
        (now, days): (i64, i64),
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        if common_name.len() > MAX_COMMON_NAME {
            return Err(format!(
                "{common_name} is longer than {MAX_COMMON_NAME} characters"
            ));
        }
        let (key_usage, extended_key_usage) = usage;
        let mut extensions = vec![
            extension(OID_BASIC_CONSTRAINTS, true, &sequence(&[])),
            extension(OID_KEY_USAGE, true, &der(BIT_STRING, key_usage)),
            extension(
                OID_EXT_KEY_USAGE,
                false,
                &sequence(&[oid(extended_key_usage)]),
            ),
        ];
        extensions.extend(extra);
        extensions.push(subject_key_id_extension(&key_identifier(point)));
        extensions.push(authority_key_id_extension(&self.key_id));
        let number = serial(&self.rng)?;
        let to_be_signed = sequence(&[
            der(CONTEXT_0, &integer(&[2])),
            integer(&number),
            signature_algorithm(),
            self.subject.clone(),
            sequence(&[
                time(now.saturating_sub(BACKDATE_SECONDS)),
                time(after_days(now, days)),
            ]),
            name(common_name),
            public_key_info(point),
            der(CONTEXT_3, &sequence(&extensions)),
        ]);
        Ok((signed(&to_be_signed, &self.pair, &self.rng)?, number))
    }

    /// A server certificate for `hosts` (IP addresses and DNS names; the
    /// first is also the common name), valid from `now` for `SERVER_DAYS`,
    /// with a key of its own.
    #[mvl::partial]
    pub fn issue_server(&self, hosts: &[String], now: i64) -> Result<Server, String> {
        let first = hosts
            .first()
            .ok_or_else(|| "a server certificate needs at least one name".to_string())?;
        let entries = hosts
            .iter()
            .map(|host| alt_name(host))
            .collect::<Result<Vec<_>, _>>()?;
        let (pkcs8, pair) = new_key(&self.rng)?;
        let (certificate, _) = self.issue_leaf(
            first,
            pair.public_key().as_ref(),
            // digitalSignature: bit 0, seven unused bits.
            (&[0x07, 0x80], OID_SERVER_AUTH),
            vec![extension(OID_SUBJECT_ALT_NAME, false, &sequence(&entries))],
            (now, SERVER_DAYS),
        )?;
        Ok(Server {
            certificate_pem: pem("CERTIFICATE", &certificate),
            key_pem: pem("PRIVATE KEY", &pkcs8),
        })
    }

    /// A client certificate named `common_name` for the public key `point`
    /// (65 bytes, uncompressed P-256), valid from `now` for `CLIENT_DAYS`.
    /// The key is the requester's: it never reaches the CA, only its public
    /// half does (docs/mtls.md). `init-tls` issues none; enrollment (#139)
    /// issues through [`Ca::issue_enrolled`].
    #[mvl::partial]
    pub fn issue_client(
        &self,
        common_name: &str,
        point: &[u8],
        now: i64,
    ) -> Result<String, String> {
        Ok(self
            .issue_enrolled(common_name, point, now, CLIENT_DAYS)?
            .certificate_pem)
    }

    /// A client certificate as [`Ca::issue_client`], valid for `days` (1 to
    /// `CLIENT_DAYS`), with the serial it was issued under, which the
    /// enrollment record and the CRL name it by.
    #[mvl::partial]
    pub fn issue_enrolled(
        &self,
        common_name: &str,
        point: &[u8],
        now: i64,
        days: i64,
    ) -> Result<Issued, String> {
        let valid = [point.len() == 65, point.first() == Some(&0x04)];
        if valid.contains(&false) {
            return Err("a client key is an uncompressed P-256 point".to_string());
        }
        if !(1..=CLIENT_DAYS).contains(&days) {
            return Err(format!(
                "a client certificate lasts 1 to {CLIENT_DAYS} days"
            ));
        }
        let (certificate, number) = self.issue_leaf(
            common_name,
            point,
            (&[0x07, 0x80], OID_CLIENT_AUTH),
            Vec::new(),
            (now, days),
        )?;
        Ok(Issued {
            fingerprint: fingerprint_of(&certificate),
            certificate_pem: pem("CERTIFICATE", &certificate),
            serial: to_hex(&number),
        })
    }

    /// An intermediate CA named `common_name`, signed by this one: it
    /// signs client certificates only on a server that must sign, so the
    /// root key can stay offline. It can't sign another CA (path length 0).
    /// Clients present it with their certificate; servers trust the root.
    #[mvl::partial]
    pub fn issue_intermediate(&self, common_name: &str, now: i64) -> Result<Ca, String> {
        let (pkcs8, pair) = new_key(&self.rng)?;
        let point = pair.public_key().as_ref().to_vec();
        let key_id = key_identifier(&point);
        let subject = name(common_name);
        let extensions = sequence(&[
            extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &sequence(&[der(BOOLEAN, &[0xff]), integer(&[0])]),
            ),
            extension(OID_KEY_USAGE, true, &der(BIT_STRING, &[0x01, 0x06])),
            subject_key_id_extension(&key_id),
            authority_key_id_extension(&self.key_id),
        ]);
        let to_be_signed = sequence(&[
            der(CONTEXT_0, &integer(&[2])),
            integer(&serial(&self.rng)?),
            signature_algorithm(),
            self.subject.clone(),
            sequence(&[
                time(now.saturating_sub(BACKDATE_SECONDS)),
                time(after_days(now, INTERMEDIATE_DAYS)),
            ]),
            subject.clone(),
            public_key_info(&point),
            der(CONTEXT_3, &extensions),
        ]);
        let certificate = signed(&to_be_signed, &self.pair, &self.rng)?;
        Ok(Ca {
            pair,
            rng: SystemRandom::new(),
            pkcs8,
            certificate,
            subject,
            key_id,
        })
    }

    /// A CA from its own certificate and key (PEM), as written by
    /// [`Ca::generate`] or [`Ca::issue_intermediate`]. Refuses a key that
    /// isn't the one in the certificate.
    #[mvl::partial]
    pub fn load(certificate_pem: &str, key_pem: &str) -> Result<Ca, String> {
        let unreadable = |what: &str| format!("the CA {what} can't be read");
        let certificate =
            pem_der(certificate_pem, "CERTIFICATE").ok_or_else(|| unreadable("certificate"))?;
        let pkcs8 = pem_der(key_pem, "PRIVATE KEY").ok_or_else(|| unreadable("key"))?;
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng)
            .map_err(|_| unreadable("key"))?;
        let (subject, key_info) =
            parse::subject_and_key(&certificate).ok_or_else(|| unreadable("certificate"))?;
        let point = pair.public_key().as_ref().to_vec();
        if key_info != public_key_info(&point) {
            return Err("the CA key is not the key of the CA certificate".to_string());
        }
        Ok(Ca {
            pair,
            rng,
            pkcs8,
            certificate,
            subject,
            key_id: key_identifier(&point),
        })
    }

    /// The SHA-256 of the CA's certificate (DER), lower-case hex: what an
    /// invitation carries so a client can check the server before it
    /// sends a secret.
    #[mvl::total]
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.certificate)
    }

    /// A CRL, PEM, that revokes nothing: what `client-crl` points to until
    /// something is revoked. Version 2, number 1, signed by the CA.
    #[mvl::partial]
    pub fn empty_crl_pem(&self, now: i64) -> Result<String, String> {
        self.crl_pem(now, 1, &[])
    }

    /// A CRL, PEM, numbered `number`, that revokes `revoked`, signed by the
    /// CA. A listener refreshes its CRL when the file changes (docs/mtls.md).
    #[mvl::partial]
    pub fn crl_pem(&self, now: i64, number: u64, revoked: &[Revoked]) -> Result<String, String> {
        let extensions = sequence(&[
            authority_key_id_extension(&self.key_id),
            extension(OID_CRL_NUMBER, false, &unsigned(&number.to_be_bytes())),
        ]);
        let mut parts = vec![
            integer(&[1]),
            signature_algorithm(),
            self.subject.clone(),
            time(now),
            time(after_days(now, CRL_DAYS)),
        ];
        if !revoked.is_empty() {
            let entries = revoked
                .iter()
                .map(|entry| {
                    let bytes = from_hex_bytes(&entry.serial)
                        .ok_or_else(|| format!("{} is not a serial number", entry.serial))?;
                    Ok(sequence(&[unsigned(&bytes), time(entry.at)]))
                })
                .collect::<Result<Vec<_>, String>>()?;
            parts.push(sequence(&entries));
        }
        parts.push(der(CONTEXT_0, &extensions));
        let crl = signed(&sequence(&parts), &self.pair, &self.rng)?;
        Ok(pem("X509 CRL", &crl))
    }
}

/// A fresh client key and a certificate request for it, both PEM: what a
/// proxy does before it enrolls. The key stays with the caller; the request
/// is all the server gets. The name is a label; the server picks the real one.
#[mvl::partial]
pub fn new_request(label: &str) -> Result<(String, String), String> {
    let rng = SystemRandom::new();
    let (pkcs8, pair) = new_key(&rng)?;
    let info = sequence(&[
        integer(&[0]),
        name(label),
        public_key_info(pair.public_key().as_ref()),
        der(CONTEXT_0, &[]),
    ]);
    let request = signed(&info, &pair, &rng)?;
    Ok((
        pem("PRIVATE KEY", &pkcs8),
        pem("CERTIFICATE REQUEST", &request),
    ))
}

/// The SHA-256 of a certificate given as PEM (of its DER), lower-case hex.
#[mvl::total]
pub fn certificate_fingerprint(certificate_pem: &str) -> Option<String> {
    pem_der(certificate_pem, "CERTIFICATE").map(|der| fingerprint_of(&der))
}

#[mvl::total]
fn fingerprint_of(der: &[u8]) -> String {
    to_hex(digest(&SHA256, der).as_ref())
}

/// A positive INTEGER from big-endian bytes: leading zeros dropped, one put
/// back when the top bit is set.
#[mvl::total]
fn unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut value: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    if value.first().is_none_or(|first| *first >= 0x80) {
        value.insert(0, 0);
    }
    integer(&value)
}

/// A client certificate, the serial it was issued under (hex) and the
/// SHA-256 of its DER (lower-case hex), which the logs name it by (#472).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub certificate_pem: String,
    pub serial: String,
    pub fingerprint: String,
}

/// A certificate the CRL names: its serial (hex) and when it was revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub serial: String,
    pub at: i64,
}
