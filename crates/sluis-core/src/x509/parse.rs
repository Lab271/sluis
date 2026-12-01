//! Reading DER: what enrollment takes from a stranger (a certificate
//! signing request, #139) and what the CA reads back from its own files.
//!
//! The request parser is for hostile input, so it takes the little it needs
//! and refuses the rest: one key type (P-256), one signature algorithm
//! (ECDSA with SHA-256), definite minimal lengths, no bytes after the end,
//! and a signature that proves the sender holds the key. It never takes a
//! name, a lifetime or an extension from the request (ADR-0020): the server
//! decides those.

use super::{
    BIT_STRING, CONTEXT_0, INTEGER, MAX_PEM, OID_EC_PUBLIC_KEY, OID_ECDSA_SHA256, OID_PRIME256V1,
    SEQUENCE, oid,
};
use crate::hash::from_base64;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

/// The longest request accepted, in DER bytes. A real one is about 200.
pub const MAX_REQUEST: usize = 2048;

/// One DER element: its tag, its content, and what follows it. Refuses an
/// indefinite length, a length that isn't minimal, one over 65535 bytes and
/// content that runs past the input.
#[mvl::total]
fn read(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=2).contains(&count) {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let length = bytes
            .iter()
            .fold(0usize, |sum, byte| (sum << 8) | usize::from(*byte));
        // Minimal: the short form for under 128, one byte for under 256.
        let floor = if count == 1 { 0x80 } else { 0x100 };
        if length < floor {
            return None;
        }
        (length, rest)
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// The next element if it has `tag`: its content, and what follows.
#[mvl::total]
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, content, rest) = read(input)?;
    (found == tag).then_some((content, rest))
}

/// The whole first element of `input` (tag and length included), and what
/// follows it.
#[mvl::total]
fn element(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, _, rest) = read(input)?;
    input.split_at_checked(input.len().checked_sub(rest.len())?)
}

/// The PEM block `label` in `text`, as DER. Refuses text over `MAX_PEM`.
#[mvl::total]
pub fn pem_der(text: &str, label: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_PEM {
        return None;
    }
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)?.checked_add(begin.len())?;
    let body = text.get(start..)?;
    let body = body.get(..body.find(&end)?)?;
    let compact: String = body.split_whitespace().collect();
    from_base64(&compact)
}

/// The P-256 public key (65 bytes, uncompressed) inside a SubjectPublicKeyInfo.
#[mvl::total]
fn point_of(spki: &[u8]) -> Option<Vec<u8>> {
    let (inner, _) = expect(spki, SEQUENCE)?;
    let (algorithm, rest) = expect(inner, SEQUENCE)?;
    if algorithm != [oid(OID_EC_PUBLIC_KEY), oid(OID_PRIME256V1)].concat() {
        return None;
    }
    let (bits, trailing) = expect(rest, BIT_STRING)?;
    if !trailing.is_empty() {
        return None;
    }
    match bits.strip_prefix(&[0u8]) {
        Some(point @ [0x04, tail @ ..]) if tail.len() == 64 => Some(point.to_vec()),
        _ => None,
    }
}

/// The key in a CertificationRequestInfo: version 0, a subject (ignored),
/// the key, and attributes (ignored).
#[mvl::total]
fn request_key(info: &[u8]) -> Option<Vec<u8>> {
    let (version, rest) = expect(info, INTEGER)?;
    if version != [0] {
        return None;
    }
    let (_subject, rest) = expect(rest, SEQUENCE)?;
    let (key, after_key) = element(rest)?;
    let (_attributes, trailing) = expect(after_key, CONTEXT_0)?;
    if !trailing.is_empty() {
        return None;
    }
    point_of(key)
}

/// The public key of a certificate signing request (PEM), after checking its
/// signature with that key. Anything off, anywhere, is `Err`.
#[mvl::total]
pub fn parse_request(text: &str) -> Result<Vec<u8>, String> {
    let refused = || "not a certificate request this server accepts".to_string();
    let der = pem_der(text, "CERTIFICATE REQUEST")
        .filter(|der| der.len() <= MAX_REQUEST)
        .ok_or_else(refused)?;
    verified_key(&der).ok_or_else(refused)
}

/// The key of a request given as DER, if its signature checks out.
#[mvl::total]
fn verified_key(der: &[u8]) -> Option<Vec<u8>> {
    let (body, rest) = expect(der, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (info, after_info) = expect(body, SEQUENCE)?;
    let (signed_bytes, _) = element(body)?;
    let (algorithm, after_algorithm) = expect(after_info, SEQUENCE)?;
    if algorithm != oid(OID_ECDSA_SHA256) {
        return None;
    }
    let (bits, trailing) = expect(after_algorithm, BIT_STRING)?;
    if !trailing.is_empty() {
        return None;
    }
    let signature = bits.strip_prefix(&[0u8])?;
    let point = request_key(info)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
        .verify(signed_bytes, signature)
        .ok()?;
    Some(point)
}

/// A certificate's subject name and its SubjectPublicKeyInfo, each whole
/// (DER), for the CA to load itself from its files.
#[mvl::total]
pub fn subject_and_key(certificate: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (body, _) = expect(certificate, SEQUENCE)?;
    let (tbs, _) = expect(body, SEQUENCE)?;
    let (_version, rest) = expect(tbs, CONTEXT_0)?;
    let (_serial, rest) = expect(rest, INTEGER)?;
    let (_algorithm, rest) = expect(rest, SEQUENCE)?;
    let (_issuer, rest) = expect(rest, SEQUENCE)?;
    let (_validity, rest) = expect(rest, SEQUENCE)?;
    expect(rest, SEQUENCE)?;
    let (subject, after_subject) = element(rest)?;
    expect(after_subject, SEQUENCE)?;
    let (key, _) = element(after_subject)?;
    Some((subject.to_vec(), key.to_vec()))
}
