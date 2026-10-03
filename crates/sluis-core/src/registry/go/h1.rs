//! Go's `h1:` hash, the one `go.sum` records (ADR-0015). It is computed over
//! the *contents* of a module, not over the bytes of its zip: SHA-256 of the
//! sorted lines `<hex sha256 of a file>  <name>`, one per file, in base64
//! behind `h1:`. A module's `go.mod` is hashed the same way as a set of one
//! file named `go.mod`.

use crate::hash::{Sha256, from_base64, from_hex_bytes, to_base64};
use crate::zip::Archive;
use std::io::Cursor;

/// The most a module zip may unpack to: Go's own limit.
const MAX_UNPACKED: u64 = 500 * 1024 * 1024;

/// The digest over `files` (name and content hash), or none if a name has a
/// newline, which the line format can't carry, or a name occurs twice.
#[mvl::partial]
fn of_files(mut files: Vec<(String, Sha256)>) -> Option<Sha256> {
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut lines = String::new();
    let mut previous: Option<&str> = None;
    for (name, digest) in &files {
        if [name.contains('\n'), previous == Some(name.as_str())].contains(&true) {
            return None;
        }
        previous = Some(name);
        lines.push_str(&format!("{}  {name}\n", digest.hex()));
    }
    Some(Sha256::of(lines.as_bytes()))
}

/// The `h1:` digest of a module zip's contents. None if the archive doesn't
/// read (or unpacks to more than Go allows).
#[mvl::partial]
pub fn of_zip(bytes: &[u8]) -> Option<Sha256> {
    let mut archive = Archive::open(Cursor::new(bytes)).ok()?;
    let entries = archive.entries().to_vec();
    let mut files = Vec::new();
    let mut unpacked: u64 = 0;
    for entry in &entries {
        let content = archive.read(entry).ok()?;
        unpacked = unpacked.saturating_add(content.len() as u64);
        if unpacked > MAX_UNPACKED {
            return None;
        }
        files.push((entry.name.clone(), Sha256::of(&content)));
    }
    of_files(files)
}

/// The `h1:` digest of a `go.mod` file.
#[mvl::total]
pub fn of_mod(bytes: &[u8]) -> Sha256 {
    // One file with a plain name: cannot be refused.
    let line = format!("{}  go.mod\n", Sha256::of(bytes).hex());
    Sha256::of(line.as_bytes())
}

/// The digest as `go.sum` writes it: `h1:<base64>`.
#[mvl::total]
pub fn display(digest: &Sha256) -> String {
    let bytes = from_hex_bytes(digest.hex()).unwrap_or_default();
    format!("h1:{}", to_base64(&bytes))
}

/// The digest `h1:<base64>` spells, if it is one.
#[mvl::total]
pub fn parse(text: &str) -> Option<Sha256> {
    let bytes = from_base64(text.strip_prefix("h1:")?)?;
    let digest = Sha256::from_hex(&crate::hash::to_hex(&bytes)).ok()?;
    // 32 bytes, and the one spelling `display` writes.
    (display(&digest) == text).then_some(digest)
}
