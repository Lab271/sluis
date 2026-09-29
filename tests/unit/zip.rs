//! The zip reader (E2b-S3): a real archive, a zip64 directory, and hostile
//! archives.

use std::io::Cursor;

use sluis_core::zip::{Archive, ZipError};

const CRATES: &[u8] = include_bytes!("../fixtures/osv/crates.io/all.zip");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn open(bytes: &[u8]) -> Result<Archive<Cursor<Vec<u8>>>, ZipError> {
    Archive::open(Cursor::new(bytes.to_vec()))
}

#[test]
fn a_deflated_archive_lists_and_reads_its_entries() {
    let mut archive = ok(open(CRATES));
    let names: Vec<String> = archive.entries().iter().map(|e| e.name.clone()).collect();
    assert_eq!(
        names,
        [
            "MAL-2026-0001.json",
            "GHSA-page-0000-0001.json",
            "GHSA-page-0000-0002.json"
        ]
    );
    let first = archive.entries().first().cloned();
    let Some(first) = first else {
        unreachable!("three entries");
    };
    let bytes = ok(archive.read(&first));
    assert!(String::from_utf8_lossy(&bytes).contains("\"MAL-2026-0001\""));
}

/// A stored-only archive of `files`, whose end record defers to the zip64
/// records (as writers do past 65,535 entries or 4 GiB), built by hand.
fn zip64_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let crc = sluis_core::inflate::crc32;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = out.len() as u32;
        let size = data.len() as u32;
        let header = |extra: &[u8]| {
            let mut h = Vec::new();
            h.extend_from_slice(extra);
            h.extend_from_slice(&crc(data).to_le_bytes());
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&header(&[])[..]);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend_from_slice(&header(&[])[..]);
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let dir_offset = out.len() as u64;
    out.extend_from_slice(&central);
    let record_at = out.len() as u64;
    out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(files.len() as u64).to_le_bytes());
    out.extend_from_slice(&(files.len() as u64).to_le_bytes());
    out.extend_from_slice(&(central.len() as u64).to_le_bytes());
    out.extend_from_slice(&dir_offset.to_le_bytes());
    out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&record_at.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    out.extend_from_slice(&[0xFF; 8]);
    out.extend_from_slice(&[0, 0]);
    out
}

#[test]
fn a_zip64_directory_is_read() {
    let bytes = zip64_archive(&[("a.json", b"{\"id\":\"A\"}"), ("b.json", b"{}")]);
    let mut archive = ok(open(&bytes));
    assert_eq!(archive.entries().len(), 2);
    let second = archive.entries().get(1).cloned();
    let Some(second) = second else {
        unreachable!("two entries");
    };
    assert_eq!(ok(archive.read(&second)), b"{}");
}

#[test]
fn hostile_archives_are_errors_not_panics() {
    assert!(open(b"").is_err());
    assert!(open(b"PK\x05\x06").is_err());
    assert!(open(&[0u8; 100]).is_err());
    // Every truncation, and every single-byte corruption, of a real archive.
    for cut in 0..CRATES.len() {
        if let Ok(mut archive) = open(CRATES.get(..cut).unwrap_or(&[])) {
            for entry in archive.entries().to_vec() {
                archive.read(&entry).ok();
            }
        }
    }
    let mut flipped = CRATES.to_vec();
    for i in 0..flipped.len() {
        let original = flipped.get(i).copied().unwrap_or(0);
        if let Some(b) = flipped.get_mut(i) {
            *b = !original;
        }
        if let Ok(mut archive) = open(&flipped) {
            for entry in archive.entries().to_vec() {
                archive.read(&entry).ok();
            }
        }
        if let Some(b) = flipped.get_mut(i) {
            *b = original;
        }
    }
}

#[test]
fn a_corrupted_entry_fails_its_crc() {
    let archive = ok(open(CRATES));
    let first = archive.entries().first().cloned();
    let Some(first) = first else {
        unreachable!("entries");
    };
    let mut bytes = CRATES.to_vec();
    // The local header is 30 bytes plus the name; corrupt the data after it.
    let at = 30 + first.name.len() + 4;
    if let Some(b) = bytes.get_mut(at) {
        *b = !*b;
    }
    let mut tampered = ok(open(&bytes));
    let entry = tampered.entries().first().cloned();
    let Some(entry) = entry else {
        unreachable!("entries");
    };
    assert!(tampered.read(&entry).is_err());
}
