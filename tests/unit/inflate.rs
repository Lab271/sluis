//! DEFLATE and CRC-32 (E2b-S3): the three block types against zlib's own
//! output, and hostile streams.

use sluis_core::inflate::{InflateError, crc32, inflate};

const RAW: &[u8] = include_bytes!("../fixtures/inflate/text.raw");

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

#[test]
fn every_block_type_round_trips_zlibs_output() {
    for stream in [
        &include_bytes!("../fixtures/inflate/text.dynamic.deflate")[..],
        &include_bytes!("../fixtures/inflate/text.fixed.deflate")[..],
        &include_bytes!("../fixtures/inflate/text.stored.deflate")[..],
    ] {
        assert_eq!(ok(inflate(stream, RAW.len())), RAW);
    }
}

#[test]
fn output_is_capped() {
    let stream = include_bytes!("../fixtures/inflate/text.dynamic.deflate");
    assert_eq!(
        inflate(stream, RAW.len().saturating_sub(1)),
        Err(InflateError::TooLarge)
    );
    let stored = include_bytes!("../fixtures/inflate/text.stored.deflate");
    assert_eq!(inflate(stored, 10), Err(InflateError::TooLarge));
}

#[test]
fn hostile_streams_are_errors_not_panics() {
    let dynamic = include_bytes!("../fixtures/inflate/text.dynamic.deflate");
    // Every truncation of a valid stream, and every single-byte corruption.
    for cut in 0..dynamic.len().min(200) {
        inflate(dynamic.get(..cut).unwrap_or(&[]), RAW.len()).ok();
    }
    let mut flipped = dynamic.to_vec();
    for i in 0..flipped.len().min(200) {
        let original = flipped.get(i).copied().unwrap_or(0);
        if let Some(b) = flipped.get_mut(i) {
            *b = !original;
        }
        inflate(&flipped, RAW.len()).ok();
        if let Some(b) = flipped.get_mut(i) {
            *b = original;
        }
    }
    assert!(inflate(&[], 10).is_err());
    assert_eq!(
        inflate(&[0b111], 10),
        Err(InflateError::BadBlock),
        "block type 3"
    );
    // A stored block whose length doesn't match its complement.
    assert_eq!(
        inflate(&[0b001, 3, 0, 0, 0, b'a', b'b', b'c'], 10),
        Err(InflateError::BadBlock)
    );
    // Fixed block: a back-reference before any output.
    assert!(inflate(&[0x03, 0x02, 0x00], 10).is_err());
}

#[test]
fn crc32_matches_the_standard_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

const HELLO_GZ: &[u8] = include_bytes!("../fixtures/gzip/hello.gz");
const NAMED_GZ: &[u8] = include_bytes!("../fixtures/gzip/named.gz");
const BOMB_GZ: &[u8] = include_bytes!("../fixtures/gzip/bomb.gz");

#[test]
fn gunzip_reads_a_member_and_checks_its_trailer() {
    use sluis_core::inflate::gunzip;
    assert_eq!(
        gunzip(HELLO_GZ, 1 << 20),
        Ok(b"{\"name\":\"ms\"}\n".repeat(50))
    );
    // A member with a file name in its header.
    assert_eq!(gunzip(NAMED_GZ, 1 << 20), Ok(b"named member".to_vec()));
}

#[test]
fn gunzip_refuses_what_is_not_a_clean_member() {
    use sluis_core::inflate::{InflateError, gunzip};
    assert_eq!(gunzip(b"", 100), Err(InflateError::BadGzip));
    assert_eq!(gunzip(b"not gzip at all", 100), Err(InflateError::BadGzip));
    // A flipped byte in the trailer's CRC, and in the length.
    for from_end in [8, 4] {
        let mut broken = HELLO_GZ.to_vec();
        let at = broken.len() - from_end;
        if let Some(b) = broken.get_mut(at) {
            *b ^= 0xff;
        }
        assert_eq!(
            gunzip(&broken, 1 << 20),
            Err(InflateError::BadGzip),
            "trailer byte {from_end}"
        );
    }
    // Cut short, at every length.
    for len in 0..HELLO_GZ.len() {
        assert!(
            gunzip(HELLO_GZ.get(..len).unwrap_or_default(), 1 << 20).is_err(),
            "{len}"
        );
    }
}

#[test]
fn a_gzip_bomb_is_too_large_not_a_crash() {
    use sluis_core::inflate::{InflateError, gunzip};
    assert!(BOMB_GZ.len() < 20_000, "a few KB that expand to 8 MiB");
    assert_eq!(gunzip(BOMB_GZ, 1024 * 1024), Err(InflateError::TooLarge));
    assert_eq!(
        gunzip(BOMB_GZ, 16 * 1024 * 1024).map(|v| v.len()),
        Ok(8 * 1024 * 1024)
    );
}
