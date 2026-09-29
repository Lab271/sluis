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
