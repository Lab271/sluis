//! Go's checksum database (E6-S2): `h1:` hashes, tile paths, and the proof
//! that a lookup's record is in the signed tree, against a test database.

use crate::sumdb_log::{Log, record};
use sluis_core::hash::Sha256;
use sluis_core::model::{GoDocument, GoSum, NativeHash};
use sluis_core::registry::go::sumdb::{
    Hash, Head, KEY, Key, Route, SumdbError, Tile, Verifier, leaf_hash, node_hash, origin_path,
    parse_path, verify_consistency, verify_inclusion,
};
use sluis_core::registry::go::{self, h1};

const ZIP: &[u8] = include_bytes!("../fixtures/registry/go/example.com-m@v1.0.0.zip");
const MOD: &[u8] = include_bytes!("../fixtures/registry/go/example.com-m@v1.0.0.mod");

/// What Python's hashlib computes for the fixture, by Go's algorithm
/// (`dirhash.Hash1`), not by this code.
const ZIP_H1: &str = "h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=";
const MOD_H1: &str = "h1:1PQX3PQCTSLmC0Te0lhrf6lEdhjhPdh+cAdXyv/CpD0=";

fn digest(text: &str) -> Sha256 {
    h1::parse(text).unwrap_or_else(|| unreachable!("{text}"))
}

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

#[test]
fn the_h1_of_a_zip_is_computed_over_its_contents_not_its_bytes() {
    assert_eq!(
        h1::of_zip(ZIP).map(|d| h1::display(&d)).as_deref(),
        Some(ZIP_H1)
    );
    assert_ne!(
        h1::display(&Sha256::of(ZIP)),
        ZIP_H1,
        "the SHA-256 of the zip bytes is another number"
    );
    assert_eq!(h1::display(&h1::of_mod(MOD)), MOD_H1);
    // go.sum's line for golang.org/x/text v0.3.0/go.mod, as Go wrote it.
    assert_eq!(
        h1::display(&h1::of_mod(b"module golang.org/x/text\n")),
        "h1:NqM8EUOU14njkJ3fqMW+pc6Ldnwhi/IjpwHt7yyuwOQ="
    );
}

#[test]
fn an_h1_is_one_spelling_of_thirty_two_bytes() {
    assert!(h1::parse(ZIP_H1).is_some());
    for bad in [
        "",
        "h1:",
        "h1:AAAA",
        "sha256:abc",
        "h1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag",
        "H1:CqRWpUltbk8bA0u7M+XpfUEq7qKY0sqUZ84/3nrp0Ag=",
    ] {
        assert_eq!(h1::parse(bad), None, "{bad}");
    }
}

#[test]
fn a_zip_that_does_not_read_has_no_h1() {
    assert_eq!(h1::of_zip(b""), None);
    assert_eq!(h1::of_zip(b"PK not a zip"), None);
    let mut truncated = ZIP.to_vec();
    truncated.truncate(ZIP.len() / 2);
    assert_eq!(h1::of_zip(&truncated), None);
}

#[test]
fn go_hashes_verify_the_document_they_are_for() {
    let zip = NativeHash::Go(GoSum {
        document: GoDocument::Zip,
        digest: digest(ZIP_H1),
    });
    let gomod = NativeHash::Go(GoSum {
        document: GoDocument::Mod,
        digest: digest(MOD_H1),
    });
    assert!(zip.verify(ZIP));
    assert!(gomod.verify(MOD));
    assert!(!zip.verify(MOD) && !gomod.verify(ZIP));
    let mut tampered = ZIP.to_vec();
    let last = tampered.len() / 2;
    if let Some(byte) = tampered.get_mut(last) {
        *byte ^= 1;
    }
    assert!(!zip.verify(&tampered));
    // How they are written, and read back.
    assert_eq!(zip.describe(), ZIP_H1);
    assert_eq!(gomod.describe(), format!("{MOD_H1} go.mod"));
    assert_eq!(NativeHash::from_description(&zip.describe()), Some(zip));
    assert_eq!(NativeHash::from_description(&gomod.describe()), Some(gomod));
}

#[test]
fn the_embedded_key_is_the_one_whose_hash_it_states() {
    assert!(Key::parse(KEY).is_some());
    // A key whose stated hash is wrong is not a key.
    assert!(Key::parse(&KEY.replace("033de0ae", "033de0af")).is_none());
    assert!(Key::parse("sum.golang.org+033de0ae+AAAA").is_none());
    assert!(Verifier::new(KEY).is_some());
}

#[test]
fn rfc_6962_hashes() {
    // SHA-256 of a single zero byte: the leaf of an empty record.
    let empty = leaf_hash(b"");
    let hex: String = empty.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    );
    assert_ne!(node_hash(&empty, &empty), empty);
}

#[test]
fn tiles_are_named_by_level_and_a_grouped_index() {
    let tile = |level, index, width| Tile {
        level,
        index,
        width,
    };
    assert_eq!(tile(0, 0, 256).path(), "tile/8/0/000");
    assert_eq!(tile(0, 5, 256).path(), "tile/8/0/005");
    assert_eq!(tile(0, 1234, 256).path(), "tile/8/0/x001/234");
    assert_eq!(tile(2, 1234567, 17).path(), "tile/8/2/x001/x234/567.p/17");
    for (path, want) in [
        ("/sumdb/sum.golang.org/tile/8/0/000", Some(tile(0, 0, 256))),
        (
            "/sumdb/sum.golang.org/tile/8/1/x001/234.p/9",
            Some(tile(1, 1234, 9)),
        ),
        ("/sumdb/sum.golang.org/tile/8/0/x000/001", None),
        ("/sumdb/sum.golang.org/tile/8/8/000", None),
        ("/sumdb/sum.golang.org/tile/8/0/000.p/0", None),
        ("/sumdb/sum.golang.org/tile/8/0/000.p/256", None),
        ("/sumdb/sum.golang.org/tile/8/0/00", None),
        ("/sumdb/sum.golang.org/tile/8/0/+01", None),
        ("/sumdb/sum.golang.org/tile/4/0/000", None),
        ("/sumdb/sum.golang.org/tile/8/0/000/", None),
        ("/sumdb/sum.golang.org/tile/8/data/000", None),
    ] {
        assert_eq!(parse_path(path), want.map(Route::Tile), "{path}");
    }
}

#[test]
fn the_database_paths_are_routes_and_the_name_is_checked() {
    assert_eq!(
        parse_path("/sumdb/sum.golang.org/supported"),
        Some(Route::Supported)
    );
    assert_eq!(
        parse_path("/sumdb/sum.golang.org/lookup/github.com/!azure/x@v1.2.3"),
        Some(Route::Lookup(
            "github.com/Azure/x".to_string(),
            "v1.2.3".to_string()
        ))
    );
    for other in [
        "/sumdb/sum.example.org/supported",
        "/sumdb/sum.golang.org/lookup/a.io/m",
        "/sumdb/sum.golang.org/lookup/a.io/../m@v1.0.0",
        "/sumdb/sum.golang.org/lookup/a.io/m@1.0.0",
        "/sumdb/sum.golang.org/latest",
        "/sumdb/sum.golang.org/supported/",
        "/sumdb/",
    ] {
        assert_eq!(parse_path(other), None, "{other}");
    }
    assert_eq!(
        origin_path(&Route::Lookup(
            "github.com/Azure/x".to_string(),
            "v1.2.3".to_string()
        )),
        "/lookup/github.com/!azure/x@v1.2.3"
    );
    // A module's own routes still work beside it.
    assert!(go::route("/sumdb/sum.golang.org/supported").is_some());
}

fn sample(count: usize) -> Log {
    Log::new(
        (0..count)
            .map(|i| {
                record(
                    &format!("example.com/m{i}"),
                    "v1.0.0",
                    &digest(ZIP_H1),
                    &digest(MOD_H1),
                )
            })
            .collect(),
    )
}

fn lookup_ok(log: &Log, id: usize, size: usize) {
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let module = format!("example.com/m{id}");
    let record = verifier.verify_lookup(&module, "v1.0.0", &log.lookup(id, size), log.tiles());
    let record = ok(record);
    assert_eq!(h1::display(&record.zip), ZIP_H1);
    assert_eq!(h1::display(&record.gomod), MOD_H1);
}

#[test]
fn every_record_of_small_trees_is_proven() {
    for size in 1..=40 {
        for id in 0..size {
            lookup_ok(&sample(size), id, size);
        }
    }
}

#[test]
fn records_in_trees_spanning_several_tiles_are_proven() {
    for size in [255usize, 256, 257, 300, 511, 512, 513, 700] {
        let log = sample(size);
        for id in [
            0,
            1,
            size / 2,
            255.min(size - 1),
            256.min(size - 1),
            size - 2,
            size - 1,
        ] {
            lookup_ok(&log, id, size);
        }
    }
}

#[test]
fn records_in_a_tree_of_two_tile_levels_are_proven() {
    let size = 65_536 + 300;
    let log = sample(size);
    for id in [0, 255, 256, 65_535, 65_536, size - 1] {
        lookup_ok(&log, id, size);
    }
}

#[test]
fn a_head_signed_by_another_key_is_refused() {
    let log = sample(10);
    let forged = Log::signed_with(log.records.clone(), 9);
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let result = verifier.verify_lookup(
        "example.com/m3",
        "v1.0.0",
        &forged.lookup(3, 10),
        log.tiles(),
    );
    assert_eq!(result.err(), Some(SumdbError::Signature));
}

#[test]
fn a_flipped_signature_byte_is_refused() {
    let log = sample(10);
    let mut body = log.lookup(3, 10);
    let at = body.len() - 4;
    if let Some(byte) = body.get_mut(at) {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
    }
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let result = verifier.verify_lookup("example.com/m3", "v1.0.0", &body, log.tiles());
    assert_eq!(result.err(), Some(SumdbError::Signature));
}

#[test]
fn a_record_that_is_not_in_the_signed_tree_is_refused() {
    let log = sample(10);
    // The head is genuine; the record in front of it is not the one logged.
    let genuine = String::from_utf8(log.lookup(3, 10)).unwrap_or_default();
    let forged = genuine.replace(ZIP_H1, "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let result = verifier.verify_lookup("example.com/m3", "v1.0.0", forged.as_bytes(), log.tiles());
    assert_eq!(result.err(), Some(SumdbError::NotIncluded));
}

#[test]
fn a_record_for_another_module_or_version_is_refused() {
    let log = sample(10);
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let body = log.lookup(3, 10);
    for (module, version) in [("example.com/m4", "v1.0.0"), ("example.com/m3", "v1.0.1")] {
        let result = verifier.verify_lookup(module, version, &body, log.tiles());
        assert!(
            matches!(result, Err(SumdbError::Malformed(_))),
            "{module} {version}: {result:?}"
        );
    }
}

#[test]
fn tiles_from_a_different_history_do_not_prove_the_record() {
    let log = sample(10);
    let other = Log::signed_with(
        (0..10)
            .map(|i| {
                record(
                    &format!("example.com/other{i}"),
                    "v1.0.0",
                    &digest(ZIP_H1),
                    &digest(MOD_H1),
                )
            })
            .collect(),
        7,
    );
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let result = verifier.verify_lookup(
        "example.com/m3",
        "v1.0.0",
        &log.lookup(3, 10),
        other.tiles(),
    );
    assert_eq!(result.err(), Some(SumdbError::NotIncluded));
}

#[test]
fn a_tile_that_cannot_be_read_is_an_error() {
    let log = sample(10);
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let short = |_: &Tile| Ok(vec![0u8; 31]);
    let result = verifier.verify_lookup("example.com/m3", "v1.0.0", &log.lookup(3, 10), short);
    assert!(matches!(result, Err(SumdbError::Tile(_))), "{result:?}");
    let missing = |_: &Tile| Err("status 404".to_string());
    let result = verifier.verify_lookup("example.com/m3", "v1.0.0", &log.lookup(3, 10), missing);
    assert!(matches!(result, Err(SumdbError::Tile(_))), "{result:?}");
}

#[test]
fn hostile_lookup_bodies_are_errors_not_panics() {
    let log = sample(10);
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    let genuine = log.lookup(3, 10);
    let mut bodies: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\n".to_vec(),
        b"x\n\n\n".to_vec(),
        b"3\n\n\n\n".to_vec(),
        b"99999999999999999999999\nrecord\n\nhead\n\nsig\n".to_vec(),
    ];
    // Every prefix of a genuine one, but for the one without the last newline,
    // which is the same lookup.
    for end in 0..genuine.len() - 1 {
        bodies.push(genuine.get(..end).unwrap_or_default().to_vec());
    }
    for body in bodies {
        let result = verifier.verify_lookup("example.com/m3", "v1.0.0", &body, log.tiles());
        assert!(result.is_err(), "{:?}", String::from_utf8_lossy(&body));
    }
}

#[test]
fn a_rewritten_log_is_caught_whatever_the_size_of_its_new_head() {
    let log = sample(10);
    let verifier = ok(Verifier::new(&log.vkey()).ok_or("key"));
    // Accepted: the head of 10 records.
    ok(verifier.verify_lookup("example.com/m3", "v1.0.0", &log.lookup(3, 10), log.tiles()));
    // The same key later signs a log whose first records differ.
    let rewritten = Log::new(
        (0..20)
            .map(|i| {
                record(
                    &format!("example.com/m{i}"),
                    "v1.0.0",
                    &digest(MOD_H1),
                    &digest(ZIP_H1),
                )
            })
            .collect(),
    );
    for size in [20usize, 10, 7] {
        let result = verifier.verify_lookup(
            "example.com/m3",
            "v1.0.0",
            &rewritten.lookup(3, size),
            rewritten.tiles(),
        );
        assert_eq!(
            result.err(),
            Some(SumdbError::Inconsistent),
            "head of {size}"
        );
    }
    // The genuine log, grown and shortened again, is fine.
    let grown = Log::new(
        log.records
            .iter()
            .cloned()
            .chain((10..25).map(|i| {
                record(
                    &format!("example.com/m{i}"),
                    "v1.0.0",
                    &digest(ZIP_H1),
                    &digest(MOD_H1),
                )
            }))
            .collect(),
    );
    for size in [25usize, 10, 17, 25, 12] {
        ok(verifier.verify_lookup(
            "example.com/m3",
            "v1.0.0",
            &grown.lookup(3, size),
            grown.tiles(),
        ));
    }
}

fn head(log: &Log, size: usize) -> Head {
    Head {
        size: size as u64,
        root: log.root(size),
    }
}

#[test]
fn consistency_proofs_hold_between_prefixes_and_not_between_forks() {
    let log = sample(40);
    let fork = Log::new(
        (0..40)
            .map(|i| format!("fork {i}\n").into_bytes())
            .collect(),
    );
    for (m, n) in [
        (1usize, 2usize),
        (1, 40),
        (3, 5),
        (8, 16),
        (13, 40),
        (16, 17),
        (39, 40),
        (40, 40),
    ] {
        let mut tiles = sluis_core::registry::go::sumdb::Tiles::new(n as u64, log.tiles());
        let proof = ok(tiles.consistency(m as u64));
        assert!(
            verify_consistency(&head(&log, m), &head(&log, n), &proof),
            "{m} -> {n}"
        );
        assert!(
            !verify_consistency(&head(&fork, m), &head(&log, n), &proof),
            "fork {m} -> {n}"
        );
        if m < n {
            let mut wrong = proof.clone();
            if let Some(byte) = wrong.first_mut().and_then(|h| h.first_mut()) {
                *byte ^= 1;
            }
            assert!(
                !verify_consistency(&head(&log, m), &head(&log, n), &wrong),
                "{m} -> {n}"
            );
        }
    }
}

#[test]
fn inclusion_proofs_fail_for_the_wrong_leaf_index_or_size() {
    let log = sample(13);
    let mut tiles = sluis_core::registry::go::sumdb::Tiles::new(13, log.tiles());
    let proof = ok(tiles.inclusion(5));
    let leaf = leaf_hash(log.records.get(5).map_or(&[][..], Vec::as_slice));
    let root: Hash = log.root(13);
    assert!(verify_inclusion(leaf, 5, 13, &proof, &root));
    assert!(!verify_inclusion(leaf, 4, 13, &proof, &root));
    assert!(!verify_inclusion(leaf, 13, 13, &proof, &root));
    assert!(!verify_inclusion(leaf_hash(b"other"), 5, 13, &proof, &root));
}
