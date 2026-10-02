//! A checksum database for tests: a Merkle tree of records with signed tree
//! heads, tiles and lookups in the shape sum.golang.org serves them. The
//! tree is computed the plain recursive way (RFC 6962), not the way the code
//! under test reads tiles, so the two have to agree.

use ring::signature::{Ed25519KeyPair, KeyPair};
use sluis_core::hash::{Sha256, from_hex_bytes, to_base64};
use sluis_core::registry::go::h1;
use sluis_core::registry::go::sumdb::{Hash, Tile, leaf_hash, node_hash};

pub const NAME: &str = "sum.golang.org";

pub struct Log {
    pub records: Vec<Vec<u8>>,
    pair: Ed25519KeyPair,
}

/// The record text for a module version with these `h1:` digests.
pub fn record(module: &str, version: &str, zip: &Sha256, gomod: &Sha256) -> Vec<u8> {
    format!(
        "{module} {version} {}\n{module} {version}/go.mod {}\n",
        h1::display(zip),
        h1::display(gomod)
    )
    .into_bytes()
}

impl Log {
    pub fn new(records: Vec<Vec<u8>>) -> Log {
        Log::signed_with(records, 7)
    }

    /// A log signed with another key (seed), for a forged head.
    pub fn signed_with(records: Vec<Vec<u8>>, seed: u8) -> Log {
        let pair = match Ed25519KeyPair::from_seed_unchecked(&[seed; 32]) {
            Ok(pair) => pair,
            Err(e) => unreachable!("seed: {e:?}"),
        };
        Log { records, pair }
    }

    /// The key as the note format spells it: algorithm 1 and the public key.
    fn key_data(&self) -> Vec<u8> {
        let mut data = vec![1u8];
        data.extend_from_slice(self.pair.public_key().as_ref());
        data
    }

    /// The first four bytes of the hash a signature line starts with.
    fn key_hash(&self) -> Vec<u8> {
        let mut hashed = format!("{NAME}\n").into_bytes();
        hashed.extend_from_slice(&self.key_data());
        let digest = from_hex_bytes(Sha256::of(&hashed).hex()).unwrap_or_default();
        digest.into_iter().take(4).collect()
    }

    /// The verifier key: `<name>+<hash>+<base64 of 0x01 and the key>`.
    pub fn vkey(&self) -> String {
        let hash: String = self.key_hash().iter().map(|b| format!("{b:02x}")).collect();
        format!("{NAME}+{hash}+{}", to_base64(&self.key_data()))
    }

    /// The hash of records `lo..hi`, the plain recursive way.
    pub fn range(&self, lo: usize, hi: usize) -> Hash {
        let n = hi.saturating_sub(lo);
        if n <= 1 {
            return self.records.get(lo).map_or([0; 32], |r| leaf_hash(r));
        }
        // The largest power of two below n.
        let k = n
            .saturating_sub(1)
            .checked_ilog2()
            .map_or(1, |log| 2usize.saturating_pow(log));
        let mid = lo.saturating_add(k);
        node_hash(&self.range(lo, mid), &self.range(mid, hi))
    }

    pub fn root(&self, size: usize) -> Hash {
        self.range(0, size)
    }

    /// The bytes of `tile`: the origin serves any tile of a tree it holds.
    pub fn tile(&self, tile: &Tile) -> Vec<u8> {
        let per_hash = 2usize.saturating_pow(tile.level.saturating_mul(8));
        let first = usize::try_from(tile.index)
            .unwrap_or(usize::MAX)
            .saturating_mul(256);
        let end = first.saturating_add(usize::try_from(tile.width).unwrap_or(0));
        (first..end)
            .flat_map(|position| {
                let to = position.saturating_add(1).saturating_mul(per_hash);
                assert!(to <= self.records.len(), "tile beyond the log");
                self.range(position.saturating_mul(per_hash), to)
            })
            .collect()
    }

    /// The signed tree head of `size` records.
    pub fn head(&self, size: usize) -> String {
        let text = format!(
            "go.sum database tree\n{size}\n{}\n",
            to_base64(&self.root(size))
        );
        let signature = self.pair.sign(text.as_bytes());
        let mut payload = self.key_hash();
        payload.extend_from_slice(signature.as_ref());
        format!("{text}\n\u{2014} {NAME} {}\n", to_base64(&payload))
    }

    /// The lookup response for record `id`, with the head of `size` records.
    pub fn lookup(&self, id: usize, size: usize) -> Vec<u8> {
        let mut out = format!("{id}\n").into_bytes();
        out.extend_from_slice(self.records.get(id).map_or(&[][..], Vec::as_slice));
        out.push(b'\n');
        out.extend_from_slice(self.head(size).as_bytes());
        out
    }

    /// Answer tiles from this log: for a fetch closure.
    #[allow(
        dead_code,
        reason = "the integration tests share this file and do not call it"
    )]
    pub fn tiles(&self) -> impl FnMut(&Tile) -> Result<Vec<u8>, String> + '_ {
        move |tile| Ok(self.tile(tile))
    }
}
