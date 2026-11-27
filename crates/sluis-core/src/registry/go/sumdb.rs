//! Go's checksum database, `sum.golang.org` (ADR-0015, decision 3), as a
//! transparency log: what sluis proxies at `/sumdb/…`, and how it checks a
//! lookup before it trusts it.
//!
//! A lookup answers with a record (`<module> <version> h1:…`, and the
//! `/go.mod` line) and a signed tree head. The signature covers the head
//! only, so on its own it authenticates nothing about the record. This
//! module does what Go's own client does: it checks the head's signature
//! with the database's key, proves the record is *in* the signed tree
//! (RFC 6962 hashing; the proof's hashes are read from height-8 tiles), and
//! checks the head is consistent with the latest one it accepted, so a
//! database that rewrites its history is caught.

use crate::hash::{Sha256, from_base64, from_hex_bytes};
use crate::registry::go::{escape, h1, unescape, valid_module, valid_version};
use ring::digest::{Context, SHA256};
use ring::signature::{ED25519, UnparsedPublicKey};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The database's name, as it appears in a `/sumdb/<name>/` path.
pub const NAME: &str = "sum.golang.org";

/// The default origin.
pub const HOST: &str = "sum.golang.org";

/// The database's public key, the one Go embeds.
pub const KEY: &str = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8";

/// The first line of a signed tree head.
const TREE_HEADER: &str = "go.sum database tree\n";

/// A tile is this many levels of the tree high, so holds up to 256 hashes.
const TILE_ROWS: u32 = 8;
const TILE_WIDTH: u32 = 256;

/// A node of the tree.
pub type Hash = [u8; 32];

/// What goes wrong in checking a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SumdbError {
    /// The response isn't a lookup, or isn't the record asked for.
    Malformed(&'static str),
    /// The tree head isn't signed with the database's key.
    Signature,
    /// The record isn't in the tree the head describes.
    NotIncluded,
    /// The head contradicts one accepted before: the log was rewritten.
    Inconsistent,
    /// A tile couldn't be read.
    Tile(String),
}

impl SumdbError {
    /// A sentence for a refusal.
    #[mvl::total]
    pub fn describe(&self) -> String {
        match self {
            SumdbError::Malformed(what) => {
                format!("the checksum database's answer is malformed: {what}")
            }
            SumdbError::Signature => {
                "the checksum database's tree head isn't signed with its key".to_string()
            }
            SumdbError::NotIncluded => {
                "the record isn't in the checksum database's signed tree".to_string()
            }
            SumdbError::Inconsistent => {
                "the checksum database's tree head contradicts one seen before".to_string()
            }
            SumdbError::Tile(why) => format!("the checksum database's tile can't be read: {why}"),
        }
    }
}

/// A tile of the tree: `width` hashes (256 for a full one) of one row of
/// height-8 subtrees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    pub level: u32,
    pub index: u64,
    pub width: u32,
}

impl Tile {
    /// The tile's path below the database: `tile/8/<level>/<index>`, and
    /// `.p/<width>` for a partial tile. The index is written in groups of
    /// three digits, all but the last behind an `x`.
    #[mvl::partial]
    pub fn path(&self) -> String {
        let mut n = self.index;
        let mut index = format!("{:03}", n % 1000);
        while n >= 1000 {
            n /= 1000;
            index = format!("x{:03}/{index}", n % 1000);
        }
        let partial = if self.width < TILE_WIDTH {
            format!(".p/{}", self.width)
        } else {
            String::new()
        };
        format!("tile/{TILE_ROWS}/{}/{index}{partial}", self.level)
    }
}

/// What a `/sumdb/sum.golang.org/…` path asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `supported`: that this proxy serves the database.
    Supported,
    /// `lookup/<module>@<version>`: the record and a signed tree head.
    Lookup(String, String),
    /// `tile/8/…`: hashes of the tree.
    Tile(Tile),
}

/// The tile a path below `tile/8/` names, if it is written the one way a
/// tile is: `<level>/<index groups>[.p/<width>]`.
#[mvl::partial]
fn parse_tile(path: &str) -> Option<Tile> {
    let (level, rest) = path.split_once('/')?;
    let level: u32 = level.parse().ok().filter(|l| *l < 8)?;
    let (groups, width) = match rest.split_once(".p/") {
        Some((groups, width)) => (
            groups,
            width.parse::<u32>().ok().filter(|w| (1..256).contains(w))?,
        ),
        None => (rest, TILE_WIDTH),
    };
    let mut index: u64 = 0;
    for group in groups.split('/') {
        let digits = group.strip_prefix('x').unwrap_or(group);
        index = index
            .checked_mul(1000)?
            .checked_add(digits.parse::<u64>().ok()?)?;
    }
    let tile = Tile {
        level,
        index,
        width,
    };
    // Only the one spelling: `x001/000` is not `001`.
    (tile.path() == format!("tile/{TILE_ROWS}/{path}")).then_some(tile)
}

/// What a path (after `/go`) asks of the checksum database, if it is one.
#[mvl::partial]
pub fn parse_path(rest: &str) -> Option<Route> {
    let tail = rest
        .strip_prefix("/sumdb/")?
        .strip_prefix(NAME)?
        .strip_prefix('/')?;
    if tail == "supported" {
        return Some(Route::Supported);
    }
    if let Some(module_version) = tail.strip_prefix("lookup/") {
        let (module, version) = module_version.rsplit_once('@')?;
        let module = unescape(module).filter(|m| valid_module(m))?;
        let version = unescape(version).filter(|v| valid_version(v))?;
        return Some(Route::Lookup(module, version));
    }
    let tile = tail.strip_prefix(&format!("tile/{TILE_ROWS}/"))?;
    parse_tile(tile).map(Route::Tile)
}

/// The path at the database itself for a route.
#[mvl::partial]
pub fn origin_path(route: &Route) -> String {
    match route {
        Route::Supported => "/supported".to_string(),
        Route::Lookup(module, version) => {
            format!("/lookup/{}@{}", escape(module), escape(version))
        }
        Route::Tile(tile) => format!("/{}", tile.path()),
    }
}

/// The path (after `/go`) a tile is asked for at: what a layer keys it by.
#[mvl::partial]
pub fn tile_request_path(tile: &Tile) -> String {
    format!("/sumdb/{NAME}/{}", tile.path())
}

/// The two hashes a record holds for a module version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The `h1:` of the module's zip contents.
    pub zip: Sha256,
    /// The `h1:` of its `go.mod`.
    pub gomod: Sha256,
}

/// The record in `text` (`<module> <version> h1:…` and the `/go.mod` line),
/// if it is for exactly this module and version.
#[mvl::partial]
fn parse_record(text: &str, module: &str, version: &str) -> Option<Record> {
    let mut zip = None;
    let mut gomod = None;
    let mut lines = 0usize;
    for line in text.strip_suffix('\n')?.split('\n') {
        lines = lines.saturating_add(1);
        let mut fields = line.split(' ');
        let (m, v, hash, none) = (
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next(),
        );
        if [m != module, none.is_some()].contains(&true) {
            return None;
        }
        let digest = h1::parse(hash)?;
        if v == version {
            zip = Some(digest);
        } else if v.strip_suffix("/go.mod") == Some(version) {
            gomod = Some(digest);
        } else {
            return None;
        }
    }
    (lines == 2).then_some(())?;
    Some(Record {
        zip: zip?,
        gomod: gomod?,
    })
}

/// A lookup response taken apart.
struct Lookup {
    id: u64,
    text: Vec<u8>,
    head_text: Vec<u8>,
    signatures: Vec<u8>,
}

/// The position of the first blank line (`\n\n`) in `bytes`.
#[mvl::total]
fn blank_line(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|pair| pair == b"\n\n")
}

/// `<id>\n<record lines>\n<signed head>`: the record text, the head's text
/// and the signature lines after it.
#[mvl::partial]
fn split_lookup(body: &[u8]) -> Option<Lookup> {
    let newline = body.iter().position(|b| *b == b'\n')?;
    let id_text = std::str::from_utf8(body.get(..newline)?).ok()?;
    if [
        id_text.is_empty(),
        !id_text.bytes().all(|b| b.is_ascii_digit()),
    ]
    .contains(&true)
    {
        return None;
    }
    let data = body.get(newline.checked_add(1)?..)?;
    let blank = blank_line(data)?;
    let text = data.get(..=blank)?;
    let note = data.get(blank.checked_add(2)?..)?;
    let split = blank_line(note)?;
    Some(Lookup {
        id: id_text.parse().ok()?,
        text: text.to_vec(),
        head_text: note.get(..=split)?.to_vec(),
        signatures: note.get(split.checked_add(2)?..)?.to_vec(),
    })
}

/// The record a lookup response holds for `module` at `version`, without
/// checking anything: for a layer above the one that verified it.
#[mvl::partial]
pub fn parse_lookup(body: &[u8], module: &str, version: &str) -> Option<Record> {
    let lookup = split_lookup(body)?;
    parse_record(std::str::from_utf8(&lookup.text).ok()?, module, version)
}

/// A verifier key, parsed: `<name>+<hash>+<base64 of 0x01 and the key>`.
#[derive(Debug, Clone)]
pub struct Key {
    name: String,
    hash: [u8; 4],
    public: Vec<u8>,
}

impl Key {
    /// Read a key in Go's verifier-key syntax, checking its hash.
    #[mvl::partial]
    pub fn parse(text: &str) -> Option<Key> {
        let mut parts = text.splitn(3, '+');
        let (name, hash, data) = (parts.next()?, parts.next()?, parts.next()?);
        let data = from_base64(data)?;
        // Algorithm 1 is Ed25519.
        let public = match data.split_first() {
            Some((1, public)) if public.len() == 32 => public.to_vec(),
            _ => return None,
        };
        let hash: [u8; 4] = from_hex_bytes(hash)?.try_into().ok()?;
        let key = Key {
            name: name.to_string(),
            hash,
            public,
        };
        (key.derived_hash() == hash).then_some(key)
    }

    /// The first four bytes of SHA-256 over the name, a newline, and the
    /// algorithm byte and key.
    #[mvl::partial]
    fn derived_hash(&self) -> [u8; 4] {
        let mut data = format!("{}\n", self.name).into_bytes();
        data.push(1);
        data.extend_from_slice(&self.public);
        let digest = ring::digest::digest(&SHA256, &data);
        let mut out = [0u8; 4];
        for (slot, byte) in out.iter_mut().zip(digest.as_ref()) {
            *slot = *byte;
        }
        out
    }

    /// Whether one of `signatures` (`— <name> <base64>` lines) is this key's
    /// over `text`.
    #[mvl::partial]
    fn signed(&self, text: &[u8], signatures: &[u8]) -> bool {
        let Ok(signatures) = std::str::from_utf8(signatures) else {
            return false;
        };
        signatures.split('\n').any(|line| {
            let Some((name, encoded)) = line
                .strip_prefix("\u{2014} ")
                .and_then(|rest| rest.split_once(' '))
            else {
                return false;
            };
            let Some(decoded) = from_base64(encoded) else {
                return false;
            };
            match (name == self.name, decoded.split_at_checked(4)) {
                (true, Some((hash, signature))) if hash == self.hash => {
                    UnparsedPublicKey::new(&ED25519, &self.public)
                        .verify(text, signature)
                        .is_ok()
                }
                _ => false,
            }
        })
    }
}

/// A tree head: how many records the tree has, and its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub size: u64,
    pub root: Hash,
}

impl Head {
    /// The head a signed text spells: `go.sum database tree\n<size>\n<root>\n`.
    #[mvl::partial]
    fn parse(text: &[u8]) -> Option<Head> {
        let text = std::str::from_utf8(text).ok()?;
        let mut lines = text
            .strip_prefix(TREE_HEADER)?
            .strip_suffix('\n')?
            .split('\n');
        let size: u64 = lines.next()?.parse().ok()?;
        let root: Hash = from_base64(lines.next()?)?.try_into().ok()?;
        let head = Head { size, root };
        (lines.next().is_none() && size > 0).then_some(head)
    }
}

// ---- the tree ----

/// SHA-256 over `0x00` and a record: a leaf.
#[mvl::partial]
pub fn leaf_hash(record: &[u8]) -> Hash {
    let mut context = Context::new(&SHA256);
    context.update(&[0]);
    context.update(record);
    to_hash(context.finish().as_ref())
}

/// SHA-256 over `0x01` and two children: an interior node.
#[mvl::partial]
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut context = Context::new(&SHA256);
    context.update(&[1]);
    context.update(left);
    context.update(right);
    to_hash(context.finish().as_ref())
}

#[mvl::total]
fn to_hash(bytes: &[u8]) -> Hash {
    let mut out = [0u8; 32];
    for (slot, byte) in out.iter_mut().zip(bytes) {
        *slot = *byte;
    }
    out
}

/// The root of a power-of-two number of nodes.
#[mvl::partial]
fn fold(nodes: &[Hash]) -> Option<Hash> {
    match nodes {
        [only] => Some(*only),
        _ => {
            let (left, right) = nodes.split_at_checked(nodes.len() / 2)?;
            Some(node_hash(&fold(left)?, &fold(right)?))
        }
    }
}

/// The largest power of two below `n` (at least 2).
#[mvl::total]
fn power_below(n: u64) -> u64 {
    match n.saturating_sub(1).checked_ilog2() {
        Some(log) => 2u64.saturating_pow(log),
        None => 0,
    }
}

/// The hashes of a tree of `size` records, read from tiles fetched with
/// `fetch` (each once).
pub struct Tiles<F> {
    size: u64,
    fetch: F,
    cache: HashMap<(u32, u64, u32), Vec<Hash>>,
}

impl<F: FnMut(&Tile) -> Result<Vec<u8>, String>> Tiles<F> {
    /// Tiles of a tree with `size` records.
    #[mvl::partial]
    pub fn new(size: u64, fetch: F) -> Tiles<F> {
        Tiles {
            size,
            fetch,
            cache: HashMap::new(),
        }
    }

    /// The tile `tile`: its hashes, checked to be as many as it says.
    #[mvl::partial]
    fn tile(&mut self, tile: Tile) -> Result<&Vec<Hash>, SumdbError> {
        let key = (tile.level, tile.index, tile.width);
        if !self.cache.contains_key(&key) {
            let bytes = (self.fetch)(&tile).map_err(SumdbError::Tile)?;
            let want = usize::try_from(tile.width)
                .ok()
                .and_then(|w| w.checked_mul(32));
            if want != Some(bytes.len()) {
                return Err(SumdbError::Tile(format!(
                    "{} has {} bytes",
                    tile.path(),
                    bytes.len()
                )));
            }
            let hashes = bytes
                .as_chunks::<32>()
                .0
                .iter()
                .map(|c| to_hash(c))
                .collect();
            self.cache.insert(key, hashes);
        }
        self.cache
            .get(&key)
            .ok_or(SumdbError::Tile("tile not kept".to_string()))
    }

    /// The hash of the complete subtree at `level` (0 is a record) and
    /// `index`.
    #[mvl::partial]
    fn node(&mut self, level: u32, index: u64) -> Result<Hash, SumdbError> {
        let incomplete = || SumdbError::Tile("the tree has no such node".to_string());
        let tile_level = level / TILE_ROWS;
        let span = 2u64.saturating_pow(level % TILE_ROWS);
        let first = index.checked_mul(span).ok_or_else(incomplete)?;
        let end = first.checked_add(span).ok_or_else(incomplete)?;
        // How many nodes the tree has on the row the tile starts from.
        let row = self
            .size
            .checked_shr(tile_level.saturating_mul(TILE_ROWS))
            .unwrap_or(0);
        if end > row {
            return Err(incomplete());
        }
        let tile_index = first / 256;
        let start = first % 256;
        let width = row
            .saturating_sub(tile_index.saturating_mul(u64::from(TILE_WIDTH)))
            .min(u64::from(TILE_WIDTH));
        let hashes = self.tile(Tile {
            level: tile_level,
            index: tile_index,
            width: u32::try_from(width).map_err(|_| incomplete())?,
        })?;
        let start = usize::try_from(start).map_err(|_| incomplete())?;
        let end = start
            .checked_add(usize::try_from(span).map_err(|_| incomplete())?)
            .ok_or_else(incomplete)?;
        fold(hashes.get(start..end).ok_or_else(incomplete)?).ok_or_else(incomplete)
    }

    /// The hash of the records `lo..hi` (a power of two of them, aligned, or
    /// the tree they make up).
    #[mvl::partial]
    fn range(&mut self, lo: u64, hi: u64) -> Result<Hash, SumdbError> {
        let n = hi.saturating_sub(lo);
        if n.is_power_of_two() {
            return self.node(n.trailing_zeros(), lo.checked_div(n).unwrap_or(0));
        }
        let k = power_below(n);
        let left = self.range(lo, lo.saturating_add(k))?;
        let right = self.range(lo.saturating_add(k), hi)?;
        Ok(node_hash(&left, &right))
    }

    /// The root of the whole tree.
    #[mvl::partial]
    pub fn root(&mut self) -> Result<Hash, SumdbError> {
        self.range(0, self.size)
    }

    /// The audit path of record `m` in `lo..hi`, bottom-up (RFC 6962).
    #[mvl::partial]
    fn path(&mut self, m: u64, lo: u64, hi: u64) -> Result<Vec<Hash>, SumdbError> {
        let n = hi.saturating_sub(lo);
        if n <= 1 {
            return Ok(Vec::new());
        }
        let k = power_below(n);
        let mid = lo.saturating_add(k);
        let (mut path, sibling) = if m < mid {
            (self.path(m, lo, mid)?, self.range(mid, hi)?)
        } else {
            (self.path(m, mid, hi)?, self.range(lo, mid)?)
        };
        path.push(sibling);
        Ok(path)
    }

    /// The proof that record `m` is in the tree.
    #[mvl::partial]
    pub fn inclusion(&mut self, m: u64) -> Result<Vec<Hash>, SumdbError> {
        self.path(m, 0, self.size)
    }

    /// The consistency proof (RFC 6962) from the tree of the first `m`
    /// records to this one, over `lo..hi`.
    #[mvl::partial]
    fn subproof(&mut self, m: u64, lo: u64, hi: u64, whole: bool) -> Result<Vec<Hash>, SumdbError> {
        let n = hi.saturating_sub(lo);
        if m == n {
            return Ok(if whole {
                Vec::new()
            } else {
                vec![self.range(lo, hi)?]
            });
        }
        let k = power_below(n);
        let mid = lo.saturating_add(k);
        let (mut proof, sibling) = if m <= k {
            (self.subproof(m, lo, mid, whole)?, self.range(mid, hi)?)
        } else {
            (
                self.subproof(m.saturating_sub(k), mid, hi, false)?,
                self.range(lo, mid)?,
            )
        };
        proof.push(sibling);
        Ok(proof)
    }

    /// The proof that this tree extends the one of its first `m` records.
    #[mvl::partial]
    pub fn consistency(&mut self, m: u64) -> Result<Vec<Hash>, SumdbError> {
        self.subproof(m, 0, self.size, true)
    }
}

/// Whether `proof` shows the record with hash `leaf` at `index` is in the
/// tree of `size` records with root `root` (RFC 9162, 2.1.3.2).
#[mvl::partial]
pub fn verify_inclusion(leaf: Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnode, mut snode) = (index, size.saturating_sub(1));
    let mut hash = leaf;
    for sibling in proof {
        if snode == 0 {
            return false;
        }
        if [fnode & 1 == 1, fnode == snode].contains(&true) {
            hash = node_hash(sibling, &hash);
            if fnode & 1 == 0 {
                while ![fnode & 1 == 0, fnode != 0].contains(&false) {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && hash == *root
}

/// Whether `proof` shows the tree of `second` extends the tree of `first`
/// (RFC 9162, 2.1.4.2).
#[mvl::partial]
pub fn verify_consistency(first: &Head, second: &Head, proof: &[Hash]) -> bool {
    if first.size == second.size {
        return proof.is_empty() && first.root == second.root;
    }
    if [first.size == 0, first.size > second.size].contains(&true) {
        return false;
    }
    let mut nodes: Vec<Hash> = Vec::new();
    if first.size.is_power_of_two() {
        nodes.push(first.root);
    }
    nodes.extend_from_slice(proof);
    let Some((start, rest)) = nodes.split_first() else {
        return false;
    };
    let (mut fnode, mut snode) = (first.size.saturating_sub(1), second.size.saturating_sub(1));
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let (mut old, mut new) = (*start, *start);
    for sibling in rest {
        if snode == 0 {
            return false;
        }
        if [fnode & 1 == 1, fnode == snode].contains(&true) {
            old = node_hash(sibling, &old);
            new = node_hash(sibling, &new);
            if fnode & 1 == 0 {
                while ![fnode & 1 == 0, fnode != 0].contains(&false) {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            new = node_hash(&new, sibling);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    old == first.root && new == second.root && snode == 0
}

// ---- the check ----

/// Checks lookups against the database's key and the log's history. Cheap to
/// clone: clones share the latest head they have accepted, which lives in
/// memory only.
#[derive(Debug, Clone)]
pub struct Verifier {
    key: Key,
    latest: Arc<Mutex<Option<Head>>>,
}

impl Verifier {
    /// A verifier for Go's own database. [`KEY`] parses (a test says so); if
    /// it ever did not, this would trust a key nothing is signed with, and
    /// refuse every lookup.
    #[mvl::partial]
    pub fn go() -> Verifier {
        let key = Key::parse(KEY).unwrap_or(Key {
            name: NAME.to_string(),
            hash: [0; 4],
            public: vec![0; 32],
        });
        Verifier {
            key,
            latest: Arc::new(Mutex::new(None)),
        }
    }

    /// A verifier for the database with `key` (see [`KEY`]).
    #[mvl::partial]
    pub fn new(key: &str) -> Option<Verifier> {
        Some(Verifier {
            key: Key::parse(key)?,
            latest: Arc::new(Mutex::new(None)),
        })
    }

    /// The record `body` (a lookup response for `module` at `version`) holds,
    /// once it is proven: the head is signed with the key, the record is in
    /// the head's tree, and the head extends the latest one accepted. The
    /// tiles come from `fetch`.
    #[mvl::partial]
    pub fn verify_lookup<F>(
        &self,
        module: &str,
        version: &str,
        body: &[u8],
        fetch: F,
    ) -> Result<Record, SumdbError>
    where
        F: FnMut(&Tile) -> Result<Vec<u8>, String>,
    {
        let lookup = split_lookup(body).ok_or(SumdbError::Malformed("not a lookup response"))?;
        let record = std::str::from_utf8(&lookup.text)
            .ok()
            .and_then(|text| parse_record(text, module, version))
            .ok_or(SumdbError::Malformed("not the record asked for"))?;
        if !self.key.signed(&lookup.head_text, &lookup.signatures) {
            return Err(SumdbError::Signature);
        }
        let head = Head::parse(&lookup.head_text)
            .ok_or(SumdbError::Malformed("the tree head doesn't read"))?;
        if lookup.id >= head.size {
            return Err(SumdbError::NotIncluded);
        }
        let mut tiles = Tiles::new(head.size, fetch);
        let proof = tiles.inclusion(lookup.id)?;
        if !verify_inclusion(
            leaf_hash(&lookup.text),
            lookup.id,
            head.size,
            &proof,
            &head.root,
        ) {
            return Err(SumdbError::NotIncluded);
        }
        self.extend(head, tiles)?;
        Ok(record)
    }

    /// Accept `head` if it agrees with the latest head accepted before: the
    /// smaller of the two must be a prefix of the larger.
    #[mvl::partial]
    fn extend<F>(&self, head: Head, mut tiles: Tiles<F>) -> Result<(), SumdbError>
    where
        F: FnMut(&Tile) -> Result<Vec<u8>, String>,
    {
        let latest = self
            .latest
            .lock()
            .map_err(|_| SumdbError::Tile("the latest head is unreadable".to_string()))?
            .clone();
        let Some(latest) = latest else {
            return self.keep(head);
        };
        if head.size >= latest.size {
            // The tiles are of `head`'s tree, which contains `latest`.
            let proof = tiles.consistency(latest.size)?;
            if !verify_consistency(&latest, &head, &proof) {
                return Err(SumdbError::Inconsistent);
            }
            return self.keep(head);
        }
        // An older head, still valid if the latest one extends it: tiles of
        // the latest tree prove that.
        let mut newer = Tiles::new(latest.size, tiles.fetch);
        let proof = newer.consistency(head.size)?;
        if verify_consistency(&head, &latest, &proof) {
            Ok(())
        } else {
            Err(SumdbError::Inconsistent)
        }
    }

    /// Remember `head` as the latest accepted, if it is larger.
    #[mvl::partial]
    fn keep(&self, head: Head) -> Result<(), SumdbError> {
        let mut latest = self
            .latest
            .lock()
            .map_err(|_| SumdbError::Tile("the latest head is unreadable".to_string()))?;
        if latest.as_ref().is_none_or(|l| l.size < head.size) {
            *latest = Some(head);
        }
        Ok(())
    }
}
