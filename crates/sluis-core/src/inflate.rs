//! DEFLATE decompression (RFC 1951) and CRC-32, in-tree (ADR-0001), so the
//! OSV bulk data (`all.zip`) can be read without a dependency. It follows the
//! shape of zlib's `puff.c`: canonical Huffman codes decoded from count and
//! symbol tables.
//!
//! Hostile input is an error, never a panic: every loop is a `for` bounded by
//! the input or by `max_out`, and the output never grows past `max_out`
//! bytes (a zip bomb is [`InflateError::TooLarge`]).

/// Why a stream couldn't be inflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflateError {
    /// The stream ended before its last block did.
    Truncated,
    /// A block header, code length set or stored block is invalid.
    BadBlock,
    /// A Huffman code isn't valid, or isn't in the table.
    BadCode,
    /// A back-reference points before the start of the output.
    BadDistance,
    /// The output would exceed the allowed size.
    TooLarge,
    /// Not a gzip member: a bad header, a checksum or a length that doesn't
    /// match (or another member after it).
    BadGzip,
}

const MAX_BITS: usize = 15;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// The order code length code lengths are stored in.
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Bits read least significant first, as DEFLATE packs them.
struct Bits {
    data: Vec<u8>,
    pos: usize,
    buffer: u32,
    count: u32,
}

impl Bits {
    #[mvl::total]
    fn new(data: &[u8]) -> Bits {
        Bits {
            data: data.to_vec(),
            pos: 0,
            buffer: 0,
            count: 0,
        }
    }

    /// The next `n` (at most 16) bits as a number.
    #[mvl::total]
    fn take(&mut self, n: u32) -> Result<u32, InflateError> {
        for _ in 0..3 {
            if self.count >= n {
                break;
            }
            let byte = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos = self.pos.saturating_add(1);
            self.buffer |= u32::from(byte).wrapping_shl(self.count);
            self.count = self.count.saturating_add(8);
        }
        let value = self.buffer & 1u32.wrapping_shl(n).wrapping_sub(1);
        self.buffer = self.buffer.wrapping_shr(n);
        self.count = self.count.saturating_sub(n);
        Ok(value)
    }

    /// Drop the bits left in the current byte (before a stored block).
    #[mvl::total]
    fn align(&mut self) {
        self.buffer = 0;
        self.count = 0;
    }
}

/// A canonical Huffman code: how many codes of each length, and the symbols
/// in code order.
struct Huffman {
    count: [u16; MAX_BITS + 1],
    symbol: Vec<u16>,
}

impl Huffman {
    /// The code for these code lengths (0 = symbol unused). An over-subscribed
    /// set is invalid; an incomplete one is allowed (a single distance code).
    #[mvl::total]
    fn new(lengths: &[u8]) -> Result<Huffman, InflateError> {
        let mut count = [0u16; MAX_BITS + 1];
        for len in lengths {
            let slot = count
                .get_mut(usize::from(*len))
                .ok_or(InflateError::BadBlock)?;
            *slot = slot.saturating_add(1);
        }
        let mut left: i32 = 1;
        for len in 1..=MAX_BITS {
            left = left.saturating_mul(2);
            left = left.saturating_sub(i32::from(count.get(len).copied().unwrap_or(0)));
            if left < 0 {
                return Err(InflateError::BadBlock);
            }
        }
        let mut offsets = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            let next = offsets
                .get(len)
                .copied()
                .unwrap_or(0)
                .saturating_add(count.get(len).copied().unwrap_or(0));
            if let Some(slot) = offsets.get_mut(len.saturating_add(1)) {
                *slot = next;
            }
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, len) in lengths.iter().enumerate() {
            if *len != 0 {
                let at = offsets
                    .get_mut(usize::from(*len))
                    .ok_or(InflateError::BadBlock)?;
                if let Some(cell) = symbol.get_mut(usize::from(*at)) {
                    *cell = u16::try_from(sym).map_err(|_| InflateError::BadBlock)?;
                }
                *at = at.saturating_add(1);
            }
        }
        if let Some(zero) = count.get_mut(0) {
            *zero = 0;
        }
        Ok(Huffman { count, symbol })
    }

    /// The next symbol from the bit stream.
    #[mvl::total]
    fn decode(&self, bits: &mut Bits) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS {
            code |= i32::try_from(bits.take(1)?).map_err(|_| InflateError::BadCode)?;
            let count = i32::from(self.count.get(len).copied().unwrap_or(0));
            if code.saturating_sub(count) < first {
                let at = index.saturating_add(code.saturating_sub(first));
                return usize::try_from(at)
                    .ok()
                    .and_then(|i| self.symbol.get(i))
                    .copied()
                    .ok_or(InflateError::BadCode);
            }
            index = index.saturating_add(count);
            first = first.saturating_add(count).saturating_mul(2);
            code = code.saturating_mul(2);
        }
        Err(InflateError::BadCode)
    }
}

/// Inflate a raw DEFLATE stream (as stored in a zip entry) to at most
/// `max_out` bytes.
#[mvl::total]
pub fn inflate(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    let mut bits = Bits::new(input);
    let mut out: Vec<u8> = Vec::new();
    // Every block consumes at least three bits, so this bounds the blocks.
    for _ in 0..input.len().saturating_mul(8).saturating_add(1) {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored(&mut bits, &mut out, max_out)?,
            1 => {
                let (lit, dist) = fixed_codes()?;
                codes(&mut bits, &mut out, max_out, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = dynamic_codes(&mut bits)?;
                codes(&mut bits, &mut out, max_out, &lit, &dist)?;
            }
            _ => return Err(InflateError::BadBlock),
        }
        if last {
            return Ok(out);
        }
    }
    Err(InflateError::Truncated)
}

#[mvl::total]
fn stored(bits: &mut Bits, out: &mut Vec<u8>, max_out: usize) -> Result<(), InflateError> {
    bits.align();
    let len = bits.data.get(bits.pos..bits.pos.saturating_add(4));
    let Some(&[l0, l1, n0, n1]) = len else {
        return Err(InflateError::Truncated);
    };
    let length = usize::from(u16::from_le_bytes([l0, l1]));
    if u16::from_le_bytes([l0, l1]) != !u16::from_le_bytes([n0, n1]) {
        return Err(InflateError::BadBlock);
    }
    let start = bits.pos.saturating_add(4);
    let end = start.saturating_add(length);
    let chunk = bits.data.get(start..end).ok_or(InflateError::Truncated)?;
    if out.len().saturating_add(length) > max_out {
        return Err(InflateError::TooLarge);
    }
    out.extend_from_slice(chunk);
    bits.pos = end;
    Ok(())
}

#[mvl::total]
fn fixed_codes() -> Result<(Huffman, Huffman), InflateError> {
    let mut lengths = [8u8; 288];
    for (sym, len) in lengths.iter_mut().enumerate() {
        *len = match sym {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Ok((Huffman::new(&lengths)?, Huffman::new(&[5u8; 30])?))
}

/// The code-length alphabet's symbols, read for a dynamic block.
#[mvl::total]
fn code_length_code(bits: &mut Bits, ncode: usize) -> Result<Huffman, InflateError> {
    let mut clen = [0u8; 19];
    for slot in CLEN_ORDER.iter().take(ncode) {
        let cell = clen.get_mut(*slot).ok_or(InflateError::BadBlock)?;
        *cell = u8::try_from(bits.take(3)?).map_err(|_| InflateError::BadBlock)?;
    }
    Huffman::new(&clen)
}

/// The `total` literal/length and distance code lengths of a dynamic block.
#[mvl::total]
fn code_lengths(
    bits: &mut Bits,
    clen_code: &Huffman,
    total: usize,
) -> Result<Vec<u8>, InflateError> {
    let mut lengths: Vec<u8> = Vec::new();
    for _ in 0..total {
        if lengths.len() >= total {
            break;
        }
        let symbol = clen_code.decode(bits)?;
        let (value, repeat) = match symbol {
            0..=15 => (
                u8::try_from(symbol).map_err(|_| InflateError::BadCode)?,
                1u32,
            ),
            16 => (
                *lengths.last().ok_or(InflateError::BadBlock)?,
                bits.take(2)?.saturating_add(3),
            ),
            17 => (0, bits.take(3)?.saturating_add(3)),
            _ => (0, bits.take(7)?.saturating_add(11)),
        };
        if lengths
            .len()
            .saturating_add(usize::try_from(repeat).unwrap_or(usize::MAX))
            > total
        {
            return Err(InflateError::BadBlock);
        }
        for _ in 0..repeat {
            lengths.push(value);
        }
    }
    if lengths.len() != total {
        return Err(InflateError::BadBlock);
    }
    Ok(lengths)
}

#[mvl::total]
fn dynamic_codes(bits: &mut Bits) -> Result<(Huffman, Huffman), InflateError> {
    let nlen = usize::try_from(bits.take(5)?)
        .map_err(|_| InflateError::BadBlock)?
        .saturating_add(257);
    let ndist = usize::try_from(bits.take(5)?)
        .map_err(|_| InflateError::BadBlock)?
        .saturating_add(1);
    let ncode = usize::try_from(bits.take(4)?)
        .map_err(|_| InflateError::BadBlock)?
        .saturating_add(4);
    if [nlen > 286, ndist > 30].contains(&true) {
        return Err(InflateError::BadBlock);
    }
    let clen_code = code_length_code(bits, ncode)?;
    let lengths = code_lengths(bits, &clen_code, nlen.saturating_add(ndist))?;
    let (lit, dist) = lengths.split_at(nlen);
    // Symbol 256 (end of block) must have a code.
    if lit.get(256).copied().unwrap_or(0) == 0 {
        return Err(InflateError::BadBlock);
    }
    Ok((Huffman::new(lit)?, Huffman::new(dist)?))
}

#[mvl::total]
fn codes(
    bits: &mut Bits,
    out: &mut Vec<u8>,
    max_out: usize,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), InflateError> {
    // Each symbol but the last adds at least one byte.
    for _ in 0..max_out.saturating_add(2) {
        let symbol = usize::from(lit.decode(bits)?);
        if symbol < 256 {
            if out.len() >= max_out {
                return Err(InflateError::TooLarge);
            }
            out.push(u8::try_from(symbol).map_err(|_| InflateError::BadCode)?);
        } else if symbol == 256 {
            return Ok(());
        } else {
            let index = symbol.saturating_sub(257);
            let extra = u32::from(*LENGTH_EXTRA.get(index).ok_or(InflateError::BadCode)?);
            let length = usize::from(*LENGTH_BASE.get(index).ok_or(InflateError::BadCode)?)
                .saturating_add(usize::try_from(bits.take(extra)?).unwrap_or(0));
            let d = usize::from(dist.decode(bits)?);
            let extra = u32::from(*DIST_EXTRA.get(d).ok_or(InflateError::BadCode)?);
            let distance = usize::from(*DIST_BASE.get(d).ok_or(InflateError::BadCode)?)
                .saturating_add(usize::try_from(bits.take(extra)?).unwrap_or(0));
            if distance > out.len() {
                return Err(InflateError::BadDistance);
            }
            if out.len().saturating_add(length) > max_out {
                return Err(InflateError::TooLarge);
            }
            for _ in 0..length {
                let from = out.len().saturating_sub(distance);
                let byte = *out.get(from).ok_or(InflateError::BadDistance)?;
                out.push(byte);
            }
        }
    }
    Err(InflateError::Truncated)
}

/// Decompress one gzip member (RFC 1952) to at most `max_out` bytes, and check
/// its trailer: the CRC-32 and the length of what came out.
#[mvl::total]
pub fn gunzip(input: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    let bad = InflateError::BadGzip;
    let byte = |i: usize| input.get(i).copied().ok_or(InflateError::BadGzip);
    if [byte(0)? != 0x1f, byte(1)? != 0x8b, byte(2)? != 8].contains(&true) {
        return Err(bad);
    }
    let flags = byte(3)?;
    // Past the fixed part: MTIME (4), XFL, OS.
    let mut at: usize = 10;
    if flags & 0x04 != 0 {
        let len = usize::from(byte(at)?) | (usize::from(byte(at.saturating_add(1))?) << 8);
        at = at.saturating_add(2).saturating_add(len);
    }
    for flag in [0x08u8, 0x10] {
        // FNAME, FCOMMENT: zero-terminated.
        if flags & flag != 0 {
            let rest = input.get(at..).ok_or(InflateError::BadGzip)?;
            let end = rest
                .iter()
                .position(|b| *b == 0)
                .ok_or(InflateError::BadGzip)?;
            at = at.saturating_add(end).saturating_add(1);
        }
    }
    if flags & 0x02 != 0 {
        at = at.saturating_add(2);
    }
    let trailer = input.len().checked_sub(8).ok_or(InflateError::BadGzip)?;
    let deflated = input.get(at..trailer).ok_or(InflateError::BadGzip)?;
    let out = inflate(deflated, max_out)?;
    let word = |i: usize| -> Result<u32, InflateError> {
        Ok(u32::from(byte(i)?)
            | (u32::from(byte(i.saturating_add(1))?) << 8)
            | (u32::from(byte(i.saturating_add(2))?) << 16)
            | (u32::from(byte(i.saturating_add(3))?) << 24))
    };
    let length_matches = u32::try_from(out.len()).ok() == Some(word(trailer.saturating_add(4))?);
    if [word(trailer)? != crc32(&out), !length_matches].contains(&true) {
        return Err(bad);
    }
    Ok(out)
}

/// The CRC-32 (IEEE, as zip uses) of `bytes`.
#[mvl::total]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = crc.wrapping_shr(1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
