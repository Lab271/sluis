//! A read-only zip reader, in-tree (ADR-0001), for the OSV bulk data
//! (`all.zip`, E2b-S3): the central directory (zip64 included, because the
//! npm archive has more than 65,535 entries), and stored or deflated entries,
//! each checked against its CRC-32 and declared size.
//!
//! The archive is read from a file by seeking, so the 217 MB npm archive is
//! never held in memory: only its directory and the entries asked for.
//! Hostile archives are errors, never panics or unbounded allocations.

use std::io::{Read, Seek, SeekFrom};

use crate::inflate::{InflateError, crc32, inflate};

/// The most entries an archive may list.
const MAX_ENTRIES: u64 = 2_000_000;
/// The largest central directory read into memory.
const MAX_DIRECTORY: u64 = 512 * 1024 * 1024;
/// The largest single entry, compressed or not.
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Why an archive or an entry couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    /// Reading or seeking failed.
    Io(String),
    /// Not a zip, or the directory is inconsistent.
    Malformed(&'static str),
    /// A feature this reader doesn't do (encryption, other methods).
    Unsupported(&'static str),
    /// The entry inflates wrongly.
    Inflate(InflateError),
    /// The entry's bytes don't match its CRC-32 or declared size.
    Corrupt,
    /// The entry is larger than [`MAX_ENTRY_BYTES`].
    TooLarge,
}

/// One file in the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    offset: u64,
}

/// An open archive: its directory, and the file to read entries from.
pub struct Archive<R> {
    reader: R,
    entries: Vec<Entry>,
}

#[mvl::total]
fn io_error(e: std::io::Error) -> ZipError {
    ZipError::Io(e.to_string())
}

#[mvl::total]
fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?))
}

#[mvl::total]
fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

#[mvl::total]
fn u64_at(buf: &[u8], at: usize) -> Option<u64> {
    let b = buf.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

const EOCD_SIG: u32 = 0x0605_4b50;
const EOCD64_SIG: u32 = 0x0606_4b50;
const LOCATOR64_SIG: u32 = 0x0706_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;

/// The zip64 end record's (entry count, directory size, directory offset), found
/// through the locator just before the end record at `eocd_at`.
#[mvl::partial]
fn zip64_directory<R: Read + Seek>(
    reader: &mut R,
    eocd_at: u64,
) -> Result<(u64, u64, u64), ZipError> {
    let locator_at = eocd_at
        .checked_sub(20)
        .ok_or(ZipError::Malformed("no zip64 locator"))?;
    let mut locator = [0u8; 20];
    reader.seek(SeekFrom::Start(locator_at)).map_err(io_error)?;
    reader.read_exact(&mut locator).map_err(io_error)?;
    if u32_at(&locator, 0) != Some(LOCATOR64_SIG) {
        return Err(ZipError::Malformed("no zip64 locator"));
    }
    let record_at = u64_at(&locator, 8).ok_or(ZipError::Malformed("short"))?;
    let mut record = [0u8; 56];
    reader.seek(SeekFrom::Start(record_at)).map_err(io_error)?;
    reader.read_exact(&mut record).map_err(io_error)?;
    if u32_at(&record, 0) != Some(EOCD64_SIG) {
        return Err(ZipError::Malformed("bad zip64 end record"));
    }
    Ok((
        u64_at(&record, 32).ok_or(ZipError::Malformed("short"))?,
        u64_at(&record, 40).ok_or(ZipError::Malformed("short"))?,
        u64_at(&record, 48).ok_or(ZipError::Malformed("short"))?,
    ))
}

/// The last bytes of the archive, where the end record lives, and where they start.
#[mvl::partial]
fn read_tail<R: Read + Seek>(reader: &mut R, length: u64) -> Result<(Vec<u8>, u64), ZipError> {
    // The end record is 22 bytes plus a comment of at most 65,535.
    let tail_len = length.min(22 + 65_535);
    let start = length.saturating_sub(tail_len);
    reader.seek(SeekFrom::Start(start)).map_err(io_error)?;
    let mut tail = vec![0u8; usize::try_from(tail_len).map_err(|_| ZipError::TooLarge)?];
    reader.read_exact(&mut tail).map_err(io_error)?;
    Ok((tail, start))
}

impl<R: Read + Seek> Archive<R> {
    /// Read the directory of the archive in `reader`.
    #[mvl::partial]
    pub fn open(mut reader: R) -> Result<Archive<R>, ZipError> {
        let length = reader.seek(SeekFrom::End(0)).map_err(io_error)?;
        let (tail, tail_start) = read_tail(&mut reader, length)?;
        let eocd = (0..tail.len().saturating_sub(21))
            .rev()
            .find(|i| u32_at(&tail, *i) == Some(EOCD_SIG))
            .ok_or(ZipError::Malformed("no end of central directory"))?;
        let mut count =
            u64::from(u16_at(&tail, eocd.saturating_add(10)).ok_or(ZipError::Malformed("short"))?);
        let mut dir_size =
            u64::from(u32_at(&tail, eocd.saturating_add(12)).ok_or(ZipError::Malformed("short"))?);
        let mut dir_offset =
            u64::from(u32_at(&tail, eocd.saturating_add(16)).ok_or(ZipError::Malformed("short"))?);
        let eocd_at = tail_start.saturating_add(eocd as u64);
        let needs64 = count == 0xFFFF || dir_size == 0xFFFF_FFFF || dir_offset == 0xFFFF_FFFF;
        if needs64 {
            (count, dir_size, dir_offset) = zip64_directory(&mut reader, eocd_at)?;
        }
        if [count > MAX_ENTRIES, dir_size > MAX_DIRECTORY].contains(&true) {
            return Err(ZipError::TooLarge);
        }
        if dir_offset.saturating_add(dir_size) > length {
            return Err(ZipError::Malformed("directory beyond the file"));
        }
        let mut directory = vec![0u8; usize::try_from(dir_size).map_err(|_| ZipError::TooLarge)?];
        reader.seek(SeekFrom::Start(dir_offset)).map_err(io_error)?;
        reader.read_exact(&mut directory).map_err(io_error)?;
        let entries = read_directory(&directory, count)?;
        Ok(Archive { reader, entries })
    }

    /// Every entry, in directory order.
    #[mvl::total]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The bytes of `entry`, checked against its CRC-32 and size.
    #[mvl::partial]
    pub fn read(&mut self, entry: &Entry) -> Result<Vec<u8>, ZipError> {
        if [
            entry.size > MAX_ENTRY_BYTES,
            entry.compressed > MAX_ENTRY_BYTES,
        ]
        .contains(&true)
        {
            return Err(ZipError::TooLarge);
        }
        let mut header = [0u8; 30];
        self.reader
            .seek(SeekFrom::Start(entry.offset))
            .map_err(io_error)?;
        self.reader.read_exact(&mut header).map_err(io_error)?;
        if u32_at(&header, 0) != Some(LOCAL_SIG) {
            return Err(ZipError::Malformed("bad local header"));
        }
        let skip = u64::from(u16_at(&header, 26).ok_or(ZipError::Malformed("short"))?)
            .saturating_add(u64::from(
                u16_at(&header, 28).ok_or(ZipError::Malformed("short"))?,
            ));
        self.reader
            .seek(SeekFrom::Current(
                i64::try_from(skip).map_err(|_| ZipError::TooLarge)?,
            ))
            .map_err(io_error)?;
        let mut data =
            vec![0u8; usize::try_from(entry.compressed).map_err(|_| ZipError::TooLarge)?];
        self.reader.read_exact(&mut data).map_err(io_error)?;
        let bytes = match entry.method {
            0 => data,
            8 => inflate(
                &data,
                usize::try_from(entry.size).map_err(|_| ZipError::TooLarge)?,
            )
            .map_err(ZipError::Inflate)?,
            _ => return Err(ZipError::Unsupported("compression method")),
        };
        if [bytes.len() as u64 != entry.size, crc32(&bytes) != entry.crc].contains(&true) {
            return Err(ZipError::Corrupt);
        }
        Ok(bytes)
    }
}

#[mvl::total]
fn read_directory(directory: &[u8], count: u64) -> Result<Vec<Entry>, ZipError> {
    let short = ZipError::Malformed("truncated directory");
    let mut entries = Vec::new();
    let mut at = 0usize;
    for _ in 0..count {
        if u32_at(directory, at) != Some(CENTRAL_SIG) {
            return Err(ZipError::Malformed("bad directory entry"));
        }
        let flags = u16_at(directory, at.saturating_add(8)).ok_or(short.clone())?;
        if flags & 1 != 0 {
            return Err(ZipError::Unsupported("encryption"));
        }
        let method = u16_at(directory, at.saturating_add(10)).ok_or(short.clone())?;
        let crc = u32_at(directory, at.saturating_add(16)).ok_or(short.clone())?;
        let compressed = u32_at(directory, at.saturating_add(20)).ok_or(short.clone())?;
        let size = u32_at(directory, at.saturating_add(24)).ok_or(short.clone())?;
        let name_len = usize::from(u16_at(directory, at.saturating_add(28)).ok_or(short.clone())?);
        let extra_len = usize::from(u16_at(directory, at.saturating_add(30)).ok_or(short.clone())?);
        let comment_len =
            usize::from(u16_at(directory, at.saturating_add(32)).ok_or(short.clone())?);
        let offset = u32_at(directory, at.saturating_add(42)).ok_or(short.clone())?;
        if [compressed, size, offset].contains(&0xFFFF_FFFF) {
            return Err(ZipError::Unsupported("zip64 entry fields"));
        }
        let name_at = at.saturating_add(46);
        let name = directory
            .get(name_at..name_at.saturating_add(name_len))
            .ok_or(short.clone())?;
        entries.push(Entry {
            name: String::from_utf8_lossy(name).to_string(),
            method,
            crc,
            compressed: u64::from(compressed),
            size: u64::from(size),
            offset: u64::from(offset),
        });
        at = name_at
            .saturating_add(name_len)
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }
    Ok(entries)
}
