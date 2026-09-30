//! Periodic re-verification (spec 002, Req 6; E3-S7): every released artifact's
//! blob is hashed again and compared with the SHA-256 its signed record holds.
//! That catches disk corruption and tampering on the server itself. A blob that
//! no longer matches (or is gone) puts its artifact back in quarantine, records
//! an integrity incident, and drops the bytes: the artifact isn't served until
//! it verifies again, which a request for it will try, fetching it anew.
//!
//! The job reads at a bounded rate, so it never starves the data plane.
//! Re-querying *advisories* is a different job (the E4 rescans).

use crate::book::{Book, Draft};
use crate::hash::Sha256;
use crate::record::State;
use std::fs::File;
use std::io::{self, Read};
use std::time::{Duration, Instant};

/// What one run found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Released artifacts whose bytes were hashed.
    pub checked: usize,
    /// Bytes read.
    pub bytes: u64,
    /// The artifacts (purls) put back in quarantine, and why.
    pub failed: Vec<(String, String)>,
}

/// A reader that reads no faster than `rate` bytes per second.
struct Throttled<R> {
    inner: R,
    rate: u64,
    started: Instant,
    read: u64,
}

impl<R: Read> Read for Throttled<R> {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read = self
            .read
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        // When the bytes read so far should have been delivered by.
        let due = Duration::from_micros(
            self.read
                .saturating_mul(1_000_000)
                .checked_div(self.rate)
                .unwrap_or(0),
        );
        if let Some(wait) = due.checked_sub(self.started.elapsed()) {
            std::thread::sleep(wait);
        }
        Ok(n)
    }
}

/// Re-hash every released artifact's blob at no more than
/// `rate_bytes_per_sec`, and quarantine what no longer matches.
#[mvl::partial]
#[mvl::effect(Fs, Console)]
pub fn run(book: &Book, rate_bytes_per_sec: u64) -> io::Result<Report> {
    let mut report = Report::default();
    let mut records = book.records();
    records.sort_by(|a, b| (a.package.as_str(), a.version.as_str()).cmp(&(&b.package, &b.version)));
    for record in records {
        let (State::Released, Some(expected)) = (record.state, record.sluis_sha256.clone()) else {
            continue;
        };
        let id = (
            record.registry,
            record.package.clone(),
            record.version.clone(),
        );
        // A change made by an administrator while this ran.
        book.refresh(std::slice::from_ref(&id));
        if book.record(&id).map(|r| r.state) != Some(State::Released) {
            continue;
        }
        let path = book.blob_path(&expected);
        let reason = match File::open(&path) {
            Ok(file) => {
                let throttled = Throttled {
                    inner: file,
                    rate: rate_bytes_per_sec.max(1),
                    started: Instant::now(),
                    read: 0,
                };
                let mut counted = Counted::new(throttled);
                let actual = Sha256::of_reader(&mut counted)?;
                report.bytes = report.bytes.saturating_add(counted.count);
                (actual != expected).then(|| {
                    format!(
                        "re-verification: the stored bytes hash to {}, the record says {}",
                        actual.hex(),
                        expected.hex()
                    )
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Some("re-verification: the stored bytes are missing".to_string())
            }
            Err(e) => return Err(e),
        };
        report.checked = report.checked.saturating_add(1);
        let Some(reason) = reason else { continue };
        book.discard(&expected)?;
        let purl = record.purl();
        let written = book.write(
            &id,
            Draft {
                sluis_sha256: Some(expected),
                native: record.native,
                upstream_url: record.upstream_url,
                published_at: record.published_at,
                licence: record.licence,
                advisories: record.advisories,
                state: State::Quarantined,
                reason: reason.clone(),
            },
        );
        // Recalled or blocked meanwhile: that stands, and is stricter.
        if written.is_err() {
            continue;
        }
        book.note_incident(&format!("{purl}: {reason}"), "quarantined, bytes dropped");
        report.failed.push((purl, reason));
    }
    Ok(report)
}

/// Counts the bytes that pass through a reader.
struct Counted<R> {
    inner: R,
    count: u64,
}

impl<R> Counted<R> {
    #[mvl::total]
    fn new(inner: R) -> Counted<R> {
        Counted { inner, count: 0 }
    }
}

impl<R: Read> Read for Counted<R> {
    #[mvl::partial]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count = self
            .count
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}
