#![forbid(unsafe_code)]

//! Bounded, deterministic ZIP reader for GitHub Actions artifacts.
//!
//! Uses the frozen `zip` crate with `default-features = false` and the pure
//! Rust `deflate-flate2` backend. No entry is ever written to a filesystem and
//! no name is used as a path: names are validated as pure data and sorted
//! ordinally before any consumer sees them.

use std::io::{Cursor, Read};

use zip::{CompressionMethod, ZipArchive};

use crate::contracts::model::ParseWarning;

use super::paths::{PathSafety, canonicalize_within_root, classify_entry_path};

/// Frozen budgets from `contracts/budgets.json` and `contracts/adapter-sniffing.json`.
pub const DECOMPRESSED_BYTES: u64 = 104_857_600;
pub const ENTRY_BYTES: u64 = 8_388_608;
pub const MAX_ENTRIES: usize = 500;

const EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const CENTRAL_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];

/// One admitted, already-decompressed entry with a canonical relative name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntry {
    pub path: String,
    pub content: Vec<u8>,
}

/// Why an entry was refused. Never carries artifact-derived text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    UnsafePath,
    LinkEntry,
    DirectoryEntry,
    Encrypted,
    UnsupportedCompression,
    EntryBudgetExceeded,
    DecompressedBudgetExceeded,
    EntryCountExceeded,
    EntryUnreadable,
    CentralDirectoryInvalid,
}

impl RejectReason {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnsafePath => "zip-entry-unsafe-path",
            Self::LinkEntry => "zip-entry-link",
            Self::DirectoryEntry => "zip-entry-directory",
            Self::Encrypted => "zip-entry-encrypted",
            Self::UnsupportedCompression => "zip-entry-compression",
            Self::EntryBudgetExceeded => "zip-entry-budget-exceeded",
            Self::DecompressedBudgetExceeded => "zip-decompressed-budget-exceeded",
            Self::EntryCountExceeded => "zip-entry-count-exceeded",
            Self::EntryUnreadable => "zip-entry-unreadable",
            Self::CentralDirectoryInvalid => "zip-central-directory-invalid",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRejection {
    /// Canonical stable cause; the untrusted name is deliberately omitted.
    pub reason: RejectReason,
}

/// Deterministic result of one bounded archive scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveScan {
    pub central_directory: bool,
    pub declared_entries: usize,
    pub entries: Vec<ZipEntry>,
    pub warnings: Vec<ParseWarning>,
    pub rejected: Vec<ArchiveRejection>,
    pub truncated: bool,
}

impl ArchiveScan {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// True when the byte stream carries a ZIP central-directory or EOCD marker.
#[must_use]
pub fn has_zip_central_directory(bytes: &[u8]) -> bool {
    bytes
        .windows(4)
        .any(|window| window == EOCD_SIGNATURE.as_slice() || window == CENTRAL_SIGNATURE.as_slice())
}

/// Reads and guards a raw ZIP byte stream.
///
/// The untrusted bytes are never executed, fetched, or interpreted as a
/// filesystem path. All budgets are enforced before an entry is admitted, and
/// admitted entries are returned in ordinal path order with duplicates
/// collapsed deterministically.
#[must_use]
pub fn scan_zip(bytes: &[u8]) -> ArchiveScan {
    let mut scan = ArchiveScan::default();

    if !has_zip_central_directory(bytes) {
        reject(&mut scan, RejectReason::CentralDirectoryInvalid);
        return scan;
    }

    let cursor = Cursor::new(bytes);
    let mut archive = match ZipArchive::new(cursor) {
        Ok(archive) => archive,
        Err(_) => {
            reject(&mut scan, RejectReason::CentralDirectoryInvalid);
            return scan;
        }
    };

    scan.central_directory = true;
    scan.declared_entries = archive.len();
    if archive.len() > MAX_ENTRIES {
        reject(&mut scan, RejectReason::EntryCountExceeded);
    }

    let mut decompressed = 0_u64;
    for index in 0..archive.len().min(MAX_ENTRIES) {
        let mut file = match archive.by_index(index) {
            Ok(file) => file,
            Err(_) => {
                reject(&mut scan, RejectReason::EntryUnreadable);
                continue;
            }
        };

        let Ok(name) = file.name() else {
            reject(&mut scan, RejectReason::UnsafePath);
            continue;
        };
        let safety = classify_entry_path(&*name, file.unix_mode(), file.is_symlink());
        if !safety.is_safe() {
            let reason = match safety {
                PathSafety::LinkEntry => RejectReason::LinkEntry,
                _ => RejectReason::UnsafePath,
            };
            reject(&mut scan, reason);
            continue;
        }
        if file.enclosed_name().is_none() {
            reject(&mut scan, RejectReason::UnsafePath);
            continue;
        }
        if file.is_dir() {
            reject(&mut scan, RejectReason::DirectoryEntry);
            continue;
        }
        if file.encrypted() {
            reject(&mut scan, RejectReason::Encrypted);
            continue;
        }
        if !matches!(
            file.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            reject(&mut scan, RejectReason::UnsupportedCompression);
            continue;
        }
        if file.size() > ENTRY_BYTES {
            reject(&mut scan, RejectReason::EntryBudgetExceeded);
            continue;
        }
        if decompressed.saturating_add(file.size()) > DECOMPRESSED_BYTES {
            reject(&mut scan, RejectReason::DecompressedBudgetExceeded);
            break;
        }

        let allowed = usize::try_from(file.size()).unwrap_or(usize::MAX);
        let mut content = vec![0_u8; allowed];
        let mut read = 0_usize;
        while read < allowed {
            match file.read(&mut content[read..]) {
                Ok(0) => break,
                Ok(count) => read += count,
                Err(_) => break,
            }
        }
        if read < allowed {
            reject(&mut scan, RejectReason::EntryUnreadable);
        }
        content.truncate(read);
        decompressed = decompressed.saturating_add(read as u64);

        let Ok(name) = file.name() else {
            reject(&mut scan, RejectReason::UnsafePath);
            continue;
        };
        let Some(path) = canonicalize_within_root(&*name) else {
            reject(&mut scan, RejectReason::UnsafePath);
            continue;
        };
        scan.entries.push(ZipEntry { path, content });
    }

    scan.entries
        .sort_by(|left, right| left.path.cmp(&right.path));
    scan.entries.dedup_by(|left, right| left.path == right.path);
    scan
}

/// Result of a scan paired with the mandatory pre-pass injection signals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipIngestion {
    pub scan: ArchiveScan,
    /// Copied verbatim from the pre-pass; never produced by this module.
    pub injection_signals: Vec<String>,
}

/// Scans raw ZIP bytes only when a caller supplies the pre-pass signal set.
///
/// Passing the slice explicitly makes the scan order observable at the API
/// boundary: no counting, fingerprinting, or event construction happens here.
#[must_use]
pub fn scan_zip_with_signals(bytes: &[u8], injection_signals: &[String]) -> ZipIngestion {
    ZipIngestion {
        scan: scan_zip(bytes),
        injection_signals: injection_signals.to_vec(),
    }
}

fn reject(scan: &mut ArchiveScan, reason: RejectReason) {
    if matches!(
        reason,
        RejectReason::EntryCountExceeded
            | RejectReason::EntryBudgetExceeded
            | RejectReason::DecompressedBudgetExceeded
            | RejectReason::CentralDirectoryInvalid
            | RejectReason::EntryUnreadable
    ) {
        scan.truncated = true;
    }
    scan.rejected.push(ArchiveRejection { reason });
    if !scan
        .warnings
        .iter()
        .any(|warning| warning.code == reason.code())
    {
        let (message, limit) = warning_text(reason);
        scan.warnings.push(ParseWarning {
            code: reason.code().to_owned(),
            message: message.to_owned(),
            limit,
        });
    }
}

const fn warning_text(reason: RejectReason) -> (&'static str, Option<u64>) {
    match reason {
        RejectReason::UnsafePath => (
            "An archive entry had an unsafe path and was rejected.",
            None,
        ),
        RejectReason::LinkEntry => ("An archive link entry was rejected.", None),
        RejectReason::DirectoryEntry => ("A directory entry was skipped.", None),
        RejectReason::Encrypted => ("An encrypted archive entry was rejected.", None),
        RejectReason::UnsupportedCompression => (
            "An archive entry used an unsupported compression method.",
            None,
        ),
        RejectReason::EntryBudgetExceeded => (
            "An archive entry exceeds the frozen entry-byte budget.",
            Some(ENTRY_BYTES),
        ),
        RejectReason::DecompressedBudgetExceeded => (
            "The archive exceeds the frozen decompressed-byte budget.",
            Some(DECOMPRESSED_BYTES),
        ),
        RejectReason::EntryCountExceeded => (
            "The archive exceeds the frozen entry-count budget.",
            Some(MAX_ENTRIES as u64),
        ),
        RejectReason::EntryUnreadable => ("An archive entry could not be read fully.", None),
        RejectReason::CentralDirectoryInvalid => {
            ("The archive has no readable ZIP central directory.", None)
        }
    }
}
