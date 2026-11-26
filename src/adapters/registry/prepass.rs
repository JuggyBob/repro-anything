#![forbid(unsafe_code)]

//! Construction of `PreparedContent::Archive` from admitted ZIP entries.
//!
//! This module is the adapter-registry half of BUG-071 / DECISION-056. It
//! carries decoded, redacted ZIP entries forward instead of letting downstream
//! stages scan opaque DEFLATE/header bytes as text. It does not implement a
//! second scanner or redactor: both come from the security owner.

use crate::{
    adapters::github_actions::{has_zip_central_directory, scan_zip},
    model::{ArtifactPrepass, PreparedContent, PreparedEntry, PreparedEntryContent},
    security::{redact, scan_artifact_signals},
};

/// Build adapter-facing content from artifact bytes.
///
/// ZIP streams become `PreparedContent::Archive` using only the admitted
/// entries from the bounded `scan_zip` reader. Entry names remain untrusted
/// data and are never resolved as paths. Non-ZIP UTF-8 bytes become redacted
/// text; other bytes stay binary. No injection scan happens here — callers
/// must supply signals from the security pre-pass.
#[must_use]
pub fn prepared_content_from_bytes(bytes: &[u8]) -> PreparedContent {
    if let Some(archive) = prepared_archive_from_zip(bytes) {
        return archive;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => PreparedContent::Text(redact(text)),
        Err(_) => PreparedContent::Binary(bytes.to_vec()),
    }
}

/// Build decoded archive content when `bytes` carries a ZIP central directory.
///
/// Returns `None` for non-ZIP or unreadable streams so callers retain their
/// existing text/binary behaviour. Admitted entries are already path-checked,
/// deduplicated, and budget-bounded by `scan_zip`; this function only redacts
/// decoded text and maps it into the canonical prepared model.
#[must_use]
pub fn prepared_archive_from_zip(bytes: &[u8]) -> Option<PreparedContent> {
    if !has_zip_central_directory(bytes) {
        return None;
    }

    let scan = scan_zip(bytes);
    let mut entries = Vec::with_capacity(scan.entries.len());
    for entry in scan.entries {
        let content = match String::from_utf8(entry.content) {
            Ok(text) => PreparedEntryContent::Text(redact(&text)),
            Err(error) => PreparedEntryContent::Binary(error.into_bytes()),
        };
        entries.push(PreparedEntry {
            path: entry.path,
            content,
        });
    }
    Some(PreparedContent::Archive(entries))
}

/// Complete security-first pre-pass builder.
///
/// The injection scan runs before redaction, then the prepared content is
/// built. This is the single call pipeline-core should use when it has only
/// artifact bytes, so scan ordering cannot be inverted.
#[must_use]
pub fn prepare_artifact_prepass(bytes: &[u8]) -> ArtifactPrepass {
    let (signals, content) = scan_and_prepare(bytes);
    ArtifactPrepass::new(content, signals)
}

/// Explicit scan-then-build pair for callers that want both values directly.
#[must_use]
pub fn scan_and_prepare(bytes: &[u8]) -> (Vec<String>, PreparedContent) {
    let signals = scan_artifact_signals(bytes);
    let content = prepared_content_from_bytes(bytes);
    (signals, content)
}
