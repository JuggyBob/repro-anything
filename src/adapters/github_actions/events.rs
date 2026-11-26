#![forbid(unsafe_code)]

//! Deterministic GitHub Actions log → canonical event construction.
//!
//! Input text has already crossed the security pre-pass. This module performs
//! no injection scan, no redaction, no filesystem access, no shell, and no
//! network call. All derived values are data-only and use the frozen analyze
//! clock.

use std::collections::BTreeMap;

use crate::{
    contracts::{
        digest::ANALYZE_CLOCK,
        model::{NormalizedEvent, ParseWarning},
    },
    model::{PreparedContent, PreparedEntry, PreparedEntryContent},
};

use super::archive::{ZipEntry, scan_zip};

/// Frozen line budget from `contracts/budgets.json`.
pub const LINE_BYTES: u64 = 16_384;

/// Everything the adapter contributes for one artifact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventBuild {
    pub events: Vec<NormalizedEvent>,
    pub warnings: Vec<ParseWarning>,
    pub truncated: bool,
    /// Job/log/workflow structure required for a confident match.
    pub structured: bool,
    /// True when a `job.json` object was recognized.
    pub has_job: bool,
    pub has_logs: bool,
    pub has_workflow: bool,
}

/// Structure-only score in `[0, 1]`; never derived from artifact text values.
#[must_use]
pub fn structure_confidence(build: &EventBuild) -> f64 {
    let mut score = 0.0_f64;
    if build.has_job {
        score += 0.35;
    }
    if build.has_logs {
        score += 0.35;
    }
    if build.has_workflow {
        score += 0.20;
    }
    score.clamp(0.0, 1.0)
}

/// Builds canonical events from already-prepared content.
#[must_use]
pub fn build_events(content: &PreparedContent) -> EventBuild {
    match content {
        PreparedContent::Archive(entries) => build_from_entries(entries),
        PreparedContent::Binary(bytes) => {
            let scan = scan_zip(bytes);
            let prepared: Vec<PreparedEntry> = scan
                .entries
                .into_iter()
                .map(|entry| PreparedEntry {
                    path: entry.path,
                    content: PreparedEntryContent::Text(bytes_to_text(entry.content)),
                })
                .collect();
            let mut build = build_from_entries(&prepared);
            for warning in scan.warnings {
                if !build.warnings.contains(&warning) {
                    build.warnings.push(warning);
                }
            }
            build.truncated |= scan.truncated;
            build
        }
        PreparedContent::Text(_) => EventBuild::default(),
    }
}

/// Builds events from the canonical archive entries supplied by the pre-pass.
#[must_use]
pub fn build_from_zip_entries(entries: &[ZipEntry]) -> EventBuild {
    let prepared: Vec<PreparedEntry> = entries
        .iter()
        .map(|entry| PreparedEntry {
            path: entry.path.clone(),
            content: PreparedEntryContent::Text(bytes_to_text(entry.content.clone())),
        })
        .collect();
    build_from_entries(&prepared)
}

fn build_from_entries(entries: &[PreparedEntry]) -> EventBuild {
    let mut build = EventBuild::default();
    if entries.is_empty() {
        build.truncated = true;
        push_warning(
            &mut build,
            "zip-central-directory-invalid",
            "The archive has no readable ZIP central directory.",
            None,
        );
        return build;
    }

    let mut sorted: Vec<&PreparedEntry> = entries.iter().collect();
    sorted.sort_by(|left, right| left.path.cmp(&right.path));

    for entry in &sorted {
        let path = entry.path.as_str();
        if path == "job.json" || path.ends_with("/job.json") {
            if let Some(text) = entry.content.as_text() {
                if is_job_object(text) {
                    build.has_job = true;
                }
            }
        } else if path.starts_with("logs/") {
            if let Some(text) = entry.content.as_text() {
                append_log_events(text, path, &mut build);
            }
        } else if path.starts_with("workflows/") {
            if let Some(text) = entry.content.as_text() {
                if is_workflow_text(text) {
                    build.has_workflow = true;
                }
            }
        }
    }

    build.structured = build.has_job || build.has_logs;
    build
}

fn append_log_events(text: &str, source: &str, build: &mut EventBuild) {
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if !trimmed.is_empty() && !text.ends_with('\n') {
        build.truncated = true;
        push_warning(
            build,
            "zip-log-truncated",
            "A GitHub Actions log ends without a newline; the final line was kept as truncated.",
            None,
        );
    }

    let mut line_number = 0_u64;
    for raw_line in text.split_inclusive('\n') {
        line_number += 1;
        let body = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let body = body.strip_suffix('\r').unwrap_or(body);
        let (message, cut) = cap_line(body);
        if cut {
            build.truncated = true;
            push_warning(
                build,
                "line-budget-exceeded",
                "A text line exceeds the frozen byte budget; line content was truncated.",
                Some(LINE_BYTES),
            );
        }
        if message.trim().is_empty() {
            continue;
        }

        let severity = severity_of(message);
        build.has_logs = true;

        let mut attributes = BTreeMap::new();
        attributes.insert("entry".to_owned(), source.to_owned());
        attributes.insert("line".to_owned(), line_number.to_string());

        build.events.push(NormalizedEvent {
            timestamp: ANALYZE_CLOCK.to_owned(),
            severity: severity.to_owned(),
            message: message.trim().to_owned(),
            source: source.to_owned(),
            trace_id: None,
            span_id: None,
            attributes,
        });
    }
}

fn cap_line(line: &str) -> (&str, bool) {
    if line.len() <= LINE_BYTES as usize {
        return (line, false);
    }
    let mut end = LINE_BYTES as usize;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    (&line[..end], true)
}

fn severity_of(line: &str) -> &'static str {
    if line.contains("ERROR") || line.contains("::error") {
        "error"
    } else if line.contains("WARNING") || line.contains("::warning") {
        "warning"
    } else {
        "info"
    }
}

fn is_job_object(text: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    value.is_object()
}

fn is_workflow_text(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("name:") || line.starts_with("on:") || line.starts_with("jobs:")
    })
}

fn bytes_to_text(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

fn push_warning(build: &mut EventBuild, code: &str, message: &str, limit: Option<u64>) {
    if build.warnings.iter().any(|warning| warning.code == code) {
        return;
    }
    build.warnings.push(ParseWarning {
        code: code.to_owned(),
        message: message.to_owned(),
        limit,
    });
}
