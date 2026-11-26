#![forbid(unsafe_code)]

//! Frozen ingestion budgets from `contracts/budgets.json`.

use crate::{
    contracts::model::ParseWarning,
    model::{ArtifactInput, PreparedContent, PreparedEntry, PreparedEntryContent},
};

pub const ARTIFACT_BYTES: u64 = 26_214_400;
pub const ZIP_DECOMPRESSED_BYTES: u64 = 104_857_600;
pub const ZIP_ENTRY_BYTES: u64 = 8_388_608;
pub const ZIP_ENTRIES: usize = 500;
pub const LINE_BYTES: u64 = 16_384;

pub(crate) struct BudgetApplication {
    pub(crate) content: PreparedContent,
    pub(crate) warnings: Vec<ParseWarning>,
    pub(crate) truncated: bool,
}

pub(crate) fn apply(input: &ArtifactInput) -> BudgetApplication {
    let mut warnings = Vec::new();
    let mut truncated = false;

    if input.received_bytes() > ARTIFACT_BYTES {
        truncated = true;
        warnings.push(ParseWarning {
            code: "artifact-budget-exceeded".to_owned(),
            message: "Artifact exceeds the frozen byte budget; admitted bytes were truncated."
                .to_owned(),
            limit: Some(ARTIFACT_BYTES),
        });
    }

    let content = match input.prepass().content() {
        PreparedContent::Text(value) => {
            let (bounded, line_truncated) = truncate_lines(value);
            if line_truncated {
                truncated = true;
                warnings.push(line_warning());
            }
            PreparedContent::Text(bounded)
        }
        PreparedContent::Binary(value) => PreparedContent::Binary(value.clone()),
        PreparedContent::Archive(entries) => apply_archive(entries, &mut warnings, &mut truncated),
    };

    BudgetApplication {
        content,
        warnings,
        truncated,
    }
}

fn apply_archive(
    entries: &[PreparedEntry],
    warnings: &mut Vec<ParseWarning>,
    truncated: &mut bool,
) -> PreparedContent {
    let entry_count_exceeded = entries.len() > ZIP_ENTRIES;
    let decompressed_exceeded = entries
        .iter()
        .fold(0_u64, |total, entry| total.saturating_add(entry.byte_len()))
        > ZIP_DECOMPRESSED_BYTES;

    if entry_count_exceeded {
        *truncated = true;
        warnings.push(ParseWarning {
            code: "zip-entry-count-exceeded".to_owned(),
            message:
                "Archive exceeds the frozen entry-count budget; remaining entries were omitted."
                    .to_owned(),
            limit: Some(ZIP_ENTRIES as u64),
        });
    }
    if decompressed_exceeded {
        *truncated = true;
        warnings.push(ParseWarning {
            code: "zip-decompressed-budget-exceeded".to_owned(),
            message:
                "Archive exceeds the frozen decompressed-byte budget; remaining bytes were omitted."
                    .to_owned(),
            limit: Some(ZIP_DECOMPRESSED_BYTES),
        });
    }

    let mut remaining = ZIP_DECOMPRESSED_BYTES;
    let mut bounded_entries = Vec::with_capacity(entries.len().min(ZIP_ENTRIES));
    let mut entry_bytes_truncated = false;

    for entry in entries.iter().take(ZIP_ENTRIES) {
        if decompressed_exceeded && remaining == 0 {
            break;
        }
        let allowed = ZIP_ENTRY_BYTES.min(remaining);
        let (content, entry_truncated) = cap_entry(&entry.content, allowed);
        if entry_truncated {
            entry_bytes_truncated = true;
            *truncated = true;
        }
        remaining = remaining.saturating_sub(content.byte_len());
        bounded_entries.push(PreparedEntry {
            path: entry.path.clone(),
            content,
        });
    }

    if entry_bytes_truncated {
        warnings.push(ParseWarning {
            code: "zip-entry-budget-exceeded".to_owned(),
            message: "An archive entry exceeds the frozen entry-byte budget; entry content was truncated."
                .to_owned(),
            limit: Some(ZIP_ENTRY_BYTES),
        });
    }

    let mut line_truncated = false;
    for entry in &mut bounded_entries {
        if let PreparedEntryContent::Text(value) = &mut entry.content {
            let (bounded, cut) = truncate_lines(value);
            *value = bounded;
            line_truncated |= cut;
        }
    }
    if line_truncated {
        *truncated = true;
        warnings.push(line_warning());
    }

    PreparedContent::Archive(bounded_entries)
}

fn cap_entry(content: &PreparedEntryContent, maximum: u64) -> (PreparedEntryContent, bool) {
    let maximum = usize::try_from(maximum).unwrap_or(usize::MAX);
    match content {
        PreparedEntryContent::Text(value) => {
            let (bounded, truncated) = truncate_utf8(value, maximum);
            (PreparedEntryContent::Text(bounded.to_owned()), truncated)
        }
        PreparedEntryContent::Binary(value) => {
            let mut bounded = value.clone();
            bounded.truncate(maximum);
            let truncated = bounded.len() < value.len();
            (PreparedEntryContent::Binary(bounded), truncated)
        }
    }
}

fn truncate_lines(value: &str) -> (String, bool) {
    let maximum = usize::try_from(LINE_BYTES).unwrap_or(usize::MAX);
    let mut bounded = String::with_capacity(value.len());
    let mut truncated = false;

    for line in value.split_inclusive('\n') {
        let (body, ending) = if let Some(without_lf) = line.strip_suffix('\n') {
            if let Some(body) = without_lf.strip_suffix('\r') {
                (body, "\r\n")
            } else {
                (without_lf, "\n")
            }
        } else {
            (line, "")
        };
        let (kept, cut) = truncate_utf8(body, maximum);
        bounded.push_str(kept);
        bounded.push_str(ending);
        truncated |= cut;
    }

    (bounded, truncated)
}

fn truncate_utf8(value: &str, maximum: usize) -> (&str, bool) {
    if value.len() <= maximum {
        return (value, false);
    }
    let mut end = maximum;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    (&value[..end], true)
}

fn line_warning() -> ParseWarning {
    ParseWarning {
        code: "line-budget-exceeded".to_owned(),
        message: "A text line exceeds the frozen byte budget; line content was truncated."
            .to_owned(),
        limit: Some(LINE_BYTES),
    }
}
