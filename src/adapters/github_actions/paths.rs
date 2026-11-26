#![forbid(unsafe_code)]

//! Pure, filesystem-free guards for untrusted archive entry names.
//!
//! Nothing here resolves a path on disk: entry names are data only. Every
//! rejection class from `contracts/adapter-sniffing.json` is represented, and
//! canonicalization is a lexical normalization that can never leave the
//! archive root.

/// Classification of a single archive entry name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathSafety {
    Safe,
    Empty,
    NulByte,
    Absolute,
    ParentTraversal,
    Unc,
    DeviceName,
    TrailingDotOrSpace,
    AlternateDataStream,
    LinkEntry,
}

impl PathSafety {
    /// Stable warning/rejection code; contains no artifact-derived text.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Safe => "archive-path-safe",
            Self::Empty => "archive-path-empty",
            Self::NulByte => "archive-path-nul",
            Self::Absolute => "archive-path-absolute",
            Self::ParentTraversal => "archive-path-parent",
            Self::Unc => "archive-path-unc",
            Self::DeviceName => "archive-path-device",
            Self::TrailingDotOrSpace => "archive-path-trailing",
            Self::AlternateDataStream => "archive-path-ads",
            Self::LinkEntry => "archive-link-entry",
        }
    }

    /// Whether this classification admits the entry.
    #[must_use]
    pub const fn is_safe(self) -> bool {
        matches!(self, Self::Safe)
    }
}

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;

/// Classifies an entry name plus its archive metadata.
#[must_use]
pub fn classify_entry_path(raw: &str, unix_mode: Option<u32>, is_symlink: bool) -> PathSafety {
    if raw.is_empty() {
        return PathSafety::Empty;
    }
    if raw.as_bytes().contains(&0) {
        return PathSafety::NulByte;
    }
    if is_symlink || is_link_mode(unix_mode) {
        return PathSafety::LinkEntry;
    }

    let normalized = raw.replace('\\', "/");
    if normalized.starts_with("//?/") || normalized.starts_with("//./") {
        return PathSafety::Unc;
    }
    if normalized.starts_with("//") {
        return PathSafety::Unc;
    }
    if normalized.starts_with('/') {
        return PathSafety::Absolute;
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
    {
        return PathSafety::Absolute;
    }

    for component in normalized.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return PathSafety::ParentTraversal;
        }
        if component.contains(':') {
            return PathSafety::AlternateDataStream;
        }
        if component.ends_with('.') || component.ends_with(' ') {
            return PathSafety::TrailingDotOrSpace;
        }
        if is_device_name(component) {
            return PathSafety::DeviceName;
        }
    }

    PathSafety::Safe
}

/// Fast path guard for callers that only have a name.
#[must_use]
pub fn is_safe_entry_path(raw: &str) -> bool {
    classify_entry_path(raw, None, false).is_safe()
}

/// Lexically canonicalizes an entry name that has already passed the guard.
///
/// The returned path is always a relative, forward-slash path with no `.`,
/// `..`, empty, or device components. `None` means the name escaped the root
/// or failed the guard.
pub fn canonicalize_within_root(raw: &str) -> Option<String> {
    if !classify_entry_path(raw, None, false).is_safe() {
        return None;
    }
    let normalized = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for component in normalized.split('/') {
        match component {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn is_link_mode(mode: Option<u32>) -> bool {
    let Some(mode) = mode else {
        return false;
    };
    let file_type = mode & S_IFMT;
    file_type != 0 && file_type != S_IFREG && file_type != S_IFDIR
}

fn is_device_name(component: &str) -> bool {
    let base = component.split('.').next().unwrap_or("");
    let upper = base.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        other => {
            let digit = other
                .strip_prefix("COM")
                .or_else(|| other.strip_prefix("LPT"));
            digit.is_some_and(|d| matches!(d, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_rejects_every_forbidden_class() {
        assert_eq!(classify_entry_path("", None, false), PathSafety::Empty);
        assert_eq!(
            classify_entry_path("a\0b", None, false),
            PathSafety::NulByte
        );
        assert_eq!(
            classify_entry_path("/etc/passwd", None, false),
            PathSafety::Absolute
        );
        assert_eq!(
            classify_entry_path("C:/x", None, false),
            PathSafety::Absolute
        );
        assert_eq!(
            classify_entry_path("\\\\server\\share", None, false),
            PathSafety::Unc
        );
        assert_eq!(
            classify_entry_path("\\\\?\\C:\\x", None, false),
            PathSafety::Unc
        );
        assert_eq!(
            classify_entry_path("a/../../b", None, false),
            PathSafety::ParentTraversal
        );
        assert_eq!(
            classify_entry_path("CON.txt", None, false),
            PathSafety::DeviceName
        );
        assert_eq!(
            classify_entry_path("LPT9", None, false),
            PathSafety::DeviceName
        );
        assert_eq!(
            classify_entry_path("a.", None, false),
            PathSafety::TrailingDotOrSpace
        );
        assert_eq!(
            classify_entry_path("a ", None, false),
            PathSafety::TrailingDotOrSpace
        );
        assert_eq!(
            classify_entry_path("a:b", None, false),
            PathSafety::AlternateDataStream
        );
        assert_eq!(
            classify_entry_path("a", Some(0o120_777), false),
            PathSafety::LinkEntry
        );
        assert_eq!(classify_entry_path("a", None, true), PathSafety::LinkEntry);
    }

    #[test]
    fn canonicalization_is_relative_and_sorted_safe() {
        assert_eq!(
            canonicalize_within_root("a\\b/./c"),
            Some("a/b/c".to_owned())
        );
        assert_eq!(canonicalize_within_root("../b"), None);
        assert!(is_safe_entry_path("logs/build.txt"));
    }
}
