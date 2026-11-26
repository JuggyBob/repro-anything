#![forbid(unsafe_code)]

//! Deterministic, non-relaxable redaction.
//!
//! Redaction runs on normalized values, never on raw secret-bearing bytes for
//! hashing. There is no flag, configuration key, or session state that can
//! disable or weaken it: `contracts/config-schema.json` fixes `redaction=true`.
//! The scan for injection signals must precede this pass
//! (`scan_then_redact` in `crate::security::injection`).

use std::sync::LazyLock;

use regex::Regex;

use crate::security::error::{SecurityError, SecurityResult};
use crate::security::limits::REDACTION_FROZEN;

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----")
        .expect("frozen private-key regex")
});
static GITHUB_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")
        .expect("frozen github-token regex")
});
static OPENAI_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}").expect("frozen openai-key regex"));
static AWS_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}").expect("frozen aws-key regex"));
static SLACK_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}").expect("frozen slack-token regex")
});
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
        .expect("frozen jwt regex")
});
static BEARER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~-]{12,}").expect("frozen bearer regex")
});
static URL_CREDENTIALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(https?://)[^/\s:@]+:[^/@\s]+@").expect("frozen url-credential regex")
});
static ASSIGNMENT_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|authorization)\s*[:=]\s*["']?[^"'\s,;]{4,}["']?"#,
    )
    .expect("frozen assignment-secret regex")
});
static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\w.+-]+@[\w-]+\.[\w.-]+").expect("frozen email regex"));

/// Refuse any caller that tries to disable or relax redaction.
pub fn assert_redaction_enabled(redaction: bool) -> SecurityResult<()> {
    if REDACTION_FROZEN && redaction {
        Ok(())
    } else {
        Err(SecurityError::InvalidConfiguration)
    }
}

/// Redact a single normalized line. Fixed pattern order, deterministic output.
#[must_use]
pub fn redact_line(line: &str) -> String {
    let mut out = line.to_owned();
    out = PRIVATE_KEY
        .replace_all(&out, "[REDACTED_PRIVATE_KEY]")
        .into_owned();
    out = JWT.replace_all(&out, "[REDACTED_JWT]").into_owned();
    out = GITHUB_TOKEN
        .replace_all(&out, "[REDACTED_GITHUB_TOKEN]")
        .into_owned();
    out = OPENAI_KEY
        .replace_all(&out, "[REDACTED_API_KEY]")
        .into_owned();
    out = AWS_KEY.replace_all(&out, "[REDACTED_AWS_KEY]").into_owned();
    out = SLACK_TOKEN
        .replace_all(&out, "[REDACTED_SLACK_TOKEN]")
        .into_owned();
    out = BEARER.replace_all(&out, "Bearer [REDACTED]").into_owned();
    out = URL_CREDENTIALS
        .replace_all(&out, "$1[REDACTED_CREDENTIALS]@")
        .into_owned();
    out = ASSIGNMENT_SECRET
        .replace_all(&out, "$1=[REDACTED]")
        .into_owned();
    out = EMAIL.replace_all(&out, "[REDACTED_EMAIL]").into_owned();
    out
}

/// Redact multi-line normalized text, preserving line boundaries exactly.
#[must_use]
pub fn redact(text: &str) -> String {
    // Multi-line PEM blocks must be removed before per-line redaction, because
    // redact_line() sees only one line at a time and cannot match BEGIN/END.
    let whole = PRIVATE_KEY
        .replace_all(text, "[REDACTED_PRIVATE_KEY]")
        .into_owned();
    whole
        .split('\n')
        .map(redact_line)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_known_secret_shapes() {
        let text = "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 and AKIAABCDEFGHIJKLMNOP";
        let out = redact(text);
        assert!(out.contains("[REDACTED_GITHUB_TOKEN]"));
        assert!(out.contains("[REDACTED_AWS_KEY]"));
        assert!(!out.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(!out.contains("AKIAABCDEFGHIJKLMNOP"));
    }

    #[test]
    fn redaction_cannot_be_disabled() {
        assert!(assert_redaction_enabled(true).is_ok());
        assert!(assert_redaction_enabled(false).is_err());
    }

    #[test]
    fn redacts_private_key_block() {
        let text = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        assert_eq!(redact(text), "[REDACTED_PRIVATE_KEY]");
    }
}
