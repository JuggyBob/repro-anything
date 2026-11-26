#![forbid(unsafe_code)]

//! Deterministic, data-minimal CLI rendering.
//!
//! JSON is a fixed-shape struct serialized in declaration order; text is a
//! fixed prefix followed by lexically sorted detail keys. Every status that is
//! emitted comes from `contracts/status-vocabulary.json` via the canonical
//! contract enums. Refusal reasons are fixed lowercase codes, never artifact
//! text, paths, environment values, or clap's echo of caller argv.

use std::collections::BTreeMap;

use clap::Error as ClapError;
use serde::Serialize;

use crate::cli::args::OutputFormat;
use crate::cli::error::CliError;
use crate::contracts::status::{BriefStatus, IngestStatus, Verdict};

/// A completed library call. The owning binary writes `body` to stdout (or
/// stderr for a refusal) and exits with `exit_code`; `run` itself never prints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutcome {
    pub exit_code: i32,
    pub body: String,
}

impl CliOutcome {
    #[must_use]
    pub const fn new(exit_code: i32, body: String) -> Self {
        Self { exit_code, body }
    }

    #[must_use]
    pub fn completed(exit_code: i32, body: String) -> Self {
        Self::new(exit_code, body)
    }

    #[must_use]
    pub fn refused(error: CliError, command: &'static str, format: OutputFormat) -> Self {
        let body = refusal(command, error, format);
        Self::new(error.exit_code(), body)
    }
}

/// Product contract version for CLI output. `src/contracts::CONTRACT_VERSION`
/// still names the Rust type contract; the product surface is 1.1.0
/// (`CONTRACTS.md`, DECISION-023).
pub const OUTPUT_CONTRACT_VERSION: &str = "1.1.0";

/// Heterogeneous detail values: strings stay strings, but contract-typed
/// fields such as `supported` can be emitted as real JSON booleans.
pub type Details<'a> = BTreeMap<&'a str, serde_json::Value>;

#[derive(Serialize)]
struct JsonResponse<'a> {
    contract_version: &'static str,
    command: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    details: Details<'a>,
    #[serde(rename = "redRuns", skip_serializing_if = "Option::is_none")]
    red_runs: Option<Vec<serde_json::Value>>,
    #[serde(rename = "greenRuns", skip_serializing_if = "Option::is_none")]
    green_runs: Option<Vec<serde_json::Value>>,
}

#[must_use]
pub const fn verdict_str(value: Verdict) -> &'static str {
    match value {
        Verdict::Reproduced => "REPRODUCED",
        Verdict::NotReproduced => "NOT_REPRODUCED",
        Verdict::Inconclusive => "INCONCLUSIVE",
        Verdict::FixProven => "FIX_PROVEN",
        Verdict::Error => "ERROR",
        Verdict::Blocked => "BLOCKED",
        Verdict::NeedsInput => "NEEDS_INPUT",
        Verdict::Unsupported => "UNSUPPORTED",
    }
}

#[must_use]
pub const fn brief_status_str(value: BriefStatus) -> &'static str {
    match value {
        BriefStatus::Complete => "complete",
        BriefStatus::Partial => "partial",
        BriefStatus::Insufficient => "insufficient",
        BriefStatus::NeedsHumanInput => "needs_human_input",
    }
}

#[must_use]
pub const fn ingest_status_str(value: IngestStatus) -> &'static str {
    match value {
        IngestStatus::Parsed => "parsed",
        IngestStatus::Partial => "partial",
        IngestStatus::IngestedUnparsed => "ingested_unparsed",
        IngestStatus::BinaryAttachment => "binary_attachment",
    }
}

fn render(
    command: &str,
    status: Option<&'static str>,
    reason: Option<&'static str>,
    details: &Details<'_>,
    format: OutputFormat,
) -> String {
    match format {
        OutputFormat::Json => {
            let response = JsonResponse {
                contract_version: OUTPUT_CONTRACT_VERSION,
                command,
                status,
                reason,
                details: details.clone(),
                red_runs: None,
                green_runs: None,
            };
            serde_json::to_string(&response).unwrap_or_else(|_| "{\"status\":\"ERROR\"}".to_owned())
        }
        OutputFormat::Text => {
            let mut line = format!("repro-anything {command}");
            if let Some(status) = status {
                line.push_str(": ");
                line.push_str(status);
            }
            if let Some(reason) = reason {
                line.push_str(" (");
                line.push_str(reason);
                line.push(')');
            }
            for (key, value) in details {
                let rendered = match value {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                line.push('\n');
                line.push_str("  ");
                line.push_str(key);
                line.push_str(": ");
                line.push_str(&rendered);
            }
            line.push('\n');
            line
        }
    }
}

/// A canonical result. `status` is optional because some commands (config,
/// setup, doctor) return schema data rather than a verdict.
#[must_use]
pub fn result(
    command: &'static str,
    status: Option<Verdict>,
    format: OutputFormat,
    details: Details<'static>,
) -> String {
    render(command, status.map(verdict_str), None, &details, format)
}

/// A canonical proof result that also carries the recorded red/green run
/// arrays at the top level, as required by the frozen evidence contract.
#[must_use]
pub fn result_with_runs(
    command: &'static str,
    status: Option<Verdict>,
    format: OutputFormat,
    details: Details<'static>,
    red_runs: Vec<serde_json::Value>,
    green_runs: Vec<serde_json::Value>,
) -> String {
    match format {
        OutputFormat::Json => {
            let response = JsonResponse {
                contract_version: OUTPUT_CONTRACT_VERSION,
                command,
                status: status.map(verdict_str),
                reason: None,
                details,
                red_runs: Some(red_runs),
                green_runs: Some(green_runs),
            };
            serde_json::to_string(&response).unwrap_or_else(|_| "{\"status\":\"ERROR\"}".to_owned())
        }
        OutputFormat::Text => result(command, status, format, details),
    }
}

/// A refusal carrying a canonical verdict and a fixed reason code.
#[must_use]
pub fn refusal(command: &'static str, error: CliError, format: OutputFormat) -> String {
    let mut details = BTreeMap::new();
    details.insert("verdict", serde_json::json!(verdict_str(error.verdict())));
    render(
        command,
        Some(verdict_str(error.verdict())),
        Some(error.code()),
        &details,
        format,
    )
}

/// A clap usage error is always a canonical `BLOCKED` refusal. Clap's own text
/// is intentionally discarded: it may echo untrusted caller argv.
#[must_use]
pub fn clap_error(_error: &ClapError) -> CliOutcome {
    let body = refusal(
        "unknown",
        CliError::Refused("usage_error"),
        OutputFormat::Json,
    );
    CliOutcome::new(2, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_deterministic_and_canonical() {
        let mut details = BTreeMap::new();
        details.insert("session_id", serde_json::json!("ses_00"));
        details.insert("adapter", serde_json::json!("text-stack"));
        let first = result("detect", None, OutputFormat::Json, details.clone());
        let second = result("detect", None, OutputFormat::Json, details);
        assert_eq!(first, second);
        let prefix = "{\"contract_version\":\"1.1.0\",\"command\":\"detect\"";
        assert!(first.starts_with(prefix));
        assert!(first.contains("\"adapter\":\"text-stack\""));
    }

    #[test]
    fn supported_is_a_json_boolean() {
        let mut details = Details::new();
        details.insert("supported", serde_json::json!(true));
        let body = result("detect", None, OutputFormat::Json, details);
        assert!(body.contains("\"supported\":true"));
        assert!(!body.contains("\"supported\":\"true\""));
    }

    #[test]
    fn refusal_uses_only_canonical_status() {
        let body = refusal(
            "brief",
            CliError::Refused("balanced_llm_rerank"),
            OutputFormat::Text,
        );
        assert!(body.starts_with("repro-anything brief: BLOCKED (balanced_llm_rerank)"));
        for forbidden in ["success", "pass", "ok", "green", "verified", "likely"] {
            assert!(!body.contains(forbidden), "forbidden label: {forbidden}");
        }
    }
}
