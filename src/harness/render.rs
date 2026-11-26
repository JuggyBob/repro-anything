#![forbid(unsafe_code)]

//! Deterministic Markdown, SVG, and SARIF renderers for frozen evidence.
//!
//! Every renderer validates the document first and derives all content from
//! that document. No clock, locale, random value, or process input is read, so
//! repeated renders are byte-identical.

use serde_json::{Map, Value, json};

use crate::contracts::CONTRACT_VERSION;
use crate::harness::error::HarnessError;
use crate::harness::evidence::validate_evidence_document;

fn map_text<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, HarnessError> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("missing text {key}")))
}

fn map_array<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a Vec<Value>, HarnessError> {
    map.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("missing array {key}")))
}

fn entry_text<'a>(value: &'a Value, key: &str) -> Result<&'a str, HarnessError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("missing text {key}")))
}

fn entry_u64(value: &Value, key: &str) -> Result<u64, HarnessError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("invalid {key}")))
}

fn entry_i64(value: &Value, key: &str) -> Result<i64, HarnessError> {
    value
        .get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("invalid {key}")))
}

fn entry_bool(value: &Value, key: &str) -> Result<bool, HarnessError> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("invalid {key}")))
}

fn md_cell(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Deterministic Markdown report using only canonical status labels.
pub fn render_markdown(document: &Value) -> Result<String, HarnessError> {
    validate_evidence_document(document)?;
    let execution = document
        .get("executionEvidence")
        .and_then(Value::as_object)
        .ok_or_else(|| HarnessError::EvidenceSchema("missing executionEvidence".to_owned()))?;
    let verdict = map_text(execution, "verdict")?;
    let session_id = map_text(execution, "sessionId")?;
    let conditions = map_text(execution, "conditionsSha256")?;
    let red = map_array(execution, "redRuns")?;
    let green = map_array(execution, "greenRuns")?;
    let commands = document
        .get("commandEvidence")
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::EvidenceSchema("missing commandEvidence".to_owned()))?;

    let mut out = String::new();
    out.push_str("# Repro proof evidence\n\n");
    out.push_str("- Contract version: ");
    out.push_str(CONTRACT_VERSION);
    out.push('\n');
    out.push_str("- Canonical status: ");
    out.push_str(verdict);
    out.push('\n');
    out.push_str("- Session: ");
    out.push_str(&md_cell(session_id));
    out.push('\n');
    out.push_str("- Conditions SHA-256: ");
    out.push_str(conditions);
    out.push('\n');
    out.push_str("- Red observations: ");
    out.push_str(&red.len().to_string());
    out.push_str("/3\n");
    out.push_str("- Green observations: ");
    out.push_str(&green.len().to_string());
    out.push_str("/3\n\n");

    out.push_str("## Command evidence\n\n");
    out.push_str("| Command | Exit code | Log path | Log bytes | Log SHA-256 |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for item in commands {
        out.push_str("| ");
        out.push_str(&md_cell(entry_text(item, "command")?));
        out.push_str(" | ");
        out.push_str(&entry_i64(item, "exitCode")?.to_string());
        out.push_str(" | ");
        out.push_str(&md_cell(entry_text(item, "logPath")?));
        out.push_str(" | ");
        out.push_str(&entry_u64(item, "logBytes")?.to_string());
        out.push_str(" | ");
        out.push_str(entry_text(item, "logSha256")?);
        out.push_str(" |\n");
    }
    out.push_str("\n## Observations\n\n");
    out.push_str("| Phase | Spawn | Internal status | Captured SHA-256 | Truncated |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for (phase, runs) in [("Red", red), ("Green", green)] {
        for item in runs {
            out.push_str("| ");
            out.push_str(phase);
            out.push_str(" | ");
            out.push_str(&entry_u64(item, "spawnIndex")?.to_string());
            out.push_str(" | ");
            out.push_str(entry_text(item, "internalStatus")?);
            out.push_str(" | ");
            out.push_str(entry_text(item, "capturedSha256")?);
            out.push_str(" | ");
            out.push_str(&entry_bool(item, "truncated")?.to_string());
            out.push_str(" |\n");
        }
    }
    Ok(out)
}

/// Deterministic, self-contained SVG summary with a fixed 720x240 canvas.
pub fn render_svg(document: &Value) -> Result<String, HarnessError> {
    validate_evidence_document(document)?;
    let execution = document
        .get("executionEvidence")
        .and_then(Value::as_object)
        .ok_or_else(|| HarnessError::EvidenceSchema("missing executionEvidence".to_owned()))?;
    let verdict = xml_escape(map_text(execution, "verdict")?);
    let session_id = xml_escape(map_text(execution, "sessionId")?);
    let conditions = xml_escape(map_text(execution, "conditionsSha256")?);
    let red = map_array(execution, "redRuns")?.len();
    let green = map_array(execution, "greenRuns")?.len();

    let lines = [
        format!("Repro proof evidence  contract={CONTRACT_VERSION}"),
        format!("canonicalStatus={verdict}"),
        format!("sessionId={session_id}"),
        format!("conditionsSha256={conditions}"),
        format!("redObservations={red}/3 greenObservations={green}/3"),
    ];
    let mut out = String::new();
    out.push_str("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"720\" height=\"240\" viewBox=\"0 0 720 240\">\n");
    out.push_str("  <rect x=\"0\" y=\"0\" width=\"720\" height=\"240\" fill=\"#101418\"/>\n");
    out.push_str("  <g fill=\"#e6edf3\" font-family=\"monospace\" font-size=\"18\">\n");
    for (index, line) in lines.iter().enumerate() {
        out.push_str(&format!(
            "    <text x=\"24\" y=\"{}\">{}</text>\n",
            36 + index * 36,
            line
        ));
    }
    out.push_str("  </g>\n");
    out.push_str("</svg>\n");
    Ok(out)
}

/// Deterministic SARIF 2.1.0 document derived from the frozen evidence.
pub fn render_sarif(document: &Value) -> Result<String, HarnessError> {
    validate_evidence_document(document)?;
    let execution = document
        .get("executionEvidence")
        .and_then(Value::as_object)
        .ok_or_else(|| HarnessError::EvidenceSchema("missing executionEvidence".to_owned()))?;
    let verdict = map_text(execution, "verdict")?;
    let session_id = map_text(execution, "sessionId")?;
    let conditions = map_text(execution, "conditionsSha256")?;

    let mut results: Vec<Value> = Vec::new();
    let red = map_array(execution, "redRuns")?;
    let green = map_array(execution, "greenRuns")?;
    for (rule, level, phase, runs) in [
        ("RA0001", "error", "red", red),
        ("RA0002", "none", "green", green),
    ] {
        for item in runs {
            let spawn = entry_u64(item, "spawnIndex")?;
            let status = entry_text(item, "internalStatus")?;
            results.push(json!({
                "ruleId": rule,
                "level": level,
                "message": {
                    "text": format!("{phase} observation {spawn} recorded {status}")
                },
            }));
        }
    }
    for item in document
        .get("commandEvidence")
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::EvidenceSchema("missing commandEvidence".to_owned()))?
    {
        let exit_code = entry_i64(item, "exitCode")?;
        if exit_code != 0 {
            results.push(json!({
                "ruleId": "RA0003",
                "level": "error",
                "message": {
                    "text": format!("verification command recorded exit code {exit_code}")
                },
            }));
        }
    }

    let sarif = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "repro-anything",
                    "version": "0.1.0",
                    "rules": [
                        {"id": "RA0001", "name": "RedCheck", "shortDescription": {"text": "Check reproduced the recorded failure"}},
                        {"id": "RA0002", "name": "GreenCheck", "shortDescription": {"text": "Check confirmed the recorded fix"}},
                        {"id": "RA0003", "name": "CommandEvidence", "shortDescription": {"text": "Verification command recorded a non-zero exit code"}}
                    ]
                }
            },
            "results": results,
            "properties": {
                "contractVersion": CONTRACT_VERSION,
                "sessionId": session_id,
                "canonicalStatus": verdict,
                "conditionsSha256": conditions
            }
        }]
    });
    serde_json::to_string(&sarif).map_err(|_| HarnessError::SerializationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::evidence::evidence_document;
    use crate::harness::testing::sample_evidence;

    #[test]
    fn renderers_are_byte_identical_on_repeat() {
        let document = evidence_document(&sample_evidence(), &[]);
        assert_eq!(
            render_markdown(&document).expect("md"),
            render_markdown(&document).expect("md")
        );
        assert_eq!(
            render_svg(&document).expect("svg"),
            render_svg(&document).expect("svg")
        );
        assert_eq!(
            render_sarif(&document).expect("sarif"),
            render_sarif(&document).expect("sarif")
        );
    }

    #[test]
    fn sarif_is_valid_json_with_frozen_version() {
        let document = evidence_document(&sample_evidence(), &[]);
        let sarif = render_sarif(&document).expect("sarif");
        let parsed: Value = serde_json::from_str(&sarif).expect("json");
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(
            parsed["runs"][0]["properties"]["canonicalStatus"],
            "FIX_PROVEN"
        );
    }
}
