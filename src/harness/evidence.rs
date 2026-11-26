#![forbid(unsafe_code)]

//! Evidence JSON matching `contracts/evidence-format.json` exactly.
//!
//! Contract types remain the sole semantic source. This module only projects
//! them into the frozen camelCase wire shape and structurally validates that
//! shape without an external JSON Schema engine.

use serde_json::{Map, Value, json};

use crate::contracts::CONTRACT_VERSION;
use crate::contracts::evidence::{CommandEvidence, ExecutionEvidence};
use crate::contracts::repro::CommandSpec;
use crate::harness::error::HarnessError;
use crate::harness::hash::is_sha256_hex;

const COMMAND_EVIDENCE_KEYS: [&str; 5] =
    ["command", "exitCode", "logPath", "logBytes", "logSha256"];
const COMMAND_SPEC_KEYS: [&str; 3] = ["runner", "argv", "commandProvenance"];
const RUN_RECORD_KEYS: [&str; 10] = [
    "runnerAbsolutePath",
    "argv",
    "environmentKeys",
    "timeoutSeconds",
    "spawnIndex",
    "capturedSha256",
    "emittedStdout",
    "emittedStderr",
    "truncated",
    "internalStatus",
];
const EXECUTION_KEYS: [&str; 8] = [
    "sessionId",
    "checkCommand",
    "fixCommand",
    "redRuns",
    "greenRuns",
    "conditionsSha256",
    "verdict",
    "unknowns",
];
const DOCUMENT_KEYS: [&str; 3] = ["contractVersion", "commandEvidence", "executionEvidence"];
const RUNNERS: [&str; 3] = ["cargo-test", "cargo-nextest", "pinned-test-runner"];
const PROVENANCES: [&str; 2] = ["template", "caller"];
const INTERNAL_STATUSES: [&str; 4] = ["verified_red", "verified_green", "flaky", "not_applicable"];
const VERDICTS: [&str; 8] = [
    "REPRODUCED",
    "NOT_REPRODUCED",
    "INCONCLUSIVE",
    "FIX_PROVEN",
    "ERROR",
    "BLOCKED",
    "NEEDS_INPUT",
    "UNSUPPORTED",
];
const MAX_EMITTED_CHARS: usize = 8192;

fn command_spec_value(spec: &CommandSpec) -> Value {
    json!({
        "runner": spec.runner,
        "argv": &spec.argv,
        "commandProvenance": spec.command_provenance,
    })
}

fn run_record_value(record: &crate::contracts::evidence::RunRecord) -> Value {
    json!({
        "runnerAbsolutePath": &record.runner_absolute_path,
        "argv": &record.argv,
        "environmentKeys": &record.environment_keys,
        "timeoutSeconds": record.timeout_seconds,
        "spawnIndex": record.spawn_index,
        "capturedSha256": &record.captured_sha256,
        "emittedStdout": &record.emitted_stdout,
        "emittedStderr": &record.emitted_stderr,
        "truncated": record.truncated,
        "internalStatus": record.internal_status,
    })
}

fn execution_value(evidence: &ExecutionEvidence) -> Value {
    json!({
        "sessionId": &evidence.session_id,
        "checkCommand": command_spec_value(&evidence.check_command),
        "fixCommand": evidence.fix_command.as_ref().map(command_spec_value),
        "redRuns": evidence.red_runs.iter().map(run_record_value).collect::<Vec<_>>(),
        "greenRuns": evidence.green_runs.iter().map(run_record_value).collect::<Vec<_>>(),
        "conditionsSha256": &evidence.conditions_sha256,
        "verdict": evidence.verdict,
        "unknowns": &evidence.unknowns,
    })
}

/// Builds the frozen evidence document from contract-owned values.
#[must_use]
pub fn evidence_document(execution: &ExecutionEvidence, commands: &[CommandEvidence]) -> Value {
    json!({
        "contractVersion": CONTRACT_VERSION,
        "commandEvidence": commands
            .iter()
            .map(|item| json!({
                "command": &item.command,
                "exitCode": item.exit_code,
                "logPath": &item.log_path,
                "logBytes": item.log_bytes,
                "logSha256": &item.log_sha256,
            }))
            .collect::<Vec<_>>(),
        "executionEvidence": execution_value(execution),
    })
}

/// Deterministic compact UTF-8 JSON bytes with no trailing newline.
pub fn evidence_json_bytes(document: &Value) -> Result<Vec<u8>, HarnessError> {
    serde_json::to_vec(document).map_err(|_| HarnessError::SerializationFailed)
}

fn require_keys<'a>(
    value: &'a Value,
    required: &[&str],
    context: &str,
) -> Result<&'a Map<String, Value>, HarnessError> {
    let object = value
        .as_object()
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("{context} must be an object")))?;
    for key in required {
        if !object.contains_key(*key) {
            return Err(HarnessError::EvidenceSchema(format!(
                "{context} is missing {key}"
            )));
        }
    }
    for key in object.keys() {
        if !required.contains(&key.as_str()) {
            return Err(HarnessError::EvidenceSchema(format!(
                "{context} has unknown key {key}"
            )));
        }
    }
    Ok(object)
}

fn field_str<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    context: &str,
) -> Result<&'a str, HarnessError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("{context}.{key} must be a string")))
}

fn field_u64(object: &Map<String, Value>, key: &str, context: &str) -> Result<u64, HarnessError> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("{context}.{key} must be a u64")))
}

fn field_i64(object: &Map<String, Value>, key: &str, context: &str) -> Result<i64, HarnessError> {
    object
        .get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("{context}.{key} must be an integer")))
}

fn field_bool(object: &Map<String, Value>, key: &str, context: &str) -> Result<bool, HarnessError> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("{context}.{key} must be a boolean")))
}

fn field_array<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    context: &str,
) -> Result<&'a Vec<Value>, HarnessError> {
    object
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::EvidenceSchema(format!("{context}.{key} must be an array")))
}

fn validate_string_array(values: &[Value], context: &str) -> Result<(), HarnessError> {
    for (index, value) in values.iter().enumerate() {
        if value.as_str().is_none() {
            return Err(HarnessError::EvidenceSchema(format!(
                "{context}[{index}] must be a string"
            )));
        }
    }
    Ok(())
}

fn validate_command_spec(value: &Value, context: &str) -> Result<(), HarnessError> {
    let object = require_keys(value, &COMMAND_SPEC_KEYS, context)?;
    let runner = field_str(object, "runner", context)?;
    if !RUNNERS.contains(&runner) {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.runner is not catalogue-valid"
        )));
    }
    let argv = field_array(object, "argv", context)?;
    if argv.is_empty() {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.argv must not be empty"
        )));
    }
    validate_string_array(argv, &format!("{context}.argv"))?;
    let provenance = field_str(object, "commandProvenance", context)?;
    if !PROVENANCES.contains(&provenance) {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.commandProvenance is not template or caller"
        )));
    }
    Ok(())
}

fn validate_run_record(value: &Value, context: &str) -> Result<(), HarnessError> {
    let object = require_keys(value, &RUN_RECORD_KEYS, context)?;
    field_str(object, "runnerAbsolutePath", context)?;
    validate_string_array(
        field_array(object, "argv", context)?,
        &format!("{context}.argv"),
    )?;
    validate_string_array(
        field_array(object, "environmentKeys", context)?,
        &format!("{context}.environmentKeys"),
    )?;
    if field_u64(object, "timeoutSeconds", context)? != 120 {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.timeoutSeconds must be 120"
        )));
    }
    let spawn_index = field_u64(object, "spawnIndex", context)?;
    if !(1..=20).contains(&spawn_index) {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.spawnIndex must be in 1..=20"
        )));
    }
    if !is_sha256_hex(field_str(object, "capturedSha256", context)?) {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.capturedSha256 is not SHA-256 hex"
        )));
    }
    for key in ["emittedStdout", "emittedStderr"] {
        let emitted = field_str(object, key, context)?;
        if emitted.chars().count() > MAX_EMITTED_CHARS {
            return Err(HarnessError::EvidenceSchema(format!(
                "{context}.{key} exceeds the emitted cap"
            )));
        }
    }
    field_bool(object, "truncated", context)?;
    let internal_status = field_str(object, "internalStatus", context)?;
    if !INTERNAL_STATUSES.contains(&internal_status) {
        return Err(HarnessError::EvidenceSchema(format!(
            "{context}.internalStatus is outside the vocabulary"
        )));
    }
    Ok(())
}

fn validate_run_phase(values: &[Value], phase: &str) -> Result<(), HarnessError> {
    if values.len() != 3 {
        return Err(HarnessError::EvidenceSchema(format!(
            "{phase} must record exactly three runs"
        )));
    }
    for (index, value) in values.iter().enumerate() {
        validate_run_record(value, &format!("{phase}[{index}]"))?;
    }
    Ok(())
}

fn validate_execution(value: &Value) -> Result<(), HarnessError> {
    let object = require_keys(value, &EXECUTION_KEYS, "executionEvidence")?;
    if field_str(object, "sessionId", "executionEvidence")?.is_empty() {
        return Err(HarnessError::EvidenceSchema(
            "executionEvidence.sessionId must not be empty".to_owned(),
        ));
    }
    validate_command_spec(
        object.get("checkCommand").ok_or_else(|| {
            HarnessError::EvidenceSchema("executionEvidence.checkCommand missing".to_owned())
        })?,
        "executionEvidence.checkCommand",
    )?;
    if let Some(fix) = object.get("fixCommand") {
        if !fix.is_null() {
            validate_command_spec(fix, "executionEvidence.fixCommand")?;
        }
    }
    validate_run_phase(
        field_array(object, "redRuns", "executionEvidence")?,
        "executionEvidence.redRuns",
    )?;
    validate_run_phase(
        field_array(object, "greenRuns", "executionEvidence")?,
        "executionEvidence.greenRuns",
    )?;
    if !is_sha256_hex(field_str(object, "conditionsSha256", "executionEvidence")?) {
        return Err(HarnessError::EvidenceSchema(
            "executionEvidence.conditionsSha256 is not SHA-256 hex".to_owned(),
        ));
    }
    let verdict = field_str(object, "verdict", "executionEvidence")?;
    if !VERDICTS.contains(&verdict) {
        return Err(HarnessError::EvidenceSchema(
            "executionEvidence.verdict is outside the vocabulary".to_owned(),
        ));
    }
    validate_string_array(
        field_array(object, "unknowns", "executionEvidence")?,
        "executionEvidence.unknowns",
    )
}

/// Structurally validates a document against the frozen evidence shapes.
pub fn validate_evidence_document(document: &Value) -> Result<(), HarnessError> {
    let object = require_keys(document, &DOCUMENT_KEYS, "evidenceDocument")?;
    if field_str(object, "contractVersion", "evidenceDocument")? != CONTRACT_VERSION {
        return Err(HarnessError::InvalidContractVersion);
    }
    let commands = field_array(object, "commandEvidence", "evidenceDocument")?;
    for (index, value) in commands.iter().enumerate() {
        let context = format!("evidenceDocument.commandEvidence[{index}]");
        let item = require_keys(value, &COMMAND_EVIDENCE_KEYS, &context)?;
        field_str(item, "command", &context)?;
        field_i64(item, "exitCode", &context)?;
        field_str(item, "logPath", &context)?;
        field_u64(item, "logBytes", &context)?;
        if !is_sha256_hex(field_str(item, "logSha256", &context)?) {
            return Err(HarnessError::EvidenceSchema(format!(
                "{context}.logSha256 is not SHA-256 hex"
            )));
        }
    }
    validate_execution(object.get("executionEvidence").ok_or_else(|| {
        HarnessError::EvidenceSchema("evidenceDocument.executionEvidence missing".to_owned())
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{
        evidence::RunRecord,
        repro::{CommandProvenance, RunnerKind},
        status::{InternalCheckStatus, Verdict},
    };

    fn run(index: u32, status: InternalCheckStatus) -> RunRecord {
        RunRecord {
            runner_absolute_path: r"C:\bin\cargo.exe".to_owned(),
            argv: vec!["cargo".to_owned(), "test".to_owned()],
            environment_keys: vec!["PATH".to_owned()],
            timeout_seconds: 120,
            spawn_index: index,
            captured_sha256: "0".repeat(64),
            emitted_stdout: String::new(),
            emitted_stderr: String::new(),
            truncated: false,
            internal_status: status,
        }
    }

    fn evidence() -> ExecutionEvidence {
        let mut red = Vec::new();
        let mut green = Vec::new();
        for index in 1..=3 {
            red.push(run(index, InternalCheckStatus::VerifiedRed));
            green.push(run(index + 3, InternalCheckStatus::VerifiedGreen));
        }
        ExecutionEvidence {
            session_id: "session-1".to_owned(),
            check_command: CommandSpec {
                runner: RunnerKind::CargoTest,
                argv: vec!["cargo".to_owned(), "test".to_owned()],
                command_provenance: CommandProvenance::Template,
            },
            fix_command: None,
            red_runs: red,
            green_runs: green,
            conditions_sha256: "1".repeat(64),
            verdict: Verdict::FixProven,
            unknowns: Vec::new(),
        }
    }

    #[test]
    fn generated_document_validates_and_is_byte_stable() {
        let document = evidence_document(&evidence(), &[]);
        validate_evidence_document(&document).expect("frozen shape");
        let first = evidence_json_bytes(&document).expect("bytes");
        let second = evidence_json_bytes(&document).expect("bytes");
        assert_eq!(first, second);
        assert!(!first.ends_with(b"\n"));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let mut document = evidence_document(&evidence(), &[]);
        document
            .as_object_mut()
            .expect("object")
            .insert("extra".to_owned(), json!(1));
        assert_eq!(
            validate_evidence_document(&document),
            Err(HarnessError::EvidenceSchema(
                "evidenceDocument has unknown key extra".to_owned()
            ))
        );
    }
}
