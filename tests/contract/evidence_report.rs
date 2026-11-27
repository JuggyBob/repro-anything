#![forbid(unsafe_code)]

//! Evidence and report formats, including the JCS handoff fingerprint object.

use crate::helpers::{contains_all, field, json, read_repo, string_array};

#[test]
fn command_evidence_requires_command_exit_log_path_bytes_and_hash() {
    let evidence = json("contracts/evidence-format.json");
    let command = field(&evidence, "commandEvidence");
    assert_eq!(
        string_array(command, "required"),
        vec!["command", "exitCode", "logPath", "logBytes", "logSha256"]
    );
    let props = field(command, "properties");
    assert_eq!(field(field(props, "logBytes"), "minimum").as_u64(), Some(0));
    assert_eq!(
        field(field(props, "logSha256"), "pattern").as_str(),
        Some("^[a-f0-9]{64}$")
    );
    assert_eq!(
        command
            .get("additionalProperties")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    let constraints = field(&evidence, "logConstraints");
    assert_eq!(field(constraints, "maxLines").as_u64(), Some(200));
    assert_eq!(
        constraints.get("sanitized").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        constraints
            .get("forbiddenImplementationContent")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
}

#[test]
fn handoff_fingerprint_object_is_jcs_ordered() {
    let evidence = json("contracts/evidence-format.json");
    let fingerprint = field(&evidence, "handoffFingerprint");
    assert_eq!(field(fingerprint, "algorithm").as_str(), Some("SHA-256"));
    assert_eq!(
        field(fingerprint, "canonicalization").as_str(),
        Some("RFC 8785 JCS")
    );
    assert_eq!(
        string_array(fingerprint, "object"),
        vec!["commands", "exitCodes", "logPaths", "logBytes"]
    );
    let decision = read_repo("tests/fixtures/setup/DECISION-015.md");
    contains_all(
        &decision,
        &["The canonical object key order is: `commands`, `exitCodes`, `logBytes`, `logPaths`."],
    );
}

#[test]
fn execution_evidence_records_three_red_and_three_green_runs() {
    let evidence = json("contracts/evidence-format.json");
    let execution = field(&evidence, "executionEvidence");
    assert_eq!(
        string_array(execution, "required"),
        vec![
            "sessionId",
            "checkCommand",
            "redRuns",
            "greenRuns",
            "conditionsSha256",
            "verdict",
            "unknowns"
        ]
    );
    let props = field(execution, "properties");
    for side in ["redRuns", "greenRuns"] {
        let runs = field(props, side);
        assert_eq!(field(runs, "minItems").as_u64(), Some(3));
        assert_eq!(field(runs, "maxItems").as_u64(), Some(3));
    }
    assert_eq!(
        field(field(props, "conditionsSha256"), "pattern").as_str(),
        Some("^[a-f0-9]{64}$")
    );
    let verdicts = field(field(props, "verdict"), "enum")
        .as_array()
        .expect("verdict enum")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        verdicts,
        vec![
            "REPRODUCED",
            "NOT_REPRODUCED",
            "INCONCLUSIVE",
            "FIX_PROVEN",
            "ERROR",
            "BLOCKED",
            "NEEDS_INPUT",
            "UNSUPPORTED"
        ]
    );
}

#[test]
fn run_record_shape_and_execution_caps_are_frozen() {
    let evidence = json("contracts/evidence-format.json");
    let run = field(&evidence, "runRecord");
    assert_eq!(
        string_array(run, "required"),
        vec![
            "runnerAbsolutePath",
            "argv",
            "environmentKeys",
            "timeoutSeconds",
            "spawnIndex",
            "capturedSha256",
            "emittedStdout",
            "emittedStderr",
            "truncated",
            "internalStatus"
        ]
    );
    let props = field(run, "properties");
    assert_eq!(
        field(field(props, "timeoutSeconds"), "const").as_u64(),
        Some(120)
    );
    assert_eq!(
        field(field(props, "spawnIndex"), "minimum").as_u64(),
        Some(1)
    );
    assert_eq!(
        field(field(props, "spawnIndex"), "maximum").as_u64(),
        Some(20)
    );
    assert_eq!(
        field(field(props, "emittedStdout"), "maxLength").as_u64(),
        Some(8192)
    );
    assert_eq!(
        field(field(props, "emittedStderr"), "maxLength").as_u64(),
        Some(8192)
    );
    assert_eq!(
        field(field(props, "environmentKeys"), "description").as_str(),
        Some("Names only; never values")
    );
    assert_eq!(
        field(field(props, "internalStatus"), "enum")
            .as_array()
            .expect("internal status enum")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["verified_red", "verified_green", "flaky", "not_applicable"]
    );
}

#[test]
fn report_format_is_frozen_and_distinguishes_limitations_and_prerequisites() {
    let report = json("contracts/report-format.json");
    assert_eq!(field(&report, "contractVersion").as_str(), Some("1.0.0"));
    assert_eq!(
        string_array(&report, "required"),
        vec![
            "contractVersion",
            "canonicalStatus",
            "built",
            "verification",
            "limitations",
            "unsupportedKinds",
            "humanPrerequisites",
            "bugs"
        ]
    );
    assert_eq!(
        report.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        field(&report, "implementerVerdict").as_str(),
        Some("SELF_REPORT")
    );
    assert_eq!(
        field(&report, "independentTestVerdict").as_str(),
        Some("PASS")
    );
    let props = field(&report, "properties");
    let prereq = field(field(props, "humanPrerequisites"), "items");
    let prereq_props = field(prereq, "properties");
    assert_eq!(
        field(prereq_props, "status")
            .get("const")
            .and_then(|v| v.as_str()),
        Some("BLOCKED")
    );
    assert_eq!(string_array(prereq, "required"), vec!["status", "runbook"]);
}

#[test]
fn evidence_and_report_cross_reference_each_other() {
    let evidence = json("contracts/evidence-format.json");
    let report = json("contracts/report-format.json");
    let command = field(&evidence, "commandEvidence");
    let report_props = field(&report, "properties");
    let verification = field(report_props, "verification");
    assert_eq!(field(verification, "type").as_str(), Some("array"));
    let ref_value = field(field(verification, "items"), "$ref")
        .as_str()
        .unwrap();
    assert_eq!(ref_value, "evidence-format.json#/commandEvidence");
    assert_eq!(
        string_array(command, "required"),
        vec!["command", "exitCode", "logPath", "logBytes", "logSha256"]
    );
}
