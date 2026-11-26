use crate::contracts::{
    model::{ArtifactDescriptor, NormalizedEvent},
    repro::{CommandProvenance, CommandSpec, Ddmin, ReproSpec, RunnerKind},
    session::SessionState,
};
use crate::repro::{
    MAX_GENERATED_FILE_BYTES,
    bisect::BisectPlan,
    ddmin::validate_ddmin,
    error::ReproError,
    generate::{failing_test_file, validate_relative_path},
    hash::truncate_utf8,
    signature::extract_signature,
};

const MAX_COMMAND_ARGS: usize = 64;
const MAX_COMMAND_ARG_BYTES: usize = 16 * 1024;
const MAX_COMMAND_BYTES: usize = 128 * 1024;
const MAX_ID_BYTES: usize = 256;
const MAX_UNKNOWNS: usize = 64;
const MAX_UNKNOWN_BYTES: usize = 512;

/// Security owns the implementation of this port. Repro only requires an
/// explicit decision; it does not duplicate catalogue or provenance checks.
pub trait CommandPolicy: std::fmt::Debug {
    fn validate(&self, command: &CommandSpec) -> Result<(), String>;

    /// Resolves a catalogue runner to its absolute path. The default keeps
    /// existing implementations compiling; the coordinating owner overrides
    /// this so each phase carries its own catalogue-resolved path.
    fn resolve_absolute_path(&self, _runner: RunnerKind) -> Option<String> {
        None
    }
}

/// Complete caller-owned input for deterministic `ReproSpec` construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproRequest {
    pub session_id: String,
    pub artifact: ArtifactDescriptor,
    pub events: Vec<NormalizedEvent>,
    pub check_command: CommandSpec,
    pub fix_command: Option<CommandSpec>,
    pub ddmin: Option<Ddmin>,
    pub bisect_plan: Option<BisectPlan>,
    pub unknowns: Vec<String>,
}

/// Parses the frozen JSON command shape. Artifact provenance has no contract
/// variant and is rejected before deserialization.
pub fn command_from_boundary(value: serde_json::Value) -> Result<CommandSpec, ReproError> {
    let object = value
        .as_object()
        .ok_or(ReproError::InvalidCommandBoundary)?;
    if object.len() != 3
        || !object.contains_key("runner")
        || !object.contains_key("argv")
        || !object.contains_key("commandProvenance")
    {
        return Err(ReproError::InvalidCommandBoundary);
    }
    let provenance = match object
        .get("commandProvenance")
        .and_then(serde_json::Value::as_str)
    {
        Some("artifact") => return Err(ReproError::ArtifactProvenanceRejected),
        Some("template") => CommandProvenance::Template,
        Some("caller") => CommandProvenance::Caller,
        _ => return Err(ReproError::InvalidCommandBoundary),
    };
    let runner: RunnerKind = serde_json::from_value(
        object
            .get("runner")
            .cloned()
            .ok_or(ReproError::InvalidCommandBoundary)?,
    )
    .map_err(|_| ReproError::InvalidCommandBoundary)?;
    let argv: Vec<String> = serde_json::from_value(
        object
            .get("argv")
            .cloned()
            .ok_or(ReproError::InvalidCommandBoundary)?,
    )
    .map_err(|_| ReproError::InvalidCommandBoundary)?;
    let command = CommandSpec {
        runner,
        argv,
        command_provenance: provenance,
    };
    validate_command_shape(&command)?;
    Ok(command)
}

/// Constructs the frozen spec without executing commands or touching disk.
pub fn build_repro_spec(
    request: ReproRequest,
    policy: &dyn CommandPolicy,
) -> Result<ReproSpec, ReproError> {
    validate_identifier(&request.session_id, ReproError::InvalidSessionId)?;
    validate_identifier(&request.artifact.artifact_id, ReproError::InvalidArtifactId)?;
    if !request.artifact.injection_signals.is_empty() {
        return Err(ReproError::Tainted(SessionState::tainted()));
    }

    let extraction = extract_signature(&request.artifact, &request.events)?;
    validate_command_shape(&request.check_command)?;
    policy
        .validate(&request.check_command)
        .map_err(ReproError::CommandRejected)?;
    if let Some(fix_command) = &request.fix_command {
        validate_command_shape(fix_command)?;
        policy
            .validate(fix_command)
            .map_err(ReproError::CommandRejected)?;
    }
    if let Some(record) = &request.ddmin {
        validate_ddmin(record)?;
    }

    let generated_file = failing_test_file(&extraction.signature)?;
    validate_relative_path(&generated_file.path)?;
    if generated_file.content.len() > MAX_GENERATED_FILE_BYTES {
        return Err(ReproError::GeneratedFileTooLarge);
    }

    let mut unknowns = extraction.unknowns;
    if request.fix_command.is_none() {
        unknowns.push("fix command was not supplied".to_owned());
    }
    if let Some(plan) = &request.bisect_plan {
        validate_bisect_plan(plan, &request.check_command)?;
        unknowns.extend(plan.unknowns.iter().cloned());
    }
    unknowns.extend(request.unknowns);
    let unknowns = normalize_unknowns(unknowns)?;

    Ok(ReproSpec {
        contract_version: crate::contracts::CONTRACT_VERSION.to_owned(),
        session_id: request.session_id,
        artifact_id: request.artifact.artifact_id,
        signature: extraction.signature,
        check_command: request.check_command,
        fix_command: request.fix_command,
        generated_files: vec![generated_file],
        ddmin: request.ddmin,
        bisect: request.bisect_plan.map(|plan| plan.contract_record()),
        unknowns,
    })
}

pub(crate) fn validate_command_shape(command: &CommandSpec) -> Result<(), ReproError> {
    if command.argv.is_empty() || command.argv.len() > MAX_COMMAND_ARGS {
        return Err(ReproError::InvalidCommandBoundary);
    }
    let mut total = 0_usize;
    for argument in &command.argv {
        if argument.len() > MAX_COMMAND_ARG_BYTES
            || argument.contains('\0')
            || argument.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(ReproError::InvalidCommandBoundary);
        }
        total = total.saturating_add(argument.len());
    }
    if total > MAX_COMMAND_BYTES {
        return Err(ReproError::InvalidCommandBoundary);
    }
    Ok(())
}

fn validate_identifier(value: &str, error: ReproError) -> Result<(), ReproError> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > MAX_ID_BYTES
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(error);
    }
    Ok(())
}

fn validate_bisect_plan(plan: &BisectPlan, command: &CommandSpec) -> Result<(), ReproError> {
    if plan.contract_version != crate::contracts::CONTRACT_VERSION
        || !plan.detached_worktree
        || !plan.temporary_worktree_required
        || !plan.hooks_disabled
        || !plan.remotes_disabled
        || !plan.submodules_disabled
        || !plan.network_disabled
        || !plan.script_outside_worktree
        || !plan.taint_gate
        || !plan.catalogue_validated
        || &plan.check_command != command
    {
        return Err(ReproError::InvalidConditions);
    }
    Ok(())
}

fn normalize_unknowns(unknowns: Vec<String>) -> Result<Vec<String>, ReproError> {
    if unknowns.len() > MAX_UNKNOWNS {
        return Err(ReproError::InvalidConditions);
    }
    let mut normalized = Vec::with_capacity(unknowns.len());
    for unknown in unknowns {
        let unknown = unknown.trim();
        if unknown.is_empty() || unknown.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(ReproError::InvalidConditions);
        }
        normalized.push(truncate_utf8(unknown, MAX_UNKNOWN_BYTES).to_owned());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::model::{AdapterId, IngestStatus};

    #[derive(Debug)]
    struct AcceptingPolicy;

    impl CommandPolicy for AcceptingPolicy {
        fn validate(&self, _command: &CommandSpec) -> Result<(), String> {
            Ok(())
        }
    }

    fn request() -> ReproRequest {
        ReproRequest {
            session_id: "session-1".to_owned(),
            artifact: ArtifactDescriptor {
                artifact_id: "artifact-1".to_owned(),
                adapter: AdapterId::TextStack,
                received_bytes: 10,
                content_sha256: "0".repeat(64),
                ingest_status: IngestStatus::Parsed,
                truncated: false,
                warnings: Vec::new(),
                injection_signals: Vec::new(),
            },
            events: vec![NormalizedEvent {
                timestamp: "1970-01-01T00:00:00Z".to_owned(),
                severity: "error".to_owned(),
                message: "assertion failed".to_owned(),
                source: "test-runner".to_owned(),
                trace_id: None,
                span_id: None,
                attributes: std::collections::BTreeMap::new(),
            }],
            check_command: CommandSpec {
                runner: RunnerKind::CargoTest,
                argv: vec!["cargo".to_owned(), "test".to_owned()],
                command_provenance: CommandProvenance::Template,
            },
            fix_command: None,
            ddmin: None,
            bisect_plan: None,
            unknowns: vec!["runtime unavailable".to_owned()],
        }
    }

    #[test]
    fn spec_is_deterministic_and_records_unknowns() {
        let first = build_repro_spec(request(), &AcceptingPolicy).expect("first spec");
        let second = build_repro_spec(request(), &AcceptingPolicy).expect("second spec");
        assert_eq!(first, second);
        assert_eq!(first.generated_files.len(), 1);
        assert!(
            first
                .unknowns
                .iter()
                .any(|value| value.contains("fix command"))
        );
    }

    #[test]
    fn boundary_rejects_artifact_provenance() {
        let value = serde_json::json!({
            "runner": "cargo-test",
            "argv": ["cargo", "test"],
            "commandProvenance": "artifact"
        });
        assert_eq!(
            command_from_boundary(value),
            Err(ReproError::ArtifactProvenanceRejected)
        );
    }
}
