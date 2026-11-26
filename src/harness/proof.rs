#![forbid(unsafe_code)]

//! Structured proof orchestration over injected ports only.
//!
//! This module composes the repro foundation's deterministic 3/3 planner and
//! executor with the harness hash guards and the frozen evidence shape. It
//! never spawns a process, opens a socket, reads a clock, or generates random
//! data; the caller supplies the [`CheckRunner`] and the [`CommandPolicy`].

use crate::contracts::evidence::{CommandEvidence, ExecutionEvidence};
use crate::contracts::repro::ReproSpec;
use crate::harness::error::HarnessError;
use crate::harness::evidence::{evidence_document, validate_evidence_document};
use crate::harness::hash::{HashGuards, guard_conditions};
use crate::repro::CommandPolicy;
use crate::repro::proof::{
    CheckRunner, ProofConditionsInput, ProofPlan, execute_proof, plan_proof,
};

/// Complete request for one guarded structured proof.
#[derive(Clone, Debug)]
pub struct GuardedProofRequest<'a> {
    pub spec: &'a ReproSpec,
    pub conditions: ProofConditionsInput,
    pub injection_signals: &'a [String],
    pub policy: &'a dyn CommandPolicy,
    pub guards: &'a HashGuards,
    pub artifact_bytes: &'a [u8],
    pub generated_test: &'a str,
    pub command_evidence: &'a [CommandEvidence],
}

/// Everything produced by one guarded structured proof.
#[derive(Clone, Debug)]
pub struct ProofOutcome {
    pub plan: ProofPlan,
    pub evidence: ExecutionEvidence,
    pub document: serde_json::Value,
}

/// Plans and executes exactly three red and three green observations through
/// the injected runner, applying all four hash guards and validating the
/// resulting evidence against the frozen schema before it is returned.
pub fn execute_guarded_proof(
    request: &GuardedProofRequest<'_>,
    runner: &mut dyn CheckRunner,
) -> Result<ProofOutcome, HarnessError> {
    request
        .guards
        .verify_inputs(request.artifact_bytes, request.spec, request.generated_test)?;

    // The caller-injected policy remains the sole command-authority input.
    let plan = plan_proof(
        request.spec,
        request.conditions.clone(),
        request.injection_signals,
        request.policy,
    )
    .map_err(|error| HarnessError::ReproFailed(error.to_string()))?;

    guard_conditions(&plan.conditions, &request.guards.conditions_sha256)?;
    request
        .guards
        .verify_conditions_value(&plan.conditions_sha256)?;

    let evidence = execute_proof(&plan, runner)
        .map_err(|error| HarnessError::ReproFailed(error.to_string()))?;
    let document = evidence_document(&evidence, request.command_evidence);
    validate_evidence_document(&document)?;

    Ok(ProofOutcome {
        plan,
        evidence,
        document,
    })
}
