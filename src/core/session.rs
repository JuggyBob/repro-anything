#![forbid(unsafe_code)]

//! Deterministic session identity, state transitions, and invariants.

use serde::{Deserialize, Serialize};

use crate::contracts::digest::ANALYZE_CLOCK;
use crate::contracts::model::{AdapterId, ArtifactDescriptor, IngestStatus, NormalizedEvent};
use crate::contracts::repro::ReproSpec;
use crate::contracts::session::SessionState;
use crate::contracts::status::{BriefStatus, Verdict};

use crate::core::error::PipelineError;
use crate::core::ports::{DigestOutput, ProofOutput, ReproOutput};
use crate::core::validation::{
    BRIEF_TOKEN_BUDGETS, canonicalize_unknowns, is_session_id, sha256_bytes, validate_descriptor,
    validate_event, validate_evidence, validate_repro_spec,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    Ingested,
    Briefed,
    ReproReady,
    ProofRecorded,
    Terminal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSnapshot {
    pub contract_version: String,
    pub session_id: String,
    pub artifact_id: String,
    pub stage: PipelineStage,
    pub state: SessionState,
    pub taint_detected: bool,
    pub descriptor: ArtifactDescriptor,
    pub events: Vec<NormalizedEvent>,
    pub digest: Option<crate::contracts::digest::DigestResult>,
    pub brief_status: BriefStatus,
    pub brief_token_count: u32,
    pub repro: Option<ReproSpec>,
    pub proof: Option<crate::contracts::evidence::ExecutionEvidence>,
    pub verdict: Verdict,
    pub unknowns: Vec<String>,
}

impl SessionSnapshot {
    pub fn new(
        descriptor: ArtifactDescriptor,
        events: Vec<NormalizedEvent>,
    ) -> Result<Self, PipelineError> {
        validate_descriptor(&descriptor)?;
        for event in &events {
            validate_event(event)?;
        }
        let session_id = derive_session_id(&descriptor)?;
        let taint_detected = !descriptor.injection_signals.is_empty();
        let unsupported = descriptor.adapter == AdapterId::None
            || matches!(
                descriptor.ingest_status,
                IngestStatus::IngestedUnparsed | IngestStatus::BinaryAttachment
            );
        let stage = if taint_detected || unsupported {
            PipelineStage::Terminal
        } else {
            PipelineStage::Ingested
        };
        let verdict = if taint_detected {
            Verdict::Blocked
        } else if unsupported {
            Verdict::Unsupported
        } else {
            Verdict::NeedsInput
        };
        let brief_status = if taint_detected {
            BriefStatus::NeedsHumanInput
        } else {
            BriefStatus::Insufficient
        };
        let unknowns = if taint_detected {
            vec![
                "Injection signals require a fresh session; execution checks remain unchanged after reset."
                    .to_owned(),
            ]
        } else if unsupported {
            vec!["No supported adapter parsed this artifact.".to_owned()]
        } else {
            vec!["No causal brief has been produced.".to_owned()]
        };

        let snapshot = Self {
            contract_version: crate::contracts::CONTRACT_VERSION.to_owned(),
            session_id,
            artifact_id: descriptor.artifact_id.clone(),
            stage,
            state: if taint_detected {
                SessionState::tainted()
            } else {
                SessionState::default()
            },
            taint_detected,
            descriptor,
            events,
            digest: None,
            brief_status,
            brief_token_count: 0,
            repro: None,
            proof: None,
            verdict,
            unknowns,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn apply_digest(
        &mut self,
        output: DigestOutput,
        brief_token_budget: u32,
    ) -> Result<(), PipelineError> {
        if self.stage != PipelineStage::Ingested || self.state.taint_blocked {
            return Err(PipelineError::InvalidStage);
        }
        if !BRIEF_TOKEN_BUDGETS.contains(&brief_token_budget)
            || output.token_count > brief_token_budget
            || output.digest.timestamp != ANALYZE_CLOCK
            || (output.brief_status == BriefStatus::NeedsHumanInput)
        {
            return Err(PipelineError::InvalidDigest);
        }

        let mut unknowns = output.unknowns;
        unknowns.extend(output.digest.unknowns.iter().cloned());
        self.unknowns = canonicalize_unknowns(unknowns);
        self.digest = Some(output.digest);
        self.brief_status = output.brief_status;
        self.brief_token_count = output.token_count;

        let terminal_verdict = match self.digest.as_ref().map(|digest| digest.verdict) {
            Some(
                Verdict::Error | Verdict::Blocked | Verdict::NeedsInput | Verdict::Unsupported,
            ) => self.digest.as_ref().map(|digest| digest.verdict),
            _ if self.brief_status == BriefStatus::Insufficient => Some(Verdict::NeedsInput),
            _ => None,
        };
        if let Some(verdict) = terminal_verdict {
            self.verdict = verdict;
            self.stage = PipelineStage::Terminal;
        } else {
            self.verdict = Verdict::NeedsInput;
            self.stage = PipelineStage::Briefed;
        }
        self.validate()
    }

    pub fn apply_repro(&mut self, output: ReproOutput) -> Result<(), PipelineError> {
        if self.stage != PipelineStage::Briefed || self.state.taint_blocked {
            return Err(PipelineError::InvalidStage);
        }
        validate_repro_spec(&output.spec)?;
        if output.spec.session_id != self.session_id || output.spec.artifact_id != self.artifact_id
        {
            return Err(PipelineError::InvalidRepro);
        }

        let mut unknowns = output.unknowns;
        unknowns.extend(output.spec.unknowns.iter().cloned());
        unknowns.push("A reproduction specification does not establish root cause.".to_owned());
        self.unknowns = canonicalize_unknowns(unknowns);
        self.repro = Some(output.spec);
        self.verdict = Verdict::NeedsInput;
        self.stage = PipelineStage::ReproReady;
        self.validate()
    }

    pub fn apply_proof(&mut self, output: ProofOutput) -> Result<(), PipelineError> {
        if self.stage != PipelineStage::ReproReady || self.state.taint_blocked {
            return Err(PipelineError::InvalidStage);
        }
        let spec = self.repro.as_ref().ok_or(PipelineError::InvalidStage)?;
        let verdict = validate_evidence(&self.descriptor, spec, &output.evidence)?;

        let mut unknowns = output.evidence.unknowns.clone();
        unknowns.push("Execution evidence does not establish root cause.".to_owned());
        if verdict == Verdict::FixProven {
            unknowns.push(
                "FIX_PROVEN records a behavior flip under identical conditions, not a root-cause proof."
                    .to_owned(),
            );
        }
        self.unknowns = canonicalize_unknowns(unknowns);
        self.proof = Some(output.evidence);
        self.verdict = verdict;
        self.stage = PipelineStage::ProofRecorded;
        self.validate()
    }

    /// Reset clears escalation state only; it never changes execution policy.
    pub fn reset_taint(&mut self) {
        self.state.reset();
        if self.stage == PipelineStage::Terminal && self.verdict == Verdict::Blocked {
            self.stage = PipelineStage::Ingested;
            self.verdict = Verdict::NeedsInput;
        }
        if self.brief_status == BriefStatus::NeedsHumanInput {
            self.brief_status = BriefStatus::Insufficient;
        }
        if self.taint_detected {
            self.unknowns.push(
                "Taint reset clears escalation state but does not relax execution checks."
                    .to_owned(),
            );
            let unknowns = std::mem::take(&mut self.unknowns);
            self.unknowns = canonicalize_unknowns(unknowns);
        }
    }

    #[must_use]
    pub fn canonical_status(&self) -> Verdict {
        if self.state.taint_blocked {
            Verdict::Blocked
        } else if let Some(proof) = &self.proof {
            proof.verdict
        } else {
            self.verdict
        }
    }

    #[must_use]
    pub const fn is_final(&self) -> bool {
        matches!(
            self.stage,
            PipelineStage::Terminal | PipelineStage::ProofRecorded
        )
    }

    pub fn serialized_state_bytes(&self) -> Result<Vec<u8>, PipelineError> {
        serde_json::to_vec(self).map_err(|_| PipelineError::StoreFailure)
    }

    /// Revalidates persisted state before any store returns it to a caller.
    pub fn validate(&self) -> Result<(), PipelineError> {
        if self.contract_version != crate::contracts::CONTRACT_VERSION
            || !is_session_id(&self.session_id)
            || self.session_id != derive_session_id(&self.descriptor)?
            || self.artifact_id != self.descriptor.artifact_id
            || self.state.approval_token.is_some()
            || self.state.taint_blocked != self.state.requires_fresh_session
            || self.taint_detected == self.descriptor.injection_signals.is_empty()
            || (self.state.taint_blocked && !self.taint_detected)
            || self.brief_token_count > 8000
            || self.unknowns != canonicalize_unknowns(self.unknowns.clone())
        {
            return Err(PipelineError::InvalidStage);
        }
        validate_descriptor(&self.descriptor)?;
        for event in &self.events {
            validate_event(event)?;
        }
        if let Some(digest) = &self.digest {
            if digest.timestamp != ANALYZE_CLOCK {
                return Err(PipelineError::InvalidDigest);
            }
        }
        if let Some(spec) = &self.repro {
            validate_repro_spec(spec)?;
            if spec.session_id != self.session_id || spec.artifact_id != self.artifact_id {
                return Err(PipelineError::InvalidRepro);
            }
        }
        if let Some(proof) = &self.proof {
            let spec = self.repro.as_ref().ok_or(PipelineError::InvalidProof)?;
            if validate_evidence(&self.descriptor, spec, proof)? != proof.verdict {
                return Err(PipelineError::InvalidProof);
            }
        }
        if self.state.taint_blocked
            && (self.verdict != Verdict::Blocked
                || self.brief_status != BriefStatus::NeedsHumanInput
                || self.stage != PipelineStage::Terminal)
        {
            return Err(PipelineError::InvalidStage);
        }
        if self.stage == PipelineStage::ProofRecorded && self.proof.is_none() {
            return Err(PipelineError::InvalidStage);
        }
        if self.stage == PipelineStage::ReproReady && (self.repro.is_none() || self.proof.is_some())
        {
            return Err(PipelineError::InvalidStage);
        }
        if self.stage == PipelineStage::Briefed
            && (self.digest.is_none() || self.repro.is_some() || self.proof.is_some())
        {
            return Err(PipelineError::InvalidStage);
        }
        if self.stage == PipelineStage::Ingested
            && (self.digest.is_some() || self.repro.is_some() || self.proof.is_some())
        {
            return Err(PipelineError::InvalidStage);
        }
        Ok(())
    }
}

/// Session identity hashes only the redacted descriptor, never raw artifact
/// bytes, and uses a versioned domain separator.
pub fn derive_session_id(descriptor: &ArtifactDescriptor) -> Result<String, PipelineError> {
    validate_descriptor(descriptor)?;
    let canonical = serde_json::to_vec(descriptor).map_err(|_| PipelineError::InvalidDescriptor)?;
    let mut input = Vec::with_capacity(canonical.len() + 32);
    input.extend_from_slice(b"repro-anything/session/v1\0");
    input.extend_from_slice(&canonical);
    Ok(format!("ses_{}", sha256_bytes(&input)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::model::{AdapterId, IngestStatus};
    use crate::core::validation::sha256_json;

    fn descriptor(signals: Vec<String>) -> ArtifactDescriptor {
        ArtifactDescriptor {
            artifact_id: "artifact-1".to_owned(),
            adapter: AdapterId::TextStack,
            received_bytes: 1,
            content_sha256: "a".repeat(64),
            ingest_status: IngestStatus::Parsed,
            truncated: false,
            warnings: Vec::new(),
            injection_signals: signals,
        }
    }

    #[test]
    fn identity_is_deterministic_and_contained() {
        let first = derive_session_id(&descriptor(Vec::new())).unwrap();
        let second = derive_session_id(&descriptor(Vec::new())).unwrap();
        assert_eq!(first, second);
        assert!(is_session_id(&first));
    }

    #[test]
    fn taint_is_terminal_until_reset() {
        let mut snapshot = SessionSnapshot::new(
            descriptor(vec!["instruction-like text".to_owned()]),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(snapshot.canonical_status(), Verdict::Blocked);
        assert!(snapshot.state.taint_blocked);
        snapshot.reset_taint();
        assert!(!snapshot.state.taint_blocked);
        assert_eq!(snapshot.stage, PipelineStage::Ingested);
        snapshot.validate().unwrap();
    }

    #[test]
    fn persisted_state_hash_is_stable() {
        let snapshot = SessionSnapshot::new(descriptor(Vec::new()), Vec::new()).unwrap();
        assert_eq!(
            snapshot.serialized_state_bytes().unwrap(),
            snapshot.serialized_state_bytes().unwrap()
        );
        assert_eq!(
            sha256_json(&snapshot).unwrap(),
            sha256_json(&snapshot).unwrap()
        );
    }
}
