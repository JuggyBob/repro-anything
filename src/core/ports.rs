#![forbid(unsafe_code)]

//! Dependency-inversion ports for the deterministic analysis pipeline.

use crate::contracts::config::Config;
use crate::contracts::digest::DigestResult;
use crate::contracts::evidence::ExecutionEvidence;
use crate::contracts::model::{AdapterId, ArtifactDescriptor, NormalizedEvent};
use crate::contracts::repro::ReproSpec;
use crate::contracts::status::BriefStatus;

use crate::core::error::PipelineError;
use crate::core::session::SessionSnapshot;
use crate::state::plan::AtomicWritePlan;

pub struct IngestInput {
    pub artifact_id: String,
    pub adapter: Option<AdapterId>,
    pub bytes: Vec<u8>,
}

pub struct IngestOutput {
    pub descriptor: ArtifactDescriptor,
    pub events: Vec<NormalizedEvent>,
}

pub trait IngestPort {
    fn ingest(&self, input: &IngestInput) -> Result<IngestOutput, PipelineError>;
}

pub struct DigestInput<'a> {
    pub descriptor: &'a ArtifactDescriptor,
    pub events: &'a [NormalizedEvent],
    pub config: &'a Config,
}

pub struct DigestOutput {
    pub digest: DigestResult,
    pub brief_status: BriefStatus,
    pub token_count: u32,
    pub unknowns: Vec<String>,
}

pub trait DigestPort {
    fn digest(&self, input: &DigestInput<'_>) -> Result<DigestOutput, PipelineError>;
}

pub struct ReproInput<'a> {
    pub descriptor: &'a ArtifactDescriptor,
    pub digest: &'a DigestResult,
    pub config: &'a Config,
}

pub struct ReproOutput {
    pub spec: ReproSpec,
    pub unknowns: Vec<String>,
}

pub trait ReproPort {
    fn create(&self, input: &ReproInput<'_>) -> Result<ReproOutput, PipelineError>;
}

pub struct ProofInput<'a> {
    pub descriptor: &'a ArtifactDescriptor,
    pub spec: &'a ReproSpec,
}

pub struct ProofOutput {
    pub evidence: ExecutionEvidence,
}

pub trait ProofPort {
    fn verify(&self, input: &ProofInput<'_>) -> Result<ProofOutput, PipelineError>;
}

/// Storage is represented as an atomic plan, not ambient filesystem access.
pub trait StateStore {
    fn load(&self, session_id: &str) -> Result<Option<SessionSnapshot>, PipelineError>;
    fn store(&self, snapshot: &SessionSnapshot, plan: AtomicWritePlan)
    -> Result<(), PipelineError>;
    fn list(&self) -> Result<Vec<String>, PipelineError>;
}
