#![forbid(unsafe_code)]

//! End-to-end deterministic orchestration over injected ports.

use crate::contracts::config::Config;

use crate::core::error::PipelineError;
use crate::core::ports::{DigestPort, IngestInput, IngestPort, ProofPort, ReproPort, StateStore};
use crate::core::session::{PipelineStage, SessionSnapshot};
use crate::core::validation::{ARTIFACT_BYTES, sha256_bytes, validate_config};
use crate::state::plan::AtomicWritePlan;

pub struct Pipeline<I, D, R, P, S> {
    ingest: I,
    digest: D,
    repro: R,
    proof: P,
    store: S,
    config: Config,
}

pub struct PipelineOutcome {
    pub snapshot: SessionSnapshot,
}

impl PipelineOutcome {
    #[must_use]
    pub fn status(&self) -> crate::contracts::status::Verdict {
        self.snapshot.canonical_status()
    }

    #[must_use]
    pub fn into_snapshot(self) -> SessionSnapshot {
        self.snapshot
    }
}

impl<I, D, R, P, S> Pipeline<I, D, R, P, S>
where
    I: IngestPort,
    D: DigestPort,
    R: ReproPort,
    P: ProofPort,
    S: StateStore,
{
    pub fn new(
        ingest: I,
        digest: D,
        repro: R,
        proof: P,
        store: S,
        config: Config,
    ) -> Result<Self, PipelineError> {
        validate_config(&config)?;
        Ok(Self {
            ingest,
            digest,
            repro,
            proof,
            store,
            config,
        })
    }

    /// Runs raw artifact through brief, reproduction, and proof without a
    /// human-mediated step. Tainted and unsupported inputs terminate honestly.
    pub fn run(&self, input: IngestInput) -> Result<PipelineOutcome, PipelineError> {
        if input.artifact_id.is_empty() || input.bytes.len() as u64 > ARTIFACT_BYTES {
            return Err(PipelineError::InvalidArtifact);
        }
        let ingested = self.ingest.ingest(&input)?;
        if ingested.descriptor.artifact_id != input.artifact_id {
            return Err(PipelineError::InvalidArtifact);
        }
        let candidate = SessionSnapshot::new(ingested.descriptor.clone(), ingested.events.clone())?;

        if let Some(existing) = self.store.load(&candidate.session_id)? {
            if existing.descriptor != candidate.descriptor || existing.events != candidate.events {
                return Err(PipelineError::InvalidArtifact);
            }
            return self.continue_snapshot(existing);
        }

        self.persist(&candidate)?;
        self.continue_snapshot(candidate)
    }

    /// Continues a persisted session from its current deterministic stage.
    pub fn resume(&self, session_id: &str) -> Result<PipelineOutcome, PipelineError> {
        let snapshot = self
            .store
            .load(session_id)?
            .ok_or(PipelineError::StoreFailure)?;
        self.continue_snapshot(snapshot)
    }

    /// Clears taint escalation state only. Execution policy remains unchanged.
    pub fn reset(&self, session_id: &str) -> Result<PipelineOutcome, PipelineError> {
        let mut snapshot = self
            .store
            .load(session_id)?
            .ok_or(PipelineError::StoreFailure)?;
        snapshot.reset_taint();
        snapshot.validate()?;
        self.persist(&snapshot)?;
        Ok(PipelineOutcome { snapshot })
    }

    fn continue_snapshot(
        &self,
        mut snapshot: SessionSnapshot,
    ) -> Result<PipelineOutcome, PipelineError> {
        if snapshot.is_final() {
            return Ok(PipelineOutcome { snapshot });
        }

        if snapshot.stage == PipelineStage::Ingested {
            let output = self.digest.digest(&crate::core::ports::DigestInput {
                descriptor: &snapshot.descriptor,
                events: &snapshot.events,
                config: &self.config,
            })?;
            snapshot.apply_digest(output, self.config.brief_token_budget)?;
            self.persist(&snapshot)?;
            if snapshot.is_final() {
                return Ok(PipelineOutcome { snapshot });
            }
        }

        if snapshot.stage == PipelineStage::Briefed {
            let digest = snapshot
                .digest
                .as_ref()
                .ok_or(PipelineError::InvalidStage)?;
            let output = self.repro.create(&crate::core::ports::ReproInput {
                descriptor: &snapshot.descriptor,
                digest,
                config: &self.config,
            })?;
            snapshot.apply_repro(output)?;
            self.persist(&snapshot)?;
        }

        if snapshot.stage == PipelineStage::ReproReady {
            let spec = snapshot.repro.as_ref().ok_or(PipelineError::InvalidStage)?;
            let output = self.proof.verify(&crate::core::ports::ProofInput {
                descriptor: &snapshot.descriptor,
                spec,
            })?;
            snapshot.apply_proof(output)?;
            self.persist(&snapshot)?;
        }

        Ok(PipelineOutcome { snapshot })
    }

    fn persist(&self, snapshot: &SessionSnapshot) -> Result<(), PipelineError> {
        let expected_existing_sha256 = match self.store.load(&snapshot.session_id)? {
            Some(current) => Some(sha256_bytes(&current.serialized_state_bytes()?)),
            None => None,
        };
        let plan = AtomicWritePlan::for_snapshot(snapshot, expected_existing_sha256)?;
        self.store.store(snapshot, plan)
    }
}
