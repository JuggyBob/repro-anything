#![forbid(unsafe_code)]

//! Atomic-write plans. No ambient filesystem capability is used here.

use crate::core::error::PipelineError;
use crate::core::session::SessionSnapshot;
use crate::core::validation::{
    WORKSPACE_MODE, is_contained_relative_path, is_session_id, is_sha256_hex, sha256_bytes,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicWrite {
    pub final_relative_path: String,
    pub temporary_relative_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicWritePlan {
    pub session_id: String,
    pub workspace_mode: u32,
    pub file_mode: u32,
    pub state_sha256: String,
    pub expected_existing_sha256: Option<String>,
    pub writes: Vec<AtomicWrite>,
}

impl AtomicWritePlan {
    pub fn for_snapshot(
        snapshot: &SessionSnapshot,
        expected_existing_sha256: Option<String>,
    ) -> Result<Self, PipelineError> {
        snapshot.validate()?;
        if let Some(expected) = &expected_existing_sha256 {
            if !is_sha256_hex(expected) {
                return Err(PipelineError::StoreFailure);
            }
        }
        let bytes = snapshot.serialized_state_bytes()?;
        let state_sha256 = sha256_bytes(&bytes);
        let final_relative_path = format!(".repro/sessions/{}/state.json", snapshot.session_id);
        let temporary_relative_path = format!(
            ".repro/sessions/{}/.state.json.tmp-{}",
            snapshot.session_id,
            &state_sha256[..16]
        );
        let plan = Self {
            session_id: snapshot.session_id.clone(),
            workspace_mode: WORKSPACE_MODE,
            file_mode: 0o600,
            state_sha256,
            expected_existing_sha256,
            writes: vec![AtomicWrite {
                final_relative_path,
                temporary_relative_path,
                bytes,
            }],
        };
        plan.validate()?;
        Ok(plan)
    }

    pub fn validate(&self) -> Result<(), PipelineError> {
        if !is_session_id(&self.session_id)
            || self.workspace_mode != WORKSPACE_MODE
            || self.file_mode != 0o600
            || !is_sha256_hex(&self.state_sha256)
            || self
                .expected_existing_sha256
                .as_ref()
                .is_some_and(|expected| !is_sha256_hex(expected))
            || self.writes.len() != 1
        {
            return Err(PipelineError::StoreFailure);
        }
        let write = &self.writes[0];
        let expected_final = format!(".repro/sessions/{}/state.json", self.session_id);
        let expected_temporary = format!(
            ".repro/sessions/{}/.state.json.tmp-{}",
            self.session_id,
            &self.state_sha256[..16]
        );
        if write.final_relative_path != expected_final
            || write.temporary_relative_path != expected_temporary
            || !is_contained_relative_path(&write.final_relative_path)
            || !is_contained_relative_path(&write.temporary_relative_path)
            || sha256_bytes(&write.bytes) != self.state_sha256
        {
            return Err(PipelineError::StoreFailure);
        }
        Ok(())
    }

    #[must_use]
    pub fn state_bytes(&self) -> &[u8] {
        self.writes
            .first()
            .map_or(&[], |write| write.bytes.as_slice())
    }
}
