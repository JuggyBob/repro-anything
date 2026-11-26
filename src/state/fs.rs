#![forbid(unsafe_code)]

//! Capability-rooted filesystem session store.
//!
//! All paths are produced by the deterministic atomic-write plan and then
//! passed through the single security `Workspace` containment guard. No
//! ambient filesystem access is used below this constructor.

use std::io::ErrorKind;
use std::sync::Arc;

use crate::core::error::PipelineError;
use crate::core::ports::StateStore;
use crate::core::session::SessionSnapshot;
use crate::core::validation::{is_session_id, sha256_bytes};
use crate::security::path::Workspace;

use crate::state::plan::AtomicWritePlan;

/// Session store rooted at the trusted 0700 workspace capability.
pub struct WorkspaceStateStore {
    workspace: Arc<Workspace>,
}

impl WorkspaceStateStore {
    #[must_use]
    pub fn new(workspace: Arc<Workspace>) -> Self {
        Self { workspace }
    }

    fn relative_state_path(session_id: &str) -> Result<String, PipelineError> {
        if !is_session_id(session_id) {
            return Err(PipelineError::StoreFailure);
        }
        Ok(format!(".repro/sessions/{session_id}/state.json"))
    }

    fn relative_session_dir(session_id: &str) -> Result<String, PipelineError> {
        if !is_session_id(session_id) {
            return Err(PipelineError::StoreFailure);
        }
        Ok(format!(".repro/sessions/{session_id}"))
    }

    fn read_existing(&self, session_id: &str) -> Result<Option<Vec<u8>>, PipelineError> {
        let relative = Self::relative_state_path(session_id)?;
        let contained = self
            .workspace
            .contain(&relative)
            .map_err(|_| PipelineError::StoreFailure)?;
        match self.workspace.dir().metadata(contained.as_path()) {
            Ok(_) => {
                let (bytes, truncated) = self
                    .workspace
                    .read_capped(&contained)
                    .map_err(|_| PipelineError::StoreFailure)?;
                if truncated {
                    return Err(PipelineError::StoreFailure);
                }
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(PipelineError::StoreFailure),
        }
    }
}

impl StateStore for WorkspaceStateStore {
    fn load(&self, session_id: &str) -> Result<Option<SessionSnapshot>, PipelineError> {
        let Some(bytes) = self.read_existing(session_id)? else {
            return Ok(None);
        };
        let snapshot: SessionSnapshot =
            serde_json::from_slice(&bytes).map_err(|_| PipelineError::StoreFailure)?;
        if snapshot.session_id != session_id {
            return Err(PipelineError::StoreFailure);
        }
        snapshot.validate()?;
        Ok(Some(snapshot))
    }

    fn store(
        &self,
        snapshot: &SessionSnapshot,
        plan: AtomicWritePlan,
    ) -> Result<(), PipelineError> {
        snapshot.validate()?;
        plan.validate()?;
        if plan.session_id != snapshot.session_id
            || plan.state_bytes() != snapshot.serialized_state_bytes()?
        {
            return Err(PipelineError::StoreFailure);
        }
        let existing = self.read_existing(&plan.session_id)?;
        match (&plan.expected_existing_sha256, existing) {
            (None, None) => {}
            (Some(expected), Some(bytes)) if &sha256_bytes(&bytes) == expected => {}
            _ => return Err(PipelineError::StoreFailure),
        }

        let directory = Self::relative_session_dir(&plan.session_id)?;
        let contained_directory = self
            .workspace
            .contain(&directory)
            .map_err(|_| PipelineError::StoreFailure)?;
        self.workspace
            .create_dir_all(&contained_directory)
            .map_err(|_| PipelineError::StoreFailure)?;

        let write = plan.writes.first().ok_or(PipelineError::StoreFailure)?;
        let temporary = self
            .workspace
            .contain(&write.temporary_relative_path)
            .map_err(|_| PipelineError::StoreFailure)?;
        let final_path = self
            .workspace
            .contain(&write.final_relative_path)
            .map_err(|_| PipelineError::StoreFailure)?;
        self.workspace
            .write(&temporary, &write.bytes)
            .map_err(|_| PipelineError::StoreFailure)?;
        if self.workspace.dir().metadata(final_path.as_path()).is_ok() {
            self.workspace
                .dir()
                .remove_file(final_path.as_path())
                .map_err(|_| PipelineError::StoreFailure)?;
        }
        let dir = self.workspace.dir();
        dir.rename(temporary.as_path(), dir, final_path.as_path())
            .map_err(|_| PipelineError::StoreFailure)?;
        Ok(())
    }

    fn list(&self) -> Result<Vec<String>, PipelineError> {
        let sessions = self
            .workspace
            .contain(".repro/sessions")
            .map_err(|_| PipelineError::StoreFailure)?;
        let entries = match self.workspace.dir().read_dir(sessions.as_path()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(PipelineError::StoreFailure),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| PipelineError::StoreFailure)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_session_id(&name) {
                ids.push(name);
            }
        }
        ids.sort();
        Ok(ids)
    }
}
