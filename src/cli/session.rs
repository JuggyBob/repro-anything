#![forbid(unsafe_code)]

//! Contained session read/write helpers shared by every session-valued CLI
//! command. Session identifiers are validated before any path is constructed,
//! and all filesystem access goes through the single capability `Workspace`.

use crate::cli::error::CliError;
use crate::core::StateStore;
use crate::core::error::PipelineError;
use crate::core::session::SessionSnapshot;
use crate::core::validation::is_session_id;
use crate::security::path::Workspace;

fn state_path(session_id: &str) -> Result<String, CliError> {
    if !is_session_id(session_id) {
        return Err(CliError::Refused("path_rejected"));
    }
    Ok(format!(".repro/sessions/{session_id}/state.json"))
}

fn directory_path(session_id: &str) -> Result<String, CliError> {
    if !is_session_id(session_id) {
        return Err(CliError::Refused("path_rejected"));
    }
    Ok(format!(".repro/sessions/{session_id}"))
}

/// Load and revalidate a persisted session. When pipeline-core injects its
/// containment-checked store, that is authoritative; the contained disk path
/// remains the fallback for standalone invocations with no injected store.
/// Invalid or tainted state is never returned as a usable session.
pub fn load(
    workspace: &Workspace,
    session_id: &str,
    store: Option<&(dyn StateStore + Send + Sync)>,
) -> Result<SessionSnapshot, CliError> {
    if !is_session_id(session_id) {
        return Err(CliError::Refused("path_rejected"));
    }
    if let Some(store) = store {
        let loaded = store.load(session_id).map_err(|error| match error {
            PipelineError::NeedsInput | PipelineError::StoreFailure => {
                CliError::NeedsInput("session_not_found")
            }
            PipelineError::PoisonedStore => CliError::Error("session_store_unavailable"),
            _ => CliError::Error("invalid_session_state"),
        })?;
        let Some(snapshot) = loaded else {
            return Err(CliError::NeedsInput("session_not_found"));
        };
        if snapshot.session_id != session_id {
            return Err(CliError::Error("invalid_session_state"));
        }
        snapshot
            .validate()
            .map_err(|_| CliError::Error("invalid_session_state"))?;
        return Ok(snapshot);
    }
    let relative = state_path(session_id)?;
    let contained = workspace
        .contain(&relative)
        .map_err(|error| CliError::from_security(&error))?;
    let (bytes, truncated) = workspace
        .read_capped(&contained)
        .map_err(|error| CliError::from_security(&error))?;
    if truncated {
        return Err(CliError::Refused("frozen_limit_hit"));
    }
    let snapshot: SessionSnapshot =
        serde_json::from_slice(&bytes).map_err(|_| CliError::Error("invalid_session_state"))?;
    if snapshot.session_id != session_id {
        return Err(CliError::Error("invalid_session_state"));
    }
    snapshot
        .validate()
        .map_err(|_| CliError::Error("invalid_session_state"))?;
    Ok(snapshot)
}

/// Persist a validated snapshot through the capability root.
pub fn store(workspace: &Workspace, snapshot: &SessionSnapshot) -> Result<(), CliError> {
    let relative = state_path(&snapshot.session_id)?;
    let directory = directory_path(&snapshot.session_id)?;
    let contained_directory = workspace
        .contain(&directory)
        .map_err(|error| CliError::from_security(&error))?;
    workspace
        .create_dir_all(&contained_directory)
        .map_err(|error| CliError::from_security(&error))?;
    let contained = workspace
        .contain(&relative)
        .map_err(|error| CliError::from_security(&error))?;
    let bytes = snapshot
        .serialized_state_bytes()
        .map_err(|_| CliError::Error("invalid_session_state"))?;
    workspace
        .write(&contained, &bytes)
        .map_err(|error| CliError::from_security(&error))
}
