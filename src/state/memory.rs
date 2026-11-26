#![forbid(unsafe_code)]

//! Deterministic in-memory session store with compare-and-swap semantics.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use crate::core::error::PipelineError;
use crate::core::ports::StateStore;
use crate::core::session::SessionSnapshot;
use crate::core::validation::{is_session_id, sha256_bytes};

use crate::state::plan::AtomicWritePlan;

#[derive(Debug, Default)]
pub struct InMemoryStateStore {
    sessions: Mutex<BTreeMap<String, SessionSnapshot>>,
}

impl InMemoryStateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.lock().map_or(0, |sessions| sessions.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> Result<MutexGuard<'_, BTreeMap<String, SessionSnapshot>>, PipelineError> {
        self.sessions
            .lock()
            .map_err(|_| PipelineError::PoisonedStore)
    }
}

impl StateStore for InMemoryStateStore {
    fn load(&self, session_id: &str) -> Result<Option<SessionSnapshot>, PipelineError> {
        if !is_session_id(session_id) {
            return Err(PipelineError::StoreFailure);
        }
        let sessions = self.lock()?;
        match sessions.get(session_id) {
            Some(snapshot) => {
                snapshot.validate()?;
                Ok(Some(snapshot.clone()))
            }
            None => Ok(None),
        }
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

        let mut sessions = self.lock()?;
        let existing = sessions.get(&snapshot.session_id);
        match (&plan.expected_existing_sha256, existing) {
            (None, None) => {}
            (Some(expected), Some(current)) => {
                let current_bytes = current.serialized_state_bytes()?;
                if sha256_bytes(&current_bytes) != *expected {
                    return Err(PipelineError::StoreFailure);
                }
            }
            _ => return Err(PipelineError::StoreFailure),
        }
        sessions.insert(snapshot.session_id.clone(), snapshot.clone());
        Ok(())
    }

    fn list(&self) -> Result<Vec<String>, PipelineError> {
        Ok(self.lock()?.keys().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::model::{AdapterId, ArtifactDescriptor, IngestStatus};
    use crate::state::plan::AtomicWritePlan;

    fn snapshot() -> SessionSnapshot {
        let descriptor = ArtifactDescriptor {
            artifact_id: "artifact-1".to_owned(),
            adapter: AdapterId::TextStack,
            received_bytes: 1,
            content_sha256: "b".repeat(64),
            ingest_status: IngestStatus::Parsed,
            truncated: false,
            warnings: Vec::new(),
            injection_signals: Vec::new(),
        };
        SessionSnapshot::new(descriptor, Vec::new()).unwrap()
    }

    #[test]
    fn store_uses_expected_preimage() {
        let store = InMemoryStateStore::new();
        let first = snapshot();
        let plan = AtomicWritePlan::for_snapshot(&first, None).unwrap();
        store.store(&first, plan).unwrap();
        assert_eq!(store.list().unwrap(), vec![first.session_id.clone()]);

        let mut second = store.load(&first.session_id).unwrap().unwrap();
        second.reset_taint();
        let expected = sha256_bytes(&first.serialized_state_bytes().unwrap());
        let plan = AtomicWritePlan::for_snapshot(&second, Some(expected)).unwrap();
        store.store(&second, plan).unwrap();
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn stale_preimage_is_rejected() {
        let store = InMemoryStateStore::new();
        let first = snapshot();
        let plan = AtomicWritePlan::for_snapshot(&first, None).unwrap();
        store.store(&first, plan).unwrap();
        let mut second = store.load(&first.session_id).unwrap().unwrap();
        second.reset_taint();
        let stale = AtomicWritePlan::for_snapshot(&second, Some("c".repeat(64))).unwrap();
        assert_eq!(
            store.store(&second, stale),
            Err(PipelineError::StoreFailure)
        );
    }
}
