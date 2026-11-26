#![forbid(unsafe_code)]

//! Canonical adapter-facing model. Shared contract types remain in
//! `crate::contracts` and are never redefined here.

mod adapter;
mod detection;
mod prepared;

pub use adapter::{Adapter, AdapterError, AdapterResult, SniffResult};
pub use detection::DetectionResult;
pub use prepared::{
    ArtifactInput, ArtifactPrepass, ModelError, PreparedContent, PreparedEntry,
    PreparedEntryContent, adapter_name,
};
