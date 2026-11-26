#![forbid(unsafe_code)]

//! Ingestion foundations. Security owns the mandatory pre-pass; this module
//! enforces deterministic budgets, adapter selection, parsing, and metadata.

mod budgets;
mod pipeline;

pub use budgets::{
    ARTIFACT_BYTES, LINE_BYTES, ZIP_DECOMPRESSED_BYTES, ZIP_ENTRIES, ZIP_ENTRY_BYTES,
};
pub use pipeline::{IngestionPipeline, IngestionResult};
