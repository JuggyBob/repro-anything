#![forbid(unsafe_code)]

//! Budgeted ingestion over a mandatory security pre-pass.

use sha2::{Digest, Sha256};

use crate::{
    adapters::registry::{AdapterRegistry, Detection, RegistryError},
    contracts::{
        model::{AdapterId, ArtifactDescriptor, NormalizedEvent, ParseWarning},
        session::SessionState,
        status::{IngestStatus, Verdict},
    },
    ingest::budgets::{ARTIFACT_BYTES, apply},
    model::{ArtifactInput, DetectionResult, PreparedContent, PreparedEntryContent},
};

/// Complete adapter-facing ingestion result.
#[derive(Clone, Debug, PartialEq)]
pub struct IngestionResult {
    pub detection: DetectionResult,
    pub artifact: ArtifactDescriptor,
    pub events: Vec<NormalizedEvent>,
    /// Ingestion has no reproduction verdict. Terminal ingest states expose a
    /// canonical verdict; taint always overrides with `BLOCKED`.
    pub verdict: Option<Verdict>,
    pub state: SessionState,
}

pub struct IngestionPipeline<'registry> {
    registry: &'registry AdapterRegistry,
}

impl<'registry> IngestionPipeline<'registry> {
    #[must_use]
    pub const fn new(registry: &'registry AdapterRegistry) -> Self {
        Self { registry }
    }

    /// Ingests only content that has already been redacted and injection
    /// scanned. This function never scans, redacts, executes, or fetches.
    pub fn ingest(
        &self,
        input: &ArtifactInput,
        explicit_adapter: Option<AdapterId>,
    ) -> IngestionResult {
        let budget = apply(input);
        let fingerprint = fingerprint(&budget.content);
        let mut pending = PendingIngestion {
            input,
            fingerprint,
            warnings: budget.warnings,
            truncated: budget.truncated,
        };

        let detection = match self.registry.detect(&budget.content, explicit_adapter) {
            Ok(detection) => detection,
            Err(error) => {
                let warning = registry_warning(&error);
                pending.warnings.push(warning.clone());
                return pending.finish(
                    DetectionResult::failed(
                        explicit_adapter.unwrap_or(AdapterId::None),
                        vec![warning],
                    ),
                    explicit_adapter.unwrap_or(AdapterId::None),
                    IngestStatus::IngestedUnparsed,
                    Vec::new(),
                    Some(Verdict::Error),
                );
            }
        };

        let detection_result = detection.clone().into_detection_result();
        pending.warnings.extend(detection.warnings().to_vec());

        match detection {
            Detection::Selected { adapter, .. } => {
                match self.registry.parse(adapter, &budget.content) {
                    Ok(result) => {
                        let (status, events, warnings, truncated) = result.into_parts();
                        pending.warnings.extend(warnings);
                        pending.truncated |= truncated;
                        let verdict = (status == IngestStatus::IngestedUnparsed)
                            .then_some(Verdict::NeedsInput);
                        pending.finish(detection_result, adapter, status, events, verdict)
                    }
                    Err(error) => {
                        pending.warnings.push(registry_warning(&error));
                        pending.finish(
                            detection_result,
                            adapter,
                            IngestStatus::IngestedUnparsed,
                            Vec::new(),
                            Some(Verdict::Error),
                        )
                    }
                }
            }
            Detection::BelowThreshold { adapter, .. } => {
                pending.warnings.push(ParseWarning {
                    code: "adapter-confidence-below-threshold".to_owned(),
                    message:
                        "Adapter confidence is below the frozen 0.6 threshold; content was ingested unparsed."
                            .to_owned(),
                    limit: None,
                });
                pending.finish(
                    detection_result,
                    adapter,
                    IngestStatus::IngestedUnparsed,
                    Vec::new(),
                    Some(Verdict::NeedsInput),
                )
            }
            Detection::Unsupported { .. } => pending.finish(
                detection_result,
                AdapterId::None,
                IngestStatus::IngestedUnparsed,
                Vec::new(),
                Some(Verdict::Unsupported),
            ),
        }
    }
}

struct PendingIngestion<'input> {
    input: &'input ArtifactInput,
    fingerprint: String,
    warnings: Vec<ParseWarning>,
    truncated: bool,
}

impl PendingIngestion<'_> {
    fn finish(
        self,
        detection: DetectionResult,
        adapter: AdapterId,
        ingest_status: IngestStatus,
        events: Vec<NormalizedEvent>,
        verdict: Option<Verdict>,
    ) -> IngestionResult {
        let injection_signals = self.input.prepass().injection_signals().to_vec();
        let state = if injection_signals.is_empty() {
            SessionState::default()
        } else {
            SessionState::tainted()
        };
        let verdict = if state.taint_blocked {
            Some(Verdict::Blocked)
        } else {
            verdict
        };
        let artifact = ArtifactDescriptor {
            artifact_id: self.input.artifact_id().to_owned(),
            adapter,
            received_bytes: self.input.received_bytes().min(ARTIFACT_BYTES),
            content_sha256: self.fingerprint,
            ingest_status,
            truncated: self.truncated,
            warnings: self.warnings,
            injection_signals,
        };
        IngestionResult {
            detection,
            artifact,
            events,
            verdict,
            state,
        }
    }
}

fn fingerprint(content: &PreparedContent) -> String {
    let mut hasher = Sha256::new();
    match content {
        PreparedContent::Text(value) => {
            hasher.update([0x01]);
            hash_field(&mut hasher, value.as_bytes());
        }
        PreparedContent::Binary(value) => {
            hasher.update([0x02]);
            hash_field(&mut hasher, value);
        }
        PreparedContent::Archive(entries) => {
            hasher.update([0x03]);
            hasher.update((entries.len() as u64).to_be_bytes());
            for entry in entries {
                hash_field(&mut hasher, entry.path.as_bytes());
                match &entry.content {
                    PreparedEntryContent::Text(value) => {
                        hasher.update([0x01]);
                        hash_field(&mut hasher, value.as_bytes());
                    }
                    PreparedEntryContent::Binary(value) => {
                        hasher.update([0x02]);
                        hash_field(&mut hasher, value);
                    }
                }
            }
        }
    }
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        hex.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }
    hex
}

fn hash_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn registry_warning(error: &RegistryError) -> ParseWarning {
    let code = match error {
        RegistryError::DuplicateAdapter(_) => "duplicate-adapter",
        RegistryError::UnsupportedAdapter(_) => "unsupported-adapter",
        RegistryError::AdapterNotRegistered(_) => "adapter-not-registered",
        RegistryError::SniffFailed(_) => "adapter-sniff-failed",
        RegistryError::ParseFailed(_) => "adapter-parse-failed",
    };
    ParseWarning {
        code: code.to_owned(),
        message: error.to_string(),
        limit: None,
    }
}
