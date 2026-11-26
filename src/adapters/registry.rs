#![forbid(unsafe_code)]

//! Deterministic adapter registry with a frozen sniff order.

use std::{cmp::Ordering, fmt};

use crate::{
    contracts::model::{AdapterId, ParseWarning},
    model::{Adapter, AdapterResult, DetectionResult, PreparedContent, SniffResult, adapter_name},
};

mod prepass;

pub use prepass::{
    prepare_artifact_prepass, prepared_archive_from_zip, prepared_content_from_bytes,
    scan_and_prepare,
};

/// Frozen order from `contracts/adapter-sniffing.json`. It also resolves equal
/// confidence ties, so registration order can never affect detection.
pub const SNIFF_ORDER: [AdapterId; 4] = [
    AdapterId::TextStack,
    AdapterId::GithubActionsZip,
    AdapterId::SentryEventJson,
    AdapterId::AgentSessionJsonl,
];

pub const MINIMUM_CONFIDENCE: f64 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    DuplicateAdapter(AdapterId),
    UnsupportedAdapter(AdapterId),
    AdapterNotRegistered(AdapterId),
    SniffFailed(AdapterId),
    ParseFailed(AdapterId),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateAdapter(id) => {
                write!(
                    formatter,
                    "adapter {} is already registered",
                    adapter_name(*id)
                )
            }
            Self::UnsupportedAdapter(id) => {
                write!(formatter, "adapter {} is not supported", adapter_name(*id))
            }
            Self::AdapterNotRegistered(id) => {
                write!(formatter, "adapter {} is not registered", adapter_name(*id))
            }
            Self::SniffFailed(id) => {
                write!(
                    formatter,
                    "adapter {} could not be sniffed",
                    adapter_name(*id)
                )
            }
            Self::ParseFailed(id) => {
                write!(
                    formatter,
                    "adapter {} could not parse the artifact",
                    adapter_name(*id)
                )
            }
        }
    }
}

impl std::error::Error for RegistryError {}

#[derive(Clone, Debug, PartialEq)]
pub enum Detection {
    Selected {
        adapter: AdapterId,
        confidence: f64,
        warnings: Vec<ParseWarning>,
    },
    BelowThreshold {
        adapter: AdapterId,
        confidence: f64,
        warnings: Vec<ParseWarning>,
    },
    Unsupported {
        warnings: Vec<ParseWarning>,
    },
}

impl Detection {
    pub(crate) fn warnings(&self) -> &[ParseWarning] {
        match self {
            Self::Selected { warnings, .. }
            | Self::BelowThreshold { warnings, .. }
            | Self::Unsupported { warnings } => warnings,
        }
    }

    pub(crate) fn into_detection_result(self) -> DetectionResult {
        match self {
            Self::Selected {
                adapter,
                confidence,
                warnings,
            } => DetectionResult::selected(adapter, confidence, warnings),
            Self::BelowThreshold {
                adapter,
                confidence,
                warnings,
            } => DetectionResult::below_threshold(adapter, confidence, warnings),
            Self::Unsupported { warnings } => DetectionResult::unsupported(warnings),
        }
    }
}

/// Fixed-slot registry. Concrete adapters are registered by W2a module owners;
/// this W1a module does not declare or construct them.
#[derive(Default)]
pub struct AdapterRegistry {
    adapters: [Option<Box<dyn Adapter>>; SNIFF_ORDER.len()],
}

impl AdapterRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one concrete adapter. Duplicate and non-artifact identifiers
    /// are rejected rather than silently overriding a fixed slot.
    pub fn register<A: Adapter + 'static>(&mut self, adapter: A) -> Result<(), RegistryError> {
        let id = adapter.id();
        let index = index_for(id).ok_or(RegistryError::UnsupportedAdapter(id))?;
        if self.adapters[index].is_some() {
            return Err(RegistryError::DuplicateAdapter(id));
        }
        self.adapters[index] = Some(Box::new(adapter));
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.adapters.iter().all(Option::is_none)
    }

    #[must_use]
    pub fn contains(&self, id: AdapterId) -> bool {
        index_for(id).is_some_and(|index| self.adapters[index].is_some())
    }

    /// Registered identifiers in frozen sniff order.
    #[must_use]
    pub fn registered_ids(&self) -> Vec<AdapterId> {
        SNIFF_ORDER
            .into_iter()
            .filter(|id| self.contains(*id))
            .collect()
    }

    /// Detects an adapter. An explicit identifier bypasses all other adapters
    /// but remains subject to the frozen confidence threshold.
    pub fn detect(
        &self,
        content: &PreparedContent,
        explicit: Option<AdapterId>,
    ) -> Result<Detection, RegistryError> {
        if let Some(id) = explicit {
            let adapter = self
                .get(id)
                .ok_or(RegistryError::AdapterNotRegistered(id))?;
            let sniff = adapter
                .sniff(content)
                .map_err(|_| RegistryError::SniffFailed(id))?;
            let confidence = sniff.confidence();
            let matched = sniff.matched();
            return Ok(classify(id, confidence, matched, sniff.into_warnings()));
        }

        let mut best: Option<(AdapterId, SniffResult)> = None;
        let mut failure_warnings = Vec::new();
        let mut rejection_warnings = Vec::new();

        for id in SNIFF_ORDER {
            let Some(adapter) = self.get(id) else {
                continue;
            };
            let sniff = match adapter.sniff(content) {
                Ok(sniff) => sniff,
                Err(_) => {
                    failure_warnings.push(sniff_failed_warning(id));
                    continue;
                }
            };
            if !sniff.matched() {
                rejection_warnings.extend(sniff.into_warnings());
                continue;
            }

            let replace = best.as_ref().is_none_or(|(_, current)| {
                sniff.confidence().total_cmp(&current.confidence()) == Ordering::Greater
            });
            if replace {
                best = Some((id, sniff));
            }
        }

        let Some((id, sniff)) = best else {
            failure_warnings.extend(rejection_warnings);
            return Ok(Detection::Unsupported {
                warnings: failure_warnings,
            });
        };

        let confidence = sniff.confidence();
        let mut warnings = failure_warnings;
        warnings.extend(rejection_warnings);
        warnings.extend(sniff.into_warnings());
        Ok(classify(id, confidence, true, warnings))
    }

    /// Parses with a previously selected adapter.
    pub fn parse(
        &self,
        id: AdapterId,
        content: &PreparedContent,
    ) -> Result<AdapterResult, RegistryError> {
        let adapter = self
            .get(id)
            .ok_or(RegistryError::AdapterNotRegistered(id))?;
        adapter
            .parse(content)
            .map_err(|_| RegistryError::ParseFailed(id))
    }

    fn get(&self, id: AdapterId) -> Option<&dyn Adapter> {
        let index = index_for(id)?;
        self.adapters[index].as_deref()
    }
}

fn classify(
    adapter: AdapterId,
    confidence: f64,
    matched: bool,
    warnings: Vec<ParseWarning>,
) -> Detection {
    if !matched {
        Detection::Unsupported { warnings }
    } else if confidence < MINIMUM_CONFIDENCE {
        Detection::BelowThreshold {
            adapter,
            confidence,
            warnings,
        }
    } else {
        Detection::Selected {
            adapter,
            confidence,
            warnings,
        }
    }
}

const fn index_for(id: AdapterId) -> Option<usize> {
    match id {
        AdapterId::TextStack => Some(0),
        AdapterId::GithubActionsZip => Some(1),
        AdapterId::SentryEventJson => Some(2),
        AdapterId::AgentSessionJsonl => Some(3),
        AdapterId::None => None,
    }
}

fn sniff_failed_warning(id: AdapterId) -> ParseWarning {
    ParseWarning {
        code: "adapter-sniff-failed".to_owned(),
        message: format!("Adapter {} could not be sniffed.", adapter_name(id)),
        limit: None,
    }
}
