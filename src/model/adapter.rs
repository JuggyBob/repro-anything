#![forbid(unsafe_code)]

//! Stable interface implemented by concrete W2a adapters.

use std::fmt;

use crate::contracts::{
    digest::ANALYZE_CLOCK,
    model::{AdapterId, NormalizedEvent, ParseWarning},
    status::IngestStatus,
};

use super::prepared::PreparedContent;

/// Errors contain no artifact-derived text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterError {
    InvalidConfidence,
    InvalidParseWarning,
    InvalidNormalizedEvent,
    ParseFailed,
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfidence => {
                formatter.write_str("adapter confidence must be finite and between zero and one")
            }
            Self::InvalidParseWarning => {
                formatter.write_str("adapter returned an invalid parse warning")
            }
            Self::InvalidNormalizedEvent => {
                formatter.write_str("adapter returned an invalid normalized event")
            }
            Self::ParseFailed => formatter.write_str("adapter parsing failed"),
        }
    }
}

impl std::error::Error for AdapterError {}

/// Result of sniffing one adapter.
#[derive(Clone, Debug, PartialEq)]
pub struct SniffResult {
    confidence: f64,
    matched: bool,
    warnings: Vec<ParseWarning>,
}

impl SniffResult {
    /// Records a candidate match. A candidate may still be below 0.6.
    pub fn new(confidence: f64, warnings: Vec<ParseWarning>) -> Result<Self, AdapterError> {
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(AdapterError::InvalidConfidence);
        }
        validate_warnings(&warnings)?;
        Ok(Self {
            confidence: if confidence == 0.0 { 0.0 } else { confidence },
            matched: true,
            warnings,
        })
    }

    /// Records a definite rejection rather than a weak candidate.
    pub fn no_match(warnings: Vec<ParseWarning>) -> Result<Self, AdapterError> {
        validate_warnings(&warnings)?;
        Ok(Self {
            confidence: 0.0,
            matched: false,
            warnings,
        })
    }

    #[must_use]
    pub const fn confidence(&self) -> f64 {
        self.confidence
    }

    #[must_use]
    pub const fn matched(&self) -> bool {
        self.matched
    }

    #[must_use]
    pub fn warnings(&self) -> &[ParseWarning] {
        &self.warnings
    }

    #[must_use]
    pub fn into_warnings(self) -> Vec<ParseWarning> {
        self.warnings
    }
}

/// Adapter parse contribution. The ingestion pipeline adds the canonical
/// descriptor, content fingerprint, required injection signals, and budgets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterResult {
    ingest_status: IngestStatus,
    events: Vec<NormalizedEvent>,
    warnings: Vec<ParseWarning>,
    truncated: bool,
}

impl AdapterResult {
    pub fn new(
        ingest_status: IngestStatus,
        events: Vec<NormalizedEvent>,
        warnings: Vec<ParseWarning>,
        truncated: bool,
    ) -> Result<Self, AdapterError> {
        validate_warnings(&warnings)?;
        for event in &events {
            if event.timestamp != ANALYZE_CLOCK
                || event.severity.is_empty()
                || event.source.is_empty()
            {
                return Err(AdapterError::InvalidNormalizedEvent);
            }
        }
        Ok(Self {
            ingest_status,
            events,
            warnings,
            truncated,
        })
    }

    #[must_use]
    pub const fn ingest_status(&self) -> IngestStatus {
        self.ingest_status
    }

    #[must_use]
    pub fn events(&self) -> &[NormalizedEvent] {
        &self.events
    }

    #[must_use]
    pub fn warnings(&self) -> &[ParseWarning] {
        &self.warnings
    }

    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    #[must_use]
    pub fn into_parts(self) -> (IngestStatus, Vec<NormalizedEvent>, Vec<ParseWarning>, bool) {
        (
            self.ingest_status,
            self.events,
            self.warnings,
            self.truncated,
        )
    }
}

/// Implemented by each concrete artifact adapter.
///
/// Both methods receive only pre-passed, redacted content. Adapters must treat
/// every string as untrusted data and must not execute, fetch, read paths, or
/// perform their own injection/redaction scan.
pub trait Adapter: Send + Sync {
    fn id(&self) -> AdapterId;

    fn sniff(&self, content: &PreparedContent) -> Result<SniffResult, AdapterError>;

    fn parse(&self, content: &PreparedContent) -> Result<AdapterResult, AdapterError>;
}

fn validate_warnings(warnings: &[ParseWarning]) -> Result<(), AdapterError> {
    if warnings
        .iter()
        .any(|warning| warning.code.is_empty() || warning.message.len() > 8192)
    {
        return Err(AdapterError::InvalidParseWarning);
    }
    Ok(())
}
