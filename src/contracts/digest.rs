#![forbid(unsafe_code)]

//! Frozen digest dimensions, evidence tiers, and deterministic ranking.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::{model::NormalizedEvent, status::Verdict};

pub const ANALYZE_CLOCK: &str = "1970-01-01T00:00:00Z";
pub const DIGEST_SEMANTICS_FROZEN: bool = true;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum DigestDimension {
    #[serde(rename = "D1")]
    D1,
    #[serde(rename = "D2")]
    D2,
    #[serde(rename = "D3")]
    D3,
    #[serde(rename = "D4")]
    D4,
    #[serde(rename = "D5")]
    D5,
}

impl DigestDimension {
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::D1 => "failure signature and temporal ordering",
            Self::D2 => "causal proximity in the event/dependency graph",
            Self::D3 => "anomaly or deviation from nearby/baseline behavior",
            Self::D4 => "reproduction relevance",
            Self::D5 => "fix leverage and verification actionability",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum EvidenceTier {
    #[serde(rename = "S0")]
    S0,
    #[serde(rename = "S1")]
    S1,
    #[serde(rename = "S2")]
    S2,
    #[serde(rename = "S3")]
    S3,
    #[serde(rename = "S4")]
    S4,
    #[serde(rename = "S5")]
    S5,
    #[serde(rename = "S6")]
    S6,
}

impl EvidenceTier {
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::S0 => "metadata/context only",
            Self::S1 => "informational log",
            Self::S2 => "warning or anomaly",
            Self::S3 => "error event",
            Self::S4 => "exception/failure signature",
            Self::S5 => "assertion or test failure",
            Self::S6 => "recorded reproduction or red→green proof",
        }
    }

    #[must_use]
    pub const fn ordinal(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DimensionScore {
    pub dimension: DigestDimension,
    pub score: u8,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RankedCause {
    pub event_id: String,
    pub rank: u32,
    pub tier: EvidenceTier,
    pub dimensions: Vec<DimensionScore>,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DigestResult {
    pub timestamp: String,
    pub events: Vec<NormalizedEvent>,
    pub ranked_causes: Vec<RankedCause>,
    pub omitted: Vec<String>,
    pub verdict: Verdict,
    #[serde(default)]
    pub unknowns: Vec<String>,
}
