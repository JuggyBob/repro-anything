#![forbid(unsafe_code)]

//! Canonical adapter-detection output shared by CLI and MCP surfaces.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contracts::model::{AdapterId, ParseWarning};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetectionResult {
    pub adapter: AdapterId,
    pub confidence: f64,
    pub supported: bool,
    pub warnings: Vec<String>,
}

impl DetectionResult {
    pub(crate) fn selected(
        adapter: AdapterId,
        confidence: f64,
        warnings: Vec<ParseWarning>,
    ) -> Self {
        Self {
            adapter,
            confidence,
            supported: true,
            warnings: warnings
                .into_iter()
                .map(|warning| warning.message)
                .collect(),
        }
    }

    pub(crate) fn below_threshold(
        adapter: AdapterId,
        confidence: f64,
        warnings: Vec<ParseWarning>,
    ) -> Self {
        Self {
            adapter,
            confidence,
            supported: false,
            warnings: warnings
                .into_iter()
                .map(|warning| warning.message)
                .collect(),
        }
    }

    pub(crate) fn unsupported(warnings: Vec<ParseWarning>) -> Self {
        Self {
            adapter: AdapterId::None,
            confidence: 0.0,
            supported: false,
            warnings: warnings
                .into_iter()
                .map(|warning| warning.message)
                .collect(),
        }
    }

    pub(crate) fn failed(adapter: AdapterId, warnings: Vec<ParseWarning>) -> Self {
        Self {
            adapter,
            confidence: 0.0,
            supported: false,
            warnings: warnings
                .into_iter()
                .map(|warning| warning.message)
                .collect(),
        }
    }
}
