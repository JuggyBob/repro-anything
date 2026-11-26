#![forbid(unsafe_code)]

//! Adapter-facing inputs that have already crossed the security pre-pass.

/// Canonical label for a frozen adapter identifier.
#[must_use]
pub const fn adapter_name(id: crate::contracts::model::AdapterId) -> &'static str {
    use crate::contracts::model::AdapterId;

    match id {
        AdapterId::TextStack => "text-stack",
        AdapterId::GithubActionsZip => "github-actions-zip",
        AdapterId::SentryEventJson => "sentry-event-json",
        AdapterId::AgentSessionJsonl => "agent-session-jsonl",
        AdapterId::None => "none",
    }
}

/// Content supplied by the security-owned redaction and injection pre-pass.
///
/// Archive entries are already decompressed and redacted. Entry names remain
/// untrusted data and must never be used as filesystem paths by an adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreparedContent {
    Text(String),
    Binary(Vec<u8>),
    Archive(Vec<PreparedEntry>),
}

impl PreparedContent {
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(value) => Some(value),
            Self::Binary(_) | Self::Archive(_) => None,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Text(value) => Some(value.as_bytes()),
            Self::Binary(value) => Some(value),
            Self::Archive(_) => None,
        }
    }

    #[must_use]
    pub fn entries(&self) -> Option<&[PreparedEntry]> {
        match self {
            Self::Archive(entries) => Some(entries),
            Self::Text(_) | Self::Binary(_) => None,
        }
    }

    /// Number of redacted content bytes, excluding archive entry names.
    #[must_use]
    pub fn byte_len(&self) -> u64 {
        match self {
            Self::Text(value) => value.len() as u64,
            Self::Binary(value) => value.len() as u64,
            Self::Archive(entries) => entries
                .iter()
                .fold(0_u64, |total, entry| total.saturating_add(entry.byte_len())),
        }
    }
}

/// One decompressed, redacted archive entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedEntry {
    pub path: String,
    pub content: PreparedEntryContent,
}

impl PreparedEntry {
    /// Number of redacted entry-content bytes, excluding the entry name.
    #[must_use]
    pub fn byte_len(&self) -> u64 {
        self.content.byte_len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreparedEntryContent {
    Text(String),
    Binary(Vec<u8>),
}

impl PreparedEntryContent {
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(value) => Some(value),
            Self::Binary(_) => None,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Text(value) => Some(value.as_bytes()),
            Self::Binary(value) => Some(value),
        }
    }

    #[must_use]
    pub fn byte_len(&self) -> u64 {
        match self {
            Self::Text(value) => value.len() as u64,
            Self::Binary(value) => value.len() as u64,
        }
    }
}

/// Required security pre-pass output.
///
/// There is deliberately no constructor that accepts raw artifact bytes. The
/// security owner supplies redacted content together with the injection scan
/// results obtained before redaction, counting, fingerprinting, or digestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactPrepass {
    content: PreparedContent,
    injection_signals: Vec<String>,
}

impl ArtifactPrepass {
    #[must_use]
    pub fn new(content: PreparedContent, injection_signals: Vec<String>) -> Self {
        Self {
            content,
            injection_signals,
        }
    }

    #[must_use]
    pub fn content(&self) -> &PreparedContent {
        &self.content
    }

    #[must_use]
    pub fn injection_signals(&self) -> &[String] {
        &self.injection_signals
    }

    #[must_use]
    pub fn into_parts(self) -> (PreparedContent, Vec<String>) {
        (self.content, self.injection_signals)
    }
}

/// Artifact bytes admitted by the caller plus their mandatory pre-pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactInput {
    artifact_id: String,
    received_bytes: u64,
    prepass: ArtifactPrepass,
}

impl ArtifactInput {
    /// Constructs an ingestion input without performing security scanning.
    ///
    /// `received_bytes` is the observed artifact size. Ingestion clamps the
    /// descriptor to the frozen artifact budget and records truncation when
    /// this value exceeds that budget.
    pub fn new(
        artifact_id: impl Into<String>,
        received_bytes: u64,
        prepass: ArtifactPrepass,
    ) -> Result<Self, ModelError> {
        let artifact_id = artifact_id.into();
        if artifact_id.is_empty() {
            return Err(ModelError::EmptyArtifactId);
        }
        Ok(Self {
            artifact_id,
            received_bytes,
            prepass,
        })
    }

    #[must_use]
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }

    #[must_use]
    pub const fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    #[must_use]
    pub const fn prepass(&self) -> &ArtifactPrepass {
        &self.prepass
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelError {
    EmptyArtifactId,
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyArtifactId => formatter.write_str("artifact identifier must not be empty"),
        }
    }
}

impl std::error::Error for ModelError {}
