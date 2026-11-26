#![forbid(unsafe_code)]

//! Deterministic causal brief assembly and token-budget enforcement.

use std::collections::{BTreeMap, BTreeSet};

use crate::contracts::config::Config;
use crate::contracts::digest::{ANALYZE_CLOCK, DigestResult};
use crate::contracts::model::{AdapterId, ArtifactDescriptor, NormalizedEvent};
use crate::contracts::session::SessionState;
use crate::contracts::status::{BriefStatus, IngestStatus, Verdict};

use crate::digest::analyze::{
    Candidate, event_id, proof_verdicts, rank_candidates, score_candidates, tier_label,
};
use crate::digest::error::DigestError;
use crate::digest::tokenizer::{count_tokens, truncate_to_tokens};

const CONTEXT_TOKEN_CAP: usize = 8_000;
const BRIEF_TOKEN_BUDGETS: [u32; 3] = [1_000, 4_000, 8_000];

/// A canonical digest plus its token-bounded human-readable rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedBrief {
    pub digest: DigestResult,
    pub text: String,
    pub token_count: usize,
    pub context_tokens: usize,
    pub truncated: bool,
    pub status: BriefStatus,
    pub state: SessionState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Omission {
    index: usize,
    event_id: String,
    reason: String,
}

/// Builds a deterministic brief from the required redacted normalization.
pub fn build_brief(
    descriptor: &ArtifactDescriptor,
    events: &[NormalizedEvent],
    config: &Config,
) -> Result<RenderedBrief, DigestError> {
    validate_config(config)?;
    validate_descriptor(descriptor)?;

    if !descriptor.injection_signals.is_empty() {
        return tainted_brief(descriptor, events, config);
    }

    validate_events(events)?;
    if descriptor.adapter == AdapterId::None
        || matches!(
            descriptor.ingest_status,
            IngestStatus::IngestedUnparsed | IngestStatus::BinaryAttachment
        )
    {
        return unsupported_brief(descriptor, events, config);
    }
    if events.is_empty() {
        return insufficient_brief(descriptor, config);
    }

    let ranked = rank_candidates(score_candidates(events));
    let verdicts = proof_verdicts(&ranked);
    let verdict = if verdicts.len() == 1 {
        verdicts[0]
    } else {
        Verdict::Inconclusive
    };
    let mut unknowns =
        vec!["Some ranked events may be omitted because of the brief token budget.".to_owned()];
    if verdicts.is_empty() {
        unknowns.push(
            "No recorded reproduction proof was supplied; the digest does not establish reproduction."
                .to_owned(),
        );
    }
    if descriptor.truncated {
        unknowns.push(
            "Artifact ingestion was truncated; causal coverage may be incomplete.".to_owned(),
        );
    }
    if descriptor.ingest_status == IngestStatus::Partial {
        unknowns.push(
            "Artifact ingestion was partial; unparsed context may affect ranking.".to_owned(),
        );
    }
    if verdicts.len() > 1 {
        unknowns.push(
            "Conflicting recorded proof verdicts were present; no proof claim was selected."
                .to_owned(),
        );
    } else if ranked
        .iter()
        .any(|candidate| candidate.tier == crate::contracts::digest::EvidenceTier::S6)
        && verdicts.is_empty()
    {
        unknowns.push(
            "A proof-like event lacked a canonical verdict; no proof claim was emitted.".to_owned(),
        );
    }

    let (context_candidates, context_omissions, context_tokens) =
        select_context(&ranked, CONTEXT_TOKEN_CAP)?;
    if !context_omissions.is_empty() {
        unknowns.push("Some events exceeded the 8000-token context cap.".to_owned());
    }
    let context_indices: BTreeSet<usize> = context_candidates
        .iter()
        .map(|candidate| candidate.index)
        .collect();
    let context_events = events
        .iter()
        .enumerate()
        .filter(|(index, _)| context_indices.contains(index))
        .map(|(_, event)| event.clone())
        .collect();

    let budget = effective_budget(config);
    let initially_truncated = descriptor.truncated
        || descriptor.ingest_status == IngestStatus::Partial
        || !context_omissions.is_empty();
    let header_status = if initially_truncated {
        BriefStatus::Partial
    } else {
        BriefStatus::Complete
    };
    let mut base = render_header(verdict, header_status, &SessionState::default(), &unknowns);
    base.push_str("\nranked_causes:");
    let mut text = base;
    let mut omissions = context_omissions;
    let mut selected = Vec::<&Candidate>::new();

    for candidate in &context_candidates {
        let mut prospective = omissions.clone();
        prospective.push(Omission {
            index: candidate.index,
            event_id: candidate.event_id.clone(),
            reason: "omitted because the ranked cause did not fit the brief token budget"
                .to_owned(),
        });
        let omission_text = render_omissions(&prospective)?;
        let used = count_tokens(&text)? + count_tokens(&omission_text)?;
        let remaining = budget.saturating_sub(used);
        if let Some(block) = render_cause(candidate, remaining)? {
            text.push_str(&block);
            selected.push(candidate);
        } else {
            omissions = prospective;
        }
    }

    let omission_text = render_omissions(&omissions)?;
    text.push_str(&omission_text);
    let status = if !omissions.is_empty() {
        BriefStatus::Partial
    } else {
        header_status
    };
    if status != header_status {
        text = text.replacen("brief_status: complete", "brief_status: partial", 1);
    }
    let token_count = count_tokens(&text)?;
    if token_count > budget {
        return Err(DigestError::Tokenization(
            "rendered brief exceeded its frozen token budget".to_owned(),
        ));
    }

    let digest_unknowns = unknowns;
    let ranked_causes = selected
        .iter()
        .enumerate()
        .map(|(index, candidate)| candidate.ranked_cause(index as u32 + 1))
        .collect();
    let digest = DigestResult {
        timestamp: ANALYZE_CLOCK.to_owned(),
        events: context_events,
        ranked_causes,
        omitted: group_omissions(&omissions),
        verdict,
        unknowns: digest_unknowns,
    };

    Ok(RenderedBrief {
        digest,
        text,
        token_count,
        context_tokens,
        truncated: descriptor.truncated || !omissions.is_empty(),
        status,
        state: SessionState::default(),
    })
}

fn validate_config(config: &Config) -> Result<(), DigestError> {
    if !config.is_valid() || !BRIEF_TOKEN_BUDGETS.contains(&config.brief_token_budget) {
        return Err(DigestError::InvalidConfig);
    }
    Ok(())
}

fn validate_descriptor(descriptor: &ArtifactDescriptor) -> Result<(), DigestError> {
    if descriptor.artifact_id.is_empty()
        || descriptor.received_bytes > 26_214_400
        || !is_sha256(&descriptor.content_sha256)
    {
        return Err(DigestError::InvalidRedactedInput);
    }
    Ok(())
}

fn validate_events(events: &[NormalizedEvent]) -> Result<(), DigestError> {
    for (index, event) in events.iter().enumerate() {
        if event.timestamp != ANALYZE_CLOCK || event.severity.is_empty() || event.source.is_empty()
        {
            return Err(DigestError::InvalidEvent(event_id(index)));
        }
    }
    Ok(())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn effective_budget(config: &Config) -> usize {
    usize::try_from(config.brief_token_budget)
        .unwrap_or(4_000)
        .min(CONTEXT_TOKEN_CAP)
}

fn select_context(
    ranked: &[Candidate],
    cap: usize,
) -> Result<(Vec<Candidate>, Vec<Omission>, usize), DigestError> {
    let mut selected = Vec::new();
    let mut omitted = Vec::new();
    let mut used = 0usize;
    for candidate in ranked {
        let tokens = count_tokens(&context_event_text(&candidate.event))?;
        if used.saturating_add(tokens) <= cap {
            used = used.saturating_add(tokens);
            selected.push(candidate.clone());
        } else {
            omitted.push(Omission {
                index: candidate.index,
                event_id: candidate.event_id.clone(),
                reason: "omitted because the event exceeded the 8000-token context cap".to_owned(),
            });
        }
    }
    Ok((selected, omitted, used))
}

fn context_event_text(event: &NormalizedEvent) -> String {
    let mut text = format!(
        "{}\t{}\t{}\t{}\t{}",
        event.severity,
        event.source,
        event.message,
        event.trace_id.as_deref().unwrap_or(""),
        event.span_id.as_deref().unwrap_or("")
    );
    for (key, value) in &event.attributes {
        text.push('\t');
        text.push_str(key);
        text.push('=');
        text.push_str(value);
    }
    text
}

fn render_header(
    verdict: Verdict,
    status: BriefStatus,
    state: &SessionState,
    unknowns: &[String],
) -> String {
    let mut text = format!(
        "timestamp: {}\nverdict: {}\nbrief_status: {}\ntaint_blocked: {}\nrequires_fresh_session: {}\napprovalToken: null",
        ANALYZE_CLOCK,
        verdict_label(verdict),
        status_label(status),
        state.taint_blocked,
        state.requires_fresh_session
    );
    for unknown in unknowns {
        text.push_str("\nunknown: ");
        text.push_str(unknown);
    }
    text
}

fn render_cause(
    candidate: &Candidate,
    remaining_tokens: usize,
) -> Result<Option<String>, DigestError> {
    if remaining_tokens == 0 {
        return Ok(None);
    }
    let message = candidate.event.message.replace(['\r', '\n'], " ");
    let prefix = format!(
        "\n- {} {} D1={} D2={} D3={} D4={} D5={}: ",
        candidate.event_id,
        tier_label(candidate.tier),
        candidate.scores[0],
        candidate.scores[1],
        candidate.scores[2],
        candidate.scores[3],
        candidate.scores[4]
    );
    let suffix = format!(" | {}", candidate.selection_reason());
    let full = format!("{prefix}{message}{suffix}");
    if count_tokens(&full)? <= remaining_tokens {
        return Ok(Some(full));
    }

    let fixed_tokens = count_tokens(&format!("{prefix}{suffix}"))?;
    let message_budget = remaining_tokens.saturating_sub(fixed_tokens.saturating_add(1));
    if message_budget == 0 {
        return Ok(None);
    }
    let (bounded_message, _) = truncate_to_tokens(&message, message_budget)?;
    let bounded = format!("{prefix}{bounded_message}{suffix}");
    if count_tokens(&bounded)? <= remaining_tokens {
        Ok(Some(bounded))
    } else {
        Ok(None)
    }
}

fn render_omissions(omissions: &[Omission]) -> Result<String, DigestError> {
    let grouped = group_omissions(omissions);
    if grouped.is_empty() {
        return Ok("\nomitted: none".to_owned());
    }
    let mut text = String::from("\nomitted:");
    for omission in grouped {
        text.push('\n');
        text.push_str(&omission);
    }
    Ok(text)
}

fn group_omissions(omissions: &[Omission]) -> Vec<String> {
    let mut by_reason: BTreeMap<&str, Vec<&Omission>> = BTreeMap::new();
    for omission in omissions {
        by_reason
            .entry(omission.reason.as_str())
            .or_default()
            .push(omission);
    }
    let mut grouped = Vec::<(usize, String)>::new();
    for entries in by_reason.into_values() {
        let mut entries = entries;
        entries.sort_by_key(|entry| entry.index);
        let mut start = 0usize;
        while start < entries.len() {
            let mut end = start + 1;
            while end < entries.len() && entries[end].index == entries[end - 1].index + 1 {
                end += 1;
            }
            let first = entries[start];
            let last = entries[end - 1];
            let ids = if start + 1 == end {
                first.event_id.clone()
            } else {
                format!("{}..{}", first.event_id, last.event_id)
            };
            grouped.push((first.index, format!("{ids}: {}", first.reason)));
            start = end;
        }
    }
    grouped.sort_by_key(|(index, _)| *index);
    grouped.into_iter().map(|(_, text)| text).collect()
}

fn tainted_brief(
    _descriptor: &ArtifactDescriptor,
    events: &[NormalizedEvent],
    config: &Config,
) -> Result<RenderedBrief, DigestError> {
    let state = SessionState::tainted();
    let unknowns = vec![
        "Injection signals require human input; tainted events were withheld from causal analysis."
            .to_owned(),
    ];
    let omissions: Vec<Omission> = events
        .iter()
        .enumerate()
        .map(|(index, _)| Omission {
            index,
            event_id: event_id(index),
            reason: "omitted because injection signals require human input".to_owned(),
        })
        .collect();
    let mut text = render_header(
        Verdict::Blocked,
        BriefStatus::NeedsHumanInput,
        &state,
        &unknowns,
    );
    text.push_str("\nranked_causes: none");
    text.push_str(&render_omissions(&omissions)?);
    let token_count = count_tokens(&text)?;
    ensure_budget(token_count, config)?;
    Ok(RenderedBrief {
        digest: DigestResult {
            timestamp: ANALYZE_CLOCK.to_owned(),
            events: Vec::new(),
            ranked_causes: Vec::new(),
            omitted: group_omissions(&omissions),
            verdict: Verdict::Blocked,
            unknowns,
        },
        text,
        token_count,
        context_tokens: 0,
        truncated: true,
        status: BriefStatus::NeedsHumanInput,
        state,
    })
}

fn unsupported_brief(
    _descriptor: &ArtifactDescriptor,
    events: &[NormalizedEvent],
    config: &Config,
) -> Result<RenderedBrief, DigestError> {
    let state = SessionState::default();
    let unknowns =
        vec!["No supported parsed artifact was available for causal analysis.".to_owned()];
    let omissions: Vec<Omission> = events
        .iter()
        .enumerate()
        .map(|(index, _)| Omission {
            index,
            event_id: event_id(index),
            reason: "omitted because the artifact was unsupported or unparsed".to_owned(),
        })
        .collect();
    let mut text = render_header(
        Verdict::Unsupported,
        BriefStatus::Insufficient,
        &state,
        &unknowns,
    );
    text.push_str("\nranked_causes: none");
    text.push_str(&render_omissions(&omissions)?);
    let token_count = count_tokens(&text)?;
    ensure_budget(token_count, config)?;
    Ok(RenderedBrief {
        digest: DigestResult {
            timestamp: ANALYZE_CLOCK.to_owned(),
            events: Vec::new(),
            ranked_causes: Vec::new(),
            omitted: group_omissions(&omissions),
            verdict: Verdict::Unsupported,
            unknowns,
        },
        text,
        token_count,
        context_tokens: 0,
        truncated: true,
        status: BriefStatus::Insufficient,
        state,
    })
}

fn insufficient_brief(
    _descriptor: &ArtifactDescriptor,
    config: &Config,
) -> Result<RenderedBrief, DigestError> {
    let state = SessionState::default();
    let unknowns = vec![
        "No normalized events were supplied; additional artifact input is required.".to_owned(),
    ];
    let mut text = render_header(
        Verdict::NeedsInput,
        BriefStatus::Insufficient,
        &state,
        &unknowns,
    );
    text.push_str("\nranked_causes: none\nomitted: none");
    let token_count = count_tokens(&text)?;
    ensure_budget(token_count, config)?;
    Ok(RenderedBrief {
        digest: DigestResult {
            timestamp: ANALYZE_CLOCK.to_owned(),
            events: Vec::new(),
            ranked_causes: Vec::new(),
            omitted: Vec::new(),
            verdict: Verdict::NeedsInput,
            unknowns,
        },
        text,
        token_count,
        context_tokens: 0,
        truncated: false,
        status: BriefStatus::Insufficient,
        state,
    })
}

fn ensure_budget(token_count: usize, config: &Config) -> Result<(), DigestError> {
    if token_count > effective_budget(config) {
        return Err(DigestError::Tokenization(
            "rendered brief exceeded its frozen token budget".to_owned(),
        ));
    }
    Ok(())
}

fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Reproduced => "REPRODUCED",
        Verdict::NotReproduced => "NOT_REPRODUCED",
        Verdict::Inconclusive => "INCONCLUSIVE",
        Verdict::FixProven => "FIX_PROVEN",
        Verdict::Error => "ERROR",
        Verdict::Blocked => "BLOCKED",
        Verdict::NeedsInput => "NEEDS_INPUT",
        Verdict::Unsupported => "UNSUPPORTED",
    }
}

fn status_label(status: BriefStatus) -> &'static str {
    match status {
        BriefStatus::Complete => "complete",
        BriefStatus::Partial => "partial",
        BriefStatus::Insufficient => "insufficient",
        BriefStatus::NeedsHumanInput => "needs_human_input",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::model::{AdapterId, ParseWarning};
    use crate::contracts::status::IngestStatus;

    fn descriptor(signals: Vec<String>) -> ArtifactDescriptor {
        ArtifactDescriptor {
            artifact_id: "artifact-1".to_owned(),
            adapter: AdapterId::TextStack,
            received_bytes: 10,
            content_sha256: "a".repeat(64),
            ingest_status: IngestStatus::Parsed,
            truncated: false,
            warnings: vec![ParseWarning {
                code: "test".to_owned(),
                message: "test warning".to_owned(),
                limit: None,
            }],
            injection_signals: signals,
        }
    }

    fn event(message: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: ANALYZE_CLOCK.to_owned(),
            severity: "error".to_owned(),
            message: message.to_owned(),
            source: "test".to_owned(),
            trace_id: None,
            span_id: None,
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn brief_is_deterministic_and_within_each_frozen_budget() {
        let events = vec![
            event("request failed"),
            event("assertion failed: expected 1, actual 2"),
            event("exception: ValueError"),
        ];
        for budget in BRIEF_TOKEN_BUDGETS {
            let config = Config {
                brief_token_budget: budget,
                ..Config::default()
            };
            let first =
                build_brief(&descriptor(Vec::new()), &events, &config).expect("brief generation");
            let second =
                build_brief(&descriptor(Vec::new()), &events, &config).expect("brief generation");
            assert_eq!(first, second);
            assert!(first.token_count <= budget as usize);
            assert!(first.context_tokens <= CONTEXT_TOKEN_CAP);
            assert_eq!(first.digest.timestamp, ANALYZE_CLOCK);
            assert_eq!(
                first.digest.ranked_causes[0].tier,
                crate::contracts::digest::EvidenceTier::S5
            );
        }
    }

    #[test]
    fn taint_is_terminal_and_never_mints_an_approval_token() {
        let brief = build_brief(
            &descriptor(vec!["instruction-like artifact text".to_owned()]),
            &[event("assertion failed")],
            &Config::default(),
        )
        .expect("tainted brief");
        assert_eq!(brief.digest.verdict, Verdict::Blocked);
        assert_eq!(brief.status, BriefStatus::NeedsHumanInput);
        assert!(brief.state.taint_blocked);
        assert!(brief.state.requires_fresh_session);
        assert_eq!(brief.state.approval_token, None);
        assert!(brief.digest.ranked_causes.is_empty());
        assert_eq!(brief.digest.omitted.len(), 1);
    }

    #[test]
    fn omitted_events_always_carry_a_reason() {
        let events = vec![event(&"long failure detail ".repeat(500))];
        let config = Config {
            brief_token_budget: 1_000,
            ..Config::default()
        };
        let brief = build_brief(&descriptor(Vec::new()), &events, &config).expect("bounded brief");
        assert!(brief.token_count <= 1_000);
        assert!(
            brief
                .digest
                .omitted
                .iter()
                .all(|item| item.contains("omitted because"))
        );
    }

    #[test]
    fn invalid_redaction_configuration_is_refused() {
        let config = Config {
            redaction: false,
            ..Config::default()
        };
        assert_eq!(
            build_brief(&descriptor(Vec::new()), &[event("failure")], &config),
            Err(DigestError::InvalidConfig)
        );
    }
}
