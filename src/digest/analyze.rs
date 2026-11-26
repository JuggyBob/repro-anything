#![forbid(unsafe_code)]

//! Deterministic D1-D5 scoring and S0-S6 evidence classification.

use std::collections::BTreeMap;

use crate::contracts::digest::{DigestDimension, DimensionScore, EvidenceTier, RankedCause};
use crate::contracts::model::NormalizedEvent;

#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    pub(crate) index: usize,
    pub(crate) event_id: String,
    pub(crate) event: NormalizedEvent,
    pub(crate) tier: EvidenceTier,
    pub(crate) scores: [u8; 5],
    dimension_reasons: [String; 5],
    tier_reason: String,
}

impl Candidate {
    pub(crate) fn dimension_scores(&self) -> Vec<DimensionScore> {
        [
            DigestDimension::D1,
            DigestDimension::D2,
            DigestDimension::D3,
            DigestDimension::D4,
            DigestDimension::D5,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, dimension)| DimensionScore {
            dimension,
            score: self.scores[index],
            reason: self.dimension_reasons[index].clone(),
        })
        .collect()
    }

    pub(crate) fn ranked_cause(&self, rank: u32) -> RankedCause {
        let mut reasons = vec![format!(
            "Selected at {}: {}",
            tier_label(self.tier),
            self.tier_reason
        )];
        reasons.extend(self.dimension_reasons.iter().cloned());
        RankedCause {
            event_id: self.event_id.clone(),
            rank,
            tier: self.tier,
            dimensions: self.dimension_scores(),
            reasons,
        }
    }

    pub(crate) fn selection_reason(&self) -> String {
        format!("{}; {}", tier_label(self.tier), self.tier_reason)
    }
}

pub(crate) fn event_id(index: usize) -> String {
    format!("event-{:06}", index + 1)
}

pub(crate) fn score_candidates(events: &[NormalizedEvent]) -> Vec<Candidate> {
    let tiers: Vec<EvidenceTier> = events.iter().map(classify_tier).collect();
    let tier_reasons: Vec<String> = events.iter().map(tier_reason).collect();
    let message_counts = message_frequencies(events);
    let anchors: Vec<usize> = tiers
        .iter()
        .enumerate()
        .filter_map(|(index, tier)| (tier.ordinal() >= EvidenceTier::S4.ordinal()).then_some(index))
        .collect();

    events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let scores = score_dimensions(
                index,
                event,
                tiers[index],
                &anchors,
                events,
                &message_counts,
            );
            let dimension_reasons = dimension_reasons(
                index,
                event,
                tiers[index],
                &anchors,
                events,
                &message_counts,
                &scores,
            );
            Candidate {
                index,
                event_id: event_id(index),
                event: event.clone(),
                tier: tiers[index],
                scores,
                dimension_reasons,
                tier_reason: tier_reasons[index].clone(),
            }
        })
        .collect()
}

pub(crate) fn rank_candidates(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_by(|left, right| {
        right
            .tier
            .ordinal()
            .cmp(&left.tier.ordinal())
            .then_with(|| right.scores[3].cmp(&left.scores[3]))
            .then_with(|| right.scores[1].cmp(&left.scores[1]))
            .then_with(|| right.scores[2].cmp(&left.scores[2]))
            .then_with(|| right.scores[0].cmp(&left.scores[0]))
            .then_with(|| right.scores[4].cmp(&left.scores[4]))
            .then_with(|| left.event_id.cmp(&right.event_id))
    });
    candidates
}

pub(crate) fn proof_verdicts(candidates: &[Candidate]) -> Vec<crate::contracts::status::Verdict> {
    let mut verdicts = Vec::new();
    for candidate in candidates
        .iter()
        .filter(|candidate| candidate.tier == EvidenceTier::S6)
    {
        if let Some(verdict) = candidate.event.attributes.iter().find_map(|(key, value)| {
            let normalized = key.to_ascii_lowercase();
            matches!(
                normalized.as_str(),
                "proof_verdict" | "proofverdict" | "verdict"
            )
            .then(|| parse_verdict(value))
            .flatten()
        }) {
            if !verdicts.contains(&verdict) {
                verdicts.push(verdict);
            }
        }
    }
    verdicts
}

fn parse_verdict(value: &str) -> Option<crate::contracts::status::Verdict> {
    use crate::contracts::status::Verdict;
    match value {
        "REPRODUCED" => Some(Verdict::Reproduced),
        "NOT_REPRODUCED" => Some(Verdict::NotReproduced),
        "INCONCLUSIVE" => Some(Verdict::Inconclusive),
        "FIX_PROVEN" => Some(Verdict::FixProven),
        "ERROR" => Some(Verdict::Error),
        "BLOCKED" => Some(Verdict::Blocked),
        "NEEDS_INPUT" => Some(Verdict::NeedsInput),
        "UNSUPPORTED" => Some(Verdict::Unsupported),
        _ => None,
    }
}

fn classify_tier(event: &NormalizedEvent) -> EvidenceTier {
    let message = event.message.to_ascii_lowercase();
    let attributes = attribute_values(event);
    let proof_marker = message.contains("red→green")
        || message.contains("red-to-green")
        || message.contains("recorded reproduction")
        || attributes.iter().any(|value| {
            matches!(
                value.as_str(),
                "reproduction_proof" | "red_green_proof" | "recorded_reproduction"
            )
        });
    if proof_marker {
        return EvidenceTier::S6;
    }
    if message.contains("assertion failed")
        || message.contains("assertion error")
        || message.contains("test failed")
        || message.contains("tests failed")
        || message.contains("test result: failed")
        || message.contains("panicked at")
        || attributes
            .iter()
            .any(|value| matches!(value.as_str(), "assertion_failure" | "test_failure"))
    {
        return EvidenceTier::S5;
    }
    if message.contains("exception")
        || message.contains("traceback")
        || message.contains("stack trace")
        || message.contains("panic")
        || event.attributes.keys().any(|key| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "exception_type" | "stack_frames" | "stacktrace"
            )
        })
    {
        return EvidenceTier::S4;
    }
    match event.severity.to_ascii_lowercase().as_str() {
        "error" | "fatal" | "critical" | "err" => EvidenceTier::S3,
        "warning" | "warn" => EvidenceTier::S2,
        "metadata" | "context" => EvidenceTier::S0,
        "debug" | "trace" | "info" | "information" | "notice" => EvidenceTier::S1,
        _ if message.starts_with("error") || message.contains(" failed") => EvidenceTier::S3,
        _ if message.contains("warning") || message.contains("anomaly") => EvidenceTier::S2,
        _ => EvidenceTier::S1,
    }
}

fn tier_reason(event: &NormalizedEvent) -> String {
    match classify_tier(event) {
        EvidenceTier::S0 => "metadata/context only".to_owned(),
        EvidenceTier::S1 => "informational log".to_owned(),
        EvidenceTier::S2 => "warning or anomaly".to_owned(),
        EvidenceTier::S3 => "error event".to_owned(),
        EvidenceTier::S4 => "exception/failure signature".to_owned(),
        EvidenceTier::S5 => "assertion or test failure".to_owned(),
        EvidenceTier::S6 => "recorded reproduction proof".to_owned(),
    }
}

fn score_dimensions(
    index: usize,
    event: &NormalizedEvent,
    tier: EvidenceTier,
    anchors: &[usize],
    events: &[NormalizedEvent],
    message_counts: &BTreeMap<String, usize>,
) -> [u8; 5] {
    let message = normalize_signature(&event.message);
    let repeated = message_counts.get(&message).copied().unwrap_or(0) > 1;
    let d1 = match tier {
        EvidenceTier::S6 | EvidenceTier::S5 => 3,
        EvidenceTier::S4 => 3,
        EvidenceTier::S3 => 2,
        EvidenceTier::S2 => 1,
        EvidenceTier::S1 | EvidenceTier::S0 if repeated => 1,
        EvidenceTier::S1 | EvidenceTier::S0 if !message.is_empty() => 1,
        EvidenceTier::S1 | EvidenceTier::S0 => 0,
    };

    let proximity = nearest_anchor(index, event, tier, anchors, events);
    let d2 = match proximity {
        Some((_anchor, distance)) if distance <= 2 => 3,
        Some((_anchor, distance)) if distance <= 5 => 2,
        Some(_) => 1,
        None if tier.ordinal() >= EvidenceTier::S4.ordinal() => 3,
        None => 0,
    };

    let anomaly = contains_any(
        &message,
        &[
            "anomaly",
            "unexpected",
            "timeout",
            "timed out",
            "deadlock",
            "leak",
            "refused",
        ],
    );
    let d3 = if anomaly && tier.ordinal() >= EvidenceTier::S2.ordinal() {
        3
    } else if tier.ordinal() >= EvidenceTier::S2.ordinal() {
        2
    } else if !message.is_empty() && !repeated {
        1
    } else {
        0
    };

    let reproduction = contains_any(
        &message,
        &[
            "test", "assert", "panic", "stack", "repro", "command", "cargo", "failed", "failure",
            "timeout", "file", "line",
        ],
    );
    let d4 = match tier {
        EvidenceTier::S6 | EvidenceTier::S5 => 3,
        EvidenceTier::S4 | EvidenceTier::S3 if reproduction => 2,
        EvidenceTier::S4 | EvidenceTier::S3 => 1,
        EvidenceTier::S2 if reproduction => 1,
        _ => 0,
    };

    let actionability = contains_any(
        &message,
        &[
            "expected",
            "actual",
            "fix",
            "retry",
            "timeout",
            "permission",
            "missing",
            "not found",
            "suggest",
        ],
    );
    let d5 = match tier {
        EvidenceTier::S6 | EvidenceTier::S5 => 3,
        EvidenceTier::S4 if actionability || has_stack(event) => 2,
        EvidenceTier::S4 => 1,
        EvidenceTier::S3 | EvidenceTier::S2 if actionability => 1,
        _ => 0,
    };

    [d1, d2, d3, d4, d5]
}

fn dimension_reasons(
    index: usize,
    event: &NormalizedEvent,
    tier: EvidenceTier,
    anchors: &[usize],
    events: &[NormalizedEvent],
    message_counts: &BTreeMap<String, usize>,
    scores: &[u8; 5],
) -> [String; 5] {
    let message = normalize_signature(&event.message);
    let repeated = message_counts.get(&message).copied().unwrap_or(0) > 1;
    let d1 = if repeated {
        "D1: repeated failure signature preserves temporal ordering".to_owned()
    } else if tier.ordinal() >= EvidenceTier::S4.ordinal() {
        "D1: explicit failure signature".to_owned()
    } else if message.is_empty() {
        "D1: no message or temporal signature recorded".to_owned()
    } else {
        "D1: ordered event message provides weak temporal context".to_owned()
    };

    let d2 = match nearest_anchor(index, event, tier, anchors, events) {
        Some((anchor, distance)) => format!(
            "D2: {} is {} event steps from failure anchor {}",
            event_id(index),
            distance,
            event_id(anchor)
        ),
        None if tier.ordinal() >= EvidenceTier::S4.ordinal() => {
            "D2: event is itself a failure anchor".to_owned()
        }
        None => "D2: no trace, parent-span, or source proximity to a failure anchor".to_owned(),
    };

    let d3 = if scores[2] == 3 {
        "D3: warning/error combined with anomaly or deviation cues".to_owned()
    } else if scores[2] == 2 {
        "D3: error-level deviation from informational context".to_owned()
    } else if scores[2] == 1 {
        "D3: non-repeated message is a weak anomaly signal".to_owned()
    } else {
        "D3: no anomaly or baseline deviation recorded".to_owned()
    };

    let d4 = if scores[3] == 3 {
        "D4: assertion, test, or recorded reproduction evidence".to_owned()
    } else if scores[3] == 2 {
        "D4: failure signature includes reproduction cues".to_owned()
    } else if scores[3] == 1 {
        "D4: limited reproduction relevance".to_owned()
    } else {
        "D4: no reproduction-relevant command, test, or stack cue".to_owned()
    };

    let d5 = if scores[4] == 3 {
        "D5: directly actionable test or reproduction evidence".to_owned()
    } else if scores[4] == 2 {
        "D5: exception includes stack or remediation cues".to_owned()
    } else if scores[4] == 1 {
        "D5: limited remediation or verification leverage".to_owned()
    } else {
        "D5: no fix leverage or verification action recorded".to_owned()
    };

    [d1, d2, d3, d4, d5]
}

fn nearest_anchor(
    index: usize,
    event: &NormalizedEvent,
    tier: EvidenceTier,
    anchors: &[usize],
    events: &[NormalizedEvent],
) -> Option<(usize, usize)> {
    if tier.ordinal() >= EvidenceTier::S4.ordinal() {
        return None;
    }
    anchors
        .iter()
        .copied()
        .filter_map(|anchor| {
            let distance = index.abs_diff(anchor);
            linked(event, &events[anchor]).then_some((anchor, distance))
        })
        .min_by_key(|(anchor, distance)| (*distance, *anchor))
}

fn linked(left: &NormalizedEvent, right: &NormalizedEvent) -> bool {
    if left.source == right.source {
        return true;
    }
    if let (Some(left_trace), Some(right_trace)) = (&left.trace_id, &right.trace_id) {
        if !left_trace.is_empty() && left_trace == right_trace {
            return true;
        }
    }
    let left_parent = parent_span(left);
    left_parent.is_some() && left_parent == right.span_id.as_ref()
}

fn parent_span(event: &NormalizedEvent) -> Option<&String> {
    event.attributes.iter().find_map(|(key, value)| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "parent_span_id" | "parentspanid"
        )
        .then_some(value)
    })
}

fn has_stack(event: &NormalizedEvent) -> bool {
    event.attributes.keys().any(|key| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "stack_frames" | "stacktrace" | "exception_type"
        )
    })
}

fn message_frequencies(events: &[NormalizedEvent]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for event in events {
        let message = normalize_signature(&event.message);
        *counts.entry(message).or_insert(0usize) += 1;
    }
    counts
}

fn normalize_signature(message: &str) -> String {
    message
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn attribute_values(event: &NormalizedEvent) -> Vec<String> {
    event
        .attributes
        .values()
        .map(|value| value.to_ascii_lowercase())
        .collect()
}

fn contains_any(message: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| message.contains(needle))
}

pub(crate) fn tier_label(tier: EvidenceTier) -> &'static str {
    match tier {
        EvidenceTier::S0 => "S0",
        EvidenceTier::S1 => "S1",
        EvidenceTier::S2 => "S2",
        EvidenceTier::S3 => "S3",
        EvidenceTier::S4 => "S4",
        EvidenceTier::S5 => "S5",
        EvidenceTier::S6 => "S6",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::digest::ANALYZE_CLOCK;

    fn event(severity: &str, message: &str, source: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: ANALYZE_CLOCK.to_owned(),
            severity: severity.to_owned(),
            message: message.to_owned(),
            source: source.to_owned(),
            trace_id: None,
            span_id: None,
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn tiers_follow_frozen_order() {
        assert_eq!(
            classify_tier(&event("info", "starting", "app")),
            EvidenceTier::S1
        );
        assert_eq!(
            classify_tier(&event("warn", "latency anomaly", "app")),
            EvidenceTier::S2
        );
        assert_eq!(
            classify_tier(&event("error", "request failed", "app")),
            EvidenceTier::S3
        );
        assert_eq!(
            classify_tier(&event("error", "exception: ValueError", "app")),
            EvidenceTier::S4
        );
        assert_eq!(
            classify_tier(&event("error", "assertion failed", "test")),
            EvidenceTier::S5
        );
        assert_eq!(
            classify_tier(&event("info", "recorded red→green reproduction", "proof")),
            EvidenceTier::S6
        );
    }

    #[test]
    fn ranking_uses_frozen_dimension_order_and_event_id_tie_break() {
        let candidates = rank_candidates(score_candidates(&[
            event("error", "request failed", "app"),
            event("error", "assertion failed", "test"),
            event("error", "assertion failed", "test"),
        ]));
        assert_eq!(candidates[0].tier, EvidenceTier::S5);
        assert_eq!(candidates[0].event_id, "event-000002");
        assert_eq!(candidates[1].event_id, "event-000003");
        assert_eq!(candidates[2].tier, EvidenceTier::S3);
    }

    #[test]
    fn every_dimension_stays_in_frozen_range() {
        let candidates = score_candidates(&[
            event("info", "starting", "app"),
            event("warn", "unexpected timeout", "app"),
            event("error", "exception: ValueError", "app"),
        ]);
        for candidate in candidates {
            assert!(candidate.scores.iter().all(|score| *score <= 3));
            assert_eq!(candidate.dimension_scores().len(), 5);
        }
    }
}
