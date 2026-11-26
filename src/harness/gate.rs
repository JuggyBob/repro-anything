#![forbid(unsafe_code)]

//! Gate evaluation using only the canonical status vocabulary.
//!
//! The gate is a pure decision function: it consumes recorded evidence and
//! returns a frozen verdict plus deterministic reasons. It never executes a
//! command, reads a clock, or relaxes a taint decision.

use crate::contracts::CONTRACT_VERSION;
use crate::contracts::evidence::HumanPrerequisite;
use crate::contracts::status::Verdict;
use crate::harness::error::HarnessError;

/// Forbidden as implementation-chosen user-facing status labels.
const FORBIDDEN_USER_LABELS: [&str; 6] = ["success", "pass", "ok", "green", "verified", "likely"];

/// Inputs to a gate decision. All fields come from recorded contract values.
#[derive(Clone, Debug)]
pub struct GateInput<'a> {
    pub contract_version: &'a str,
    pub caller_status: Verdict,
    pub injection_signals: &'a [String],
    pub red_runs: usize,
    pub green_runs: usize,
    pub execution_verdict: Option<Verdict>,
    pub unsupported_kinds: &'a [String],
    pub human_prerequisites: &'a [HumanPrerequisite],
}

/// Frozen gate outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateDecision {
    pub status: Verdict,
    pub reasons: Vec<String>,
}

/// Exact canonical label for a verdict.
#[must_use]
pub const fn canonical_label(verdict: Verdict) -> &'static str {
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

/// True when a label is forbidden as an implementation-chosen user-facing
/// status. Canonical vocabulary labels and frozen internal states are exempt.
#[must_use]
pub fn is_forbidden_user_label(label: &str) -> bool {
    FORBIDDEN_USER_LABELS.contains(&label)
}

/// Evaluates a gate with a fixed precedence: taint, human prerequisites,
/// unsupported kinds, recorded proof, then caller status.
pub fn evaluate_gate(input: &GateInput<'_>) -> Result<GateDecision, HarnessError> {
    if input.contract_version != CONTRACT_VERSION {
        return Err(HarnessError::InvalidContractVersion);
    }

    let tainted = !input.injection_signals.is_empty();
    let needs_human = !input.human_prerequisites.is_empty();
    let unsupported = !input.unsupported_kinds.is_empty();
    let incomplete_proof = input
        .execution_verdict
        .is_some_and(|verdict| verdict == Verdict::FixProven)
        && (input.red_runs != 3 || input.green_runs != 3);

    let status = if tainted {
        Verdict::Blocked
    } else if needs_human {
        Verdict::NeedsInput
    } else if unsupported {
        Verdict::Unsupported
    } else if incomplete_proof {
        Verdict::Inconclusive
    } else {
        input.execution_verdict.unwrap_or(input.caller_status)
    };

    let mut reasons = Vec::new();
    if tainted {
        reasons.push("non-empty injection_signals require a fresh session".to_owned());
    }
    if needs_human {
        reasons.push("human-only prerequisites remain BLOCKED pending owner action".to_owned());
    }
    if unsupported {
        reasons.push("one or more artifact kinds are UNSUPPORTED".to_owned());
    }
    if incomplete_proof {
        reasons.push("proof does not record three red and three green observations".to_owned());
    }
    if reasons.is_empty() {
        reasons.push("recorded conditions were evaluated without escalation".to_owned());
    }

    Ok(GateDecision { status, reasons })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::testing::sample_prerequisites;

    fn input<'a>(
        status: Verdict,
        signals: &'a [String],
        execution: Option<Verdict>,
        prerequisites: &'a [HumanPrerequisite],
    ) -> GateInput<'a> {
        GateInput {
            contract_version: CONTRACT_VERSION,
            caller_status: status,
            injection_signals: signals,
            red_runs: 3,
            green_runs: 3,
            execution_verdict: execution,
            unsupported_kinds: &[],
            human_prerequisites: prerequisites,
        }
    }

    #[test]
    fn labels_stay_inside_vocabulary() {
        for verdict in [
            Verdict::Reproduced,
            Verdict::NotReproduced,
            Verdict::Inconclusive,
            Verdict::FixProven,
            Verdict::Error,
            Verdict::Blocked,
            Verdict::NeedsInput,
            Verdict::Unsupported,
        ] {
            assert!(!is_forbidden_user_label(canonical_label(verdict)));
        }
        assert!(is_forbidden_user_label("success"));
        assert!(is_forbidden_user_label("verified"));
    }

    #[test]
    fn taint_dominates_recorded_proof() {
        let signals = vec!["instruction-like text".to_owned()];
        let decision = evaluate_gate(&input(
            Verdict::FixProven,
            &signals,
            Some(Verdict::FixProven),
            &[],
        ))
        .expect("gate");
        assert_eq!(decision.status, Verdict::Blocked);
    }

    #[test]
    fn human_prerequisite_escalates_to_needs_input() {
        let prerequisites = sample_prerequisites();
        let decision =
            evaluate_gate(&input(Verdict::Reproduced, &[], None, &prerequisites)).expect("gate");
        assert_eq!(decision.status, Verdict::NeedsInput);
    }

    #[test]
    fn incomplete_proof_is_inconclusive() {
        let mut gate = input(Verdict::FixProven, &[], Some(Verdict::FixProven), &[]);
        gate.green_runs = 2;
        let decision = evaluate_gate(&gate).expect("gate");
        assert_eq!(decision.status, Verdict::Inconclusive);
    }
}
