use crate::contracts::repro::Ddmin;
use crate::repro::{
    error::ReproError,
    hash::{is_sha256_hex, sha256_hex},
};

const MAX_DDMIN_INPUT_BYTES: usize = 1024 * 1024;
const MAX_DDMIN_ORACLE_CALLS: u32 = 256;
const MAX_DDMIN_ROUNDS: u32 = 64;

/// Deterministic ceilings for delta debugging. Callers may lower them but may
/// not raise them beyond the frozen product budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DdminLimits {
    pub max_input_bytes: usize,
    pub max_oracle_calls: u32,
    pub max_rounds: u32,
    pub min_elements: usize,
}

impl Default for DdminLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_DDMIN_INPUT_BYTES,
            max_oracle_calls: MAX_DDMIN_ORACLE_CALLS,
            max_rounds: MAX_DDMIN_ROUNDS,
            min_elements: 1,
        }
    }
}

/// Injection point for the security-owned check path. This module never invokes
/// a process, shell, or artifact-derived program.
pub trait DdminOracle {
    fn reproduces(&mut self, candidate: &[u8]) -> Result<bool, String>;
}

/// Composition of the frozen contract record and local minimization evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdminOutcome {
    pub record: Ddmin,
    pub minimized: Vec<u8>,
    pub oracle_calls: u32,
    pub budget_exhausted: bool,
}

/// Runs classic deterministic ddmin over bytes with explicit call/round bounds.
pub fn minimize<O: DdminOracle + ?Sized>(
    input: &[u8],
    limits: DdminLimits,
    oracle: &mut O,
) -> Result<DdminOutcome, ReproError> {
    validate_limits(input, limits)?;
    let input_sha256 = sha256_hex(input);
    let mut calls = 1_u32;
    if !oracle
        .reproduces(input)
        .map_err(ReproError::DdminOracleFailed)?
    {
        return Err(ReproError::DdminDidNotReproduce);
    }

    let mut current = input.to_vec();
    let mut granularity = 2_usize;
    let mut rounds = 0_u32;
    let mut budget_exhausted = false;

    'rounds: while current.len() >= 2 && rounds < limits.max_rounds {
        rounds += 1;
        let chunk_size = current.len().div_ceil(granularity);
        let mut start = 0_usize;
        let mut reduced = false;
        while start < current.len() {
            let end = start.saturating_add(chunk_size).min(current.len());
            let mut candidate = Vec::with_capacity(current.len() - (end - start));
            candidate.extend_from_slice(&current[..start]);
            candidate.extend_from_slice(&current[end..]);

            if candidate.len() >= limits.min_elements {
                if calls >= limits.max_oracle_calls {
                    budget_exhausted = true;
                    break 'rounds;
                }
                calls += 1;
                if oracle
                    .reproduces(&candidate)
                    .map_err(ReproError::DdminOracleFailed)?
                {
                    current = candidate;
                    granularity = granularity.saturating_sub(1).max(2);
                    reduced = true;
                    break;
                }
            }
            start = end;
        }

        if current.len() < 2 {
            break;
        }
        if reduced {
            continue;
        }
        if granularity >= current.len() {
            break;
        }
        granularity = granularity.saturating_mul(2).min(current.len());
    }

    let output_sha256 = sha256_hex(&current);
    Ok(DdminOutcome {
        record: Ddmin {
            bounded: true,
            input_sha256,
            output_sha256,
        },
        minimized: current,
        oracle_calls: calls,
        budget_exhausted,
    })
}

fn validate_limits(input: &[u8], limits: DdminLimits) -> Result<(), ReproError> {
    if input.is_empty()
        || input.len() > MAX_DDMIN_INPUT_BYTES
        || limits.max_input_bytes == 0
        || limits.max_input_bytes > MAX_DDMIN_INPUT_BYTES
        || input.len() > limits.max_input_bytes
        || limits.max_oracle_calls == 0
        || limits.max_oracle_calls > MAX_DDMIN_ORACLE_CALLS
        || limits.max_rounds == 0
        || limits.max_rounds > MAX_DDMIN_ROUNDS
        || limits.min_elements == 0
        || limits.min_elements > input.len()
    {
        return Err(ReproError::DdminLimitsInvalid);
    }
    Ok(())
}

pub(crate) fn validate_ddmin(record: &Ddmin) -> Result<(), ReproError> {
    if !record.bounded
        || !is_sha256_hex(&record.input_sha256)
        || !is_sha256_hex(&record.output_sha256)
    {
        return Err(ReproError::InvalidDdmin);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ContainsX;

    impl DdminOracle for ContainsX {
        fn reproduces(&mut self, candidate: &[u8]) -> Result<bool, String> {
            Ok(candidate.contains(&b'x'))
        }
    }

    struct NeverFails;

    impl DdminOracle for NeverFails {
        fn reproduces(&mut self, _candidate: &[u8]) -> Result<bool, String> {
            Ok(false)
        }
    }

    #[test]
    fn ddmin_is_deterministic_and_bounded() {
        let limits = DdminLimits::default();
        let first = minimize(b"axbxcxd", limits, &mut ContainsX).expect("first minimization");
        let second = minimize(b"axbxcxd", limits, &mut ContainsX).expect("second minimization");
        assert_eq!(first, second);
        assert_eq!(first.minimized, b"x");
        assert!(first.record.bounded);
        assert!(first.oracle_calls <= limits.max_oracle_calls);
        assert!(!first.budget_exhausted);
    }

    #[test]
    fn ddmin_rejects_a_non_reproducing_input() {
        assert_eq!(
            minimize(b"abc", DdminLimits::default(), &mut NeverFails),
            Err(ReproError::DdminDidNotReproduce)
        );
    }
}
