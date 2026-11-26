#![forbid(unsafe_code)]

//! Shared in-crate fixtures for harness unit tests. Not part of the public API.

use crate::contracts::evidence::{ExecutionEvidence, HumanPrerequisite, RunRecord};
use crate::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use crate::contracts::status::{InternalCheckStatus, Verdict};

fn run(index: u32, status: InternalCheckStatus) -> RunRecord {
    RunRecord {
        runner_absolute_path: r"C:\bin\cargo.exe".to_owned(),
        argv: vec!["cargo".to_owned(), "test".to_owned()],
        environment_keys: vec!["PATH".to_owned(), "TZ".to_owned()],
        timeout_seconds: 120,
        spawn_index: index,
        captured_sha256: "0".repeat(64),
        emitted_stdout: String::new(),
        emitted_stderr: String::new(),
        truncated: false,
        internal_status: status,
    }
}

pub(crate) fn sample_evidence() -> ExecutionEvidence {
    let mut red_runs = Vec::new();
    let mut green_runs = Vec::new();
    for index in 1..=3 {
        red_runs.push(run(index, InternalCheckStatus::VerifiedRed));
        green_runs.push(run(index + 3, InternalCheckStatus::VerifiedGreen));
    }
    ExecutionEvidence {
        session_id: "session-1".to_owned(),
        check_command: CommandSpec {
            runner: RunnerKind::CargoTest,
            argv: vec!["cargo".to_owned(), "test".to_owned()],
            command_provenance: CommandProvenance::Template,
        },
        fix_command: None,
        red_runs,
        green_runs,
        conditions_sha256: "1".repeat(64),
        verdict: Verdict::FixProven,
        unknowns: Vec::new(),
    }
}

pub(crate) fn sample_prerequisites() -> Vec<HumanPrerequisite> {
    vec![HumanPrerequisite {
        status: Verdict::Blocked,
        runbook: "docs/runbook.md#tag-signing".to_owned(),
    }]
}
