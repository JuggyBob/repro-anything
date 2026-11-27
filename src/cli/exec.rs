#![forbid(unsafe_code)]

//! The single execution path shared by CLI `run` and CLI `verify`.
//!
//! Both commands resolve to a catalogue runner, attach explicit `template` or
//! `caller` provenance, and pass through `security::executor::validate_command`
//! and `run_async`. No shell, absolute or path-like argv token, artifact-derived
//! program, or `artifact` provenance can reach a process. The catalogue,
//! product directory, and workdir are injected by scaffold from its pinned
//! install manifest; until that wiring exists the default context refuses
//! execution with canonical `BLOCKED` (exit 2).

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::cli::error::CliError;
use crate::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use crate::contracts::session::SessionState;
use crate::contracts::status::InternalCheckStatus;
use crate::security::executor::{
    RunnerCatalogue, SpawnBudget, ValidatedCommand, run_async,
    validate_command as security_validate_command,
};

/// Injected execution dependencies. Kept optional so the CLI surface can be
/// implemented and reviewed before scaffold's binary/manifest wiring lands.
#[derive(Default)]
pub struct ExecutionContext {
    pub catalogue: Option<RunnerCatalogue>,
    pub product_dir: Option<PathBuf>,
    pub workdir: Option<PathBuf>,
}

impl ExecutionContext {
    #[must_use]
    pub fn with_runners(
        catalogue: RunnerCatalogue,
        product_dir: PathBuf,
        workdir: PathBuf,
    ) -> Self {
        Self {
            catalogue: Some(catalogue),
            product_dir: Some(product_dir),
            workdir: Some(workdir),
        }
    }
}

/// Accept only the three frozen check-command templates, optionally bounded
/// to one explicit test target (`--test <name>`) as authorized by DECISION-105.
/// The target must be a simple identifier: no path, shell token or artifact
/// text may enter argv. All other validation remains unchanged.
fn bounded_target_suffix(words: &[&str]) -> Result<Vec<String>, CliError> {
    match words {
        ["--test", name]
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-') =>
        {
            Ok(vec!["--test".to_owned(), (*name).to_owned()])
        }
        _ => Err(CliError::Refused("runner_not_in_catalogue")),
    }
}

/// Accept only the three frozen check-command templates, optionally bounded
/// to one explicit test target. Runner kind and provenance are unchanged.
pub fn command_from_template(template: &str) -> Result<(RunnerKind, Vec<String>), CliError> {
    let words: Vec<&str> = template.trim().split_whitespace().collect();
    match words.as_slice() {
        ["cargo", "test"] => Ok((RunnerKind::CargoTest, vec!["test".to_owned()])),
        ["cargo", "test", rest @ ..] => {
            let mut argv = vec!["test".to_owned()];
            argv.extend(bounded_target_suffix(rest)?);
            Ok((RunnerKind::CargoTest, argv))
        }
        ["cargo", "nextest", "run"] => Ok((
            RunnerKind::CargoNextest,
            vec!["nextest".to_owned(), "run".to_owned()],
        )),
        ["cargo", "nextest", "run", rest @ ..] => {
            let mut argv = vec!["nextest".to_owned(), "run".to_owned()];
            argv.extend(bounded_target_suffix(rest)?);
            Ok((RunnerKind::CargoNextest, argv))
        }
        ["pinned-test-runner"] => Ok((RunnerKind::PinnedTestRunner, vec!["test".to_owned()])),
        _ => Err(CliError::Refused("runner_not_in_catalogue")),
    }
}

/// Caller argv after `--` is accepted only when its prefix names a catalogue
/// runner. The remaining tokens are validated by the shared executor, one
/// `.arg()` per token; no program or path from an artifact is ever accepted.
pub fn command_from_trailing(argv: &[String]) -> Result<(RunnerKind, Vec<String>), CliError> {
    let (first, rest) = argv
        .split_first()
        .ok_or(CliError::Refused("runner_not_in_catalogue"))?;
    match first.as_str() {
        "cargo" => {
            let (subcommand, tail) = rest
                .split_first()
                .ok_or(CliError::Refused("runner_not_in_catalogue"))?;
            match subcommand.as_str() {
                "test" => Ok((RunnerKind::CargoTest, with_tail(&["test"], tail))),
                "nextest" => {
                    let (run, tail) = tail
                        .split_first()
                        .ok_or(CliError::Refused("runner_not_in_catalogue"))?;
                    if run != "run" {
                        return Err(CliError::Refused("runner_not_in_catalogue"));
                    }
                    Ok((
                        RunnerKind::CargoNextest,
                        with_tail(&["nextest", "run"], tail),
                    ))
                }
                _ => Err(CliError::Refused("runner_not_in_catalogue")),
            }
        }
        "pinned-test-runner" => Ok((RunnerKind::PinnedTestRunner, rest.to_vec())),
        _ => Err(CliError::Refused("runner_not_in_catalogue")),
    }
}

fn with_tail(prefix: &[&str], tail: &[String]) -> Vec<String> {
    let mut argv: Vec<String> = prefix.iter().map(|value| (*value).to_owned()).collect();
    argv.extend_from_slice(tail);
    argv
}

/// Convert a stored repro command back into its catalogue runner and argv.
#[must_use]
pub fn command_from_spec(spec: &CommandSpec) -> (RunnerKind, Vec<String>) {
    (spec.runner, spec.argv.clone())
}

/// Validate one command through the shared, fail-closed executor gate.
pub fn check_spec(
    runner: RunnerKind,
    argv: Vec<String>,
    provenance: CommandProvenance,
    taint: &SessionState,
    context: &ExecutionContext,
) -> Result<ValidatedCommand, CliError> {
    let spec = CommandSpec {
        runner,
        argv,
        command_provenance: provenance,
    };
    crate::core::validation::validate_command(&spec)
        .map_err(|_| CliError::Refused("runner_argv_rejected"))?;
    let catalogue = context
        .catalogue
        .as_ref()
        .ok_or(CliError::Refused("runner_catalogue_not_wired"))?;
    security_validate_command(&spec, catalogue, taint)
        .map_err(|error| CliError::from_security(&error))
}

/// Build a budget seeded to the caller's one-based spawn index by consuming
/// the preceding slots through the same frozen `try_acquire` gate. Spawn cap,
/// hard-total budget, and fail-closed behaviour are never bypassed: an index
/// beyond the cap is refused rather than silently wrapped or reset.
fn seeded_budget(spawn_index: u32) -> Result<SpawnBudget, CliError> {
    if spawn_index == 0 {
        return Err(CliError::Refused("invalid_spawn_index"));
    }
    if spawn_index > crate::security::MAX_SPAWNS {
        return Err(CliError::Refused("budget_exceeded"));
    }
    let mut budget = SpawnBudget::new();
    for _ in 1..spawn_index {
        budget
            .try_acquire()
            .map_err(|error| CliError::from_security(&error))?;
    }
    Ok(budget)
}

/// Execute through the same capped, recorded path used by MCP `run_check`.
/// Fresh command invocations start at spawn index 1; proof phases that must
/// continue a shared sequence use `execute_seeded`.
pub fn execute(
    validated: &ValidatedCommand,
    context: &ExecutionContext,
    expected: InternalCheckStatus,
) -> Result<crate::security::executor::RunOutcome, CliError> {
    execute_seeded(validated, context, expected, 1)
}

/// Execute at a specific one-based `spawn_index`, so a sequence of six proof
/// runs records `1,2,3,4,5,6` instead of six fresh `1` values. The index is
/// applied only through the frozen `try_acquire` gate; no budget is weakened.
pub fn execute_seeded(
    validated: &ValidatedCommand,
    context: &ExecutionContext,
    expected: InternalCheckStatus,
    spawn_index: u32,
) -> Result<crate::security::executor::RunOutcome, CliError> {
    let product_dir = context
        .product_dir
        .as_ref()
        .ok_or(CliError::Refused("product_dir_not_wired"))?;
    let workdir = context
        .workdir
        .as_ref()
        .ok_or(CliError::Refused("workdir_not_wired"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| CliError::Error("runtime_unavailable"))?;
    let mut budget = seeded_budget(spawn_index)?;
    runtime
        .block_on(run_async(
            validated,
            product_dir,
            workdir,
            &mut budget,
            expected,
        ))
        .map_err(|error| CliError::from_security(&error))
}

/// Alias for `execute_seeded`, named for callers that pass an explicit seed.
pub fn execute_with_seed(
    validated: &ValidatedCommand,
    context: &ExecutionContext,
    expected: InternalCheckStatus,
    spawn_index: u32,
) -> Result<crate::security::executor::RunOutcome, CliError> {
    execute_seeded(validated, context, expected, spawn_index)
}

/// Alias for `execute_seeded`, named for callers that pass an explicit index.
pub fn execute_with_spawn_index(
    validated: &ValidatedCommand,
    context: &ExecutionContext,
    expected: InternalCheckStatus,
    spawn_index: u32,
) -> Result<crate::security::executor::RunOutcome, CliError> {
    execute_seeded(validated, context, expected, spawn_index)
}

/// Data-free description of a validated command. Emitted output intentionally
/// excludes captured test text, which may be artifact-derived.
#[must_use]
pub fn describe(validated: &ValidatedCommand) -> crate::cli::output::Details<'static> {
    let mut details = BTreeMap::new();
    details.insert(
        "runner_absolute_path",
        validated
            .absolute_path
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    details.insert("argv", validated.argv.join(" ").into());
    details.insert(
        "command_provenance",
        match validated.provenance {
            CommandProvenance::Template => "template".into(),
            CommandProvenance::Caller => "caller".into(),
        },
    );
    details
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_frozen_templates_are_accepted() {
        assert_eq!(
            command_from_template("cargo test").unwrap(),
            (RunnerKind::CargoTest, vec!["test".to_owned()])
        );
        assert!(command_from_template("bash -c x").is_err());
        assert!(command_from_template("cargo build").is_err());
    }

    #[test]
    fn caller_prefix_must_be_catalogue_runner() {
        assert!(command_from_trailing(&["cargo".to_owned(), "test".to_owned()]).is_ok());
        assert!(command_from_trailing(&["sh".to_owned()]).is_err());
        assert!(command_from_trailing(&[]).is_err());
    }

    #[test]
    fn missing_catalogue_refuses_closed() {
        let error = check_spec(
            RunnerKind::CargoTest,
            vec!["test".to_owned()],
            CommandProvenance::Caller,
            &SessionState::default(),
            &ExecutionContext::default(),
        )
        .unwrap_err();
        assert_eq!(error, CliError::Refused("runner_catalogue_not_wired"));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn seeded_budget_is_monotonic_and_capped() {
        let mut first = seeded_budget(1).expect("index 1");
        assert_eq!(first.try_acquire().expect("first actual run").get(), 1);
        let mut fourth = seeded_budget(4).expect("index 4");
        assert_eq!(fourth.remaining(), crate::security::MAX_SPAWNS - 3);
        assert_eq!(fourth.try_acquire().expect("fourth run").get(), 4);
        assert!(matches!(
            seeded_budget(0),
            Err(CliError::Refused("invalid_spawn_index"))
        ));
        assert!(matches!(
            seeded_budget(crate::security::MAX_SPAWNS + 1),
            Err(CliError::Refused("budget_exceeded"))
        ));
    }
}
