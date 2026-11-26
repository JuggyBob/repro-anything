#![forbid(unsafe_code)]

//! The closed executor rejects shells, artifact-derived programs and argv,
//! uncontained tokens, non-catalogue runners, tainted sessions, and any
//! attempt to mint provenance or exceed frozen spawn/output/time caps.

use std::path::{Path, PathBuf};

use repro_anything::cli::exec::{command_from_template, command_from_trailing};
use repro_anything::contracts::repro::RunnerKind;
use repro_anything::contracts::session::SessionState;
use repro_anything::security::limits::LimitOutcome;
use repro_anything::security::{
    CAPTURED_BYTES, EMITTED_BYTES, ENV_ALLOW_LIST, ENV_DENY_LIST, HARD_TOTAL_SECONDS, MAX_SPAWNS,
    RUNNER_SECONDS, SecurityError, SpawnBudget, budgets_are_frozen, build_std_command, check_limit,
    is_forbidden_program, validate_command, validate_provenance_str,
};

use crate::common::{catalogue, command, workspace_root};

/// DECISION-053/054: the only PATH value a clean runner may receive — the
/// product directory followed by exactly the two enumerated trusted Windows
/// toolchain directories. No host PATH entry and no wildcard is accepted.
fn pinned_toolchain_path(product_dir: &Path) -> std::ffi::OsString {
    #[cfg(windows)]
    {
        let dirs = [
            product_dir.to_path_buf(),
            PathBuf::from(
                r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64",
            ),
            PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64"),
        ];
        std::env::join_paths(dirs).expect("pinned toolchain PATH")
    }
    #[cfg(not(windows))]
    {
        product_dir.as_os_str().to_owned()
    }
}

#[test]
fn shells_interpreters_and_script_extensions_are_rejected() {
    for name in [
        "sh",
        "bash",
        "dash",
        "zsh",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "eval",
        "python",
        "python3",
        "node",
        "perl",
        "ruby",
        "osascript",
        "C:\\Windows\\System32\\cmd.exe",
        "/bin/bash",
        "run.bat",
        "run.cmd",
        "run.ps1",
        "run.sh",
    ] {
        assert!(
            is_forbidden_program(name),
            "accepted forbidden program: {name}"
        );
    }
    assert!(!is_forbidden_program("cargo"));

    assert!(command_from_template("bash -c echo").is_err());
    assert!(command_from_template("cargo build").is_err());
    assert!(command_from_template("cargo test && rm -rf /").is_err());
    assert!(command_from_trailing(&["sh".to_owned()]).is_err());
    assert!(command_from_trailing(&["cmd.exe".to_owned(), "/c".to_owned()]).is_err());
    assert!(command_from_trailing(&["python3".to_owned(), "-c".to_owned()]).is_err());
}

#[test]
fn artifact_derived_argv_and_provenance_are_rejected() {
    let catalogue = catalogue();
    let hostile_argv: &[&[&str]] = &[
        &["test", "; cat /etc/passwd"],
        &["test", "| sh"],
        &["test", "`id`"],
        &["test", "$(id)"],
        &["test", "../../etc/passwd"],
        &["test", "/etc/passwd"],
        &["test", "C:\\Windows\\System32\\cmd.exe"],
        &["test", ""],
        &["test", "a\nb"],
        &["test", "a&b"],
    ];
    for argv in hostile_argv {
        let spec = command(RunnerKind::CargoTest, argv);
        assert!(
            validate_command(&spec, &catalogue, &SessionState::default()).is_err(),
            "accepted hostile argv: {argv:?}"
        );
    }

    assert!(matches!(
        validate_provenance_str("artifact"),
        Err(SecurityError::InvalidProvenance)
    ));
    assert!(validate_provenance_str("").is_err());
    assert!(validate_provenance_str("caller_shell").is_err());
    assert!(validate_provenance_str("template").is_ok());
    assert!(validate_provenance_str("caller").is_ok());
}

#[test]
fn taint_blocks_execution_and_reset_clears_only_taint() {
    let catalogue = catalogue();
    let spec = command(RunnerKind::CargoTest, &["test", "--locked"]);

    let tainted = SessionState::tainted();
    assert!(matches!(
        validate_command(&spec, &catalogue, &tainted),
        Err(SecurityError::TaintBlocked)
    ));

    let mut reset = tainted.clone();
    reset.reset();
    assert_eq!(reset, SessionState::default());
    assert_eq!(reset.approval_token, None);

    let validated = validate_command(&spec, &catalogue, &reset).expect("clean command validated");
    assert!(catalogue.resolve(validated.runner).is_absolute());
    assert!(catalogue.contains(catalogue.resolve(RunnerKind::CargoTest)));
    assert!(!catalogue.contains(std::path::Path::new("cargo")));
    assert!(!catalogue.contains(std::path::Path::new("cmd.exe")));

    // Reset clears taint only: the catalogue and argv gates remain identical.
    let hostile = command(RunnerKind::CargoTest, &["test", "| sh"]);
    assert!(validate_command(&hostile, &catalogue, &reset).is_err());
    assert!(matches!(
        validate_provenance_str("artifact"),
        Err(SecurityError::InvalidProvenance)
    ));
}

#[test]
fn spawn_budget_and_frozen_caps_hold() {
    let mut budget = SpawnBudget::new();
    for expected in 1..=MAX_SPAWNS {
        assert_eq!(budget.try_acquire().expect("spawn slot").get(), expected);
    }
    assert!(budget.try_acquire().is_err());
    assert_eq!(budget.remaining(), 0);

    assert!(budgets_are_frozen());
    assert_eq!(
        check_limit(u64::from(MAX_SPAWNS), u64::from(MAX_SPAWNS)),
        LimitOutcome::Within
    );
    assert_eq!(
        check_limit(u64::from(MAX_SPAWNS) + 1, u64::from(MAX_SPAWNS)),
        LimitOutcome::Hit {
            limit: u64::from(MAX_SPAWNS)
        }
    );
    assert_eq!(CAPTURED_BYTES, 1_048_576);
    assert_eq!(EMITTED_BYTES, 8192);
    assert_eq!(RUNNER_SECONDS, 120);
    assert_eq!(HARD_TOTAL_SECONDS, 600);
}

#[test]
fn validated_command_uses_absolute_program_and_clean_environment() {
    let catalogue = catalogue();
    let spec = command(RunnerKind::CargoTest, &["test", "--locked", "--offline"]);
    let validated =
        validate_command(&spec, &catalogue, &SessionState::default()).expect("validated command");
    let product_dir = workspace_root("exec-product");
    let mut budget = SpawnBudget::new();

    let (built, index, keys) = build_std_command(&validated, &product_dir, &mut budget)
        .expect("built command with frozen controls");
    assert_eq!(index.get(), 1);
    assert_eq!(
        built.get_program(),
        catalogue.resolve(RunnerKind::CargoTest)
    );
    let args: Vec<_> = built.get_args().collect();
    assert_eq!(args.len(), validated.argv.len());
    for (observed, expected) in args.iter().zip(&validated.argv) {
        assert_eq!(observed.to_string_lossy(), expected.as_str());
    }
    assert!(keys.iter().any(|key| key == "PATH"));
    for denied in ENV_DENY_LIST {
        assert!(
            !keys.iter().any(|key| key.eq_ignore_ascii_case(denied)),
            "denied env key survived: {denied}"
        );
    }
    let path_value = built
        .get_envs()
        .find(|(key, _)| key.to_str() == Some("PATH"))
        .and_then(|(_, value)| value)
        .expect("pinned PATH value");
    assert_eq!(
        path_value.to_os_string(),
        pinned_toolchain_path(&product_dir),
        "PATH must be pinned to the product dir plus exactly the trusted toolchain dirs (DECISION-054)"
    );

    for (key, _) in built.get_envs() {
        let key = key.to_str().expect("UTF-8 env key");
        let allowed = key == "PATH" || ENV_ALLOW_LIST.contains(&key) || key.starts_with("LC_");
        assert!(allowed, "unexpected env key survived: {key}");
    }

    // DECISION-046 / BUG-067: cover CARGO_HOME passthrough explicitly instead of
    // letting it be silently inherited from ENV_ALLOW_LIST. CARGO_HOME is a
    // trusted toolchain cache path supplied by the parent process, never
    // artifact-controlled data. The runner retains it exactly when the frozen
    // allow-list names it AND the parent supplied it; env_clear() still drops
    // every other key. No network, artifact-execution or containment guarantee
    // is relaxed by this named entry.
    let cargo_home_allow_listed = ENV_ALLOW_LIST.contains(&"CARGO_HOME");
    let observed_cargo_home = built
        .get_envs()
        .find(|(key, _)| key.to_str() == Some("CARGO_HOME"))
        .and_then(|(_, value)| value);
    let parent_cargo_home = std::env::var_os("CARGO_HOME");
    assert_eq!(
        observed_cargo_home.is_some(),
        cargo_home_allow_listed && parent_cargo_home.is_some(),
        "CARGO_HOME passthrough must track its explicit allow-list membership (DECISION-046)"
    );
    assert!(
        !ENV_DENY_LIST
            .iter()
            .any(|denied| "CARGO_HOME".eq_ignore_ascii_case(denied)),
        "CARGO_HOME must never be deny-listed (DECISION-046)"
    );
    if let Some(value) = observed_cargo_home {
        assert_eq!(
            value,
            parent_cargo_home.expect("parent CARGO_HOME"),
            "CARGO_HOME must be the trusted parent-supplied toolchain cache path"
        );
        let lowered = value.to_string_lossy().to_ascii_lowercase();
        for shape in ["sk-", "ghp_", "akia", "password=", "token="] {
            assert!(
                !lowered.contains(shape),
                "credential-shaped CARGO_HOME survived"
            );
        }
    }

    // The same budget shared with the executor is exhausted one spawn at a time.
    for _ in 1..MAX_SPAWNS {
        assert!(build_std_command(&validated, &product_dir, &mut budget).is_ok());
    }
    assert!(build_std_command(&validated, &product_dir, &mut budget).is_err());
}
