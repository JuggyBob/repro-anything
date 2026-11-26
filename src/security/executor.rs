#![forbid(unsafe_code)]

//! Closed runner catalogue, deterministic environment, and capped execution.
//!
//! CLI `run` and MCP `run_check` share this one path. No shell is ever used:
//! the program is an absolute path from the frozen catalogue and each argv
//! token is supplied with a separate `.arg()` call. stdin is null, pipes are
//! capped, timeouts and spawn counts are frozen, and only environment KEY
//! NAMES are recorded — never values.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Result as IoResult;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::contracts::evidence::RunRecord;
use crate::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use crate::contracts::session::SessionState;
use crate::contracts::status::InternalCheckStatus;
use crate::security::error::{SecurityError, SecurityResult};
use crate::security::limits::{
    CAPTURED_BYTES, EMITTED_BYTES, HARD_TOTAL_SECONDS, MAX_SPAWNS, RUNNER_SECONDS,
};

/// Programs that are never permitted as a runner, even if an absolute path is supplied.
const FORBIDDEN_PROGRAMS: &[&str] = &[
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
];

/// Environment keys retained after `env_clear()`. `PATH` is pinned to the
/// product directory plus fixed, trusted MSVC/Windows-SDK toolchain
/// directories; credential-shaped or proxy keys are never retained.
/// (BUG-070 / DECISION-053 adds no key — only the `PATH` value is extended.)
pub const ENV_ALLOW_LIST: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "TMPDIR",
    "TEMP",
    "TZ",
    "LANG",
    "RUSTUP_TOOLCHAIN",
    "CARGO_HOME",
];

/// Keys explicitly removed in addition to `env_clear()` (defense in depth).
pub const ENV_DENY_LIST: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

/// Fixed, admin-installed toolchain directories appended to the pinned `PATH`
/// on Windows so a spawned MSVC `rustc` can find `link.exe`, `lib.exe`,
/// `rc.exe` and `mt.exe`. These are absolute, trusted directories outside the
/// 0700 workspace, so artifact bytes cannot write to them under containment.
/// No environment KEY is added — only the value of the existing `PATH` key
/// changes. (BUG-070 / DECISION-053.)
#[cfg(windows)]
const PINNED_TOOLCHAIN_PATHS: &[&str] = &[
    r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64",
    r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64",
];

/// Build the single pinned `PATH` value: the product directory first, then
/// only the fixed trusted toolchain directories above. If joining is ever
/// impossible, fail closed to the product-directory-only value.
fn pinned_path_value(product_dir: &Path) -> std::ffi::OsString {
    #[cfg(windows)]
    {
        let mut paths = Vec::with_capacity(1 + PINNED_TOOLCHAIN_PATHS.len());
        paths.push(product_dir.to_path_buf());
        paths.extend(PINNED_TOOLCHAIN_PATHS.iter().map(PathBuf::from));
        std::env::join_paths(&paths).unwrap_or_else(|_| product_dir.as_os_str().to_owned())
    }
    #[cfg(not(windows))]
    {
        product_dir.as_os_str().to_owned()
    }
}

/// True for shells, evaluators, interpreters, and script extensions.
#[must_use]
pub fn is_forbidden_program(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    // Split on both separators so a Windows absolute path yields "cmd.exe"
    // even when this code is compiled and tested on a Unix host.
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    let base = Path::new(base)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(base);
    FORBIDDEN_PROGRAMS.contains(&base)
        || base.ends_with(".sh")
        || base.ends_with(".bat")
        || base.ends_with(".cmd")
        || base.ends_with(".ps1")
}

fn credential_shaped(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("sk-")
        || lower.contains("ghp_")
        || lower.contains("akia")
        || (lower.contains("begin ") && lower.contains("private key"))
        || lower.contains("password=")
        || lower.contains("token=")
}

/// Validate and hold the three absolute runner paths from a pinned manifest.
#[derive(Clone, Debug)]
pub struct RunnerCatalogue {
    cargo_test: PathBuf,
    cargo_nextest: PathBuf,
    pinned_test_runner: PathBuf,
}

fn validate_absolute_file(path: &Path) -> SecurityResult<()> {
    if !path.is_absolute() {
        return Err(SecurityError::ForbiddenRunner);
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SecurityError::ForbiddenRunner);
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| SecurityError::ForbiddenRunner)?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(SecurityError::ForbiddenRunner);
    }
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(SecurityError::ForbiddenRunner)?;
    if is_forbidden_program(name) {
        return Err(SecurityError::ShellProgram);
    }
    Ok(())
}

impl RunnerCatalogue {
    /// Construct from caller-supplied absolute paths from the pinned manifest.
    pub fn new(
        cargo_test: PathBuf,
        cargo_nextest: PathBuf,
        pinned_test_runner: PathBuf,
    ) -> SecurityResult<Self> {
        validate_absolute_file(&cargo_test)?;
        validate_absolute_file(&cargo_nextest)?;
        validate_absolute_file(&pinned_test_runner)?;
        Ok(Self {
            cargo_test,
            cargo_nextest,
            pinned_test_runner,
        })
    }

    /// The single absolute program for a catalogue runner kind.
    #[must_use]
    pub fn resolve(&self, kind: RunnerKind) -> &Path {
        match kind {
            RunnerKind::CargoTest => &self.cargo_test,
            RunnerKind::CargoNextest => &self.cargo_nextest,
            RunnerKind::PinnedTestRunner => &self.pinned_test_runner,
        }
    }

    /// True only for one of the three pinned absolute paths.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        path == self.cargo_test || path == self.cargo_nextest || path == self.pinned_test_runner
    }
}

/// Applies `env_clear()` then a pinned allow-list; returns key names only.
#[derive(Clone, Copy, Debug, Default)]
pub struct EnvAllowList;

impl EnvAllowList {
    /// Deterministic environment preparation. `PATH` is pinned to `product_dir`
    /// followed by the fixed trusted toolchain directories; every other key
    /// comes from the unchanged allow-list. No new key is introduced.
    pub fn apply(self, cmd: &mut Command, product_dir: &Path) -> Vec<String> {
        cmd.env_clear();
        for key in ENV_DENY_LIST {
            cmd.env_remove(key);
        }
        let mut accepted: BTreeMap<String, std::ffi::OsString> = BTreeMap::new();
        for (key, value) in std::env::vars_os() {
            let Some(key) = key.to_str() else { continue };
            if key == "PATH" {
                continue;
            }
            let allowed = ENV_ALLOW_LIST.contains(&key) || key.starts_with("LC_");
            if allowed && !credential_shaped(&value.to_string_lossy()) {
                accepted.insert(key.to_owned(), value);
            }
        }
        cmd.env("PATH", pinned_path_value(product_dir));
        let mut keys = vec!["PATH".to_owned()];
        for (key, value) in accepted {
            cmd.env(&key, value);
            keys.push(key);
        }
        keys
    }
}

/// A one-based spawn index proving the spawn cap was applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnIndex(u32);

impl SpawnIndex {
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Bounded spawn count and hard total-time budget, using a monotonic clock
/// (never a wall clock) so analyze paths stay deterministic.
pub struct SpawnBudget {
    used: u32,
    started: Instant,
}

impl Default for SpawnBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl SpawnBudget {
    #[must_use]
    pub fn new() -> Self {
        Self {
            used: 0,
            started: Instant::now(),
        }
    }

    /// Acquire one spawn slot or fail closed.
    pub fn try_acquire(&mut self) -> SecurityResult<SpawnIndex> {
        if self.started.elapsed() >= Duration::from_secs(HARD_TOTAL_SECONDS) {
            return Err(SecurityError::BudgetExceeded);
        }
        if self.used >= MAX_SPAWNS {
            return Err(SecurityError::BudgetExceeded);
        }
        self.used += 1;
        Ok(SpawnIndex(self.used))
    }

    #[must_use]
    pub const fn remaining(&self) -> u32 {
        MAX_SPAWNS - self.used
    }
}

/// A command that passed every gate and is safe to execute.
#[derive(Clone, Debug)]
pub struct ValidatedCommand {
    pub runner: RunnerKind,
    pub absolute_path: PathBuf,
    pub argv: Vec<String>,
    pub provenance: CommandProvenance,
}

/// Accept only the two frozen provenance strings; reject `artifact` explicitly.
pub fn validate_provenance_str(value: &str) -> SecurityResult<CommandProvenance> {
    match value {
        "template" => Ok(CommandProvenance::Template),
        "caller" => Ok(CommandProvenance::Caller),
        _ => Err(SecurityError::InvalidProvenance),
    }
}

fn validate_token(token: &str) -> SecurityResult<()> {
    if token.is_empty() || token.contains('\0') {
        return Err(SecurityError::InvalidConfiguration);
    }
    if token
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '\n' | '\r' | '$'))
    {
        return Err(SecurityError::ShellProgram);
    }
    // Artifact-derived paths are never accepted as argv tokens.
    if token.starts_with('/') || token.starts_with('\\') || token.contains("..") {
        return Err(SecurityError::PathRejected("path-like argv token"));
    }
    let bytes = token.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(SecurityError::PathRejected("drive-letter argv token"));
    }
    Ok(())
}

/// Validate a `CommandSpec` against taint, catalogue, and argv schema.
pub fn validate_command(
    spec: &CommandSpec,
    catalogue: &RunnerCatalogue,
    taint: &SessionState,
) -> SecurityResult<ValidatedCommand> {
    if taint.taint_blocked {
        return Err(SecurityError::TaintBlocked);
    }
    if spec.argv.is_empty() {
        return Err(SecurityError::InvalidConfiguration);
    }
    let absolute_path = catalogue.resolve(spec.runner).to_path_buf();
    let name = absolute_path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(SecurityError::ForbiddenRunner)?;
    if is_forbidden_program(name) {
        return Err(SecurityError::ShellProgram);
    }
    for token in &spec.argv {
        validate_token(token)?;
    }
    Ok(ValidatedCommand {
        runner: spec.runner,
        absolute_path,
        argv: spec.argv.clone(),
        provenance: spec.command_provenance,
    })
}

/// Build a `std::process::Command` with every frozen execution control set.
/// Returns the command and the consumed one-based spawn index.
pub fn build_std_command(
    validated: &ValidatedCommand,
    product_dir: &Path,
    budget: &mut SpawnBudget,
) -> SecurityResult<(Command, SpawnIndex, Vec<String>)> {
    if !product_dir.is_absolute() {
        return Err(SecurityError::PathRejected(
            "product directory must be absolute",
        ));
    }
    let index = budget.try_acquire()?;
    let mut cmd = Command::new(&validated.absolute_path);
    for token in &validated.argv {
        cmd.arg(token); // one .arg() per token; no shell, no string splitting
    }
    let keys = EnvAllowList.apply(&mut cmd, product_dir);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    Ok((cmd, index, keys))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Result of one capped, recorded execution.
#[derive(Clone, Debug)]
pub struct RunOutcome {
    pub runner_absolute_path: String,
    pub argv: Vec<String>,
    pub environment_keys: Vec<String>,
    pub timeout_seconds: u32,
    pub spawn_index: u32,
    pub captured_sha256: String,
    pub emitted_stdout: String,
    pub emitted_stderr: String,
    pub truncated: bool,
    pub internal_status: InternalCheckStatus,
}

impl RunOutcome {
    /// Convert to the frozen evidence record type.
    #[must_use]
    pub fn into_run_record(self) -> RunRecord {
        RunRecord {
            runner_absolute_path: self.runner_absolute_path,
            argv: self.argv,
            environment_keys: self.environment_keys,
            timeout_seconds: self.timeout_seconds,
            spawn_index: self.spawn_index,
            captured_sha256: self.captured_sha256,
            emitted_stdout: self.emitted_stdout,
            emitted_stderr: self.emitted_stderr,
            truncated: self.truncated,
            internal_status: self.internal_status,
        }
    }
}

async fn read_capped<R: AsyncRead + Unpin>(reader: &mut R) -> IoResult<(Vec<u8>, bool)> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut buffer).await? {
            0 => break,
            n => {
                let room = CAPTURED_BYTES.saturating_sub(bytes.len() as u64) as usize;
                if room > 0 {
                    let take = room.min(n);
                    bytes.extend_from_slice(&buffer[..take]);
                }
                if n > room {
                    truncated = true;
                }
            }
        }
    }
    Ok((bytes, truncated))
}

fn emit_prefix(bytes: &[u8]) -> String {
    let end = bytes.len().min(EMITTED_BYTES as usize);
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Execute through the shared path with null stdin, capped pipes, absolute
/// program, env allow-list, 120 s timeout, and recorded key names only.
pub async fn run_async(
    validated: &ValidatedCommand,
    product_dir: &Path,
    workdir: &Path,
    budget: &mut SpawnBudget,
    expected: InternalCheckStatus,
) -> SecurityResult<RunOutcome> {
    let (cmd, index, environment_keys) = build_std_command(validated, product_dir, budget)?;
    let mut child = tokio::process::Command::from(cmd)
        .current_dir(workdir)
        .kill_on_drop(true)
        .spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| SecurityError::Io("missing stdout pipe".to_owned()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| SecurityError::Io("missing stderr pipe".to_owned()))?;

    let timed = tokio::time::timeout(Duration::from_secs(RUNNER_SECONDS), async {
        tokio::join!(read_capped(&mut stdout), read_capped(&mut stderr))
    })
    .await;
    let (out, err) = match timed {
        Ok((out, err)) => (out?, err?),
        Err(_) => {
            let _ = child.kill().await;
            return Err(SecurityError::Timeout);
        }
    };

    let status = child.wait().await?;
    let mut captured = out.0.clone();
    captured.push(b'\n');
    captured.extend_from_slice(&err.0);

    let status_matches = match expected {
        InternalCheckStatus::VerifiedRed => !status.success(),
        InternalCheckStatus::VerifiedGreen => status.success(),
        InternalCheckStatus::Flaky | InternalCheckStatus::NotApplicable => true,
    };
    let internal_status = if status_matches {
        expected
    } else {
        InternalCheckStatus::Flaky
    };

    Ok(RunOutcome {
        runner_absolute_path: validated.absolute_path.to_string_lossy().into_owned(),
        argv: validated.argv.clone(),
        environment_keys,
        timeout_seconds: u32::try_from(RUNNER_SECONDS).unwrap_or(120),
        spawn_index: index.get(),
        captured_sha256: sha256_hex(&captured),
        emitted_stdout: emit_prefix(&out.0),
        emitted_stderr: emit_prefix(&err.0),
        truncated: out.1 || err.1 || out.0.len() > EMITTED_BYTES as usize,
        internal_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shells_are_rejected() {
        assert!(is_forbidden_program("bash"));
        assert!(is_forbidden_program("C:\\Windows\\System32\\cmd.exe"));
        assert!(is_forbidden_program("run.bat"));
        assert!(!is_forbidden_program("cargo"));
    }

    #[test]
    fn provenance_is_closed() {
        assert_eq!(
            validate_provenance_str("template").unwrap(),
            CommandProvenance::Template
        );
        assert_eq!(
            validate_provenance_str("caller").unwrap(),
            CommandProvenance::Caller
        );
        assert!(validate_provenance_str("artifact").is_err());
        assert!(validate_provenance_str("").is_err());
    }

    #[test]
    fn spawn_cap_is_enforced() {
        let mut budget = SpawnBudget::new();
        for expected in 1..=MAX_SPAWNS {
            assert_eq!(budget.try_acquire().unwrap().get(), expected);
        }
        assert!(budget.try_acquire().is_err());
    }

    #[test]
    fn pinned_path_keeps_product_dir_and_only_trusted_toolchain_dirs() {
        let product = Path::new(r"C:\workspace\product");
        let value = pinned_path_value(product);
        let parts: Vec<PathBuf> = std::env::split_paths(&value).collect();
        assert_eq!(parts.first(), Some(&product.to_path_buf()));
        #[cfg(windows)]
        {
            assert_eq!(parts.len(), 1 + PINNED_TOOLCHAIN_PATHS.len());
            for pinned in PINNED_TOOLCHAIN_PATHS {
                assert!(parts.iter().any(|p| p == Path::new(pinned)));
            }
        }
        #[cfg(not(windows))]
        assert_eq!(parts.len(), 1);
    }
}
