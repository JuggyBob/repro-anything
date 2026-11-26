#![forbid(unsafe_code)]

//! Closed configuration resolution for `contracts/config-schema.json`.
//!
//! Precedence is flags > `REPRO_*` environment > project TOML > user TOML >
//! defaults. Only the four schema keys are accepted; every other key, an
//! executable path, a shell, a URL, redaction relaxation, and path escape are
//! refused as `invalid_configuration`. Security invariants are never relaxed.

use std::collections::BTreeMap;

use crate::cli::args::Parsed;
use crate::cli::error::CliError;
use crate::contracts::config::Config;
use crate::security::path::Workspace;

/// The four schema-allowed keys, in lexical order for deterministic output.
pub const ALLOWED_KEYS: [&str; 4] = [
    "brief_token_budget",
    "context_token_budget",
    "llm_rerank",
    "redaction",
];

const DEFAULT_PROJECT_FILE: &str = ".repro-anything.toml";
const USER_FILE_SUFFIX: &str = ".config/repro-anything/config.toml";

#[must_use]
pub fn is_allowed_key(key: &str) -> bool {
    ALLOWED_KEYS.contains(&key)
}

/// Parse one schema value into its canonical text form. Unknown keys and any
/// value that would relax a frozen invariant are refused.
pub fn parse_value(key: &str, value: &str) -> Result<String, CliError> {
    let canonical = match key {
        "brief_token_budget" => {
            let budget = value
                .parse::<u32>()
                .map_err(|_| CliError::Refused("invalid_configuration"))?;
            if !crate::security::brief_budget_allowed(budget) {
                return Err(CliError::Refused("invalid_configuration"));
            }
            budget.to_string()
        }
        "context_token_budget" => {
            let budget = value
                .parse::<u32>()
                .map_err(|_| CliError::Refused("invalid_configuration"))?;
            if budget != crate::security::CONTEXT_TOKENS {
                return Err(CliError::Refused("invalid_configuration"));
            }
            budget.to_string()
        }
        "redaction" => {
            if value != "true" {
                return Err(CliError::Refused("invalid_configuration"));
            }
            "true".to_owned()
        }
        "llm_rerank" => {
            if value != "false" {
                return Err(CliError::Refused("invalid_configuration"));
            }
            "false".to_owned()
        }
        _ => return Err(CliError::Refused("invalid_configuration")),
    };
    Ok(canonical)
}

fn apply_value(config: &mut Config, key: &str, canonical: &str) {
    match key {
        "brief_token_budget" => {
            if let Ok(value) = canonical.parse::<u32>() {
                config.brief_token_budget = value;
            }
        }
        "context_token_budget" => {
            if let Ok(value) = canonical.parse::<u32>() {
                config.context_token_budget = value;
            }
        }
        "redaction" => config.redaction = canonical == "true",
        "llm_rerank" => config.llm_rerank = canonical == "true",
        _ => {}
    }
}

/// A strict, line-oriented TOML subset: `key = value`, `#` comments and blank
/// lines are ignored. Any other line is refused rather than guessed at.
pub fn parse_toml(bytes: &[u8]) -> Result<BTreeMap<String, String>, CliError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| CliError::Refused("invalid_configuration"))?;
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, raw) = trimmed
            .split_once('=')
            .ok_or(CliError::Refused("invalid_configuration"))?;
        let key = key.trim();
        if !is_allowed_key(key) {
            return Err(CliError::Refused("invalid_configuration"));
        }
        let value = raw.split('#').next().unwrap_or("").trim();
        let canonical = parse_value(key, value)?;
        values.insert(key.to_owned(), canonical);
    }
    Ok(values)
}

fn optional_read(workspace: &Workspace, relative: &str) -> Option<Vec<u8>> {
    let contained = workspace.contain(relative).ok()?;
    let (bytes, _truncated) = workspace.read_capped(&contained).ok()?;
    Some(bytes)
}

fn project_file(parsed: &Parsed) -> &str {
    parsed.config.as_deref().unwrap_or(DEFAULT_PROJECT_FILE)
}

fn user_file() -> Option<String> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let mut path = std::path::PathBuf::from(home);
    path.push(USER_FILE_SUFFIX.replace('/', std::path::MAIN_SEPARATOR_STR));
    Some(path.to_string_lossy().into_owned())
}

/// Resolve configuration with frozen precedence. A top-level `--config` flag
/// substitutes the project file; a `brief --budget` flag is the only flag-level
/// override accepted by the schema.
pub fn resolve(
    parsed: &Parsed,
    workspace: &Workspace,
    budget_flag: Option<u32>,
) -> Result<Config, CliError> {
    let mut config = Config::default();

    if let Some(path) = user_file() {
        // Absolute user paths are trusted platform configuration, not artifact
        // data; they are never derived from an artifact or caller argv path.
        if let Ok(bytes) = std::fs::read(path) {
            for (key, value) in parse_toml(&bytes)? {
                apply_value(&mut config, &key, &value);
            }
        }
    }

    if let Some(bytes) = optional_read(workspace, project_file(parsed)) {
        for (key, value) in parse_toml(&bytes)? {
            apply_value(&mut config, &key, &value);
        }
    }

    if let Ok(value) = std::env::var("REPRO_BRIEF_TOKEN_BUDGET") {
        let canonical = parse_value("brief_token_budget", &value)?;
        apply_value(&mut config, "brief_token_budget", &canonical);
    }
    if let Ok(value) = std::env::var("REPRO_CONTEXT_TOKEN_BUDGET") {
        let canonical = parse_value("context_token_budget", &value)?;
        apply_value(&mut config, "context_token_budget", &canonical);
    }

    if let Some(budget) = budget_flag {
        if !crate::security::brief_budget_allowed(budget) {
            return Err(CliError::Refused("invalid_configuration"));
        }
        config.brief_token_budget = budget;
    }

    if !config.is_valid() {
        return Err(CliError::Refused("invalid_configuration"));
    }
    Ok(config)
}

/// `config get <key>` resolves from the effective configuration.
pub fn get(parsed: &Parsed, workspace: &Workspace, key: &str) -> Result<String, CliError> {
    if !is_allowed_key(key) {
        return Err(CliError::Refused("invalid_configuration"));
    }
    let config = resolve(parsed, workspace, None)?;
    Ok(match key {
        "brief_token_budget" => config.brief_token_budget.to_string(),
        "context_token_budget" => config.context_token_budget.to_string(),
        "redaction" => config.redaction.to_string(),
        "llm_rerank" => config.llm_rerank.to_string(),
        _ => String::new(),
    })
}

/// `config set <key> <value>` writes only to the contained project file.
pub fn set(parsed: &Parsed, workspace: &Workspace, key: &str, value: &str) -> Result<(), CliError> {
    let canonical = parse_value(key, value)?;
    let relative = project_file(parsed);
    let contained = workspace
        .contain(relative)
        .map_err(|error| CliError::from_security(&error))?;
    let mut values = match workspace.read_capped(&contained) {
        Ok((bytes, _)) => parse_toml(&bytes)?,
        Err(_) => BTreeMap::new(),
    };
    values.insert(key.to_owned(), canonical);
    let mut text = String::new();
    for (stored_key, stored_value) in values {
        text.push_str(&stored_key);
        text.push_str(" = ");
        text.push_str(&stored_value);
        text.push('\n');
    }
    workspace
        .write(&contained, text.as_bytes())
        .map_err(|error| CliError::from_security(&error))
}
