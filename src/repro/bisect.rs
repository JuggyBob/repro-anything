use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::contracts::{
    repro::{Bisect, CommandProvenance, CommandSpec},
    session::SessionState,
};
use crate::repro::{
    HARD_TOTAL_SECONDS, MAX_EMITTED_BYTES, MAX_SPAWNS, RUN_TIMEOUT_SECONDS,
    error::ReproError,
    spec::{CommandPolicy, validate_command_shape},
};

/// A revision may enter a plan only through the closed caller/template gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionPin {
    pub revision: String,
    pub provenance: CommandProvenance,
}

/// Caller-owned inputs for local bisect planning. No artifact object is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BisectRequest {
    pub repository_absolute_path: String,
    pub script_absolute_path: String,
    pub good_revision: RevisionPin,
    pub bad_revision: RevisionPin,
    pub check_command: CommandSpec,
    pub environment_keys: Vec<String>,
}

/// Fully specified, serializable hardening plan. This is data only; the
/// security-owned executor remains responsible for creating and running it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BisectPlan {
    pub contract_version: String,
    pub detached_worktree: bool,
    pub temporary_worktree_required: bool,
    pub worktree_location: &'static str,
    pub hooks_disabled: bool,
    pub remotes_disabled: bool,
    pub submodules_disabled: bool,
    pub network_disabled: bool,
    pub script_outside_worktree: bool,
    pub script_absolute_path: String,
    pub repository_absolute_path: String,
    pub good_revision: RevisionPin,
    pub bad_revision: RevisionPin,
    pub taint_gate: bool,
    pub catalogue_validated: bool,
    pub check_command: CommandSpec,
    pub environment_keys: Vec<String>,
    pub git_environment: BTreeMap<String, String>,
    pub timeout_seconds: u32,
    pub hard_total_seconds: u32,
    pub max_spawns: u32,
    pub capture_limit_bytes: u64,
    pub emit_limit_bytes: u64,
    pub setup_argv: Vec<Vec<String>>,
    pub prohibited_operations: Vec<&'static str>,
    pub unknowns: Vec<String>,
}

impl BisectPlan {
    #[must_use]
    pub fn contract_record(&self) -> Bisect {
        Bisect {
            detached_worktree: self.detached_worktree,
            hooks_disabled: self.hooks_disabled,
            network_disabled: self.network_disabled,
            script_outside_worktree: self.script_outside_worktree,
        }
    }
}

/// Parses the untrusted JSON boundary while explicitly refusing artifact origin.
pub fn revision_from_boundary(value: serde_json::Value) -> Result<RevisionPin, ReproError> {
    let object = value.as_object().ok_or(ReproError::InvalidBisectRevision)?;
    if object.len() != 2 || !object.contains_key("revision") || !object.contains_key("provenance") {
        return Err(ReproError::InvalidBisectRevision);
    }
    let provenance = match object.get("provenance").and_then(serde_json::Value::as_str) {
        Some("artifact") => return Err(ReproError::ArtifactDerivedRevision),
        Some("template") => CommandProvenance::Template,
        Some("caller") => CommandProvenance::Caller,
        _ => return Err(ReproError::InvalidBisectRevision),
    };
    let revision = object
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .ok_or(ReproError::InvalidBisectRevision)?;
    validate_revision(revision)?;
    Ok(RevisionPin {
        revision: revision.to_owned(),
        provenance,
    })
}

/// Builds a hardened plan without touching the filesystem or spawning git.
pub fn plan_bisect(
    request: BisectRequest,
    injection_signals: &[String],
    policy: &dyn CommandPolicy,
) -> Result<BisectPlan, ReproError> {
    if !injection_signals.is_empty() {
        return Err(ReproError::Tainted(SessionState::tainted()));
    }
    validate_absolute_path(&request.repository_absolute_path, "repository")?;
    validate_absolute_path(&request.script_absolute_path, "script")?;
    if path_contains(
        &request.repository_absolute_path,
        &request.script_absolute_path,
    ) {
        return Err(ReproError::BisectScriptInsideRepository);
    }
    validate_revision_pin(&request.good_revision)?;
    validate_revision_pin(&request.bad_revision)?;
    if request.good_revision.revision == request.bad_revision.revision {
        return Err(ReproError::InvalidBisectRevision);
    }
    validate_command_shape(&request.check_command)?;
    policy
        .validate(&request.check_command)
        .map_err(ReproError::CommandRejected)?;

    let mut environment_keys = normalize_environment_keys(&request.environment_keys)?;
    for key in [
        "GIT_ALLOW_PROTOCOL",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_OPTIONAL_LOCKS",
        "GIT_TERMINAL_PROMPT",
    ] {
        environment_keys.push(key.to_owned());
    }
    environment_keys.sort();
    environment_keys.dedup();

    let setup_argv = vec![vec![
        "git".to_owned(),
        "-c".to_owned(),
        "core.hooksPath=<nonexistent>".to_owned(),
        "-c".to_owned(),
        "submodule.recurse=false".to_owned(),
        "-C".to_owned(),
        request.repository_absolute_path.clone(),
        "worktree".to_owned(),
        "add".to_owned(),
        "--detach".to_owned(),
        "<temporary-worktree>".to_owned(),
        request.bad_revision.revision.clone(),
    ]];

    Ok(BisectPlan {
        contract_version: crate::contracts::CONTRACT_VERSION.to_owned(),
        detached_worktree: true,
        temporary_worktree_required: true,
        worktree_location: "caller-created mkdtemp outside the repository",
        hooks_disabled: true,
        remotes_disabled: true,
        submodules_disabled: true,
        network_disabled: true,
        script_outside_worktree: true,
        script_absolute_path: request.script_absolute_path,
        repository_absolute_path: request.repository_absolute_path,
        good_revision: request.good_revision,
        bad_revision: request.bad_revision,
        taint_gate: true,
        catalogue_validated: true,
        check_command: request.check_command,
        environment_keys,
        git_environment: BTreeMap::from([
            ("GIT_ALLOW_PROTOCOL".to_owned(), String::new()),
            ("GIT_CONFIG_GLOBAL".to_owned(), "<nonexistent>".to_owned()),
            ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
            ("GIT_OPTIONAL_LOCKS".to_owned(), "0".to_owned()),
            ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
        ]),
        timeout_seconds: RUN_TIMEOUT_SECONDS,
        hard_total_seconds: HARD_TOTAL_SECONDS,
        max_spawns: MAX_SPAWNS,
        capture_limit_bytes: 1024 * 1024,
        emit_limit_bytes: MAX_EMITTED_BYTES as u64,
        setup_argv,
        prohibited_operations: vec![
            "fetch",
            "pull",
            "push",
            "remote-add",
            "submodule-update",
            "shell",
            "artifact-derived-argv",
            "artifact-derived-revision",
        ],
        unknowns: vec![
            "revision ancestry requires executor confirmation".to_owned(),
            "temporary worktree creation and script containment require executor confirmation"
                .to_owned(),
        ],
    })
}

fn validate_revision_pin(pin: &RevisionPin) -> Result<(), ReproError> {
    validate_revision(&pin.revision)
}

fn validate_revision(revision: &str) -> Result<(), ReproError> {
    let valid_length = matches!(revision.len(), 40 | 64);
    let valid_bytes = revision
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid_length || !valid_bytes {
        return Err(ReproError::InvalidBisectRevision);
    }
    Ok(())
}

fn validate_absolute_path(path: &str, label: &'static str) -> Result<(), ReproError> {
    if path.is_empty()
        || path.trim() != path
        || path.contains('\0')
        || path.bytes().any(|byte| byte.is_ascii_control())
        || !Path::new(path).is_absolute()
    {
        return Err(ReproError::InvalidBisectPath(label.to_owned()));
    }
    Ok(())
}

fn normalize_environment_keys(keys: &[String]) -> Result<Vec<String>, ReproError> {
    let mut normalized = Vec::with_capacity(keys.len());
    for key in keys {
        if key.is_empty()
            || key.trim() != key.as_str()
            || key.contains('=')
            || key.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(ReproError::InvalidConditions);
        }
        normalized.push(key.clone());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

fn path_contains(parent: &str, child: &str) -> bool {
    let parent = Path::new(parent);
    let child = Path::new(child);
    if cfg!(windows) {
        let parent_components: Vec<String> = parent
            .components()
            .map(|component| component_text(component).to_ascii_lowercase())
            .collect();
        let child_components: Vec<String> = child
            .components()
            .map(|component| component_text(component).to_ascii_lowercase())
            .collect();
        child_components.starts_with(&parent_components)
    } else {
        child.starts_with(parent)
    }
}

fn component_text(component: Component<'_>) -> String {
    component.as_os_str().to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::repro::RunnerKind;

    #[derive(Debug)]
    struct AcceptingPolicy;

    impl CommandPolicy for AcceptingPolicy {
        fn validate(&self, _command: &CommandSpec) -> Result<(), String> {
            Ok(())
        }
    }

    fn request() -> BisectRequest {
        let (repository, script) = if cfg!(windows) {
            (r"C:\repository", r"C:\external\check.rs")
        } else {
            ("/repository", "/external/check.rs")
        };
        BisectRequest {
            repository_absolute_path: repository.to_owned(),
            script_absolute_path: script.to_owned(),
            good_revision: RevisionPin {
                revision: "a".repeat(40),
                provenance: CommandProvenance::Caller,
            },
            bad_revision: RevisionPin {
                revision: "b".repeat(40),
                provenance: CommandProvenance::Caller,
            },
            check_command: CommandSpec {
                runner: RunnerKind::CargoTest,
                argv: vec!["cargo".to_owned(), "test".to_owned()],
                command_provenance: CommandProvenance::Template,
            },
            environment_keys: vec!["PATH".to_owned(), "HOME".to_owned()],
        }
    }

    #[test]
    fn plan_contains_every_hardening_control() {
        let plan = plan_bisect(request(), &[], &AcceptingPolicy).expect("bisect plan");
        assert!(plan.detached_worktree);
        assert!(plan.hooks_disabled);
        assert!(plan.remotes_disabled);
        assert!(plan.submodules_disabled);
        assert!(plan.network_disabled);
        assert!(plan.script_outside_worktree);
        assert!(plan.taint_gate);
        assert!(plan.catalogue_validated);
        assert_eq!(plan.timeout_seconds, 120);
        assert_eq!(plan.hard_total_seconds, 600);
        assert_eq!(plan.max_spawns, 20);
    }

    #[test]
    fn taint_and_artifact_revision_are_rejected() {
        assert!(plan_bisect(request(), &["signal".to_owned()], &AcceptingPolicy).is_err());
        let value = serde_json::json!({
            "revision": "a".repeat(40),
            "provenance": "artifact"
        });
        assert_eq!(
            revision_from_boundary(value),
            Err(ReproError::ArtifactDerivedRevision)
        );
    }
}
