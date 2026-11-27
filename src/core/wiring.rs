#![forbid(unsafe_code)]

//! Concrete W2b wiring for the deterministic pipeline ports.
//!
//! This module contains no process, shell, network, clock, or randomness code.
//! Every execution request is translated into a `CommandSpec` and passed through
//! `cli::exec` / `security::executor`. Runner paths are supplied by the caller
//! from the pinned install manifest; no runner program is guessed here.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::adapters::agent_jsonl::AgentSessionJsonlAdapter;
use crate::adapters::github_actions::{
    GithubActionsZipAdapter, has_zip_central_directory, scan_zip,
};
use crate::adapters::registry::AdapterRegistry;
use crate::adapters::sentry::SentryAdapter;
use crate::adapters::text::TextAdapter;
use crate::cli::exec::ExecutionContext;
use crate::contracts::config::Config;
use crate::contracts::model::AdapterId;
use crate::contracts::repro::{CommandProvenance, CommandSpec, RunnerKind};
use crate::contracts::session::SessionState;
use crate::contracts::status::InternalCheckStatus;
use crate::core::error::PipelineError;
use crate::core::pipeline::Pipeline;
use crate::core::ports::{
    DigestInput, DigestOutput, DigestPort, IngestInput, IngestOutput, IngestPort, ProofInput,
    ProofOutput, ProofPort, ReproInput, ReproOutput, ReproPort,
};
use crate::core::session::{SessionSnapshot, derive_session_id};
use crate::harness::hash::{HashGuards, canonical_json_sha256, sha256_hex};
use crate::harness::{GuardedProofRequest, execute_guarded_proof};
use crate::ingest::{IngestionPipeline, IngestionResult};
use crate::model::{
    ArtifactInput, ArtifactPrepass, PreparedContent, PreparedEntry, PreparedEntryContent,
};
use crate::repro::build_repro_spec;
use crate::repro::proof::{
    CheckObservation, CheckRequest, CheckRunner, ProofConditionsInput, ProofPhase,
};
use crate::repro::{CommandPolicy, ReproRequest, plan_proof};
use crate::security::executor::RunnerCatalogue;
use crate::security::path::Workspace;
use crate::state::{AtomicWritePlan, InMemoryStateStore, WorkspaceStateStore};

use crate::core::ports::StateStore;

pub const CARGO_TEST_TEMPLATE: &str = "cargo test";
pub const CARGO_NEXTEST_TEMPLATE: &str = "cargo nextest run";
pub const PINNED_TEST_RUNNER_TEMPLATE: &str = "pinned-test-runner";

const ADAPTER_IDS: [AdapterId; 4] = [
    AdapterId::TextStack,
    AdapterId::GithubActionsZip,
    AdapterId::SentryEventJson,
    AdapterId::AgentSessionJsonl,
];

// TEMPORARY DECISION-102 observability: remove with the fix. When the env var
// is absent or not "1", this function is silent and behavior is byte-identical.
fn temp_debug_invalid_proof(tag: &str, value: &impl std::fmt::Debug) {
    if std::env::var("REPRO_DEBUG_PROOF").as_deref() == Ok("1") {
        eprintln!("TEMPORARY DECISION-102 InvalidProof at {tag}: {value:?}");
    }
}

pub struct WiringState {
    artifacts: Mutex<BTreeMap<String, Vec<u8>>>,
    execution: ExecutionContext,
    workspace: Option<Arc<Workspace>>,
}

impl WiringState {
    fn artifacts(&self) -> Result<MutexGuard<'_, BTreeMap<String, Vec<u8>>>, PipelineError> {
        self.artifacts
            .lock()
            .map_err(|_| PipelineError::StoreFailure)
    }

    fn catalogue(&self) -> Result<&RunnerCatalogue, PipelineError> {
        self.execution
            .catalogue
            .as_ref()
            .ok_or(PipelineError::InvalidConfig)
    }
}

/// Builds a closed catalogue from caller-supplied pinned absolute paths.
pub fn runner_catalogue(
    cargo_test: PathBuf,
    cargo_nextest: PathBuf,
    pinned_test_runner: PathBuf,
) -> Result<RunnerCatalogue, PipelineError> {
    RunnerCatalogue::new(cargo_test, cargo_nextest, pinned_test_runner)
        .map_err(|_| PipelineError::InvalidConfig)
}

fn environment_keys() -> Vec<String> {
    let credential_shaped = |value: &str| {
        let lower = value.to_ascii_lowercase();
        lower.contains("sk-")
            || lower.contains("ghp_")
            || lower.contains("akia")
            || (lower.contains("begin ") && lower.contains("private key"))
            || lower.contains("password=")
            || lower.contains("token=")
    };
    let mut accepted: BTreeMap<String, std::ffi::OsString> = BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if key == "PATH" {
            continue;
        }
        let allowed = crate::security::ENV_ALLOW_LIST.contains(&key) || key.starts_with("LC_");
        if allowed && !credential_shaped(&value.to_string_lossy()) {
            accepted.insert(key.to_owned(), value);
        }
    }
    let mut keys = vec!["PATH".to_owned()];
    keys.extend(accepted.into_keys());
    keys
}

fn command(template: &str) -> Result<CommandSpec, PipelineError> {
    let (runner, argv) = crate::cli::exec::command_from_template(template)
        .map_err(|_| PipelineError::InvalidRepro)?;
    Ok(CommandSpec {
        runner,
        argv,
        command_provenance: CommandProvenance::Template,
    })
}

#[derive(Debug)]
struct ClosedCataloguePolicy<'a> {
    catalogue: &'a RunnerCatalogue,
}

impl CommandPolicy for ClosedCataloguePolicy<'_> {
    fn validate(&self, spec: &CommandSpec) -> Result<(), String> {
        crate::core::validation::validate_command(spec).map_err(|error| error.code().to_owned())?;
        crate::security::executor::validate_command(spec, self.catalogue, &SessionState::default())
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    // DECISION-099: keep phase-correct catalogue resolution for the closed runner set.
    fn resolve_absolute_path(&self, runner: RunnerKind) -> Option<String> {
        Some(
            self.catalogue
                .resolve(runner)
                .to_string_lossy()
                .into_owned(),
        )
    }
}

fn registry() -> AdapterRegistry {
    let mut adapters = AdapterRegistry::new();
    let _ = adapters.register(TextAdapter);
    let _ = adapters.register(GithubActionsZipAdapter);
    let _ = adapters.register(SentryAdapter);
    let _ = adapters.register(AgentSessionJsonlAdapter);
    debug_assert!(ADAPTER_IDS.iter().all(|id| adapters.contains(*id)));
    adapters
}

/// Concrete ingestion port over the committed security pre-pass and registry.
pub struct DefaultIngestPort {
    state: Arc<WiringState>,
    adapters: AdapterRegistry,
}

impl DefaultIngestPort {
    #[must_use]
    pub fn new(state: Arc<WiringState>) -> Self {
        Self {
            state,
            adapters: registry(),
        }
    }

    fn store_artifact(&self, session_id: &str, bytes: &[u8]) -> Result<(), PipelineError> {
        let mut artifacts = self.state.artifacts()?;
        artifacts.insert(session_id.to_owned(), bytes.to_vec());
        Ok(())
    }
}

impl IngestPort for DefaultIngestPort {
    fn ingest(&self, input: &IngestInput) -> Result<IngestOutput, PipelineError> {
        let (signals, content) = if has_zip_central_directory(&input.bytes) {
            let signals = crate::security::injection::scan_artifact_signals(&input.bytes);
            let entries = scan_zip(&input.bytes)
                .entries
                .into_iter()
                .map(|entry| {
                    let content = match String::from_utf8(entry.content) {
                        Ok(text) => PreparedEntryContent::Text(crate::security::redact(&text)),
                        Err(error) => PreparedEntryContent::Binary(error.into_bytes()),
                    };
                    PreparedEntry {
                        path: entry.path,
                        content,
                    }
                })
                .collect();
            (signals, PreparedContent::Archive(entries))
        } else {
            let (signals, redacted) =
                crate::security::scan_then_redact(&String::from_utf8_lossy(&input.bytes));
            let content = match String::from_utf8(input.bytes.clone()) {
                Ok(_) => PreparedContent::Text(redacted),
                Err(_) => PreparedContent::Binary(input.bytes.clone()),
            };
            (signals, content)
        };
        let prepass = ArtifactPrepass::new(content, signals);
        let artifact_input =
            ArtifactInput::new(input.artifact_id.clone(), input.bytes.len() as u64, prepass)
                .map_err(|_| PipelineError::InvalidArtifact)?;
        let IngestionResult {
            artifact, events, ..
        } = IngestionPipeline::new(&self.adapters).ingest(&artifact_input, input.adapter);
        let session_id = derive_session_id(&artifact)?;
        self.store_artifact(&session_id, &input.bytes)?;
        Ok(IngestOutput {
            descriptor: artifact,
            events,
        })
    }
}

/// Concrete digest port over the committed deterministic brief builder.
pub struct DefaultDigestPort;

impl DigestPort for DefaultDigestPort {
    fn digest(&self, input: &DigestInput<'_>) -> Result<DigestOutput, PipelineError> {
        let brief = crate::digest::build_brief(input.descriptor, input.events, input.config)
            .map_err(|_| PipelineError::InvalidDigest)?;
        let token_count =
            u32::try_from(brief.token_count).map_err(|_| PipelineError::InvalidDigest)?;
        let unknowns = brief.digest.unknowns.clone();
        Ok(DigestOutput {
            digest: brief.digest,
            brief_status: brief.status,
            token_count,
            unknowns,
        })
    }
}

/// Concrete reproduction port over the committed repro foundation.
pub struct DefaultReproPort {
    state: Arc<WiringState>,
}

impl ReproPort for DefaultReproPort {
    fn create(&self, input: &ReproInput<'_>) -> Result<ReproOutput, PipelineError> {
        let catalogue = self.state.catalogue()?;
        let policy = ClosedCataloguePolicy { catalogue };
        let request = ReproRequest {
            session_id: derive_session_id(input.descriptor)?,
            artifact: input.descriptor.clone(),
            events: input.digest.events.clone(),
            check_command: command(CARGO_TEST_TEMPLATE)?,
            fix_command: Some(command(CARGO_NEXTEST_TEMPLATE)?),
            ddmin: None,
            bisect_plan: None,
            unknowns: input.digest.unknowns.clone(),
        };
        let spec = build_repro_spec(request, &policy).map_err(|_| PipelineError::InvalidRepro)?;
        Ok(ReproOutput {
            spec,
            unknowns: Vec::new(),
        })
    }
}

struct SecurityCheckRunner {
    execution: Arc<ExecutionContext>,
    taint: SessionState,
    check_runner_absolute_path: String,
    fix_runner_absolute_path: String,
}

impl CheckRunner for SecurityCheckRunner {
    fn run(&mut self, request: &CheckRequest<'_>) -> Result<CheckObservation, String> {
        let (runner, argv) = crate::cli::exec::command_from_spec(request.command);
        let validated = crate::cli::exec::check_spec(
            runner,
            argv,
            request.command.command_provenance,
            &self.taint,
            &self.execution,
        )
        .map_err(|error| error.code().to_owned())?;
        let expected_runner = match request.phase {
            ProofPhase::Red => &self.check_runner_absolute_path,
            ProofPhase::Green => &self.fix_runner_absolute_path,
        };
        if validated.absolute_path.to_string_lossy() != expected_runner.as_str() {
            return Err("runner_path_mismatch".to_owned());
        }
        let expected = match request.phase {
            ProofPhase::Red => InternalCheckStatus::VerifiedRed,
            ProofPhase::Green => InternalCheckStatus::VerifiedGreen,
        };
        // DECISION-099: seed the shared spawn budget; never reset the index to 1.
        let outcome = crate::cli::exec::execute_seeded(
            &validated,
            &self.execution,
            expected,
            request.spawn_index,
        )
        .map_err(|error| error.code().to_owned())?;
        let signature_matched = match outcome.internal_status {
            InternalCheckStatus::VerifiedRed => true,
            InternalCheckStatus::VerifiedGreen => false,
            InternalCheckStatus::Flaky | InternalCheckStatus::NotApplicable => {
                request.phase == ProofPhase::Red
            }
        };
        Ok(CheckObservation {
            record: outcome.into_run_record(),
            signature_matched,
        })
    }
}

/// Concrete proof port using the frozen harness and security executor.
pub struct DefaultProofPort {
    state: Arc<WiringState>,
}

impl ProofPort for DefaultProofPort {
    fn verify(&self, input: &ProofInput<'_>) -> Result<ProofOutput, PipelineError> {
        let artifact_bytes = self
            .state
            .artifacts()?
            .get(&input.spec.session_id)
            .cloned()
            .ok_or_else(|| {
                temp_debug_invalid_proof("artifact_bytes_none", &Option::<Vec<u8>>::None);
                PipelineError::InvalidProof
            })?;
        let catalogue = self.state.catalogue()?;
        let check_runner_absolute_path = catalogue
            .resolve(input.spec.check_command.runner)
            .to_string_lossy()
            .into_owned();
        let fix_runner_absolute_path = input
            .spec
            .fix_command
            .as_ref()
            .map(|command| {
                catalogue
                    .resolve(command.runner)
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_else(|| check_runner_absolute_path.clone());
        let conditions = ProofConditionsInput {
            runner_absolute_path: check_runner_absolute_path.clone(),
            environment_keys: environment_keys(),
        };
        let policy = ClosedCataloguePolicy { catalogue };
        let plan = plan_proof(
            input.spec,
            conditions.clone(),
            &input.descriptor.injection_signals,
            &policy,
        )
        .map_err(|error| {
            temp_debug_invalid_proof("plan_proof", &error);
            PipelineError::InvalidProof
        })?;
        let generated = input
            .spec
            .generated_files
            .first()
            .ok_or_else(|| {
                temp_debug_invalid_proof("generated_files_empty", &Option::<()>::None);
                PipelineError::InvalidProof
            })?;
        let guards = HashGuards::new(
            sha256_hex(&artifact_bytes),
            canonical_json_sha256(input.spec).map_err(|error| {
                temp_debug_invalid_proof("canonical_json_sha256", &error);
                PipelineError::InvalidProof
            })?,
            sha256_hex(generated.content.as_bytes()),
            plan.conditions_sha256,
        );
        let taint = if input.descriptor.injection_signals.is_empty() {
            SessionState::default()
        } else {
            SessionState::tainted()
        };
        let mut runner = SecurityCheckRunner {
            execution: Arc::new(self.state.execution.clone_execution()),
            taint,
            check_runner_absolute_path,
            fix_runner_absolute_path,
        };
        let request = GuardedProofRequest {
            spec: input.spec,
            conditions,
            injection_signals: &input.descriptor.injection_signals,
            policy: &policy,
            guards: &guards,
            artifact_bytes: &artifact_bytes,
            generated_test: &generated.content,
            command_evidence: &[],
        };
        let outcome = execute_guarded_proof(&request, &mut runner)
            .map_err(|error| {
                temp_debug_invalid_proof("execute_guarded_proof", &error);
                PipelineError::InvalidProof
            })?;
        Ok(ProofOutput {
            evidence: outcome.evidence,
        })
    }
}

/// Concrete state store: in-memory by default, capability-rooted filesystem
/// when a trusted workspace is injected.
pub enum DefaultStateStore {
    Memory(InMemoryStateStore),
    Workspace(WorkspaceStateStore),
}

impl StateStore for DefaultStateStore {
    fn load(&self, session_id: &str) -> Result<Option<SessionSnapshot>, PipelineError> {
        match self {
            Self::Memory(store) => store.load(session_id),
            Self::Workspace(store) => store.load(session_id),
        }
    }

    fn store(
        &self,
        snapshot: &SessionSnapshot,
        plan: AtomicWritePlan,
    ) -> Result<(), PipelineError> {
        match self {
            Self::Memory(store) => store.store(snapshot, plan),
            Self::Workspace(store) => store.store(snapshot, plan),
        }
    }

    fn list(&self) -> Result<Vec<String>, PipelineError> {
        match self {
            Self::Memory(store) => store.list(),
            Self::Workspace(store) => store.list(),
        }
    }
}

#[must_use]
pub fn new_state_store() -> DefaultStateStore {
    DefaultStateStore::Memory(InMemoryStateStore::new())
}

#[must_use]
pub fn workspace_state_store(workspace: Arc<Workspace>) -> DefaultStateStore {
    DefaultStateStore::Workspace(WorkspaceStateStore::new(workspace))
}

/// All concrete ports sharing one artifact cache and execution context.
pub struct WiringPorts {
    pub ingest: DefaultIngestPort,
    pub digest: DefaultDigestPort,
    pub repro: DefaultReproPort,
    pub proof: DefaultProofPort,
    pub store: DefaultStateStore,
}

/// Stable public wiring handle for scaffold's binaries and surfaces.
#[derive(Clone)]
pub struct Wiring {
    state: Arc<WiringState>,
}

impl Wiring {
    #[must_use]
    pub fn new(execution: ExecutionContext) -> Self {
        Self {
            state: Arc::new(WiringState {
                artifacts: Mutex::new(BTreeMap::new()),
                execution,
                workspace: None,
            }),
        }
    }

    #[must_use]
    pub fn with_workspace(execution: ExecutionContext, workspace: Workspace) -> Self {
        Self {
            state: Arc::new(WiringState {
                artifacts: Mutex::new(BTreeMap::new()),
                execution,
                workspace: Some(Arc::new(workspace)),
            }),
        }
    }

    #[must_use]
    pub fn with_runners(
        catalogue: RunnerCatalogue,
        product_dir: PathBuf,
        workdir: PathBuf,
    ) -> Self {
        Self::new(ExecutionContext::with_runners(
            catalogue,
            product_dir,
            workdir,
        ))
    }

    #[must_use]
    pub fn with_runners_and_workspace(
        catalogue: RunnerCatalogue,
        product_dir: PathBuf,
        workdir: PathBuf,
        workspace: Workspace,
    ) -> Self {
        Self::with_workspace(
            ExecutionContext::with_runners(catalogue, product_dir, workdir),
            workspace,
        )
    }

    #[must_use]
    pub fn ports(&self) -> WiringPorts {
        WiringPorts {
            ingest: DefaultIngestPort::new(Arc::clone(&self.state)),
            digest: DefaultDigestPort,
            repro: DefaultReproPort {
                state: Arc::clone(&self.state),
            },
            proof: DefaultProofPort {
                state: Arc::clone(&self.state),
            },
            store: match &self.state.workspace {
                Some(workspace) => workspace_state_store(Arc::clone(workspace)),
                None => new_state_store(),
            },
        }
    }

    pub fn pipeline(&self, config: Config) -> Result<WiredPipeline, PipelineError> {
        let ports = self.ports();
        Pipeline::new(
            ports.ingest,
            ports.digest,
            ports.repro,
            ports.proof,
            ports.store,
            config,
        )
    }

    #[must_use]
    pub fn cli_context(&self) -> crate::cli::CliContext {
        let execution = self.state.execution.clone_execution();
        crate::cli::CliContext::with_execution(execution)
    }
}

trait CloneExecutionContext {
    fn clone_execution(&self) -> ExecutionContext;
}

impl CloneExecutionContext for ExecutionContext {
    fn clone_execution(&self) -> ExecutionContext {
        match (&self.catalogue, &self.product_dir, &self.workdir) {
            (Some(catalogue), Some(product_dir), Some(workdir)) => ExecutionContext::with_runners(
                catalogue.clone(),
                product_dir.clone(),
                workdir.clone(),
            ),
            _ => ExecutionContext::default(),
        }
    }
}

/// Concrete pipeline type for scaffold to name in binaries and surfaces.
pub type WiredPipeline = Pipeline<
    DefaultIngestPort,
    DefaultDigestPort,
    DefaultReproPort,
    DefaultProofPort,
    DefaultStateStore,
>;

/// Convenience constructor returning a ready pipeline and CLI context.
pub fn wired_runtime(
    config: Config,
    context: &Wiring,
) -> Result<(WiredPipeline, crate::cli::CliContext), PipelineError> {
    Ok((context.pipeline(config)?, context.cli_context()))
}
