use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::{KernelEngine, RunFsmUpdate, compute_next_action};
use orca_intel::extract_rust_workspace_facts;
use orca_kernel::has_policy_shadow_backup;
use orca_types::{
    DEFAULT_LEDGER_PATH, DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML, DEFAULT_STATE_DIR,
    OrcaError, OrcaResult, PolicyReadinessReport, PolicyReadinessState, RunFsmState,
    WorkspacePolicy, ensure_git_info_exclude_orca, resolve_main_repo_root,
};
use orca_verify::{assess_policy_readiness, check_policy_drift};

use crate::cli::{require_run_id, write_file_creating_parents};

#[derive(Debug, Subcommand)]
pub enum RunCommands {
    /// Start (or resume) a durable Mealy `RunFsm` for `--run-id` and emit the immediate next action.
    Start {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        intent: String,
    },
    /// Compute the deterministic next valid action $\lambda(s)$ from durable `run_fsm` state.
    Next {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        intent: Option<String>,
    },
    /// Atomically advance `run_fsm` to `--state` after verifying Mealy transition guards.
    Advance {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        state: String,
        #[arg(long)]
        wave: Option<u32>,
        #[arg(long)]
        total_waves: Option<u32>,
        #[arg(long)]
        round: Option<u32>,
        #[arg(long)]
        contract: Option<String>,
        #[arg(long)]
        barrier_id: Option<String>,
        #[arg(long)]
        gate_id: Option<String>,
        #[arg(long)]
        error: Option<String>,
    },
    /// Inspect the durable `RunFsmRecord` for `--run-id`.
    Status,
}

fn check_optional_drift_warning(
    repo: &Path,
    policy: &WorkspacePolicy,
    pol_src: Option<&Path>,
) -> Option<String> {
    if !policy.workflow.require_policy_lock_fresh {
        return None;
    }
    let lock_path = repo.join(DEFAULT_REPO_POLICY_LOCK);
    if !lock_path.is_file() {
        return None;
    }
    let pol_path = pol_src
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join(DEFAULT_REPO_POLICY_TOML));
    match check_policy_drift(repo, &pol_path, &lock_path) {
        Ok(rep) if !rep.fresh => Some(format!(
            "policy drift detected ({} finding(s)); run `orca-kernel policy compile` and `policy lock`",
            rep.findings.len()
        )),
        _ => None,
    }
}

fn prepare_policy_readiness(
    main_repo: &Path,
    emit_bootstrap_artifacts: bool,
) -> OrcaResult<PolicyReadinessReport> {
    let has_backup = has_policy_shadow_backup(main_repo, None);
    let mut readiness = assess_policy_readiness(main_repo, has_backup)?;
    if emit_bootstrap_artifacts && readiness.state != PolicyReadinessState::ReadyLocked {
        if ensure_git_info_exclude_orca(main_repo)? {
            readiness.git_excluded = true;
        }
        if let Ok(facts) = extract_rust_workspace_facts(main_repo) {
            let facts_path = main_repo.join(DEFAULT_STATE_DIR).join("policy-facts.json");
            write_file_creating_parents(&facts_path, serde_json::to_string_pretty(&facts)?)?;
            readiness.facts_path = Some(facts_path.display().to_string());
            readiness.raw_sources = facts
                .normative_docs
                .into_iter()
                .map(|d| d.rel_path)
                .collect();
        }
    }
    Ok(readiness)
}

fn drift_warning_from_readiness(
    main_repo: &Path,
    pol: &WorkspacePolicy,
    pol_src: Option<&Path>,
    readiness: &PolicyReadinessReport,
) -> Option<String> {
    if readiness.state == PolicyReadinessState::Drifted && !readiness.drift_findings.is_empty() {
        return Some(format!(
            "policy drift detected ({} finding(s)); refresh `.orca/spec.ir.toml`, re-run `orca-kernel policy compile`, and lock via `policy lock`",
            readiness.drift_findings.len()
        ));
    }
    check_optional_drift_warning(main_repo, pol, pol_src)
}

pub fn handle_run(
    action: RunCommands,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let run_id = require_run_id(run_id_opt)?;
    let engine = KernelEngine::open(&ledger)?;

    match action {
        RunCommands::Start { repo, intent } => {
            let main_repo = resolve_main_repo_root(&repo);
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&main_repo, explicit_policy)?;
            let readiness = prepare_policy_readiness(&main_repo, true)?;
            let mut rec = engine.ensure_run_fsm(&run_id, &intent)?;
            if readiness.state != PolicyReadinessState::ReadyLocked
                && rec.state == RunFsmState::Idle
            {
                rec = engine.advance_run_fsm(
                    &run_id,
                    RunFsmState::PolicySyncing,
                    pol.workflow.require_shift_left_rfc,
                    RunFsmUpdate::default(),
                )?;
            }
            let drift =
                drift_warning_from_readiness(&main_repo, &pol, pol_src.as_deref(), &readiness);
            let directive =
                compute_next_action(&rec, &main_repo, &ledger, &pol, drift, Some(&readiness));
            println!("{}", serde_json::to_string_pretty(&directive)?);
        }
        RunCommands::Next { repo, intent } => {
            let main_repo = resolve_main_repo_root(&repo);
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&main_repo, explicit_policy)?;
            let mut rec = match engine.get_run_fsm(&run_id)? {
                Some(r) => r,
                None => engine.ensure_run_fsm(&run_id, intent.as_deref().unwrap_or(&run_id))?,
            };
            let should_emit_facts = rec.state == RunFsmState::Idle
                || rec.state == RunFsmState::PolicySyncing;
            let readiness = prepare_policy_readiness(&main_repo, should_emit_facts)?;
            if readiness.state != PolicyReadinessState::ReadyLocked
                && rec.state == RunFsmState::Idle
            {
                rec = engine.advance_run_fsm(
                    &run_id,
                    RunFsmState::PolicySyncing,
                    pol.workflow.require_shift_left_rfc,
                    RunFsmUpdate::default(),
                )?;
            }
            let drift =
                drift_warning_from_readiness(&main_repo, &pol, pol_src.as_deref(), &readiness);
            let directive =
                compute_next_action(&rec, &main_repo, &ledger, &pol, drift, Some(&readiness));
            println!("{}", serde_json::to_string_pretty(&directive)?);
        }
        RunCommands::Advance {
            repo,
            state,
            wave,
            total_waves,
            round,
            contract,
            barrier_id,
            gate_id,
            error,
        } => {
            let next_state = RunFsmState::parse_str(&state).ok_or_else(|| {
                OrcaError::Validation(format!(
                    "unknown RunFsmState '{state}': expected idle|policy_syncing|bootstrapped|contract_compiled|rfc_verified|wave_dispatched|wave_settled|auditing|quotient_fix|admitted|delivered|cleaned|paused_for_human|aborted"
                ))
            })?;
            let main_repo = resolve_main_repo_root(&repo);
            if next_state == RunFsmState::Bootstrapped {
                let has_backup = has_policy_shadow_backup(&main_repo, None);
                let readiness = assess_policy_readiness(&main_repo, has_backup)?;
                if readiness.state != PolicyReadinessState::ReadyLocked {
                    return Err(OrcaError::PolicyViolation(format!(
                        "cannot advance RunFsm to `bootstrapped`: repository policy readiness is `{:?}` (must be `ready_locked`; compile `.orca/spec.ir.toml`, obtain Owner approval, and lock via `orca-kernel policy lock` first)",
                        readiness.state
                    )));
                }
            }
            let (pol, _) = WorkspacePolicy::load_for_repo(&main_repo, explicit_policy)?;
            let rec = engine.advance_run_fsm(
                &run_id,
                next_state,
                pol.workflow.require_shift_left_rfc,
                RunFsmUpdate {
                    current_wave: wave,
                    total_waves,
                    current_round: round,
                    contract_path: contract,
                    active_barrier_id: barrier_id,
                    pending_gate_id: gate_id,
                    last_error: error,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
        }
        RunCommands::Status => {
            let rec = engine.get_run_fsm(&run_id)?.ok_or_else(|| {
                OrcaError::NotFound(format!("no run_fsm found for run_id '{run_id}'"))
            })?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
        }
    }
    Ok(())
}
