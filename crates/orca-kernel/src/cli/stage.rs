use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use orca_engine::KernelEngine;
use orca_kernel::stage_lease::{
    BindStageLeaseRequest, DEFAULT_STAGE_LEASE_TTL_SECS, bind_stage_lease, unbind_stage_lease,
};
use orca_types::{ExternalDispatchRecord, ExternalDispatchStatus, OrcaResult, now_epoch_ms};

use crate::cli::require_run_id;

#[derive(Debug, Args)]
pub struct StageBindArgs {
    /// Main repository root holding `.orca/policy.toml` and `.orca/state/lease.key`.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Target StablyAI Orca Git worktree directory for the Ephemeral Worker.
    #[arg(long)]
    pub worktree: PathBuf,
    /// Stage identifier from `ContractIR`.
    #[arg(long)]
    pub stage: String,
    /// Ephemeral worker pack role (`core`, `backend`, `frontend`, or read-only `audit`).
    #[arg(long)]
    pub pack: String,
    /// Base Git commit SHA the worktree branched from.
    #[arg(long)]
    pub base_sha: String,
    /// Contracted write-footprint prefixes (`W_i`, required for mutating packs; omitted for `audit`).
    #[arg(long, value_delimiter = ',')]
    pub write_footprint: Vec<String>,
    /// Optional S-Glean `base.facts.db` override.
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Lease validity duration in seconds (default 7200).
    #[arg(long, default_value_t = DEFAULT_STAGE_LEASE_TTL_SECS)]
    pub ttl_secs: u64,
    /// Attempt number for `external_dispatches` tracking (default 1).
    #[arg(long, default_value_t = 1)]
    pub attempt: u32,
    /// External execution runtime kind (default `stablyai-orca`).
    #[arg(long, default_value = "stablyai-orca")]
    pub runtime_kind: String,
    /// Optional external orchestration run ID (e.g. StablyAI Orca run ID).
    #[arg(long)]
    pub external_run_id: Option<String>,
    /// Optional external task ID.
    #[arg(long)]
    pub external_task_id: Option<String>,
    /// Optional external dispatch ID.
    #[arg(long)]
    pub external_dispatch: Option<String>,
    /// Optional Bot Item `#n` linked to the worker in the Orca UI.
    #[arg(long)]
    pub bot_item: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum StageCommands {
    /// Sign and write `<worktree>/.orca/stage-lease.json` for an Ephemeral Worker.
    Bind(Box<StageBindArgs>),
    /// Remove `<worktree>/.orca/stage-lease.json` when releasing an Ephemeral Worker.
    Unbind {
        /// Target StablyAI Orca Git worktree directory.
        #[arg(long)]
        worktree: PathBuf,
        /// Optional `external_dispatches` key (`{run_id}:{stage_id}:{attempt}`) to mark `released` in `--ledger`.
        #[arg(long)]
        dispatch_key: Option<String>,
    },
}

pub fn handle_stage(
    action: StageCommands,
    ledger: Option<PathBuf>,
    run_id: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    match action {
        StageCommands::Bind(args) => {
            let StageBindArgs {
                repo,
                worktree,
                stage,
                pack,
                base_sha,
                write_footprint,
                db,
                ttl_secs,
                attempt,
                runtime_kind,
                external_run_id,
                external_task_id,
                external_dispatch,
                bot_item,
            } = *args;
            let run_id = require_run_id(run_id)?;
            let (lease_path, lease) = bind_stage_lease(&BindStageLeaseRequest {
                repo_root: repo,
                worktree_root: worktree,
                run_id: run_id.clone(),
                stage_id: stage.clone(),
                pack_id: pack.clone(),
                base_sha: base_sha.clone(),
                write_footprint,
                ttl_secs,
                ledger_path: ledger.clone(),
                facts_db_path: db,
                explicit_policy: explicit_policy.map(Path::to_path_buf),
            })?;

            let mut recorded_dispatch = None;
            if let Some(ledger_path) = ledger {
                let engine = KernelEngine::open(&ledger_path)?;
                let now = now_epoch_ms();
                let rec = ExternalDispatchRecord {
                    dispatch_key: ExternalDispatchRecord::make_key(&run_id, &stage, attempt),
                    run_id,
                    stage_id: stage,
                    attempt,
                    runtime_kind,
                    external_run_id,
                    external_task_id,
                    external_dispatch,
                    bot_item_number: bot_item,
                    owner_bot_role: pack,
                    worktree_path: lease.worktree_root.clone(),
                    base_sha,
                    status: ExternalDispatchStatus::Bound,
                    created_at_ms: now,
                    updated_at_ms: now,
                };
                recorded_dispatch = Some(engine.record_external_dispatch(&rec)?);
            }

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "bound",
                    "lease_path": lease_path.display().to_string(),
                    "lease": lease,
                    "external_dispatch": recorded_dispatch,
                }))?
            );
            Ok(())
        }
        StageCommands::Unbind {
            worktree,
            dispatch_key,
        } => {
            let removed = unbind_stage_lease(&worktree)?;
            let mut released_dispatch = None;
            if let (Some(ledger_path), Some(key)) = (ledger, dispatch_key) {
                let engine = KernelEngine::open(&ledger_path)?;
                released_dispatch = Some(engine.update_external_dispatch_status(
                    &key,
                    ExternalDispatchStatus::Released,
                    None,
                )?);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": if removed { "unbound" } else { "already_absent" },
                    "worktree": worktree.display().to_string(),
                    "external_dispatch": released_dispatch,
                }))?
            );
            Ok(())
        }
    }
}

