use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_kernel::stage_lease::{
    BindStageLeaseRequest, DEFAULT_STAGE_LEASE_TTL_SECS, bind_stage_lease, unbind_stage_lease,
};
use orca_types::OrcaResult;

use crate::cli::require_run_id;

#[derive(Debug, Subcommand)]
pub enum StageCommands {
    /// Sign and write `<worktree>/.orca/stage-lease.json` for an Ephemeral Worker.
    Bind {
        /// Main repository root holding `.orca/policy.toml` and `.orca/state/lease.key`.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Target StablyAI Orca Git worktree directory for the Ephemeral Worker.
        #[arg(long)]
        worktree: PathBuf,
        /// Stage identifier from `ContractIR`.
        #[arg(long)]
        stage: String,
        /// Ephemeral worker pack role (`core`, `backend`, `frontend`, or read-only `audit`).
        #[arg(long)]
        pack: String,
        /// Base Git commit SHA the worktree branched from.
        #[arg(long)]
        base_sha: String,
        /// Contracted write-footprint prefixes (`W_i`, required for mutating packs; omitted for `audit`).
        #[arg(long, value_delimiter = ',')]
        write_footprint: Vec<String>,
        /// Optional S-Glean `base.facts.db` override.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Lease validity duration in seconds (default 7200).
        #[arg(long, default_value_t = DEFAULT_STAGE_LEASE_TTL_SECS)]
        ttl_secs: u64,
    },
    /// Remove `<worktree>/.orca/stage-lease.json` when releasing an Ephemeral Worker.
    Unbind {
        /// Target StablyAI Orca Git worktree directory.
        #[arg(long)]
        worktree: PathBuf,
    },
}

pub fn handle_stage(
    action: StageCommands,
    ledger: Option<PathBuf>,
    run_id: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    match action {
        StageCommands::Bind {
            repo,
            worktree,
            stage,
            pack,
            base_sha,
            write_footprint,
            db,
            ttl_secs,
        } => {
            let run_id = require_run_id(run_id)?;
            let (lease_path, lease) = bind_stage_lease(&BindStageLeaseRequest {
                repo_root: repo,
                worktree_root: worktree,
                run_id,
                stage_id: stage,
                pack_id: pack,
                base_sha,
                write_footprint,
                ttl_secs,
                ledger_path: ledger,
                facts_db_path: db,
                explicit_policy: explicit_policy.map(Path::to_path_buf),
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "bound",
                    "lease_path": lease_path.display().to_string(),
                    "lease": lease,
                }))?
            );
            Ok(())
        }
        StageCommands::Unbind { worktree } => {
            let removed = unbind_stage_lease(&worktree)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": if removed { "unbound" } else { "already_absent" },
                    "worktree": worktree.display().to_string(),
                }))?
            );
            Ok(())
        }
    }
}
