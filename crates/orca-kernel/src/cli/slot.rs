use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::KernelEngine;
use orca_substrate::{
    HermeticBuildEnv, SandboxMode, SandboxPolicy, SlotManager, commit_wave_transactional,
    extract_scoped_patch, run_sandboxed_command,
};
use orca_types::{
    DEFAULT_HELD_OUT_PREFIX, DEFAULT_RUN_ID, DEFAULT_STATE_DIR, OrcaError, OrcaResult,
    SlotLeaseStatus, WorkspacePolicy,
};
use serde::Deserialize;

use crate::cli::run_async_current_thread;

#[derive(Debug, Subcommand)]
pub enum SlotCommands {
    /// Provision (or cleanly reset) an isolated CoW slot (APFS `clonefile(2)` / Linux `FICLONE` / fallback).
    Provision {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Execute a command inside a CoW slot confined by macOS Seatbelt / Linux `bwrap` / Transactional Airlock.
    Exec {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        write_footprint: Vec<String>,
        #[arg(long, value_delimiter = ',', num_args = 0..)]
        denied_read: Vec<String>,
        #[arg(long, default_value_t = false)]
        strict_kernel: bool,
        #[arg(long, default_value_t = false)]
        allow_network: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Atomically commit one or more pairwise-disjoint CoW slots back to `--repo` (3-phase transactional wave commit).
    Commit {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Path to JSON array `[{"slot_id":"...","stage_id":"...","write_footprint":["..."]}]`.
        #[arg(long)]
        manifest: PathBuf,
    },
    /// List active provisioned CoW slots in `--state-dir`.
    List {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
    },
    /// Remove a CoW slot workspace (keeping warm `CARGO_TARGET_DIR` unless `--purge-target` is set).
    Cleanup {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, default_value_t = false)]
        purge_target: bool,
    },
}

#[derive(Debug, Deserialize)]
struct SlotCommitSpec {
    slot_id: String,
    stage_id: String,
    write_footprint: Vec<String>,
}

pub fn handle_slot(
    action: SlotCommands,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let out = match action {
        SlotCommands::Provision {
            state_dir,
            slot_id,
            repo,
        } => {
            let mgr = SlotManager::new(&state_dir)?;
            let slot = mgr.provision_slot(&slot_id, &repo)?;
            if let Some(ledger) = ledger_opt.as_deref()
                && let Ok(engine) = KernelEngine::open(ledger)
            {
                let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)
                    .unwrap_or_else(|_| (WorkspacePolicy::neutral_default(), None));
                let rid = run_id_opt.as_deref().unwrap_or(DEFAULT_RUN_ID);
                let _ = engine.register_slot_lease(&slot_id, rid, 0, pol.gc.slot_lease_ttl_mins);
            }
            serde_json::json!({
                "slot_id": slot.slot_id,
                "slot_root": slot.slot_root.display().to_string(),
                "target_dir": slot.target_dir.display().to_string(),
                "tmp_dir": slot.tmp_dir.display().to_string(),
                "provision_method": slot.provision_method,
                "provision_ms": slot.provision_ms,
                "base_tree_hash": slot.base_snapshot.tree_hash(),
            })
        }
        SlotCommands::Exec {
            state_dir,
            slot_id,
            write_footprint,
            denied_read,
            strict_kernel,
            allow_network,
            timeout_secs,
            command,
        } => {
            if command.is_empty() {
                return Err(OrcaError::Validation(
                    "slot exec requires a command after '--' (e.g. `orca-kernel slot exec ... -- cargo test`)"
                        .to_string(),
                ));
            }
            let mgr = SlotManager::new(&state_dir)?;
            let slot = mgr.load_slot(&slot_id)?;
            let env = HermeticBuildEnv::for_slot(&slot, !allow_network);
            let policy = SandboxPolicy {
                slot_root: slot.slot_root.clone(),
                tmp_dir: slot.tmp_dir.clone(),
                write_footprint,
                denied_read_prefixes: if denied_read.is_empty() {
                    vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
                } else {
                    denied_read
                },
                allow_network,
                timeout_secs: timeout_secs.max(1),
                mode: if strict_kernel {
                    SandboxMode::StrictKernel
                } else {
                    SandboxMode::TransactionalAirlock
                },
            };
            let output = run_async_current_thread(run_sandboxed_command(
                &policy,
                &command[0],
                &command[1..],
                &env.env_vars,
            ))?;
            let val = serde_json::json!({
                "slot_id": slot_id,
                "exit_code": output.exit_code,
                "confinement_tier": output.confinement_tier,
                "duration_ms": output.duration_ms,
                "touched_files": output.touched_files,
                "stdout": output.stdout,
                "stderr": output.stderr,
            });
            if output.exit_code != 0 {
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Err(OrcaError::Verification(format!(
                    "confined command exited with code {}",
                    output.exit_code
                )));
            }
            val
        }
        SlotCommands::Commit {
            state_dir,
            repo,
            manifest,
        } => {
            let specs: Vec<SlotCommitSpec> = serde_json::from_str(&fs::read_to_string(&manifest)?)?;
            let mgr = SlotManager::new(&state_dir)?;
            let mut patches = Vec::with_capacity(specs.len());
            for spec in &specs {
                let slot = mgr.load_slot(&spec.slot_id)?;
                patches.push(extract_scoped_patch(
                    &spec.stage_id,
                    &slot,
                    &spec.write_footprint,
                )?);
            }
            let result = commit_wave_transactional(&repo, &patches)?;
            if let Some(ledger) = ledger_opt.as_deref()
                && let Ok(engine) = KernelEngine::open(ledger)
            {
                for spec in &specs {
                    let _ =
                        engine.mark_slot_lease_status(&spec.slot_id, SlotLeaseStatus::Committed);
                }
            }
            serde_json::to_value(&result)?
        }
        SlotCommands::List { state_dir } => {
            let mgr = SlotManager::new(&state_dir)?;
            let slots = mgr.list_slots()?;
            serde_json::json!({
                "state_dir": state_dir.display().to_string(),
                "slots": slots,
                "count": slots.len(),
            })
        }
        SlotCommands::Cleanup {
            state_dir,
            slot_id,
            purge_target,
        } => {
            let mgr = SlotManager::new(&state_dir)?;
            mgr.remove_slot(&slot_id, purge_target)?;
            if let Some(ledger) = ledger_opt.as_deref()
                && let Ok(engine) = KernelEngine::open(ledger)
            {
                let _ = engine.mark_slot_lease_status(&slot_id, SlotLeaseStatus::Reclaimed);
            }
            serde_json::json!({
                "removed_slot": slot_id,
                "purged_target_cache": purge_target,
            })
        }
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
