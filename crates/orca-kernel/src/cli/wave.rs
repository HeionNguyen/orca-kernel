use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_substrate::{
    TreeSnapshot, assert_held_out_immutable, checkout_or_create_integration_branch,
    commit_integrated_wave_git, commit_wave_transactional, extract_external_worktree_diff,
    render_delivery_branch_name,
};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, ContractIR, DEFAULT_RUN_ID, OrcaError, OrcaResult,
    WorkspacePolicy,
};
use orca_verify::verify_assurance_receipt;

#[derive(Debug, Subcommand)]
pub enum WaveCommands {
    /// Atomically integrate TCB-verified disjoint worktree patches for a Wave onto an integration branch.
    Integrate {
        /// Main repository root where the integration branch will be checked out and committed.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Wave index inside `ContractIR` to integrate.
        #[arg(long)]
        wave: u32,
        /// `ContractIR` JSON file defining the wave stages and disjoint write footprints.
        #[arg(long)]
        contract: PathBuf,
        /// Repeatable `<stage_id>=<worktree_path>` bindings for every stage in the wave.
        #[arg(long = "worktree", required = true)]
        worktrees: Vec<String>,
        /// Repeatable `<stage_id>=<receipt_json_path>` bindings for TCB-minted `AssuranceReceipt` files.
        #[arg(long = "receipt", required = true)]
        receipts: Vec<String>,
        /// Target non-protected integration branch name (defaults to `orca/<run_id>`).
        #[arg(long)]
        branch: Option<String>,
        /// Optional custom provenance commit message.
        #[arg(long)]
        commit_message: Option<String>,
    },
}

pub fn handle_wave(
    action: WaveCommands,
    run_id: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    match action {
        WaveCommands::Integrate {
            repo,
            wave,
            contract,
            worktrees,
            receipts,
            branch,
            commit_message,
        } => {
            let run_id = run_id.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
            let contract_ir: ContractIR = serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let contract_hash = contract_ir.contract_hash();
            let (policy, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;

            let wave_stages: Vec<_> = contract_ir
                .stages
                .iter()
                .filter(|s| s.wave_index == wave)
                .collect();
            if wave_stages.is_empty() {
                return Err(OrcaError::NotFound(format!(
                    "no stages found for wave {wave} in ContractIR '{}'",
                    contract_ir.contract_id
                )));
            }

            let wt_map = parse_stage_path_pairs(&worktrees, "--worktree")?;
            let rc_map = parse_stage_path_pairs(&receipts, "--receipt")?;

            let target_branch = match branch {
                Some(b) => b,
                None => render_delivery_branch_name(&policy.delivery, &run_id)?,
            };

            // Checkout/create non-protected integration branch BEFORE mutating target_repo.
            checkout_or_create_integration_branch(
                &repo,
                &target_branch,
                &contract_ir.repo_base_commit,
                &policy.delivery.protected_branches,
            )?;

            let live_base_hash = TreeSnapshot::capture(&repo)?.tree_hash();

            let mut patches = Vec::with_capacity(wave_stages.len());
            let mut receipt_digests = Vec::with_capacity(wave_stages.len());

            for stage in &wave_stages {
                let wt_path = wt_map.get(&stage.stage_id).ok_or_else(|| {
                    OrcaError::Validation(format!(
                        "missing --worktree binding for wave {wave} stage '{}'",
                        stage.stage_id
                    ))
                })?;
                let rc_path = rc_map.get(&stage.stage_id).ok_or_else(|| {
                    OrcaError::Validation(format!(
                        "missing --receipt binding for wave {wave} stage '{}'",
                        stage.stage_id
                    ))
                })?;

                // 1. Verify TCB AssuranceReceipt cryptographically against live worktree hash (zero TOCTOU!).
                let receipt: AssuranceReceipt =
                    serde_json::from_str(&fs::read_to_string(rc_path)?)?;
                let live_wt_hash = TreeSnapshot::capture(wt_path)?.tree_hash();
                let verdict = verify_assurance_receipt(&receipt, stage, &contract_hash, &live_wt_hash);
                if verdict != AdmissionVerdict::Admitted {
                    return Err(OrcaError::Verification(format!(
                        "TCB receipt for stage '{}' failed admission check: {:?}",
                        stage.stage_id, verdict
                    )));
                }

                // 2. Extract real diff & enforce Held-Out Immutability + Separation Logic write_footprint.
                let diff = extract_external_worktree_diff(wt_path, &contract_ir.repo_base_commit)?;
                let mut held_out: BTreeSet<String> =
                    policy.topology.held_out_prefixes.iter().cloned().collect();
                held_out.extend(stage.frame.held_out_oracle_prefixes.iter().cloned());
                let held_out_vec: Vec<String> = held_out.into_iter().collect();
                assert_held_out_immutable(&diff.touched_files, &held_out_vec)?;

                let patch =
                    diff.to_scoped_patch(&stage.stage_id, &live_base_hash, &stage.frame.write_footprint)?;
                patches.push(patch);
                receipt_digests.push(format!("{}:{}", stage.stage_id, receipt.receipt_digest));
            }

            // 3. 3-Phase Transactional Wave Commit (enforces pairwise touched_i ∩ touched_j = ∅ + atomic rollback!).
            let commit_res = commit_wave_transactional(&repo, &patches)?;

            // 4. Create provenance commit on the non-protected integration branch.
            let msg = commit_message.unwrap_or_else(|| {
                format!(
                    "orca(wave-{wave}): integrate {} TCB-verified stage(s) for {}\n\nRun-Id: {}\nContract-Hash: {}\nReceipts: {}",
                    commit_res.stage_count,
                    contract_ir.contract_id,
                    run_id,
                    contract_hash,
                    receipt_digests.join(", ")
                )
            });
            let head_sha = commit_integrated_wave_git(&repo, &msg, &commit_res.committed_files)?;

            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "integrated",
                    "run_id": run_id,
                    "wave": wave,
                    "branch": target_branch,
                    "head_sha": head_sha,
                    "stage_count": commit_res.stage_count,
                    "committed_files": commit_res.committed_files,
                    "previous_tree_hash": commit_res.previous_tree_hash,
                    "new_tree_hash": commit_res.new_tree_hash,
                }))?
            );
            Ok(())
        }
    }
}

fn parse_stage_path_pairs(raw: &[String], flag_name: &str) -> OrcaResult<BTreeMap<String, PathBuf>> {
    let mut map = BTreeMap::new();
    for entry in raw {
        let Some((stage_id, path_str)) = entry.split_once('=') else {
            return Err(OrcaError::Validation(format!(
                "invalid {flag_name} value '{entry}': expected <stage_id>=<path>"
            )));
        };
        let stage = stage_id.trim().to_string();
        let path = path_str.trim();
        if stage.is_empty() || path.is_empty() {
            return Err(OrcaError::Validation(format!(
                "invalid {flag_name} value '{entry}': both stage_id and path must be non-empty"
            )));
        }
        if map.insert(stage.clone(), PathBuf::from(path)).is_some() {
            return Err(OrcaError::Validation(format!(
                "duplicate {flag_name} binding for stage '{stage}'"
            )));
        }
    }
    Ok(map)
}
