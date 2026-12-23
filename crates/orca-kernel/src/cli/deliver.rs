use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::KernelEngine;
use orca_substrate::{
    check_github_pr_ci, compute_delivery_action_hash, merge_github_pr,
    prepare_local_delivery_branch, push_delivery_branch, render_delivery_branch_name,
    render_provenance_commit_message, render_verification_dossier, sync_github_pr,
};
use orca_types::{
    DEFAULT_LEDGER_PATH, DEFAULT_RUN_ID, DeliveryEvidence, DeliveryMode, DeliveryResult,
    DeliverySagaRecord, DeliverySagaState, OrcaError, OrcaResult, WorkspacePolicy, now_epoch_ms,
    sha256_parts,
};

use crate::cli::{require_run_id, write_file_creating_parents};

#[derive(Debug, Subcommand)]
pub enum DeliverCommands {
    /// Local-first reversible delivery: create isolated branch commit with Crypto Trailers & PR Verification Dossier.
    Prepare {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Path to `DeliveryEvidence` JSON file.
        #[arg(long)]
        evidence: PathBuf,
        /// Optional base branch override (supports Stacked Branches for multi-milestone Goal runs).
        #[arg(long)]
        base_branch: Option<String>,
        /// Optional path to write the rendered PR Verification Dossier Markdown.
        #[arg(long)]
        out_dossier: Option<PathBuf>,
    },
    /// Capability-gated idempotent Delivery Saga (`prepare -> push -> PR upsert -> optional CI/merge`).
    Publish {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        base_branch: Option<String>,
        /// Approved Human Gate ID bound to `action_hash` (required when `delivery.require_human_gate = true`).
        #[arg(long)]
        gate_id: Option<String>,
        /// Open PR in draft mode when creating a new PR.
        #[arg(long, default_value_t = false)]
        draft: bool,
        /// Also verify remote GitHub Actions CI (`gh pr checks`) as an External Asynchronous Oracle.
        #[arg(long, default_value_t = false)]
        check_ci: bool,
        #[arg(long)]
        out_dossier: Option<PathBuf>,
    },
    /// Record an explicit Owner Human-Gate approval bound to `--action-hash` in `kernel.sqlite`.
    ApproveGate {
        #[arg(long)]
        gate_id: String,
        #[arg(long)]
        action_name: String,
        #[arg(long)]
        action_hash: String,
        #[arg(long, default_value = "owner")]
        decided_by: String,
        #[arg(long, default_value_t = 60)]
        ttl_mins: u64,
    },
    /// Inspect the durable `DeliverySagaRecord` for `--run-id`.
    Status,
}

struct PreparedDelivery {
    run_id: String,
    branch: String,
    eff_base: String,
    commit_msg: String,
    dossier: Option<String>,
    action_hash: String,
    saga: DeliverySagaRecord,
}

/// Shared local-branch preparation used by both `deliver prepare` and `deliver publish`.
#[allow(clippy::too_many_arguments)]
fn prepare_branch_and_saga(
    engine: &KernelEngine,
    repo: &Path,
    pol: &WorkspacePolicy,
    ev: &DeliveryEvidence,
    run_id: String,
    base_branch: Option<String>,
    gate_id: Option<String>,
    out_dossier: Option<&Path>,
    force_dossier: bool,
) -> OrcaResult<PreparedDelivery> {
    let branch = render_delivery_branch_name(&pol.delivery, &run_id)?;
    let eff_base = base_branch.unwrap_or_else(|| pol.delivery.base_branch.clone());
    let commit_msg = render_provenance_commit_message(ev);
    let commit_sha = prepare_local_delivery_branch(
        repo,
        &branch,
        &eff_base,
        &pol.delivery.protected_branches,
        &commit_msg,
    )?;

    let dossier = if force_dossier || pol.delivery.attach_verification_dossier {
        let md = render_verification_dossier(ev, &branch, &eff_base);
        if let Some(p) = out_dossier {
            write_file_creating_parents(p, &md)?;
        }
        Some(md)
    } else {
        None
    };

    let action_hash = compute_delivery_action_hash(&run_id, &branch, &commit_sha, &ev.contract_hash);
    let idem_key = sha256_parts(&[
        b"deliver",
        run_id.as_bytes(),
        branch.as_bytes(),
        commit_sha.as_bytes(),
    ]);
    let saga = engine.upsert_delivery_saga(&DeliverySagaRecord {
        saga_id: format!("saga-{}", &idem_key[..12]),
        run_id: run_id.clone(),
        idempotency_key: idem_key,
        branch_name: branch.clone(),
        base_branch: eff_base.clone(),
        target_remote: pol.delivery.remote.clone(),
        commit_sha: Some(commit_sha),
        pr_url: None,
        pr_number: None,
        state: DeliverySagaState::BranchCommitted,
        action_hash: action_hash.clone(),
        human_gate_id: gate_id,
        updated_at_ms: now_epoch_ms(),
    })?;

    Ok(PreparedDelivery {
        run_id,
        branch,
        eff_base,
        commit_msg,
        dossier,
        action_hash,
        saga,
    })
}

pub fn handle_deliver(
    action: DeliverCommands,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let engine = KernelEngine::open(&ledger)?;

    match action {
        DeliverCommands::ApproveGate {
            gate_id,
            action_name,
            action_hash,
            decided_by,
            ttl_mins,
        } => {
            let run_id = run_id_opt.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
            let now = now_epoch_ms();
            let ttl_ms = i64::try_from(ttl_mins.saturating_mul(60_000)).unwrap_or(3_600_000);
            let expires = now.saturating_add(ttl_ms);
            engine.ensure_run(&run_id, "human-gate")?;
            let _ = engine.create_human_gate(
                &gate_id,
                &run_id,
                &action_name,
                &action_name,
                &action_hash,
                expires,
            );
            let resolved =
                engine.resolve_human_gate(&gate_id, &action_hash, true, &decided_by, now)?;
            println!("{}", serde_json::to_string_pretty(&resolved)?);
        }
        DeliverCommands::Status => {
            let run_id = require_run_id(run_id_opt)?;
            let saga = engine.get_delivery_saga_for_run(&run_id)?.ok_or_else(|| {
                OrcaError::NotFound(format!("no delivery saga found for run_id '{run_id}'"))
            })?;
            println!("{}", serde_json::to_string_pretty(&saga)?);
        }
        DeliverCommands::Prepare {
            repo,
            evidence,
            base_branch,
            out_dossier,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let ev: DeliveryEvidence = serde_json::from_str(&fs::read_to_string(&evidence)?)?;
            let run_id = run_id_opt.unwrap_or_else(|| ev.run_id.clone());
            let prep = prepare_branch_and_saga(
                &engine,
                &repo,
                &pol,
                &ev,
                run_id,
                base_branch,
                None,
                out_dossier.as_deref(),
                false,
            )?;

            let res = DeliveryResult {
                saga: prep.saga,
                commit_message: prep.commit_msg,
                dossier_markdown: prep.dossier,
                pushed: false,
                pr_created_or_updated: false,
                ci_passed: None,
                merged: false,
            };
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        DeliverCommands::Publish {
            repo,
            evidence,
            base_branch,
            gate_id,
            draft,
            check_ci,
            out_dossier,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let ev: DeliveryEvidence = serde_json::from_str(&fs::read_to_string(&evidence)?)?;
            let run_id = run_id_opt.unwrap_or_else(|| ev.run_id.clone());

            // Pre-flight Cryptographic & Audit Gate.
            if !engine.verify_event_hash_chain()? {
                return Err(OrcaError::Ledger(
                    "delivery blocked: kernel.sqlite SHA-256 event hash chain is invalid"
                        .to_string(),
                ));
            }
            if !ev.audit_verdict.eq_ignore_ascii_case("approved") || ev.p0_count > 0 {
                return Err(OrcaError::Verification(format!(
                    "delivery blocked: audit_verdict='{}', p0_count={} (requires approved with p0=0)",
                    ev.audit_verdict, ev.p0_count
                )));
            }

            let prep = prepare_branch_and_saga(
                &engine,
                &repo,
                &pol,
                &ev,
                run_id,
                base_branch,
                gate_id.clone(),
                out_dossier.as_deref(),
                true,
            )?;
            let mut saga = prep.saga;
            let dossier = prep.dossier.unwrap_or_default();

            if pol.delivery.mode == DeliveryMode::LocalBranch {
                let res = DeliveryResult {
                    saga,
                    commit_message: prep.commit_msg,
                    dossier_markdown: Some(dossier),
                    pushed: false,
                    pr_created_or_updated: false,
                    ci_passed: None,
                    merged: false,
                };
                println!("{}", serde_json::to_string_pretty(&res)?);
                return Ok(());
            }

            // Axiom 3 Irreversible Effect Boundary: require approved Human Gate before remote push/PR.
            if pol.delivery.require_human_gate {
                let gid = gate_id.as_deref().ok_or_else(|| {
                    let _ = engine.upsert_delivery_saga(&DeliverySagaRecord {
                        state: DeliverySagaState::Blocked,
                        ..saga.clone()
                    });
                    OrcaError::HumanGateError(format!(
                        "delivery.require_human_gate is true: approve gate for action_hash '{}' and pass --gate-id",
                        prep.action_hash
                    ))
                })?;
                if let Err(err) =
                    engine.assert_human_gate_approved(gid, &prep.action_hash, now_epoch_ms())
                {
                    let _ = engine.upsert_delivery_saga(&DeliverySagaRecord {
                        state: DeliverySagaState::Blocked,
                        ..saga.clone()
                    });
                    return Err(err);
                }
            }

            // Step 2: Push isolated branch to remote (protected branches blocked).
            push_delivery_branch(
                &repo,
                &pol.delivery.remote,
                &prep.branch,
                &pol.delivery.protected_branches,
            )?;
            saga.state = DeliverySagaState::BranchPushed;
            saga = engine.upsert_delivery_saga(&saga)?;

            // Step 3: Idempotent GitHub PR upsert with Verification Dossier.
            let pr_title = if ev.title.trim().is_empty() {
                format!("feat({}): verified delivery", prep.run_id)
            } else {
                ev.title.trim().to_string()
            };
            let (pr_num, pr_url) = sync_github_pr(
                &repo,
                &prep.branch,
                &prep.eff_base,
                &pr_title,
                &dossier,
                draft,
            )?;
            saga.pr_number = pr_num;
            saga.pr_url = Some(pr_url.clone());
            saga.state = DeliverySagaState::PrSynced;
            saga = engine.upsert_delivery_saga(&saga)?;

            // Step 4: Optional External CI Oracle & Auto-Merge (only when policy permits!).
            let mut ci_passed = None;
            let mut merged = false;
            let need_ci = check_ci
                || (pol.delivery.mode == DeliveryMode::PrAutoMerge && pol.delivery.require_ci_green);
            if need_ci {
                let pr_ref = pr_num
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| pr_url.clone());
                let ok_ci = check_github_pr_ci(&repo, &pr_ref)?;
                ci_passed = Some(ok_ci);
                if ok_ci {
                    saga.state = DeliverySagaState::CiVerified;
                    saga = engine.upsert_delivery_saga(&saga)?;
                } else {
                    return Err(OrcaError::Verification(format!(
                        "GitHub Actions CI oracle failed for PR '{pr_ref}'"
                    )));
                }
            }

            if pol.delivery.mode == DeliveryMode::PrAutoMerge {
                let pr_ref = pr_num
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| pr_url.clone());
                merge_github_pr(&repo, &pr_ref, pol.delivery.merge_strategy)?;
                merged = true;
                saga.state = DeliverySagaState::Merged;
                saga = engine.upsert_delivery_saga(&saga)?;
            }

            let res = DeliveryResult {
                saga,
                commit_message: prep.commit_msg,
                dossier_markdown: Some(dossier),
                pushed: true,
                pr_created_or_updated: true,
                ci_passed,
                merged,
            };
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
    }

    Ok(())
}
