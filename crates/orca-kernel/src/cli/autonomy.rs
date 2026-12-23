use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::{
    GoalRoundObservation, KernelEngine, RunFsmUpdate, compute_findings_signature_hash,
    compute_next_action,
};
use orca_substrate::{
    check_github_pr_ci, compute_delivery_action_hash, merge_github_pr,
    prepare_local_delivery_branch, push_delivery_branch, render_delivery_branch_name,
    render_provenance_commit_message, render_verification_dossier, run_garbage_collection,
    sync_github_pr,
};
use orca_types::{
    AuditFinding, DEFAULT_LEDGER_PATH, DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML,
    DEFAULT_RUN_ID, DeliveryEvidence, DeliveryMode, DeliveryResult, DeliverySagaRecord,
    DeliverySagaState, FindingSeverity, GcTier, LyapunovVector, OrcaError, OrcaResult,
    RunFsmState, SlotLeaseStatus, WorkspacePolicy, now_epoch_ms, sha256_parts,
};
use orca_verify::check_policy_drift;

use crate::cli::require_run_id;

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
            "policy drift detected ({} finding(s)); run `orca-kernel policy reconcile` and `policy lock`",
            rep.findings.len()
        )),
        _ => None,
    }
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
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let rec = engine.ensure_run_fsm(&run_id, &intent)?;
            let drift = check_optional_drift_warning(&repo, &pol, pol_src.as_deref());
            let directive = compute_next_action(&rec, &repo, &ledger, &pol, drift);
            println!("{}", serde_json::to_string_pretty(&directive)?);
        }
        RunCommands::Next { repo, intent } => {
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let rec = match engine.get_run_fsm(&run_id)? {
                Some(r) => r,
                None => engine.ensure_run_fsm(&run_id, intent.as_deref().unwrap_or(&run_id))?,
            };
            let drift = check_optional_drift_warning(&repo, &pol, pol_src.as_deref());
            let directive = compute_next_action(&rec, &repo, &ledger, &pol, drift);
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
                    "unknown RunFsmState '{state}': expected idle|bootstrapped|contract_compiled|rfc_verified|wave_dispatched|wave_settled|auditing|quotient_fix|admitted|delivered|cleaned|paused_for_human|aborted"
                ))
            })?;
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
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
            let branch = render_delivery_branch_name(&pol.delivery, &run_id)?;
            let eff_base = base_branch.unwrap_or_else(|| pol.delivery.base_branch.clone());
            let commit_msg = render_provenance_commit_message(&ev);
            let commit_sha = prepare_local_delivery_branch(
                &repo,
                &branch,
                &eff_base,
                &pol.delivery.protected_branches,
                &commit_msg,
            )?;

            let dossier = if pol.delivery.attach_verification_dossier {
                let md = render_verification_dossier(&ev, &branch, &eff_base);
                if let Some(p) = out_dossier {
                    if let Some(parent) = p.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&p, &md)?;
                }
                Some(md)
            } else {
                None
            };

            let action_hash =
                compute_delivery_action_hash(&run_id, &branch, &commit_sha, &ev.contract_hash);
            let idem_key = sha256_parts(&[
                b"deliver",
                run_id.as_bytes(),
                branch.as_bytes(),
                commit_sha.as_bytes(),
            ]);
            let saga = engine.upsert_delivery_saga(&DeliverySagaRecord {
                saga_id: format!("saga-{}", &idem_key[..12]),
                run_id,
                idempotency_key: idem_key,
                branch_name: branch,
                base_branch: eff_base,
                target_remote: pol.delivery.remote.clone(),
                commit_sha: Some(commit_sha),
                pr_url: None,
                pr_number: None,
                state: DeliverySagaState::BranchCommitted,
                action_hash,
                human_gate_id: None,
                updated_at_ms: now_epoch_ms(),
            })?;

            let res = DeliveryResult {
                saga,
                commit_message: commit_msg,
                dossier_markdown: dossier,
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

            let branch = render_delivery_branch_name(&pol.delivery, &run_id)?;
            let eff_base = base_branch.unwrap_or_else(|| pol.delivery.base_branch.clone());
            let commit_msg = render_provenance_commit_message(&ev);
            let commit_sha = prepare_local_delivery_branch(
                &repo,
                &branch,
                &eff_base,
                &pol.delivery.protected_branches,
                &commit_msg,
            )?;

            let dossier = render_verification_dossier(&ev, &branch, &eff_base);
            if let Some(p) = out_dossier {
                if let Some(parent) = p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&p, &dossier)?;
            }

            let action_hash =
                compute_delivery_action_hash(&run_id, &branch, &commit_sha, &ev.contract_hash);
            let idem_key = sha256_parts(&[
                b"deliver",
                run_id.as_bytes(),
                branch.as_bytes(),
                commit_sha.as_bytes(),
            ]);
            let mut saga = DeliverySagaRecord {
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
                human_gate_id: gate_id.clone(),
                updated_at_ms: now_epoch_ms(),
            };
            saga = engine.upsert_delivery_saga(&saga)?;

            if pol.delivery.mode == DeliveryMode::LocalBranch {
                let res = DeliveryResult {
                    saga,
                    commit_message: commit_msg,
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
                        "delivery.require_human_gate is true: approve gate for action_hash '{action_hash}' and pass --gate-id"
                    ))
                })?;
                if let Err(err) = engine.assert_human_gate_approved(gid, &action_hash, now_epoch_ms())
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
                &branch,
                &pol.delivery.protected_branches,
            )?;
            saga.state = DeliverySagaState::BranchPushed;
            saga = engine.upsert_delivery_saga(&saga)?;

            // Step 3: Idempotent GitHub PR upsert with Verification Dossier.
            let pr_title = if ev.title.trim().is_empty() {
                format!("feat({run_id}): verified delivery")
            } else {
                ev.title.trim().to_string()
            };
            let (pr_num, pr_url) =
                sync_github_pr(&repo, &branch, &eff_base, &pr_title, &dossier, draft)?;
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
                commit_message: commit_msg,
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

pub fn handle_gc(
    repo: &Path,
    state_dir: &Path,
    tier_str: &str,
    gate_id: Option<&str>,
    ledger_opt: Option<PathBuf>,
    trace_opt: Option<&Path>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let tier = match tier_str.trim().to_ascii_lowercase().as_str() {
        "safe" => GcTier::Safe,
        "retention" => GcTier::Retention,
        "destructive" => GcTier::Destructive,
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported gc tier '{other}': expected safe|retention|destructive"
            )));
        }
    };

    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let now = now_epoch_ms();
    let ledger = ledger_opt.unwrap_or_else(|| state_dir.join("kernel.sqlite"));

    if tier == GcTier::Destructive {
        let engine = KernelEngine::open(&ledger)?;
        let state_dir_s = state_dir.display().to_string();
        let action_hash = sha256_parts(&[b"gc_destructive", state_dir_s.as_bytes()]);
        let gid = gate_id.ok_or_else(|| {
            OrcaError::HumanGateError(format!(
                "gc --tier destructive requires an approved Human Gate for action_hash '{action_hash}' (pass --gate-id)"
            ))
        })?;
        engine.assert_human_gate_approved(gid, &action_hash, now)?;
    }

    let leases = if ledger.is_file() {
        KernelEngine::open(&ledger)?.list_slot_leases()?
    } else {
        Vec::new()
    };

    let report = run_garbage_collection(state_dir, trace_opt, &pol.gc, &leases, tier, now)?;

    if ledger.is_file()
        && let Ok(engine) = KernelEngine::open(&ledger)
    {
        for slot_id in &report.reclaimed_slots {
            let _ = engine.mark_slot_lease_status(slot_id, SlotLeaseStatus::Reclaimed);
        }
    }

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[derive(Debug, Subcommand)]
pub enum GoalCommands {
    /// Start a Bounded Closed-Loop Goal Supervisor run across 1..N ordered milestones (opt-in `/goal` mode).
    Start {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        goal_id: String,
        #[arg(long)]
        title: String,
        /// Ordered comma-separated or repeated milestone titles (e.g. `"milestone-1,milestone-2"`).
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        milestones: Vec<String>,
    },
    /// Evaluate one supervision tick (Resource Envelope + Done Predicate G(m) + Lyapunov V(r) + Oscillation H(r)).
    Tick {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        goal_id: String,
        /// Signal that the active milestone satisfied Done Predicate G(m).
        #[arg(long, default_value_t = false)]
        passed: bool,
        /// Observed P0 count for Lyapunov progress vector $V(r)$.
        #[arg(long)]
        p0: Option<u32>,
        /// Observed P1 count for Lyapunov progress vector $V(r)$.
        #[arg(long)]
        p1: Option<u32>,
        /// Observed failed oracle count for Lyapunov progress vector $V(r)$.
        #[arg(long)]
        failed_oracles: Option<u32>,
        /// Optional `AuditFinding[]` JSON file; automatically computes Oscillation signature hash $H(r)$ and P0/P1 counts.
        #[arg(long)]
        findings: Option<PathBuf>,
        /// Optional explicit finding signature hash $H(r)$ override.
        #[arg(long)]
        findings_hash: Option<String>,
        /// Incremental token count consumed since the previous tick.
        #[arg(long, default_value_t = 0)]
        tokens_delta: u64,
        /// Settled commit SHA when `--passed` is true (propagated to Stacked Branches).
        #[arg(long)]
        commit_sha: Option<String>,
    },
    /// Inspect durable GoalRun + all milestones, convergence traces, and remaining budget.
    Status {
        #[arg(long)]
        goal_id: String,
    },
    /// Explicitly pause an active Goal Supervisor run (`PausedForHuman`).
    Pause {
        #[arg(long)]
        goal_id: String,
        #[arg(long, default_value = "paused by operator")]
        reason: String,
    },
    /// Resume a `PausedForHuman` Goal Supervisor run from its exact milestone checkpoint.
    Resume {
        #[arg(long)]
        goal_id: String,
        /// Clear stagnation counter and oscillation hash memory after human intervention.
        #[arg(long, default_value_t = false)]
        reset_stagnation: bool,
    },
    /// Durably abort a Goal Supervisor run.
    Abort {
        #[arg(long)]
        goal_id: String,
        #[arg(long, default_value = "aborted by operator")]
        reason: String,
    },
}

pub fn handle_goal(
    action: GoalCommands,
    ledger_opt: Option<PathBuf>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let engine = KernelEngine::open(&ledger)?;

    match action {
        GoalCommands::Start {
            repo,
            goal_id,
            title,
            milestones,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let (goal, list) = engine.start_goal_run(&goal_id, &title, &milestones, &pol.delivery)?;
            let out = serde_json::json!({
                "goal": goal,
                "milestones": list,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        GoalCommands::Tick {
            repo,
            goal_id,
            passed,
            p0,
            p1,
            failed_oracles,
            findings,
            findings_hash,
            tokens_delta,
            commit_sha,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let mut derived_hash = findings_hash;
            let mut derived_p0 = p0;
            let mut derived_p1 = p1;

            if let Some(f_path) = findings {
                let parsed: Vec<AuditFinding> =
                    serde_json::from_str(&fs::read_to_string(&f_path)?)?;
                if derived_hash.is_none() {
                    derived_hash = Some(compute_findings_signature_hash(&parsed));
                }
                if derived_p0.is_none() {
                    derived_p0 = Some(
                        u32::try_from(
                            parsed
                                .iter()
                                .filter(|f| f.severity == FindingSeverity::P0)
                                .count(),
                        )
                        .unwrap_or(u32::MAX),
                    );
                }
                if derived_p1.is_none() {
                    derived_p1 = Some(
                        u32::try_from(
                            parsed
                                .iter()
                                .filter(|f| f.severity == FindingSeverity::P1)
                                .count(),
                        )
                        .unwrap_or(u32::MAX),
                    );
                }
            }

            let lyapunov = if passed {
                None
            } else if derived_p0.is_some() || derived_p1.is_some() || failed_oracles.is_some() {
                Some(LyapunovVector::new(
                    derived_p0.unwrap_or(0),
                    derived_p1.unwrap_or(0),
                    failed_oracles.unwrap_or(0),
                ))
            } else {
                None
            };

            let obs = GoalRoundObservation {
                passed: if passed { Some(true) } else { None },
                lyapunov,
                findings_hash: derived_hash,
                tokens_delta,
                commit_sha,
            };

            let outcome =
                engine.tick_goal_run(&goal_id, &repo, &ledger, &pol, obs, now_epoch_ms())?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        GoalCommands::Status { goal_id } => {
            let (goal, milestones) = engine.get_goal_status(&goal_id)?;
            let out = serde_json::json!({
                "goal": goal,
                "milestones": milestones,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        GoalCommands::Pause { goal_id, reason } => {
            let goal = engine.pause_goal_run(&goal_id, &reason)?;
            println!("{}", serde_json::to_string_pretty(&goal)?);
        }
        GoalCommands::Resume {
            goal_id,
            reset_stagnation,
        } => {
            let goal = engine.resume_goal_run(&goal_id, reset_stagnation)?;
            println!("{}", serde_json::to_string_pretty(&goal)?);
        }
        GoalCommands::Abort { goal_id, reason } => {
            let goal = engine.abort_goal_run(&goal_id, &reason)?;
            println!("{}", serde_json::to_string_pretty(&goal)?);
        }
    }
    Ok(())
}
