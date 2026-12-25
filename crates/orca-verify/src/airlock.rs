use std::collections::BTreeSet;
use std::path::PathBuf;

use orca_intel::WorkspaceDag;
use orca_substrate::{
    SandboxMode, SlotManager, apply_external_diff_to_slot, assert_held_out_immutable,
    extract_external_worktree_diff, materialize_base_sha_into_slot, verify_footprint_containment,
};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, AuditFinding, ConfinementTier, ContractIR,
    DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML, DEFAULT_STATE_DIR, FindingSeverity,
    InTotoLink, MutationSummary, OracleEvidence, OracleSpec, OrcaError, OrcaResult, RadarFinding,
    StageContract, VerificationGateScope, WorkspacePolicy, now_epoch_ms,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::admission::{mint_assurance_receipt, mint_in_toto_link};
use crate::oracles::run_diff_scoped_mutation_test;
use crate::policy_reconcile::check_policy_drift;
use crate::radar::{scan_cargo_dag_boundaries, scan_workspace_paths};
use crate::runner::DetachedActivityRunner;

/// Input configuration for the unbypassable TCB Airlock (`verify_external_worktree`).
#[derive(Debug, Clone)]
pub struct AirlockVerifyRequest {
    pub main_repo: PathBuf,
    pub worktree_root: PathBuf,
    pub run_id: String,
    pub stage_id: String,
    pub base_sha: String,
    pub contract: ContractIR,
    pub policy: WorkspacePolicy,
    pub sandbox_mode: SandboxMode,
    pub run_mutation: bool,
    pub max_mutants_per_file: usize,
    pub state_dir: Option<PathBuf>,
}

/// Complete, tamper-evident verdict returned by the TCB Airlock (`verify_external_worktree`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AirlockVerifyReport {
    pub run_id: String,
    pub stage_id: String,
    pub base_sha: String,
    pub head_sha: String,
    pub verdict: AdmissionVerdict,
    pub held_out_immutable: bool,
    pub touched_files: Vec<String>,
    pub policy_drift_blocking: usize,
    pub radar_blocking_count: usize,
    pub cargo_dag_violations: usize,
    pub confinement_tier: ConfinementTier,
    pub oracle_results: Vec<OracleEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_summary: Option<MutationSummary>,
    pub radar_findings: Vec<RadarFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_receipt: Option<AssuranceReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_toto_link: Option<InTotoLink>,
    pub rejection_reasons: Vec<String>,
    /// Structured findings ready to feed directly into `compile_quotient_fix_contract` on rejection.
    pub audit_findings: Vec<AuditFinding>,
}

/// Executes the 6-step TCB Airlock Verification Pipeline over an untrusted external Git Worktree:
///
/// 1. Extracts real-disk diff (`git diff <base_sha>` + untracked) ignoring `.orca/state/` and `.orca/stage-lease.json`.
/// 2. Enforces Axiom 2 (`held_out_prefixes` immutability) and Separation Logic (`touched ⊆ W_i`).
/// 3. Checks continuous policy drift lockfile (if `.orca/policy.lock` exists).
/// 4. Materializes clean `<base_sha>` tree (untampered `held_out_prefixes`!) into an isolated TCB CoW Slot
///    (`SlotManager`), applies ONLY the verified patch, and runs CST Structural Radar + Cargo DAG Boundary checks.
/// 5. Executes all public + held-out `StageContract` oracles (and optional Tier B+ diff-scoped mutation tests)
///    inside `Seatbelt`/`bwrap` (`allow_network = false`) with external `CARGO_TARGET_DIR`.
/// 6. Mints TCB-only [`AssuranceReceipt`] + [`InTotoLink`] ONLY when 100% of checks pass.
pub async fn verify_external_worktree(req: &AirlockVerifyRequest) -> OrcaResult<AirlockVerifyReport> {
    let stage = req
        .contract
        .stages
        .iter()
        .find(|s| s.stage_id == req.stage_id)
        .ok_or_else(|| {
            OrcaError::NotFound(format!(
                "stage '{}' not found in ContractIR '{}'",
                req.stage_id, req.contract.contract_id
            ))
        })?;
    let contract_hash = req.contract.contract_hash();

    // Step 1: Extract real-disk diff from external StablyAI Orca worktree.
    let diff = extract_external_worktree_diff(&req.worktree_root, &req.base_sha)?;

    // Combine policy + stage held_out_prefixes (Single-Layer Git-Native, zero external vault).
    let mut held_out_set: BTreeSet<String> = req.policy.topology.held_out_prefixes.iter().cloned().collect();
    held_out_set.extend(stage.frame.held_out_oracle_prefixes.iter().cloned());
    let held_out_prefixes: Vec<String> = held_out_set.into_iter().collect();

    // Step 2A: Axiom 2 — Held-Out Immutability check (fail immediately before any execution!).
    if let Err(err) = assert_held_out_immutable(&diff.touched_files, &held_out_prefixes) {
        let finding = AuditFinding {
            finding_id: format!("airlock-ho-{}", stage.stage_id),
            severity: FindingSeverity::P0,
            stage_id: stage.stage_id.clone(),
            rel_path: held_out_prefixes
                .first()
                .cloned()
                .unwrap_or_else(|| "held_out_tests".to_string()),
            symbol_hint: None,
            obligation_id: None,
            description: err.to_string(),
        };
        return Ok(rejected_report(
            req,
            &diff.base_sha,
            &diff.head_sha,
            diff.touched_files,
            AdmissionVerdict::RejectedHeldOutFailed,
            false,
            vec![err.to_string()],
            vec![finding],
        ));
    }

    // Step 2B: Separation Logic Frame Containment (`touched ⊆ W_i`).
    if let Err(err) = verify_footprint_containment(&diff.touched_files, &stage.frame.write_footprint) {
        let finding = AuditFinding {
            finding_id: format!("airlock-frame-{}", stage.stage_id),
            severity: FindingSeverity::P0,
            stage_id: stage.stage_id.clone(),
            rel_path: diff
                .touched_files
                .first()
                .cloned()
                .unwrap_or_else(|| ".".to_string()),
            symbol_hint: None,
            obligation_id: None,
            description: err.to_string(),
        };
        return Ok(rejected_report(
            req,
            &diff.base_sha,
            &diff.head_sha,
            diff.touched_files,
            AdmissionVerdict::RejectedFrameViolation,
            true,
            vec![err.to_string()],
            vec![finding],
        ));
    }

    // Step 3: Continuous Policy Drift check when `.orca/policy.lock` is present.
    let mut rejection_reasons = Vec::new();
    let mut audit_findings = Vec::new();
    let mut policy_drift_blocking = 0usize;
    let lock_path = req.main_repo.join(DEFAULT_REPO_POLICY_LOCK);
    if lock_path.is_file() {
        let policy_path = req.main_repo.join(DEFAULT_REPO_POLICY_TOML);
        let drift = check_policy_drift(&req.main_repo, &policy_path, &lock_path)?;
        if !drift.fresh {
            policy_drift_blocking = drift.findings.len();
            for (idx, df) in drift.findings.iter().enumerate() {
                let msg = format!("policy drift [{}] on '{}': {}", df.kind, df.target, df.detail);
                rejection_reasons.push(msg.clone());
                audit_findings.push(AuditFinding {
                    finding_id: format!("airlock-drift-{idx}"),
                    severity: FindingSeverity::P0,
                    stage_id: stage.stage_id.clone(),
                    rel_path: df.target.clone(),
                    symbol_hint: None,
                    obligation_id: None,
                    description: msg,
                });
            }
        }
    }

    // Step 4: Materialize clean `<base_sha>` tree into TCB CoW Slot and apply ONLY verified patch.
    let state_dir = req
        .state_dir
        .clone()
        .unwrap_or_else(|| req.main_repo.join(DEFAULT_STATE_DIR));
    let slot_manager = SlotManager::new(&state_dir)?;
    let safe_stage: String = stage
        .stage_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    let slot_id = format!("airlock-{safe_stage}-{}", now_epoch_ms());
    let slot = materialize_base_sha_into_slot(&req.main_repo, &diff.base_sha, &slot_manager, &slot_id)?;

    let verify_result = run_slot_verification(
        req,
        stage,
        &contract_hash,
        &diff,
        &held_out_prefixes,
        &slot,
        policy_drift_blocking,
        rejection_reasons,
        audit_findings,
    )
    .await;

    // Always clean up ephemeral airlock slot directory while keeping warm external CARGO_TARGET_DIR.
    let _ = slot_manager.remove_slot(&slot_id, false);
    verify_result
}

#[allow(clippy::too_many_arguments)]
async fn run_slot_verification(
    req: &AirlockVerifyRequest,
    stage: &StageContract,
    contract_hash: &str,
    diff: &orca_substrate::ExternalWorktreeDiff,
    held_out_prefixes: &[String],
    slot: &orca_substrate::SlotHandle,
    policy_drift_blocking: usize,
    mut rejection_reasons: Vec<String>,
    mut audit_findings: Vec<AuditFinding>,
) -> OrcaResult<AirlockVerifyReport> {
    apply_external_diff_to_slot(slot, diff)?;

    // Step 4B: CST Structural Radar on touched Rust files + Cargo DAG Boundary check.
    let mut radar_findings =
        scan_workspace_paths(&slot.slot_root, &diff.touched_files, &req.policy.radar)?;
    let mut cargo_dag_violations = 0usize;
    if !req.policy.radar.cargo_boundaries.is_empty()
        && slot.slot_root.join("Cargo.toml").is_file()
        && let Ok(dag) = WorkspaceDag::load_from_cargo_metadata(&slot.slot_root)
    {
        let dag_findings = scan_cargo_dag_boundaries(&dag, &req.policy);
        cargo_dag_violations = dag_findings.len();
        radar_findings.extend(dag_findings);
    }

    let radar_blocking_count = radar_findings
        .iter()
        .filter(|f| matches!(f.severity, FindingSeverity::P0 | FindingSeverity::P1))
        .count();
    for (idx, rf) in radar_findings.iter().enumerate() {
        if matches!(rf.severity, FindingSeverity::P0 | FindingSeverity::P1) {
            let msg = format!(
                "radar {:?} [{:?}] at {}:{}: {}",
                rf.severity, rf.class, rf.rel_path, rf.line, rf.message
            );
            rejection_reasons.push(msg.clone());
            audit_findings.push(AuditFinding {
                finding_id: format!("airlock-radar-{idx}"),
                severity: rf.severity,
                stage_id: stage.stage_id.clone(),
                rel_path: rf.rel_path.clone(),
                symbol_hint: None,
                obligation_id: None,
                description: msg,
            });
        }
    }

    // Step 5: Execute all StageContract oracles (public + held-out from clean base_sha!) in OS Sandbox.
    let runner = DetachedActivityRunner::new(req.sandbox_mode, true);
    let mut oracle_results = Vec::with_capacity(stage.oracles.len());
    let mut confinement_tier = ConfinementTier::TransactionalAirlock;
    for oracle in &stage.oracles {
        let (ev, tier) = runner
            .run_oracle(
                slot,
                oracle,
                &stage.frame.write_footprint,
                held_out_prefixes,
            )
            .await?;
        confinement_tier = tier;
        if !ev.passed {
            let msg = format!(
                "oracle '{}' (held_out={}) failed with exit_code={}",
                ev.oracle_id, ev.is_held_out, ev.exit_code
            );
            rejection_reasons.push(msg.clone());
            audit_findings.push(AuditFinding {
                finding_id: format!("airlock-oracle-{}", ev.oracle_id),
                severity: FindingSeverity::P0,
                stage_id: stage.stage_id.clone(),
                rel_path: diff
                    .touched_files
                    .first()
                    .cloned()
                    .unwrap_or_else(|| ".".to_string()),
                symbol_hint: None,
                obligation_id: Some(ev.oracle_id.clone()),
                description: msg,
            });
        }
        oracle_results.push(ev);
    }

    // Step 5B: Execute stage-scoped declarative `policy.verification_gates` (e.g. `./scripts/repo-gate.sh`) inside TCB CoW Slot.
    let mut gate_failures = 0usize;
    for gate in &req.policy.verification_gates {
        if gate.scope != VerificationGateScope::Stage {
            continue;
        }
        let synthetic_oracle = OracleSpec {
            oracle_id: format!("gate:{}", gate.id),
            command: gate.command.clone(),
            timeout_secs: gate.timeout_secs,
            is_held_out: true,
        };
        let (ev, tier) = runner
            .run_oracle(
                slot,
                &synthetic_oracle,
                &stage.frame.write_footprint,
                held_out_prefixes,
            )
            .await?;
        confinement_tier = tier;
        if !ev.passed {
            gate_failures += 1;
            let msg = format!(
                "policy verification gate '{}' failed with exit_code={}",
                gate.id, ev.exit_code
            );
            rejection_reasons.push(msg.clone());
            audit_findings.push(AuditFinding {
                finding_id: format!("airlock-gate-{}", gate.id),
                severity: FindingSeverity::P0,
                stage_id: stage.stage_id.clone(),
                rel_path: gate
                    .provenance
                    .clone()
                    .unwrap_or_else(|| ".".to_string()),
                symbol_hint: None,
                obligation_id: Some(ev.oracle_id.clone()),
                description: msg,
            });
        }
        oracle_results.push(ev);
    }

    // Optional Tier B+ Diff-Scoped Mutation Testing inside the TCB CoW Slot (never dirties worker worktree!).
    let mut mutation_summary: Option<MutationSummary> = None;
    if req.run_mutation {
        let test_cmd = stage
            .oracles
            .iter()
            .find(|o| !o.is_held_out && !o.command.is_empty())
            .map(|o| o.command.clone());
        if let Some(cmd) = test_cmd {
            let mut combined = MutationSummary {
                mutants_tested: 0,
                killed: 0,
                survived: 0,
                equivalent: 0,
                timeout: 0,
                score_bps: 10_000,
                surviving_descriptions: Vec::new(),
            };
            let max_mut = req.max_mutants_per_file.max(1);
            for rel in &diff.touched_files {
                if !rel.ends_with(".rs") || !slot.slot_root.join(rel).is_file() {
                    continue;
                }
                let src = std::fs::read_to_string(slot.slot_root.join(rel))?;
                let line_count = u32::try_from(src.lines().count()).unwrap_or(u32::MAX);
                let all_lines: Vec<u32> = (1..=line_count).collect();
                let summary = run_diff_scoped_mutation_test(
                    slot,
                    rel,
                    &all_lines,
                    &cmd,
                    max_mut,
                    req.sandbox_mode,
                    true,
                )
                .await?;
                combined.mutants_tested += summary.mutants_tested;
                combined.killed += summary.killed;
                combined.survived += summary.survived;
                combined.equivalent += summary.equivalent;
                combined.timeout += summary.timeout;
                combined
                    .surviving_descriptions
                    .extend(summary.surviving_descriptions);
            }
            if let Some(score) = ((combined.killed + combined.timeout) * 10_000)
                .checked_div(combined.mutants_tested)
            {
                combined.score_bps = score;
            }
            if combined.survived > 0 {
                let msg = format!(
                    "Tier B+ mutation testing: {} mutant(s) survived: {:?}",
                    combined.survived, combined.surviving_descriptions
                );
                rejection_reasons.push(msg.clone());
                audit_findings.push(AuditFinding {
                    finding_id: format!("airlock-mutation-{}", stage.stage_id),
                    severity: FindingSeverity::P1,
                    stage_id: stage.stage_id.clone(),
                    rel_path: diff
                        .touched_files
                        .first()
                        .cloned()
                        .unwrap_or_else(|| ".".to_string()),
                    symbol_hint: None,
                    obligation_id: None,
                    description: msg,
                });
            }
            mutation_summary = Some(combined);
        }
    }

    // Step 6: Mint TCB-only AssuranceReceipt + InTotoLink and compute authoritative verdict.
    let receipt_id = format!("tcb-airlock-{}-{}", stage.stage_id, now_epoch_ms());
    let candidate_receipt = mint_assurance_receipt(
        receipt_id,
        req.run_id.clone(),
        stage.stage_id.clone(),
        stage,
        contract_hash.to_string(),
        slot,
        confinement_tier,
        oracle_results.clone(),
    )?;

    let total_blocking = u32::try_from(policy_drift_blocking + radar_blocking_count + gate_failures)
        .unwrap_or(u32::MAX);
    let link = mint_in_toto_link(
        format!("tcb-airlock:{}", stage.stage_id),
        req.run_id.clone(),
        stage.stage_id.clone(),
        stage,
        contract_hash.to_string(),
        candidate_receipt.base_tree_hash.clone(),
        candidate_receipt.candidate_tree_hash.clone(),
        true,
        &oracle_results,
        mutation_summary.clone(),
        total_blocking,
        None,
    );

    let final_verdict = if candidate_receipt.verdict != AdmissionVerdict::Admitted {
        candidate_receipt.verdict
    } else if link.verdict != AdmissionVerdict::Admitted {
        link.verdict
    } else if gate_failures > 0 {
        AdmissionVerdict::RejectedHeldOutFailed
    } else if total_blocking > 0 {
        AdmissionVerdict::RejectedOracleFailed
    } else {
        AdmissionVerdict::Admitted
    };

    let (assurance_receipt, in_toto_link) = if final_verdict == AdmissionVerdict::Admitted {
        (Some(candidate_receipt), Some(link))
    } else {
        (None, None)
    };

    Ok(AirlockVerifyReport {
        run_id: req.run_id.clone(),
        stage_id: stage.stage_id.clone(),
        base_sha: diff.base_sha.clone(),
        head_sha: diff.head_sha.clone(),
        verdict: final_verdict,
        held_out_immutable: true,
        touched_files: diff.touched_files.clone(),
        policy_drift_blocking,
        radar_blocking_count,
        cargo_dag_violations,
        confinement_tier,
        oracle_results,
        mutation_summary,
        radar_findings,
        assurance_receipt,
        in_toto_link,
        rejection_reasons,
        audit_findings,
    })
}

#[allow(clippy::too_many_arguments)]
fn rejected_report(
    req: &AirlockVerifyRequest,
    base_sha: &str,
    head_sha: &str,
    touched_files: Vec<String>,
    verdict: AdmissionVerdict,
    held_out_immutable: bool,
    rejection_reasons: Vec<String>,
    audit_findings: Vec<AuditFinding>,
) -> AirlockVerifyReport {
    AirlockVerifyReport {
        run_id: req.run_id.clone(),
        stage_id: req.stage_id.clone(),
        base_sha: base_sha.to_string(),
        head_sha: head_sha.to_string(),
        verdict,
        held_out_immutable,
        touched_files,
        policy_drift_blocking: 0,
        radar_blocking_count: 0,
        cargo_dag_violations: 0,
        confinement_tier: ConfinementTier::TransactionalAirlock,
        oracle_results: Vec::new(),
        mutation_summary: None,
        radar_findings: Vec::new(),
        assurance_receipt: None,
        in_toto_link: None,
        rejection_reasons,
        audit_findings,
    }
}
