use std::fs;
use std::path::{Path, PathBuf};

use orca_contract::compile_quotient_fix_contract;
use orca_engine::KernelEngine;
use orca_substrate::SandboxMode;
use orca_types::{
    AdmissionVerdict, ContractIR, DEFAULT_RUN_ID, DEFAULT_STATE_DIR, OrcaError, OrcaResult,
    WorkspacePolicy, now_epoch_ms,
};
use orca_verify::{AirlockVerifyRequest, verify_external_worktree};

use crate::cli::{run_async_current_thread, sanitize_filename, write_json_pretty};

pub struct VerifyWorktreeArgs {
    pub repo: PathBuf,
    pub worktree: PathBuf,
    pub stage: String,
    pub contract: PathBuf,
    pub base_sha: String,
    pub run_mutation: bool,
    pub max_mutants: usize,
    pub strict_kernel: bool,
    pub task_id: Option<String>,
    pub receipt_out: Option<PathBuf>,
    pub link_out: Option<PathBuf>,
    pub quotient_out: Option<PathBuf>,
    pub quotient_round: u32,
}

/// Runs the unbypassable 6-step TCB Airlock (`orca-kernel verify-worktree`) over an external worktree.
pub fn handle_verify_worktree(
    args: VerifyWorktreeArgs,
    ledger: Option<PathBuf>,
    run_id: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let run_id = run_id.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
    let contract: ContractIR = serde_json::from_str(&fs::read_to_string(&args.contract)?)?;
    let (policy, _) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;
    let sandbox_mode = if args.strict_kernel {
        SandboxMode::StrictKernel
    } else {
        SandboxMode::TransactionalAirlock
    };

    let req = AirlockVerifyRequest {
        main_repo: args.repo.clone(),
        worktree_root: args.worktree,
        run_id: run_id.clone(),
        stage_id: args.stage.clone(),
        base_sha: args.base_sha,
        contract: contract.clone(),
        policy,
        sandbox_mode,
        run_mutation: args.run_mutation,
        max_mutants_per_file: args.max_mutants,
        state_dir: None,
    };

    let report = run_async_current_thread(verify_external_worktree(&req))?;

    // Persist TCB-minted AssuranceReceipt & InTotoLink ONLY when admitted.
    if report.verdict == AdmissionVerdict::Admitted {
        if let Some(receipt) = &report.assurance_receipt {
            let out_path = args.receipt_out.unwrap_or_else(|| {
                args.repo
                    .join(DEFAULT_STATE_DIR)
                    .join("receipts")
                    .join(format!("{}.receipt.json", sanitize_filename(&args.stage)))
            });
            write_json_pretty(&out_path, receipt)?;
        }
        if let Some(link) = &report.in_toto_link
            && let Some(link_out) = &args.link_out
        {
            write_json_pretty(link_out, link)?;
        }
    } else if let Some(quotient_out) = &args.quotient_out
        && !report.audit_findings.is_empty()
    {
        let quotient =
            compile_quotient_fix_contract(&contract, &report.audit_findings, args.quotient_round)?;
        write_json_pretty(quotient_out, &quotient)?;
    }

    // Optional atomic EXACTLY-ONCE barrier settlement when `--ledger` + `--task-id` are supplied.
    if let Some(ledger_path) = ledger {
        let engine = KernelEngine::open(&ledger_path)?;
        let passed = report.verdict == AdmissionVerdict::Admitted;
        if let Some(task_id) = &args.task_id {
            let receipt_digest = report
                .assurance_receipt
                .as_ref()
                .map(|r| r.receipt_digest.as_str());
            let err_summary = if passed {
                None
            } else {
                Some(report.rejection_reasons.join("; "))
            };
            let idem_key = format!("tcb-airlock:{}:{}:{}", run_id, args.stage, report.head_sha);
            let _ = engine.record_task_settlement(
                task_id,
                &idem_key,
                passed,
                receipt_digest,
                err_summary.as_deref(),
            )?;
        } else {
            let contract_hash = contract.contract_hash();
            engine.ensure_run(&run_id, &contract_hash)?;
            let kind = if passed {
                "airlock_admitted"
            } else {
                "airlock_rejected"
            };
            let payload = serde_json::json!({
                "stage_id": report.stage_id,
                "verdict": report.verdict,
                "held_out_immutable": report.held_out_immutable,
                "touched_files": report.touched_files,
                "radar_blocking_count": report.radar_blocking_count,
                "policy_drift_blocking": report.policy_drift_blocking,
                "receipt_digest": report.assurance_receipt.as_ref().map(|r| &r.receipt_digest),
            });
            engine.append_custom_event(
                &run_id,
                kind,
                Some(&format!(
                    "{kind}:{}:{}:{}",
                    run_id,
                    report.stage_id,
                    now_epoch_ms()
                )),
                &payload.to_string(),
            )?;
        }
    }

    println!("{}", serde_json::to_string_pretty(&report)?);

    if report.verdict != AdmissionVerdict::Admitted {
        return Err(OrcaError::Verification(format!(
            "TCB Airlock rejected stage '{}' with verdict {:?}: {}",
            report.stage_id,
            report.verdict,
            report.rejection_reasons.join("; ")
        )));
    }
    Ok(())
}
