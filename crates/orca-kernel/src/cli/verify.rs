use std::fs;
use std::path::{Path, PathBuf};

use orca_intel::WorkspaceDag;
use orca_substrate::{SandboxMode, SlotManager, TreeSnapshot};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, ContractIR, DEFAULT_LEDGER_PATH, DEFAULT_RUN_ID,
    DEFAULT_STATE_DIR, InTotoLink, OrcaError, OrcaResult, ShardVerdict, ShipVerdict,
    WorkspacePolicy,
};
use orca_verify::{
    FormalTargetSpec, FormalToolKind, FormalVerificationStatus, parse_git_diff_u3,
    partition_directed_audit_shards, reduce_audit_verdicts, run_selective_tier_c,
    scan_cargo_dag_boundaries, scan_workspace_paths, verify_assurance_receipt,
    verify_in_toto_chain,
};

use crate::cli::require_run_id;
use crate::cli_ops::{CliTelemetry, audit_plan_cli, mint_receipt_cli, write_audit_shard_dir};

fn parse_formal_tool(s: &str) -> OrcaResult<FormalToolKind> {
    match s {
        "miri" => Ok(FormalToolKind::Miri),
        "loom" => Ok(FormalToolKind::Loom),
        "kani" => Ok(FormalToolKind::Kani),
        "verus" => Ok(FormalToolKind::Verus),
        other => Err(OrcaError::Validation(format!(
            "unsupported tier-c tool '{other}': expected miri|loom|kani|verus"
        ))),
    }
}

pub fn handle_radar(
    repo: &Path,
    paths: &[String],
    check_cargo_dag: bool,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let (pol, _pol_src) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let mut hits = scan_workspace_paths(repo, paths, &pol.radar)?;
    if check_cargo_dag
        && !pol.radar.cargo_boundaries.is_empty()
        && repo.join("Cargo.toml").is_file()
    {
        let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
        hits.extend(scan_cargo_dag_boundaries(&dag, &pol));
    }
    println!("{}", serde_json::to_string_pretty(&hits)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_tier_c(
    repo: &Path,
    crate_name: &str,
    crate_root_rel: String,
    tool: &str,
    harness: String,
    p0_kernel: bool,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let tool_kind = parse_formal_tool(tool)?;
    let (pol, _pol_src) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let state_dir = repo.join(DEFAULT_STATE_DIR).join("tier-c");
    let slot_mgr = SlotManager::new(&state_dir)?;
    let slot = slot_mgr.provision_slot("tier-c-eval", repo)?;
    let spec = FormalTargetSpec {
        crate_name: crate_name.to_string(),
        crate_root_rel,
        p0_kernel,
        tool: tool_kind,
        harness_or_test: harness,
        timeout_secs: 180,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;
    let report = rt.block_on(run_selective_tier_c(
        &slot,
        &spec,
        SandboxMode::TransactionalAirlock,
        true,
        &pol.radar,
    ))?;
    let status_str = match report.status {
        FormalVerificationStatus::Verified => "verified",
        FormalVerificationStatus::Failed => "failed",
        FormalVerificationStatus::DowngradedUnavailable => "downgraded_unavailable",
        FormalVerificationStatus::SkippedNonP0 => "skipped_non_p0",
    };
    telemetry.record_tier_c(
        crate_name,
        tool,
        status_str,
        report.status != FormalVerificationStatus::Failed,
    );
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.status == FormalVerificationStatus::Failed {
        return Err(OrcaError::Verification(
            "Tier C formal verification failed".to_string(),
        ));
    }
    Ok(())
}

pub fn handle_audit_shard(
    repo: &Path,
    base: &str,
    head: &str,
    max_lines: Option<usize>,
    out_dir: Option<&Path>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let (pol, _pol_src) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let files = parse_git_diff_u3(repo, base, head, &pol.topology)?;
    let rels: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    let mut radar = scan_workspace_paths(repo, &rels, &pol.radar)?;
    if !pol.radar.cargo_boundaries.is_empty()
        && repo.join("Cargo.toml").is_file()
        && let Ok(dag) = WorkspaceDag::load_from_cargo_metadata(repo)
    {
        radar.extend(scan_cargo_dag_boundaries(&dag, &pol));
    }
    let shards =
        partition_directed_audit_shards(&files, None, None, &radar, None, &pol, max_lines);
    if let Some(dir) = out_dir {
        let summary = write_audit_shard_dir(dir, &shards)?;
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&shards)?);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_audit_reduce(
    repo: &Path,
    explicit_policy: Option<&Path>,
    run_id_opt: Option<String>,
    round: u32,
    verdicts: &Path,
    receipts: Option<&Path>,
    base_sha: Option<String>,
    final_sha: Option<String>,
    out: Option<&Path>,
    findings_out: Option<&Path>,
) -> OrcaResult<()> {
    let run_id = require_run_id(run_id_opt)?;
    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let shard_verdicts: Vec<ShardVerdict> = serde_json::from_str(&fs::read_to_string(verdicts)?)?;
    let (links, eff_base, eff_final) = match receipts {
        Some(p) => {
            let parsed_links: Vec<InTotoLink> = serde_json::from_str(&fs::read_to_string(p)?)?;
            (parsed_links, base_sha, final_sha)
        }
        None => (Vec::new(), None, None),
    };
    let report = reduce_audit_verdicts(
        &run_id,
        round,
        &shard_verdicts,
        &[],
        &links,
        eff_base.as_deref(),
        eff_final.as_deref(),
        &pol.topology,
    );
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, serde_json::to_vec_pretty(&report)?)?;
    }
    if let Some(f_path) = findings_out {
        if let Some(parent) = f_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            f_path,
            serde_json::to_vec_pretty(&report.deduplicated_findings)?,
        )?;
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.verdict != ShipVerdict::Approved {
        return Err(OrcaError::Verification(format!(
            "audit gate ship rejected: {:?} (P0={}, P1={})",
            report.verdict, report.p0_count, report.p1_count
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_audit_plan(
    ledger: Option<PathBuf>,
    explicit_policy: Option<&Path>,
    repo: &Path,
    db: Option<&Path>,
    rfc_contract: Option<&Path>,
    base: Option<&str>,
    head: &str,
    domain: &str,
    out_dir: Option<&Path>,
) -> OrcaResult<()> {
    let ledger_path = ledger.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let out = audit_plan_cli(
        &ledger_path,
        repo,
        db,
        rfc_contract,
        base,
        head,
        domain,
        &pol,
        out_dir,
    )?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_mint_receipt(
    run_id_opt: Option<String>,
    contract: &Path,
    stage: &str,
    step: &str,
    task_id: Option<String>,
    materials_sha: &str,
    products_sha: &str,
    oracle_passed: bool,
    radar_blocking: u32,
    downgrade_label: Option<String>,
    out: &Path,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let run_id = run_id_opt.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
    let tid = task_id.unwrap_or_else(|| stage.to_string());
    let summary = mint_receipt_cli(
        contract,
        stage,
        step,
        &run_id,
        &tid,
        materials_sha,
        products_sha,
        oracle_passed,
        radar_blocking,
        downgrade_label,
        out,
        telemetry,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

pub fn handle_verify_chain(receipts: &Path, base_sha: &str, final_sha: &str) -> OrcaResult<()> {
    let links: Vec<InTotoLink> = serde_json::from_str(&fs::read_to_string(receipts)?)?;
    verify_in_toto_chain(&links, base_sha, final_sha)?;
    let out = serde_json::json!({
        "chain_valid": true,
        "links_verified": links.len(),
        "base_sha": base_sha,
        "final_sha": final_sha,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn handle_verify_receipt(receipt: &Path, contract: &Path, workspace: &Path) -> OrcaResult<()> {
    let receipt_parsed: AssuranceReceipt = serde_json::from_str(&fs::read_to_string(receipt)?)?;
    let contract_parsed: ContractIR = serde_json::from_str(&fs::read_to_string(contract)?)?;
    let stage = contract_parsed
        .stages
        .iter()
        .find(|s| s.stage_id == receipt_parsed.stage_id)
        .ok_or_else(|| {
            OrcaError::NotFound(format!(
                "stage '{}' not found in contract",
                receipt_parsed.stage_id
            ))
        })?;
    let live_hash = TreeSnapshot::capture(workspace)?.tree_hash();
    let verdict = verify_assurance_receipt(
        &receipt_parsed,
        stage,
        &contract_parsed.contract_hash(),
        &live_hash,
    );
    let out = serde_json::json!({
        "receipt_id": receipt_parsed.receipt_id,
        "stage_id": receipt_parsed.stage_id,
        "verdict": verdict,
        "live_tree_hash": live_hash,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    if verdict != AdmissionVerdict::Admitted {
        return Err(OrcaError::Verification(format!(
            "receipt admission rejected: {verdict:?}"
        )));
    }
    Ok(())
}
