use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use orca_engine::KernelEngine;
use orca_intel::{StackedFactStore, WorkspaceDag};
use orca_substrate::{SandboxMode, SlotManager, TreeSnapshot};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, AuditShard, AuditShardKind, ContractIR,
    DEFAULT_LEDGER_PATH, DEFAULT_RUN_ID, DEFAULT_STATE_DIR, InTotoLink, OracleEvidence, OrcaError,
    OrcaResult, RiskTier, ShardVerdict, ShipVerdict, WorkspacePolicy, sha256_str,
};
use orca_verify::{
    FormalTargetSpec, FormalToolKind, FormalVerificationStatus, build_audit_execution_plan,
    check_rfc_seams, mint_in_toto_link, parse_git_diff_u3, partition_directed_audit_shards,
    reduce_audit_verdicts, run_selective_tier_c, scan_cargo_dag_boundaries, scan_workspace_paths,
    verify_assurance_receipt, verify_in_toto_chain,
};

use crate::cli::telemetry::CliTelemetry;
use crate::cli::{require_run_id, run_async_current_thread, sanitize_filename, write_json_pretty};

pub struct TierCArgs {
    pub repo: PathBuf,
    pub crate_name: String,
    pub crate_root_rel: String,
    pub tool: String,
    pub harness: String,
    pub p0_kernel: bool,
}

pub struct AuditReduceArgs {
    pub repo: PathBuf,
    pub round: u32,
    pub verdicts: PathBuf,
    pub receipts: Option<PathBuf>,
    pub base_sha: Option<String>,
    pub final_sha: Option<String>,
    pub out: Option<PathBuf>,
    pub findings_out: Option<PathBuf>,
}

pub struct AuditPlanArgs {
    pub repo: PathBuf,
    pub db: Option<PathBuf>,
    pub rfc_contract: Option<PathBuf>,
    pub base: Option<String>,
    pub head: String,
    pub domain: String,
    pub out_dir: Option<PathBuf>,
}

pub struct MintReceiptArgs {
    pub contract: PathBuf,
    pub stage: String,
    pub step: String,
    pub task_id: Option<String>,
    pub materials_sha: String,
    pub products_sha: String,
    pub oracle_passed: bool,
    pub radar_blocking: u32,
    pub downgrade_label: Option<String>,
    pub out: PathBuf,
}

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

/// Shared diff + radar + Cargo boundary scan used by both `audit-shard` and `audit-plan`.
fn scan_diff_and_radar(
    repo: &Path,
    base: &str,
    head: &str,
    pol: &WorkspacePolicy,
) -> OrcaResult<(Vec<orca_types::AuditFileDiff>, Vec<orca_types::RadarFinding>)> {
    let files = parse_git_diff_u3(repo, base, head, &pol.topology)?;
    let rels: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    let mut radar = scan_workspace_paths(repo, &rels, &pol.radar)?;
    if !pol.radar.cargo_boundaries.is_empty()
        && repo.join("Cargo.toml").is_file()
        && let Ok(dag) = WorkspaceDag::load_from_cargo_metadata(repo)
    {
        radar.extend(scan_cargo_dag_boundaries(&dag, pol));
    }
    Ok((files, radar))
}

fn write_audit_shard_dir(out_dir: &Path, shards: &[AuditShard]) -> OrcaResult<serde_json::Value> {
    fs::create_dir_all(out_dir)?;

    let mut peak_diff_lines = 0usize;
    let mut peak_rendered_lines = 0usize;
    let mut peak_estimated_tokens = 0usize;
    let mut high_risk_shards = 0usize;
    let mut duplicate_3b_count = 0usize;
    let mut global_seam_count = 0usize;
    let mut owner_role_breakdown: BTreeMap<String, usize> = BTreeMap::new();
    let mut entries = Vec::with_capacity(shards.len());

    for shard in shards {
        let safe_name = sanitize_filename(&shard.shard_id);
        let md_path = out_dir.join(format!("{safe_name}.md"));
        fs::write(&md_path, &shard.markdown)?;

        peak_diff_lines = peak_diff_lines.max(shard.effective_diff_lines);
        peak_rendered_lines = peak_rendered_lines.max(shard.total_lines);
        peak_estimated_tokens = peak_estimated_tokens.max(shard.estimated_tokens);
        if shard.kind == AuditShardKind::Domain && shard.risk_tier == RiskTier::High {
            high_risk_shards += 1;
        }
        if shard.markdown.contains("## 3B") {
            duplicate_3b_count += 1;
        }
        if shard.kind == AuditShardKind::GlobalSeam {
            global_seam_count += 1;
        }
        *owner_role_breakdown
            .entry(shard.owner_role.clone())
            .or_default() += 1;

        entries.push(serde_json::json!({
            "shard_id": shard.shard_id,
            "kind": shard.kind,
            "tier_tag": shard.tier_tag,
            "owner_role": shard.owner_role,
            "crates": shard.crates,
            "file_count": shard.files.len(),
            "diff_lines": shard.effective_diff_lines,
            "rendered_lines": shard.total_lines,
            "estimated_tokens": shard.estimated_tokens,
            "token_budget": shard.token_budget,
            "risk_score": shard.risk_score,
            "risk_tier": shard.risk_tier,
            "elided_units": shard.elided_units,
            "markdown_path": md_path.display().to_string(),
        }));
    }

    let shards_json_path = out_dir.join("shards.json");
    write_json_pretty(&shards_json_path, shards)?;

    let summary = serde_json::json!({
        "out_dir": out_dir.display().to_string(),
        "shards_json_path": shards_json_path.display().to_string(),
        "total_shards": shards.len(),
        "domain_shards": shards.len().saturating_sub(global_seam_count),
        "global_seam_shards": global_seam_count,
        "high_risk_shards": high_risk_shards,
        "peak_diff_lines": peak_diff_lines,
        "peak_rendered_lines": peak_rendered_lines,
        "peak_estimated_tokens": peak_estimated_tokens,
        "duplicate_3b_count": duplicate_3b_count,
        "owner_role_breakdown": owner_role_breakdown,
        "shards": entries,
    });
    write_json_pretty(&out_dir.join("summary.json"), &summary)?;
    Ok(summary)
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

pub fn handle_tier_c(
    args: TierCArgs,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let tool_kind = parse_formal_tool(&args.tool)?;
    let (pol, _pol_src) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;
    let state_dir = args.repo.join(DEFAULT_STATE_DIR).join("tier-c");
    let slot_mgr = SlotManager::new(&state_dir)?;
    let slot = slot_mgr.provision_slot("tier-c-eval", &args.repo)?;
    let spec = FormalTargetSpec {
        crate_name: args.crate_name.clone(),
        crate_root_rel: args.crate_root_rel,
        p0_kernel: args.p0_kernel,
        tool: tool_kind,
        harness_or_test: args.harness,
        timeout_secs: 180,
    };
    let report = run_async_current_thread(run_selective_tier_c(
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
        &args.crate_name,
        &args.tool,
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
    let (files, radar) = scan_diff_and_radar(repo, base, head, &pol)?;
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

pub fn handle_audit_reduce(
    args: AuditReduceArgs,
    explicit_policy: Option<&Path>,
    run_id_opt: Option<String>,
) -> OrcaResult<()> {
    let run_id = require_run_id(run_id_opt)?;
    let (pol, _) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;
    let shard_verdicts: Vec<ShardVerdict> =
        serde_json::from_str(&fs::read_to_string(&args.verdicts)?)?;
    let (links, eff_base, eff_final) = match &args.receipts {
        Some(p) => {
            let parsed_links: Vec<InTotoLink> = serde_json::from_str(&fs::read_to_string(p)?)?;
            (parsed_links, args.base_sha, args.final_sha)
        }
        None => (Vec::new(), None, None),
    };
    let report = reduce_audit_verdicts(
        &run_id,
        args.round,
        &shard_verdicts,
        &[],
        &links,
        eff_base.as_deref(),
        eff_final.as_deref(),
        &pol.topology,
    );
    if let Some(out_path) = &args.out {
        write_json_pretty(out_path, &report)?;
    }
    if let Some(f_path) = &args.findings_out {
        write_json_pretty(f_path, &report.deduplicated_findings)?;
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

pub fn handle_audit_plan(
    args: AuditPlanArgs,
    ledger: Option<PathBuf>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger_path = ledger.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let (policy, _) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;

    if let Some(rfc_path) = &args.rfc_contract {
        let contract: ContractIR = serde_json::from_str(&fs::read_to_string(rfc_path)?)?;
        let dag = WorkspaceDag::load_from_cargo_metadata(&args.repo)?;
        let store = match args.db.as_deref() {
            Some(p) if p.is_file() => Some(StackedFactStore::open_base(&args.repo, p)?),
            _ => None,
        };
        let report = check_rfc_seams(&contract, &dag, &policy, store.as_ref());
        if let Some(dir) = &args.out_dir {
            fs::create_dir_all(dir)?;
            write_json_pretty(&dir.join("rfc-seam-report.json"), &report)?;
            fs::write(dir.join("rfc-seam-report.md"), &report.markdown)?;
        }
        let val = serde_json::to_value(&report)?;
        println!("{}", serde_json::to_string_pretty(&val)?);
        if !report.seam_ready {
            return Err(OrcaError::Verification(format!(
                "Shift-Left RFC seam check found {} blocking finding(s)",
                report.blocking_findings
            )));
        }
        return Ok(());
    }

    let base_ref = args.base.as_deref().ok_or_else(|| {
        OrcaError::Validation(
            "audit-plan requires either `--rfc-contract <contract.ir.json>` or `--base <sha>`"
                .to_string(),
        )
    })?;
    let (files, radar) = scan_diff_and_radar(&args.repo, base_ref, &args.head, &policy)?;
    let store = match args.db.as_deref() {
        Some(p) if p.is_file() => Some(StackedFactStore::open_base(&args.repo, p)?),
        _ => None,
    };
    let shards = partition_directed_audit_shards(
        &files,
        None,
        None,
        &radar,
        store.as_ref(),
        &policy,
        None,
    );
    let engine = KernelEngine::open(&ledger_path)?;
    let snap = engine.get_scheduler_domain_state(&args.domain, &policy.budgets)?;
    let plan = build_audit_execution_plan(base_ref, &args.head, &shards, &snap, &policy.budgets);

    let out = if let Some(dir) = &args.out_dir {
        let shard_summary = write_audit_shard_dir(dir, &shards)?;
        let plan_path = dir.join("audit-plan.json");
        write_json_pretty(&plan_path, &plan)?;
        serde_json::json!({
            "out_dir": dir.display().to_string(),
            "audit_plan_path": plan_path.display().to_string(),
            "plan": plan,
            "shard_summary": shard_summary,
        })
    } else {
        serde_json::to_value(&plan)?
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn handle_mint_receipt(
    args: MintReceiptArgs,
    run_id_opt: Option<String>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let run_id = run_id_opt.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
    let tid = args.task_id.unwrap_or_else(|| args.stage.clone());
    let contract: ContractIR = serde_json::from_str(&fs::read_to_string(&args.contract)?)?;
    let stage = contract
        .stages
        .iter()
        .find(|s| s.stage_id == args.stage)
        .ok_or_else(|| {
            OrcaError::NotFound(format!(
                "stage '{}' not found in {}",
                args.stage,
                args.contract.display()
            ))
        })?;

    let evidence: Vec<OracleEvidence> = stage
        .obligations
        .iter()
        .map(|obl| OracleEvidence {
            oracle_id: obl.oracle_id.clone(),
            is_held_out: false,
            command: stage
                .oracles
                .iter()
                .find(|o| o.oracle_id == obl.oracle_id)
                .map(|o| o.command.clone())
                .unwrap_or_else(|| vec!["orca-kernel".to_string(), "mint-receipt".to_string()]),
            exit_code: if args.oracle_passed { 0 } else { 1 },
            passed: args.oracle_passed,
            duration_ms: 0,
            stdout_sha256: sha256_str(&format!("{}:{}:stdout", args.stage, obl.oracle_id)),
            stderr_sha256: sha256_str(&format!("{}:{}:stderr", args.stage, obl.oracle_id)),
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        })
        .collect();

    let link = mint_in_toto_link(
        args.step.clone(),
        run_id.clone(),
        tid,
        stage,
        contract.contract_hash(),
        args.materials_sha.clone(),
        args.products_sha.clone(),
        true,
        &evidence,
        None,
        args.radar_blocking,
        args.downgrade_label,
    );

    let mut links: Vec<InTotoLink> = if args.out.is_file() {
        let existing = fs::read_to_string(&args.out)?;
        if existing.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&existing)?
        }
    } else {
        Vec::new()
    };
    let digest = link.link_digest.clone();
    let verdict = link.verdict;
    links.push(link);
    write_json_pretty(&args.out, &links)?;

    if let Some(ledger_path) = &telemetry.ledger
        && let Ok(engine) = KernelEngine::open(ledger_path)
    {
        let payload = serde_json::json!({
            "step": args.step,
            "stage_id": args.stage,
            "materials_sha": args.materials_sha,
            "products_sha": args.products_sha,
            "link_digest": digest,
        });
        let _ = engine.append_custom_event(
            &run_id,
            "in_toto_link_minted",
            None,
            &payload.to_string(),
        );
    }

    let summary = serde_json::json!({
        "out_path": args.out.display().to_string(),
        "step": args.step,
        "stage_id": args.stage,
        "verdict": verdict,
        "link_digest": digest,
        "total_links_in_chain": links.len(),
    });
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
