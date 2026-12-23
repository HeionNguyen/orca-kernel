use std::fs;
use std::path::{Path, PathBuf};

use orca_contract::{
    compile_contract_from_dag, compile_quotient_fix_contract, project_push_capsule,
    validate_contract_ir,
};
use orca_intel::{StackedFactStore, WorkspaceDag};
use orca_types::{
    AuditFinding, ContractIR, DEFAULT_LEDGER_PATH, DEFAULT_RUN_ID, OrcaResult, WorkspacePolicy,
};

use crate::cli_ops::{CliTelemetry, dispatch_spec_cli};

pub fn handle_compile_contract(
    repo: &Path,
    slice_id: &str,
    base_sha: &str,
    targets: &[String],
    goal: &str,
    out: Option<&Path>,
) -> OrcaResult<()> {
    let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
    let contract = compile_contract_from_dag(slice_id, base_sha, &dag, targets, goal)?;
    let report = validate_contract_ir(&contract, Some(&dag))?;
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, serde_json::to_vec_pretty(&contract)?)?;
        let stage_summaries: Vec<_> = contract
            .stages
            .iter()
            .map(|s| {
                serde_json::json!({
                    "stage_id": s.stage_id,
                    "wave_index": s.wave_index,
                    "crate_name": s.crate_name,
                })
            })
            .collect();
        let summary = serde_json::json!({
            "out_path": out_path.display().to_string(),
            "contract_id": contract.contract_id,
            "contract_hash": contract.contract_hash(),
            "stage_count": contract.stages.len(),
            "stages": stage_summaries,
            "validation": report,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&contract)?);
    }
    Ok(())
}

pub fn handle_validate_contract(contract: &Path, repo: Option<&Path>) -> OrcaResult<()> {
    let raw = fs::read_to_string(contract)?;
    let parsed: ContractIR = serde_json::from_str(&raw)?;
    let dag = match repo {
        Some(r) => Some(WorkspaceDag::load_from_cargo_metadata(r)?),
        None => None,
    };
    let report = validate_contract_ir(&parsed, dag.as_ref())?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_project_capsule(
    repo: &Path,
    db: &Path,
    contract: &Path,
    stage: &str,
    max_lines: Option<usize>,
    out: Option<&Path>,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let (pol, _pol_src) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(contract)?)?;
    let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
    let store = StackedFactStore::open_base(repo, db)?;
    let capsule = project_push_capsule(
        &parsed,
        stage,
        &store,
        Some(&dag),
        &[],
        &pol.budgets,
        max_lines,
    )?;
    telemetry.record_capsule(
        stage,
        capsule.total_lines,
        capsule.max_lines_budget,
        capsule.estimated_tokens as u64,
        capsule.token_budget,
        capsule.elided_semantic_units,
    );
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, &capsule.markdown)?;
        let summary = serde_json::json!({
            "out_path": out_path.display().to_string(),
            "stage_id": capsule.stage_id,
            "total_lines": capsule.total_lines,
            "envelope_lines": capsule.envelope_lines,
            "upstream_interface_lines": capsule.upstream_interface_lines,
            "target_skeleton_slice_lines": capsule.target_skeleton_slice_lines,
            "oracle_pull_lines": capsule.oracle_pull_lines,
            "estimated_tokens": capsule.estimated_tokens,
            "token_budget": capsule.token_budget,
            "elided_semantic_units": capsule.elided_semantic_units,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&capsule)?);
    }
    Ok(())
}

pub fn handle_quotient_fix(
    contract: &Path,
    findings: &Path,
    round: u32,
    out: Option<&Path>,
) -> OrcaResult<()> {
    let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(contract)?)?;
    let finding_list: Vec<AuditFinding> = serde_json::from_str(&fs::read_to_string(findings)?)?;
    let fix = compile_quotient_fix_contract(&parsed, &finding_list, round)?;
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, serde_json::to_vec_pretty(&fix)?)?;
        let summary = serde_json::json!({
            "out_path": out_path.display().to_string(),
            "round": round,
            "contract_hash": fix.contract_hash(),
            "fix_stage_count": fix.stages.len(),
            "dropped_passed_stages": parsed.stages.len().saturating_sub(fix.stages.len()),
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&fix)?);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_dispatch_spec(
    ledger: Option<PathBuf>,
    run_id: Option<String>,
    explicit_policy: Option<&Path>,
    repo: &Path,
    db: &Path,
    contract: &Path,
    stage: Option<&str>,
    wave: Option<u32>,
    domain: &str,
    out_dir: Option<&Path>,
) -> OrcaResult<()> {
    let ledger_path = ledger.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let eff_run_id = run_id.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let out = dispatch_spec_cli(
        &ledger_path,
        &eff_run_id,
        repo,
        db,
        contract,
        stage,
        wave,
        domain,
        &pol,
        out_dir,
    )?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
