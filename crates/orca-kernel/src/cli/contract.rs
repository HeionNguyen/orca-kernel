use std::fs;
use std::path::{Path, PathBuf};

use orca_contract::{
    compile_contract_from_dag, compile_pod_dispatch_spec, compile_quotient_fix_contract,
    compile_wave_dispatch_bundle, project_push_capsule, validate_contract_ir,
};
use orca_engine::{KernelEngine, plan_contract_schedule};
use orca_intel::{StackedFactStore, WorkspaceDag};
use orca_types::{
    AuditFinding, ContractIR, DEFAULT_LEDGER_PATH, DEFAULT_RUN_ID, ExecutionMode, OrcaError,
    OrcaResult, WorkspacePolicy,
};

use crate::cli::telemetry::CliTelemetry;
use crate::cli::{sanitize_filename, write_file_creating_parents, write_json_pretty};

pub struct DispatchSpecArgs {
    pub repo: PathBuf,
    pub db: PathBuf,
    pub contract: PathBuf,
    pub stage: Option<String>,
    pub wave: Option<u32>,
    pub domain: String,
    pub out_dir: Option<PathBuf>,
}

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
        write_json_pretty(out_path, &contract)?;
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

pub struct ProjectCapsuleArgs {
    pub repo: PathBuf,
    pub db: PathBuf,
    pub contract: PathBuf,
    pub stage: String,
    pub max_lines: Option<usize>,
    pub out: Option<PathBuf>,
}

pub fn handle_project_capsule(
    args: ProjectCapsuleArgs,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let (pol, _pol_src) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;
    let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(&args.contract)?)?;
    let dag = WorkspaceDag::load_from_cargo_metadata(&args.repo)?;
    let resolved_db = if args.db == Path::new(orca_types::DEFAULT_FACTS_DB_PATH) {
        orca_types::resolve_main_repo_root(&args.repo).join(&args.db)
    } else {
        args.db.clone()
    };
    let store = StackedFactStore::open_base(&args.repo, &resolved_db)?;
    let capsule = project_push_capsule(
        &parsed,
        &args.stage,
        &store,
        Some(&dag),
        &[],
        &pol.budgets,
        args.max_lines,
    )?;
    telemetry.record_capsule(
        &args.stage,
        capsule.total_lines,
        capsule.max_lines_budget,
        capsule.estimated_tokens as u64,
        capsule.token_budget,
        capsule.elided_semantic_units,
    );
    if let Some(out_path) = &args.out {
        write_file_creating_parents(out_path, &capsule.markdown)?;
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
        write_json_pretty(out_path, &fix)?;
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

pub fn handle_dispatch_spec(
    args: DispatchSpecArgs,
    ledger: Option<PathBuf>,
    run_id: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    if args.stage.is_none() && args.wave.is_none() {
        return Err(OrcaError::Validation(
            "dispatch-spec requires either `--stage <stage_id>` or `--wave <wave_index>`"
                .to_string(),
        ));
    }
    let main_repo = orca_types::resolve_main_repo_root(&args.repo);
    let ledger_path = ledger.unwrap_or_else(|| main_repo.join(DEFAULT_LEDGER_PATH));
    let resolved_db = if args.db == Path::new(orca_types::DEFAULT_FACTS_DB_PATH) {
        main_repo.join(&args.db)
    } else {
        args.db.clone()
    };
    let eff_run_id = run_id.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
    let (policy, _) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;

    let contract: ContractIR = serde_json::from_str(&fs::read_to_string(&args.contract)?)?;
    let dag = WorkspaceDag::load_from_cargo_metadata(&args.repo)?;
    let store = StackedFactStore::open_base(&args.repo, &resolved_db)?;
    let engine = KernelEngine::open(&ledger_path)?;
    let snap = engine.get_scheduler_domain_state(&args.domain, &policy.budgets)?;
    let plan = plan_contract_schedule(&contract, &snap, &policy.budgets, None);

    let out = if let Some(wave_idx) = args.wave {
        let wave_entry = plan
            .waves
            .iter()
            .find(|w| w.wave_index == wave_idx)
            .ok_or_else(|| {
                OrcaError::NotFound(format!(
                    "wave {wave_idx} not found in contract '{}'",
                    contract.contract_id
                ))
            })?;
        let bundle = compile_wave_dispatch_bundle(
            &eff_run_id,
            &contract,
            wave_entry,
            &store,
            Some(&dag),
            &policy,
            &snap,
        )?;
        if let Some(dir) = &args.out_dir {
            fs::create_dir_all(dir)?;
            let mut written = Vec::with_capacity(bundle.pods.len());
            for pod in &bundle.pods {
                let safe = sanitize_filename(&pod.stage_id);
                let md_path = dir.join(format!("{safe}.dispatch.md"));
                let json_path = dir.join(format!("{safe}.dispatch.json"));
                fs::write(&md_path, &pod.pod_prompt_markdown)?;
                write_json_pretty(&json_path, pod)?;
                written.push(serde_json::json!({
                    "stage_id": pod.stage_id,
                    "owner_role": pod.owner_role,
                    "slot_id": pod.slot_id,
                    "execution_mode": pod.execution_mode,
                    "adaptive_timeout_secs": pod.adaptive_timeout_secs,
                    "token_id": pod.attenuated_cap_token.token_id,
                    "markdown_path": md_path.display().to_string(),
                    "json_path": json_path.display().to_string(),
                }));
            }
            let bundle_path = dir.join(format!("wave-{wave_idx}.bundle.json"));
            write_json_pretty(&bundle_path, &bundle)?;
            serde_json::json!({
                "out_dir": dir.display().to_string(),
                "bundle_path": bundle_path.display().to_string(),
                "wave_index": bundle.wave_index,
                "execution_mode": bundle.execution_mode,
                "recommended_parallelism": bundle.recommended_parallelism,
                "adaptive_rto_ms": bundle.adaptive_rto_ms,
                "pod_count": bundle.pods.len(),
                "pods": written,
            })
        } else {
            serde_json::to_value(&bundle)?
        }
    } else {
        let sid = args
            .stage
            .as_deref()
            .ok_or_else(|| OrcaError::Validation("missing --stage".to_string()))?;
        let st = contract
            .stages
            .iter()
            .find(|s| s.stage_id == sid)
            .ok_or_else(|| {
                OrcaError::NotFound(format!(
                    "stage '{sid}' not found in contract '{}'",
                    contract.contract_id
                ))
            })?;
        let mode = plan
            .waves
            .iter()
            .find(|w| w.wave_index == st.wave_index)
            .map(|w| w.execution_mode)
            .unwrap_or(ExecutionMode::Inline);
        let spec = compile_pod_dispatch_spec(
            &eff_run_id,
            &contract,
            st,
            &store,
            Some(&dag),
            &policy,
            &snap,
            mode,
        )?;
        if let Some(dir) = &args.out_dir {
            fs::create_dir_all(dir)?;
            let safe = sanitize_filename(&spec.stage_id);
            let md_path = dir.join(format!("{safe}.dispatch.md"));
            let json_path = dir.join(format!("{safe}.dispatch.json"));
            fs::write(&md_path, &spec.pod_prompt_markdown)?;
            write_json_pretty(&json_path, &spec)?;
            serde_json::json!({
                "out_dir": dir.display().to_string(),
                "stage_id": spec.stage_id,
                "owner_role": spec.owner_role,
                "execution_mode": spec.execution_mode,
                "adaptive_timeout_secs": spec.adaptive_timeout_secs,
                "slot_id": spec.slot_id,
                "token_id": spec.attenuated_cap_token.token_id,
                "markdown_path": md_path.display().to_string(),
                "json_path": json_path.display().to_string(),
            })
        } else {
            serde_json::to_value(&spec)?
        }
    };

    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
