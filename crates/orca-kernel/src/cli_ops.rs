use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use orca_contract::{compile_pod_dispatch_spec, compile_wave_dispatch_bundle};
use orca_engine::{KernelEngine, plan_contract_schedule};
use orca_intel::{StackedFactStore, WorkspaceDag};
use orca_kernel::botpacks::BotPackManifest;
use orca_kernel::mcp::{OcapMcpHandler, OcapSocketServer};
use orca_kernel::otel::{OtelTraceWriter, compute_calibration_profile};
use orca_substrate::{
    HermeticBuildEnv, SandboxMode, SandboxPolicy, SlotHandle, SlotManager, TreeSnapshot,
    commit_wave_transactional, extract_scoped_patch, run_sandboxed_command,
};
use orca_types::{
    AssuranceReceipt, AuditFinding, AuditShard, AuditShardKind, BarrierPolicy, BudgetPolicy,
    CapToken, ContractIR, DEFAULT_HELD_OUT_PREFIX, DEFAULT_REPO_POLICY_TOML, DEFAULT_RUN_ID,
    DeliveryEvidence, ExecutionMode, FeedbackSignal, GoalRunRecord, InTotoLink, OracleEvidence,
    OrcaError, OrcaResult, PolicyReconcileReport, ProvisionMethod, RiskTier, RoleKind,
    RustWorkspaceFacts, ShardVerdict, ToolName, WorkspacePolicy, now_epoch_ms, sha256_str,
};
use orca_verify::{
    build_audit_execution_plan, check_rfc_seams, mint_in_toto_link, parse_git_diff_u3,
    partition_directed_audit_shards, scan_cargo_dag_boundaries, scan_workspace_paths,
};
use schemars::schema_for;
use serde::Deserialize;

/// Optional stateful CLI telemetry context populated from global `--ledger` / `--run-id` / `--trace`.
#[derive(Debug, Clone)]
pub struct CliTelemetry {
    pub ledger: Option<PathBuf>,
    pub run_id: String,
    pub trace: Option<PathBuf>,
}

impl CliTelemetry {
    pub fn new(ledger: Option<PathBuf>, run_id: Option<String>, trace: Option<PathBuf>) -> Self {
        Self {
            ledger,
            run_id: run_id.unwrap_or_else(|| DEFAULT_RUN_ID.to_string()),
            trace,
        }
    }

    pub fn record_cli_call(
        &self,
        subcommand: &str,
        started_ms: i64,
        status_ok: bool,
        error_message: Option<&str>,
    ) {
        let duration_ms = now_epoch_ms().saturating_sub(started_ms).max(0);
        if let Some(ledger_path) = &self.ledger
            && let Ok(engine) = KernelEngine::open(ledger_path)
        {
            let payload = serde_json::json!({
                "subcommand": subcommand,
                "status_ok": status_ok,
                "duration_ms": duration_ms,
                "error": error_message,
            });
            let _ = engine.append_custom_event(
                &self.run_id,
                "cli_command",
                None,
                &payload.to_string(),
            );
        }
        if let Some(trace_path) = &self.trace
            && let Ok(writer) = OtelTraceWriter::new(trace_path)
        {
            let _ = writer.record_tool_span(
                &self.run_id,
                subcommand,
                "cli",
                subcommand,
                started_ms,
                status_ok,
                None,
                error_message.map(str::to_string),
            );
        }
    }

    pub fn record_capsule(
        &self,
        stage_id: &str,
        total_lines: usize,
        max_lines_budget: usize,
        estimated_tokens: u64,
        token_budget: usize,
        elided_semantic_units: usize,
    ) {
        if let Some(ledger_path) = &self.ledger
            && let Ok(engine) = KernelEngine::open(ledger_path)
        {
            let payload = serde_json::json!({
                "stage_id": stage_id,
                "total_lines": total_lines,
                "max_lines_budget": max_lines_budget,
                "estimated_tokens": estimated_tokens,
                "token_budget": token_budget,
                "elided_semantic_units": elided_semantic_units,
            });
            let _ = engine.append_custom_event(
                &self.run_id,
                "capsule_projected",
                None,
                &payload.to_string(),
            );
        }
        if let Some(trace_path) = &self.trace
            && let Ok(writer) = OtelTraceWriter::new(trace_path)
        {
            let _ = writer.record_capsule_span(
                &self.run_id,
                stage_id,
                stage_id,
                total_lines,
                max_lines_budget,
                estimated_tokens,
                token_budget,
                elided_semantic_units,
            );
        }
    }

    pub fn record_tier_c(&self, crate_name: &str, tool: &str, status: &str, ok: bool) {
        if let Some(ledger_path) = &self.ledger
            && let Ok(engine) = KernelEngine::open(ledger_path)
        {
            let payload = serde_json::json!({
                "crate_name": crate_name,
                "tool": tool,
                "status": status,
                "ok": ok,
            });
            let _ = engine.append_custom_event(
                &self.run_id,
                "tier_c_checked",
                None,
                &payload.to_string(),
            );
        }
        if let Some(trace_path) = &self.trace
            && let Ok(writer) = OtelTraceWriter::new(trace_path)
        {
            let _ = writer.record_tier_c_span(&self.run_id, crate_name, tool, status, ok);
        }
    }
}

/// Emits Draft 2020-12 JSON Schema (plus an optional copy-ready example) for canonical `orca-kernel` DTOs.
pub fn emit_schema(kind: &str, include_example: bool) -> OrcaResult<serde_json::Value> {
    let (schema_val, example_val) = match kind {
        "contract" => {
            let ex = ContractIR::new(
                "slice-example".to_string(),
                1,
                "0000000000000000000000000000000000000000".to_string(),
                vec![orca_types::StageContract {
                    stage_id: "stage-proto".to_string(),
                    wave_index: 0,
                    crate_name: "my-proto".to_string(),
                    objective: "Implement shared protocol DTOs".to_string(),
                    frame: orca_types::FrameSpec::new(
                        vec!["Cargo.toml".to_string(), "crates/my-proto".to_string()],
                        vec!["crates/my-proto".to_string()],
                        vec!["held_out_tests".to_string()],
                        vec!["held_out_tests".to_string()],
                    )?,
                    assume_guarantee: orca_types::AssumeGuarantee {
                        assumes: vec!["workspace compiles on repo_base_commit".to_string()],
                        guarantees: vec!["public DTOs validated via try_from".to_string()],
                    },
                    obligations: vec![orca_types::ObligationIR {
                        obligation_id: "obl-proto-test".to_string(),
                        description: "cargo test -p my-proto passes".to_string(),
                        oracle_id: "orc-proto-test".to_string(),
                        required: true,
                    }],
                    oracles: vec![orca_types::OracleSpec {
                        oracle_id: "orc-proto-test".to_string(),
                        command: vec![
                            "cargo".to_string(),
                            "test".to_string(),
                            "-p".to_string(),
                            "my-proto".to_string(),
                        ],
                        timeout_secs: 120,
                        is_held_out: false,
                    }],
                    tier: orca_types::AssuranceTier::Tier2Standard,
                }],
            )?;
            (
                serde_json::to_value(schema_for!(ContractIR))?,
                serde_json::to_value(ex)?,
            )
        }
        "verdicts" => {
            let ex = vec![ShardVerdict {
                shard_id: "audit-s1-backend".to_string(),
                owner_role: "backend".to_string(),
                findings: Vec::new(),
            }];
            (
                serde_json::to_value(schema_for!(Vec<ShardVerdict>))?,
                serde_json::to_value(ex)?,
            )
        }
        "findings" => {
            let ex = vec![AuditFinding {
                finding_id: "AUD-R1-001".to_string(),
                severity: orca_types::FindingSeverity::P0,
                stage_id: "stage-backend".to_string(),
                rel_path: "crates/my-crate/src/lib.rs".to_string(),
                symbol_hint: Some("MyStruct::process".to_string()),
                obligation_id: Some("obl-backend-test".to_string()),
                description: "Describe root cause and concrete surgical remediation".to_string(),
            }];
            (
                serde_json::to_value(schema_for!(Vec<AuditFinding>))?,
                serde_json::to_value(ex)?,
            )
        }
        "receipts" => (
            serde_json::to_value(schema_for!(Vec<InTotoLink>))?,
            serde_json::json!({
                "note": "Prefer `orca-kernel mint-receipt` to generate cryptographically linked InTotoLink chains"
            }),
        ),
        "assurance-receipt" => (
            serde_json::to_value(schema_for!(AssuranceReceipt))?,
            serde_json::json!({}),
        ),
        "role" => (
            serde_json::to_value(schema_for!(BotPackManifest))?,
            serde_json::json!({}),
        ),
        "policy" => (
            serde_json::to_value(schema_for!(WorkspacePolicy))?,
            serde_json::to_value(WorkspacePolicy::rust_multi_tier_starter("example-workspace"))?,
        ),
        "delivery-evidence" => (
            serde_json::to_value(schema_for!(DeliveryEvidence))?,
            serde_json::json!({
                "run_id": "run-001",
                "title": "feat: verified milestone delivery",
                "contract_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "receipts_chain_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                "audit_verdict": "approved",
                "p0_count": 0,
                "p1_count": 0
            }),
        ),
        "facts" => (
            serde_json::to_value(schema_for!(RustWorkspaceFacts))?,
            serde_json::json!({}),
        ),
        "reconcile" => (
            serde_json::to_value(schema_for!(PolicyReconcileReport))?,
            serde_json::json!({}),
        ),
        "goal" => (
            serde_json::to_value(schema_for!(GoalRunRecord))?,
            serde_json::json!({}),
        ),
        other => {
            return Err(OrcaError::Validation(format!(
                "unknown schema kind '{other}': expected contract|verdicts|findings|receipts|assurance-receipt|role|policy|delivery-evidence|facts|reconcile|goal"
            )));
        }
    };

    if include_example {
        Ok(serde_json::json!({
            "kind": kind,
            "schema": schema_val,
            "example": example_val,
        }))
    } else {
        Ok(schema_val)
    }
}

/// Generates a declarative Policy-as-Data TOML manifest (`.orca/policy.toml`) for a repository.
pub fn init_policy_cli(
    repo: &Path,
    preset: &str,
    project_name: Option<&str>,
    out: Option<&Path>,
) -> OrcaResult<serde_json::Value> {
    let resolved_name = project_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            repo.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|s| !s.is_empty() && s != "." && s != "..")
        })
        .unwrap_or_else(|| "workspace".to_string());

    let policy = match preset {
        "neutral" => {
            let mut pol = WorkspacePolicy::neutral_default();
            pol.project_name = resolved_name;
            pol
        }
        "rust-multi-tier" => WorkspacePolicy::rust_multi_tier_starter(resolved_name),
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported policy preset '{other}': expected neutral|rust-multi-tier"
            )));
        }
    };

    let target_path = out
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join(DEFAULT_REPO_POLICY_TOML));
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target_path, policy.to_toml_string()?)?;

    Ok(serde_json::json!({
        "out_path": target_path.display().to_string(),
        "preset": preset,
        "project_name": policy.project_name,
        "format": "toml",
        "topology_rules": policy.topology.rules.len(),
        "entrypoint_limits": policy.radar.entrypoint_limits.len(),
        "forbidden_imports": policy.radar.forbidden_imports.len(),
        "required_roles": policy.pack_axioms.required_roles,
    }))
}

/// Writes per-shard Markdown files, `shards.json`, and `summary.json` into `out_dir`.
pub fn write_audit_shard_dir(out_dir: &Path, shards: &[AuditShard]) -> OrcaResult<serde_json::Value> {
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
        let safe_name: String = shard
            .shard_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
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
    fs::write(&shards_json_path, serde_json::to_vec_pretty(shards)?)?;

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
    fs::write(out_dir.join("summary.json"), serde_json::to_vec_pretty(&summary)?)?;
    Ok(summary)
}

/// Mints a cryptographically linked `InTotoLink` (`materials -> products`) and appends to `out`.
#[allow(clippy::too_many_arguments)]
pub fn mint_receipt_cli(
    contract_path: &Path,
    stage_id: &str,
    step_name: &str,
    run_id: &str,
    task_id: &str,
    materials_sha: &str,
    products_sha: &str,
    oracle_passed: bool,
    radar_blocking: u32,
    downgrade_label: Option<String>,
    out_path: &Path,
    telemetry: &CliTelemetry,
) -> OrcaResult<serde_json::Value> {
    let contract: ContractIR = serde_json::from_str(&fs::read_to_string(contract_path)?)?;
    let stage = contract
        .stages
        .iter()
        .find(|s| s.stage_id == stage_id)
        .ok_or_else(|| {
            OrcaError::NotFound(format!(
                "stage '{stage_id}' not found in {}",
                contract_path.display()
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
            exit_code: if oracle_passed { 0 } else { 1 },
            passed: oracle_passed,
            duration_ms: 0,
            stdout_sha256: sha256_str(&format!("{stage_id}:{}:stdout", obl.oracle_id)),
            stderr_sha256: sha256_str(&format!("{stage_id}:{}:stderr", obl.oracle_id)),
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
        })
        .collect();

    let link = mint_in_toto_link(
        step_name.to_string(),
        run_id.to_string(),
        task_id.to_string(),
        stage,
        contract.contract_hash(),
        materials_sha.to_string(),
        products_sha.to_string(),
        true,
        &evidence,
        None,
        radar_blocking,
        downgrade_label,
    );

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut links: Vec<InTotoLink> = if out_path.is_file() {
        let existing = fs::read_to_string(out_path)?;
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
    fs::write(out_path, serde_json::to_vec_pretty(&links)?)?;

    if let Some(ledger_path) = &telemetry.ledger
        && let Ok(engine) = KernelEngine::open(ledger_path)
    {
        let payload = serde_json::json!({
            "step": step_name,
            "stage_id": stage_id,
            "materials_sha": materials_sha,
            "products_sha": products_sha,
            "link_digest": digest,
        });
        let _ = engine.append_custom_event(
            run_id,
            "in_toto_link_minted",
            None,
            &payload.to_string(),
        );
    }

    Ok(serde_json::json!({
        "out_path": out_path.display().to_string(),
        "step": step_name,
        "stage_id": stage_id,
        "verdict": verdict,
        "link_digest": digest,
        "total_links_in_chain": links.len(),
    }))
}

/// Records an explicit durable lifecycle event or raw-fallback span into `kernel.sqlite` / `otel.jsonl`.
#[allow(clippy::too_many_arguments)]
pub fn record_event_cli(
    telemetry: &CliTelemetry,
    kind: &str,
    task_id: Option<&str>,
    wave: u32,
    role: &str,
    tool: Option<&str>,
    receipt_id: Option<&str>,
    message: Option<&str>,
    payload_json: Option<&str>,
) -> OrcaResult<serde_json::Value> {
    match kind {
        "task_passed" | "task_failed" => {
            let ledger_path = telemetry.ledger.as_ref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind task_passed|task_failed requires --ledger <kernel.sqlite>"
                        .to_string(),
                )
            })?;
            let tid = task_id.ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind task_passed|task_failed requires --task-id <id>"
                        .to_string(),
                )
            })?;
            let passed = kind == "task_passed";
            let engine = KernelEngine::open(ledger_path)?;
            engine.record_cli_task_outcome(
                &telemetry.run_id,
                tid,
                wave,
                passed,
                receipt_id,
                message,
            )?;
            Ok(serde_json::json!({
                "recorded": kind,
                "run_id": telemetry.run_id,
                "task_id": tid,
                "wave": wave,
                "passed": passed,
            }))
        }
        "raw_fallback" => {
            let trace_path = telemetry.trace.as_ref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind raw_fallback requires --trace <otel.jsonl>".to_string(),
                )
            })?;
            let raw_tool = tool.unwrap_or("read_file");
            let tid = task_id.unwrap_or("cli");
            let writer = OtelTraceWriter::new(trace_path)?;
            writer.record_raw_fallback_span(&telemetry.run_id, tid, role, raw_tool)?;
            Ok(serde_json::json!({
                "recorded": "raw_fallback",
                "run_id": telemetry.run_id,
                "task_id": tid,
                "role": role,
                "tool": raw_tool,
            }))
        }
        "custom" => {
            let ledger_path = telemetry.ledger.as_ref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind custom requires --ledger <kernel.sqlite>".to_string(),
                )
            })?;
            let engine = KernelEngine::open(ledger_path)?;
            let event_name = tool.unwrap_or("custom_event");
            let payload = payload_json
                .map(str::to_string)
                .unwrap_or_else(|| serde_json::json!({ "message": message }).to_string());
            engine.append_custom_event(&telemetry.run_id, event_name, None, &payload)?;
            Ok(serde_json::json!({
                "recorded": event_name,
                "run_id": telemetry.run_id,
            }))
        }
        other => Err(OrcaError::Validation(format!(
            "unsupported record-event kind '{other}': expected task_passed|task_failed|raw_fallback|custom"
        ))),
    }
}

#[derive(Debug, Deserialize)]
struct SlotCommitSpec {
    slot_id: String,
    stage_id: String,
    write_footprint: Vec<String>,
}

/// Runs `orca-kernel slot provision`.
pub fn slot_provision(state_dir: &Path, slot_id: &str, repo: &Path) -> OrcaResult<serde_json::Value> {
    let mgr = SlotManager::new(state_dir)?;
    let slot = mgr.provision_slot(slot_id, repo)?;
    Ok(serde_json::json!({
        "slot_id": slot.slot_id,
        "slot_root": slot.slot_root.display().to_string(),
        "target_dir": slot.target_dir.display().to_string(),
        "tmp_dir": slot.tmp_dir.display().to_string(),
        "provision_method": slot.provision_method,
        "provision_ms": slot.provision_ms,
        "base_tree_hash": slot.base_snapshot.tree_hash(),
    }))
}

/// Runs `orca-kernel slot exec` under macOS Seatbelt / Linux `bwrap` / Transactional Airlock.
#[allow(clippy::too_many_arguments)]
pub fn slot_exec(
    state_dir: &Path,
    slot_id: &str,
    write_footprint: &[String],
    denied_read: &[String],
    strict_kernel: bool,
    allow_network: bool,
    timeout_secs: u64,
    command: &[String],
) -> OrcaResult<serde_json::Value> {
    if command.is_empty() {
        return Err(OrcaError::Validation(
            "slot exec requires a command after '--' (e.g. `orca-kernel slot exec ... -- cargo test`)"
                .to_string(),
        ));
    }
    let mgr = SlotManager::new(state_dir)?;
    let slot = mgr.load_slot(slot_id)?;
    let env = HermeticBuildEnv::for_slot(&slot, !allow_network);
    let policy = SandboxPolicy {
        slot_root: slot.slot_root.clone(),
        tmp_dir: slot.tmp_dir.clone(),
        write_footprint: write_footprint.to_vec(),
        denied_read_prefixes: if denied_read.is_empty() {
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
        } else {
            denied_read.to_vec()
        },
        allow_network,
        timeout_secs: timeout_secs.max(1),
        mode: if strict_kernel {
            SandboxMode::StrictKernel
        } else {
            SandboxMode::TransactionalAirlock
        },
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;
    let output = rt.block_on(run_sandboxed_command(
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
    Ok(val)
}

/// Runs 3-phase atomic `commit_wave_transactional` across one or more disjoint CoW slots.
pub fn slot_commit(
    state_dir: &Path,
    repo: &Path,
    manifest_path: &Path,
) -> OrcaResult<serde_json::Value> {
    let specs: Vec<SlotCommitSpec> = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
    let mgr = SlotManager::new(state_dir)?;
    let mut patches = Vec::with_capacity(specs.len());
    for spec in &specs {
        let slot = mgr.load_slot(&spec.slot_id)?;
        patches.push(extract_scoped_patch(
            &spec.stage_id,
            &slot,
            &spec.write_footprint,
        )?);
    }
    let result = commit_wave_transactional(repo, &patches)?;
    Ok(serde_json::to_value(&result)?)
}

/// Lists active CoW slots in `state_dir`.
pub fn slot_list(state_dir: &Path) -> OrcaResult<serde_json::Value> {
    let mgr = SlotManager::new(state_dir)?;
    let slots = mgr.list_slots()?;
    Ok(serde_json::json!({
        "state_dir": state_dir.display().to_string(),
        "slots": slots,
        "count": slots.len(),
    }))
}

/// Removes a CoW slot workspace (preserving warm `CARGO_TARGET_DIR` unless `purge_target` is true).
pub fn slot_cleanup(
    state_dir: &Path,
    slot_id: &str,
    purge_target: bool,
) -> OrcaResult<serde_json::Value> {
    let mgr = SlotManager::new(state_dir)?;
    mgr.remove_slot(slot_id, purge_target)?;
    Ok(serde_json::json!({
        "removed_slot": slot_id,
        "purged_target_cache": purge_target,
    }))
}

/// Runs `orca-kernel serve-mcp` binding an authoritative per-task OCap Unix Domain Socket MCP server.
#[allow(clippy::too_many_arguments)]
pub fn run_serve_mcp(
    socket: &Path,
    repo: &Path,
    db: Option<&Path>,
    role_str: &str,
    stage_id: &str,
    write_footprint: &[String],
    denied_read: &[String],
    strict_kernel: bool,
    max_seconds: Option<u64>,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let role = parse_role_kind(role_str)?;
    let allowed_tools = ToolName::default_tools_for_role(role);
    let write_roots = if matches!(role, RoleKind::Auditor | RoleKind::Planner) {
        Vec::new()
    } else {
        write_footprint.to_vec()
    };
    let denied = if denied_read.is_empty() {
        vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
    } else {
        denied_read.to_vec()
    };
    let now = now_epoch_ms();
    let cap_token = CapToken::new(
        format!("cli-cap-{stage_id}-{now}"),
        telemetry.run_id.clone(),
        stage_id.to_string(),
        role,
        allowed_tools.clone(),
        vec![".".to_string()],
        write_roots,
        denied,
        pol.budgets.pod_max_tool_calls,
        pol.budgets.pod_max_bytes_written,
        300,
        now + 24 * 3600 * 1000,
        None,
    )?;

    let tmp_dir = std::env::temp_dir().join(format!("orca-mcp-{stage_id}-{now}"));
    let target_dir = tmp_dir.join("target");
    fs::create_dir_all(&tmp_dir)?;
    fs::create_dir_all(&target_dir)?;
    let slot = SlotHandle {
        slot_id: format!("mcp-{stage_id}"),
        slot_root: repo.to_path_buf(),
        target_dir,
        tmp_dir: tmp_dir.clone(),
        provision_method: ProvisionMethod::TreeCopyFallback,
        provision_ms: 0,
        base_snapshot: TreeSnapshot::capture(repo)?,
    };

    let engine = match &telemetry.ledger {
        Some(p) => Some(KernelEngine::open(p)?),
        None => None,
    };
    let trace_path = telemetry
        .trace
        .clone()
        .unwrap_or_else(|| tmp_dir.join("otel.jsonl"));
    let otel = OtelTraceWriter::new(trace_path)?;
    let sandbox_mode = if strict_kernel {
        SandboxMode::StrictKernel
    } else {
        SandboxMode::TransactionalAirlock
    };

    let mut handler = OcapMcpHandler::new(cap_token, slot, engine, otel, sandbox_mode, false)
        .with_radar_policy(pol.radar);
    if let Some(db_path) = db {
        let store = StackedFactStore::open_base(repo, db_path)?;
        handler = handler.with_fact_store(store);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;

    rt.block_on(async move {
        let server = OcapSocketServer::bind(socket, handler)?;
        let tools: Vec<&'static str> = allowed_tools.iter().map(|t| t.as_str()).collect();
        let banner = serde_json::json!({
            "status": "listening",
            "socket": server.socket_path().display().to_string(),
            "role": role,
            "stage_id": stage_id,
            "tools": tools,
        });
        println!("{}", serde_json::to_string(&banner)?);
        let _ = std::io::stdout().flush();

        if let Some(secs) = max_seconds {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
        server.shutdown();
        Ok::<(), OrcaError>(())
    })?;

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}

fn parse_role_kind(s: &str) -> OrcaResult<RoleKind> {
    match s {
        "coordinator" | "lead" => Ok(RoleKind::Coordinator),
        "planner" | "ops" => Ok(RoleKind::Planner),
        "worker" | "core" | "backend" | "frontend" => Ok(RoleKind::Worker),
        "verifier" => Ok(RoleKind::Verifier),
        "auditor" | "audit" => Ok(RoleKind::Auditor),
        other => Err(OrcaError::Validation(format!(
            "unsupported role '{other}': expected coordinator|planner|worker|verifier|auditor"
        ))),
    }
}

/// Runs `orca-kernel schedule status` returning durable AIMD concurrency + RFC 6298 Adaptive RTO state.
pub fn schedule_status_cli(
    ledger: &Path,
    domain: &str,
    budgets: &BudgetPolicy,
) -> OrcaResult<serde_json::Value> {
    let engine = KernelEngine::open(ledger)?;
    let snap = engine.get_scheduler_domain_state(domain, budgets)?;
    Ok(serde_json::to_value(&snap)?)
}

/// Runs `orca-kernel schedule feedback` updating AIMD `W(t)` and RFC 6298 `SRTT/RTTVAR/RTO` durably in SQLite WAL.
pub fn schedule_feedback_cli(
    ledger: &Path,
    run_id: &str,
    domain: &str,
    outcome: &str,
    observed_ms: Option<u64>,
    budgets: &BudgetPolicy,
) -> OrcaResult<serde_json::Value> {
    let signal = match outcome {
        "clean" | "clean_wave" | "ok" => FeedbackSignal::CleanWave,
        "quota_429" | "429" | "rate_limit" => FeedbackSignal::Quota429,
        "congestion" | "queue_congestion" => FeedbackSignal::QueueCongestion,
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported schedule feedback outcome '{other}': expected clean|quota_429|congestion"
            )));
        }
    };
    let engine = KernelEngine::open(ledger)?;
    engine.ensure_run(run_id, "scheduled")?;
    let snap = engine.record_scheduler_feedback(
        run_id,
        domain,
        signal,
        observed_ms,
        budgets,
        now_epoch_ms(),
    )?;
    Ok(serde_json::to_value(&snap)?)
}

/// Runs `orca-kernel schedule plan` generating an Amdahl Cost-Model wave schedule from `ContractIR` + live AIMD/RTO.
pub fn schedule_plan_cli(
    ledger: &Path,
    contract_path: &Path,
    domain: &str,
    budgets: &BudgetPolicy,
    out_path: Option<&Path>,
) -> OrcaResult<serde_json::Value> {
    let contract: ContractIR = serde_json::from_str(&fs::read_to_string(contract_path)?)?;
    let engine = KernelEngine::open(ledger)?;
    let snap = engine.get_scheduler_domain_state(domain, budgets)?;
    let plan = plan_contract_schedule(&contract, &snap, budgets, None);
    if let Some(p) = out_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_vec_pretty(&plan)?)?;
    }
    Ok(serde_json::to_value(&plan)?)
}

/// Runs `orca-kernel barrier create` opening an `EXACTLY-ONCE` SQLite countdown barrier and registering its tasks.
#[allow(clippy::too_many_arguments)]
pub fn barrier_create_cli(
    ledger: &Path,
    run_id: &str,
    barrier_id: &str,
    wave_index: u32,
    tasks: &[String],
    domain: &str,
    policy_str: &str,
    budgets: &BudgetPolicy,
) -> OrcaResult<serde_json::Value> {
    if tasks.is_empty() {
        return Err(OrcaError::Validation(
            "barrier create requires at least one task id via `--tasks`".to_string(),
        ));
    }
    let policy = match policy_str {
        "all_must_pass" | "all-must-pass" => BarrierPolicy::AllMustPass,
        "all_settled" | "all-settled" => BarrierPolicy::AllSettled,
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported barrier policy '{other}': expected all_must_pass|all_settled"
            )));
        }
    };
    let engine = KernelEngine::open(ledger)?;
    engine.ensure_run(run_id, "barrier")?;
    let _ = engine.get_scheduler_domain_state(domain, budgets)?;
    let expected = u32::try_from(tasks.len())
        .map_err(|_| OrcaError::Validation("too many tasks for barrier".to_string()))?;
    engine.open_wave_barrier(barrier_id, run_id, wave_index, expected, policy)?;
    for t in tasks {
        let tid = t.trim();
        if tid.is_empty() {
            return Err(OrcaError::Validation("empty task_id in --tasks".to_string()));
        }
        engine.enqueue_task(tid, run_id, barrier_id, domain, 10, 3)?;
    }
    let rec = engine.get_barrier(barrier_id)?;
    Ok(serde_json::json!({
        "barrier": rec,
        "registered_tasks": tasks,
    }))
}

/// Runs `orca-kernel barrier settle` settling a task with IETF Draft 08 idempotency and `EXACTLY-ONCE` barrier firing.
pub fn barrier_settle_cli(
    ledger: &Path,
    task_id: &str,
    idempotency_key: &str,
    passed: bool,
    receipt_hash: Option<&str>,
    error_msg: Option<&str>,
) -> OrcaResult<serde_json::Value> {
    let engine = KernelEngine::open(ledger)?;
    let outcome =
        engine.record_task_settlement(task_id, idempotency_key, passed, receipt_hash, error_msg)?;
    Ok(serde_json::to_value(&outcome)?)
}

/// Runs `orca-kernel barrier status` inspecting either a single `--barrier-id` or all barriers for `--run-id`.
pub fn barrier_status_cli(
    ledger: &Path,
    barrier_id: Option<&str>,
    run_id: Option<&str>,
) -> OrcaResult<serde_json::Value> {
    let engine = KernelEngine::open(ledger)?;
    if let Some(bid) = barrier_id {
        let rec = engine.get_barrier(bid)?;
        Ok(serde_json::to_value(&rec)?)
    } else if let Some(rid) = run_id {
        let list = engine.list_barriers_for_run(rid)?;
        Ok(serde_json::json!({
            "run_id": rid,
            "barriers": list,
            "count": list.len(),
        }))
    } else {
        Err(OrcaError::Validation(
            "barrier status requires either `--barrier-id <id>` or `--run-id <run>`".to_string(),
        ))
    }
}

/// Runs `orca-kernel dispatch-spec` compiling attenuated Plane-3 Ephemeral Pod specs (by `--stage` or `--wave`).
#[allow(clippy::too_many_arguments)]
pub fn dispatch_spec_cli(
    ledger: &Path,
    run_id: &str,
    repo: &Path,
    db: &Path,
    contract_path: &Path,
    stage: Option<&str>,
    wave: Option<u32>,
    domain: &str,
    policy: &WorkspacePolicy,
    out_dir: Option<&Path>,
) -> OrcaResult<serde_json::Value> {
    if stage.is_none() && wave.is_none() {
        return Err(OrcaError::Validation(
            "dispatch-spec requires either `--stage <stage_id>` or `--wave <wave_index>`".to_string(),
        ));
    }
    let contract: ContractIR = serde_json::from_str(&fs::read_to_string(contract_path)?)?;
    let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
    let store = StackedFactStore::open_base(repo, db)?;
    let engine = KernelEngine::open(ledger)?;
    let snap = engine.get_scheduler_domain_state(domain, &policy.budgets)?;
    let plan = plan_contract_schedule(&contract, &snap, &policy.budgets, None);

    if let Some(wave_idx) = wave {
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
            run_id,
            &contract,
            wave_entry,
            &store,
            Some(&dag),
            policy,
            &snap,
        )?;
        if let Some(dir) = out_dir {
            fs::create_dir_all(dir)?;
            let mut written = Vec::with_capacity(bundle.pods.len());
            for pod in &bundle.pods {
                let safe = sanitize_filename(&pod.stage_id);
                let md_path = dir.join(format!("{safe}.dispatch.md"));
                let json_path = dir.join(format!("{safe}.dispatch.json"));
                fs::write(&md_path, &pod.pod_prompt_markdown)?;
                fs::write(&json_path, serde_json::to_vec_pretty(pod)?)?;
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
            fs::write(&bundle_path, serde_json::to_vec_pretty(&bundle)?)?;
            return Ok(serde_json::json!({
                "out_dir": dir.display().to_string(),
                "bundle_path": bundle_path.display().to_string(),
                "wave_index": bundle.wave_index,
                "execution_mode": bundle.execution_mode,
                "recommended_parallelism": bundle.recommended_parallelism,
                "adaptive_rto_ms": bundle.adaptive_rto_ms,
                "pod_count": bundle.pods.len(),
                "pods": written,
            }));
        }
        return Ok(serde_json::to_value(&bundle)?);
    }

    let sid = stage.ok_or_else(|| OrcaError::Validation("missing --stage".to_string()))?;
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
    let spec = compile_pod_dispatch_spec(run_id, &contract, st, &store, Some(&dag), policy, &snap, mode)?;
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let safe = sanitize_filename(&spec.stage_id);
        let md_path = dir.join(format!("{safe}.dispatch.md"));
        let json_path = dir.join(format!("{safe}.dispatch.json"));
        fs::write(&md_path, &spec.pod_prompt_markdown)?;
        fs::write(&json_path, serde_json::to_vec_pretty(&spec)?)?;
        return Ok(serde_json::json!({
            "out_dir": dir.display().to_string(),
            "stage_id": spec.stage_id,
            "owner_role": spec.owner_role,
            "execution_mode": spec.execution_mode,
            "adaptive_timeout_secs": spec.adaptive_timeout_secs,
            "slot_id": spec.slot_id,
            "token_id": spec.attenuated_cap_token.token_id,
            "markdown_path": md_path.display().to_string(),
            "json_path": json_path.display().to_string(),
        }));
    }
    Ok(serde_json::to_value(&spec)?)
}

/// Runs `orca-kernel audit-plan` in either Shift-Left RFC Seam Check mode (`--rfc-contract`)
/// or Risk-Weighted Audit Batching mode (`--base <sha> --head <sha>`).
#[allow(clippy::too_many_arguments)]
pub fn audit_plan_cli(
    ledger: &Path,
    repo: &Path,
    db: Option<&Path>,
    rfc_contract: Option<&Path>,
    base: Option<&str>,
    head: &str,
    domain: &str,
    policy: &WorkspacePolicy,
    out_dir: Option<&Path>,
) -> OrcaResult<serde_json::Value> {
    if let Some(rfc_path) = rfc_contract {
        let contract: ContractIR = serde_json::from_str(&fs::read_to_string(rfc_path)?)?;
        let dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
        let store = match db {
            Some(p) if p.is_file() => Some(StackedFactStore::open_base(repo, p)?),
            _ => None,
        };
        let report = check_rfc_seams(&contract, &dag, policy, store.as_ref());
        if let Some(dir) = out_dir {
            fs::create_dir_all(dir)?;
            fs::write(dir.join("rfc-seam-report.json"), serde_json::to_vec_pretty(&report)?)?;
            fs::write(dir.join("rfc-seam-report.md"), &report.markdown)?;
        }
        let val = serde_json::to_value(&report)?;
        if !report.seam_ready {
            println!("{}", serde_json::to_string_pretty(&val)?);
            return Err(OrcaError::Verification(format!(
                "Shift-Left RFC seam check found {} blocking finding(s)",
                report.blocking_findings
            )));
        }
        return Ok(val);
    }

    let base_ref = base.ok_or_else(|| {
        OrcaError::Validation(
            "audit-plan requires either `--rfc-contract <contract.ir.json>` or `--base <sha>`"
                .to_string(),
        )
    })?;
    let files = parse_git_diff_u3(repo, base_ref, head, &policy.topology)?;
    let rels: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    let mut radar = scan_workspace_paths(repo, &rels, &policy.radar)?;
    if !policy.radar.cargo_boundaries.is_empty()
        && repo.join("Cargo.toml").is_file()
        && let Ok(dag) = WorkspaceDag::load_from_cargo_metadata(repo)
    {
        radar.extend(scan_cargo_dag_boundaries(&dag, policy));
    }
    let store = match db {
        Some(p) if p.is_file() => Some(StackedFactStore::open_base(repo, p)?),
        _ => None,
    };
    let shards = partition_directed_audit_shards(
        &files,
        None,
        None,
        &radar,
        store.as_ref(),
        policy,
        None,
    );
    let engine = KernelEngine::open(ledger)?;
    let snap = engine.get_scheduler_domain_state(domain, &policy.budgets)?;
    let plan = build_audit_execution_plan(base_ref, head, &shards, &snap, &policy.budgets);

    if let Some(dir) = out_dir {
        let shard_summary = write_audit_shard_dir(dir, &shards)?;
        let plan_path = dir.join("audit-plan.json");
        fs::write(&plan_path, serde_json::to_vec_pretty(&plan)?)?;
        return Ok(serde_json::json!({
            "out_dir": dir.display().to_string(),
            "audit_plan_path": plan_path.display().to_string(),
            "plan": plan,
            "shard_summary": shard_summary,
        }));
    }
    Ok(serde_json::to_value(&plan)?)
}

/// Runs `orca-kernel calibrate` computing Active SRE SLO telemetry and optionally closing the AIMD/RTO feedback loop.
#[allow(clippy::too_many_arguments)]
pub fn calibrate_cli(
    ledger: &Path,
    run_id: &str,
    trace: Option<&Path>,
    domain: &str,
    budgets: &BudgetPolicy,
    apply: bool,
    format: &str,
    out: Option<&Path>,
) -> OrcaResult<String> {
    let engine = KernelEngine::open(ledger)?;
    let profile = compute_calibration_profile(run_id, domain, &engine, trace, budgets, apply)?;
    if let Some(p) = out {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_vec_pretty(&profile)?)?;
    }
    if format == "markdown" {
        Ok(profile.markdown_summary)
    } else {
        Ok(serde_json::to_string_pretty(&profile)?)
    }
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
