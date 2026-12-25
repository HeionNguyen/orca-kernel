use std::collections::BTreeSet;

use orca_intel::StackedFactStore;
use orca_types::{
    AttenuationRequest, CapToken, ContractIR, DEFAULT_STATE_DIR, ExecutionMode, OrcaError,
    OrcaResult, PodCommandTemplates, PodDispatchSpec, RoleKind, SchedulerDomainSnapshot,
    StageContract, ToolName, WaveDispatchBundle, WaveScheduleEntry, WorkspaceDagSnapshot,
    WorkspacePolicy, now_epoch_ms,
};

use crate::capsule::project_push_capsule;

/// Compiles a Plane-3 Ephemeral CoW Pod Dispatch Specification (`Cap_pod ⊑ Cap_domain`) for a single stage.
///
/// Enforces Dennis & Van Horn monotone attenuation:
/// - Synthesizes a domain-level parent `CapToken` and attenuates it strictly to `stage.frame.write_footprint`
///   and `stage.frame.read_footprint ∪ stage.frame.write_footprint`.
/// - Denies every `held_out` prefix from BOTH `stage.frame.held_out_oracle_prefixes` AND `policy.topology.held_out_prefixes`.
/// - Grants strictly `{Lens, EditInFrame, Verify, Checkpoint}` (NEVER `Admit` — Clark-Wilson SoD).
/// - Derives `max_duration_secs` dynamically from RFC 6298 Adaptive RTO (`snapshot.rto.rto_ms`) and
///   tool/write caps from `policy.budgets`.
#[allow(clippy::too_many_arguments)]
pub fn compile_pod_dispatch_spec(
    run_id: &str,
    contract: &ContractIR,
    stage: &StageContract,
    store: &StackedFactStore,
    dag: Option<&WorkspaceDagSnapshot>,
    policy: &WorkspacePolicy,
    snapshot: &SchedulerDomainSnapshot,
    execution_mode: ExecutionMode,
) -> OrcaResult<PodDispatchSpec> {
    let sample_path = stage
        .frame
        .write_footprint
        .first()
        .map(String::as_str)
        .unwrap_or(".");
    let (tier_tag, owner_role) = policy.topology.classify(&stage.crate_name, sample_path);
    let adaptive_timeout_secs = snapshot.rto.rto_ms.div_ceil(1_000).max(1);
    let now = now_epoch_ms();

    let mut denied_prefixes: BTreeSet<String> = stage
        .frame
        .held_out_oracle_prefixes
        .iter()
        .cloned()
        .collect();
    for p in &policy.topology.held_out_prefixes {
        denied_prefixes.insert(p.clone());
    }
    let denied_vec: Vec<String> = denied_prefixes.into_iter().collect();

    let worker_tools = ToolName::default_tools_for_role(RoleKind::Worker);
    let parent_duration = adaptive_timeout_secs.saturating_mul(2).max(120);
    let parent_expires = now.saturating_add((parent_duration as i64).saturating_mul(2_000));
    let pod_calls = policy.budgets.pod_max_tool_calls.max(1);
    let pod_bytes = policy.budgets.pod_max_bytes_written.max(1);

    let parent_cap = CapToken::new(
        format!("dom-{owner_role}-w{}-{now}", stage.wave_index),
        run_id.to_string(),
        format!("domain:{owner_role}:w{}", stage.wave_index),
        RoleKind::Worker,
        worker_tools.clone(),
        vec![".".to_string()],
        vec![".".to_string()],
        denied_vec.clone(),
        pod_calls.saturating_mul(2),
        pod_bytes.saturating_mul(2),
        parent_duration,
        parent_expires,
        None,
    )?;

    let mut pod_read_roots: BTreeSet<String> = stage.frame.read_footprint.iter().cloned().collect();
    for w in &stage.frame.write_footprint {
        pod_read_roots.insert(w.clone());
    }
    let pod_expires = now.saturating_add((adaptive_timeout_secs as i64).saturating_mul(2_000));

    let attenuated_cap_token = parent_cap.attenuate(AttenuationRequest {
        child_token_id: format!("pod-{}-{now}", stage.stage_id),
        child_task_id: stage.stage_id.clone(),
        child_role: RoleKind::Worker,
        allowed_tools: worker_tools,
        read_roots: pod_read_roots.into_iter().collect(),
        write_roots: stage.frame.write_footprint.clone(),
        extra_denied_read_prefixes: denied_vec,
        max_tool_calls: pod_calls,
        max_bytes_written: pod_bytes,
        max_duration_secs: adaptive_timeout_secs,
        expires_at_ms: pod_expires,
    })?;

    let capsule = project_push_capsule(
        contract,
        &stage.stage_id,
        store,
        dag,
        &[],
        &policy.budgets,
        None,
    )?;

    let safe_slot_suffix: String = stage
        .stage_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let slot_id = format!("pod-w{}-{safe_slot_suffix}", stage.wave_index);
    let wf_csv = stage.frame.write_footprint.join(",");
    let state_dir = DEFAULT_STATE_DIR;

    let commands = PodCommandTemplates {
        stage_bind: format!(
            "orca-kernel --ledger {state_dir}/kernel.sqlite --run-id {run_id} stage bind --repo . --worktree <worktree> --stage {} --pack {owner_role} --base-sha {} --write-footprint {wf_csv}",
            stage.stage_id, contract.repo_base_commit
        ),
        radar_check: format!("orca-kernel radar --repo . --paths {wf_csv}"),
        verify_worktree: format!(
            "orca-kernel --ledger {state_dir}/kernel.sqlite --run-id {run_id} verify-worktree --repo . --worktree <worktree> --stage {} --contract {state_dir}/contract.ir.json --base-sha {} --task-id {}",
            stage.stage_id, contract.repo_base_commit, stage.stage_id
        ),
        stage_unbind: format!(
            "orca-kernel --ledger {state_dir}/kernel.sqlite --run-id {run_id} stage unbind --worktree <worktree>"
        ),
    };

    let pod_prompt_markdown = format!(
        "# Ephemeral Plane-3 Worker Dispatch — `{}`\n\
         - **Owner Domain:** `{owner_role}` (tier `{tier_tag}`) | **Wave:** `{}` | **Execution Mode:** `{execution_mode:?}`\n\
         - **Adaptive RTO Timeout:** `{adaptive_timeout_secs}s` (RFC 6298 from domain `{}`) | **Slot:** `{slot_id}`\n\
         - **Attenuated OCap Token:** `{}` (parent `{}`)\n\
         - **Write Footprint (`W_i`):** `{}`\n\
         - **Denied Held-Out Prefixes:** `{}`\n\
         - **Capsule Budget:** `{}/{}` tokens (`{}` lines, `{}` folded semantic units)\n\n\
         ## Control Bot Lifecycle (Outside Worker)\n\
         1. Bind signed stage lease (activates Worker MCP `edit_in_frame` + `lens`): `{}`\n\
         2. TCB Airlock verify, mint receipt & settle barrier on `worker_done`: `{}`\n\
         3. Release stage lease: `{}`\n\n\
         ## Worker Execution Protocol (Inside Worktree)\n\
         - Inspect interfaces/callers/ranges via Host MCP `lens` (`skeleton`, `symbol`, `body`, `callers`, `range`) instead of full-reading entire crates.\n\
         - Apply surgical edits strictly inside `W_i` via Host MCP `edit_in_frame(rel_path, edits=[{{\"old_text\", \"new_text\"}}])` for `<5ms` CST syntax & radar feedback.\n\
         - Local static check before `worker_done`: `{}`\n\n\
         ---\n\n\
         {}",
        stage.stage_id,
        stage.wave_index,
        snapshot.domain,
        attenuated_cap_token.token_id,
        attenuated_cap_token
            .parent_token_hash
            .as_deref()
            .map(|h| &h[..16.min(h.len())])
            .unwrap_or("none"),
        stage.frame.write_footprint.join(", "),
        attenuated_cap_token.denied_read_prefixes.join(", "),
        capsule.estimated_tokens,
        capsule.token_budget,
        capsule.total_lines,
        capsule.elided_semantic_units,
        commands.stage_bind,
        commands.verify_worktree,
        commands.stage_unbind,
        commands.radar_check,
        capsule.markdown
    );

    Ok(PodDispatchSpec {
        stage_id: stage.stage_id.clone(),
        wave_index: stage.wave_index,
        crate_name: stage.crate_name.clone(),
        tier_tag,
        owner_role,
        execution_mode,
        adaptive_timeout_secs,
        slot_id,
        attenuated_cap_token,
        capsule_lines: capsule.total_lines,
        capsule_tokens: capsule.estimated_tokens,
        capsule_token_budget: capsule.token_budget,
        elided_semantic_units: capsule.elided_semantic_units,
        commands,
        pod_prompt_markdown,
    })
}

/// Compiles a complete wave's Plane-3 dispatch specs paired with the Amdahl `WaveScheduleEntry`.
#[allow(clippy::too_many_arguments)]
pub fn compile_wave_dispatch_bundle(
    run_id: &str,
    contract: &ContractIR,
    wave_entry: &WaveScheduleEntry,
    store: &StackedFactStore,
    dag: Option<&WorkspaceDagSnapshot>,
    policy: &WorkspacePolicy,
    snapshot: &SchedulerDomainSnapshot,
) -> OrcaResult<WaveDispatchBundle> {
    let mut pods = Vec::with_capacity(wave_entry.stage_ids.len());
    for sid in &wave_entry.stage_ids {
        let stage = contract
            .stages
            .iter()
            .find(|s| s.stage_id == *sid)
            .ok_or_else(|| {
                OrcaError::NotFound(format!(
                    "stage '{sid}' listed in wave {} not found in contract '{}'",
                    wave_entry.wave_index, contract.contract_id
                ))
            })?;
        pods.push(compile_pod_dispatch_spec(
            run_id,
            contract,
            stage,
            store,
            dag,
            policy,
            snapshot,
            wave_entry.execution_mode,
        )?);
    }

    Ok(WaveDispatchBundle {
        contract_id: contract.contract_id.clone(),
        contract_hash: contract.contract_hash(),
        wave_index: wave_entry.wave_index,
        domain: snapshot.domain.clone(),
        execution_mode: wave_entry.execution_mode,
        recommended_parallelism: wave_entry.recommended_parallelism,
        adaptive_rto_ms: snapshot.rto.rto_ms,
        rationale: wave_entry.rationale.clone(),
        pods,
    })
}
