use std::collections::BTreeSet;

use orca_intel::StackedFactStore;
use orca_types::{
    AttenuationRequest, CapToken, ContractIR, ExecutionMode, OrcaError, OrcaResult,
    PodCommandTemplates, PodDispatchSpec, RoleKind, SchedulerDomainSnapshot, StageContract,
    ToolName, WaveDispatchBundle, WaveScheduleEntry, WorkspaceDagSnapshot, WorkspacePolicy,
    now_epoch_ms,
};

use crate::capsule::project_push_capsule_with_policy;

/// Compiles a Plane-3 Ephemeral CoW Pod Dispatch Specification (`Cap_pod ⊑ Cap_domain`) for a single stage.
///
/// Enforces Dennis & Van Horn monotone attenuation:
/// - Synthesizes a domain-level parent `CapToken` and attenuates it strictly to `stage.frame.write_footprint`
///   and `stage.frame.read_footprint ∪ stage.frame.write_footprint`.
/// - Denies every `held_out` prefix from BOTH `stage.frame.held_out_oracle_prefixes` AND `policy.topology.held_out_prefixes`.
/// - Grants strictly `{Lens, EditInFrame, Verify, Checkpoint}` (NEVER `Admit` — Clark-Wilson SoD).
/// - Derives `max_duration_secs` dynamically from RFC 6298 Adaptive RTO (`snapshot.rto.rto_ms`).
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

    // Combine held-out read denials from both StageContract and WorkspacePolicy.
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

    // Parent Domain Supervisor CapToken (broader domain scope, zero Admit).
    let worker_tools = ToolName::default_tools_for_role(RoleKind::Worker);
    let parent_duration = adaptive_timeout_secs.saturating_mul(2).max(120);
    let parent_expires = now.saturating_add((parent_duration as i64).saturating_mul(2_000));

    let parent_cap = CapToken::new(
        format!("dom-{owner_role}-w{}-{now}", stage.wave_index),
        run_id.to_string(),
        format!("domain:{owner_role}:w{}", stage.wave_index),
        RoleKind::Worker,
        worker_tools.clone(),
        vec![".".to_string()],
        vec![".".to_string()],
        denied_vec.clone(),
        500,
        32 * 1024 * 1024,
        parent_duration,
        parent_expires,
        None,
    )?;

    // Strictly attenuated child Pod CapToken (`Cap_pod ⊑ Cap_domain`).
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
        max_tool_calls: 250,
        max_bytes_written: 16 * 1024 * 1024,
        max_duration_secs: adaptive_timeout_secs,
        expires_at_ms: pod_expires,
    })?;

    // Project Token-Budgeted Semantic Push Capsule.
    let capsule = project_push_capsule_with_policy(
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

    let commands = PodCommandTemplates {
        slot_provision: format!(
            "orca-kernel slot provision --state-dir .orca-nextgen-state --slot-id {slot_id} --repo ."
        ),
        radar_check: format!("orca-kernel radar --repo . --paths {wf_csv}"),
        mint_receipt: format!(
            "orca-kernel mint-receipt --contract .orca-nextgen-state/contract.ir.json --stage {} --materials-sha <base> --products-sha <head> --out .orca-nextgen-state/receipts.json",
            stage.stage_id
        ),
        barrier_settle: format!(
            "orca-kernel barrier settle --task-id {} --idempotency-key idem-{} --passed true",
            stage.stage_id, stage.stage_id
        ),
    };

    let pod_prompt_markdown = format!(
        "# Ephemeral Plane-3 Pod Dispatch — `{}`\n\
         - **Owner Domain:** `{owner_role}` (tier `{tier_tag}`) | **Wave:** `{}` | **Execution Mode:** `{execution_mode:?}`\n\
         - **Adaptive RTO Timeout:** `{adaptive_timeout_secs}s` (RFC 6298 from domain `{}`) | **Slot:** `{slot_id}`\n\
         - **Attenuated OCap Token:** `{}` (parent `{}`)\n\
         - **Write Footprint (`W_i`):** `{}`\n\
         - **Denied Held-Out Prefixes:** `{}`\n\
         - **Capsule Budget:** `{}/{}` tokens (`{}` lines, `{}` folded semantic units)\n\n\
         ## Lifecycle Commands\n\
         1. Provision isolated CoW slot: `{}`\n\
         2. Verify static radar: `{}`\n\
         3. Mint cryptographic receipt: `{}`\n\
         4. Settle wave barrier idempotently: `{}`\n\n\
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
        commands.slot_provision,
        commands.radar_check,
        commands.mint_receipt,
        commands.barrier_settle,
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
