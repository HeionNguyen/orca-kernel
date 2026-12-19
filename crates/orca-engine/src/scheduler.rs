use std::collections::BTreeMap;

use orca_types::{
    AdaptiveRtoState, AssuranceTier, BudgetPolicy, ContractIR, ContractSchedulePlan, ExecutionMode,
    SchedulerDomainSnapshot, StageContract, WaveScheduleEntry,
};

/// Derives hardware-aware maximum concurrency from host parallelism (no hardcoded `cap = 2/3/4`!).
pub fn hardware_parallelism() -> u32 {
    std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(4))
        .unwrap_or(4)
        .clamp(2, 16)
}

/// Applies the exact RFC 6298 (Jacobson/Karels) Adaptive RTO estimator to an observed duration sample.
///
/// - First sample `R0`: `SRTT = R0`, `RTTVAR = max(1, R0 / 2)`.
/// - Subsequent samples `R`: `RTTVAR = (3 * RTTVAR + |SRTT - R|) / 4`, `SRTT = (7 * SRTT + R) / 8`.
/// - `RTO = clamp(SRTT + 4 * RTTVAR, min_rto_ms, max_rto_ms)`.
pub fn update_rfc6298_rto(
    prev: &AdaptiveRtoState,
    observed_ms: u64,
    now_ms: i64,
) -> AdaptiveRtoState {
    let r = observed_ms.max(1);
    let (srtt_ms, rttvar_ms) = if prev.sample_count == 0 {
        (r, (r / 2).max(1))
    } else {
        let abs_diff = prev.srtt_ms.abs_diff(r);
        let next_var = (prev.rttvar_ms.saturating_mul(3).saturating_add(abs_diff)) / 4;
        let next_srtt = (prev.srtt_ms.saturating_mul(7).saturating_add(r)) / 8;
        (next_srtt.max(1), next_var.max(1))
    };
    let min_rto = prev.min_rto_ms.max(1_000);
    let max_rto = prev.max_rto_ms.max(min_rto);
    let rto_ms = srtt_ms
        .saturating_add(rttvar_ms.saturating_mul(4))
        .clamp(min_rto, max_rto);

    AdaptiveRtoState {
        domain: prev.domain.clone(),
        sample_count: prev.sample_count.saturating_add(1),
        srtt_ms,
        rttvar_ms,
        rto_ms,
        min_rto_ms: min_rto,
        max_rto_ms: max_rto,
        updated_at_ms: now_ms,
    }
}

/// Computes an Amdahl Cost-Model wave schedule from a `ContractIR`, live AIMD/RTO snapshot, and `BudgetPolicy`.
///
/// Chooses `FanOutPods` iff:
/// `|S| >= 2 && W(t) >= 2 && T_overhead(|S|, eff_par) + makespan(S, eff_par) < sum(T_i)`.
/// Otherwise chooses `Inline` to avoid wasted coordination and wakeup overhead.
pub fn plan_contract_schedule(
    contract: &ContractIR,
    snapshot: &SchedulerDomainSnapshot,
    budgets: &BudgetPolicy,
    stage_estimates_ms: Option<&BTreeMap<String, u64>>,
) -> ContractSchedulePlan {
    let mut by_wave: BTreeMap<u32, Vec<&StageContract>> = BTreeMap::new();
    for st in &contract.stages {
        by_wave.entry(st.wave_index).or_default().push(st);
    }

    let aimd_cap = snapshot.capacity.current_cap.max(1);
    let adaptive_timeout_secs = snapshot.rto.rto_ms.div_ceil(1_000).max(1);
    let mut waves = Vec::with_capacity(by_wave.len());

    for (wave_index, stages) in by_wave {
        let stage_ids: Vec<String> = stages.iter().map(|s| s.stage_id.clone()).collect();
        let mut estimates: Vec<u64> = stages
            .iter()
            .map(|s| estimate_stage_duration_ms(s, snapshot, stage_estimates_ms))
            .collect();

        let estimated_serial_ms: u64 = estimates.iter().copied().sum();
        let eff_par = (stages.len() as u32).min(aimd_cap).max(1);

        if stages.len() <= 1 || eff_par <= 1 {
            let rationale = if stages.len() <= 1 {
                "single-stage wave: inline execution avoids unnecessary pod spawn overhead"
                    .to_string()
            } else {
                format!(
                    "AIMD window W(t)={aimd_cap} constrains wave to sequential inline execution"
                )
            };
            waves.push(WaveScheduleEntry {
                wave_index,
                stage_ids,
                execution_mode: ExecutionMode::Inline,
                recommended_parallelism: 1,
                adaptive_timeout_secs,
                estimated_serial_ms,
                estimated_parallel_ms: estimated_serial_ms,
                rationale,
            });
            continue;
        }

        // Longest Processing Time (LPT) makespan across `eff_par` parallel workers + coordination overhead.
        estimates.sort_unstable_by(|a, b| b.cmp(a));
        let mut worker_loads = vec![0u64; eff_par as usize];
        for est in &estimates {
            if let Some(min_slot) = worker_loads.iter_mut().min() {
                *min_slot = min_slot.saturating_add(*est);
            }
        }
        let makespan_ms = worker_loads.into_iter().max().unwrap_or(0);
        let coordination_overhead_ms = budgets
            .spawn_overhead_ms
            .saturating_mul(u64::from(eff_par.saturating_sub(1)));
        let estimated_parallel_ms = makespan_ms.saturating_add(coordination_overhead_ms);

        let (execution_mode, recommended_parallelism, rationale) =
            if estimated_parallel_ms < estimated_serial_ms {
                (
                    ExecutionMode::FanOutPods,
                    eff_par,
                    format!(
                        "Amdahl speedup positive: parallel {}ms (makespan {}ms + overhead {}ms) < serial {}ms within AIMD W(t)={aimd_cap}",
                        estimated_parallel_ms, makespan_ms, coordination_overhead_ms, estimated_serial_ms
                    ),
                )
            } else {
                (
                    ExecutionMode::Inline,
                    1,
                    format!(
                        "coordination overhead {}ms outweighs parallel gain ({}ms >= serial {}ms): execute inline",
                        coordination_overhead_ms, estimated_parallel_ms, estimated_serial_ms
                    ),
                )
            };

        waves.push(WaveScheduleEntry {
            wave_index,
            stage_ids,
            execution_mode,
            recommended_parallelism,
            adaptive_timeout_secs,
            estimated_serial_ms,
            estimated_parallel_ms,
            rationale,
        });
    }

    ContractSchedulePlan {
        contract_id: contract.contract_id.clone(),
        domain: snapshot.domain.clone(),
        aimd_current_cap: snapshot.capacity.current_cap,
        aimd_max_cap: snapshot.capacity.max_cap,
        adaptive_rto_ms: snapshot.rto.rto_ms,
        capsule_token_budget: budgets.capsule_token_budget(),
        shard_token_budget: budgets.shard_token_budget(),
        waves,
    }
}

fn estimate_stage_duration_ms(
    stage: &StageContract,
    snapshot: &SchedulerDomainSnapshot,
    overrides: Option<&BTreeMap<String, u64>>,
) -> u64 {
    if let Some(map) = overrides
        && let Some(&ms) = map.get(&stage.stage_id)
    {
        return ms.max(1);
    }
    if snapshot.rto.sample_count > 0 && snapshot.rto.srtt_ms > 0 {
        return snapshot.rto.srtt_ms;
    }
    // Structural cost heuristic when no prior RTT samples exist yet.
    let tier_base_ms: u64 = match stage.tier {
        AssuranceTier::Tier1Fast => 12_000,
        AssuranceTier::Tier2Standard => 25_000,
        AssuranceTier::Tier3Critical => 45_000,
    };
    let scope_ms = (stage.frame.write_footprint.len() as u64).saturating_mul(4_000)
        + (stage.obligations.len() as u64).saturating_mul(3_000);
    tier_base_ms.saturating_add(scope_ms)
}
