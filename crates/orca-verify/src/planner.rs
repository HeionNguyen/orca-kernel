use std::collections::BTreeMap;

use orca_intel::StackedFactStore;
use orca_types::{
    AuditBatchPlan, AuditExecutionPlan, AuditShard, AuditShardKind, BudgetPolicy, ContractIR,
    ExecutionMode, FindingSeverity, RfcSeamFinding, RfcSeamReport, RiskTier,
    SchedulerDomainSnapshot, StageContract, WorkspaceDagSnapshot, WorkspacePolicy, paths_overlap,
};

/// Packs Risk-Weighted Audit Shards into token-budgeted `AuditBatchPlan`s and selects
/// `Inline` vs `FanOutPods` via Amdahl's Law bounded by live AIMD `W(t)` and RFC 6298 RTO.
pub fn build_audit_execution_plan(
    base_ref: &str,
    head_ref: &str,
    shards: &[AuditShard],
    snapshot: &SchedulerDomainSnapshot,
    budgets: &BudgetPolicy,
) -> AuditExecutionPlan {
    let batch_token_budget = budgets.shard_token_budget().max(2_000);
    let adaptive_timeout_secs = snapshot.rto.rto_ms.div_ceil(1_000).max(1);

    let high_risk_shards = shards
        .iter()
        .filter(|s| s.kind == AuditShardKind::Domain && s.risk_tier == RiskTier::High)
        .count();
    let total_estimated_tokens: usize = shards.iter().map(|s| s.estimated_tokens).sum();

    // Group shards by `owner_role` (keeping `seam` separate), sorting each group by `risk_score` DESC.
    let mut by_owner: BTreeMap<String, Vec<&AuditShard>> = BTreeMap::new();
    for s in shards {
        by_owner.entry(s.owner_role.clone()).or_default().push(s);
    }
    for list in by_owner.values_mut() {
        list.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| a.shard_id.cmp(&b.shard_id))
        });
    }

    // Bin-pack shards per owner into token-budgeted batches (High-risk shards stay isolated or lightly packed).
    let mut batches: Vec<AuditBatchPlan> = Vec::new();
    let mut seq = 0usize;
    for (owner_role, owner_shards) in by_owner {
        let mut cur_ids: Vec<String> = Vec::new();
        let mut cur_diff = 0usize;
        let mut cur_tokens = 0usize;
        let mut cur_max_risk = 0u32;
        let mut cur_max_tier = RiskTier::Low;

        for sh in owner_shards {
            let sh_tokens = sh.estimated_tokens.max(1);
            // Flush before adding if token budget would overflow OR if starting/isolating a High-risk shard.
            let should_flush = !cur_ids.is_empty()
                && (cur_tokens + sh_tokens > batch_token_budget
                    || (sh.risk_tier == RiskTier::High && cur_max_tier == RiskTier::High));
            if should_flush {
                seq += 1;
                batches.push(AuditBatchPlan {
                    batch_id: format!("audit-batch-{seq}-{owner_role}"),
                    owner_role: owner_role.clone(),
                    shard_ids: std::mem::take(&mut cur_ids),
                    total_diff_lines: cur_diff,
                    total_estimated_tokens: cur_tokens,
                    max_risk_score: cur_max_risk,
                    max_risk_tier: cur_max_tier,
                });
                cur_diff = 0;
                cur_tokens = 0;
                cur_max_risk = 0;
                cur_max_tier = RiskTier::Low;
            }
            cur_ids.push(sh.shard_id.clone());
            cur_diff = cur_diff.saturating_add(sh.effective_diff_lines);
            cur_tokens = cur_tokens.saturating_add(sh_tokens);
            if sh.risk_score >= cur_max_risk {
                cur_max_risk = sh.risk_score;
                cur_max_tier = sh.risk_tier;
            }
        }
        if !cur_ids.is_empty() {
            seq += 1;
            batches.push(AuditBatchPlan {
                batch_id: format!("audit-batch-{seq}-{owner_role}"),
                owner_role,
                shard_ids: cur_ids,
                total_diff_lines: cur_diff,
                total_estimated_tokens: cur_tokens,
                max_risk_score: cur_max_risk,
                max_risk_tier: cur_max_tier,
            });
        }
    }

    // Prioritize highest-risk audit batches first!
    batches.sort_by(|a, b| {
        b.max_risk_score
            .cmp(&a.max_risk_score)
            .then_with(|| a.batch_id.cmp(&b.batch_id))
    });

    // Amdahl Cost-Model across audit batches using live AIMD W(t).
    let aimd_cap = snapshot.capacity.current_cap.max(1);
    let eff_par = (batches.len() as u32).min(aimd_cap).max(1);
    let mut batch_estimates_ms: Vec<u64> = batches
        .iter()
        .map(|b| {
            let base = if snapshot.rto.sample_count > 0 && snapshot.rto.srtt_ms > 0 {
                snapshot.rto.srtt_ms
            } else {
                // Proportional cost estimate from tokens + risk complexity.
                ((b.total_estimated_tokens as u64).saturating_mul(6)).clamp(8_000, 90_000)
            };
            if b.max_risk_tier == RiskTier::High {
                base.saturating_mul(125) / 100
            } else {
                base
            }
        })
        .collect();
    let serial_ms: u64 = batch_estimates_ms.iter().copied().sum();

    let (execution_mode, recommended_parallelism, rationale) = if batches.len() <= 1 || eff_par <= 1
    {
        (
            ExecutionMode::Inline,
            1,
            format!(
                "single batch or AIMD W(t)={aimd_cap}: execute audit sequentially inline ({} batch)",
                batches.len()
            ),
        )
    } else {
        batch_estimates_ms.sort_unstable_by(|a, b| b.cmp(a));
        let mut loads = vec![0u64; eff_par as usize];
        for est in &batch_estimates_ms {
            if let Some(min_load) = loads.iter_mut().min() {
                *min_load = min_load.saturating_add(*est);
            }
        }
        let makespan = loads.into_iter().max().unwrap_or(0);
        let overhead = budgets
            .spawn_overhead_ms
            .saturating_mul(u64::from(eff_par.saturating_sub(1)));
        let parallel_ms = makespan.saturating_add(overhead);
        if parallel_ms < serial_ms {
            (
                ExecutionMode::FanOutPods,
                eff_par,
                format!(
                    "Amdahl audit speedup positive: parallel {parallel_ms}ms (makespan {makespan}ms + overhead {overhead}ms) < serial {serial_ms}ms across {} batches within W(t)={aimd_cap}",
                    batches.len()
                ),
            )
        } else {
            (
                ExecutionMode::Inline,
                1,
                format!(
                    "audit coordination overhead {overhead}ms outweighs parallel gain ({parallel_ms}ms >= serial {serial_ms}ms): execute inline"
                ),
            )
        }
    };

    AuditExecutionPlan {
        base_ref: base_ref.to_string(),
        head_ref: head_ref.to_string(),
        execution_mode,
        recommended_parallelism,
        adaptive_timeout_secs,
        total_shards: shards.len(),
        high_risk_shards,
        total_estimated_tokens,
        batch_token_budget,
        batches,
        rationale,
    }
}

/// Shift-Left RFC Seam Check (`v0.6.0`): audits a `ContractIR` against Cargo DAG & `WorkspacePolicy`
/// BEFORE parallel domain workers write code, catching cross-tier ordering, guarantee, read-visibility,
/// and held-out isolation faults at Minute 2 instead of Minute 60!
pub fn check_rfc_seams(
    contract: &ContractIR,
    dag: &WorkspaceDagSnapshot,
    policy: &WorkspacePolicy,
    store: Option<&StackedFactStore>,
) -> RfcSeamReport {
    let mut findings: Vec<RfcSeamFinding> = Vec::new();
    let mut cross_tier_edges = 0usize;

    let stage_by_crate: BTreeMap<&str, &StageContract> = contract
        .stages
        .iter()
        .map(|s| (s.crate_name.as_str(), s))
        .collect();
    let dag_by_name: BTreeMap<&str, &orca_types::WorkspaceCrateNode> =
        dag.nodes.iter().map(|n| (n.name.as_str(), n)).collect();

    // 1. Pairwise frame disjointness within each parallel wave.
    let mut by_wave: BTreeMap<u32, Vec<&StageContract>> = BTreeMap::new();
    for st in &contract.stages {
        by_wave.entry(st.wave_index).or_default().push(st);
    }
    for (wave_idx, wstages) in &by_wave {
        for i in 0..wstages.len() {
            for j in (i + 1)..wstages.len() {
                let a = wstages[i];
                let b = wstages[j];
                for wa in &a.frame.write_footprint {
                    for wb in &b.frame.write_footprint {
                        if paths_overlap(wa, wb) {
                            findings.push(RfcSeamFinding {
                                code: "RFC-SEAM-FRAME-OVERLAP".into(),
                                severity: FindingSeverity::P0,
                                stage_id: a.stage_id.clone(),
                                crate_name: a.crate_name.clone(),
                                upstream_crate: Some(b.crate_name.clone()),
                                message: format!(
                                    "wave {wave_idx} parallel stages '{}' and '{}' have overlapping write footprints ('{wa}' vs '{wb}')",
                                    a.stage_id, b.stage_id
                                ),
                                remediation: "Split into separate waves or narrow write_footprint to pairwise-disjoint crate paths".into(),
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Per-stage policy held-out isolation, shared-tier Assume-Guarantee completeness, & cross-tier DAG seams.
    for st in &contract.stages {
        let sample_rel = st
            .frame
            .write_footprint
            .first()
            .map(String::as_str)
            .unwrap_or(".");
        let (tier, _owner) = policy.topology.classify(&st.crate_name, sample_rel);

        // 2a. Policy held_out_prefixes isolation.
        for ho in &policy.topology.held_out_prefixes {
            if st.frame.write_footprint.iter().any(|w| paths_overlap(w, ho)) {
                findings.push(RfcSeamFinding {
                    code: "RFC-SEAM-HELD-OUT-WRITE".into(),
                    severity: FindingSeverity::P0,
                    stage_id: st.stage_id.clone(),
                    crate_name: st.crate_name.clone(),
                    upstream_crate: None,
                    message: format!(
                        "stage '{}' write_footprint overlaps policy held_out prefix '{ho}'",
                        st.stage_id
                    ),
                    remediation: format!(
                        "Remove '{ho}' from write_footprint and include it in held_out_oracle_prefixes"
                    ),
                });
            }
            if !st
                .frame
                .held_out_oracle_prefixes
                .iter()
                .any(|p| p == ho)
            {
                findings.push(RfcSeamFinding {
                    code: "RFC-SEAM-HELD-OUT-UNDECLARED".into(),
                    severity: FindingSeverity::P1,
                    stage_id: st.stage_id.clone(),
                    crate_name: st.crate_name.clone(),
                    upstream_crate: None,
                    message: format!(
                        "stage '{}' does not declare policy held_out prefix '{ho}' in held_out_oracle_prefixes",
                        st.stage_id
                    ),
                    remediation: format!(
                        "Add '{ho}' to stage.frame.held_out_oracle_prefixes for Oracle Secrecy"
                    ),
                });
            }
        }

        // 2b. Shared / glue interface stages must publish explicit guarantees and obligations.
        if matches!(tier.as_str(), "shared" | "glue")
            && st.assume_guarantee.guarantees.iter().all(|g| g.trim().is_empty())
        {
            findings.push(RfcSeamFinding {
                code: "RFC-SEAM-MISSING-GUARANTEE".into(),
                severity: FindingSeverity::P1,
                stage_id: st.stage_id.clone(),
                crate_name: st.crate_name.clone(),
                upstream_crate: None,
                message: format!(
                    "{tier}-tier stage '{}' declares zero Assume-Guarantee interface guarantees",
                    st.stage_id
                ),
                remediation: "Add explicit public DTO/trait guarantee statements before downstream fan-out".into(),
            });
        }

        // 2c. Cross-tier DAG dependency ordering & read_footprint coverage!
        if let Some(node) = dag_by_name.get(st.crate_name.as_str()) {
            for dep in &node.internal_deps {
                let dep_rel = dag_by_name
                    .get(dep.as_str())
                    .map(|n| n.root_rel.as_str())
                    .unwrap_or(".");
                let (dep_tier, _dep_owner) = policy.topology.classify(dep, dep_rel);
                if dep_tier != tier {
                    cross_tier_edges += 1;
                }

                // If upstream dependency is ALSO modified in this contract, it MUST land in a strictly earlier wave!
                if let Some(up_stage) = stage_by_crate.get(dep.as_str())
                    && up_stage.wave_index >= st.wave_index
                {
                    findings.push(RfcSeamFinding {
                        code: "RFC-SEAM-WAVE-ORDER".into(),
                        severity: FindingSeverity::P0,
                        stage_id: st.stage_id.clone(),
                        crate_name: st.crate_name.clone(),
                        upstream_crate: Some(dep.clone()),
                        message: format!(
                            "stage '{}' (crate '{}', wave {}) depends on modified upstream '{}' (stage '{}', wave {}): upstream must complete in an earlier wave",
                            st.stage_id, st.crate_name, st.wave_index, dep, up_stage.stage_id, up_stage.wave_index
                        ),
                        remediation: format!(
                            "Schedule '{}' in wave < {} so downstream workers build against frozen upstream interfaces",
                            up_stage.stage_id, st.wave_index
                        ),
                    });
                }

                // Cross-tier consumer should be able to read upstream crate path (or `.`) to inspect `.mli` contracts.
                if dep_tier != tier && dep_rel != "." {
                    let can_read_dep = st
                        .frame
                        .read_footprint
                        .iter()
                        .any(|r| r == "." || paths_overlap(r, dep_rel));
                    if !can_read_dep {
                        findings.push(RfcSeamFinding {
                            code: "RFC-SEAM-READ-BLIND".into(),
                            severity: FindingSeverity::P1,
                            stage_id: st.stage_id.clone(),
                            crate_name: st.crate_name.clone(),
                            upstream_crate: Some(dep.clone()),
                            message: format!(
                                "cross-tier stage '{}' depends on '{dep}' ({dep_rel}) which is absent from read_footprint",
                                st.stage_id
                            ),
                            remediation: format!(
                                "Include '{dep_rel}' in stage.frame.read_footprint so Push Capsule and OCap lens can inspect upstream interfaces"
                            ),
                        });
                    }
                }

                // Optional S-Glean index freshness advisory for upstream public symbols.
                if let Some(fact_store) = store
                    && let Ok(sigs) = fact_store.public_interface_mli(dep, 4)
                    && sigs.is_empty()
                {
                    findings.push(RfcSeamFinding {
                        code: "RFC-SEAM-UPSTREAM-UNINDEXED".into(),
                        severity: FindingSeverity::P2,
                        stage_id: st.stage_id.clone(),
                        crate_name: st.crate_name.clone(),
                        upstream_crate: Some(dep.clone()),
                        message: format!(
                            "upstream crate '{dep}' has 0 indexed public signatures in S-Glean fact store"
                        ),
                        remediation: "Run `orca-kernel index --repo .` or ensure upstream crate exports public items".into(),
                    });
                }
            }
        }
    }

    let blocking_findings = findings
        .iter()
        .filter(|f| matches!(f.severity, FindingSeverity::P0 | FindingSeverity::P1))
        .count();
    let advisory_findings = findings.len().saturating_sub(blocking_findings);
    let seam_ready = blocking_findings == 0;

    let mut md = vec![
        format!(
            "# Shift-Left RFC Seam Check — `{}` (seam_ready=`{seam_ready}`)",
            contract.contract_id
        ),
        format!(
            "- **Stages:** `{}` | **Cross-Tier Edges:** `{cross_tier_edges}` | **Blocking (P0/P1):** `{blocking_findings}` | **Advisories (P2):** `{advisory_findings}`",
            contract.stages.len()
        ),
    ];
    if findings.is_empty() {
        md.push("- All cross-tier seams, wave dependencies, Assume-Guarantee boundaries, and held-out frames passed Shift-Left RFC verification.".to_string());
    } else {
        md.push("## Findings".to_string());
        for f in &findings {
            md.push(format!(
                "- [{:?}] `{}` stage `{}` (`{}`): {} -> *{}*",
                f.severity, f.code, f.stage_id, f.crate_name, f.message, f.remediation
            ));
        }
    }

    RfcSeamReport {
        contract_id: contract.contract_id.clone(),
        contract_hash: contract.contract_hash(),
        seam_ready,
        total_stages: contract.stages.len(),
        cross_tier_edges,
        blocking_findings,
        advisory_findings,
        findings,
        markdown: md.join("\n"),
    }
}
