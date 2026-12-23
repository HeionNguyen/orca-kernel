mod diff_parser;
mod render;
mod risk;

use std::collections::BTreeMap;

use orca_intel::StackedFactStore;
use orca_types::{
    AuditFileDiff, AuditShard, ContractIR, FileRiskProfile, RadarFinding, SemanticDiffSketch,
    WorkspacePolicy,
};

pub use diff_parser::{parse_git_diff_u3, parse_unified_diff_text};
pub use risk::compute_file_risk_profile;

use diff_parser::count_hunk_changed_lines;
use render::{DomainShardRenderCtx, render_domain_shard, render_global_seam_shard};

/// Policy-driven Risk-Weighted Directed Obligation Audit Sharder (`S-VAA` Block 5).
///
/// - Classifies `(tier_tag, owner_role)` exclusively via `policy.topology`.
/// - Scores and prioritizes files & shards by deterministic `RiskScore` (`unsafe`/FFI, RT/concurrency,
///   cross-tier seam, fan-in callers, API delta).
/// - Derives diff, rendered line, and proportional token budgets exclusively from `policy.budgets`.
/// - Packs atomic `-U3` hunks without mid-hunk slicing: overflowing hunks fold into 1-line `lens --mode range` Pull Handles.
#[allow(clippy::too_many_arguments)]
pub fn partition_directed_audit_shards(
    files: &[AuditFileDiff],
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    store: Option<&StackedFactStore>,
    policy: &WorkspacePolicy,
    max_diff_lines_override: Option<usize>,
) -> Vec<AuditShard> {
    let diff_cap = max_diff_lines_override
        .unwrap_or(policy.budgets.audit_shard_diff_lines)
        .max(200);
    let rendered_cap = policy
        .budgets
        .audit_shard_rendered_lines
        .max(diff_cap.saturating_add(180));
    let base_token_budget = policy.budgets.shard_token_budget();

    // 0. Compute deterministic Risk-Weighted Audit Profile for every file.
    let mut risk_map: BTreeMap<String, FileRiskProfile> = BTreeMap::new();
    let mut overall_max_risk = 0u32;
    for f in files {
        let profile = compute_file_risk_profile(f, policy, diff_sketch, radar_findings, store);
        overall_max_risk = overall_max_risk.max(profile.risk_score);
        risk_map.insert(f.rel_path.clone(), profile);
    }

    // 1. Group files into Crate-Atomic Bundles keyed by `(tier_tag, owner_role, crate_name)`.
    let mut by_tier_crate: BTreeMap<(String, String, String), Vec<AuditFileDiff>> = BTreeMap::new();
    for f in files {
        let (tier_tag, owner_role) = policy.topology.classify(&f.crate_name, &f.rel_path);
        by_tier_crate
            .entry((tier_tag, owner_role, f.crate_name.clone()))
            .or_default()
            .push(f.clone());
    }

    // Group crate bundles under `(tier_tag, owner_role)`, prioritizing highest RiskScore first!
    type CrateBundle = (String, u32, Vec<AuditFileDiff>);
    let mut by_domain: BTreeMap<(String, String), Vec<CrateBundle>> = BTreeMap::new();
    for ((tier, owner, krate), mut kfiles) in by_tier_crate {
        kfiles.sort_by(|a, b| {
            let ra = risk_map.get(&a.rel_path).map(|p| p.risk_score).unwrap_or(0);
            let rb = risk_map.get(&b.rel_path).map(|p| p.risk_score).unwrap_or(0);
            rb.cmp(&ra).then_with(|| a.rel_path.cmp(&b.rel_path))
        });
        let crate_max_risk = kfiles
            .iter()
            .map(|f| risk_map.get(&f.rel_path).map(|p| p.risk_score).unwrap_or(0))
            .max()
            .unwrap_or(0);
        by_domain
            .entry((tier, owner))
            .or_default()
            .push((krate, crate_max_risk, kfiles));
    }
    for bundles in by_domain.values_mut() {
        bundles.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    }

    let render_ctx = DomainShardRenderCtx {
        contract,
        diff_sketch,
        radar_findings,
        store,
        risk_map: &risk_map,
        rendered_cap,
        base_token_budget,
        model_context_tokens: policy.budgets.model_context_tokens,
    };

    let mut domain_shards = Vec::new();
    let mut shard_seq = 0usize;

    // 2. Bin-pack crate bundles within each domain under `diff_cap`, splitting oversized single crates cleanly.
    for ((tier_tag, owner_role), crate_bundles) in by_domain {
        let mut current_crates: Vec<String> = Vec::new();
        let mut current_files: Vec<AuditFileDiff> = Vec::new();
        let mut current_diff_lines: usize = 0;

        let flush_domain_shard = |shards: &mut Vec<AuditShard>,
                                  shard_seq: &mut usize,
                                  current_crates: &mut Vec<String>,
                                  current_files: &mut Vec<AuditFileDiff>,
                                  current_diff_lines: &mut usize| {
            if current_files.is_empty() {
                return;
            }
            *shard_seq += 1;
            let shard_id = format!("audit-s{}-{tier_tag}", *shard_seq);
            let shard = render_domain_shard(
                shard_id,
                &tier_tag,
                &owner_role,
                std::mem::take(current_crates),
                std::mem::take(current_files),
                *current_diff_lines,
                &render_ctx,
            );
            shards.push(shard);
            *current_diff_lines = 0;
        };

        for (krate, _crate_risk, kfiles) in crate_bundles {
            let bundle_lines: usize = kfiles
                .iter()
                .map(AuditFileDiff::effective_changed_lines)
                .sum();

            if bundle_lines <= diff_cap {
                if !current_files.is_empty() && current_diff_lines + bundle_lines > diff_cap {
                    flush_domain_shard(
                        &mut domain_shards,
                        &mut shard_seq,
                        &mut current_crates,
                        &mut current_files,
                        &mut current_diff_lines,
                    );
                }
                if !current_crates.contains(&krate) {
                    current_crates.push(krate);
                }
                current_files.extend(kfiles);
                current_diff_lines += bundle_lines;
            } else {
                flush_domain_shard(
                    &mut domain_shards,
                    &mut shard_seq,
                    &mut current_crates,
                    &mut current_files,
                    &mut current_diff_lines,
                );
                let sub_chunks = split_oversized_crate_files(&kfiles, diff_cap);
                for chunk in sub_chunks {
                    let chunk_lines: usize = chunk
                        .iter()
                        .map(AuditFileDiff::effective_changed_lines)
                        .sum();
                    shard_seq += 1;
                    let shard_id = format!("audit-s{shard_seq}-{tier_tag}");
                    domain_shards.push(render_domain_shard(
                        shard_id,
                        &tier_tag,
                        &owner_role,
                        vec![krate.clone()],
                        chunk,
                        chunk_lines,
                        &render_ctx,
                    ));
                }
            }
        }

        flush_domain_shard(
            &mut domain_shards,
            &mut shard_seq,
            &mut current_crates,
            &mut current_files,
            &mut current_diff_lines,
        );
    }

    // Prioritize highest-risk domain shards first (Risk-Weighted Audit order!).
    domain_shards.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.shard_id.cmp(&b.shard_id))
    });

    // 3. Always emit exactly 1 Global Cross-Tier Seam Shard (`seam:global`).
    let seam_shard = render_global_seam_shard(
        files,
        contract,
        diff_sketch,
        radar_findings,
        overall_max_risk,
        rendered_cap,
        base_token_budget,
    );
    domain_shards.push(seam_shard);

    domain_shards
}

fn split_oversized_crate_files(files: &[AuditFileDiff], diff_cap: usize) -> Vec<Vec<AuditFileDiff>> {
    let mut chunks: Vec<Vec<AuditFileDiff>> = Vec::new();
    let mut cur: Vec<AuditFileDiff> = Vec::new();
    let mut cur_lines = 0usize;

    for f in files {
        let flines = f.effective_changed_lines();
        if flines <= diff_cap {
            if !cur.is_empty() && cur_lines + flines > diff_cap {
                chunks.push(std::mem::take(&mut cur));
                cur_lines = 0;
            }
            cur.push(f.clone());
            cur_lines += flines;
        } else {
            if !cur.is_empty() {
                chunks.push(std::mem::take(&mut cur));
                cur_lines = 0;
            }
            // Split an individual oversized file across its atomic `-U3` hunks cleanly.
            let mut hunk_buf = Vec::new();
            let mut hunk_lines = 0usize;
            for h in &f.hunks_u3 {
                let h_eff = count_hunk_changed_lines(h).max(1);
                if !hunk_buf.is_empty() && hunk_lines + h_eff > diff_cap {
                    chunks.push(vec![AuditFileDiff {
                        rel_path: f.rel_path.clone(),
                        crate_name: f.crate_name.clone(),
                        tier_tag: f.tier_tag.clone(),
                        added_lines: hunk_lines,
                        removed_lines: 0,
                        hunks_u3: std::mem::take(&mut hunk_buf),
                    }]);
                    hunk_lines = 0;
                }
                hunk_buf.push(h.clone());
                hunk_lines += h_eff;
            }
            if !hunk_buf.is_empty() {
                chunks.push(vec![AuditFileDiff {
                    rel_path: f.rel_path.clone(),
                    crate_name: f.crate_name.clone(),
                    tier_tag: f.tier_tag.clone(),
                    added_lines: hunk_lines.min(diff_cap),
                    removed_lines: 0,
                    hunks_u3: hunk_buf,
                }]);
            } else {
                // File had no hunks (e.g. synthetic diff stats only): emit capped slice chunks.
                let mut rem = flines;
                while rem > 0 {
                    let take = rem.min(diff_cap);
                    chunks.push(vec![AuditFileDiff {
                        rel_path: f.rel_path.clone(),
                        crate_name: f.crate_name.clone(),
                        tier_tag: f.tier_tag.clone(),
                        added_lines: take,
                        removed_lines: 0,
                        hunks_u3: vec![format!("@@ -1,1 +1,{take} @@ // synthetic hunk chunk")],
                    }]);
                    rem -= take;
                }
            }
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}
