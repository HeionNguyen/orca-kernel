use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use orca_intel::StackedFactStore;
use orca_types::{
    AuditFileDiff, AuditShard, AuditShardKind, ContractIR, FileRiskProfile, FindingSeverity,
    OrcaError, OrcaResult, RadarFinding, RiskTier, SemanticDiffSketch, TopologyPolicy,
    WorkspacePolicy, estimate_tokens, glob_match, path_is_within,
};

/// Classifies `(tier_tag, owner_role)` using the neutral repo-agnostic default `TopologyPolicy`.
pub fn classify_crate_tier_and_owner(crate_name: &str, rel_path: &str) -> (String, String) {
    classify_crate_tier_and_owner_with_policy(crate_name, rel_path, &TopologyPolicy::default())
}

/// Classifies `(tier_tag, owner_role)` declaratively via `TopologyPolicy` (zero hardcoded suffixes!).
pub fn classify_crate_tier_and_owner_with_policy(
    crate_name: &str,
    rel_path: &str,
    topology: &TopologyPolicy,
) -> (String, String) {
    topology.classify(crate_name, rel_path)
}

/// Parses a real `git diff -U3 --no-color <base_ref>..<head_ref>` into per-file `-U3` hunks
/// using the neutral default `TopologyPolicy`.
pub fn parse_git_diff_u3(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
) -> OrcaResult<Vec<AuditFileDiff>> {
    parse_git_diff_u3_with_policy(repo_root, base_ref, head_ref, &TopologyPolicy::default())
}

/// Parses a real `git diff -U3 --no-color <base_ref>..<head_ref>` classifying tiers via `TopologyPolicy`.
pub fn parse_git_diff_u3_with_policy(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    topology: &TopologyPolicy,
) -> OrcaResult<Vec<AuditFileDiff>> {
    let range = format!("{base_ref}..{head_ref}");
    let out = Command::new("git")
        .args(["diff", "-U3", "--no-color", &range])
        .current_dir(repo_root)
        .output()
        .map_err(|e| OrcaError::Io(format!("failed to invoke git diff: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(OrcaError::Verification(format!(
            "git diff -U3 {range} failed: {stderr}"
        )));
    }

    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_unified_diff_text_with_policy(&text, topology))
}

/// Parses raw unified diff (`-U3`) text into structured `AuditFileDiff` entries using neutral defaults.
pub fn parse_unified_diff_text(diff_text: &str) -> Vec<AuditFileDiff> {
    parse_unified_diff_text_with_policy(diff_text, &TopologyPolicy::default())
}

/// Parses raw unified diff (`-U3`) text into structured `AuditFileDiff` entries classified by `TopologyPolicy`.
pub fn parse_unified_diff_text_with_policy(
    diff_text: &str,
    topology: &TopologyPolicy,
) -> Vec<AuditFileDiff> {
    let mut files = Vec::new();
    let mut current_path: Option<String> = None;
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut hunks: Vec<String> = Vec::new();
    let mut current_hunk: Vec<String> = Vec::new();

    let flush_hunk = |hunks: &mut Vec<String>, current_hunk: &mut Vec<String>| {
        if !current_hunk.is_empty() {
            hunks.push(current_hunk.join("\n"));
            current_hunk.clear();
        }
    };

    let flush_file = |files: &mut Vec<AuditFileDiff>,
                      current_path: &mut Option<String>,
                      added: &mut usize,
                      removed: &mut usize,
                      hunks: &mut Vec<String>| {
        if let Some(rel) = current_path.take() {
            let crate_name = infer_crate_from_rel(&rel);
            let (tier_tag, _owner) = topology.classify(&crate_name, &rel);
            files.push(AuditFileDiff {
                rel_path: rel,
                crate_name,
                tier_tag,
                added_lines: *added,
                removed_lines: *removed,
                hunks_u3: std::mem::take(hunks),
            });
            *added = 0;
            *removed = 0;
        }
    };

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_hunk(&mut hunks, &mut current_hunk);
            flush_file(
                &mut files,
                &mut current_path,
                &mut added,
                &mut removed,
                &mut hunks,
            );
            // Extract `b/<rel_path>` from `diff --git a/... b/...`.
            let b_path = rest
                .split(" b/")
                .nth(1)
                .map(str::to_string)
                .unwrap_or_else(|| rest.to_string());
            current_path = Some(b_path);
        } else if line.starts_with("@@ ") {
            flush_hunk(&mut hunks, &mut current_hunk);
            current_hunk.push(line.to_string());
        } else if !current_hunk.is_empty() {
            if line.starts_with('+') && !line.starts_with("+++") {
                added += 1;
            } else if line.starts_with('-') && !line.starts_with("---") {
                removed += 1;
            }
            current_hunk.push(line.to_string());
        }
    }

    flush_hunk(&mut hunks, &mut current_hunk);
    flush_file(
        &mut files,
        &mut current_path,
        &mut added,
        &mut removed,
        &mut hunks,
    );
    files
}

/// Directed Obligation Audit Sharder (`S-VAA` Block 5) using the neutral default policy.
pub fn partition_directed_audit_shards(
    files: &[AuditFileDiff],
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    store: Option<&StackedFactStore>,
    max_diff_lines: usize,
) -> Vec<AuditShard> {
    let mut policy = WorkspacePolicy::neutral_default();
    if max_diff_lines > 0 {
        policy.budgets.audit_shard_diff_lines = max_diff_lines;
        policy.budgets.audit_shard_rendered_lines = max_diff_lines.saturating_add(180);
    }
    partition_directed_audit_shards_with_policy(
        files,
        contract,
        diff_sketch,
        radar_findings,
        store,
        &policy,
        Some(max_diff_lines),
    )
}

/// Computes deterministic Risk-Weighted Audit Score (`v0.5.0`) for a changed file:
/// `RiskScore(f) = 35*I[unsafe/FFI] + 30*I[RT/concurrency] + 20*I[cross-tier seam] + min(15, 3*FanIn) + min(20, 5*DeltaAPI)`.
pub fn compute_file_risk_profile(
    file: &AuditFileDiff,
    policy: &WorkspacePolicy,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    store: Option<&StackedFactStore>,
) -> FileRiskProfile {
    let mut has_unsafe_or_ffi = false;
    let mut is_rt_or_concurrency = policy
        .radar
        .critical_rt_paths
        .iter()
        .any(|pat| glob_match(pat, &file.rel_path));

    for hunk in &file.hunks_u3 {
        if !has_unsafe_or_ffi
            && (hunk.contains("unsafe ")
                || hunk.contains("unsafe{")
                || hunk.contains("extern \"C\"")
                || hunk.contains("std::ptr::")
                || hunk.contains("core::ptr::")
                || hunk.contains("std::ffi::")
                || hunk.contains("libc::")
                || hunk.contains("mmap")
                || hunk.contains("MaybeUninit")
                || hunk.contains("transmute"))
        {
            has_unsafe_or_ffi = true;
        }
        if !is_rt_or_concurrency
            && (hunk.contains("Atomic")
                || hunk.contains("Ordering::")
                || hunk.contains("Mutex")
                || hunk.contains("RwLock")
                || hunk.contains("Condvar")
                || hunk.contains("tokio::spawn")
                || hunk.contains("rtrb")
                || hunk.contains("Arc<"))
        {
            is_rt_or_concurrency = true;
        }
    }

    let api_delta_count: u32 = diff_sketch
        .map(|s| {
            s.public_api_changes
                .iter()
                .filter(|c| c.rel_path == file.rel_path)
                .count() as u32
        })
        .unwrap_or(0);

    let mut fan_in_callers: u32 = diff_sketch
        .map(|s| {
            s.directed_impact
                .iter()
                .filter(|imp| {
                    s.public_api_changes
                        .iter()
                        .any(|c| c.rel_path == file.rel_path && c.qualified_name == imp.changed_symbol)
                })
                .map(|imp| imp.direct_callers.len() as u32)
                .sum()
        })
        .unwrap_or(0);

    if fan_in_callers == 0
        && let Some(st) = store
        && let Ok(nodes) = st.list_file_nodes(&file.rel_path)
    {
        for node in nodes.iter().take(4) {
            if let Ok(hits) = st.find_callers_inline(&node.name, 0, 10) {
                fan_in_callers = fan_in_callers.saturating_add(hits.len() as u32);
            }
        }
    }

    let has_blocking_radar = radar_findings.iter().any(|rf| {
        rf.rel_path == file.rel_path
            && matches!(rf.severity, FindingSeverity::P0 | FindingSeverity::P1)
    });
    let (tier_tag, _owner) = policy.topology.classify(&file.crate_name, &file.rel_path);
    let is_cross_tier_seam = matches!(tier_tag.as_str(), "shared" | "glue")
        || api_delta_count > 0
        || has_blocking_radar;

    let risk_score = (if has_unsafe_or_ffi { 35 } else { 0 })
        + (if is_rt_or_concurrency { 30 } else { 0 })
        + (if is_cross_tier_seam { 20 } else { 0 })
        + (fan_in_callers.saturating_mul(3)).min(15)
        + (api_delta_count.saturating_mul(5)).min(20);

    let risk_tier = classify_risk_tier(risk_score);

    FileRiskProfile {
        rel_path: file.rel_path.clone(),
        risk_score,
        risk_tier,
        has_unsafe_or_ffi,
        is_rt_or_concurrency,
        is_cross_tier_seam,
        fan_in_callers,
        api_delta_count,
    }
}

fn classify_risk_tier(score: u32) -> RiskTier {
    if score >= 45 {
        RiskTier::High
    } else if score >= 20 {
        RiskTier::Medium
    } else {
        RiskTier::Low
    }
}

/// Policy-driven Risk-Weighted Directed Obligation Audit Sharder (`S-VAA` Block 5 — `v0.5.0`).
///
/// - Classifies `(tier_tag, owner_role)` exclusively via `policy.topology`.
/// - Scores and prioritizes files & shards by deterministic `RiskScore` (`unsafe`/FFI, RT/concurrency,
///   cross-tier seam, fan-in callers, API delta).
/// - Derives diff, rendered line, and proportional token budgets exclusively from `policy.budgets`.
/// - Packs atomic `-U3` hunks without mid-hunk slicing: overflowing hunks fold into 1-line `lens --mode range` Pull Handles.
#[allow(clippy::too_many_arguments)]
pub fn partition_directed_audit_shards_with_policy(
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
                contract,
                diff_sketch,
                radar_findings,
                store,
                &risk_map,
                rendered_cap,
                base_token_budget,
                policy.budgets.model_context_tokens,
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
                        contract,
                        diff_sketch,
                        radar_findings,
                        store,
                        &risk_map,
                        rendered_cap,
                        base_token_budget,
                        policy.budgets.model_context_tokens,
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

#[allow(clippy::too_many_arguments)]
fn render_domain_shard(
    shard_id: String,
    tier_tag: &str,
    owner_role: &str,
    crates: Vec<String>,
    files: Vec<AuditFileDiff>,
    effective_diff_lines: usize,
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    store: Option<&StackedFactStore>,
    risk_map: &BTreeMap<String, FileRiskProfile>,
    rendered_cap: usize,
    base_token_budget: usize,
    model_context_tokens: usize,
) -> AuditShard {
    let crate_set: BTreeSet<&str> = crates.iter().map(String::as_str).collect();
    let file_set: BTreeSet<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();

    let shard_risk_score = files
        .iter()
        .map(|f| risk_map.get(&f.rel_path).map(|p| p.risk_score).unwrap_or(0))
        .max()
        .unwrap_or(0);
    let shard_risk_tier = classify_risk_tier(shard_risk_score);

    // Risk-weighted token budget: High-risk shards get +25% context headroom (bounded by model window).
    let token_budget = if shard_risk_tier == RiskTier::High {
        base_token_budget
            .saturating_mul(125)
            .checked_div(100)
            .unwrap_or(base_token_budget)
            .min(model_context_tokens / 4)
            .max(base_token_budget)
    } else {
        base_token_budget
    };

    // Collect obligations belonging strictly to the crates in this shard.
    let mut obligation_ids = Vec::new();
    let mut obligation_lines = Vec::new();
    if let Some(c) = contract {
        for stage in &c.stages {
            if crate_set.contains(stage.crate_name.as_str()) {
                for obl in &stage.obligations {
                    obligation_ids.push(obl.obligation_id.clone());
                    obligation_lines.push(format!(
                        "- `{}` ({}): {}",
                        obl.obligation_id, stage.crate_name, obl.description
                    ));
                }
            }
        }
    }

    // Section 1: Header, Risk Profile, Owner, Obligations & 0-Token Static Radar Hits.
    let mut sec1 = vec![
        format!(
            "# Audit Shard `{shard_id}` (kind=domain, tier={tier_tag}, owner={owner_role}, risk={shard_risk_score}/{shard_risk_tier:?})"
        ),
        format!(
            "- crates: `{}` | files: `{}` | effective_diff_lines: `{effective_diff_lines}` | token_budget: `{token_budget}`",
            crates.join(", "),
            files.len()
        ),
        "## 1. Obligations, Risk Signals & 0-Token Static Radar".to_string(),
    ];
    for f in &files {
        if let Some(rp) = risk_map.get(&f.rel_path)
            && rp.risk_score >= 20
        {
            sec1.push(format!(
                "- [Risk {:?} {}] `{}` (unsafe_ffi={}, rt_conc={}, seam={}, fan_in={}, api_delta={})",
                rp.risk_tier,
                rp.risk_score,
                rp.rel_path,
                rp.has_unsafe_or_ffi,
                rp.is_rt_or_concurrency,
                rp.is_cross_tier_seam,
                rp.fan_in_callers,
                rp.api_delta_count
            ));
        }
    }
    sec1.extend(obligation_lines);
    for rf in radar_findings {
        if file_set.contains(rf.rel_path.as_str())
            || crate_set.iter().any(|c| path_is_within(&rf.rel_path, &format!("crates/{c}")))
        {
            sec1.push(format!(
                "- [{:?}] `{}` {}:L{} — {}",
                rf.severity, rf.rule_id, rf.rel_path, rf.line, rf.message
            ));
        }
    }
    let mut elided_units = 0usize;
    let sec1 = fold_excess_lines(sec1, 48, "obligations/radar", &mut elided_units);

    // Section 2: Glean-Style Semantic Diff Sketch (zero duplicate source bodies!).
    let mut sec2 = vec!["## 2. Glean Semantic Diff Sketch".to_string()];
    if let Some(sketch) = diff_sketch {
        let relevant_changes: Vec<_> = sketch
            .public_api_changes
            .iter()
            .filter(|c| crate_set.contains(c.crate_name.as_str()))
            .collect();
        if relevant_changes.is_empty() {
            sec2.push("- No public API signature drift in this shard (Early Cutoff eligible).".to_string());
        } else {
            for chg in relevant_changes {
                sec2.push(format!(
                    "- `{}` ({:?}, breaking={}) in `{}`",
                    chg.qualified_name, chg.change, chg.breaking, chg.rel_path
                ));
            }
        }
    } else {
        sec2.push("- Diff Sketch: on-demand via `orca-kernel lens --mode skeleton|callers`.".to_string());
    }
    let sec2 = fold_excess_lines(sec2, 120, "diff_sketch", &mut elided_units);

    // Section 3: Atomic Hunk-Scoped `-U3` Diff bounded by BOTH `rendered_cap` AND `token_budget`
    // (ZERO mid-hunk truncation — overflowing hunks fold cleanly into 1-line `lens --mode range` Pull Handles!).
    let sec3_line_budget = rendered_cap.saturating_sub(sec1.len() + sec2.len());
    let used_header_tokens = lines_tokens(&sec1) + lines_tokens(&sec2);
    let sec3_token_budget = token_budget.saturating_sub(used_header_tokens);

    let mut sec3 = vec!["## 3. Hunk-Scoped Unified Diff (-U3, Risk-Prioritized, Atomic Hunks)".to_string()];
    let mut sec3_tokens = lines_tokens(&sec3);

    for f in &files {
        let f_risk = risk_map.get(&f.rel_path).map(|p| p.risk_score).unwrap_or(0);
        let file_hdr = format!(
            "### `{}` (+{} / -{}, risk={f_risk})",
            f.rel_path, f.added_lines, f.removed_lines
        );
        let hdr_tokens = estimate_tokens(&file_hdr) + 1;
        if sec3.len() + 1 > sec3_line_budget || sec3_tokens + hdr_tokens > sec3_token_budget {
            elided_units += f.hunks_u3.len().max(1);
            let pull = format!(
                "- [elided `{}` (+{}/-{}) — pull via `orca-kernel lens --mode range --query {}:1-120`]",
                f.rel_path, f.added_lines, f.removed_lines, f.rel_path
            );
            let pt = estimate_tokens(&pull) + 1;
            if sec3.len() < sec3_line_budget && sec3_tokens + pt <= sec3_token_budget {
                sec3.push(pull);
                sec3_tokens += pt;
            }
            continue;
        }
        sec3.push(file_hdr);
        sec3_tokens += hdr_tokens;

        if let Some(st) = store
            && let Ok(nodes) = st.list_file_nodes(&f.rel_path)
            && let Some(first_fn) = nodes.first()
        {
            let sym_line = format!("// primary symbol: {}", first_fn.signature);
            let st_tok = estimate_tokens(&sym_line) + 1;
            if sec3.len() < sec3_line_budget && sec3_tokens + st_tok <= sec3_token_budget {
                sec3.push(sym_line);
                sec3_tokens += st_tok;
            }
        }

        for h in &f.hunks_u3 {
            let h_lines: Vec<String> = h.lines().map(str::to_string).collect();
            let h_tokens = lines_tokens(&h_lines);
            if sec3.len() + h_lines.len() <= sec3_line_budget
                && sec3_tokens + h_tokens <= sec3_token_budget
            {
                sec3.extend(h_lines);
                sec3_tokens += h_tokens;
            } else {
                // Fold entire atomic hunk into a clean Pull Handle rather than slicing mid-hunk!
                elided_units += 1;
                let range = extract_hunk_new_range(h);
                let pull = format!(
                    "// [elided atomic hunk ({} lines) in `{}` — pull via `orca-kernel lens --mode range --query {}:{}`]",
                    h_lines.len(),
                    f.rel_path,
                    f.rel_path,
                    range
                );
                let pt = estimate_tokens(&pull) + 1;
                if sec3.len() < sec3_line_budget && sec3_tokens + pt <= sec3_token_budget {
                    sec3.push(pull);
                    sec3_tokens += pt;
                }
            }
        }
    }

    let mut all_lines = Vec::with_capacity(sec1.len() + sec2.len() + sec3.len());
    all_lines.extend(sec1);
    all_lines.extend(sec2);
    all_lines.extend(sec3);
    let total_lines = all_lines.len();
    let markdown = all_lines.join("\n");
    let estimated_tokens = estimate_tokens(&markdown);
    let file_names: Vec<String> = files.into_iter().map(|f| f.rel_path).collect();

    AuditShard {
        shard_id,
        kind: AuditShardKind::Domain,
        tier_tag: tier_tag.to_string(),
        owner_role: owner_role.to_string(),
        crates,
        obligation_ids,
        files: file_names,
        effective_diff_lines,
        total_lines,
        max_lines_budget: rendered_cap,
        estimated_tokens,
        token_budget,
        risk_score: shard_risk_score,
        risk_tier: shard_risk_tier,
        elided_units,
        markdown,
    }
}

fn render_global_seam_shard(
    files: &[AuditFileDiff],
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    overall_max_risk: u32,
    rendered_cap: usize,
    token_budget: usize,
) -> AuditShard {
    let mut all_crates = BTreeSet::new();
    let mut all_files = Vec::new();
    for f in files {
        all_crates.insert(f.crate_name.clone());
        all_files.push(f.rel_path.clone());
    }

    let risk_tier = classify_risk_tier(overall_max_risk);
    let mut lines = vec![
        format!(
            "# Audit Shard `seam:global` (kind=global_seam, tier=cross_tier, owner=seam, risk={overall_max_risk}/{risk_tier:?})"
        ),
        format!(
            "- touched_crates: `{}` | total_files: `{}` | token_budget: `{token_budget}`",
            all_crates.iter().cloned().collect::<Vec<_>>().join(", "),
            all_files.len()
        ),
        "## 1. Cross-Tier Boundary & API Delta".to_string(),
    ];

    if let Some(sketch) = diff_sketch {
        lines.push(format!(
            "- early_cutoff_crates: `{}`",
            sketch.early_cutoff_crates.join(", ")
        ));
        lines.push(format!(
            "- invalidated_crates: `{}`",
            sketch.invalidated_crates.join(", ")
        ));
        for chg in &sketch.public_api_changes {
            lines.push(format!(
                "- API {:?}: `{}` (breaking={}) in `{}`",
                chg.change, chg.qualified_name, chg.breaking, chg.rel_path
            ));
        }
        for impact in &sketch.directed_impact {
            lines.push(format!(
                "- Impact `{}` -> {} direct caller(s), {} wildcard site(s)",
                impact.changed_symbol,
                impact.direct_callers.len(),
                impact.wildcard_match_sites.len()
            ));
        }
    }

    lines.push("## 2. Blocking 0-Token Static Radar Summary".to_string());
    for rf in radar_findings {
        lines.push(format!(
            "- [{:?}] `{}` {}:L{} — {}",
            rf.severity, rf.rule_id, rf.rel_path, rf.line, rf.message
        ));
    }

    let mut obligation_ids = Vec::new();
    if let Some(c) = contract {
        lines.push("## 3. Cross-Stage Obligation Matrix".to_string());
        for s in &c.stages {
            for obl in &s.obligations {
                obligation_ids.push(obl.obligation_id.clone());
                lines.push(format!(
                    "- `{}` -> stage `{}` (crate `{}`)",
                    obl.obligation_id, s.stage_id, s.crate_name
                ));
            }
        }
    }

    let mut elided_units = 0usize;
    let final_lines = fold_excess_lines(lines, rendered_cap, "seam:global", &mut elided_units);
    let total_lines = final_lines.len();
    let markdown = final_lines.join("\n");
    let estimated_tokens = estimate_tokens(&markdown);

    AuditShard {
        shard_id: "seam:global".to_string(),
        kind: AuditShardKind::GlobalSeam,
        tier_tag: "cross_tier".to_string(),
        owner_role: "seam".to_string(),
        crates: all_crates.into_iter().collect(),
        obligation_ids,
        files: all_files,
        effective_diff_lines: total_lines,
        total_lines,
        max_lines_budget: rendered_cap,
        estimated_tokens,
        token_budget,
        risk_score: overall_max_risk,
        risk_tier,
        elided_units,
        markdown,
    }
}

fn extract_hunk_new_range(hunk: &str) -> String {
    let first = hunk.lines().next().unwrap_or("");
    if let Some(plus_idx) = first.find('+') {
        let rest = &first[plus_idx + 1..];
        let token = rest.split_whitespace().next().unwrap_or("1,40");
        if let Some((start_s, count_s)) = token.split_once(',') {
            let start: u32 = start_s.parse().unwrap_or(1).max(1);
            let count: u32 = count_s.parse().unwrap_or(40).max(1);
            return format!("{start}-{}", start.saturating_add(count));
        }
        if let Ok(start) = token.parse::<u32>() {
            let s = start.max(1);
            return format!("{s}-{}", s.saturating_add(40));
        }
    }
    "1-60".to_string()
}

fn lines_tokens(lines: &[String]) -> usize {
    lines.iter().map(|l| estimate_tokens(l) + 1).sum()
}

fn fold_excess_lines(
    mut lines: Vec<String>,
    max_lines: usize,
    section_label: &str,
    elided_units: &mut usize,
) -> Vec<String> {
    if lines.len() <= max_lines {
        return lines;
    }
    if max_lines == 0 {
        *elided_units += 1;
        return Vec::new();
    }
    let omitted = lines.len().saturating_sub(max_lines - 1);
    *elided_units += 1;
    lines.truncate(max_lines - 1);
    lines.push(format!(
        "... [{omitted} {section_label} line(s) deferred — pull on demand via `orca-kernel lens`]"
    ));
    lines
}

fn infer_crate_from_rel(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() >= 2 && parts[0] == "crates" {
        return parts[1].to_string();
    }
    "root".to_string()
}

fn count_hunk_changed_lines(hunk: &str) -> usize {
    hunk.lines()
        .filter(|l| {
            (l.starts_with('+') && !l.starts_with("+++"))
                || (l.starts_with('-') && !l.starts_with("---"))
        })
        .count()
}
