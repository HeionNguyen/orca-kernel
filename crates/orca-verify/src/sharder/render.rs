use std::collections::{BTreeMap, BTreeSet};

use orca_intel::StackedFactStore;
use orca_types::{
    AuditFileDiff, AuditShard, AuditShardKind, ContractIR, FileRiskProfile, RadarFinding, RiskTier,
    SemanticDiffSketch, estimate_tokens, path_is_within,
};

use super::risk::classify_risk_tier;

pub(super) struct DomainShardRenderCtx<'a> {
    pub contract: Option<&'a ContractIR>,
    pub diff_sketch: Option<&'a SemanticDiffSketch>,
    pub radar_findings: &'a [RadarFinding],
    pub store: Option<&'a StackedFactStore>,
    pub risk_map: &'a BTreeMap<String, FileRiskProfile>,
    pub rendered_cap: usize,
    pub base_token_budget: usize,
    pub model_context_tokens: usize,
}

pub(super) fn render_domain_shard(
    shard_id: String,
    tier_tag: &str,
    owner_role: &str,
    crates: Vec<String>,
    files: Vec<AuditFileDiff>,
    effective_diff_lines: usize,
    ctx: &DomainShardRenderCtx<'_>,
) -> AuditShard {
    let crate_set: BTreeSet<&str> = crates.iter().map(String::as_str).collect();
    let file_set: BTreeSet<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();

    let shard_risk_score = files
        .iter()
        .map(|f| {
            ctx.risk_map
                .get(&f.rel_path)
                .map(|p| p.risk_score)
                .unwrap_or(0)
        })
        .max()
        .unwrap_or(0);
    let shard_risk_tier = classify_risk_tier(shard_risk_score);

    // Risk-weighted token budget: High-risk shards get +25% context headroom (bounded by model window).
    let token_budget = if shard_risk_tier == RiskTier::High {
        ctx.base_token_budget
            .saturating_mul(125)
            .checked_div(100)
            .unwrap_or(ctx.base_token_budget)
            .min(ctx.model_context_tokens / 4)
            .max(ctx.base_token_budget)
    } else {
        ctx.base_token_budget
    };

    // Collect obligations belonging strictly to the crates in this shard.
    let mut obligation_ids = Vec::new();
    let mut obligation_lines = Vec::new();
    if let Some(c) = ctx.contract {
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
        if let Some(rp) = ctx.risk_map.get(&f.rel_path)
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
    for rf in ctx.radar_findings {
        if file_set.contains(rf.rel_path.as_str())
            || crate_set
                .iter()
                .any(|c| path_is_within(&rf.rel_path, &format!("crates/{c}")))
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
    if let Some(sketch) = ctx.diff_sketch {
        let relevant_changes: Vec<_> = sketch
            .public_api_changes
            .iter()
            .filter(|c| crate_set.contains(c.crate_name.as_str()))
            .collect();
        if relevant_changes.is_empty() {
            sec2.push(
                "- No public API signature drift in this shard (Early Cutoff eligible).".to_string(),
            );
        } else {
            for chg in relevant_changes {
                sec2.push(format!(
                    "- `{}` ({:?}, breaking={}) in `{}`",
                    chg.qualified_name, chg.change, chg.breaking, chg.rel_path
                ));
            }
        }
    } else {
        sec2.push(
            "- Diff Sketch: on-demand via `orca-kernel lens --mode skeleton|callers`.".to_string(),
        );
    }
    let sec2 = fold_excess_lines(sec2, 120, "diff_sketch", &mut elided_units);

    // Section 3: Atomic Hunk-Scoped `-U3` Diff bounded by BOTH `rendered_cap` AND `token_budget`
    // (ZERO mid-hunk truncation — overflowing hunks fold cleanly into 1-line `lens --mode range` Pull Handles!).
    let sec3_line_budget = ctx.rendered_cap.saturating_sub(sec1.len() + sec2.len());
    let used_header_tokens = lines_tokens(&sec1) + lines_tokens(&sec2);
    let sec3_token_budget = token_budget.saturating_sub(used_header_tokens);

    let mut sec3 =
        vec!["## 3. Hunk-Scoped Unified Diff (-U3, Risk-Prioritized, Atomic Hunks)".to_string()];
    let mut sec3_tokens = lines_tokens(&sec3);

    for f in &files {
        let f_risk = ctx
            .risk_map
            .get(&f.rel_path)
            .map(|p| p.risk_score)
            .unwrap_or(0);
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

        if let Some(st) = ctx.store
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
        max_lines_budget: ctx.rendered_cap,
        estimated_tokens,
        token_budget,
        risk_score: shard_risk_score,
        risk_tier: shard_risk_tier,
        elided_units,
        markdown,
    }
}

pub(super) fn render_global_seam_shard(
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
