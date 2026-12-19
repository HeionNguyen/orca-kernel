use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use orca_intel::StackedFactStore;
use orca_types::{
    AuditFileDiff, AuditShard, AuditShardKind, ContractIR, OrcaError, OrcaResult, RadarFinding,
    SemanticDiffSketch, TopologyPolicy, WorkspacePolicy, path_is_within,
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

/// Policy-driven Directed Obligation Audit Sharder (`S-VAA` Block 5 — Separation of Mechanism & Policy).
///
/// - Classifies `(tier_tag, owner_role)` exclusively via `policy.topology`.
/// - Derives diff & rendered line budgets exclusively from `policy.budgets` (no hardcoded ceiling!).
/// - Preserves Crate-Atomic Cohesion (`src/ + tests/` kept together) while splitting oversized crates
///   along clean file/hunk boundaries and emitting `0` duplicate `## 3B` bodies + `1` `seam:global`.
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

    // 1. Group files into Crate-Atomic Bundles keyed by `(tier_tag, owner_role, crate_name)`.
    let mut by_tier_crate: BTreeMap<(String, String, String), Vec<AuditFileDiff>> = BTreeMap::new();
    for f in files {
        let (tier_tag, owner_role) = policy.topology.classify(&f.crate_name, &f.rel_path);
        by_tier_crate
            .entry((tier_tag, owner_role, f.crate_name.clone()))
            .or_default()
            .push(f.clone());
    }

    // Group crate bundles under `(tier_tag, owner_role)`.
    type CrateBundle = (String, Vec<AuditFileDiff>);
    let mut by_domain: BTreeMap<(String, String), Vec<CrateBundle>> = BTreeMap::new();
    for ((tier, owner, krate), mut kfiles) in by_tier_crate {
        kfiles.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        by_domain.entry((tier, owner)).or_default().push((krate, kfiles));
    }

    let mut shards = Vec::new();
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
                rendered_cap,
            );
            shards.push(shard);
            *current_diff_lines = 0;
        };

        for (krate, kfiles) in crate_bundles {
            let bundle_lines: usize = kfiles
                .iter()
                .map(AuditFileDiff::effective_changed_lines)
                .sum();

            if bundle_lines <= diff_cap {
                if !current_files.is_empty() && current_diff_lines + bundle_lines > diff_cap {
                    flush_domain_shard(
                        &mut shards,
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
                    &mut shards,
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
                    shards.push(render_domain_shard(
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
                        rendered_cap,
                    ));
                }
            }
        }

        flush_domain_shard(
            &mut shards,
            &mut shard_seq,
            &mut current_crates,
            &mut current_files,
            &mut current_diff_lines,
        );
    }

    // 3. Always emit exactly 1 Global Cross-Tier Seam Shard (`seam:global`).
    let seam_shard =
        render_global_seam_shard(files, contract, diff_sketch, radar_findings, rendered_cap);
    shards.push(seam_shard);

    shards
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
            // Split an individual >1,800L file across its `-U3` hunks cleanly.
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
    rendered_cap: usize,
) -> AuditShard {
    let crate_set: BTreeSet<&str> = crates.iter().map(String::as_str).collect();
    let file_set: BTreeSet<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();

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

    // Section 1 (<= 40L): Header, Owner, Obligations & 0-Token Static Radar Hits.
    let mut sec1 = vec![
        format!("# Audit Shard `{shard_id}` (kind=domain, tier={tier_tag}, owner={owner_role})"),
        format!(
            "- crates: `{}` | files: `{}` | effective_diff_lines: `{effective_diff_lines}`",
            crates.join(", "),
            files.len()
        ),
        "## 1. Obligations & 0-Token Static Radar".to_string(),
    ];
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
    let sec1 = clamp_lines(sec1, 40);

    // Section 2 (<= 120L): Glean-Style Semantic Diff Sketch (zero duplicate source bodies!).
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
        sec2.push("- Diff Sketch: on-demand via MCP `lens(mode=\"diff_sketch\")`.".to_string());
    }
    let sec2 = clamp_lines(sec2, 120);

    // Section 3 (remaining budget up to `rendered_cap`): Hunk-Scoped `-U3` Diff annotated with 1-line enclosing header (NO `## 3B` dump!).
    let sec3_budget = rendered_cap.saturating_sub(sec1.len() + sec2.len());
    let mut sec3 = vec!["## 3. Hunk-Scoped Unified Diff (-U3, Zero Duplication)".to_string()];
    for f in &files {
        sec3.push(format!(
            "### `{}` (+{} / -{})",
            f.rel_path, f.added_lines, f.removed_lines
        ));
        if let Some(st) = store
            && let Ok(nodes) = st.list_file_nodes(&f.rel_path)
            && let Some(first_fn) = nodes.first()
        {
            sec3.push(format!("// primary symbol: {}", first_fn.signature));
        }
        for h in &f.hunks_u3 {
            for line in h.lines() {
                sec3.push(line.to_string());
            }
        }
        if sec3.len() >= sec3_budget {
            break;
        }
    }
    let sec3 = clamp_lines(sec3, sec3_budget);

    let mut all_lines = Vec::with_capacity(sec1.len() + sec2.len() + sec3.len());
    all_lines.extend(sec1);
    all_lines.extend(sec2);
    all_lines.extend(sec3);
    let final_lines = clamp_lines(all_lines, rendered_cap);
    let total_lines = final_lines.len();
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
        markdown: final_lines.join("\n"),
    }
}

fn render_global_seam_shard(
    files: &[AuditFileDiff],
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    rendered_cap: usize,
) -> AuditShard {
    let mut all_crates = BTreeSet::new();
    let mut all_files = Vec::new();
    for f in files {
        all_crates.insert(f.crate_name.clone());
        all_files.push(f.rel_path.clone());
    }

    let mut lines = vec![
        "# Audit Shard `seam:global` (kind=global_seam, tier=cross_tier, owner=seam)".to_string(),
        format!(
            "- touched_crates: `{}` | total_files: `{}`",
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

    let final_lines = clamp_lines(lines, rendered_cap);
    let total_lines = final_lines.len();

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
        markdown: final_lines.join("\n"),
    }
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

fn clamp_lines(mut lines: Vec<String>, max_lines: usize) -> Vec<String> {
    if lines.len() <= max_lines {
        return lines;
    }
    if max_lines == 0 {
        return Vec::new();
    }
    let omitted = lines.len().saturating_sub(max_lines - 1);
    lines.truncate(max_lines - 1);
    lines.push(format!(
        "... [{omitted} line(s) elided — use MCP `lens` for full hunk details]"
    ));
    lines
}
