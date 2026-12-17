use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use orca_intel::StackedFactStore;
use orca_types::{
    AuditFileDiff, AuditShard, AuditShardKind, ContractIR, MAX_AUDIT_SHARD_DIFF_LINES,
    MAX_AUDIT_SHARD_RENDERED_LINES, OrcaError, OrcaResult, RadarFinding, SemanticDiffSketch,
    path_is_within,
};

/// Classifies `(tier_tag, owner_role)` from crate name & relative path.
///
/// Permanently eliminates the `v1.4.0` bug where missing `tier_tag` caused every backend/UI shard
/// to collapse to `Owner: core`.
pub fn classify_crate_tier_and_owner(crate_name: &str, rel_path: &str) -> (String, String) {
    if crate_name.ends_with("-ui")
        || crate_name.ends_with("-ui-kit")
        || crate_name.ends_with("-workspace")
        || rel_path.contains("-ui/")
        || rel_path.contains("-workspace/")
    {
        return ("ui".to_string(), "frontend".to_string());
    }
    if crate_name.ends_with("-app") || rel_path.contains("-app/") {
        return ("glue".to_string(), "core".to_string());
    }
    if crate_name.ends_with("-core")
        || crate_name.ends_with("-protocol")
        || crate_name.ends_with("-types")
        || crate_name == "root"
    {
        return ("shared".to_string(), "core".to_string());
    }
    ("backend".to_string(), "backend".to_string())
}

/// Parses a real `git diff -U3 --no-color <base_ref>..<head_ref>` into per-file `-U3` hunks.
pub fn parse_git_diff_u3(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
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
    Ok(parse_unified_diff_text(&text))
}

/// Parses raw unified diff (`-U3`) text into structured `AuditFileDiff` entries.
pub fn parse_unified_diff_text(diff_text: &str) -> Vec<AuditFileDiff> {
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
            let (tier_tag, _owner) = classify_crate_tier_and_owner(&crate_name, &rel);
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

/// Directed Obligation Audit Sharder (`S-VAA` Block 5 — Compositional Diff-Sketch Audit).
///
/// Eliminates the `28,258L` monolithic backend shard collapse of `v1.4.0`:
/// - Never merges unrelated crates via undirected Cargo DAG connected components.
/// - Preserves Crate-Atomic Cohesion (`src/ + tests/` kept together) while bin-packing within
///   `(tier_tag, owner_role)` under the hard `<= 1,800L` effective diff cap (`< 2,000L` rendered).
/// - Automatically splits any single oversized crate along clean file/hunk boundaries so NO shard
///   ever exceeds `MAX_AUDIT_SHARD_RENDERED_LINES`.
/// - Emits `0` duplicate `## 3B` enclosing bodies (uses `-U3` hunks + 1-line enclosing headers).
/// - Always emits `1` dedicated Global Cross-Tier Seam Shard (`seam:global`).
pub fn partition_directed_audit_shards(
    files: &[AuditFileDiff],
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
    store: Option<&StackedFactStore>,
    max_diff_lines: usize,
) -> Vec<AuditShard> {
    let diff_cap = max_diff_lines.clamp(200, MAX_AUDIT_SHARD_DIFF_LINES);

    // 1. Group files into Crate-Atomic Bundles keyed by `(tier_tag, owner_role, crate_name)`.
    let mut by_tier_crate: BTreeMap<(String, String, String), Vec<AuditFileDiff>> = BTreeMap::new();
    for f in files {
        let (tier_tag, owner_role) = classify_crate_tier_and_owner(&f.crate_name, &f.rel_path);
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
            );
            shards.push(shard);
            *current_diff_lines = 0;
        };

        for (krate, kfiles) in crate_bundles {
            let bundle_lines: usize = kfiles.iter().map(AuditFileDiff::effective_changed_lines).sum();

            if bundle_lines <= diff_cap {
                // Keep the entire crate (src/ + tests/) atomic!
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
                // Flush open shard before splitting an oversized single crate along file/hunk boundaries.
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

    // 3. Always emit exactly 1 Global Cross-Tier Seam Shard (`seam:global`, <= MAX_AUDIT_SHARD_RENDERED_LINES).
    let seam_shard = render_global_seam_shard(files, contract, diff_sketch, radar_findings);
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

    // Section 3 (<= 1,800L): Hunk-Scoped `-U3` Diff annotated with 1-line enclosing header (NO `## 3B` dump!).
    let sec3_budget = MAX_AUDIT_SHARD_RENDERED_LINES.saturating_sub(sec1.len() + sec2.len());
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
    let final_lines = clamp_lines(all_lines, MAX_AUDIT_SHARD_RENDERED_LINES);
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
        max_lines_budget: MAX_AUDIT_SHARD_RENDERED_LINES,
        markdown: final_lines.join("\n"),
    }
}

fn render_global_seam_shard(
    files: &[AuditFileDiff],
    contract: Option<&ContractIR>,
    diff_sketch: Option<&SemanticDiffSketch>,
    radar_findings: &[RadarFinding],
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

    let final_lines = clamp_lines(lines, MAX_AUDIT_SHARD_RENDERED_LINES);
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
        max_lines_budget: MAX_AUDIT_SHARD_RENDERED_LINES,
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
