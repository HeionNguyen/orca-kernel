use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use orca_intel::{StackedFactStore, compute_thin_slice};
use orca_types::{
    BudgetPolicy, ContractIR, NodeClass, OrcaError, OrcaResult, PushCapsule, StageContract,
    WorkspaceDagSnapshot, estimate_tokens, path_is_within,
};

/// Atomic semantic block that is either included whole or folded cleanly into a 1-line `lens` Pull Handle.
struct SemanticUnit {
    lines: Vec<String>,
    pull_handle: String,
}

/// Two-Tier Push Capsule Projector (`PC-AGC` Plane 3) using default `BudgetPolicy` with an explicit line cap.
pub fn project_push_capsule(
    contract: &ContractIR,
    stage_id: &str,
    store: &StackedFactStore,
    dag: Option<&WorkspaceDagSnapshot>,
    target_symbols: &[String],
    max_lines: usize,
) -> OrcaResult<PushCapsule> {
    let budgets = BudgetPolicy {
        capsule_soft_lines: max_lines.max(60),
        ..BudgetPolicy::default()
    };
    project_push_capsule_with_policy(
        contract,
        stage_id,
        store,
        dag,
        target_symbols,
        &budgets,
        Some(max_lines.max(60)),
    )
}

/// Semantic-Unit & Token-Budget Push Capsule Projector (`v0.5.0` — Axiom 5: Semantic Units over Syntactic Proxies).
///
/// Packages upstream `.mli` crate interfaces, target AST skeletons, and PLDI 2007 Thin Slices as atomic
/// semantic units bounded by BOTH `budgets.capsule_token_budget()` (proportional to `model_context_tokens`)
/// and `budgets.capsule_soft_lines`. Any unit that exceeds remaining token/line budget is folded cleanly
/// into a 1-line `orca-kernel lens` Pull Handle rather than slicing mid-function or mid-invariant.
pub fn project_push_capsule_with_policy(
    contract: &ContractIR,
    stage_id: &str,
    store: &StackedFactStore,
    dag: Option<&WorkspaceDagSnapshot>,
    target_symbols: &[String],
    budgets: &BudgetPolicy,
    max_lines_override: Option<usize>,
) -> OrcaResult<PushCapsule> {
    let stage = contract
        .stages
        .iter()
        .find(|s| s.stage_id == stage_id)
        .ok_or_else(|| {
            OrcaError::NotFound(format!(
                "stage '{stage_id}' not found in contract '{}'",
                contract.contract_id
            ))
        })?;

    let line_budget = max_lines_override
        .unwrap_or(budgets.capsule_soft_lines)
        .max(60);
    let token_budget = budgets.capsule_token_budget();
    let contract_hash = contract.contract_hash();
    let mut elided_semantic_units = 0usize;

    // Sections 1 & 4 are mandatory contract invariants & public oracles (never sliced mid-obligation).
    let sec1 = build_section_1_envelope(stage, &contract_hash);
    let sec4 = build_section_4_oracles_and_pull(stage);
    let mandatory_lines = sec1.len() + sec4.len();
    let mandatory_tokens = lines_tokens(&sec1) + lines_tokens(&sec4);

    let rem_lines = line_budget.saturating_sub(mandatory_lines);
    let rem_tokens = token_budget.saturating_sub(mandatory_tokens);

    // Allocate ~30% of remaining semantic budget to Section 2 (.mli upstream) and ~70% to Section 3 (skeleton + thin slice).
    let sec2_line_cap = (rem_lines * 30 / 100).max(6);
    let sec2_token_cap = (rem_tokens * 30 / 100).max(200);
    let sec2 = build_section_2_upstream_mli(
        stage,
        store,
        dag,
        sec2_line_cap,
        sec2_token_cap,
        &mut elided_semantic_units,
    )?;

    let sec3_line_cap = rem_lines.saturating_sub(sec2.len());
    let sec3_token_cap = rem_tokens.saturating_sub(lines_tokens(&sec2));
    let sec3 = build_section_3_skeleton_and_thin_slice(
        stage,
        store,
        target_symbols,
        sec3_line_cap,
        sec3_token_cap,
        &mut elided_semantic_units,
    )?;

    let mut all_lines = Vec::with_capacity(sec1.len() + sec2.len() + sec3.len() + sec4.len());
    all_lines.extend(sec1.iter().cloned());
    all_lines.extend(sec2.iter().cloned());
    all_lines.extend(sec3.iter().cloned());
    all_lines.extend(sec4.iter().cloned());

    let total_lines = all_lines.len();
    let markdown = all_lines.join("\n");
    let estimated_tokens = estimate_tokens(&markdown);

    Ok(PushCapsule {
        stage_id: stage.stage_id.clone(),
        contract_hash,
        max_lines_budget: line_budget,
        total_lines,
        envelope_lines: sec1.len(),
        upstream_interface_lines: sec2.len(),
        target_skeleton_slice_lines: sec3.len(),
        oracle_pull_lines: sec4.len(),
        estimated_tokens,
        token_budget,
        elided_semantic_units,
        markdown,
    })
}

fn build_section_1_envelope(stage: &StageContract, contract_hash: &str) -> Vec<String> {
    let mut lines = vec![
        format!("# Push Capsule: `{}` (crate `{}`)", stage.stage_id, stage.crate_name),
        format!(
            "- contract_hash: `{}` | wave: `{}` | tier: `{:?}`",
            &contract_hash[..16.min(contract_hash.len())],
            stage.wave_index,
            stage.tier
        ),
        format!("- objective: {}", stage.objective),
        format!(
            "- write_footprint (W_i): `{}`",
            stage.frame.write_footprint.join(", ")
        ),
        format!(
            "- read_footprint (R_i): `{}`",
            stage.frame.read_footprint.join(", ")
        ),
        format!(
            "- forbidden (X_i): `{}`",
            stage.frame.forbidden_footprint.join(", ")
        ),
        "## 1. Obligations & Guarantees".to_string(),
    ];
    for g in &stage.assume_guarantee.guarantees {
        lines.push(format!("- Guarantee: {g}"));
    }
    for obl in &stage.obligations {
        lines.push(format!(
            "- `{}` (oracle `{}`): {}",
            obl.obligation_id, obl.oracle_id, obl.description
        ));
    }
    lines
}

fn build_section_2_upstream_mli(
    stage: &StageContract,
    store: &StackedFactStore,
    dag: Option<&WorkspaceDagSnapshot>,
    max_lines: usize,
    max_tokens: usize,
    elided: &mut usize,
) -> OrcaResult<Vec<String>> {
    let header = vec!["## 2. Upstream Public Interfaces (.mli — Signatures Only)".to_string()];

    let upstream_crates: Vec<String> = match dag {
        Some(snapshot) => snapshot
            .nodes
            .iter()
            .find(|n| n.name == stage.crate_name)
            .map(|n| n.internal_deps.clone())
            .unwrap_or_default(),
        None => Vec::new(),
    };

    if upstream_crates.is_empty() {
        let mut out = header;
        out.push("- (no internal workspace upstream crates)".to_string());
        return Ok(out);
    }

    let per_crate_sig_cap = (max_lines.saturating_sub(2) / upstream_crates.len()).clamp(4, 48);
    let mut units = Vec::with_capacity(upstream_crates.len());
    for dep in &upstream_crates {
        let sigs = store.public_interface_mli(dep, per_crate_sig_cap)?;
        let mut unit_lines = vec![format!("### crate `{dep}` ({} pub signatures)", sigs.len())];
        for sig in &sigs {
            unit_lines.push(format!("  {sig}"));
        }
        units.push(SemanticUnit {
            lines: unit_lines,
            pull_handle: format!(
                "- crate `{dep}` ({} pub signatures) — pull via `orca-kernel lens --mode skeleton --query crates/{dep}/src/lib.rs`",
                sigs.len()
            ),
        });
    }

    Ok(pack_semantic_units(header, units, max_lines, max_tokens, elided))
}

fn build_section_3_skeleton_and_thin_slice(
    stage: &StageContract,
    store: &StackedFactStore,
    target_symbols: &[String],
    max_lines: usize,
    max_tokens: usize,
    elided: &mut usize,
) -> OrcaResult<Vec<String>> {
    let mut out = vec!["## 3. Target Hierarchical Skeleton & Thin Slice".to_string()];
    if max_lines <= 2 || max_tokens <= 40 {
        *elided += 1;
        out.push(format!(
            "- [skeleton & thin slice deferred to Pull Lens — use `orca-kernel lens --mode skeleton` for `{}`]",
            stage.crate_name
        ));
        return Ok(out);
    }

    let source_root = store.active_source_root();

    // Discover target .rs files inside write_footprint.
    let mut target_files = BTreeSet::new();
    for wf in &stage.frame.write_footprint {
        let full = source_root.join(wf);
        if full.is_file() && wf.ends_with(".rs") {
            target_files.insert(wf.clone());
        } else if full.is_dir() {
            collect_rs_under(source_root, &full, &mut target_files)?;
        }
    }

    let avail_lines = max_lines.saturating_sub(out.len());
    let avail_tokens = max_tokens.saturating_sub(lines_tokens(&out));
    let skel_line_cap = (avail_lines * 58 / 100).max(4);
    let skel_token_cap = (avail_tokens * 58 / 100).max(120);

    // Build atomic per-file AST skeleton units (never cut mid-impl or mid-struct!).
    let mut skel_units = Vec::new();
    for rel in &target_files {
        let file_skel = store.hierarchical_skeleton(rel)?;
        if file_skel.is_empty() {
            continue;
        }
        let item_count = file_skel.len();
        let mut unit_lines = Vec::with_capacity(item_count + 1);
        unit_lines.push(format!("### `{rel}`"));
        unit_lines.extend(file_skel);
        skel_units.push(SemanticUnit {
            lines: unit_lines,
            pull_handle: format!(
                "- `{rel}` ({item_count} AST items) — pull via `orca-kernel lens --mode skeleton --query {rel}`"
            ),
        });
    }
    let packed_skel = pack_semantic_units(Vec::new(), skel_units, skel_line_cap, skel_token_cap, elided);
    let skel_tokens = lines_tokens(&packed_skel);
    out.extend(packed_skel);

    // Resolve target symbols (explicitly requested OR top callables inside write_footprint).
    let mut resolved_targets = Vec::new();
    for sym in target_symbols {
        if let Some(node) = store.lookup_symbol(sym, 4)?.into_iter().find(|n| {
            stage
                .frame
                .write_footprint
                .iter()
                .any(|w| path_is_within(&n.rel_path, w))
        }) {
            resolved_targets.push(node);
        }
    }
    if resolved_targets.is_empty() {
        for rel in target_files.iter().take(2) {
            if let Some(callable) = store
                .list_file_nodes(rel)?
                .into_iter()
                .find(|n| n.node_class == NodeClass::Callable)
            {
                resolved_targets.push(callable);
                break;
            }
        }
    }

    if !resolved_targets.is_empty() {
        let slice_line_cap = max_lines.saturating_sub(out.len());
        let slice_token_cap = avail_tokens.saturating_sub(skel_tokens);
        let mut slice_units = Vec::new();
        for node in resolved_targets.iter().take(3) {
            if let Ok(src) = fs::read_to_string(source_root.join(&node.rel_path)) {
                let ts = compute_thin_slice(&src, node, 1);
                let mut unit_lines = vec![format!(
                    "- `{}` ({}:L{}..L{}, {}/{}L):",
                    ts.qualified_name,
                    ts.rel_path,
                    ts.start_line,
                    ts.end_line,
                    ts.slice_lines.len(),
                    ts.total_body_lines
                )];
                for sl in &ts.slice_lines {
                    unit_lines.push(format!("  L{:>4} | {}", sl.line_no, sl.text));
                }
                slice_units.push(SemanticUnit {
                    lines: unit_lines,
                    pull_handle: format!(
                        "- `{}` (`{}:L{}..L{}`, {} slice lines) — pull via `orca-kernel lens --mode thin_slice --query {}`",
                        ts.qualified_name,
                        ts.rel_path,
                        ts.start_line,
                        ts.end_line,
                        ts.slice_lines.len(),
                        ts.qualified_name
                    ),
                });
            }
        }
        let packed_slices = pack_semantic_units(
            vec!["### Thin Slice (PLDI 2007 Producer Lines)".to_string()],
            slice_units,
            slice_line_cap,
            slice_token_cap,
            elided,
        );
        out.extend(packed_slices);
    }

    Ok(out)
}

fn build_section_4_oracles_and_pull(stage: &StageContract) -> Vec<String> {
    let mut lines = vec!["## 4. Public Oracles & Unified Pull Lens".to_string()];
    for oracle in &stage.oracles {
        if !oracle.is_held_out {
            lines.push(format!(
                "- `{}` (timeout {}s): `{}`",
                oracle.oracle_id,
                oracle.timeout_secs,
                oracle.command.join(" ")
            ));
        }
    }
    lines.push("- Pull on-demand via `orca-kernel lens` (MCP or CLI):".to_string());
    lines.push("  - `lens --mode body --query Type::method` -> exact symbol body + line range".to_string());
    lines.push("  - `lens --mode callers --query Sym --inline 3` -> callers + +-3L inline".to_string());
    lines.push("  - `lens --mode thin_slice --query Sym --depth 2` -> expand producer slice".to_string());
    lines
}

/// Packs atomic `SemanticUnit` items within BOTH `max_lines` and `max_tokens`.
/// Never truncates midway through a semantic unit: either includes the whole unit or folds it
/// into its 1-line Pull Handle (`lens`) and increments `elided`.
fn pack_semantic_units(
    mut out: Vec<String>,
    units: Vec<SemanticUnit>,
    max_lines: usize,
    max_tokens: usize,
    elided: &mut usize,
) -> Vec<String> {
    let mut used_tokens = lines_tokens(&out);
    for unit in units {
        let unit_tokens = lines_tokens(&unit.lines);
        if out.len() + unit.lines.len() <= max_lines && used_tokens + unit_tokens <= max_tokens {
            out.extend(unit.lines);
            used_tokens += unit_tokens;
        } else {
            *elided += 1;
            let handle_tokens = estimate_tokens(&unit.pull_handle);
            if out.len() < max_lines && used_tokens + handle_tokens <= max_tokens {
                out.push(unit.pull_handle);
                used_tokens += handle_tokens;
            }
        }
    }
    out
}

fn lines_tokens(lines: &[String]) -> usize {
    lines.iter().map(|l| estimate_tokens(l) + 1).sum()
}

fn collect_rs_under(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> OrcaResult<()> {
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for e in fs::read_dir(dir)? {
        entries.push(e?);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let p = entry.path();
        if ft.is_dir() {
            if matches!(name_str.as_ref(), "target" | ".git" | "tests") {
                continue;
            }
            collect_rs_under(root, &p, out)?;
        } else if ft.is_file() && name_str.ends_with(".rs") {
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.to_string_lossy().into_owned());
            out.insert(rel);
        }
    }
    Ok(())
}
