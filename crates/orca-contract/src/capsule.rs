use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use orca_intel::{StackedFactStore, compute_thin_slice};
use orca_types::{
    ContractIR, MAX_PUSH_CAPSULE_LINES, NodeClass, OrcaError, OrcaResult, PushCapsule,
    StageContract, WorkspaceDagSnapshot, path_is_within,
};

const SEC1_ENVELOPE_BUDGET: usize = 50;
const SEC2_UPSTREAM_BUDGET: usize = 90;
const SEC3_TARGET_BUDGET: usize = 200;
const SEC4_ORACLE_BUDGET: usize = 60;

/// Two-Tier Push Capsule Projector (`PC-AGC` Plane 3).
///
/// Guarantees a hard ceiling of `<= 400` lines (`MAX_PUSH_CAPSULE_LINES`) so every worker reads
/// its complete contract + upstream `.mli` signatures + target `Type -> method` skeleton +
/// Thin Slice in ONE non-truncated read, eliminating Turn-0 Context Rot.
pub fn project_push_capsule(
    contract: &ContractIR,
    stage_id: &str,
    store: &StackedFactStore,
    dag: Option<&WorkspaceDagSnapshot>,
    target_symbols: &[String],
    max_lines: usize,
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

    let budget = max_lines.clamp(60, MAX_PUSH_CAPSULE_LINES);
    let contract_hash = contract.contract_hash();

    let sec1 = clamp_lines(build_section_1_envelope(stage, &contract_hash), SEC1_ENVELOPE_BUDGET);
    let sec2 = clamp_lines(
        build_section_2_upstream_mli(stage, store, dag)?,
        SEC2_UPSTREAM_BUDGET,
    );
    let sec3 = clamp_lines(
        build_section_3_skeleton_and_thin_slice(stage, store, target_symbols)?,
        SEC3_TARGET_BUDGET,
    );
    let sec4 = clamp_lines(build_section_4_oracles_and_pull(stage), SEC4_ORACLE_BUDGET);

    let mut all_lines = Vec::with_capacity(budget);
    all_lines.extend(sec1.iter().cloned());
    all_lines.extend(sec2.iter().cloned());
    all_lines.extend(sec3.iter().cloned());
    all_lines.extend(sec4.iter().cloned());

    // Final hard ceiling enforcement (`total_lines <= budget <= 400`).
    let final_lines = clamp_lines(all_lines, budget);
    let total_lines = final_lines.len();
    let markdown = final_lines.join("\n");

    Ok(PushCapsule {
        stage_id: stage.stage_id.clone(),
        contract_hash,
        max_lines_budget: budget,
        total_lines,
        envelope_lines: sec1.len(),
        upstream_interface_lines: sec2.len(),
        target_skeleton_slice_lines: sec3.len(),
        oracle_pull_lines: sec4.len(),
        markdown,
    })
}

fn build_section_1_envelope(stage: &StageContract, contract_hash: &str) -> Vec<String> {
    let mut lines = vec![
        format!("# Push Capsule: `{}` (crate `{}`)", stage.stage_id, stage.crate_name),
        format!("- contract_hash: `{}` | wave: `{}` | tier: `{:?}`", &contract_hash[..16.min(contract_hash.len())], stage.wave_index, stage.tier),
        format!("- objective: {}", stage.objective),
        format!("- write_footprint (W_i): `{}`", stage.frame.write_footprint.join(", ")),
        format!("- read_footprint (R_i): `{}`", stage.frame.read_footprint.join(", ")),
        format!("- forbidden (X_i): `{}`", stage.frame.forbidden_footprint.join(", ")),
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
) -> OrcaResult<Vec<String>> {
    let mut lines = vec!["## 2. Upstream Public Interfaces (.mli — Signatures Only)".to_string()];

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
        lines.push("- (no internal workspace upstream crates)".to_string());
        return Ok(lines);
    }

    let per_crate_cap = (SEC2_UPSTREAM_BUDGET.saturating_sub(4) / upstream_crates.len()).max(8);
    for dep in &upstream_crates {
        let sigs = store.public_interface_mli(dep, per_crate_cap)?;
        lines.push(format!("### crate `{dep}` ({} pub signatures)", sigs.len()));
        for sig in sigs {
            lines.push(format!("  {sig}"));
        }
    }
    Ok(lines)
}

fn build_section_3_skeleton_and_thin_slice(
    stage: &StageContract,
    store: &StackedFactStore,
    target_symbols: &[String],
) -> OrcaResult<Vec<String>> {
    let mut lines = vec!["## 3. Target Hierarchical Skeleton & Thin Slice".to_string()];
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

    // Reserve ~110L for Hierarchical Skeleton and ~85L for Thin Slices.
    let skel_budget = 110usize;
    let mut skel_lines = Vec::new();
    for rel in &target_files {
        let file_skel = store.hierarchical_skeleton(rel)?;
        if file_skel.is_empty() {
            continue;
        }
        skel_lines.push(format!("### `{rel}`"));
        skel_lines.extend(file_skel);
        if skel_lines.len() >= skel_budget {
            break;
        }
    }
    lines.extend(clamp_lines(skel_lines, skel_budget));

    // Resolve target symbols (explicitly requested OR top callable inside write_footprint).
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
        let mut slice_block = vec!["### Thin Slice (PLDI 2007 Producer Lines)".to_string()];
        for node in resolved_targets.iter().take(2) {
            if let Ok(src) = fs::read_to_string(source_root.join(&node.rel_path)) {
                let ts = compute_thin_slice(&src, node, 1);
                slice_block.push(format!(
                    "- `{}` ({}:L{}..L{}, {}/{}L):",
                    ts.qualified_name,
                    ts.rel_path,
                    ts.start_line,
                    ts.end_line,
                    ts.slice_lines.len(),
                    ts.total_body_lines
                ));
                for sl in ts.slice_lines.iter().take(30) {
                    slice_block.push(format!("  L{:>4} | {}", sl.line_no, sl.text));
                }
            }
        }
        lines.extend(clamp_lines(slice_block, 85));
    }

    Ok(lines)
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
    lines.push("- Pull on-demand via MCP `lens` (never dump full files):".to_string());
    lines.push("  - `lens(mode=\"symbol\", query=\"Type::method\")` -> exact body + line range".to_string());
    lines.push("  - `lens(mode=\"callers\", query=\"Sym\", context_lines=3)` -> callers + +-3L inline".to_string());
    lines.push("  - `lens(mode=\"thin_slice\", query=\"Sym\", depth=2)` -> expand thin slice".to_string());
    lines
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
        "... [{omitted} line(s) elided — use MCP `lens` to pull on demand]"
    ));
    lines
}
