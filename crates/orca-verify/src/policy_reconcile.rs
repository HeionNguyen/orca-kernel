use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use orca_intel::{WorkspaceDag, compute_workspace_members_sha256};
use orca_types::{
    OrcaError, OrcaResult, PolicyDriftFinding, PolicyDriftReport, PolicyLockSummary,
    PolicyLockfile, PolicyReconcileReport, RadarClass, RadarPolicy, ReconcileItem,
    ReconcileQuadrant, RustWorkspaceFacts, WorkspacePolicy, glob_match, now_epoch_ms, sha256_str,
};

use crate::radar::{scan_cargo_dag_boundaries, scan_workspace_paths_with_policy};

/// Trusted Computing Base (TCB) 4-Quadrant Epistemic Policy Proof-Checker ($\mathcal{R} \bowtie \mathcal{S}$).
///
/// Cross-checks a declarative `WorkspacePolicy` (sourced from `AGENTS.md` / `docs/` / human) against
/// live Rust compiler ground truth (`RustWorkspaceFacts` + `ra_ap_syntax` CST) and classifies every
/// crate, rule, entrypoint, invariant, and normative source into:
/// - `Q1 Verified` ($\mathcal{R} \cap \mathcal{S}$)
/// - `Q2a PlannedGuard` ($\mathcal{S} \setminus \mathcal{R}$, forward-looking guard for planned crate/dep)
/// - `Q2b LegacyDebt` ($\mathcal{S} \setminus \mathcal{R}$, existing debt in current source)
/// - `Q3 UncoveredReality` ($\mathcal{R} \setminus \mathcal{S}$, live workspace entity missing explicit policy)
/// - `Q4 HardConflict` ($\mathcal{R} \bot \mathcal{S}$, direct architectural contradiction blocking lock)
pub fn reconcile_policy_against_rust_facts(
    repo: &Path,
    policy: &WorkspacePolicy,
    policy_path: Option<&Path>,
    facts: &RustWorkspaceFacts,
) -> OrcaResult<PolicyReconcileReport> {
    let policy_sha256 = match policy_path {
        Some(p) if p.is_file() => sha256_str(&fs::read_to_string(p)?),
        _ => sha256_str(&policy.to_toml_string()?),
    };

    let mut items: Vec<ReconcileItem> = Vec::new();

    // 1. Topology coverage: match live workspace crates against explicit `topology.rules`.
    let mut matched_rule_indices: BTreeSet<usize> = BTreeSet::new();
    for node in &facts.dag.nodes {
        let synthetic_src = if node.root_rel == "." {
            "src/lib.rs".to_string()
        } else {
            format!("{}/src/lib.rs", node.root_rel)
        };
        let mut hit_idx: Option<usize> = None;
        for (idx, rule) in policy.topology.rules.iter().enumerate() {
            let crate_hit = rule
                .crate_patterns
                .iter()
                .any(|pat| glob_match(pat, &node.name));
            let path_hit = rule.path_patterns.iter().any(|pat| {
                glob_match(pat, &node.root_rel) || glob_match(pat, &synthetic_src)
            });
            if crate_hit || path_hit {
                hit_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = hit_idx {
            matched_rule_indices.insert(idx);
            let rule = &policy.topology.rules[idx];
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::Verified,
                category: "topology".to_string(),
                subject: node.name.clone(),
                rule_id: None,
                provenance: rule.provenance.clone(),
                detail: format!(
                    "crate `{}` matched explicit tier `{}` (owner `{}`)",
                    node.name, rule.tier_tag, rule.owner_role
                ),
                remediation: String::new(),
            });
        } else if !policy.topology.rules.is_empty() {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::UncoveredReality,
                category: "topology".to_string(),
                subject: node.name.clone(),
                rule_id: None,
                provenance: None,
                detail: format!(
                    "live workspace crate `{}` (`{}`) fell through to default_tier `{}` without an explicit topology rule",
                    node.name, node.root_rel, policy.topology.default_tier
                ),
                remediation: format!(
                    "Add an explicit [[topology.rules]] entry covering `{}` (or document it under default_tier `{}`)",
                    node.name, policy.topology.default_tier
                ),
            });
        }
    }

    // Check for forward-looking topology rules that match 0 live crates/files yet (Q2a PlannedGuard).
    for (idx, rule) in policy.topology.rules.iter().enumerate() {
        if matched_rule_indices.contains(&idx) {
            continue;
        }
        let any_doc_or_file = rule.path_patterns.iter().any(|pat| {
            let clean = pat.trim_end_matches("/**").trim_end_matches("/*");
            !clean.contains('*') && repo.join(clean).exists()
        });
        if any_doc_or_file {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::Verified,
                category: "topology".to_string(),
                subject: format!("tier:{}", rule.tier_tag),
                rule_id: None,
                provenance: rule.provenance.clone(),
                detail: format!(
                    "topology rule for tier `{}` matches existing workspace path(s)",
                    rule.tier_tag
                ),
                remediation: String::new(),
            });
        } else {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::PlannedGuard,
                category: "topology".to_string(),
                subject: format!("tier:{}", rule.tier_tag),
                rule_id: None,
                provenance: rule.provenance.clone(),
                detail: format!(
                    "topology rule for tier `{}` matches 0 current crates/paths; preserved as forward-looking guard",
                    rule.tier_tag
                ),
                remediation: "Keep if this tier is planned for an upcoming slice; otherwise tighten crate/path patterns".to_string(),
            });
        }
    }

    // 2. Cargo DAG Boundary Reconciliation (`policy.radar.cargo_boundaries`).
    let dag_hits = scan_cargo_dag_boundaries(&facts.dag, policy);
    let mut violated_boundary_rules: BTreeSet<String> = BTreeSet::new();
    for hit in &dag_hits {
        violated_boundary_rules.insert(hit.rule_id.clone());
        items.push(ReconcileItem {
            quadrant: ReconcileQuadrant::HardConflict,
            category: "cargo_boundary".to_string(),
            subject: hit.rel_path.clone(),
            rule_id: Some(hit.rule_id.clone()),
            provenance: None,
            detail: hit.message.clone(),
            remediation: "Remove the forbidden dependency from Cargo.toml OR revise the architectural boundary rule after owner arbitration".to_string(),
        });
    }

    let all_live_deps: BTreeSet<String> = facts
        .dag
        .nodes
        .iter()
        .flat_map(|n| n.external_deps.iter().chain(n.internal_deps.iter()))
        .cloned()
        .collect();
    let live_tiers: BTreeSet<String> = facts
        .dag
        .nodes
        .iter()
        .map(|n| policy.topology.classify(&n.name, &n.root_rel).0)
        .collect();

    for rule in &policy.radar.cargo_boundaries {
        // Flag any forbidden_crates that do not yet exist in the workspace as Q2a PlannedGuard (valid & preserved!).
        for fc in &rule.forbidden_crates {
            let fc_clean = fc.trim_end_matches("::");
            let present = all_live_deps.iter().any(|d| {
                glob_match(fc_clean, d)
                    || glob_match(fc_clean, &d.replace('-', "_"))
                    || glob_match(&fc_clean.replace('_', "-"), d)
            });
            if !present {
                items.push(ReconcileItem {
                    quadrant: ReconcileQuadrant::PlannedGuard,
                    category: "cargo_boundary".to_string(),
                    subject: format!("dep:{fc_clean}"),
                    rule_id: Some(rule.rule_id.clone()),
                    provenance: rule.provenance.clone(),
                    detail: format!(
                        "forbidden crate `{fc_clean}` in rule `{}` is not yet present in workspace Cargo.toml; retained as forward-looking guard",
                        rule.rule_id
                    ),
                    remediation: String::new(),
                });
            }
        }

        if !violated_boundary_rules.contains(&rule.rule_id) {
            let from_exists = rule.from_tiers.iter().any(|t| live_tiers.contains(t));
            if from_exists {
                items.push(ReconcileItem {
                    quadrant: ReconcileQuadrant::Verified,
                    category: "cargo_boundary".to_string(),
                    subject: rule.rule_id.clone(),
                    rule_id: Some(rule.rule_id.clone()),
                    provenance: rule.provenance.clone(),
                    detail: format!(
                        "Cargo DAG boundary `{}` verified with 0 violations across {} crates",
                        rule.rule_id,
                        facts.dag.nodes.len()
                    ),
                    remediation: String::new(),
                });
            } else {
                items.push(ReconcileItem {
                    quadrant: ReconcileQuadrant::PlannedGuard,
                    category: "cargo_boundary".to_string(),
                    subject: rule.rule_id.clone(),
                    rule_id: Some(rule.rule_id.clone()),
                    provenance: rule.provenance.clone(),
                    detail: format!(
                        "Cargo DAG boundary `{}` targets tier(s) {:?} not yet present in workspace; preserved as planned guard",
                        rule.rule_id, rule.from_tiers
                    ),
                    remediation: String::new(),
                });
            }
        }
    }

    // 3. Entrypoint Line-Limit Reconciliation (`policy.radar.entrypoint_limits`).
    for lim in &policy.radar.entrypoint_limits {
        let matched: Vec<_> = facts
            .entrypoints
            .iter()
            .filter(|ep| glob_match(&lim.path_pattern, &ep.rel_path))
            .collect();
        if matched.is_empty() {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::PlannedGuard,
                category: "entrypoint_limit".to_string(),
                subject: lim.path_pattern.clone(),
                rule_id: Some("RADAR-ENTRYPOINT-BLOAT".to_string()),
                provenance: lim.provenance.clone(),
                detail: format!(
                    "entrypoint limit `{}` (<= {} lines) matches 0 current entrypoints; retained as planned guard",
                    lim.path_pattern, lim.max_lines
                ),
                remediation: String::new(),
            });
        } else {
            for ep in matched {
                if ep.line_count <= lim.max_lines {
                    items.push(ReconcileItem {
                        quadrant: ReconcileQuadrant::Verified,
                        category: "entrypoint_limit".to_string(),
                        subject: ep.rel_path.clone(),
                        rule_id: Some("RADAR-ENTRYPOINT-BLOAT".to_string()),
                        provenance: lim.provenance.clone(),
                        detail: format!(
                            "entrypoint `{}` is {} lines (<= {} limit)",
                            ep.rel_path, ep.line_count, lim.max_lines
                        ),
                        remediation: String::new(),
                    });
                } else {
                    items.push(ReconcileItem {
                        quadrant: ReconcileQuadrant::LegacyDebt,
                        category: "entrypoint_limit".to_string(),
                        subject: ep.rel_path.clone(),
                        rule_id: Some("RADAR-ENTRYPOINT-BLOAT".to_string()),
                        provenance: lim.provenance.clone(),
                        detail: format!(
                            "entrypoint `{}` is {} lines, exceeding policy limit of {} lines",
                            ep.rel_path, ep.line_count, lim.max_lines
                        ),
                        remediation: format!(
                            "Refactor `{}` below {} lines or adjust entrypoint_limits if intentional",
                            ep.rel_path, lim.max_lines
                        ),
                    });
                }
            }
        }
    }

    // 4. CST Source Invariants Reconciliation (`ra_ap_syntax` across workspace `src/**/*.rs`).
    let prod_rs_paths = collect_workspace_src_rs_files(repo, &facts.dag)?;
    let cst_policy = RadarPolicy {
        entrypoint_limits: Vec::new(),
        check_wildcard_arms: false,
        ..policy.radar.clone()
    };
    let cst_hits = scan_workspace_paths_with_policy(repo, &prod_rs_paths, &cst_policy)?;
    let mut cst_boundary_conflicts = 0usize;
    let mut cst_legacy_debt = 0usize;
    for hit in cst_hits {
        if hit.class == RadarClass::ScopeOrBoundaryBreach {
            cst_boundary_conflicts += 1;
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::HardConflict,
                category: "cst_invariant".to_string(),
                subject: format!("{}:{}", hit.rel_path, hit.line),
                rule_id: Some(hit.rule_id),
                provenance: None,
                detail: hit.message,
                remediation: "Remove forbidden CST import or resolve boundary contradiction before locking policy".to_string(),
            });
        } else {
            cst_legacy_debt += 1;
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::LegacyDebt,
                category: "cst_invariant".to_string(),
                subject: format!("{}:{}", hit.rel_path, hit.line),
                rule_id: Some(hit.rule_id),
                provenance: None,
                detail: hit.message,
                remediation: "Address existing production invariant debt in an upcoming slice".to_string(),
            });
        }
    }
    if cst_boundary_conflicts == 0 && !policy.radar.forbidden_imports.is_empty() {
        items.push(ReconcileItem {
            quadrant: ReconcileQuadrant::Verified,
            category: "cst_invariant".to_string(),
            subject: "forbidden_imports".to_string(),
            rule_id: Some("RADAR-LAYER-INVERSION".to_string()),
            provenance: None,
            detail: format!(
                "all {} CST forbidden_imports rules verified clean across {} Rust source files",
                policy.radar.forbidden_imports.len(),
                prod_rs_paths.len()
            ),
            remediation: String::new(),
        });
    }
    if cst_legacy_debt == 0 && policy.radar.check_prod_panics {
        items.push(ReconcileItem {
            quadrant: ReconcileQuadrant::Verified,
            category: "cst_invariant".to_string(),
            subject: "prod_invariants".to_string(),
            rule_id: Some("RADAR-PROD-PANIC".to_string()),
            provenance: None,
            detail: format!(
                "zero production panic/unsafe-RT CST findings across {} Rust source files",
                prod_rs_paths.len()
            ),
            remediation: String::new(),
        });
    }

    // 5. Cross-check Cargo `[workspace.lints]` consistency.
    if policy.sources.inherit_cargo_workspace_lints {
        let cargo_denies_panics = facts.workspace_lints.deny_unwrap_used
            || facts.workspace_lints.deny_expect_used
            || facts.workspace_lints.deny_panic;
        if cargo_denies_panics {
            if policy.radar.check_prod_panics {
                items.push(ReconcileItem {
                    quadrant: ReconcileQuadrant::Verified,
                    category: "workspace_lints".to_string(),
                    subject: "Cargo.toml#workspace.lints".to_string(),
                    rule_id: Some("RADAR-PROD-PANIC".to_string()),
                    provenance: Some("Cargo.toml#workspace.lints".to_string()),
                    detail: "policy.radar.check_prod_panics aligns with root Cargo.toml [workspace.lints.clippy] panic denies".to_string(),
                    remediation: String::new(),
                });
            } else {
                items.push(ReconcileItem {
                    quadrant: ReconcileQuadrant::HardConflict,
                    category: "workspace_lints".to_string(),
                    subject: "Cargo.toml#workspace.lints".to_string(),
                    rule_id: Some("RADAR-PROD-PANIC".to_string()),
                    provenance: Some("Cargo.toml#workspace.lints".to_string()),
                    detail: "root Cargo.toml denies panics in [workspace.lints.clippy], but policy sets radar.check_prod_panics = false".to_string(),
                    remediation: "Set radar.check_prod_panics = true to stay consistent with Cargo.toml [workspace.lints]".to_string(),
                });
            }
        }
    }

    // 6. Normative Source Documents Reconciliation (`[sources]`).
    let mut declared_sources: BTreeSet<String> = BTreeSet::new();
    for rel in policy
        .sources
        .normative_docs
        .iter()
        .chain(policy.sources.gate_scripts.iter())
    {
        declared_sources.insert(rel.clone());
        if repo.join(rel).is_file() {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::Verified,
                category: "sources".to_string(),
                subject: rel.clone(),
                rule_id: None,
                provenance: Some(rel.clone()),
                detail: format!("tracked normative source `{rel}` exists on disk"),
                remediation: String::new(),
            });
        } else {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::LegacyDebt,
                category: "sources".to_string(),
                subject: rel.clone(),
                rule_id: None,
                provenance: Some(rel.clone()),
                detail: format!("declared normative source `{rel}` does not exist on disk"),
                remediation: format!("Update [sources] or restore missing file `{rel}`"),
            });
        }
    }
    for doc in &facts.normative_docs {
        let is_high_signal_constitution = doc.rel_path == "AGENTS.md"
            || doc.rel_path == "ARCHITECTURE.md"
            || doc.kind == "gate_script";
        if is_high_signal_constitution && !declared_sources.contains(&doc.rel_path) {
            items.push(ReconcileItem {
                quadrant: ReconcileQuadrant::UncoveredReality,
                category: "sources".to_string(),
                subject: doc.rel_path.clone(),
                rule_id: None,
                provenance: None,
                detail: format!(
                    "constitutional document/script `{}` exists in repository but is not tracked in [sources]",
                    doc.rel_path
                ),
                remediation: format!(
                    "Add `{}` under [sources] so `.orca/policy.lock` detects future architectural drift",
                    doc.rel_path
                ),
            });
        }
    }

    let verified_count = items
        .iter()
        .filter(|i| i.quadrant == ReconcileQuadrant::Verified)
        .count();
    let planned_guard_count = items
        .iter()
        .filter(|i| i.quadrant == ReconcileQuadrant::PlannedGuard)
        .count();
    let legacy_debt_count = items
        .iter()
        .filter(|i| i.quadrant == ReconcileQuadrant::LegacyDebt)
        .count();
    let uncovered_reality_count = items
        .iter()
        .filter(|i| i.quadrant == ReconcileQuadrant::UncoveredReality)
        .count();
    let hard_conflict_count = items
        .iter()
        .filter(|i| i.quadrant == ReconcileQuadrant::HardConflict)
        .count();

    Ok(PolicyReconcileReport {
        policy_path: policy_path.map(|p| p.display().to_string()),
        policy_sha256,
        ratifiable: hard_conflict_count == 0,
        verified_count,
        planned_guard_count,
        legacy_debt_count,
        uncovered_reality_count,
        hard_conflict_count,
        items,
    })
}

/// Stamps a deterministic cryptographic `.orca/policy.lock` after verifying `report.ratifiable == true`.
pub fn build_policy_lockfile(
    repo: &Path,
    policy: &WorkspacePolicy,
    policy_path: &Path,
    facts: &RustWorkspaceFacts,
    report: &PolicyReconcileReport,
) -> OrcaResult<PolicyLockfile> {
    if !report.ratifiable {
        return Err(OrcaError::Validation(format!(
            "cannot lock policy '{}': reconciliation found {} Q4 HardConflict(s)",
            policy_path.display(),
            report.hard_conflict_count
        )));
    }

    let policy_rel = policy_path
        .strip_prefix(repo)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| policy_path.display().to_string());

    let mut spec_sources_sha256: BTreeMap<String, String> = BTreeMap::new();
    let mut tracked_paths: BTreeSet<String> = policy
        .sources
        .normative_docs
        .iter()
        .chain(policy.sources.gate_scripts.iter())
        .cloned()
        .collect();
    // Always drift-monitor `AGENTS.md` if present on disk, even if omitted from `[sources]`.
    if repo.join("AGENTS.md").is_file() {
        tracked_paths.insert("AGENTS.md".to_string());
    }

    for rel in tracked_paths {
        let abs = repo.join(&rel);
        if abs.is_file() {
            let raw = fs::read_to_string(&abs)?;
            spec_sources_sha256.insert(rel, sha256_str(&raw));
        }
    }

    Ok(PolicyLockfile {
        schema_version: 1,
        policy_path: policy_rel,
        policy_sha256: report.policy_sha256.clone(),
        workspace_members_sha256: facts.workspace_members_sha256.clone(),
        cargo_toml_sha256: facts.cargo_toml_sha256.clone(),
        spec_sources_sha256,
        reconcile_summary: PolicyLockSummary {
            verified_count: report.verified_count,
            planned_guard_count: report.planned_guard_count,
            legacy_debt_count: report.legacy_debt_count,
            uncovered_reality_count: report.uncovered_reality_count,
            hard_conflict_count: report.hard_conflict_count,
        },
        locked_at_ms: now_epoch_ms(),
    })
}

/// Continuous Drift Gate (`orca-kernel policy check`): verifies `.orca/policy.lock` against live
/// `policy.toml`, `Cargo.toml`, workspace crate membership, and tracked normative docs (`AGENTS.md` / `docs/`).
pub fn check_policy_drift(
    repo: &Path,
    policy_path: &Path,
    lock_path: &Path,
) -> OrcaResult<PolicyDriftReport> {
    let lock_s = lock_path.display().to_string();
    let pol_s = policy_path.display().to_string();

    if !lock_path.is_file() {
        return Ok(PolicyDriftReport {
            fresh: false,
            lockfile_path: lock_s,
            policy_path: pol_s,
            findings: vec![PolicyDriftFinding {
                kind: "lockfile_missing".to_string(),
                target: lock_path.display().to_string(),
                expected_sha256: None,
                actual_sha256: None,
                detail: "policy lockfile does not exist; run `orca-kernel policy lock` after reconciliation".to_string(),
            }],
        });
    }

    let lock: PolicyLockfile = serde_json::from_str(&fs::read_to_string(lock_path)?)?;
    let mut findings = Vec::new();

    // 1. Check policy file hash.
    if policy_path.is_file() {
        let live_pol_sha = sha256_str(&fs::read_to_string(policy_path)?);
        if live_pol_sha != lock.policy_sha256 {
            findings.push(PolicyDriftFinding {
                kind: "policy_modified".to_string(),
                target: policy_path.display().to_string(),
                expected_sha256: Some(lock.policy_sha256.clone()),
                actual_sha256: Some(live_pol_sha),
                detail: "policy manifest changed since last `policy lock`; re-run `policy reconcile` & `policy lock`".to_string(),
            });
        }
    } else {
        findings.push(PolicyDriftFinding {
            kind: "policy_modified".to_string(),
            target: policy_path.display().to_string(),
            expected_sha256: Some(lock.policy_sha256.clone()),
            actual_sha256: None,
            detail: "policy manifest referenced by lockfile is missing".to_string(),
        });
    }

    // 2. Check root Cargo.toml hash & workspace member set.
    let root_cargo = repo.join("Cargo.toml");
    if let Some(expected_cargo_sha) = &lock.cargo_toml_sha256 {
        if root_cargo.is_file() {
            let live_cargo_sha = sha256_str(&fs::read_to_string(&root_cargo)?);
            if &live_cargo_sha != expected_cargo_sha {
                findings.push(PolicyDriftFinding {
                    kind: "cargo_toml_changed".to_string(),
                    target: "Cargo.toml".to_string(),
                    expected_sha256: Some(expected_cargo_sha.clone()),
                    actual_sha256: Some(live_cargo_sha),
                    detail: "root Cargo.toml changed since last `policy lock`".to_string(),
                });
            }
        } else {
            findings.push(PolicyDriftFinding {
                kind: "cargo_toml_changed".to_string(),
                target: "Cargo.toml".to_string(),
                expected_sha256: Some(expected_cargo_sha.clone()),
                actual_sha256: None,
                detail: "root Cargo.toml is missing".to_string(),
            });
        }
    }

    if root_cargo.is_file() {
        let live_dag = WorkspaceDag::load_from_cargo_metadata(repo)?;
        let live_members_sha = compute_workspace_members_sha256(&live_dag);
        if live_members_sha != lock.workspace_members_sha256 {
            findings.push(PolicyDriftFinding {
                kind: "workspace_members_changed".to_string(),
                target: "Cargo.toml#workspace.members".to_string(),
                expected_sha256: Some(lock.workspace_members_sha256.clone()),
                actual_sha256: Some(live_members_sha),
                detail: "Cargo workspace member crates changed since last `policy lock`; re-run `policy reconcile`".to_string(),
            });
        }
    }

    // 3. Check tracked normative specification documents (`AGENTS.md`, `docs/*`, gate scripts).
    for (rel, expected_sha) in &lock.spec_sources_sha256 {
        let abs = repo.join(rel);
        if !abs.is_file() {
            findings.push(PolicyDriftFinding {
                kind: "spec_source_missing".to_string(),
                target: rel.clone(),
                expected_sha256: Some(expected_sha.clone()),
                actual_sha256: None,
                detail: format!("tracked normative source `{rel}` was removed"),
            });
            continue;
        }
        let live_sha = sha256_str(&fs::read_to_string(&abs)?);
        if &live_sha != expected_sha {
            findings.push(PolicyDriftFinding {
                kind: "spec_source_modified".to_string(),
                target: rel.clone(),
                expected_sha256: Some(expected_sha.clone()),
                actual_sha256: Some(live_sha),
                detail: format!(
                    "normative source `{rel}` changed since last `policy lock`; check for architectural rule updates"
                ),
            });
        }
    }

    Ok(PolicyDriftReport {
        fresh: findings.is_empty(),
        lockfile_path: lock_s,
        policy_path: pol_s,
        findings,
    })
}

fn collect_workspace_src_rs_files(
    repo: &Path,
    dag: &orca_types::WorkspaceDagSnapshot,
) -> OrcaResult<Vec<String>> {
    let mut out = BTreeSet::new();
    for node in &dag.nodes {
        let src_dir = if node.root_rel == "." {
            repo.join("src")
        } else {
            repo.join(&node.root_rel).join("src")
        };
        if src_dir.is_dir() {
            walk_rs_dir(repo, &src_dir, &mut out)?;
        }
    }
    Ok(out.into_iter().collect())
}

fn walk_rs_dir(repo: &Path, dir: &Path, out: &mut BTreeSet<String>) -> OrcaResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s == "target" || s == ".git" || s == ".orca-nextgen-state" {
                continue;
            }
            walk_rs_dir(repo, &path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs")
            && let Ok(rel) = path.strip_prefix(repo)
        {
            out.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}
