use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use orca_intel::{WorkspaceDag, extract_rust_workspace_facts};
use orca_types::{
    BudgetPolicy, CanonicalSpecIR, CargoBoundaryRule, DEFAULT_REPO_POLICY_LOCK,
    DEFAULT_REPO_POLICY_TOML, DEFAULT_REPO_SPEC_IR_TOML, DeliveryPolicy, EntrypointLimitRule,
    FindingSeverity, ForbiddenImportRule, GcPolicy, GoalPolicy, OrcaResult,
    POLICY_SCHEMA_VERSION, PackAxiomPolicy, PolicyReadinessReport, PolicyReadinessState,
    PolicyReconcileReport, RadarPolicy, ReconcileItem, ReconcileQuadrant, RustWorkspaceFacts,
    SourcesPolicy, SpecInvariant, TopologyPolicy, TopologyRule, WorkflowPolicy, WorkspacePolicy,
    glob_match, resolve_git_common_dir, resolve_main_repo_root, sha256_str,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::policy_reconcile::{check_policy_drift, reconcile_policy_against_rust_facts};

/// Monotonic Security Ratchet finding raised whenever a newly compiled policy relaxes a security
/// invariant relative to the previously active `.orca/policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecurityDowngradeFinding {
    pub field: String,
    pub previous_value: String,
    pub proposed_value: String,
    pub detail: String,
}

/// Complete deterministic artifact bundle emitted by the TCB Policy Compiler (0 LLM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompiledPolicyBundle {
    pub spec_ir_sha256: String,
    pub policy: WorkspacePolicy,
    pub reconcile: PolicyReconcileReport,
    pub security_downgrades: Vec<SecurityDowngradeFinding>,
    pub canonical_markdown: String,
    pub dossier_markdown: String,
}

/// Deterministically compiles a validated `CanonicalSpecIR` (`.orca/spec.ir.toml`) + live
/// `RustWorkspaceFacts` into `.orca/policy.toml`, runs 4-Quadrant Reconciliation + 6 TCB Policy
/// Floor Guards + Monotonic Security Ratchet, and renders 1-way `SPEC-CANONICAL.md` & 1-page
/// `policy-dossier.md` (0 LLM calls).
pub fn compile_spec_ir_to_policy(
    repo: &Path,
    spec: &CanonicalSpecIR,
    facts: &RustWorkspaceFacts,
    previous_policy: Option<&WorkspacePolicy>,
) -> OrcaResult<CompiledPolicyBundle> {
    let spec_ir_sha256 = sha256_str(&spec.to_toml_string()?);
    let tier_ids: BTreeSet<&str> = spec.tiers.iter().map(|t| t.id.as_str()).collect();

    let mut compiler_conflicts: Vec<ReconcileItem> = Vec::new();
    for tier in &spec.tiers {
        for ref_tier in tier
            .allowed_internal_tiers
            .iter()
            .chain(tier.forbidden_internal_tiers.iter())
        {
            if !tier_ids.contains(ref_tier.as_str()) {
                compiler_conflicts.push(ReconcileItem {
                    quadrant: ReconcileQuadrant::HardConflict,
                    category: "spec_ir".to_string(),
                    subject: format!("tier:{}:ref:{ref_tier}", tier.id),
                    rule_id: Some("SPEC-IR-UNKNOWN-TIER".to_string()),
                    provenance: tier.provenance.clone(),
                    detail: format!(
                        "tier `{}` references unknown internal tier `{ref_tier}`",
                        tier.id
                    ),
                    remediation: format!(
                        "Declare `[[tiers]] id = \"{ref_tier}\"` or remove `{ref_tier}` from tier `{}`",
                        tier.id
                    ),
                });
            }
        }
    }

    // 1. Lower `[[tiers]]` -> `topology.rules` + exact tier-to-crates index (combining IR & live DAG).
    let mut topology_rules: Vec<TopologyRule> = Vec::with_capacity(spec.tiers.len());
    let mut tier_crates_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut tier_paths_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for tier in &spec.tiers {
        let mut crate_patterns = dedup_preserve_order(
            tier.crates
                .iter()
                .chain(tier.crate_patterns.iter())
                .cloned(),
        );
        let mut path_patterns = dedup_preserve_order(tier.paths.iter().cloned());

        let crates_entry = tier_crates_map.entry(tier.id.clone()).or_default();
        let paths_entry = tier_paths_map.entry(tier.id.clone()).or_default();
        for c in &tier.crates {
            crates_entry.insert(c.clone());
        }
        for p in &tier.paths {
            paths_entry.insert(p.clone());
        }

        for node in &facts.dag.nodes {
            let synthetic_src = if node.root_rel == "." {
                "src/lib.rs".to_string()
            } else {
                format!("{}/src/lib.rs", node.root_rel)
            };
            let crate_hit = crate_patterns.iter().any(|pat| glob_match(pat, &node.name));
            let path_hit = path_patterns.iter().any(|pat| {
                glob_match(pat, &node.root_rel) || glob_match(pat, &synthetic_src)
            });
            if crate_hit || path_hit {
                crates_entry.insert(node.name.clone());
                let glob_root = if node.root_rel == "." {
                    "src/**".to_string()
                } else {
                    format!("{}/**", node.root_rel)
                };
                paths_entry.insert(glob_root.clone());
                if !path_patterns.iter().any(|p| p == &glob_root) {
                    path_patterns.push(glob_root);
                }
            }
        }

        if crate_patterns.is_empty() && path_patterns.is_empty() {
            crate_patterns.push(format!("*-{}", tier.id));
        }

        topology_rules.push(TopologyRule {
            crate_patterns,
            path_patterns,
            tier_tag: tier.id.clone(),
            owner_role: tier.owner_role.clone(),
            provenance: tier.provenance.clone(),
        });
    }

    let (default_tier, default_owner) = spec
        .tiers
        .iter()
        .find(|t| t.id == "backend")
        .or_else(|| spec.tiers.first())
        .map(|t| (t.id.clone(), t.owner_role.clone()))
        .unwrap_or_else(|| ("backend".to_string(), "backend".to_string()));

    let topology = TopologyPolicy {
        default_tier,
        default_owner,
        rules: topology_rules,
        held_out_prefixes: spec.governance.held_out_prefixes.clone(),
    };

    // 2. Lower `[[tiers]]` forbidden dependencies -> `radar.cargo_boundaries` + `radar.forbidden_imports`.
    let mut cargo_boundaries: Vec<CargoBoundaryRule> = Vec::new();
    let mut forbidden_imports: Vec<ForbiddenImportRule> = Vec::new();

    for tier in &spec.tiers {
        if !tier.forbidden_external_crates.is_empty() || !tier.forbidden_internal_tiers.is_empty() {
            let tag = sanitize_rule_token(&tier.id);
            cargo_boundaries.push(CargoBoundaryRule {
                rule_id: format!("RADAR-DAG-{tag}-BOUNDARY"),
                from_tiers: vec![tier.id.clone()],
                forbidden_crates: tier.forbidden_external_crates.clone(),
                forbidden_tiers: tier.forbidden_internal_tiers.clone(),
                severity: FindingSeverity::P0,
                reason: build_tier_boundary_reason(tier),
                provenance: tier.provenance.clone(),
            });

            // Auto-generate CST `use` forbidden_imports (`crate-name` -> `crate_name::`) for all
            // forbidden external crates and all crates belonging to forbidden internal tiers.
            let mut prefixes: Vec<String> = Vec::new();
            for ext in &tier.forbidden_external_crates {
                if !ext.contains('*') {
                    prefixes.push(to_rust_use_prefix(ext));
                }
            }
            for ft in &tier.forbidden_internal_tiers {
                if let Some(ft_crates) = tier_crates_map.get(ft) {
                    for c in ft_crates {
                        if !c.contains('*') {
                            prefixes.push(to_rust_use_prefix(c));
                        }
                    }
                }
            }
            let prefixes = dedup_preserve_order(prefixes);
            let source_paths: Vec<String> = tier_paths_map
                .get(&tier.id)
                .map(|s| {
                    s.iter()
                        .filter(|p| {
                            p.ends_with("/**")
                                || p.ends_with(".rs")
                                || p.starts_with("crates/")
                                || p.starts_with("src/")
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            if !source_paths.is_empty() && !prefixes.is_empty() {
                forbidden_imports.push(ForbiddenImportRule {
                    rule_id: format!("RADAR-CST-{tag}-IMPORTS"),
                    path_patterns: source_paths,
                    forbidden_prefixes: prefixes,
                    severity: FindingSeverity::P0,
                    reason: build_tier_boundary_reason(tier),
                    provenance: tier.provenance.clone(),
                });
            }
        }
    }

    // 3. Lower `[[invariants]]` -> `radar.{entrypoint_limits, critical_rt_paths, forbidden_imports}`.
    let mut entrypoint_limits: Vec<EntrypointLimitRule> = Vec::new();
    let mut rt_paths: Vec<String> = Vec::new();

    for inv in &spec.invariants {
        match inv {
            SpecInvariant::EntrypointLimit {
                path_pattern,
                max_lines,
                severity,
                reason,
                provenance,
                ..
            } => {
                entrypoint_limits.push(EntrypointLimitRule {
                    path_pattern: path_pattern.clone(),
                    max_lines: *max_lines,
                    severity: *severity,
                    reason: reason.clone(),
                    provenance: provenance.clone(),
                });
            }
            SpecInvariant::RealtimeZone { path_patterns, .. } => {
                rt_paths.extend(path_patterns.iter().cloned());
            }
            SpecInvariant::CstRule {
                id,
                path_patterns,
                forbidden_prefixes,
                severity,
                reason,
                provenance,
            } => {
                forbidden_imports.push(ForbiddenImportRule {
                    rule_id: id.clone(),
                    path_patterns: path_patterns.clone(),
                    forbidden_prefixes: forbidden_prefixes.clone(),
                    severity: *severity,
                    reason: reason.clone(),
                    provenance: provenance.clone(),
                });
            }
        }
    }

    let critical_rt_paths = if rt_paths.is_empty() {
        RadarPolicy::default().critical_rt_paths
    } else {
        dedup_preserve_order(rt_paths)
    };

    let radar = RadarPolicy {
        critical_rt_paths,
        entrypoint_limits,
        forbidden_imports,
        cargo_boundaries,
        check_prod_panics: true,
        check_hardcoded_secrets: true,
        check_wildcard_arms: true,
    };

    // 4. Lower `meta.raw_sources` -> `sources.{normative_docs, gate_scripts}`.
    let mut normative_docs = Vec::new();
    let mut gate_scripts = Vec::new();
    for src in dedup_preserve_order(spec.meta.raw_sources.iter().cloned()) {
        if src.ends_with(".sh") || src.starts_with("scripts/") {
            gate_scripts.push(src);
        } else {
            normative_docs.push(src);
        }
    }
    let sources = SourcesPolicy {
        normative_docs,
        gate_scripts,
        inherit_cargo_workspace_lints: true,
    };

    // 5. Lower `governance` -> `delivery` & `pack_axioms`.
    let delivery = DeliveryPolicy {
        mode: spec.governance.delivery_mode,
        require_human_gate: spec.governance.require_human_gate,
        protected_branches: spec.governance.protected_branches.clone(),
        ..DeliveryPolicy::default()
    };

    let pack_axioms = PackAxiomPolicy {
        enforce_clark_wilson_sod: spec.governance.enforce_clark_wilson_sod,
        enforce_oracle_secrecy: spec.governance.enforce_oracle_secrecy,
        enforce_irreversible_human_gate: spec.governance.enforce_irreversible_human_gate,
        enforce_domain_tier_disjointness: spec.governance.enforce_domain_tier_disjointness,
        enforce_surface_completeness: spec.governance.enforce_surface_completeness,
        required_roles: spec.governance.required_roles.clone(),
        ..PackAxiomPolicy::default()
    };

    let policy = WorkspacePolicy {
        schema_version: POLICY_SCHEMA_VERSION,
        project_name: spec.meta.project_name.clone(),
        ecosystem: spec.meta.ecosystem.clone(),
        sources,
        topology,
        radar,
        verification_gates: spec.verification_gates.clone(),
        budgets: BudgetPolicy::default(),
        workflow: WorkflowPolicy::default(),
        delivery,
        gc: GcPolicy::default(),
        goal: GoalPolicy::default(),
        pack_axioms,
    };

    // 6. Run 4-Quadrant Reconciliation (+ 6 TCB Policy Floor Guards) and merge compiler conflicts.
    let mut reconcile = reconcile_policy_against_rust_facts(repo, &policy, None, facts)?;
    if !compiler_conflicts.is_empty() {
        reconcile.hard_conflict_count += compiler_conflicts.len();
        reconcile.ratifiable = false;
        reconcile.items.extend(compiler_conflicts);
    }

    // 7. Monotonic Security Ratchet against previous policy (if any).
    let security_downgrades = match previous_policy {
        Some(prev) => detect_security_downgrades(prev, &policy),
        None => Vec::new(),
    };

    let canonical_markdown = render_canonical_spec_markdown(spec, &reconcile);
    let dossier_markdown =
        render_policy_dossier_markdown(spec, &reconcile, &security_downgrades);

    Ok(CompiledPolicyBundle {
        spec_ir_sha256,
        policy,
        reconcile,
        security_downgrades,
        canonical_markdown,
        dossier_markdown,
    })
}

/// Detects any security relaxation between `previous` and `proposed` policies (Monotonic Security Ratchet).
pub fn detect_security_downgrades(
    previous: &WorkspacePolicy,
    proposed: &WorkspacePolicy,
) -> Vec<SecurityDowngradeFinding> {
    let mut findings = Vec::new();

    if previous.delivery.require_human_gate && !proposed.delivery.require_human_gate {
        findings.push(SecurityDowngradeFinding {
            field: "delivery.require_human_gate".to_string(),
            previous_value: "true".to_string(),
            proposed_value: "false".to_string(),
            detail: "Relaxed Axiom 3 human gate requirement on delivery".to_string(),
        });
    }

    for branch in &previous.delivery.protected_branches {
        if !proposed
            .delivery
            .protected_branches
            .iter()
            .any(|b| b == branch)
        {
            findings.push(SecurityDowngradeFinding {
                field: "delivery.protected_branches".to_string(),
                previous_value: branch.clone(),
                proposed_value: "(removed)".to_string(),
                detail: format!("Protected branch pattern `{branch}` was removed"),
            });
        }
    }

    for prefix in &previous.topology.held_out_prefixes {
        if !proposed
            .topology
            .held_out_prefixes
            .iter()
            .any(|p| p == prefix)
        {
            findings.push(SecurityDowngradeFinding {
                field: "topology.held_out_prefixes".to_string(),
                previous_value: prefix.clone(),
                proposed_value: "(removed)".to_string(),
                detail: format!("Held-out oracle prefix `{prefix}` was removed"),
            });
        }
    }

    if previous.radar.check_prod_panics && !proposed.radar.check_prod_panics {
        findings.push(SecurityDowngradeFinding {
            field: "radar.check_prod_panics".to_string(),
            previous_value: "true".to_string(),
            proposed_value: "false".to_string(),
            detail: "Disabled zero-panic production CST radar guard".to_string(),
        });
    }

    if previous.radar.check_hardcoded_secrets && !proposed.radar.check_hardcoded_secrets {
        findings.push(SecurityDowngradeFinding {
            field: "radar.check_hardcoded_secrets".to_string(),
            previous_value: "true".to_string(),
            proposed_value: "false".to_string(),
            detail: "Disabled hardcoded secret CST radar guard".to_string(),
        });
    }

    for prev_cb in &previous.radar.cargo_boundaries {
        let still_present = proposed.radar.cargo_boundaries.iter().any(|cb| {
            cb.from_tiers == prev_cb.from_tiers
                && prev_cb
                    .forbidden_tiers
                    .iter()
                    .all(|t| cb.forbidden_tiers.contains(t))
                && prev_cb
                    .forbidden_crates
                    .iter()
                    .all(|c| cb.forbidden_crates.contains(c))
        });
        if !still_present {
            findings.push(SecurityDowngradeFinding {
                field: format!("radar.cargo_boundaries[{}]", prev_cb.rule_id),
                previous_value: format!(
                    "from={:?} forbid_tiers={:?} forbid_crates={:?}",
                    prev_cb.from_tiers, prev_cb.forbidden_tiers, prev_cb.forbidden_crates
                ),
                proposed_value: "(removed or weakened)".to_string(),
                detail: format!(
                    "Cargo DAG boundary rule `{}` was removed or narrowed",
                    prev_cb.rule_id
                ),
            });
        }
    }

    for prev_ep in &previous.radar.entrypoint_limits {
        match proposed
            .radar
            .entrypoint_limits
            .iter()
            .find(|ep| ep.path_pattern == prev_ep.path_pattern)
        {
            None => findings.push(SecurityDowngradeFinding {
                field: format!("radar.entrypoint_limits[{}]", prev_ep.path_pattern),
                previous_value: format!("<= {} lines", prev_ep.max_lines),
                proposed_value: "(removed)".to_string(),
                detail: format!(
                    "Entrypoint line limit for `{}` was removed",
                    prev_ep.path_pattern
                ),
            }),
            Some(cur) if cur.max_lines > prev_ep.max_lines => {
                findings.push(SecurityDowngradeFinding {
                    field: format!("radar.entrypoint_limits[{}]", prev_ep.path_pattern),
                    previous_value: format!("<= {} lines", prev_ep.max_lines),
                    proposed_value: format!("<= {} lines", cur.max_lines),
                    detail: format!(
                        "Entrypoint line limit for `{}` was loosened from {} to {} lines",
                        prev_ep.path_pattern, prev_ep.max_lines, cur.max_lines
                    ),
                });
            }
            Some(_) => {}
        }
    }

    for prev_gate in &previous.verification_gates {
        if !proposed
            .verification_gates
            .iter()
            .any(|g| g.id == prev_gate.id)
        {
            findings.push(SecurityDowngradeFinding {
                field: format!("verification_gates[{}]", prev_gate.id),
                previous_value: prev_gate.command.join(" "),
                proposed_value: "(removed)".to_string(),
                detail: format!("Verification gate `{}` was removed", prev_gate.id),
            });
        }
    }

    findings
}

/// Renders the read-only 1-way Markdown projection `.orca/SPEC-CANONICAL.md` from `CanonicalSpecIR`.
pub fn render_canonical_spec_markdown(
    spec: &CanonicalSpecIR,
    reconcile: &PolicyReconcileReport,
) -> String {
    let mut out = String::new();
    out.push_str("<!-- AUTO-GENERATED FROM .orca/spec.ir.toml — DO NOT EDIT MANUALLY -->\n\n");
    out.push_str(&format!(
        "# Canonical Architecture Specification — `{}`\n\n",
        spec.meta.project_name
    ));
    out.push_str(&format!(
        "- **Ecosystem:** `{}`\n- **Schema Version:** `{}`\n- **Reconciliation Status:** {} (`Q1={}, Q2a={}, Q2b={}, Q3={}, Q4={}`)\n",
        spec.meta.ecosystem,
        spec.schema_version,
        if reconcile.ratifiable {
            "RATIFIABLE"
        } else {
            "BLOCKED (Q4 HardConflict)"
        },
        reconcile.verified_count,
        reconcile.planned_guard_count,
        reconcile.legacy_debt_count,
        reconcile.uncovered_reality_count,
        reconcile.hard_conflict_count,
    ));
    if !spec.meta.raw_sources.is_empty() {
        out.push_str(&format!(
            "- **Raw Normative Sources:** {}\n",
            spec.meta
                .raw_sources
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    out.push_str("\n## 1. Architectural Tiers & Ownership\n\n");
    out.push_str("| Tier | Owner Role | Crates / Patterns | Forbidden Internal Tiers | Forbidden External Crates | Provenance |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for t in &spec.tiers {
        let units: Vec<String> = dedup_preserve_order(
            t.crates
                .iter()
                .chain(t.crate_patterns.iter())
                .cloned(),
        )
        .into_iter()
        .map(|u| format!("`{u}`"))
        .collect();
        let forb_int = join_or_dash(&t.forbidden_internal_tiers);
        let forb_ext = join_or_dash(&t.forbidden_external_crates);
        let prov = t.provenance.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} | {} |\n",
            t.id,
            t.owner_role,
            if units.is_empty() {
                "-".to_string()
            } else {
                units.join(", ")
            },
            forb_int,
            forb_ext,
            prov
        ));
    }

    out.push_str("\n## 2. Structural & Real-Time Invariants\n\n");
    if spec.invariants.is_empty() {
        out.push_str("_None declared._\n");
    } else {
        for inv in &spec.invariants {
            match inv {
                SpecInvariant::EntrypointLimit {
                    id,
                    path_pattern,
                    max_lines,
                    severity,
                    reason,
                    provenance,
                } => {
                    out.push_str(&format!(
                        "- **`{id}`** (`{severity:?}`, Entrypoint Limit): `{path_pattern}` <= `{max_lines}` lines — {reason}{}\n",
                        fmt_prov_suffix(provenance.as_deref())
                    ));
                }
                SpecInvariant::RealtimeZone {
                    id,
                    path_patterns,
                    reason,
                    provenance,
                } => {
                    out.push_str(&format!(
                        "- **`{id}`** (Real-Time Zone): {} — {reason}{}\n",
                        join_or_dash(path_patterns),
                        fmt_prov_suffix(provenance.as_deref())
                    ));
                }
                SpecInvariant::CstRule {
                    id,
                    path_patterns,
                    forbidden_prefixes,
                    severity,
                    reason,
                    provenance,
                } => {
                    out.push_str(&format!(
                        "- **`{id}`** (`{severity:?}`, CST Import Guard): {} forbids {} — {reason}{}\n",
                        join_or_dash(path_patterns),
                        join_or_dash(forbidden_prefixes),
                        fmt_prov_suffix(provenance.as_deref())
                    ));
                }
            }
        }
    }

    out.push_str("\n## 3. Executable Verification Gates\n\n");
    if spec.verification_gates.is_empty() {
        out.push_str("_None declared._\n");
    } else {
        for g in &spec.verification_gates {
            out.push_str(&format!(
                "- **`{}`** (`{:?}`, timeout={}s): `{}`{}\n",
                g.id,
                g.scope,
                g.timeout_secs,
                g.command.join(" "),
                fmt_prov_suffix(g.provenance.as_deref())
            ));
        }
    }

    out.push_str("\n## 4. Governance & Policy Floor\n\n");
    out.push_str(&format!(
        "- **Delivery Mode:** `{:?}` (Human Gate: `{}`)\n",
        spec.governance.delivery_mode, spec.governance.require_human_gate
    ));
    out.push_str(&format!(
        "- **Protected Branches:** {}\n",
        join_or_dash(&spec.governance.protected_branches)
    ));
    out.push_str(&format!(
        "- **Held-Out Oracle Prefixes:** {}\n",
        join_or_dash(&spec.governance.held_out_prefixes)
    ));
    out.push_str(&format!(
        "- **Required Roles:** {}\n",
        join_or_dash(&spec.governance.required_roles)
    ));

    if !spec.conflicts.is_empty() {
        out.push_str("\n## 5. Documented Source Conflicts\n\n");
        for c in &spec.conflicts {
            out.push_str(&format!(
                "- **`{}`** (`{:?}`): {} (sources: {}; proposed: {})\n",
                c.id,
                c.severity,
                c.summary,
                join_or_dash(&c.sources),
                if c.proposed_resolution.is_empty() {
                    "-"
                } else {
                    c.proposed_resolution.as_str()
                }
            ));
        }
    }

    out
}

/// Renders the concise 1-page Policy Dossier attached to the 1-Click Native `needs-you` approval card.
pub fn render_policy_dossier_markdown(
    spec: &CanonicalSpecIR,
    reconcile: &PolicyReconcileReport,
    security_downgrades: &[SecurityDowngradeFinding],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Policy Ratification Dossier — `{}`\n\n",
        spec.meta.project_name
    ));
    out.push_str(&format!(
        "**Verdict:** {} | **Tiers:** {} | **Invariants:** {} | **Gates:** {} | **Conflicts:** {}\n\n",
        if reconcile.ratifiable && security_downgrades.is_empty() {
            "READY FOR 1-CLICK APPROVAL"
        } else if !reconcile.ratifiable {
            "BLOCKED — Q4 HARD CONFLICTS MUST BE RESOLVED"
        } else {
            "REVIEW REQUIRED — SECURITY RATCHET DOWNGRADE DETECTED"
        },
        spec.tiers.len(),
        spec.invariants.len(),
        spec.verification_gates.len(),
        spec.conflicts.len(),
    ));

    out.push_str("## 4-Quadrant TCB Reconciliation\n");
    out.push_str(&format!(
        "- `Q1 Verified`: **{}**\n- `Q2a PlannedGuard`: **{}**\n- `Q2b LegacyDebt`: **{}**\n- `Q3 UncoveredReality`: **{}**\n- `Q4 HardConflict`: **{}**\n\n",
        reconcile.verified_count,
        reconcile.planned_guard_count,
        reconcile.legacy_debt_count,
        reconcile.uncovered_reality_count,
        reconcile.hard_conflict_count,
    ));

    if !security_downgrades.is_empty() {
        out.push_str("## Security Ratchet Warnings (Monotonic Downgrade Detected)\n");
        for d in security_downgrades {
            out.push_str(&format!(
                "- **[DOWNGRADE]** `{}`: `{}` -> `{}` ({})\n",
                d.field, d.previous_value, d.proposed_value, d.detail
            ));
        }
        out.push('\n');
    }

    let blocking_items: Vec<&ReconcileItem> = reconcile
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.quadrant,
                ReconcileQuadrant::HardConflict | ReconcileQuadrant::UncoveredReality
            )
        })
        .collect();
    if !blocking_items.is_empty() {
        out.push_str("## Blocking & Uncovered Findings (`Q4` / `Q3`)\n");
        for item in blocking_items {
            out.push_str(&format!(
                "- `[{:?}]` `{}` ({}): {}\n",
                item.quadrant, item.subject, item.category, item.detail
            ));
        }
        out.push('\n');
    }

    out.push_str("## Compiled Architectural Tiers\n");
    for t in &spec.tiers {
        out.push_str(&format!(
            "- **`{}`** (owner: `{}`): forbids internal={}, external={}\n",
            t.id,
            t.owner_role,
            join_or_dash(&t.forbidden_internal_tiers),
            join_or_dash(&t.forbidden_external_crates)
        ));
    }

    if !spec.verification_gates.is_empty() {
        out.push_str("\n## Verification Gates\n");
        for g in &spec.verification_gates {
            out.push_str(&format!(
                "- `{}` (`{:?}`, {}s): `{}`\n",
                g.id,
                g.scope,
                g.timeout_secs,
                g.command.join(" ")
            ));
        }
    }

    if !spec.conflicts.is_empty() {
        out.push_str("\n## Spec Conflict Register (`[[conflicts]]`)\n");
        for c in &spec.conflicts {
            out.push_str(&format!(
                "- **`{}`** (`{:?}`): {} -> {}\n",
                c.id, c.severity, c.summary, c.proposed_resolution
            ));
        }
    }

    out
}

/// Fast deterministic policy readiness assessment (`< 50ms`, 0 LLM) used by `policy readiness`
/// and the Mealy `RunFsm` bootstrap gate.
pub fn assess_policy_readiness(
    repo: &Path,
    has_shadow_backup: bool,
) -> OrcaResult<PolicyReadinessReport> {
    let main_repo = resolve_main_repo_root(repo);
    let spec_ir_path = main_repo.join(DEFAULT_REPO_SPEC_IR_TOML);
    let policy_path = main_repo.join(DEFAULT_REPO_POLICY_TOML);
    let lock_path = main_repo.join(DEFAULT_REPO_POLICY_LOCK);

    let git_excluded = if resolve_git_common_dir(&main_repo).is_some() {
        Command::new("git")
            .arg("-C")
            .arg(&main_repo)
            .args(["check-ignore", "-q", "--no-index", DEFAULT_REPO_POLICY_TOML])
            .status()
            .is_ok_and(|s| s.success())
    } else {
        true
    };

    let mut scaffold_only = false;
    let mut drift_findings = Vec::new();

    let state = if !policy_path.is_file() {
        PolicyReadinessState::MissingPolicy
    } else {
        let policy = WorkspacePolicy::load_from_path(&policy_path)?;
        if policy.topology.rules.is_empty()
            && let Ok(dag) = WorkspaceDag::load_from_cargo_metadata(&main_repo)
            && dag.nodes.len() > 1
        {
            scaffold_only = true;
        }

        if scaffold_only {
            PolicyReadinessState::UnconfiguredScaffold
        } else if !lock_path.is_file() {
            PolicyReadinessState::Unlocked
        } else {
            let drift = check_policy_drift(&main_repo, &policy_path, &lock_path)?;
            if drift.fresh {
                PolicyReadinessState::ReadyLocked
            } else {
                drift_findings = drift.findings;
                PolicyReadinessState::Drifted
            }
        }
    };

    // Only pay the cost of scanning raw normative documents when policy is not already `ReadyLocked`.
    let raw_sources = if state == PolicyReadinessState::ReadyLocked {
        Vec::new()
    } else {
        extract_rust_workspace_facts(&main_repo)
            .map(|f| {
                f.normative_docs
                    .into_iter()
                    .map(|d| d.rel_path)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };

    Ok(PolicyReadinessReport {
        state,
        repo_root: main_repo.display().to_string(),
        spec_ir_path: spec_ir_path.display().to_string(),
        policy_path: policy_path.display().to_string(),
        lock_path: lock_path.display().to_string(),
        git_excluded,
        scaffold_only,
        drift_findings,
        facts_path: None,
        raw_sources,
        has_shadow_backup,
    })
}

fn sanitize_rule_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn to_rust_use_prefix(crate_name: &str) -> String {
    let trimmed = crate_name.trim().trim_end_matches("::");
    format!("{}::", trimmed.replace('-', "_"))
}

fn build_tier_boundary_reason(tier: &orca_types::SpecTier) -> String {
    let mut parts = Vec::new();
    if !tier.forbidden_internal_tiers.is_empty() {
        parts.push(format!(
            "forbidden internal tiers: {}",
            tier.forbidden_internal_tiers.join(", ")
        ));
    }
    if !tier.forbidden_external_crates.is_empty() {
        parts.push(format!(
            "forbidden external crates: {}",
            tier.forbidden_external_crates.join(", ")
        ));
    }
    format!("Tier `{}` architectural boundary ({})", tier.id, parts.join("; "))
}

fn dedup_preserve_order(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items
            .iter()
            .map(|s| format!("`{s}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn fmt_prov_suffix(prov: Option<&str>) -> String {
    match prov {
        Some(p) if !p.trim().is_empty() => format!(" *(source: `{p}`)*"),
        _ => String::new(),
    }
}
