use std::fs;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::audit::{MAX_AUDIT_SHARD_DIFF_LINES, MAX_AUDIT_SHARD_RENDERED_LINES};
use crate::capability::DEFAULT_HELD_OUT_PREFIX;
use crate::contract::{FindingSeverity, MAX_PUSH_CAPSULE_LINES};
use crate::error::{OrcaError, OrcaResult};

/// Default relative path inside any repository for its declarative Policy-as-Data manifest.
pub const DEFAULT_REPO_POLICY_TOML: &str = ".orca/policy.toml";
/// Optional JSON fallback path inside any repository.
pub const DEFAULT_REPO_POLICY_JSON: &str = ".orca/policy.json";
/// Default relative path for the cryptographic Policy Triangulation & Drift Lockfile.
pub const DEFAULT_REPO_POLICY_LOCK: &str = ".orca/policy.lock";

/// Declarative mapping rule classifying workspace crates/paths into `(tier_tag, owner_role)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TopologyRule {
    /// Glob patterns matched against the crate/package name (e.g. `"*-ui"`, `"*-protocol"`).
    #[serde(default)]
    pub crate_patterns: Vec<String>,
    /// Glob patterns matched against workspace-relative paths (e.g. `"crates/*-ui/**"`).
    #[serde(default)]
    pub path_patterns: Vec<String>,
    /// Architectural tier label assigned to matching units (e.g. `"ui"`, `"shared"`, `"api"`).
    pub tier_tag: String,
    /// Domain owner role assigned to matching units (e.g. `"frontend"`, `"core"`, `"team-api"`).
    pub owner_role: String,
    /// Optional provenance anchor (e.g. `"AGENTS.md#section-1"`, `"Cargo.toml"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Repo-specific domain topology policy (replaces hardcoded crate/path suffixes in kernel code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TopologyPolicy {
    /// Fallback tier when no `rules` match.
    #[serde(default = "default_tier_tag")]
    pub default_tier: String,
    /// Fallback owner role when no `rules` match.
    #[serde(default = "default_owner_role")]
    pub default_owner: String,
    /// Ordered classification rules (first match wins).
    #[serde(default)]
    pub rules: Vec<TopologyRule>,
    /// Relative path prefixes reserved for held-out verification oracles (hidden from mutators).
    #[serde(default = "default_held_out_prefixes")]
    pub held_out_prefixes: Vec<String>,
}

impl Default for TopologyPolicy {
    fn default() -> Self {
        Self {
            default_tier: default_tier_tag(),
            default_owner: default_owner_role(),
            rules: Vec::new(),
            held_out_prefixes: default_held_out_prefixes(),
        }
    }
}

impl TopologyPolicy {
    /// Evaluates declarative topology rules in order and returns `(tier_tag, owner_role)`.
    pub fn classify(&self, crate_name: &str, rel_path: &str) -> (String, String) {
        for rule in &self.rules {
            let crate_hit = rule
                .crate_patterns
                .iter()
                .any(|pat| glob_match(pat, crate_name));
            let path_hit = rule
                .path_patterns
                .iter()
                .any(|pat| glob_match(pat, rel_path));
            if crate_hit || path_hit {
                return (rule.tier_tag.clone(), rule.owner_role.clone());
            }
        }
        (self.default_tier.clone(), self.default_owner.clone())
    }
}

/// Declarative file-size invariant (e.g. thin entrypoint `main.rs <= 150` lines).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EntrypointLimitRule {
    /// Glob pattern matching workspace-relative file paths (e.g. `"crates/*-app/src/main.rs"`).
    pub path_pattern: String,
    /// Maximum allowed line count before emitting a finding.
    pub max_lines: usize,
    #[serde(default = "default_p1_severity")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Declarative import-boundary invariant checked at the `ra_ap_syntax` CST `use` level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForbiddenImportRule {
    /// Optional human-readable rule ID suffix (defaults to `"RADAR-LAYER-INVERSION"`).
    #[serde(default = "default_layer_rule_id")]
    pub rule_id: String,
    /// Glob patterns for source files subject to this boundary rule.
    pub path_patterns: Vec<String>,
    /// Import prefixes disallowed on CST `use` trees within matching files.
    pub forbidden_prefixes: Vec<String>,
    #[serde(default = "default_p0_severity")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Compiler-grade Cargo DAG dependency boundary rule checked directly on `Cargo.toml` metadata ($O(|E|)$).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CargoBoundaryRule {
    /// Rule identifier emitted when a crate violates this Cargo DAG boundary.
    #[serde(default = "default_dag_boundary_rule_id")]
    pub rule_id: String,
    /// Source architectural tiers (`topology.rules[].tier_tag`) subject to this dependency guard.
    pub from_tiers: Vec<String>,
    /// Disallowed external or internal crate name globs (e.g. `"rusqlite"`, `"cpal"`, `"*-engine"`).
    #[serde(default)]
    pub forbidden_crates: Vec<String>,
    /// Disallowed target architectural tiers (e.g. `"backend"`, `"ui"`).
    #[serde(default)]
    pub forbidden_tiers: Vec<String>,
    #[serde(default = "default_p0_severity")]
    pub severity: FindingSeverity,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Declarative static radar policy (generic Rust-first safety mechanisms parameterized by repo policy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RadarPolicy {
    /// Glob patterns identifying hard real-time / zero-alloc / lock-free critical paths.
    #[serde(default = "default_rt_paths")]
    pub critical_rt_paths: Vec<String>,
    /// Repo-specific entrypoint line-budget rules (empty by default in neutral policy).
    #[serde(default)]
    pub entrypoint_limits: Vec<EntrypointLimitRule>,
    /// Repo-specific CST import-boundary rules (empty by default in neutral policy).
    #[serde(default)]
    pub forbidden_imports: Vec<ForbiddenImportRule>,
    /// Repo-specific Cargo.toml DAG dependency boundary rules (empty by default in neutral policy).
    #[serde(default)]
    pub cargo_boundaries: Vec<CargoBoundaryRule>,
    /// Flag `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, `dbg!` in non-test code.
    #[serde(default = "default_true")]
    pub check_prod_panics: bool,
    /// Flag suspected credential / private key markers in all files.
    #[serde(default = "default_true")]
    pub check_hardcoded_secrets: bool,
    /// Flag `_ =>` wildcard match arms as P2 advisories.
    #[serde(default = "default_true")]
    pub check_wildcard_arms: bool,
}

impl Default for RadarPolicy {
    fn default() -> Self {
        Self {
            critical_rt_paths: default_rt_paths(),
            entrypoint_limits: Vec::new(),
            forbidden_imports: Vec::new(),
            cargo_boundaries: Vec::new(),
            check_prod_panics: true,
            check_hardcoded_secrets: true,
            check_wildcard_arms: true,
        }
    }
}

/// Soft, model-aware budgeting & adaptive control parameters (no hardcoded magic constants inside kernel engines).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BudgetPolicy {
    /// Target model context window in tokens (informs proportional token budgeting & telemetry).
    #[serde(default = "default_model_context_tokens")]
    pub model_context_tokens: usize,
    /// Soft line target for projected Push Capsules.
    #[serde(default = "default_capsule_lines")]
    pub capsule_soft_lines: usize,
    /// Soft effective-diff line target per domain Audit Shard.
    #[serde(default = "default_shard_diff_lines")]
    pub audit_shard_diff_lines: usize,
    /// Soft rendered line target per Audit Shard.
    #[serde(default = "default_shard_rendered_lines")]
    pub audit_shard_rendered_lines: usize,
    /// Push Capsule soft token budget in basis points of `model_context_tokens` (default `300` = `3.0%`).
    #[serde(default = "default_capsule_token_ratio_bps")]
    pub capsule_token_ratio_bps: u32,
    /// Audit Shard soft token budget in basis points of `model_context_tokens` (default `1200` = `12.0%`).
    #[serde(default = "default_shard_token_ratio_bps")]
    pub shard_token_ratio_bps: u32,
    /// Minimum adaptive RFC 6298 timeout clamp in milliseconds (default `15_000` ms).
    #[serde(default = "default_min_rto_ms")]
    pub min_rto_ms: u64,
    /// Maximum adaptive RFC 6298 timeout clamp in milliseconds (default `600_000` ms).
    #[serde(default = "default_max_rto_ms")]
    pub max_rto_ms: u64,
    /// Initial RFC 6298 timeout before the first observed sample (default `90_000` ms).
    #[serde(default = "default_initial_rto_ms")]
    pub initial_rto_ms: u64,
    /// Estimated per-pod spawn/coordination overhead in milliseconds for Amdahl's Law scheduling.
    #[serde(default = "default_spawn_overhead_ms")]
    pub spawn_overhead_ms: u64,
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self {
            model_context_tokens: default_model_context_tokens(),
            capsule_soft_lines: default_capsule_lines(),
            audit_shard_diff_lines: default_shard_diff_lines(),
            audit_shard_rendered_lines: default_shard_rendered_lines(),
            capsule_token_ratio_bps: default_capsule_token_ratio_bps(),
            shard_token_ratio_bps: default_shard_token_ratio_bps(),
            min_rto_ms: default_min_rto_ms(),
            max_rto_ms: default_max_rto_ms(),
            initial_rto_ms: default_initial_rto_ms(),
            spawn_overhead_ms: default_spawn_overhead_ms(),
        }
    }
}

impl BudgetPolicy {
    /// Computes proportional Push Capsule token budget (`α · model_context_tokens`, floor 1,000 tokens).
    pub fn capsule_token_budget(&self) -> usize {
        self.model_context_tokens
            .saturating_mul(self.capsule_token_ratio_bps as usize)
            .checked_div(10_000)
            .unwrap_or(4_000)
            .max(1_000)
    }

    /// Computes proportional Audit Shard token budget (`β · model_context_tokens`, floor 2,000 tokens).
    pub fn shard_token_budget(&self) -> usize {
        self.model_context_tokens
            .saturating_mul(self.shard_token_ratio_bps as usize)
            .checked_div(10_000)
            .unwrap_or(16_000)
            .max(2_000)
    }
}

/// Deterministic fast token estimator (zero external tokenizer deps; conservative upper bound of char/4 and words).
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    text.len().div_ceil(4).max(text.split_whitespace().count())
}

/// Formal 5-Axiom CS verification policy enforced by `validate-packs` (independent of arbitrary bot names!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PackAxiomPolicy {
    /// Axiom 1 — Clark-Wilson Separation of Duties: `Roles(EditInFrame) ∩ Roles(Admit) = ∅`.
    #[serde(default = "default_true")]
    pub enforce_clark_wilson_sod: bool,
    /// Axiom 2 — Oracle Secrecy (Bell-LaPadula): `Roles(EditInFrame) ∩ Roles(ReadHeldOut) = ∅`.
    #[serde(default = "default_true")]
    pub enforce_oracle_secrecy: bool,
    /// Axiom 3 — Irreversible Effect Gating: any role declaring `irreversible_effects` MUST set `requires_human_gate = true`.
    #[serde(default = "default_true")]
    pub enforce_irreversible_human_gate: bool,
    /// Axiom 4 — Separation Logic Disjointness: peer `DomainExecutor` packs MUST have pairwise-disjoint `tier_tags`.
    #[serde(default = "default_true")]
    pub enforce_domain_tier_disjointness: bool,
    /// Axiom 5 — Surface Completeness: 100% of declared `cli_subcommands` exist on live CLI and all `references/*.md` links resolve.
    #[serde(default = "default_true")]
    pub enforce_surface_completeness: bool,
    /// Optional list of required role IDs for this specific workspace (empty = accept ANY valid roster!).
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// Advisory soft line target for `SOUL.md` (emits telemetry warning, never blocks unless 0 lines).
    #[serde(default = "default_soul_advisory_lines")]
    pub soul_advisory_lines: usize,
    /// Advisory soft line target for `SKILL.md` (emits telemetry warning, never blocks unless 0 lines).
    #[serde(default = "default_skill_advisory_lines")]
    pub skill_advisory_lines: usize,
    /// Non-blocking soft hygiene check reporting prose deny-list anti-patterns (`MUST NEVER`, `CẤM `, etc.) in advisories.
    #[serde(default = "default_true")]
    pub check_intent_driven_hygiene: bool,
    /// Optional policy-specified terms that MUST NOT appear inside global project-agnostic bot packs (empty by default).
    #[serde(default)]
    pub forbidden_pack_terms: Vec<String>,
}

impl Default for PackAxiomPolicy {
    fn default() -> Self {
        Self {
            enforce_clark_wilson_sod: true,
            enforce_oracle_secrecy: true,
            enforce_irreversible_human_gate: true,
            enforce_domain_tier_disjointness: true,
            enforce_surface_completeness: true,
            required_roles: Vec::new(),
            soul_advisory_lines: default_soul_advisory_lines(),
            skill_advisory_lines: default_skill_advisory_lines(),
            check_intent_driven_hygiene: true,
            forbidden_pack_terms: Vec::new(),
        }
    }
}

/// Normative documentation and gate script sources tracked by Policy Triangulation & Drift Lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SourcesPolicy {
    /// Normative specification files (e.g. `["AGENTS.md", "docs/02-SYSTEM-ARCHITECTURE.md"]`).
    #[serde(default)]
    pub normative_docs: Vec<String>,
    /// Executable repository gate scripts (e.g. `["scripts/repo-gate.sh"]`).
    #[serde(default)]
    pub gate_scripts: Vec<String>,
    /// Inherit `[workspace.lints]` panic/safety expectations from root `Cargo.toml`.
    #[serde(default = "default_true")]
    pub inherit_cargo_workspace_lints: bool,
}

impl Default for SourcesPolicy {
    fn default() -> Self {
        Self {
            normative_docs: Vec::new(),
            gate_scripts: Vec::new(),
            inherit_cargo_workspace_lints: true,
        }
    }
}

/// Declarative workflow control-plane knobs for the deterministic `RunFsm` driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowPolicy {
    /// Require Shift-Left RFC seam verification (`audit-plan --rfc-contract`) prior to wave dispatch.
    #[serde(default = "default_true")]
    pub require_shift_left_rfc: bool,
    /// Require `.orca/policy.lock` freshness before advancing runs (warns/blocks on spec/Cargo drift).
    #[serde(default = "default_true")]
    pub require_policy_lock_fresh: bool,
    /// Automatically run `calibrate --apply` after run admission to close the AIMD/RTO feedback loop.
    #[serde(default = "default_true")]
    pub auto_calibrate_on_complete: bool,
}

impl Default for WorkflowPolicy {
    fn default() -> Self {
        Self {
            require_shift_left_rfc: true,
            require_policy_lock_fresh: true,
            auto_calibrate_on_complete: true,
        }
    }
}

/// Orthogonal merge/publishing authority mode (strictly decoupled from execution loop mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Commit verified wave changes onto an isolated local Git branch (offline, zero network).
    LocalBranch,
    /// Push isolated branch + open/update transparent GitHub PR with Verification Dossier; human merges.
    PrReview,
    /// Automatically merge PR only after all cryptographic proofs + @audit + Held-Out + CI checks pass.
    PrAutoMerge,
}

/// GitHub PR merge strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    Squash,
    Merge,
    Rebase,
}

/// Orthogonal local-first Git & GitHub delivery governance policy (`[delivery]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeliveryPolicy {
    #[serde(default = "default_delivery_mode")]
    pub mode: DeliveryMode,
    #[serde(default = "default_git_remote")]
    pub remote: String,
    #[serde(default = "default_base_branch")]
    pub base_branch: String,
    #[serde(default = "default_branch_template")]
    pub branch_template: String,
    #[serde(default = "default_merge_strategy")]
    pub merge_strategy: MergeStrategy,
    /// Axiom 3 safety default: require an approved Human Gate before irreversible remote push/merge.
    #[serde(default = "default_true")]
    pub require_human_gate: bool,
    /// Require remote GitHub Actions CI checks (`External Asynchronous Oracle`) to be 100% green.
    #[serde(default = "default_true")]
    pub require_ci_green: bool,
    /// Branch glob patterns that `deliver` MUST NEVER directly push or force-push to.
    #[serde(default = "default_protected_branches")]
    pub protected_branches: Vec<String>,
    /// Attach deterministic Verification Dossier (Contract, Audit, Receipt Chain, OTel) to PR body.
    #[serde(default = "default_true")]
    pub attach_verification_dossier: bool,
    /// Use stacked topic branches for multi-milestone Goal runs so each slice remains independently reviewable.
    #[serde(default = "default_true")]
    pub stacked_branches_for_goal: bool,
}

impl Default for DeliveryPolicy {
    fn default() -> Self {
        Self {
            mode: default_delivery_mode(),
            remote: default_git_remote(),
            base_branch: default_base_branch(),
            branch_template: default_branch_template(),
            merge_strategy: default_merge_strategy(),
            require_human_gate: true,
            require_ci_green: true,
            protected_branches: default_protected_branches(),
            attach_verification_dossier: true,
            stacked_branches_for_goal: true,
        }
    }
}

/// Lease-based 3-tier Garbage Collection retention policy (`[gc]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GcPolicy {
    #[serde(default = "default_true")]
    pub auto_safe_sweep_on_wave_commit: bool,
    #[serde(default = "default_slot_lease_ttl_mins")]
    pub slot_lease_ttl_mins: u64,
    #[serde(default = "default_retain_last_runs")]
    pub retain_last_runs: usize,
    #[serde(default = "default_target_cache_max_gb")]
    pub target_cache_max_gb: u64,
    #[serde(default = "default_otel_rotate_mb")]
    pub otel_rotate_mb: u64,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            auto_safe_sweep_on_wave_commit: true,
            slot_lease_ttl_mins: default_slot_lease_ttl_mins(),
            retain_last_runs: default_retain_last_runs(),
            target_cache_max_gb: default_target_cache_max_gb(),
            otel_rotate_mb: default_otel_rotate_mb(),
        }
    }
}

/// Bounded Closed-Loop Goal Supervisor resource & convergence envelope (`[goal]`, strictly orthogonal to `[delivery]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GoalPolicy {
    #[serde(default = "default_goal_max_wall_clock_mins")]
    pub max_wall_clock_mins: u64,
    #[serde(default = "default_goal_max_rounds_per_milestone")]
    pub max_rounds_per_milestone: u32,
    #[serde(default = "default_goal_max_stagnant_rounds")]
    pub max_stagnant_rounds: u32,
    #[serde(default = "default_goal_max_token_budget")]
    pub max_token_budget: u64,
    #[serde(default = "default_true")]
    pub compact_context_between_milestones: bool,
    #[serde(default = "default_true")]
    pub auto_absorb_transient_faults: bool,
}

impl Default for GoalPolicy {
    fn default() -> Self {
        Self {
            max_wall_clock_mins: default_goal_max_wall_clock_mins(),
            max_rounds_per_milestone: default_goal_max_rounds_per_milestone(),
            max_stagnant_rounds: default_goal_max_stagnant_rounds(),
            max_token_budget: default_goal_max_token_budget(),
            compact_context_between_milestones: true,
            auto_absorb_transient_faults: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
struct RawWorkspacePolicy {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default = "default_project_name")]
    project_name: String,
    #[serde(default = "default_ecosystem")]
    ecosystem: String,
    #[serde(default)]
    sources: SourcesPolicy,
    #[serde(default)]
    topology: TopologyPolicy,
    #[serde(default)]
    radar: RadarPolicy,
    #[serde(default)]
    budgets: BudgetPolicy,
    #[serde(default)]
    workflow: WorkflowPolicy,
    #[serde(default)]
    delivery: DeliveryPolicy,
    #[serde(default)]
    gc: GcPolicy,
    #[serde(default)]
    goal: GoalPolicy,
    #[serde(default)]
    pack_axioms: PackAxiomPolicy,
}

/// Root Policy-as-Data manifest (`.orca/policy.toml`) separating repo policy from kernel mechanism.
///
/// Enforces structural invariants via `#[serde(try_from = "RawWorkspacePolicy")]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawWorkspacePolicy")]
pub struct WorkspacePolicy {
    pub schema_version: u32,
    pub project_name: String,
    #[serde(default = "default_ecosystem")]
    pub ecosystem: String,
    #[serde(default)]
    pub sources: SourcesPolicy,
    pub topology: TopologyPolicy,
    pub radar: RadarPolicy,
    pub budgets: BudgetPolicy,
    #[serde(default)]
    pub workflow: WorkflowPolicy,
    #[serde(default)]
    pub delivery: DeliveryPolicy,
    #[serde(default)]
    pub gc: GcPolicy,
    #[serde(default)]
    pub goal: GoalPolicy,
    pub pack_axioms: PackAxiomPolicy,
}

impl TryFrom<RawWorkspacePolicy> for WorkspacePolicy {
    type Error = OrcaError;

    fn try_from(raw: RawWorkspacePolicy) -> Result<Self, Self::Error> {
        if raw.schema_version == 0 {
            return Err(OrcaError::Validation(
                "policy schema_version must be >= 1".to_string(),
            ));
        }
        if raw.project_name.trim().is_empty() {
            return Err(OrcaError::Validation(
                "policy project_name must be non-empty".to_string(),
            ));
        }
        if raw.ecosystem.trim().is_empty() {
            return Err(OrcaError::Validation(
                "policy ecosystem must be non-empty".to_string(),
            ));
        }
        if raw.topology.default_tier.trim().is_empty()
            || raw.topology.default_owner.trim().is_empty()
        {
            return Err(OrcaError::Validation(
                "policy topology.default_tier and default_owner must be non-empty".to_string(),
            ));
        }
        for rule in &raw.topology.rules {
            if rule.crate_patterns.is_empty() && rule.path_patterns.is_empty() {
                return Err(OrcaError::Validation(format!(
                    "topology rule for tier '{}' must define at least one crate_pattern or path_pattern",
                    rule.tier_tag
                )));
            }
            if rule.tier_tag.trim().is_empty() || rule.owner_role.trim().is_empty() {
                return Err(OrcaError::Validation(
                    "topology rule tier_tag and owner_role must be non-empty".to_string(),
                ));
            }
        }
        for lim in &raw.radar.entrypoint_limits {
            if lim.path_pattern.trim().is_empty() || lim.max_lines == 0 {
                return Err(OrcaError::Validation(
                    "radar entrypoint_limits require non-empty path_pattern and max_lines > 0"
                        .to_string(),
                ));
            }
        }
        for imp in &raw.radar.forbidden_imports {
            if imp.path_patterns.is_empty() || imp.forbidden_prefixes.is_empty() {
                return Err(OrcaError::Validation(
                    "radar forbidden_imports require non-empty path_patterns and forbidden_prefixes"
                        .to_string(),
                ));
            }
        }
        for cb in &raw.radar.cargo_boundaries {
            if cb.from_tiers.is_empty()
                || (cb.forbidden_crates.is_empty() && cb.forbidden_tiers.is_empty())
            {
                return Err(OrcaError::Validation(
                    "radar cargo_boundaries require non-empty from_tiers and at least one forbidden_crate or forbidden_tier"
                        .to_string(),
                ));
            }
        }
        if raw.budgets.model_context_tokens == 0
            || raw.budgets.capsule_soft_lines == 0
            || raw.budgets.audit_shard_diff_lines == 0
            || raw.budgets.audit_shard_rendered_lines == 0
        {
            return Err(OrcaError::Validation(
                "policy budgets values must all be > 0".to_string(),
            ));
        }
        if raw.delivery.remote.trim().is_empty()
            || raw.delivery.base_branch.trim().is_empty()
            || raw.delivery.branch_template.trim().is_empty()
        {
            return Err(OrcaError::Validation(
                "policy delivery remote, base_branch, and branch_template must be non-empty"
                    .to_string(),
            ));
        }
        if raw.goal.max_wall_clock_mins == 0
            || raw.goal.max_rounds_per_milestone == 0
            || raw.goal.max_stagnant_rounds == 0
            || raw.goal.max_token_budget == 0
        {
            return Err(OrcaError::Validation(
                "policy goal resource and convergence limits must all be > 0".to_string(),
            ));
        }
        Ok(Self {
            schema_version: raw.schema_version,
            project_name: raw.project_name,
            ecosystem: raw.ecosystem,
            sources: raw.sources,
            topology: raw.topology,
            radar: raw.radar,
            budgets: raw.budgets,
            workflow: raw.workflow,
            delivery: raw.delivery,
            gc: raw.gc,
            goal: raw.goal,
            pack_axioms: raw.pack_axioms,
        })
    }
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self::neutral_default()
    }
}

impl WorkspacePolicy {
    /// Completely repo-agnostic neutral default policy (ZERO project-specific assumptions).
    pub fn neutral_default() -> Self {
        Self {
            schema_version: 2,
            project_name: default_project_name(),
            ecosystem: default_ecosystem(),
            sources: SourcesPolicy::default(),
            topology: TopologyPolicy::default(),
            radar: RadarPolicy::default(),
            budgets: BudgetPolicy::default(),
            workflow: WorkflowPolicy::default(),
            delivery: DeliveryPolicy::default(),
            gc: GcPolicy::default(),
            goal: GoalPolicy::default(),
            pack_axioms: PackAxiomPolicy::default(),
        }
    }

    /// Project-agnostic starter policy for a multi-tier Rust workspace (`shared` / `backend` / `ui` / `glue`).
    ///
    /// Contains ZERO repository-specific crate names; concrete repo rules live exclusively in `<repo>/.orca/policy.toml`.
    pub fn rust_multi_tier_starter(project_name: impl Into<String>) -> Self {
        Self {
            schema_version: 2,
            project_name: project_name.into(),
            ecosystem: default_ecosystem(),
            sources: SourcesPolicy::default(),
            workflow: WorkflowPolicy::default(),
            delivery: DeliveryPolicy::default(),
            gc: GcPolicy::default(),
            goal: GoalPolicy::default(),
            topology: TopologyPolicy {
                default_tier: "backend".to_string(),
                default_owner: "backend".to_string(),
                rules: vec![
                    TopologyRule {
                        crate_patterns: vec![
                            "*-ui".to_string(),
                            "*-ui-kit".to_string(),
                            "*-workspace".to_string(),
                        ],
                        path_patterns: vec![
                            "crates/*-ui/**".to_string(),
                            "crates/*-workspace/**".to_string(),
                        ],
                        tier_tag: "ui".to_string(),
                        owner_role: "frontend".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                    TopologyRule {
                        crate_patterns: vec!["*-app".to_string()],
                        path_patterns: vec!["crates/*-app/**".to_string()],
                        tier_tag: "glue".to_string(),
                        owner_role: "core".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                    TopologyRule {
                        crate_patterns: vec![
                            "*-core".to_string(),
                            "*-protocol".to_string(),
                            "*-types".to_string(),
                            "root".to_string(),
                        ],
                        path_patterns: vec![
                            "Cargo.toml".to_string(),
                            "docs/**".to_string(),
                            "AGENTS.md".to_string(),
                        ],
                        tier_tag: "shared".to_string(),
                        owner_role: "core".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                ],
                held_out_prefixes: default_held_out_prefixes(),
            },
            radar: RadarPolicy {
                critical_rt_paths: vec!["**/src/rt/**".to_string(), "**/rt/**".to_string()],
                entrypoint_limits: vec![EntrypointLimitRule {
                    path_pattern: "crates/*-app/src/main.rs".to_string(),
                    max_lines: 150,
                    severity: FindingSeverity::P1,
                    reason: "thin binary glue entrypoint must stay concise with zero business logic".to_string(),
                    provenance: Some("starter:rust-multi-tier".to_string()),
                }],
                forbidden_imports: Vec::new(),
                cargo_boundaries: vec![
                    CargoBoundaryRule {
                        rule_id: "RADAR-DAG-UI-NO-BACKEND".to_string(),
                        from_tiers: vec!["ui".to_string()],
                        forbidden_crates: Vec::new(),
                        forbidden_tiers: vec!["backend".to_string()],
                        severity: FindingSeverity::P0,
                        reason: "UI tier must communicate with backend exclusively through shared protocol traits/DTOs".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                    CargoBoundaryRule {
                        rule_id: "RADAR-DAG-BACKEND-NO-UI".to_string(),
                        from_tiers: vec!["backend".to_string(), "shared".to_string()],
                        forbidden_crates: Vec::new(),
                        forbidden_tiers: vec!["ui".to_string()],
                        severity: FindingSeverity::P0,
                        reason: "Backend and shared tiers must remain strictly decoupled from UI crates".to_string(),
                        provenance: Some("starter:rust-multi-tier".to_string()),
                    },
                ],
                check_prod_panics: true,
                check_hardcoded_secrets: true,
                check_wildcard_arms: true,
            },
            budgets: BudgetPolicy::default(),
            pack_axioms: PackAxiomPolicy {
                required_roles: vec![
                    "lead".to_string(),
                    "core".to_string(),
                    "backend".to_string(),
                    "frontend".to_string(),
                    "audit".to_string(),
                    "ops".to_string(),
                ],
                ..PackAxiomPolicy::default()
            },
        }
    }

    /// Loads and validates a `WorkspacePolicy` from a `.toml` or `.json` file.
    pub fn load_from_path(path: &Path) -> OrcaResult<Self> {
        if !path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "policy file does not exist: {}",
                path.display()
            )));
        }
        let raw = fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "json" {
            let parsed: Self = serde_json::from_str(&raw)?;
            Ok(parsed)
        } else {
            let parsed: Self = toml::from_str(&raw).map_err(|e| {
                OrcaError::Validation(format!(
                    "failed to parse TOML policy {}: {e}",
                    path.display()
                ))
            })?;
            Ok(parsed)
        }
    }

    /// Resolves the active `WorkspacePolicy` in deterministic precedence order:
    /// 1. Explicit `--policy <path>` if provided.
    /// 2. `<repo>/.orca/policy.toml` if present.
    /// 3. `<repo>/.orca/policy.json` if present.
    /// 4. Repo-agnostic `WorkspacePolicy::neutral_default()`.
    pub fn load_for_repo(repo_root: &Path, explicit_path: Option<&Path>) -> OrcaResult<(Self, Option<PathBuf>)> {
        if let Some(p) = explicit_path {
            return Ok((Self::load_from_path(p)?, Some(p.to_path_buf())));
        }
        let toml_path = repo_root.join(DEFAULT_REPO_POLICY_TOML);
        if toml_path.is_file() {
            return Ok((Self::load_from_path(&toml_path)?, Some(toml_path)));
        }
        let json_path = repo_root.join(DEFAULT_REPO_POLICY_JSON);
        if json_path.is_file() {
            return Ok((Self::load_from_path(&json_path)?, Some(json_path)));
        }
        Ok((Self::neutral_default(), None))
    }

    /// Serializes this policy into human-editable TOML format.
    pub fn to_toml_string(&self) -> OrcaResult<String> {
        toml::to_string_pretty(self)
            .map_err(|e| OrcaError::Internal(format!("failed to serialize policy TOML: {e}")))
    }
}

/// Pure-Rust zero-panic glob matcher supporting `*`, `**`, and `?` over normalized slash paths.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let norm_pat = pattern.replace('\\', "/");
    let norm_txt = text.replace('\\', "/");
    if norm_pat == "**" || norm_pat == "*" {
        return true;
    }
    let pat_chars: Vec<char> = norm_pat.chars().collect();
    let txt_chars: Vec<char> = norm_txt.chars().collect();
    glob_match_rec(&pat_chars, &txt_chars, 0, 0)
}

fn glob_match_rec(pat: &[char], txt: &[char], mut pi: usize, mut ti: usize) -> bool {
    // Iterative backtracking glob matcher (linear/bounded, zero stack overflow).
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    let mut star_is_double = false;

    while ti < txt.len() {
        if pi + 1 < pat.len() && pat[pi] == '*' && pat[pi + 1] == '*' {
            // Collapse `**/` to match zero or more path segments cleanly.
            pi += 2;
            if pi < pat.len() && pat[pi] == '/' {
                // Allow `**/foo` to match `foo` directly at root as well as `a/b/foo`.
                if glob_match_rec(pat, txt, pi + 1, ti) {
                    return true;
                }
            }
            star_pi = Some(pi);
            star_ti = ti;
            star_is_double = true;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi + 1);
            star_ti = ti;
            star_is_double = false;
            pi += 1;
        } else if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            if !star_is_double && txt[star_ti] == '/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pat.len() {
        if pat[pi] == '*'
            || (pat[pi] == '/' && pi >= 2 && pat[pi - 1] == '*' && pat[pi - 2] == '*')
        {
            pi += 1;
        } else {
            break;
        }
    }
    pi == pat.len()
}

fn default_schema_version() -> u32 {
    1
}
fn default_project_name() -> String {
    "workspace".to_string()
}
fn default_tier_tag() -> String {
    "domain".to_string()
}
fn default_owner_role() -> String {
    "backend".to_string()
}
fn default_held_out_prefixes() -> Vec<String> {
    vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
}
fn default_rt_paths() -> Vec<String> {
    vec!["**/src/rt/**".to_string(), "**/rt/**".to_string()]
}
fn default_layer_rule_id() -> String {
    "RADAR-LAYER-INVERSION".to_string()
}
fn default_dag_boundary_rule_id() -> String {
    "RADAR-CARGO-DAG-BOUNDARY".to_string()
}
fn default_p0_severity() -> FindingSeverity {
    FindingSeverity::P0
}
fn default_p1_severity() -> FindingSeverity {
    FindingSeverity::P1
}
fn default_true() -> bool {
    true
}
fn default_model_context_tokens() -> usize {
    200_000
}
fn default_capsule_lines() -> usize {
    MAX_PUSH_CAPSULE_LINES
}
fn default_shard_diff_lines() -> usize {
    MAX_AUDIT_SHARD_DIFF_LINES
}
fn default_shard_rendered_lines() -> usize {
    MAX_AUDIT_SHARD_RENDERED_LINES
}
fn default_soul_advisory_lines() -> usize {
    40
}
fn default_skill_advisory_lines() -> usize {
    70
}
fn default_capsule_token_ratio_bps() -> u32 {
    300
}
fn default_shard_token_ratio_bps() -> u32 {
    1200
}
fn default_min_rto_ms() -> u64 {
    15_000
}
fn default_max_rto_ms() -> u64 {
    600_000
}
fn default_initial_rto_ms() -> u64 {
    90_000
}
fn default_spawn_overhead_ms() -> u64 {
    8_000
}
fn default_ecosystem() -> String {
    "rust".to_string()
}
fn default_delivery_mode() -> DeliveryMode {
    DeliveryMode::LocalBranch
}
fn default_git_remote() -> String {
    "origin".to_string()
}
fn default_base_branch() -> String {
    "main".to_string()
}
fn default_branch_template() -> String {
    "orca/{run_id}".to_string()
}
fn default_merge_strategy() -> MergeStrategy {
    MergeStrategy::Squash
}
fn default_protected_branches() -> Vec<String> {
    vec![
        "main".to_string(),
        "master".to_string(),
        "release/*".to_string(),
    ]
}
fn default_slot_lease_ttl_mins() -> u64 {
    120
}
fn default_retain_last_runs() -> usize {
    20
}
fn default_target_cache_max_gb() -> u64 {
    15
}
fn default_otel_rotate_mb() -> u64 {
    50
}
fn default_goal_max_wall_clock_mins() -> u64 {
    120
}
fn default_goal_max_rounds_per_milestone() -> u32 {
    4
}
fn default_goal_max_stagnant_rounds() -> u32 {
    2
}
fn default_goal_max_token_budget() -> u64 {
    2_000_000
}
