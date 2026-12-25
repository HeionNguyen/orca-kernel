pub mod governance;
pub mod matcher;
pub mod radar;
pub mod starter;
pub mod topology;

use std::fs;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{OrcaError, OrcaResult};
use crate::spec_ir::SpecVerificationGate;

pub use governance::{
    BudgetPolicy, DeliveryMode, DeliveryPolicy, GcPolicy, GoalPolicy, MergeStrategy,
    PackAxiomPolicy, SourcesPolicy, WorkflowPolicy, estimate_tokens,
};
pub use matcher::glob_match;
pub use radar::{CargoBoundaryRule, EntrypointLimitRule, ForbiddenImportRule, RadarPolicy};
pub use topology::{TopologyPolicy, TopologyRule};

/// Canonical schema version for `.orca/policy.toml` (clean-cut v2; zero legacy v1 shim).
pub const POLICY_SCHEMA_VERSION: u32 = 2;
/// Canonical relative path inside any repository for its declarative Policy-as-Data manifest.
pub const DEFAULT_REPO_POLICY_TOML: &str = ".orca/policy.toml";
/// Canonical relative path for the cryptographic Policy Triangulation & Drift Lockfile.
pub const DEFAULT_REPO_POLICY_LOCK: &str = ".orca/policy.lock";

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
    verification_gates: Vec<SpecVerificationGate>,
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
    #[serde(default)]
    pub verification_gates: Vec<SpecVerificationGate>,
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
        if raw.schema_version != POLICY_SCHEMA_VERSION {
            return Err(OrcaError::Validation(format!(
                "policy schema_version must be {POLICY_SCHEMA_VERSION}, got {}",
                raw.schema_version
            )));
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
        for gate in &raw.verification_gates {
            if gate.id.trim().is_empty() || gate.command.is_empty() || gate.timeout_secs == 0 {
                return Err(OrcaError::Validation(
                    "policy verification_gates require non-empty id, command, and timeout_secs > 0"
                        .to_string(),
                ));
            }
        }
        if raw.budgets.model_context_tokens == 0
            || raw.budgets.capsule_soft_lines == 0
            || raw.budgets.audit_shard_diff_lines == 0
            || raw.budgets.audit_shard_rendered_lines == 0
            || raw.budgets.pod_max_tool_calls == 0
            || raw.budgets.pod_max_bytes_written == 0
        {
            return Err(OrcaError::Validation(
                "policy budgets limits must all be > 0".to_string(),
            ));
        }
        if raw.workflow.controller_role.trim().is_empty()
            || raw.workflow.verifier_role.trim().is_empty()
            || raw.workflow.reliability_role.trim().is_empty()
        {
            return Err(OrcaError::Validation(
                "policy workflow role mappings must be non-empty".to_string(),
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
            verification_gates: raw.verification_gates,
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
    /// Loads and validates a `WorkspacePolicy` from a TOML manifest file.
    pub fn load_from_path(path: &Path) -> OrcaResult<Self> {
        if !path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "policy file does not exist: {}",
                path.display()
            )));
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| {
            OrcaError::Validation(format!(
                "failed to parse TOML policy {}: {e}",
                path.display()
            ))
        })
    }

    /// Resolves the active `WorkspacePolicy` in deterministic precedence order:
    /// 1. Explicit `--policy <path>` if provided.
    /// 2. `<repo_root>/.orca/policy.toml` if present.
    /// 3. `<main_repo>/.orca/policy.toml` when `repo_root` is inside a linked `git worktree`.
    /// 4. Repo-agnostic `WorkspacePolicy::neutral_default()`.
    pub fn load_for_repo(
        repo_root: &Path,
        explicit_path: Option<&Path>,
    ) -> OrcaResult<(Self, Option<PathBuf>)> {
        if let Some(p) = explicit_path {
            return Ok((Self::load_from_path(p)?, Some(p.to_path_buf())));
        }
        let toml_path = repo_root.join(DEFAULT_REPO_POLICY_TOML);
        if toml_path.is_file() {
            return Ok((Self::load_from_path(&toml_path)?, Some(toml_path)));
        }
        let main_root = crate::workspace::resolve_main_repo_root(repo_root);
        if main_root != repo_root {
            let main_toml = main_root.join(DEFAULT_REPO_POLICY_TOML);
            if main_toml.is_file() {
                return Ok((Self::load_from_path(&main_toml)?, Some(main_toml)));
            }
        }
        Ok((Self::neutral_default(), None))
    }

    /// Serializes this policy into human-editable TOML format.
    pub fn to_toml_string(&self) -> OrcaResult<String> {
        toml::to_string_pretty(self)
            .map_err(|e| OrcaError::Internal(format!("failed to serialize policy TOML: {e}")))
    }
}

fn default_schema_version() -> u32 {
    POLICY_SCHEMA_VERSION
}
fn default_project_name() -> String {
    "workspace".to_string()
}
fn default_ecosystem() -> String {
    "rust".to_string()
}
