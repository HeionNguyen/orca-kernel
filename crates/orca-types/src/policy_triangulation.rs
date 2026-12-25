use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::intel::WorkspaceDagSnapshot;

/// Workspace-level Rust lint configuration extracted directly from root `Cargo.toml` (`[workspace.lints]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CargoWorkspaceLintFacts {
    pub deny_unwrap_used: bool,
    pub deny_expect_used: bool,
    pub deny_panic: bool,
    pub deny_todo: bool,
    pub deny_unimplemented: bool,
    pub deny_dbg_macro: bool,
    pub deny_unsafe_op_in_unsafe_fn: bool,
    #[serde(default)]
    pub raw_clippy_denies: Vec<String>,
}

/// Binary entrypoint file measurement extracted from a Rust workspace member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EntrypointFact {
    pub crate_name: String,
    pub rel_path: String,
    pub line_count: usize,
}

/// Discovered normative specification document, gate script, or CI workflow in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpecDocumentFact {
    pub rel_path: String,
    pub sha256: String,
    pub line_count: usize,
    /// Classification: `"primary_normative"`, `"reference_doc"`, `"gate_script"`, or `"ci_workflow"`.
    pub kind: String,
    /// Top Markdown section headings (`#` / `##` / `###`, capped at 25) prefixed with 1-based line numbers (`L<n>: ...`) for targeted `lens(mode="range")` reading.
    #[serde(default)]
    pub headings: Vec<String>,
}

/// Discovered Git remote configuration (read-only metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GitRemoteFact {
    pub remote_name: String,
    pub url: String,
    pub default_branch: Option<String>,
}

/// Ground-Truth Compiler & Workspace Facts ($\mathcal{R}$) extracted deterministically (0 LLM) from a Rust repo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RustWorkspaceFacts {
    pub workspace_root: String,
    pub project_name: String,
    pub edition: Option<String>,
    pub repository_url: Option<String>,
    pub dag: WorkspaceDagSnapshot,
    pub workspace_members_sha256: String,
    pub cargo_toml_sha256: Option<String>,
    pub workspace_lints: CargoWorkspaceLintFacts,
    pub entrypoints: Vec<EntrypointFact>,
    pub critical_paths_detected: Vec<String>,
    pub normative_docs: Vec<SpecDocumentFact>,
    pub git_remotes: Vec<GitRemoteFact>,
    /// `true` iff `.orca/` is currently excluded from Git tracking (via `.git/info/exclude` or `.gitignore`).
    #[serde(default)]
    pub git_excluded_orca: bool,
}

/// Formal 4-Quadrant Epistemic Reconciliation Classification ($\mathcal{R} \bowtie \mathcal{S}$).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileQuadrant {
    /// Q1 ($\mathcal{R} \cap \mathcal{S}$): Rule matches live workspace reality with zero violations.
    Verified,
    /// Q2a ($\mathcal{S} \setminus \mathcal{R}$, forward-looking): Rule guards a planned future crate/dependency/path.
    PlannedGuard,
    /// Q2b ($\mathcal{S} \setminus \mathcal{R}$, debt): Rule matches live workspace and exposes existing technical debt.
    LegacyDebt,
    /// Q3 ($\mathcal{R} \setminus \mathcal{S}$): Live workspace crate or normative doc lacks explicit policy coverage.
    UncoveredReality,
    /// Q4 ($\mathcal{R} \bot \mathcal{S}$): Direct architectural contradiction blocking ratification.
    HardConflict,
}

/// Single reconciled finding produced by `orca-kernel policy reconcile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReconcileItem {
    pub quadrant: ReconcileQuadrant,
    /// Subsystem category: `"topology"`, `"cargo_boundary"`, `"entrypoint_limit"`, `"cst_invariant"`, `"sources"`, `"workspace_lints"`.
    pub category: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    pub detail: String,
    pub remediation: String,
}

/// Deterministic 4-Quadrant Reconciliation Report produced by the TCB Policy Proof-Checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyReconcileReport {
    pub policy_path: Option<String>,
    pub policy_sha256: String,
    /// `true` iff `hard_conflict_count == 0` (safe to ratify & stamp `.orca/policy.lock`).
    pub ratifiable: bool,
    pub verified_count: usize,
    pub planned_guard_count: usize,
    pub legacy_debt_count: usize,
    pub uncovered_reality_count: usize,
    pub hard_conflict_count: usize,
    pub items: Vec<ReconcileItem>,
}

/// Compact summary embedded inside `.orca/policy.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyLockSummary {
    pub verified_count: usize,
    pub planned_guard_count: usize,
    pub legacy_debt_count: usize,
    pub uncovered_reality_count: usize,
    pub hard_conflict_count: usize,
}

/// Cryptographic Drift-Monitoring Lockfile (`.orca/policy.lock`) ratified after 4-Quadrant Reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyLockfile {
    pub schema_version: u32,
    pub policy_path: String,
    pub policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_ir_sha256: Option<String>,
    pub workspace_members_sha256: String,
    pub cargo_toml_sha256: Option<String>,
    pub spec_sources_sha256: BTreeMap<String, String>,
    pub reconcile_summary: PolicyLockSummary,
    pub locked_at_ms: i64,
}

/// Single detected drift item returned by `orca-kernel policy check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDriftFinding {
    /// Drift kind: `"lockfile_missing"`, `"policy_modified"`, `"cargo_toml_changed"`,
    /// `"workspace_members_changed"`, `"spec_source_modified"`, `"spec_source_missing"`.
    pub kind: String,
    pub target: String,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub detail: String,
}

/// Result of sub-10ms Continuous Drift Gate verification (`orca-kernel policy check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDriftReport {
    pub fresh: bool,
    pub lockfile_path: String,
    pub policy_path: String,
    pub findings: Vec<PolicyDriftFinding>,
}
