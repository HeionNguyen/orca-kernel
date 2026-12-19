use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::contract::AuditFinding;

/// Hard effective diff line ceiling per domain audit shard (`S-VAA` Compositional Audit).
pub const MAX_AUDIT_SHARD_DIFF_LINES: usize = 1800;

/// Hard total rendered line ceiling per audit shard (guaranteed `< 2,000L`, eliminating `28,258L` monoliths).
pub const MAX_AUDIT_SHARD_RENDERED_LINES: usize = 1980;

/// Audit shard category separating domain-scoped shards from the single Global Cross-Tier Seam shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditShardKind {
    Domain,
    GlobalSeam,
    LiveE2e,
}

/// Structured `-U3` unified diff representation for a single changed file inside an audit shard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditFileDiff {
    pub rel_path: String,
    pub crate_name: String,
    pub tier_tag: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub hunks_u3: Vec<String>,
}

impl AuditFileDiff {
    pub fn effective_changed_lines(&self) -> usize {
        self.added_lines + self.removed_lines
    }
}

/// Risk classification derived from AST/CST static signals (`unsafe`/FFI, RT/concurrency, cross-tier seam, fan-in, API delta).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    #[default]
    Low,
    Medium,
    High,
}

/// Deterministic Risk-Weighted Audit Score breakdown for a single changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileRiskProfile {
    pub rel_path: String,
    pub risk_score: u32,
    pub risk_tier: RiskTier,
    pub has_unsafe_or_ffi: bool,
    pub is_rt_or_concurrency: bool,
    pub is_cross_tier_seam: bool,
    pub fan_in_callers: u32,
    pub api_delta_count: u32,
}

/// Single zero-duplication Compositional Audit Shard parameterized by Policy-as-Data token & line budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditShard {
    pub shard_id: String,
    pub kind: AuditShardKind,
    pub tier_tag: String,
    pub owner_role: String,
    pub crates: Vec<String>,
    pub obligation_ids: Vec<String>,
    pub files: Vec<String>,
    pub effective_diff_lines: usize,
    pub total_lines: usize,
    pub max_lines_budget: usize,
    #[serde(default)]
    pub estimated_tokens: usize,
    #[serde(default)]
    pub token_budget: usize,
    #[serde(default)]
    pub risk_score: u32,
    #[serde(default)]
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub elided_units: usize,
    pub markdown: String,
}

/// Findings submitted by one audit shard (or seam auditor) to the Deterministic Audit Reducer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShardVerdict {
    pub shard_id: String,
    pub owner_role: String,
    pub findings: Vec<AuditFinding>,
}

/// Final deterministic shipping gate verdict (`Gate Ship`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShipVerdict {
    Approved,
    ChangesRequired,
    BlockedReceiptChain,
}

/// Deterministic output of the `S-VAA` Audit Reducer (`review-r{round}.md` + machine-readable findings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReducedAuditReport {
    pub run_id: String,
    pub round: u32,
    pub verdict: ShipVerdict,
    pub p0_count: usize,
    pub p1_count: usize,
    pub p2_count: usize,
    pub deduplicated_findings: Vec<AuditFinding>,
    pub owners_required: Vec<String>,
    pub in_toto_chain_valid: bool,
    pub radar_findings_count: usize,
    pub markdown: String,
}

/// Single Risk-Weighted, Token-Budgeted Audit Batch assigned to one verifier worker/pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditBatchPlan {
    pub batch_id: String,
    pub owner_role: String,
    pub shard_ids: Vec<String>,
    pub total_diff_lines: usize,
    pub total_estimated_tokens: usize,
    pub max_risk_score: u32,
    pub max_risk_tier: RiskTier,
}

/// Complete Risk-Weighted Audit Execution Plan produced by `orca-kernel audit-plan --base --head`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditExecutionPlan {
    pub base_ref: String,
    pub head_ref: String,
    pub execution_mode: crate::execution::ExecutionMode,
    pub recommended_parallelism: u32,
    pub adaptive_timeout_secs: u64,
    pub total_shards: usize,
    pub high_risk_shards: usize,
    pub total_estimated_tokens: usize,
    pub batch_token_budget: usize,
    pub batches: Vec<AuditBatchPlan>,
    pub rationale: String,
}

/// Individual cross-tier seam or contract-readiness finding from Shift-Left RFC Review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RfcSeamFinding {
    pub code: String,
    pub severity: crate::contract::FindingSeverity,
    pub stage_id: String,
    pub crate_name: String,
    pub upstream_crate: Option<String>,
    pub message: String,
    pub remediation: String,
}

/// Shift-Left RFC Seam Check report produced by `orca-kernel audit-plan --rfc-contract <contract.ir.json>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RfcSeamReport {
    pub contract_id: String,
    pub contract_hash: String,
    pub seam_ready: bool,
    pub total_stages: usize,
    pub cross_tier_edges: usize,
    pub blocking_findings: usize,
    pub advisory_findings: usize,
    pub findings: Vec<RfcSeamFinding>,
    pub markdown: String,
}
