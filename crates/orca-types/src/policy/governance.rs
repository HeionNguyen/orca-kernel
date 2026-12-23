use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::audit::{MAX_AUDIT_SHARD_DIFF_LINES, MAX_AUDIT_SHARD_RENDERED_LINES};
use crate::contract::MAX_PUSH_CAPSULE_LINES;

/// Soft, model-aware budgeting, pod resource envelopes & SLO calibration parameters.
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
    /// Maximum MCP/ACI tool calls granted to an attenuated Plane-3 Ephemeral Pod.
    #[serde(default = "default_pod_max_tool_calls")]
    pub pod_max_tool_calls: u32,
    /// Maximum written bytes granted to an attenuated Plane-3 Ephemeral Pod.
    #[serde(default = "default_pod_max_bytes_written")]
    pub pod_max_bytes_written: u64,
    /// Minimum semantic MCP tool adherence SLO in basis points before SRE flags degradation (default `8500` = `85%`).
    #[serde(default = "default_slo_min_tool_adherence_bps")]
    pub slo_min_tool_adherence_bps: u32,
    /// Span error rate SLO threshold in basis points for degraded warning (default `1000` = `10%`).
    #[serde(default = "default_slo_max_error_rate_bps")]
    pub slo_max_error_rate_bps: u32,
    /// Span error rate SLO threshold in basis points triggering AIMD congestion backoff (default `1500` = `15%`).
    #[serde(default = "default_slo_congestion_error_rate_bps")]
    pub slo_congestion_error_rate_bps: u32,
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
            pod_max_tool_calls: default_pod_max_tool_calls(),
            pod_max_bytes_written: default_pod_max_bytes_written(),
            slo_min_tool_adherence_bps: default_slo_min_tool_adherence_bps(),
            slo_max_error_rate_bps: default_slo_max_error_rate_bps(),
            slo_congestion_error_rate_bps: default_slo_congestion_error_rate_bps(),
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

/// Formal 5-Axiom CS verification policy enforced by `validate-packs` (independent of arbitrary bot names).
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
    /// Optional list of required role IDs for this specific workspace (empty = accept ANY valid roster).
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// Advisory soft line target for `SOUL.md` (emits telemetry warning, never blocks unless 0 lines).
    #[serde(default = "default_soul_advisory_lines")]
    pub soul_advisory_lines: usize,
    /// Advisory soft line target for `SKILL.md` (emits telemetry warning, never blocks unless 0 lines).
    #[serde(default = "default_skill_advisory_lines")]
    pub skill_advisory_lines: usize,
    /// Non-blocking soft hygiene check reporting prose deny-list anti-patterns in advisories.
    #[serde(default = "default_true")]
    pub check_intent_driven_hygiene: bool,
    /// Optional policy-specified terms that MUST NOT appear inside global project-agnostic bot packs.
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
    /// Normative specification files (e.g. `["AGENTS.md", "docs/ARCHITECTURE.md"]`).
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
    /// Require `.orca/policy.lock` freshness before advancing runs (warns on spec/Cargo drift).
    #[serde(default = "default_true")]
    pub require_policy_lock_fresh: bool,
    /// Automatically run `calibrate --apply` after run admission to close the AIMD/RTO feedback loop.
    #[serde(default = "default_true")]
    pub auto_calibrate_on_complete: bool,
    /// Policy-configurable role ID mapped to `CapabilityArchetype::Controller` (default `"lead"`).
    #[serde(default = "default_controller_role")]
    pub controller_role: String,
    /// Policy-configurable role ID mapped to `CapabilityArchetype::AdversarialVerifier` (default `"audit"`).
    #[serde(default = "default_verifier_role")]
    pub verifier_role: String,
    /// Policy-configurable role ID mapped to `CapabilityArchetype::ReliabilitySteward` (default `"ops"`).
    #[serde(default = "default_reliability_role")]
    pub reliability_role: String,
}

impl Default for WorkflowPolicy {
    fn default() -> Self {
        Self {
            require_shift_left_rfc: true,
            require_policy_lock_fresh: true,
            auto_calibrate_on_complete: true,
            controller_role: default_controller_role(),
            verifier_role: default_verifier_role(),
            reliability_role: default_reliability_role(),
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
    /// Automatically merge PR only after all cryptographic proofs + verifier + Held-Out + CI checks pass.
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
    12_000
}
fn default_pod_max_tool_calls() -> u32 {
    250
}
fn default_pod_max_bytes_written() -> u64 {
    16 * 1024 * 1024
}
fn default_slo_min_tool_adherence_bps() -> u32 {
    8_500
}
fn default_slo_max_error_rate_bps() -> u32 {
    1_000
}
fn default_slo_congestion_error_rate_bps() -> u32 {
    1_500
}
fn default_controller_role() -> String {
    "lead".to_string()
}
fn default_verifier_role() -> String {
    "audit".to_string()
}
fn default_reliability_role() -> String {
    "ops".to_string()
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
