use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::capability::CapabilityArchetype;
use crate::error::OrcaError;
use crate::spec_ir::PolicyReadinessReport;

/// Deterministic Mealy Run State Machine states persisted in `kernel.sqlite` (`run_fsm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunFsmState {
    Idle,
    PolicySyncing,
    Bootstrapped,
    ContractCompiled,
    RfcVerified,
    WaveDispatched,
    WaveSettled,
    Auditing,
    QuotientFix,
    Admitted,
    Delivered,
    Cleaned,
    PausedForHuman,
    Aborted,
}

impl RunFsmState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::PolicySyncing => "policy_syncing",
            Self::Bootstrapped => "bootstrapped",
            Self::ContractCompiled => "contract_compiled",
            Self::RfcVerified => "rfc_verified",
            Self::WaveDispatched => "wave_dispatched",
            Self::WaveSettled => "wave_settled",
            Self::Auditing => "auditing",
            Self::QuotientFix => "quotient_fix",
            Self::Admitted => "admitted",
            Self::Delivered => "delivered",
            Self::Cleaned => "cleaned",
            Self::PausedForHuman => "paused_for_human",
            Self::Aborted => "aborted",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "idle" => Some(Self::Idle),
            "policy_syncing" => Some(Self::PolicySyncing),
            "bootstrapped" => Some(Self::Bootstrapped),
            "contract_compiled" => Some(Self::ContractCompiled),
            "rfc_verified" => Some(Self::RfcVerified),
            "wave_dispatched" => Some(Self::WaveDispatched),
            "wave_settled" => Some(Self::WaveSettled),
            "auditing" => Some(Self::Auditing),
            "quotient_fix" => Some(Self::QuotientFix),
            "admitted" => Some(Self::Admitted),
            "delivered" => Some(Self::Delivered),
            "cleaned" => Some(Self::Cleaned),
            "paused_for_human" => Some(Self::PausedForHuman),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Action kind emitted by the Mealy output function $\lambda(s)$ (`orca-kernel run next`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NextActionKind {
    BootstrapPolicy,
    RunKernelCommand,
    DispatchRole,
    AwaitBarrier,
    AwaitHumanGate,
    Complete,
    Abort,
}

/// Durable Mealy Run FSM record persisted in `kernel.sqlite` (`run_fsm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunFsmRecord {
    pub run_id: String,
    pub intent: String,
    pub state: RunFsmState,
    pub current_wave: u32,
    pub total_waves: u32,
    pub current_round: u32,
    pub contract_path: Option<String>,
    pub active_barrier_id: Option<String>,
    pub pending_gate_id: Option<String>,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

/// Deterministic next-step directive returned by `orca-kernel run next` (Zero-Boilerplate Prompting).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NextActionDirective {
    pub run_id: String,
    pub intent: String,
    pub current_state: RunFsmState,
    pub action_kind: NextActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_archetype: Option<CapabilityArchetype>,
    pub target_role: String,
    pub suggested_commands: Vec<String>,
    pub context_refs: Vec<String>,
    pub postcondition: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_drift_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_readiness: Option<PolicyReadinessReport>,
}

/// Idempotent Delivery Saga lifecycle state persisted in `kernel.sqlite` (`delivery_sagas`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliverySagaState {
    Pending,
    BranchCommitted,
    BranchPushed,
    PrSynced,
    CiVerified,
    Merged,
    Blocked,
}

impl DeliverySagaState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::BranchCommitted => "branch_committed",
            Self::BranchPushed => "branch_pushed",
            Self::PrSynced => "pr_synced",
            Self::CiVerified => "ci_verified",
            Self::Merged => "merged",
            Self::Blocked => "blocked",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "branch_committed" => Some(Self::BranchCommitted),
            "branch_pushed" => Some(Self::BranchPushed),
            "pr_synced" => Some(Self::PrSynced),
            "ci_verified" => Some(Self::CiVerified),
            "merged" => Some(Self::Merged),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
struct RawDeliveryEvidence {
    run_id: String,
    title: String,
    #[serde(default)]
    summary: String,
    contract_hash: String,
    #[serde(default)]
    policy_hash: String,
    in_toto_chain_hash: String,
    audit_verdict: String,
    #[serde(default)]
    p0_count: u32,
    #[serde(default)]
    p1_count: u32,
    #[serde(default)]
    touched_crates: Vec<String>,
    #[serde(default)]
    convergence_trace: Vec<String>,
    #[serde(default)]
    otel_summary: Option<String>,
}

/// Cryptographic & engineering evidence bundled into Conventional Commit trailers and PR Verification Dossier.
///
/// Enforces non-empty cryptographic anchor invariants via `#[serde(try_from = "RawDeliveryEvidence")]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawDeliveryEvidence")]
pub struct DeliveryEvidence {
    pub run_id: String,
    pub title: String,
    #[serde(default)]
    pub summary: String,
    pub contract_hash: String,
    #[serde(default)]
    pub policy_hash: String,
    pub in_toto_chain_hash: String,
    /// Must be `"approved"` with `p0_count == 0` before `deliver publish` allows remote push/PR.
    pub audit_verdict: String,
    #[serde(default)]
    pub p0_count: u32,
    #[serde(default)]
    pub p1_count: u32,
    #[serde(default)]
    pub touched_crates: Vec<String>,
    #[serde(default)]
    pub convergence_trace: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otel_summary: Option<String>,
}

impl TryFrom<RawDeliveryEvidence> for DeliveryEvidence {
    type Error = OrcaError;

    fn try_from(raw: RawDeliveryEvidence) -> Result<Self, Self::Error> {
        if raw.run_id.trim().is_empty() {
            return Err(OrcaError::Validation(
                "DeliveryEvidence run_id must be non-empty".to_string(),
            ));
        }
        if raw.contract_hash.trim().is_empty() {
            return Err(OrcaError::Validation(
                "DeliveryEvidence contract_hash must be non-empty".to_string(),
            ));
        }
        if raw.in_toto_chain_hash.trim().is_empty() {
            return Err(OrcaError::Validation(
                "DeliveryEvidence in_toto_chain_hash must be non-empty".to_string(),
            ));
        }
        if raw.audit_verdict.trim().is_empty() {
            return Err(OrcaError::Validation(
                "DeliveryEvidence audit_verdict must be non-empty".to_string(),
            ));
        }
        Ok(Self {
            run_id: raw.run_id,
            title: raw.title,
            summary: raw.summary,
            contract_hash: raw.contract_hash,
            policy_hash: raw.policy_hash,
            in_toto_chain_hash: raw.in_toto_chain_hash,
            audit_verdict: raw.audit_verdict,
            p0_count: raw.p0_count,
            p1_count: raw.p1_count,
            touched_crates: raw.touched_crates,
            convergence_trace: raw.convergence_trace,
            otel_summary: raw.otel_summary,
        })
    }
}

/// Durable Delivery Saga row persisted in `kernel.sqlite` (`delivery_sagas`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeliverySagaRecord {
    pub saga_id: String,
    pub run_id: String,
    pub idempotency_key: String,
    pub branch_name: String,
    pub base_branch: String,
    pub target_remote: String,
    pub commit_sha: Option<String>,
    pub pr_url: Option<String>,
    pub pr_number: Option<u64>,
    pub state: DeliverySagaState,
    pub action_hash: String,
    pub human_gate_id: Option<String>,
    pub updated_at_ms: i64,
}

/// Structured output returned by `orca-kernel deliver prepare` and `orca-kernel deliver publish`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeliveryResult {
    pub saga: DeliverySagaRecord,
    pub commit_message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dossier_markdown: Option<String>,
    pub pushed: bool,
    pub pr_created_or_updated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_passed: Option<bool>,
    pub merged: bool,
}

/// Lease lifecycle state of a CoW shadow slot (`slot_leases`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SlotLeaseStatus {
    Active,
    Committed,
    Aborted,
    Reclaimed,
}

impl SlotLeaseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::Reclaimed => "reclaimed",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "committed" => Some(Self::Committed),
            "aborted" => Some(Self::Aborted),
            "reclaimed" => Some(Self::Reclaimed),
            _ => None,
        }
    }
}

/// Durable CoW slot lease row persisted in `kernel.sqlite` (`slot_leases`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SlotLeaseRecord {
    pub slot_id: String,
    pub run_id: String,
    pub wave_index: u32,
    pub status: SlotLeaseStatus,
    pub created_at_ms: i64,
    pub lease_expires_at_ms: i64,
    pub reclaimed_at_ms: Option<i64>,
}

/// 3-Tier Lease-Based Garbage Collection tier (`orca-kernel gc --tier ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GcTier {
    /// Safe reversible sweep: reclaims committed/aborted/expired slots & tmp; preserves warm Cargo targets & ledger.
    Safe,
    /// Policy retention sweep: Safe + rotates oversized `otel.jsonl` + LRU-evicts `targets/` above `target_cache_max_gb`.
    Retention,
    /// Destructive purge (`--tier destructive`): purges all non-active `targets/` Cargo caches (requires Human Gate).
    Destructive,
}

/// Structured report emitted by `orca-kernel gc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GcReport {
    pub tier: GcTier,
    pub reclaimed_slots: Vec<String>,
    pub reclaimed_tmp_dirs: Vec<String>,
    pub reclaimed_targets: Vec<String>,
    pub rotated_traces: Vec<String>,
    pub preserved_targets: Vec<String>,
    pub skipped_active_slots: Vec<String>,
    pub bytes_reclaimed: u64,
}

/// Lifecycle state of a Bounded Closed-Loop Goal Supervisor run (`goal_runs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GoalRunStatus {
    Active,
    PausedForHuman,
    Completed,
    Aborted,
}

impl GoalRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PausedForHuman => "paused_for_human",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "paused_for_human" => Some(Self::PausedForHuman),
            "completed" => Some(Self::Completed),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Lifecycle state of an individual milestone inside a `GoalRun` (`goal_milestones`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GoalMilestoneStatus {
    Pending,
    Active,
    Completed,
    Paused,
    Aborted,
}

impl GoalMilestoneStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Paused => "paused",
            Self::Aborted => "aborted",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "completed" => Some(Self::Completed),
            "paused" => Some(Self::Paused),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Deterministic Circuit Breaker trip reasons for `GoalSupervisor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CircuitBreakerReason {
    /// $V(r) \ge_{\text{lex}} V(r-1)$ for `goal.max_stagnant_rounds` consecutive rounds.
    LyapunovStagnation,
    /// Finding signature hash $H(r) \in \{H(1), \dots, H(r-1)\}$ (ping-pong fix loop).
    OscillationDetected,
    /// Milestone rounds reached `goal.max_rounds_per_milestone`.
    MaxRoundsExceeded,
    /// Wall-clock duration reached `goal.max_wall_clock_mins`.
    WallClockExceeded,
    /// Accumulated token footprint reached `goal.max_token_budget`.
    TokenBudgetExceeded,
    /// Explicitly paused by operator (`orca-kernel goal pause`).
    HumanRequestedPause,
}

impl CircuitBreakerReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LyapunovStagnation => "lyapunov_stagnation",
            Self::OscillationDetected => "oscillation_detected",
            Self::MaxRoundsExceeded => "max_rounds_exceeded",
            Self::WallClockExceeded => "wall_clock_exceeded",
            Self::TokenBudgetExceeded => "token_budget_exceeded",
            Self::HumanRequestedPause => "human_requested_pause",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "lyapunov_stagnation" => Some(Self::LyapunovStagnation),
            "oscillation_detected" => Some(Self::OscillationDetected),
            "max_rounds_exceeded" => Some(Self::MaxRoundsExceeded),
            "wall_clock_exceeded" => Some(Self::WallClockExceeded),
            "token_budget_exceeded" => Some(Self::TokenBudgetExceeded),
            "human_requested_pause" => Some(Self::HumanRequestedPause),
            _ => None,
        }
    }
}

/// Lexicographic Lyapunov Progress Vector $V(r) = (|P0_r|, |P1_r|, |\text{failed\_oracles}_r|)$.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct LyapunovVector {
    pub p0_count: u32,
    pub p1_count: u32,
    pub failed_oracles: u32,
}

impl LyapunovVector {
    pub const fn new(p0_count: u32, p1_count: u32, failed_oracles: u32) -> Self {
        Self {
            p0_count,
            p1_count,
            failed_oracles,
        }
    }

    pub const fn is_zero(self) -> bool {
        self.p0_count == 0 && self.p1_count == 0 && self.failed_oracles == 0
    }

    /// Strict lexicographic decrease: $V_{\text{new}} <_{\text{lex}} V_{\text{prev}}$.
    pub fn strictly_improved_over(self, prev: Self) -> bool {
        self < prev
    }

    pub fn label(self, round: u32) -> String {
        format!(
            "V({round})=({},{},{})",
            self.p0_count, self.p1_count, self.failed_oracles
        )
    }
}

/// Durable milestone row persisted in `kernel.sqlite` (`goal_milestones`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GoalMilestoneRecord {
    pub goal_id: String,
    pub milestone_index: u32,
    pub milestone_id: String,
    pub run_id: String,
    pub base_branch: String,
    pub branch_name: String,
    pub status: GoalMilestoneStatus,
    pub rounds_completed: u32,
    pub stagnant_rounds: u32,
    pub last_lyapunov: Option<LyapunovVector>,
    pub seen_finding_hashes: Vec<String>,
    pub convergence_trace: Vec<String>,
    pub completed_commit_sha: Option<String>,
    pub updated_at_ms: i64,
}

/// Durable Goal Supervisor run row persisted in `kernel.sqlite` (`goal_runs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GoalRunRecord {
    pub goal_id: String,
    pub title: String,
    pub status: GoalRunStatus,
    pub current_milestone_index: u32,
    pub total_milestones: u32,
    pub started_at_ms: i64,
    pub elapsed_tokens: u64,
    pub pause_reason: Option<CircuitBreakerReason>,
    pub pause_detail: Option<String>,
    pub last_good_commit_sha: Option<String>,
    pub updated_at_ms: i64,
}

/// Decision emitted by `orca-kernel goal tick`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GoalTickAction {
    ContinueMilestone,
    CompileQuotientFix,
    AdvanceNextMilestone,
    PausedCircuitBreaker,
    GoalCompleted,
    Aborted,
}

/// Structured output returned by `orca-kernel goal tick`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GoalTickOutcome {
    pub goal: GoalRunRecord,
    pub active_milestone: Option<GoalMilestoneRecord>,
    pub action: GoalTickAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<CircuitBreakerReason>,
    /// Compact cross-milestone handoff summary for context window reset when advancing milestones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_handoff_context: Option<String>,
    pub suggested_commands: Vec<String>,
    pub detail: String,
}
