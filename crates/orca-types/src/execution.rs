use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// OTP 4-Class Fault Supervision taxonomy for deterministic fault routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    /// Rate limit (HTTP 429), upstream overload, transient transport drop.
    /// Handled by Cap-and-Track shrink + cooldown requeue with ZERO coordinator wakeup.
    TransientQuota,
    /// Compile error, test failure, or bounded worker retry within budget.
    RecoverableTask,
    /// Out-of-scope write attempt, missing guarantee, or receipt violation.
    ContractViolation,
    /// Unrecoverable kernel/system/ledger invariant breach.
    Fatal,
}

/// Barrier completion policy for a wave join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BarrierPolicy {
    AllMustPass,
    AllSettled,
}

/// Lifecycle state of an atomic SQLite countdown barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BarrierStatus {
    Open,
    Fired,
    Aborted,
}

/// Persistent row snapshot for a wave barrier in `kernel.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BarrierRecord {
    pub barrier_id: String,
    pub run_id: String,
    pub wave_index: u32,
    pub expected_count: u32,
    pub settled_count: u32,
    pub passed_count: u32,
    pub failed_count: u32,
    pub policy: BarrierPolicy,
    pub status: BarrierStatus,
    pub created_at_ms: i64,
    pub fired_at_ms: Option<i64>,
}

/// Durable task lifecycle state inside the D-KPN ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Cooldown,
    Passed,
    Failed,
    ContractRejected,
    Cancelled,
}

/// Durable task row in `kernel.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TaskRecord {
    pub task_id: String,
    pub run_id: String,
    pub barrier_id: String,
    pub domain: String,
    pub priority: i32,
    pub status: TaskStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub next_eligible_at_ms: i64,
    pub receipt_hash: Option<String>,
    pub last_fault: Option<FaultClass>,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

/// Meta `Cap-and-Track` adaptive concurrency domain state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapacityDomainState {
    pub domain: String,
    pub max_cap: u32,
    pub current_cap: u32,
    pub in_flight: u32,
    pub consecutive_ok: u32,
    pub consecutive_429: u32,
    pub cooldown_until_ms: i64,
}

/// Append-only SHA-256 hash-chained event ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EventRecord {
    pub seq: i64,
    pub run_id: String,
    pub event_type: String,
    pub idempotency_key: Option<String>,
    pub payload_json: String,
    pub payload_hash: String,
    pub prev_hash: String,
    pub event_hash: String,
    pub created_at_ms: i64,
}

/// Result returned by an atomic `record_task_settlement` transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SettlementOutcome {
    pub task_id: String,
    pub barrier_id: String,
    pub deduplicated: bool,
    /// `true` for EXACTLY ONE transaction when `settled_count` reaches `expected_count` and status transitions `Open -> Fired`.
    pub barrier_fired: bool,
    pub barrier_status: BarrierStatus,
    pub settled_count: u32,
    pub expected_count: u32,
}

/// Human-in-the-loop Gate approval status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HumanGateStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

/// Action-hash & expiry-bound Human Gate record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HumanGateRecord {
    pub gate_id: String,
    pub run_id: String,
    pub task_id: String,
    pub action_name: String,
    pub action_hash: String,
    pub status: HumanGateStatus,
    pub expires_at_ms: i64,
    pub decided_by: Option<String>,
    pub decided_at_ms: Option<i64>,
}

/// Closed-loop feedback signal driving the AIMD Concurrency Controller (Jacobson 1988).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackSignal {
    /// Wave or task settled cleanly -> Additive Increase (`W(t+1) = min(max_cap, W(t) + 1)`).
    CleanWave,
    /// Upstream rate-limit (HTTP 429) -> Multiplicative Decrease (`W(t+1) = max(1, W(t) / 2)`) + cooldown.
    Quota429,
    /// Local CPU/RAM/build queue congestion -> Multiplicative Decrease (`W(t+1) = max(1, W(t) / 2)`).
    QueueCongestion,
}

/// Durable RFC 6298 Adaptive Timeout state (Jacobson/Karels: `SRTT`, `RTTVAR`, `RTO = clamp(SRTT + 4 * RTTVAR)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdaptiveRtoState {
    pub domain: String,
    pub sample_count: u64,
    pub srtt_ms: u64,
    pub rttvar_ms: u64,
    pub rto_ms: u64,
    pub min_rto_ms: u64,
    pub max_rto_ms: u64,
    pub updated_at_ms: i64,
}

/// Combined closed-loop AIMD + RFC 6298 state snapshot for a scheduling domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SchedulerDomainSnapshot {
    pub domain: String,
    pub hardware_parallelism: u32,
    pub capacity: CapacityDomainState,
    pub rto: AdaptiveRtoState,
}

/// Cost-model execution strategy chosen per wave via Amdahl's Law (`Inline` vs `FanOutPods`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Coordination/spawn overhead exceeds parallel gain (or `W(t) == 1`) -> execute sequentially inline.
    Inline,
    /// Parallel speedup strictly beats spawn overhead within active AIMD window -> fan out isolated CoW pods.
    FanOutPods,
}

/// Cost-model scheduling decision for a single topological wave in a `ContractIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaveScheduleEntry {
    pub wave_index: u32,
    pub stage_ids: Vec<String>,
    pub execution_mode: ExecutionMode,
    pub recommended_parallelism: u32,
    pub adaptive_timeout_secs: u64,
    pub estimated_serial_ms: u64,
    pub estimated_parallel_ms: u64,
    pub rationale: String,
}

/// Complete closed-loop schedule plan generated by `orca-kernel schedule plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractSchedulePlan {
    pub contract_id: String,
    pub domain: String,
    pub aimd_current_cap: u32,
    pub aimd_max_cap: u32,
    pub adaptive_rto_ms: u64,
    pub capsule_token_budget: usize,
    pub shard_token_budget: usize,
    pub waves: Vec<WaveScheduleEntry>,
}

/// Ready-to-run `orca-kernel` lifecycle commands bound to a Plane-3 Ephemeral Worker worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PodCommandTemplates {
    pub stage_bind: String,
    pub radar_check: String,
    pub verify_worktree: String,
    pub stage_unbind: String,
}

/// Plane-3 Ephemeral CoW Pod Dispatch Specification (`Cap_pod ⊑ Cap_domain` + Push Capsule + Adaptive RTO).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PodDispatchSpec {
    pub stage_id: String,
    pub wave_index: u32,
    pub crate_name: String,
    pub tier_tag: String,
    pub owner_role: String,
    pub execution_mode: ExecutionMode,
    pub adaptive_timeout_secs: u64,
    pub slot_id: String,
    pub attenuated_cap_token: crate::capability::CapToken,
    pub capsule_lines: usize,
    pub capsule_tokens: usize,
    pub capsule_token_budget: usize,
    pub elided_semantic_units: usize,
    pub commands: PodCommandTemplates,
    pub pod_prompt_markdown: String,
}

/// Wave-level Plane-3 dispatch bundle produced by `orca-kernel dispatch-spec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaveDispatchBundle {
    pub contract_id: String,
    pub contract_hash: String,
    pub wave_index: u32,
    pub domain: String,
    pub execution_mode: ExecutionMode,
    pub recommended_parallelism: u32,
    pub adaptive_rto_ms: u64,
    pub rationale: String,
    pub pods: Vec<PodDispatchSpec>,
}

/// Lifecycle state of an external runtime worker dispatch bound to a stage attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExternalDispatchStatus {
    Bound,
    Running,
    Verifying,
    Admitted,
    Rejected,
    Released,
}

impl ExternalDispatchStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bound => "bound",
            Self::Running => "running",
            Self::Verifying => "verifying",
            Self::Admitted => "admitted",
            Self::Rejected => "rejected",
            Self::Released => "released",
        }
    }

    pub fn parse_str(raw: &str) -> crate::OrcaResult<Self> {
        match raw {
            "bound" => Ok(Self::Bound),
            "running" => Ok(Self::Running),
            "verifying" => Ok(Self::Verifying),
            "admitted" => Ok(Self::Admitted),
            "rejected" => Ok(Self::Rejected),
            "released" => Ok(Self::Released),
            other => Err(crate::OrcaError::Validation(format!(
                "unknown external dispatch status '{other}'"
            ))),
        }
    }

    /// Returns `true` when the external dispatch holds an active lease/worktree requiring recovery tracking.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Bound | Self::Running | Self::Verifying)
    }
}

/// Durable ledger record mapping `(run_id, stage_id, attempt)` to an external execution runtime
/// dispatch (e.g. StablyAI Orca orchestration task/dispatch + Bot Item `#n` + Git worktree).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalDispatchRecord {
    pub dispatch_key: String,
    pub run_id: String,
    pub stage_id: String,
    pub attempt: u32,
    pub runtime_kind: String,
    pub external_run_id: Option<String>,
    pub external_task_id: Option<String>,
    pub external_dispatch: Option<String>,
    pub bot_item_number: Option<u64>,
    pub owner_bot_role: String,
    pub worktree_path: String,
    pub base_sha: String,
    pub status: ExternalDispatchStatus,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl ExternalDispatchRecord {
    /// Computes canonical primary key `"{run_id}:{stage_id}:{attempt}"`.
    pub fn make_key(run_id: &str, stage_id: &str, attempt: u32) -> String {
        format!("{run_id}:{stage_id}:{attempt}")
    }
}

