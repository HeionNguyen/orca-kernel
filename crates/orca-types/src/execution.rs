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
