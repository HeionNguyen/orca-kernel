use orca_types::{
    BarrierPolicy, BarrierRecord, BarrierStatus, CapacityDomainState, DeliverySagaRecord,
    DeliverySagaState, FaultClass, HumanGateRecord, HumanGateStatus, OrcaError, OrcaResult,
    SlotLeaseRecord, SlotLeaseStatus, TaskRecord, TaskStatus,
};
use rusqlite::{Connection, OptionalExtension, params};

pub(crate) fn map_sql_err(err: rusqlite::Error) -> OrcaError {
    OrcaError::Ledger(err.to_string())
}

pub(super) fn query_task(conn: &Connection, task_id: &str) -> OrcaResult<TaskRecord> {
    conn.query_row(
        "SELECT task_id, run_id, barrier_id, domain, priority, status, attempts, max_attempts, next_eligible_at_ms, receipt_hash, last_fault, last_error, updated_at_ms
         FROM tasks WHERE task_id = ?1",
        params![task_id],
        parse_task_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("task '{task_id}' not found")))
}

pub(super) fn query_barrier(conn: &Connection, barrier_id: &str) -> OrcaResult<BarrierRecord> {
    conn.query_row(
        "SELECT barrier_id, run_id, wave_index, expected_count, settled_count, passed_count, failed_count, policy, status, created_at_ms, fired_at_ms
         FROM barriers WHERE barrier_id = ?1",
        params![barrier_id],
        parse_barrier_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("barrier '{barrier_id}' not found")))
}

pub(super) fn query_human_gate(conn: &Connection, gate_id: &str) -> OrcaResult<HumanGateRecord> {
    conn.query_row(
        "SELECT gate_id, run_id, task_id, action_name, action_hash, status, expires_at_ms, decided_by, decided_at_ms
         FROM human_gates WHERE gate_id = ?1",
        params![gate_id],
        parse_human_gate_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("human gate '{gate_id}' not found")))
}

pub(super) fn parse_task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
    let status_str: String = r.get(5)?;
    let last_fault_str: Option<String> = r.get(10)?;
    Ok(TaskRecord {
        task_id: r.get(0)?,
        run_id: r.get(1)?,
        barrier_id: r.get(2)?,
        domain: r.get(3)?,
        priority: r.get(4)?,
        status: str_to_task_status(&status_str),
        attempts: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
        max_attempts: u32::try_from(r.get::<_, i64>(7)?).unwrap_or(1),
        next_eligible_at_ms: r.get(8)?,
        receipt_hash: r.get(9)?,
        last_fault: last_fault_str.as_deref().and_then(str_to_fault_class),
        last_error: r.get(11)?,
        updated_at_ms: r.get(12)?,
    })
}

pub(super) fn parse_barrier_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<BarrierRecord> {
    let policy_str: String = r.get(7)?;
    let status_str: String = r.get(8)?;
    Ok(BarrierRecord {
        barrier_id: r.get(0)?,
        run_id: r.get(1)?,
        wave_index: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
        expected_count: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
        settled_count: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
        passed_count: u32::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
        failed_count: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
        policy: str_to_barrier_policy(&policy_str),
        status: str_to_barrier_status(&status_str),
        created_at_ms: r.get(9)?,
        fired_at_ms: r.get(10)?,
    })
}

pub(super) fn parse_human_gate_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HumanGateRecord> {
    let status_str: String = r.get(5)?;
    Ok(HumanGateRecord {
        gate_id: r.get(0)?,
        run_id: r.get(1)?,
        task_id: r.get(2)?,
        action_name: r.get(3)?,
        action_hash: r.get(4)?,
        status: str_to_human_gate_status(&status_str),
        expires_at_ms: r.get(6)?,
        decided_by: r.get(7)?,
        decided_at_ms: r.get(8)?,
    })
}

pub(super) fn parse_capacity_domain_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<CapacityDomainState> {
    Ok(CapacityDomainState {
        domain: r.get(0)?,
        max_cap: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(1),
        current_cap: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(1),
        in_flight: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
        consecutive_ok: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
        consecutive_429: u32::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
        cooldown_until_ms: r.get(6)?,
    })
}

pub(super) fn parse_slot_lease_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SlotLeaseRecord> {
    let status_s: String = r.get(3)?;
    Ok(SlotLeaseRecord {
        slot_id: r.get(0)?,
        run_id: r.get(1)?,
        wave_index: u32::try_from(r.get::<_, i64>(2)?.max(0)).unwrap_or(0),
        status: SlotLeaseStatus::parse_str(&status_s).unwrap_or(SlotLeaseStatus::Active),
        created_at_ms: r.get(4)?,
        lease_expires_at_ms: r.get(5)?,
        reclaimed_at_ms: r.get(6)?,
    })
}

pub(super) fn parse_delivery_saga_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<DeliverySagaRecord> {
    let state_s: String = r.get(9)?;
    let pr_num: Option<i64> = r.get(8)?;
    Ok(DeliverySagaRecord {
        saga_id: r.get(0)?,
        run_id: r.get(1)?,
        idempotency_key: r.get(2)?,
        branch_name: r.get(3)?,
        base_branch: r.get(4)?,
        target_remote: r.get(5)?,
        commit_sha: r.get(6)?,
        pr_url: r.get(7)?,
        pr_number: pr_num.and_then(|n| u64::try_from(n).ok()),
        state: DeliverySagaState::parse_str(&state_s).unwrap_or(DeliverySagaState::Pending),
        action_hash: r.get(10)?,
        human_gate_id: r.get(11)?,
        updated_at_ms: r.get(12)?,
    })
}

pub(super) const fn barrier_policy_to_str(policy: BarrierPolicy) -> &'static str {
    match policy {
        BarrierPolicy::AllMustPass => "all_must_pass",
        BarrierPolicy::AllSettled => "all_settled",
    }
}

pub(super) fn str_to_barrier_policy(s: &str) -> BarrierPolicy {
    match s {
        "all_settled" => BarrierPolicy::AllSettled,
        _ => BarrierPolicy::AllMustPass,
    }
}

pub(super) fn str_to_barrier_status(s: &str) -> BarrierStatus {
    match s {
        "fired" => BarrierStatus::Fired,
        "aborted" => BarrierStatus::Aborted,
        _ => BarrierStatus::Open,
    }
}

pub(super) fn str_to_task_status(s: &str) -> TaskStatus {
    match s {
        "running" => TaskStatus::Running,
        "cooldown" => TaskStatus::Cooldown,
        "passed" => TaskStatus::Passed,
        "failed" => TaskStatus::Failed,
        "contract_rejected" => TaskStatus::ContractRejected,
        "cancelled" => TaskStatus::Cancelled,
        _ => TaskStatus::Pending,
    }
}

pub(super) const fn fault_class_to_str(fault: FaultClass) -> &'static str {
    match fault {
        FaultClass::TransientQuota => "transient_quota",
        FaultClass::RecoverableTask => "recoverable_task",
        FaultClass::ContractViolation => "contract_violation",
        FaultClass::Fatal => "fatal",
    }
}

pub(super) fn str_to_fault_class(s: &str) -> Option<FaultClass> {
    match s {
        "transient_quota" => Some(FaultClass::TransientQuota),
        "recoverable_task" => Some(FaultClass::RecoverableTask),
        "contract_violation" => Some(FaultClass::ContractViolation),
        "fatal" => Some(FaultClass::Fatal),
        _ => None,
    }
}

pub(super) const fn human_gate_status_to_str(status: HumanGateStatus) -> &'static str {
    match status {
        HumanGateStatus::Pending => "pending",
        HumanGateStatus::Approved => "approved",
        HumanGateStatus::Rejected => "rejected",
        HumanGateStatus::Expired => "expired",
    }
}

pub(super) fn str_to_human_gate_status(s: &str) -> HumanGateStatus {
    match s {
        "approved" => HumanGateStatus::Approved,
        "rejected" => HumanGateStatus::Rejected,
        "expired" => HumanGateStatus::Expired,
        _ => HumanGateStatus::Pending,
    }
}
