pub mod fsm;
pub mod goal;
pub mod ledger;
pub mod scheduler;

pub use fsm::{RunFsmUpdate, compute_next_action, is_legal_transition};
pub use goal::{GoalRoundObservation, compute_findings_signature_hash};
pub use ledger::{FaultOutcome, KernelEngine, RecoveryReport};
pub use scheduler::{hardware_parallelism, plan_contract_schedule, update_rfc6298_rto};

#[cfg(test)]
mod tests {
    use orca_types::{BarrierPolicy, BarrierStatus, FaultClass, OrcaError, OrcaResult, TaskStatus};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn atomic_barrier_fires_exactly_once_and_enforces_idempotency() -> OrcaResult<()> {
        let dir = TempDir::new()?;
        let db = dir.path().join("kernel.sqlite");
        let engine = KernelEngine::open(&db)?;
        engine.create_run("run-1", "hash-c1")?;
        engine.ensure_capacity_domain("llm-default", 4)?;
        engine.open_wave_barrier("bar-w0", "run-1", 0, 2, BarrierPolicy::AllMustPass)?;
        engine.enqueue_task("t1", "run-1", "bar-w0", "llm-default", 10, 3)?;
        engine.enqueue_task("t2", "run-1", "bar-w0", "llm-default", 10, 3)?;

        let d1 = engine.dispatch_next_ready("llm-default", 1000)?;
        let d2 = engine.dispatch_next_ready("llm-default", 1000)?;
        assert!(d1.is_some() && d2.is_some());

        let s1 = engine.record_task_settlement("t1", "idem-t1", true, Some("r1"), None)?;
        assert!(!s1.barrier_fired);
        assert_eq!(s1.settled_count, 1);

        // Duplicate identical idempotency_key is cleanly deduplicated.
        let s1_dup = engine.record_task_settlement("t1", "idem-t1", true, Some("r1"), None)?;
        assert!(s1_dup.deduplicated);
        assert!(!s1_dup.barrier_fired);
        assert_eq!(s1_dup.settled_count, 1);

        // Conflicting payload under same idempotency_key MUST fail with IdempotencyConflict.
        let conflict = engine.record_task_settlement("t1", "idem-t1", false, Some("r1"), Some("err"));
        assert!(matches!(conflict, Err(OrcaError::IdempotencyConflict { .. })));

        // Second task settles -> barrier fires EXACTLY ONCE!
        let s2 = engine.record_task_settlement("t2", "idem-t2", true, Some("r2"), None)?;
        assert!(s2.barrier_fired);
        assert_eq!(s2.barrier_status, BarrierStatus::Fired);
        assert_eq!(s2.settled_count, 2);

        // Re-sending s2 MUST NOT fire again.
        let s2_dup = engine.record_task_settlement("t2", "idem-t2", true, Some("r2"), None)?;
        assert!(s2_dup.deduplicated);
        assert!(!s2_dup.barrier_fired);

        assert!(engine.verify_event_hash_chain()?);
        Ok(())
    }

    #[test]
    fn transient_quota_shrinks_cap_without_spurious_wakeup() -> OrcaResult<()> {
        let dir = TempDir::new()?;
        let engine = KernelEngine::open(dir.path().join("kernel.sqlite"))?;
        engine.create_run("run-q", "hash-q")?;
        engine.ensure_capacity_domain("claude", 4)?;
        engine.open_wave_barrier("bar-q", "run-q", 0, 1, BarrierPolicy::AllMustPass)?;
        engine.enqueue_task("tq", "run-q", "bar-q", "claude", 10, 3)?;

        let claimed = engine.dispatch_next_ready("claude", 1000)?;
        assert!(claimed.is_some());

        let fault = engine.record_fault("tq", FaultClass::TransientQuota, "HTTP 429", 1050, 500)?;
        assert!(!fault.coordinator_wakeup);
        assert!(!fault.barrier_fired);
        assert!(fault.requeued);
        assert_eq!(fault.new_task_status, TaskStatus::Cooldown);
        assert_eq!(fault.domain_current_cap, 2);

        // Before cooldown ends, dispatch returns None.
        assert!(engine.dispatch_next_ready("claude", 1200)?.is_none());
        // After cooldown ends, task is cleanly re-dispatched.
        let resumed = engine.dispatch_next_ready("claude", 1600)?;
        assert!(resumed.is_some());
        Ok(())
    }
}
