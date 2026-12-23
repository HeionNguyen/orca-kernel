use orca_types::{
    BarrierPolicy, BarrierRecord, BarrierStatus, FaultClass, OrcaError, OrcaResult,
    SettlementOutcome, TaskRecord, TaskStatus, now_epoch_ms, sha256_str,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::events::{append_event_tx, find_idempotency_payload_hash_tx};
use super::rows::{
    barrier_policy_to_str, fault_class_to_str, map_sql_err, parse_barrier_row, parse_task_row,
    query_barrier, query_task, str_to_barrier_status,
};
use super::{FaultOutcome, KernelEngine};

impl KernelEngine {
    /// Opens an atomic SQLite countdown barrier for a wave (`expected_count` parallel tasks).
    pub fn open_wave_barrier(
        &self,
        barrier_id: &str,
        run_id: &str,
        wave_index: u32,
        expected_count: u32,
        policy: BarrierPolicy,
    ) -> OrcaResult<BarrierRecord> {
        if expected_count == 0 {
            return Err(OrcaError::Validation(
                "barrier expected_count must be >= 1".to_string(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        let policy_str = barrier_policy_to_str(policy);

        tx.execute(
            "INSERT INTO barriers(barrier_id, run_id, wave_index, expected_count, settled_count, passed_count, failed_count, policy, status, created_at_ms, fired_at_ms)
             VALUES (?1, ?2, ?3, ?4, 0, 0, 0, ?5, 'open', ?6, NULL)",
            params![
                barrier_id,
                run_id,
                i64::from(wave_index),
                i64::from(expected_count),
                policy_str,
                now
            ],
        )
        .map_err(map_sql_err)?;

        let payload = serde_json::json!({
            "barrier_id": barrier_id,
            "wave_index": wave_index,
            "expected_count": expected_count,
            "policy": policy_str,
        });
        append_event_tx(
            &tx,
            run_id,
            "barrier_opened",
            Some(&format!("barrier_opened:{barrier_id}")),
            &payload.to_string(),
            now,
        )?;
        tx.commit().map_err(map_sql_err)?;

        Ok(BarrierRecord {
            barrier_id: barrier_id.to_string(),
            run_id: run_id.to_string(),
            wave_index,
            expected_count,
            settled_count: 0,
            passed_count: 0,
            failed_count: 0,
            policy,
            status: BarrierStatus::Open,
            created_at_ms: now,
            fired_at_ms: None,
        })
    }

    /// Enqueues a durable task bound to `barrier_id` and `domain`.
    pub fn enqueue_task(
        &self,
        task_id: &str,
        run_id: &str,
        barrier_id: &str,
        domain: &str,
        priority: i32,
        max_attempts: u32,
    ) -> OrcaResult<TaskRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();

        tx.execute(
            "INSERT OR IGNORE INTO capacity_domains(domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms)
             VALUES (?1, 4, 4, 0, 0, 0, 0)",
            params![domain],
        )
        .map_err(map_sql_err)?;

        tx.execute(
            "INSERT INTO tasks(task_id, run_id, barrier_id, domain, priority, status, attempts, max_attempts, next_eligible_at_ms, receipt_hash, last_fault, last_error, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, ?6, 0, NULL, NULL, NULL, ?7)",
            params![
                task_id,
                run_id,
                barrier_id,
                domain,
                priority,
                i64::from(max_attempts.max(1)),
                now
            ],
        )
        .map_err(map_sql_err)?;

        let payload = serde_json::json!({
            "task_id": task_id,
            "barrier_id": barrier_id,
            "domain": domain,
            "priority": priority,
        });
        append_event_tx(
            &tx,
            run_id,
            "task_enqueued",
            Some(&format!("task_enqueued:{task_id}")),
            &payload.to_string(),
            now,
        )?;
        tx.commit().map_err(map_sql_err)?;

        Ok(TaskRecord {
            task_id: task_id.to_string(),
            run_id: run_id.to_string(),
            barrier_id: barrier_id.to_string(),
            domain: domain.to_string(),
            priority,
            status: TaskStatus::Pending,
            attempts: 0,
            max_attempts: max_attempts.max(1),
            next_eligible_at_ms: 0,
            receipt_hash: None,
            last_fault: None,
            last_error: None,
            updated_at_ms: now,
        })
    }

    /// Atomically claims the highest-priority eligible task in `domain` respecting Meta `Cap-and-Track`
    /// (`in_flight < current_cap` and `now_ms >= cooldown_until_ms` and `now_ms >= next_eligible_at_ms`).
    pub fn dispatch_next_ready(&self, domain: &str, now_ms: i64) -> OrcaResult<Option<TaskRecord>> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        let cap_row: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT current_cap, in_flight, cooldown_until_ms FROM capacity_domains WHERE domain = ?1",
                params![domain],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((current_cap, in_flight, cooldown_until)) = cap_row else {
            tx.commit().map_err(map_sql_err)?;
            return Ok(None);
        };
        if in_flight >= current_cap || now_ms < cooldown_until {
            tx.commit().map_err(map_sql_err)?;
            return Ok(None);
        }

        let candidate_id: Option<String> = tx
            .query_row(
                "SELECT task_id FROM tasks
                 WHERE domain = ?1
                   AND status IN ('pending', 'cooldown')
                   AND next_eligible_at_ms <= ?2
                 ORDER BY priority DESC, updated_at_ms ASC, task_id ASC
                 LIMIT 1",
                params![domain, now_ms],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some(task_id) = candidate_id else {
            tx.commit().map_err(map_sql_err)?;
            return Ok(None);
        };

        tx.execute(
            "UPDATE tasks SET status = 'running', attempts = attempts + 1, updated_at_ms = ?1 WHERE task_id = ?2",
            params![now_ms, &task_id],
        )
        .map_err(map_sql_err)?;
        tx.execute(
            "UPDATE capacity_domains SET in_flight = in_flight + 1 WHERE domain = ?1",
            params![domain],
        )
        .map_err(map_sql_err)?;

        let task = query_task(&tx, &task_id)?;
        let payload = serde_json::json!({
            "task_id": task.task_id,
            "attempt": task.attempts,
            "domain": task.domain,
        });
        append_event_tx(
            &tx,
            &task.run_id,
            "task_dispatched",
            None,
            &payload.to_string(),
            now_ms,
        )?;
        tx.commit().map_err(map_sql_err)?;
        Ok(Some(task))
    }

    /// Atomically settles a task with IETF Draft 08 `idempotency_key` enforcement and
    /// SQLite `UPDATE ... RETURNING` countdown barrier advancement guaranteeing `EXACTLY-ONCE` wakeup.
    pub fn record_task_settlement(
        &self,
        task_id: &str,
        idempotency_key: &str,
        passed: bool,
        receipt_hash: Option<&str>,
        error_msg: Option<&str>,
    ) -> OrcaResult<SettlementOutcome> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();

        let task = query_task(&tx, task_id)?;
        let payload = serde_json::json!({
            "task_id": task_id,
            "barrier_id": task.barrier_id,
            "passed": passed,
            "receipt_hash": receipt_hash,
            "error_msg": error_msg,
        });
        let payload_str = payload.to_string();
        let payload_hash = sha256_str(&payload_str);

        // IETF Draft 08 Idempotency check BEFORE mutating task or barrier!
        if let Some(existing_hash) = find_idempotency_payload_hash_tx(&tx, idempotency_key)? {
            if existing_hash != payload_hash {
                return Err(OrcaError::IdempotencyConflict {
                    key: idempotency_key.to_string(),
                });
            }
            let barrier = query_barrier(&tx, &task.barrier_id)?;
            tx.commit().map_err(map_sql_err)?;
            return Ok(SettlementOutcome {
                task_id: task.task_id,
                barrier_id: barrier.barrier_id,
                deduplicated: true,
                barrier_fired: false,
                barrier_status: barrier.status,
                settled_count: barrier.settled_count,
                expected_count: barrier.expected_count,
            });
        }

        // Guard against double-settling a task under a different key.
        if matches!(
            task.status,
            TaskStatus::Passed | TaskStatus::Failed | TaskStatus::ContractRejected
        ) {
            let barrier = query_barrier(&tx, &task.barrier_id)?;
            tx.commit().map_err(map_sql_err)?;
            return Ok(SettlementOutcome {
                task_id: task.task_id,
                barrier_id: barrier.barrier_id,
                deduplicated: true,
                barrier_fired: false,
                barrier_status: barrier.status,
                settled_count: barrier.settled_count,
                expected_count: barrier.expected_count,
            });
        }

        let new_status_str = if passed { "passed" } else { "failed" };
        tx.execute(
            "UPDATE tasks
             SET status = ?1, receipt_hash = ?2, last_error = ?3, updated_at_ms = ?4
             WHERE task_id = ?5",
            params![new_status_str, receipt_hash, error_msg, now, task_id],
        )
        .map_err(map_sql_err)?;

        // Update Meta Cap-and-Track domain: release in_flight and apply AIMD recovery on success.
        if task.status == TaskStatus::Running {
            if passed {
                tx.execute(
                    "UPDATE capacity_domains
                     SET in_flight = MAX(0, in_flight - 1),
                         consecutive_ok = consecutive_ok + 1,
                         consecutive_429 = 0,
                         current_cap = CASE
                             WHEN consecutive_ok + 1 >= 2 AND current_cap < max_cap THEN current_cap + 1
                             ELSE current_cap
                         END
                     WHERE domain = ?1",
                    params![&task.domain],
                )
                .map_err(map_sql_err)?;
            } else {
                tx.execute(
                    "UPDATE capacity_domains
                     SET in_flight = MAX(0, in_flight - 1),
                         consecutive_ok = 0
                     WHERE domain = ?1",
                    params![&task.domain],
                )
                .map_err(map_sql_err)?;
            }
        }

        append_event_tx(
            &tx,
            &task.run_id,
            "task_settled",
            Some(idempotency_key),
            &payload_str,
            now,
        )?;

        let outcome = advance_barrier_tx(&tx, &task.run_id, &task.barrier_id, task_id, passed, now)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(outcome)
    }

    /// Routes a task fault strictly according to OTP 4-Class Fault Supervision.
    pub fn record_fault(
        &self,
        task_id: &str,
        fault_class: FaultClass,
        error_msg: &str,
        now_ms: i64,
        backoff_ms: i64,
    ) -> OrcaResult<FaultOutcome> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        let task = query_task(&tx, task_id)?;
        let fault_str = fault_class_to_str(fault_class);

        if task.status == TaskStatus::Running {
            tx.execute(
                "UPDATE capacity_domains SET in_flight = MAX(0, in_flight - 1) WHERE domain = ?1",
                params![&task.domain],
            )
            .map_err(map_sql_err)?;
        }

        let (new_status, requeued, coordinator_wakeup, barrier_fired) = match fault_class {
            FaultClass::TransientQuota => {
                let cooldown_until = now_ms.saturating_add(backoff_ms.max(0));
                tx.execute(
                    "UPDATE capacity_domains
                     SET current_cap = MAX(1, current_cap / 2),
                         consecutive_ok = 0,
                         consecutive_429 = consecutive_429 + 1,
                         cooldown_until_ms = MAX(cooldown_until_ms, ?1)
                     WHERE domain = ?2",
                    params![cooldown_until, &task.domain],
                )
                .map_err(map_sql_err)?;
                tx.execute(
                    "UPDATE tasks
                     SET status = 'cooldown',
                         next_eligible_at_ms = ?1,
                         last_fault = ?2,
                         last_error = ?3,
                         updated_at_ms = ?4
                     WHERE task_id = ?5",
                    params![cooldown_until, fault_str, error_msg, now_ms, task_id],
                )
                .map_err(map_sql_err)?;
                let payload = serde_json::json!({
                    "task_id": task_id,
                    "domain": task.domain,
                    "fault_class": fault_str,
                    "cooldown_until_ms": cooldown_until,
                    "error": error_msg,
                });
                append_event_tx(
                    &tx,
                    &task.run_id,
                    "fault_transient_quota",
                    None,
                    &payload.to_string(),
                    now_ms,
                )?;
                (TaskStatus::Cooldown, true, false, false)
            }
            FaultClass::RecoverableTask => {
                if task.attempts < task.max_attempts {
                    let retry_at = now_ms.saturating_add(backoff_ms.max(0));
                    tx.execute(
                        "UPDATE tasks
                         SET status = 'pending',
                             next_eligible_at_ms = ?1,
                             last_fault = ?2,
                             last_error = ?3,
                             updated_at_ms = ?4
                         WHERE task_id = ?5",
                        params![retry_at, fault_str, error_msg, now_ms, task_id],
                    )
                    .map_err(map_sql_err)?;
                    let payload = serde_json::json!({
                        "task_id": task_id,
                        "fault_class": fault_str,
                        "attempt": task.attempts,
                        "max_attempts": task.max_attempts,
                        "error": error_msg,
                    });
                    append_event_tx(
                        &tx,
                        &task.run_id,
                        "fault_recoverable_requeued",
                        None,
                        &payload.to_string(),
                        now_ms,
                    )?;
                    (TaskStatus::Pending, true, false, false)
                } else {
                    tx.execute(
                        "UPDATE tasks
                         SET status = 'failed', last_fault = ?1, last_error = ?2, updated_at_ms = ?3
                         WHERE task_id = ?4",
                        params![fault_str, error_msg, now_ms, task_id],
                    )
                    .map_err(map_sql_err)?;
                    let payload = serde_json::json!({
                        "task_id": task_id,
                        "fault_class": fault_str,
                        "error": error_msg,
                    });
                    append_event_tx(
                        &tx,
                        &task.run_id,
                        "task_failed_exhausted",
                        None,
                        &payload.to_string(),
                        now_ms,
                    )?;
                    let settlement = advance_barrier_tx(
                        &tx,
                        &task.run_id,
                        &task.barrier_id,
                        task_id,
                        false,
                        now_ms,
                    )?;
                    (
                        TaskStatus::Failed,
                        false,
                        settlement.barrier_fired,
                        settlement.barrier_fired,
                    )
                }
            }
            FaultClass::ContractViolation => {
                tx.execute(
                    "UPDATE tasks
                     SET status = 'contract_rejected', last_fault = ?1, last_error = ?2, updated_at_ms = ?3
                     WHERE task_id = ?4",
                    params![fault_str, error_msg, now_ms, task_id],
                )
                .map_err(map_sql_err)?;
                let payload = serde_json::json!({
                    "task_id": task_id,
                    "fault_class": fault_str,
                    "error": error_msg,
                });
                append_event_tx(
                    &tx,
                    &task.run_id,
                    "fault_contract_violation",
                    None,
                    &payload.to_string(),
                    now_ms,
                )?;
                let settlement = advance_barrier_tx(
                    &tx,
                    &task.run_id,
                    &task.barrier_id,
                    task_id,
                    false,
                    now_ms,
                )?;
                (
                    TaskStatus::ContractRejected,
                    false,
                    settlement.barrier_fired,
                    settlement.barrier_fired,
                )
            }
            FaultClass::Fatal => {
                tx.execute(
                    "UPDATE tasks
                     SET status = 'failed', last_fault = ?1, last_error = ?2, updated_at_ms = ?3
                     WHERE task_id = ?4",
                    params![fault_str, error_msg, now_ms, task_id],
                )
                .map_err(map_sql_err)?;
                tx.execute(
                    "UPDATE barriers SET status = 'aborted' WHERE barrier_id = ?1 AND status = 'open'",
                    params![&task.barrier_id],
                )
                .map_err(map_sql_err)?;
                let payload = serde_json::json!({
                    "task_id": task_id,
                    "barrier_id": task.barrier_id,
                    "fault_class": fault_str,
                    "error": error_msg,
                });
                append_event_tx(
                    &tx,
                    &task.run_id,
                    "fault_fatal",
                    None,
                    &payload.to_string(),
                    now_ms,
                )?;
                (TaskStatus::Failed, false, true, false)
            }
        };

        let domain_current_cap: i64 = tx
            .query_row(
                "SELECT current_cap FROM capacity_domains WHERE domain = ?1",
                params![&task.domain],
                |r| r.get(0),
            )
            .unwrap_or(1);

        tx.commit().map_err(map_sql_err)?;
        Ok(FaultOutcome {
            task_id: task.task_id,
            fault_class,
            new_task_status: new_status,
            requeued,
            coordinator_wakeup,
            barrier_fired,
            domain_current_cap: u32::try_from(domain_current_cap).unwrap_or(1),
        })
    }

    pub fn get_barrier(&self, barrier_id: &str) -> OrcaResult<BarrierRecord> {
        let conn = self.lock_conn()?;
        query_barrier(&conn, barrier_id)
    }

    pub fn get_task(&self, task_id: &str) -> OrcaResult<TaskRecord> {
        let conn = self.lock_conn()?;
        query_task(&conn, task_id)
    }

    pub fn list_tasks_for_run(&self, run_id: &str) -> OrcaResult<Vec<TaskRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT task_id, run_id, barrier_id, domain, priority, status, attempts, max_attempts, next_eligible_at_ms, receipt_hash, last_fault, last_error, updated_at_ms
                 FROM tasks WHERE run_id = ?1 ORDER BY task_id ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![run_id], parse_task_row)
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sql_err)?);
        }
        Ok(out)
    }

    pub fn list_barriers_for_run(&self, run_id: &str) -> OrcaResult<Vec<BarrierRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT barrier_id, run_id, wave_index, expected_count, settled_count, passed_count, failed_count, policy, status, created_at_ms, fired_at_ms
                 FROM barriers WHERE run_id = ?1 ORDER BY wave_index ASC, barrier_id ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![run_id], parse_barrier_row)
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sql_err)?);
        }
        Ok(out)
    }
}

fn advance_barrier_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    barrier_id: &str,
    task_id: &str,
    passed: bool,
    now_ms: i64,
) -> OrcaResult<SettlementOutcome> {
    let pass_inc: i64 = i64::from(passed);
    let fail_inc: i64 = i64::from(!passed);

    let updated: Option<(i64, i64, String)> = tx
        .query_row(
            "UPDATE barriers
             SET settled_count = settled_count + 1,
                 passed_count = passed_count + ?1,
                 failed_count = failed_count + ?2,
                 status = CASE
                     WHEN settled_count + 1 >= expected_count AND status = 'open' THEN 'fired'
                     ELSE status
                 END,
                 fired_at_ms = CASE
                     WHEN settled_count + 1 >= expected_count AND status = 'open' THEN ?3
                     ELSE fired_at_ms
                 END
             WHERE barrier_id = ?4 AND status = 'open'
             RETURNING settled_count, expected_count, status",
            params![pass_inc, fail_inc, now_ms, barrier_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(map_sql_err)?;

    match updated {
        Some((settled, expected, status_str)) => {
            let status = str_to_barrier_status(&status_str);
            let barrier_fired = status == BarrierStatus::Fired && settled >= expected;
            if barrier_fired {
                let payload = serde_json::json!({
                    "barrier_id": barrier_id,
                    "settled_count": settled,
                    "expected_count": expected,
                    "trigger_task_id": task_id,
                });
                append_event_tx(
                    tx,
                    run_id,
                    "barrier_fired",
                    Some(&format!("barrier_fired:{barrier_id}")),
                    &payload.to_string(),
                    now_ms,
                )?;
            }
            Ok(SettlementOutcome {
                task_id: task_id.to_string(),
                barrier_id: barrier_id.to_string(),
                deduplicated: false,
                barrier_fired,
                barrier_status: status,
                settled_count: u32::try_from(settled).unwrap_or(0),
                expected_count: u32::try_from(expected).unwrap_or(0),
            })
        }
        None => {
            let barrier = query_barrier(tx, barrier_id)?;
            Ok(SettlementOutcome {
                task_id: task_id.to_string(),
                barrier_id: barrier.barrier_id,
                deduplicated: false,
                barrier_fired: false,
                barrier_status: barrier.status,
                settled_count: barrier.settled_count,
                expected_count: barrier.expected_count,
            })
        }
    }
}
