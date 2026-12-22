use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use orca_types::{
    AdaptiveRtoState, BarrierPolicy, BarrierRecord, BarrierStatus, BudgetPolicy,
    CapacityDomainState, EventRecord, FaultClass, FeedbackSignal, HumanGateRecord, HumanGateStatus,
    OrcaError, OrcaResult, SchedulerDomainSnapshot, SettlementOutcome, TaskRecord, TaskStatus,
    now_epoch_ms, sha256_parts, sha256_str,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::scheduler::{hardware_parallelism, update_rfc6298_rto};

const GENESIS_HASH: &str = "GENESIS";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY,
    contract_hash   TEXT NOT NULL,
    status          TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    idempotency_key TEXT UNIQUE,
    payload_json    TEXT NOT NULL,
    payload_hash    TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    event_hash      TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS barriers (
    barrier_id      TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    wave_index      INTEGER NOT NULL,
    expected_count  INTEGER NOT NULL,
    settled_count   INTEGER NOT NULL DEFAULT 0,
    passed_count    INTEGER NOT NULL DEFAULT 0,
    failed_count    INTEGER NOT NULL DEFAULT 0,
    policy          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',
    created_at_ms   INTEGER NOT NULL,
    fired_at_ms     INTEGER
);

CREATE TABLE IF NOT EXISTS capacity_domains (
    domain          TEXT PRIMARY KEY,
    max_cap         INTEGER NOT NULL,
    current_cap     INTEGER NOT NULL,
    in_flight       INTEGER NOT NULL DEFAULT 0,
    consecutive_ok  INTEGER NOT NULL DEFAULT 0,
    consecutive_429 INTEGER NOT NULL DEFAULT 0,
    cooldown_until_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS adaptive_rto (
    domain          TEXT PRIMARY KEY,
    sample_count    INTEGER NOT NULL DEFAULT 0,
    srtt_ms         INTEGER NOT NULL DEFAULT 0,
    rttvar_ms       INTEGER NOT NULL DEFAULT 0,
    rto_ms          INTEGER NOT NULL,
    min_rto_ms      INTEGER NOT NULL,
    max_rto_ms      INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id             TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL,
    barrier_id          TEXT NOT NULL,
    domain              TEXT NOT NULL,
    priority            INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'pending',
    attempts            INTEGER NOT NULL DEFAULT 0,
    max_attempts        INTEGER NOT NULL DEFAULT 3,
    next_eligible_at_ms INTEGER NOT NULL DEFAULT 0,
    receipt_hash        TEXT,
    last_fault          TEXT,
    last_error          TEXT,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS human_gates (
    gate_id         TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    task_id         TEXT NOT NULL,
    action_name     TEXT NOT NULL,
    action_hash     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    expires_at_ms   INTEGER NOT NULL,
    decided_by      TEXT,
    decided_at_ms   INTEGER
);

CREATE TABLE IF NOT EXISTS run_fsm (
    run_id            TEXT PRIMARY KEY,
    intent            TEXT NOT NULL,
    state             TEXT NOT NULL DEFAULT 'idle',
    current_wave      INTEGER NOT NULL DEFAULT 0,
    total_waves       INTEGER NOT NULL DEFAULT 0,
    current_round     INTEGER NOT NULL DEFAULT 1,
    contract_path     TEXT,
    active_barrier_id TEXT,
    pending_gate_id   TEXT,
    last_error        TEXT,
    updated_at_ms     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS slot_leases (
    slot_id             TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL,
    wave_index          INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'active',
    created_at_ms       INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    reclaimed_at_ms     INTEGER
);

CREATE TABLE IF NOT EXISTS delivery_sagas (
    saga_id         TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    branch_name     TEXT NOT NULL,
    base_branch     TEXT NOT NULL,
    target_remote   TEXT NOT NULL,
    commit_sha      TEXT,
    pr_url          TEXT,
    pr_number       INTEGER,
    state           TEXT NOT NULL DEFAULT 'pending',
    action_hash     TEXT NOT NULL,
    human_gate_id   TEXT,
    updated_at_ms   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS goal_runs (
    goal_id                 TEXT PRIMARY KEY,
    title                   TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'active',
    current_milestone_index INTEGER NOT NULL DEFAULT 0,
    total_milestones        INTEGER NOT NULL,
    started_at_ms           INTEGER NOT NULL,
    elapsed_tokens          INTEGER NOT NULL DEFAULT 0,
    pause_reason            TEXT,
    pause_detail            TEXT,
    last_good_commit_sha    TEXT,
    updated_at_ms           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS goal_milestones (
    goal_id                 TEXT NOT NULL,
    milestone_index         INTEGER NOT NULL,
    milestone_id            TEXT NOT NULL,
    run_id                  TEXT NOT NULL,
    base_branch             TEXT NOT NULL,
    branch_name             TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'pending',
    rounds_completed        INTEGER NOT NULL DEFAULT 0,
    stagnant_rounds         INTEGER NOT NULL DEFAULT 0,
    last_p0                 INTEGER,
    last_p1                 INTEGER,
    last_failed_oracles     INTEGER,
    seen_hashes_json        TEXT NOT NULL DEFAULT '[]',
    convergence_trace_json  TEXT NOT NULL DEFAULT '[]',
    completed_commit_sha    TEXT,
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY(goal_id, milestone_index)
);

CREATE INDEX IF NOT EXISTS idx_tasks_ready ON tasks(status, domain, priority DESC, next_eligible_at_ms ASC);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_barriers_run ON barriers(run_id, wave_index);
CREATE INDEX IF NOT EXISTS idx_slot_leases_status ON slot_leases(status, lease_expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_delivery_sagas_run ON delivery_sagas(run_id);
CREATE INDEX IF NOT EXISTS idx_goal_milestones_goal ON goal_milestones(goal_id, milestone_index);
"#;

/// Summary returned by `KernelEngine::recover_from_ledger` after process startup or crash replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub recovered_running_tasks: u64,
    pub open_barriers: u64,
    pub fired_barriers: u64,
    pub event_count: u64,
    pub hash_chain_valid: bool,
    pub recovery_ms: u64,
}

/// Summary of an OTP 4-Class fault routing decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultOutcome {
    pub task_id: String,
    pub fault_class: FaultClass,
    pub new_task_status: TaskStatus,
    pub requeued: bool,
    pub coordinator_wakeup: bool,
    pub barrier_fired: bool,
    pub domain_current_cap: u32,
}

/// Durable Kernel Petri Net (`D-KPN` Block 1) backed by SQLite WAL ACID transactions.
#[derive(Clone)]
pub struct KernelEngine {
    conn: Arc<Mutex<Connection>>,
}

impl KernelEngine {
    /// Opens or initializes `kernel.sqlite` with strict WAL + `busy_timeout` + `foreign_keys` PRAGMAs.
    pub fn open(db_path: impl AsRef<Path>) -> OrcaResult<Self> {
        if let Some(parent) = db_path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path).map_err(map_sql_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(map_sql_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(map_sql_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn lock_conn(&self) -> OrcaResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| OrcaError::Ledger("kernel ledger mutex poisoned".to_string()))
    }

    /// Registers a new orchestration run durably in the ledger.
    pub fn create_run(&self, run_id: &str, contract_hash: &str) -> OrcaResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        tx.execute(
            "INSERT INTO runs(run_id, contract_hash, status, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, 'running', ?3, ?3)",
            params![run_id, contract_hash, now],
        )
        .map_err(map_sql_err)?;

        let payload = serde_json::json!({
            "run_id": run_id,
            "contract_hash": contract_hash,
        });
        append_event_tx(
            &tx,
            run_id,
            "run_created",
            Some(&format!("run_created:{run_id}")),
            &payload.to_string(),
            now,
        )?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    /// Idempotently ensures `run_id` exists in `runs` without failing if already present.
    pub fn ensure_run(&self, run_id: &str, contract_hash: &str) -> OrcaResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT run_id FROM runs WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sql_err)?;
        if existing.is_none() {
            let now = now_epoch_ms();
            tx.execute(
                "INSERT INTO runs(run_id, contract_hash, status, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, 'running', ?3, ?3)",
                params![run_id, contract_hash, now],
            )
            .map_err(map_sql_err)?;
            let payload = serde_json::json!({
                "run_id": run_id,
                "contract_hash": contract_hash,
            });
            append_event_tx(
                &tx,
                run_id,
                "run_created",
                Some(&format!("run_created:{run_id}")),
                &payload.to_string(),
                now,
            )?;
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    /// Appends a hash-chained event to `kernel.sqlite` for standalone CLI telemetry & audit trails.
    pub fn append_custom_event(
        &self,
        run_id: &str,
        event_type: &str,
        idempotency_key: Option<&str>,
        payload_json: &str,
    ) -> OrcaResult<()> {
        self.ensure_run(run_id, "cli-standalone")?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        append_event_tx(&tx, run_id, event_type, idempotency_key, payload_json, now)?;
        tx.execute(
            "UPDATE runs SET updated_at_ms = ?2 WHERE run_id = ?1",
            params![run_id, now],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    /// Records a standalone CLI stage/task outcome durably so `scorecard` accurately counts tasks & barriers.
    pub fn record_cli_task_outcome(
        &self,
        run_id: &str,
        task_id: &str,
        wave_index: u32,
        passed: bool,
        receipt_id: Option<&str>,
        error_message: Option<&str>,
    ) -> OrcaResult<()> {
        self.ensure_run(run_id, "cli-standalone")?;
        self.ensure_capacity_domain("cli", 64)?;
        let barrier_id = format!("cli-bar:{run_id}:w{wave_index}:{task_id}");
        if self.get_barrier(&barrier_id).is_err() {
            let _ = self.open_wave_barrier(
                &barrier_id,
                run_id,
                wave_index,
                1,
                BarrierPolicy::AllMustPass,
            )?;
        }
        if self.get_task(task_id).is_err() {
            self.enqueue_task(task_id, run_id, &barrier_id, "cli", 0, 1)?;
            let now = now_epoch_ms();
            let _ = self.dispatch_next_ready("cli", now)?;
        }
        let idem_key = format!("cli-settle:{run_id}:{task_id}");
        let _ = self.record_task_settlement(task_id, &idem_key, passed, receipt_id, error_message)?;
        Ok(())
    }

    /// Registers or updates a Meta `Cap-and-Track` capacity domain.
    pub fn ensure_capacity_domain(&self, domain: &str, max_cap: u32) -> OrcaResult<()> {
        if max_cap == 0 {
            return Err(OrcaError::Validation(
                "capacity domain max_cap must be >= 1".to_string(),
            ));
        }
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO capacity_domains(domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms)
             VALUES (?1, ?2, ?2, 0, 0, 0, 0)
             ON CONFLICT(domain) DO UPDATE SET max_cap = excluded.max_cap, current_cap = MIN(current_cap, excluded.max_cap)",
            params![domain, i64::from(max_cap)],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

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

        let task = query_task_tx(&tx, &task_id)?;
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

        let task = query_task_tx(&tx, task_id)?;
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
            let barrier = query_barrier_tx(&tx, &task.barrier_id)?;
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
            let barrier = query_barrier_tx(&tx, &task.barrier_id)?;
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
    ///
    /// - `TransientQuota` (`429`): halves `current_cap` (min 1), sets domain & task cooldown,
    ///   requeues task, and returns `coordinator_wakeup = false`, `barrier_fired = false`.
    /// - `RecoverableTask`: requeues while `attempts < max_attempts`; settles as `Failed` once exhausted.
    /// - `ContractViolation`: immediately settles task as `ContractRejected` and advances barrier.
    /// - `Fatal`: marks task `Failed` and aborts open barrier.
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

        let task = query_task_tx(&tx, task_id)?;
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

    /// Creates an action-hash & expiry-bound Human Gate record.
    pub fn create_human_gate(
        &self,
        gate_id: &str,
        run_id: &str,
        task_id: &str,
        action_name: &str,
        action_hash: &str,
        expires_at_ms: i64,
    ) -> OrcaResult<HumanGateRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        tx.execute(
            "INSERT INTO human_gates(gate_id, run_id, task_id, action_name, action_hash, status, expires_at_ms, decided_by, decided_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, NULL, NULL)",
            params![gate_id, run_id, task_id, action_name, action_hash, expires_at_ms],
        )
        .map_err(map_sql_err)?;
        let payload = serde_json::json!({
            "gate_id": gate_id,
            "task_id": task_id,
            "action_name": action_name,
            "action_hash": action_hash,
            "expires_at_ms": expires_at_ms,
        });
        append_event_tx(
            &tx,
            run_id,
            "human_gate_created",
            Some(&format!("human_gate:{gate_id}")),
            &payload.to_string(),
            now,
        )?;
        tx.commit().map_err(map_sql_err)?;
        Ok(HumanGateRecord {
            gate_id: gate_id.to_string(),
            run_id: run_id.to_string(),
            task_id: task_id.to_string(),
            action_name: action_name.to_string(),
            action_hash: action_hash.to_string(),
            status: HumanGateStatus::Pending,
            expires_at_ms,
            decided_by: None,
            decided_at_ms: None,
        })
    }

    /// Approves or rejects a Human Gate, rejecting expired or action-hash-mismatched approvals.
    pub fn resolve_human_gate(
        &self,
        gate_id: &str,
        expected_action_hash: &str,
        approve: bool,
        decided_by: &str,
        now_ms: i64,
    ) -> OrcaResult<HumanGateRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        let mut gate = query_human_gate_tx(&tx, gate_id)?;
        if now_ms > gate.expires_at_ms {
            tx.execute(
                "UPDATE human_gates SET status = 'expired', decided_at_ms = ?1 WHERE gate_id = ?2",
                params![now_ms, gate_id],
            )
            .map_err(map_sql_err)?;
            tx.commit().map_err(map_sql_err)?;
            return Err(OrcaError::HumanGateError(format!(
                "human gate '{gate_id}' expired at {}",
                gate.expires_at_ms
            )));
        }
        if gate.action_hash != expected_action_hash {
            return Err(OrcaError::HumanGateError(format!(
                "human gate '{gate_id}' action_hash mismatch: expected '{}', got '{}'",
                gate.action_hash, expected_action_hash
            )));
        }
        if gate.status != HumanGateStatus::Pending {
            return Err(OrcaError::HumanGateError(format!(
                "human gate '{gate_id}' already decided ({:?})",
                gate.status
            )));
        }

        let status = if approve {
            HumanGateStatus::Approved
        } else {
            HumanGateStatus::Rejected
        };
        let status_str = human_gate_status_to_str(status);
        tx.execute(
            "UPDATE human_gates SET status = ?1, decided_by = ?2, decided_at_ms = ?3 WHERE gate_id = ?4",
            params![status_str, decided_by, now_ms, gate_id],
        )
        .map_err(map_sql_err)?;
        let payload = serde_json::json!({
            "gate_id": gate_id,
            "status": status_str,
            "decided_by": decided_by,
        });
        append_event_tx(
            &tx,
            &gate.run_id,
            "human_gate_resolved",
            None,
            &payload.to_string(),
            now_ms,
        )?;
        tx.commit().map_err(map_sql_err)?;

        gate.status = status;
        gate.decided_by = Some(decided_by.to_string());
        gate.decided_at_ms = Some(now_ms);
        Ok(gate)
    }

    /// Verifies that a Human Gate is currently `Approved`, matches `expected_action_hash`, and is unexpired.
    pub fn assert_human_gate_approved(
        &self,
        gate_id: &str,
        expected_action_hash: &str,
        now_ms: i64,
    ) -> OrcaResult<HumanGateRecord> {
        let conn = self.lock_conn()?;
        let gate = query_human_gate_conn(&conn, gate_id)?;
        if now_ms > gate.expires_at_ms {
            return Err(OrcaError::HumanGateError(format!(
                "human gate '{gate_id}' expired"
            )));
        }
        if gate.action_hash != expected_action_hash {
            return Err(OrcaError::HumanGateError(format!(
                "human gate '{gate_id}' action_hash mismatch"
            )));
        }
        if gate.status != HumanGateStatus::Approved {
            return Err(OrcaError::HumanGateError(format!(
                "human gate '{gate_id}' is not approved (status={:?})",
                gate.status
            )));
        }
        Ok(gate)
    }

    /// Deterministic `< 1s` crash recovery:
    /// Requeues orphaned `Running` tasks to `Pending`, resets `capacity_domains.in_flight` accurately,
    /// and verifies the entire append-only SHA-256 event hash chain.
    pub fn recover_from_ledger(&self) -> OrcaResult<RecoveryReport> {
        let started = Instant::now();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();

        let recovered_rows = tx
            .execute(
                "UPDATE tasks SET status = 'pending', updated_at_ms = ?1 WHERE status = 'running'",
                params![now],
            )
            .map_err(map_sql_err)?;

        tx.execute(
            "UPDATE capacity_domains
             SET in_flight = (
                 SELECT COUNT(*) FROM tasks
                 WHERE tasks.domain = capacity_domains.domain AND tasks.status = 'running'
             )",
            [],
        )
        .map_err(map_sql_err)?;

        let open_barriers: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM barriers WHERE status = 'open'",
                [],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        let fired_barriers: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM barriers WHERE status = 'fired'",
                [],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        let event_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .map_err(map_sql_err)?;

        tx.commit().map_err(map_sql_err)?;
        drop(conn);

        let hash_chain_valid = self.verify_event_hash_chain()?;
        let recovery_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(RecoveryReport {
            recovered_running_tasks: u64::try_from(recovered_rows).unwrap_or(0),
            open_barriers: u64::try_from(open_barriers).unwrap_or(0),
            fired_barriers: u64::try_from(fired_barriers).unwrap_or(0),
            event_count: u64::try_from(event_count).unwrap_or(0),
            hash_chain_valid,
            recovery_ms,
        })
    }

    /// Recomputes and verifies every SHA-256 link in the append-only `events` table.
    pub fn verify_event_hash_chain(&self) -> OrcaResult<bool> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT run_id, event_type, idempotency_key, payload_json, payload_hash, prev_hash, event_hash
                 FROM events ORDER BY seq ASC",
            )
            .map_err(map_sql_err)?;

        let mut rows = stmt.query([]).map_err(map_sql_err)?;
        let mut expected_prev = GENESIS_HASH.to_string();

        while let Some(row) = rows.next().map_err(map_sql_err)? {
            let run_id: String = row.get(0).map_err(map_sql_err)?;
            let event_type: String = row.get(1).map_err(map_sql_err)?;
            let idem: Option<String> = row.get(2).map_err(map_sql_err)?;
            let payload_json: String = row.get(3).map_err(map_sql_err)?;
            let payload_hash: String = row.get(4).map_err(map_sql_err)?;
            let prev_hash: String = row.get(5).map_err(map_sql_err)?;
            let event_hash: String = row.get(6).map_err(map_sql_err)?;

            if prev_hash != expected_prev {
                return Ok(false);
            }
            if sha256_str(&payload_json) != payload_hash {
                return Ok(false);
            }
            let recomputed = compute_event_hash(
                &run_id,
                &event_type,
                idem.as_deref().unwrap_or(""),
                &payload_hash,
                &prev_hash,
            );
            if recomputed != event_hash {
                return Ok(false);
            }
            expected_prev = event_hash;
        }
        Ok(true)
    }

    pub fn get_barrier(&self, barrier_id: &str) -> OrcaResult<BarrierRecord> {
        let conn = self.lock_conn()?;
        query_barrier_conn(&conn, barrier_id)
    }

    pub fn get_task(&self, task_id: &str) -> OrcaResult<TaskRecord> {
        let conn = self.lock_conn()?;
        query_task_conn(&conn, task_id)
    }

    pub fn get_capacity_domain(&self, domain: &str) -> OrcaResult<CapacityDomainState> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms
             FROM capacity_domains WHERE domain = ?1",
            params![domain],
            |r| {
                Ok(CapacityDomainState {
                    domain: r.get(0)?,
                    max_cap: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(1),
                    current_cap: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(1),
                    in_flight: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    consecutive_ok: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    consecutive_429: u32::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    cooldown_until_ms: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(map_sql_err)?
        .ok_or_else(|| OrcaError::NotFound(format!("capacity domain '{domain}' not found")))
    }

    pub fn list_events(&self, run_id: &str) -> OrcaResult<Vec<EventRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, run_id, event_type, idempotency_key, payload_json, payload_hash, prev_hash, event_hash, created_at_ms
                 FROM events WHERE run_id = ?1 ORDER BY seq ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![run_id], |r| {
                Ok(EventRecord {
                    seq: r.get(0)?,
                    run_id: r.get(1)?,
                    event_type: r.get(2)?,
                    idempotency_key: r.get(3)?,
                    payload_json: r.get(4)?,
                    payload_hash: r.get(5)?,
                    prev_hash: r.get(6)?,
                    event_hash: r.get(7)?,
                    created_at_ms: r.get(8)?,
                })
            })
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sql_err)?);
        }
        Ok(out)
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

    /// Reads (or initializes from hardware parallelism & `BudgetPolicy`) the combined AIMD + RFC 6298 state for `domain`.
    pub fn get_scheduler_domain_state(
        &self,
        domain: &str,
        budgets: &BudgetPolicy,
    ) -> OrcaResult<SchedulerDomainSnapshot> {
        let hw_par = hardware_parallelism();
        let now = now_epoch_ms();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let (capacity, rto) = ensure_scheduler_domain_tx(&tx, domain, hw_par, budgets, now)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(SchedulerDomainSnapshot {
            domain: domain.to_string(),
            hardware_parallelism: hw_par,
            capacity,
            rto,
        })
    }

    /// Applies closed-loop feedback (AIMD concurrency + RFC 6298 Adaptive RTO) atomically in SQLite WAL
    /// and appends a hash-chained `scheduler_feedback` audit event.
    pub fn record_scheduler_feedback(
        &self,
        run_id: &str,
        domain: &str,
        signal: FeedbackSignal,
        observed_ms: Option<u64>,
        budgets: &BudgetPolicy,
        now_ms: i64,
    ) -> OrcaResult<SchedulerDomainSnapshot> {
        let hw_par = hardware_parallelism();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        let (mut cap, mut rto) = ensure_scheduler_domain_tx(&tx, domain, hw_par, budgets, now_ms)?;

        // 1. Closed-Loop AIMD Concurrency Controller (Jacobson 1988):
        match signal {
            FeedbackSignal::CleanWave => {
                cap.consecutive_ok = cap.consecutive_ok.saturating_add(1);
                cap.consecutive_429 = 0;
                cap.current_cap = cap.current_cap.saturating_add(1).min(cap.max_cap).max(1);
                cap.cooldown_until_ms = 0;
            }
            FeedbackSignal::Quota429 | FeedbackSignal::QueueCongestion => {
                cap.consecutive_429 = cap.consecutive_429.saturating_add(1);
                cap.consecutive_ok = 0;
                cap.current_cap = (cap.current_cap / 2).max(1);
                let shift = cap.consecutive_429.saturating_sub(1).min(5);
                let backoff_ms = 5_000i64.saturating_mul(1i64 << shift);
                cap.cooldown_until_ms = now_ms.saturating_add(backoff_ms);
            }
        }

        tx.execute(
            "UPDATE capacity_domains
             SET current_cap = ?1, consecutive_ok = ?2, consecutive_429 = ?3, cooldown_until_ms = ?4
             WHERE domain = ?5",
            params![
                i64::from(cap.current_cap),
                i64::from(cap.consecutive_ok),
                i64::from(cap.consecutive_429),
                cap.cooldown_until_ms,
                domain
            ],
        )
        .map_err(map_sql_err)?;

        // 2. RFC 6298 Adaptive RTO (Jacobson/Karels) update when duration sample is observed:
        if let Some(obs_ms) = observed_ms {
            rto = update_rfc6298_rto(&rto, obs_ms, now_ms);
            tx.execute(
                "UPDATE adaptive_rto
                 SET sample_count = ?1, srtt_ms = ?2, rttvar_ms = ?3, rto_ms = ?4,
                     min_rto_ms = ?5, max_rto_ms = ?6, updated_at_ms = ?7
                 WHERE domain = ?8",
                params![
                    i64::try_from(rto.sample_count).unwrap_or(i64::MAX),
                    i64::try_from(rto.srtt_ms).unwrap_or(i64::MAX),
                    i64::try_from(rto.rttvar_ms).unwrap_or(i64::MAX),
                    i64::try_from(rto.rto_ms).unwrap_or(i64::MAX),
                    i64::try_from(rto.min_rto_ms).unwrap_or(i64::MAX),
                    i64::try_from(rto.max_rto_ms).unwrap_or(i64::MAX),
                    rto.updated_at_ms,
                    domain
                ],
            )
            .map_err(map_sql_err)?;
        }

        // 3. Append immutable SHA-256 hash-chained event to `events`.
        let payload = serde_json::json!({
            "domain": domain,
            "signal": signal,
            "observed_ms": observed_ms,
            "current_cap": cap.current_cap,
            "max_cap": cap.max_cap,
            "rto_ms": rto.rto_ms,
            "srtt_ms": rto.srtt_ms,
            "rttvar_ms": rto.rttvar_ms,
        });
        append_event_tx(
            &tx,
            run_id,
            "scheduler_feedback",
            None,
            &payload.to_string(),
            now_ms,
        )?;

        tx.commit().map_err(map_sql_err)?;
        Ok(SchedulerDomainSnapshot {
            domain: domain.to_string(),
            hardware_parallelism: hw_par,
            capacity: cap,
            rto,
        })
    }
}

fn ensure_scheduler_domain_tx(
    tx: &Transaction<'_>,
    domain: &str,
    hw_par: u32,
    budgets: &BudgetPolicy,
    now_ms: i64,
) -> OrcaResult<(CapacityDomainState, AdaptiveRtoState)> {
    let default_max = hw_par.max(2);
    tx.execute(
        "INSERT OR IGNORE INTO capacity_domains(domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms)
         VALUES (?1, ?2, ?2, 0, 0, 0, 0)",
        params![domain, i64::from(default_max)],
    )
    .map_err(map_sql_err)?;

    let min_rto = budgets.min_rto_ms.max(1_000);
    let max_rto = budgets.max_rto_ms.max(min_rto);
    let init_rto = budgets.initial_rto_ms.clamp(min_rto, max_rto);

    tx.execute(
        "INSERT OR IGNORE INTO adaptive_rto(domain, sample_count, srtt_ms, rttvar_ms, rto_ms, min_rto_ms, max_rto_ms, updated_at_ms)
         VALUES (?1, 0, 0, 0, ?2, ?3, ?4, ?5)",
        params![
            domain,
            i64::try_from(init_rto).unwrap_or(90_000),
            i64::try_from(min_rto).unwrap_or(15_000),
            i64::try_from(max_rto).unwrap_or(600_000),
            now_ms
        ],
    )
    .map_err(map_sql_err)?;

    let cap = tx
        .query_row(
            "SELECT domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms
             FROM capacity_domains WHERE domain = ?1",
            params![domain],
            |r| {
                Ok(CapacityDomainState {
                    domain: r.get(0)?,
                    max_cap: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(1),
                    current_cap: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(1),
                    in_flight: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    consecutive_ok: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    consecutive_429: u32::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    cooldown_until_ms: r.get(6)?,
                })
            },
        )
        .map_err(map_sql_err)?;

    let rto = tx
        .query_row(
            "SELECT domain, sample_count, srtt_ms, rttvar_ms, rto_ms, min_rto_ms, max_rto_ms, updated_at_ms
             FROM adaptive_rto WHERE domain = ?1",
            params![domain],
            |r| {
                Ok(AdaptiveRtoState {
                    domain: r.get(0)?,
                    sample_count: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    srtt_ms: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    rttvar_ms: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    rto_ms: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(init_rto),
                    min_rto_ms: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(min_rto),
                    max_rto_ms: u64::try_from(r.get::<_, i64>(6)?).unwrap_or(max_rto),
                    updated_at_ms: r.get(7)?,
                })
            },
        )
        .map_err(map_sql_err)?;

    Ok((cap, rto))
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
            let barrier = query_barrier_tx(tx, barrier_id)?;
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

pub(crate) fn append_event_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    event_type: &str,
    idempotency_key: Option<&str>,
    payload_json: &str,
    created_at_ms: i64,
) -> OrcaResult<String> {
    let prev_hash: String = tx
        .query_row(
            "SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sql_err)?
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let payload_hash = sha256_str(payload_json);
    let event_hash = compute_event_hash(
        run_id,
        event_type,
        idempotency_key.unwrap_or(""),
        &payload_hash,
        &prev_hash,
    );

    tx.execute(
        "INSERT INTO events(run_id, event_type, idempotency_key, payload_json, payload_hash, prev_hash, event_hash, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            run_id,
            event_type,
            idempotency_key,
            payload_json,
            payload_hash,
            prev_hash,
            event_hash,
            created_at_ms
        ],
    )
    .map_err(map_sql_err)?;
    Ok(event_hash)
}

fn compute_event_hash(
    run_id: &str,
    event_type: &str,
    idempotency_key: &str,
    payload_hash: &str,
    prev_hash: &str,
) -> String {
    sha256_parts(&[
        b"orca.ledger_event.v1",
        run_id.as_bytes(),
        event_type.as_bytes(),
        idempotency_key.as_bytes(),
        payload_hash.as_bytes(),
        prev_hash.as_bytes(),
    ])
}

fn find_idempotency_payload_hash_tx(
    tx: &Transaction<'_>,
    key: &str,
) -> OrcaResult<Option<String>> {
    tx.query_row(
        "SELECT payload_hash FROM events WHERE idempotency_key = ?1",
        params![key],
        |r| r.get(0),
    )
    .optional()
    .map_err(map_sql_err)
}

fn query_task_tx(tx: &Transaction<'_>, task_id: &str) -> OrcaResult<TaskRecord> {
    tx.query_row(
        "SELECT task_id, run_id, barrier_id, domain, priority, status, attempts, max_attempts, next_eligible_at_ms, receipt_hash, last_fault, last_error, updated_at_ms
         FROM tasks WHERE task_id = ?1",
        params![task_id],
        parse_task_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("task '{task_id}' not found")))
}

fn query_task_conn(conn: &Connection, task_id: &str) -> OrcaResult<TaskRecord> {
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

fn query_barrier_tx(tx: &Transaction<'_>, barrier_id: &str) -> OrcaResult<BarrierRecord> {
    tx.query_row(
        "SELECT barrier_id, run_id, wave_index, expected_count, settled_count, passed_count, failed_count, policy, status, created_at_ms, fired_at_ms
         FROM barriers WHERE barrier_id = ?1",
        params![barrier_id],
        parse_barrier_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("barrier '{barrier_id}' not found")))
}

fn query_barrier_conn(conn: &Connection, barrier_id: &str) -> OrcaResult<BarrierRecord> {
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

fn query_human_gate_tx(tx: &Transaction<'_>, gate_id: &str) -> OrcaResult<HumanGateRecord> {
    tx.query_row(
        "SELECT gate_id, run_id, task_id, action_name, action_hash, status, expires_at_ms, decided_by, decided_at_ms
         FROM human_gates WHERE gate_id = ?1",
        params![gate_id],
        parse_human_gate_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("human gate '{gate_id}' not found")))
}

fn query_human_gate_conn(conn: &Connection, gate_id: &str) -> OrcaResult<HumanGateRecord> {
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

fn parse_task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRecord> {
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

fn parse_barrier_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<BarrierRecord> {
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

fn parse_human_gate_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HumanGateRecord> {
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

pub(crate) fn map_sql_err(err: rusqlite::Error) -> OrcaError {
    OrcaError::Ledger(err.to_string())
}

const fn barrier_policy_to_str(policy: BarrierPolicy) -> &'static str {
    match policy {
        BarrierPolicy::AllMustPass => "all_must_pass",
        BarrierPolicy::AllSettled => "all_settled",
    }
}

fn str_to_barrier_policy(s: &str) -> BarrierPolicy {
    match s {
        "all_settled" => BarrierPolicy::AllSettled,
        _ => BarrierPolicy::AllMustPass,
    }
}

fn str_to_barrier_status(s: &str) -> BarrierStatus {
    match s {
        "fired" => BarrierStatus::Fired,
        "aborted" => BarrierStatus::Aborted,
        _ => BarrierStatus::Open,
    }
}

fn str_to_task_status(s: &str) -> TaskStatus {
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

const fn fault_class_to_str(fault: FaultClass) -> &'static str {
    match fault {
        FaultClass::TransientQuota => "transient_quota",
        FaultClass::RecoverableTask => "recoverable_task",
        FaultClass::ContractViolation => "contract_violation",
        FaultClass::Fatal => "fatal",
    }
}

fn str_to_fault_class(s: &str) -> Option<FaultClass> {
    match s {
        "transient_quota" => Some(FaultClass::TransientQuota),
        "recoverable_task" => Some(FaultClass::RecoverableTask),
        "contract_violation" => Some(FaultClass::ContractViolation),
        "fatal" => Some(FaultClass::Fatal),
        _ => None,
    }
}

const fn human_gate_status_to_str(status: HumanGateStatus) -> &'static str {
    match status {
        HumanGateStatus::Pending => "pending",
        HumanGateStatus::Approved => "approved",
        HumanGateStatus::Rejected => "rejected",
        HumanGateStatus::Expired => "expired",
    }
}

fn str_to_human_gate_status(s: &str) -> HumanGateStatus {
    match s {
        "approved" => HumanGateStatus::Approved,
        "rejected" => HumanGateStatus::Rejected,
        "expired" => HumanGateStatus::Expired,
        _ => HumanGateStatus::Pending,
    }
}
