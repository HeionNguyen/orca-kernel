mod delivery;
mod dispatches;
mod events;
mod gates;
mod leases;
mod rows;
mod scheduler_store;
mod schema;
mod tasks;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use orca_types::{
    BarrierPolicy, ExternalDispatchRecord, FaultClass, OrcaError, OrcaResult, TaskStatus,
    now_epoch_ms,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

pub(crate) use events::append_event_tx;
pub(crate) use rows::map_sql_err;
use schema::SCHEMA_SQL;

/// Summary returned by `KernelEngine::recover_from_ledger` after process startup or crash replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub recovered_running_tasks: u64,
    pub open_barriers: u64,
    pub fired_barriers: u64,
    pub event_count: u64,
    pub hash_chain_valid: bool,
    pub active_external_dispatches: Vec<ExternalDispatchRecord>,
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
        let active_external_dispatches = self.list_active_external_dispatches()?;
        let recovery_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(RecoveryReport {
            recovered_running_tasks: u64::try_from(recovered_rows).unwrap_or(0),
            open_barriers: u64::try_from(open_barriers).unwrap_or(0),
            fired_barriers: u64::try_from(fired_barriers).unwrap_or(0),
            event_count: u64::try_from(event_count).unwrap_or(0),
            hash_chain_valid,
            active_external_dispatches,
            recovery_ms,
        })
    }
}
