use orca_types::{DeliverySagaRecord, OrcaResult, now_epoch_ms};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::KernelEngine;
use super::events::append_event_tx;
use super::rows::{map_sql_err, parse_delivery_saga_row};

impl KernelEngine {
    /// Idempotently inserts or updates a Delivery Saga record keyed by `idempotency_key`.
    pub fn upsert_delivery_saga(&self, saga: &DeliverySagaRecord) -> OrcaResult<DeliverySagaRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        tx.execute(
            "INSERT INTO delivery_sagas(saga_id, run_id, idempotency_key, branch_name, base_branch, target_remote, commit_sha, pr_url, pr_number, state, action_hash, human_gate_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(idempotency_key) DO UPDATE SET
               branch_name = excluded.branch_name,
               base_branch = excluded.base_branch,
               target_remote = excluded.target_remote,
               commit_sha = COALESCE(excluded.commit_sha, delivery_sagas.commit_sha),
               pr_url = COALESCE(excluded.pr_url, delivery_sagas.pr_url),
               pr_number = COALESCE(excluded.pr_number, delivery_sagas.pr_number),
               state = excluded.state,
               human_gate_id = COALESCE(excluded.human_gate_id, delivery_sagas.human_gate_id),
               updated_at_ms = excluded.updated_at_ms",
            params![
                saga.saga_id,
                saga.run_id,
                saga.idempotency_key,
                saga.branch_name,
                saga.base_branch,
                saga.target_remote,
                saga.commit_sha,
                saga.pr_url,
                saga.pr_number.map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
                saga.state.as_str(),
                saga.action_hash,
                saga.human_gate_id,
                now,
            ],
        )
        .map_err(map_sql_err)?;
        let payload = serde_json::json!({
            "saga_id": saga.saga_id,
            "idempotency_key": saga.idempotency_key,
            "branch": saga.branch_name,
            "state": saga.state.as_str(),
            "pr_url": saga.pr_url,
        });
        append_event_tx(
            &tx,
            &saga.run_id,
            "delivery_saga_updated",
            None,
            &payload.to_string(),
            now,
        )?;
        let stored = query_delivery_saga_by_key_tx(&tx, &saga.idempotency_key)?
            .unwrap_or_else(|| saga.clone());
        tx.commit().map_err(map_sql_err)?;
        Ok(stored)
    }

    /// Loads the most recent `DeliverySagaRecord` for `run_id`, if any.
    pub fn get_delivery_saga_for_run(&self, run_id: &str) -> OrcaResult<Option<DeliverySagaRecord>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT saga_id, run_id, idempotency_key, branch_name, base_branch, target_remote, commit_sha, pr_url, pr_number, state, action_hash, human_gate_id, updated_at_ms
             FROM delivery_sagas WHERE run_id = ?1 ORDER BY updated_at_ms DESC LIMIT 1",
            params![run_id],
            parse_delivery_saga_row,
        )
        .optional()
        .map_err(map_sql_err)
    }
}

fn query_delivery_saga_by_key_tx(
    tx: &Transaction<'_>,
    idempotency_key: &str,
) -> OrcaResult<Option<DeliverySagaRecord>> {
    tx.query_row(
        "SELECT saga_id, run_id, idempotency_key, branch_name, base_branch, target_remote, commit_sha, pr_url, pr_number, state, action_hash, human_gate_id, updated_at_ms
         FROM delivery_sagas WHERE idempotency_key = ?1",
        params![idempotency_key],
        parse_delivery_saga_row,
    )
    .optional()
    .map_err(map_sql_err)
}
