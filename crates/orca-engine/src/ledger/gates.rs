use orca_types::{HumanGateRecord, HumanGateStatus, OrcaError, OrcaResult, now_epoch_ms};
use rusqlite::{TransactionBehavior, params};

use super::KernelEngine;
use super::events::append_event_tx;
use super::rows::{human_gate_status_to_str, map_sql_err, query_human_gate};

impl KernelEngine {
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

        let mut gate = query_human_gate(&tx, gate_id)?;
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
        let gate = query_human_gate(&conn, gate_id)?;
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
}
