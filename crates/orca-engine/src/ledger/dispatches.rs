use orca_types::{
    ExternalDispatchRecord, ExternalDispatchStatus, OrcaError, OrcaResult, now_epoch_ms,
};
use rusqlite::{OptionalExtension, Row, TransactionBehavior, params};

use super::KernelEngine;
use super::events::append_event_tx;
use super::rows::map_sql_err;

impl KernelEngine {
    /// Durably records or updates an external runtime dispatch binding
    /// (`(run_id, stage_id, attempt) <-> (external_dispatch, bot_item_number, worktree_path)`).
    pub fn record_external_dispatch(
        &self,
        record: &ExternalDispatchRecord,
    ) -> OrcaResult<ExternalDispatchRecord> {
        if record.dispatch_key.trim().is_empty()
            || record.run_id.trim().is_empty()
            || record.stage_id.trim().is_empty()
            || record.runtime_kind.trim().is_empty()
            || record.owner_bot_role.trim().is_empty()
            || record.worktree_path.trim().is_empty()
            || record.base_sha.trim().is_empty()
        {
            return Err(OrcaError::Validation(
                "external_dispatch requires non-empty dispatch_key, run_id, stage_id, runtime_kind, owner_bot_role, worktree_path, and base_sha"
                    .to_string(),
            ));
        }

        self.ensure_run(&record.run_id, "external-dispatch")?;

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        let created_at_ms = if record.created_at_ms > 0 {
            record.created_at_ms
        } else {
            now
        };
        let updated_at_ms = now;
        let status_str = record.status.as_str();
        let attempt_i64 = i64::from(record.attempt);
        let bot_item_i64 = record.bot_item_number.and_then(|v| i64::try_from(v).ok());

        tx.execute(
            "INSERT INTO external_dispatches (
                dispatch_key, run_id, stage_id, attempt, runtime_kind,
                external_run_id, external_task_id, external_dispatch, bot_item_number,
                owner_bot_role, worktree_path, base_sha, status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(dispatch_key) DO UPDATE SET
                runtime_kind = excluded.runtime_kind,
                external_run_id = COALESCE(excluded.external_run_id, external_dispatches.external_run_id),
                external_task_id = COALESCE(excluded.external_task_id, external_dispatches.external_task_id),
                external_dispatch = COALESCE(excluded.external_dispatch, external_dispatches.external_dispatch),
                bot_item_number = COALESCE(excluded.bot_item_number, external_dispatches.bot_item_number),
                owner_bot_role = excluded.owner_bot_role,
                worktree_path = excluded.worktree_path,
                base_sha = excluded.base_sha,
                status = excluded.status,
                updated_at_ms = excluded.updated_at_ms",
            params![
                record.dispatch_key,
                record.run_id,
                record.stage_id,
                attempt_i64,
                record.runtime_kind,
                record.external_run_id,
                record.external_task_id,
                record.external_dispatch,
                bot_item_i64,
                record.owner_bot_role,
                record.worktree_path,
                record.base_sha,
                status_str,
                created_at_ms,
                updated_at_ms,
            ],
        )
        .map_err(map_sql_err)?;

        let payload = serde_json::json!({
            "dispatch_key": record.dispatch_key,
            "stage_id": record.stage_id,
            "attempt": record.attempt,
            "runtime_kind": record.runtime_kind,
            "bot_item_number": record.bot_item_number,
            "owner_bot_role": record.owner_bot_role,
            "worktree_path": record.worktree_path,
            "status": status_str,
        });
        append_event_tx(
            &tx,
            &record.run_id,
            "external_dispatch_recorded",
            None,
            &payload.to_string(),
            now,
        )?;

        let stored = query_external_dispatch_tx(&tx, &record.dispatch_key)?.ok_or_else(|| {
            OrcaError::Ledger(format!(
                "failed to reload external_dispatch '{}' after upsert",
                record.dispatch_key
            ))
        })?;
        tx.commit().map_err(map_sql_err)?;
        Ok(stored)
    }

    /// Transitions an existing `external_dispatches` row to `status`, optionally attaching
    /// an `external_dispatch` ID returned by the external runtime.
    pub fn update_external_dispatch_status(
        &self,
        dispatch_key: &str,
        status: ExternalDispatchStatus,
        external_dispatch: Option<&str>,
    ) -> OrcaResult<ExternalDispatchRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let existing = query_external_dispatch_tx(&tx, dispatch_key)?.ok_or_else(|| {
            OrcaError::NotFound(format!("external_dispatch '{dispatch_key}' not found"))
        })?;
        let now = now_epoch_ms();
        let status_str = status.as_str();

        tx.execute(
            "UPDATE external_dispatches
             SET status = ?2,
                 external_dispatch = COALESCE(?3, external_dispatch),
                 updated_at_ms = ?4
             WHERE dispatch_key = ?1",
            params![dispatch_key, status_str, external_dispatch, now],
        )
        .map_err(map_sql_err)?;

        let payload = serde_json::json!({
            "dispatch_key": dispatch_key,
            "stage_id": existing.stage_id,
            "from_status": existing.status.as_str(),
            "to_status": status_str,
            "external_dispatch": external_dispatch.or(existing.external_dispatch.as_deref()),
        });
        append_event_tx(
            &tx,
            &existing.run_id,
            "external_dispatch_updated",
            None,
            &payload.to_string(),
            now,
        )?;

        let updated = query_external_dispatch_tx(&tx, dispatch_key)?.ok_or_else(|| {
            OrcaError::Ledger(format!(
                "failed to reload external_dispatch '{dispatch_key}' after update"
            ))
        })?;
        tx.commit().map_err(map_sql_err)?;
        Ok(updated)
    }

    /// Lists all `external_dispatches` rows for `run_id` (or across all runs when `run_id` is `None`).
    pub fn list_external_dispatches(
        &self,
        run_id: Option<&str>,
    ) -> OrcaResult<Vec<ExternalDispatchRecord>> {
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(rid) = run_id {
            let mut stmt = conn
                .prepare(
                    "SELECT dispatch_key, run_id, stage_id, attempt, runtime_kind,
                            external_run_id, external_task_id, external_dispatch, bot_item_number,
                            owner_bot_role, worktree_path, base_sha, status, created_at_ms, updated_at_ms
                     FROM external_dispatches
                     WHERE run_id = ?1
                     ORDER BY created_at_ms ASC, dispatch_key ASC",
                )
                .map_err(map_sql_err)?;
            let mut rows = stmt.query(params![rid]).map_err(map_sql_err)?;
            while let Some(row) = rows.next().map_err(map_sql_err)? {
                out.push(parse_external_dispatch_row(row)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT dispatch_key, run_id, stage_id, attempt, runtime_kind,
                            external_run_id, external_task_id, external_dispatch, bot_item_number,
                            owner_bot_role, worktree_path, base_sha, status, created_at_ms, updated_at_ms
                     FROM external_dispatches
                     ORDER BY created_at_ms ASC, dispatch_key ASC",
                )
                .map_err(map_sql_err)?;
            let mut rows = stmt.query([]).map_err(map_sql_err)?;
            while let Some(row) = rows.next().map_err(map_sql_err)? {
                out.push(parse_external_dispatch_row(row)?);
            }
        }
        Ok(out)
    }

    /// Lists every active (`bound`, `running`, `verifying`) external dispatch for crash recovery.
    pub fn list_active_external_dispatches(&self) -> OrcaResult<Vec<ExternalDispatchRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT dispatch_key, run_id, stage_id, attempt, runtime_kind,
                        external_run_id, external_task_id, external_dispatch, bot_item_number,
                        owner_bot_role, worktree_path, base_sha, status, created_at_ms, updated_at_ms
                 FROM external_dispatches
                 WHERE status IN ('bound', 'running', 'verifying')
                 ORDER BY created_at_ms ASC, dispatch_key ASC",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt.query([]).map_err(map_sql_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            out.push(parse_external_dispatch_row(row)?);
        }
        Ok(out)
    }
}

fn query_external_dispatch_tx(
    tx: &rusqlite::Transaction<'_>,
    dispatch_key: &str,
) -> OrcaResult<Option<ExternalDispatchRecord>> {
    tx.query_row(
        "SELECT dispatch_key, run_id, stage_id, attempt, runtime_kind,
                external_run_id, external_task_id, external_dispatch, bot_item_number,
                owner_bot_role, worktree_path, base_sha, status, created_at_ms, updated_at_ms
         FROM external_dispatches
         WHERE dispatch_key = ?1",
        params![dispatch_key],
        |row| Ok(parse_external_dispatch_row(row)),
    )
    .optional()
    .map_err(map_sql_err)?
    .transpose()
}

pub(super) fn parse_external_dispatch_row(row: &Row<'_>) -> OrcaResult<ExternalDispatchRecord> {
    let attempt_i64: i64 = row.get(3).map_err(map_sql_err)?;
    let bot_item_opt: Option<i64> = row.get(8).map_err(map_sql_err)?;
    let status_raw: String = row.get(12).map_err(map_sql_err)?;
    Ok(ExternalDispatchRecord {
        dispatch_key: row.get(0).map_err(map_sql_err)?,
        run_id: row.get(1).map_err(map_sql_err)?,
        stage_id: row.get(2).map_err(map_sql_err)?,
        attempt: u32::try_from(attempt_i64).unwrap_or(1),
        runtime_kind: row.get(4).map_err(map_sql_err)?,
        external_run_id: row.get(5).map_err(map_sql_err)?,
        external_task_id: row.get(6).map_err(map_sql_err)?,
        external_dispatch: row.get(7).map_err(map_sql_err)?,
        bot_item_number: bot_item_opt.and_then(|v| u64::try_from(v).ok()),
        owner_bot_role: row.get(9).map_err(map_sql_err)?,
        worktree_path: row.get(10).map_err(map_sql_err)?,
        base_sha: row.get(11).map_err(map_sql_err)?,
        status: ExternalDispatchStatus::parse_str(&status_raw)?,
        created_at_ms: row.get(13).map_err(map_sql_err)?,
        updated_at_ms: row.get(14).map_err(map_sql_err)?,
    })
}
