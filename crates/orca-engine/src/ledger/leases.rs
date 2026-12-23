use orca_types::{OrcaResult, SlotLeaseRecord, SlotLeaseStatus, now_epoch_ms};
use rusqlite::{TransactionBehavior, params};

use super::KernelEngine;
use super::rows::{map_sql_err, parse_slot_lease_row};

impl KernelEngine {
    /// Registers or renews a CoW slot lease in `slot_leases`.
    pub fn register_slot_lease(
        &self,
        slot_id: &str,
        run_id: &str,
        wave_index: u32,
        ttl_mins: u64,
    ) -> OrcaResult<SlotLeaseRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        let ttl_ms = i64::try_from(ttl_mins.saturating_mul(60_000)).unwrap_or(i64::MAX / 2);
        let expires = now.saturating_add(ttl_ms);

        tx.execute(
            "INSERT INTO slot_leases(slot_id, run_id, wave_index, status, created_at_ms, lease_expires_at_ms, reclaimed_at_ms)
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, NULL)
             ON CONFLICT(slot_id) DO UPDATE SET
               run_id = excluded.run_id,
               wave_index = excluded.wave_index,
               status = 'active',
               lease_expires_at_ms = excluded.lease_expires_at_ms,
               reclaimed_at_ms = NULL",
            params![slot_id, run_id, i64::from(wave_index), now, expires],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(SlotLeaseRecord {
            slot_id: slot_id.to_string(),
            run_id: run_id.to_string(),
            wave_index,
            status: SlotLeaseStatus::Active,
            created_at_ms: now,
            lease_expires_at_ms: expires,
            reclaimed_at_ms: None,
        })
    }

    /// Updates a slot lease status (`committed`, `aborted`, or `reclaimed`).
    pub fn mark_slot_lease_status(
        &self,
        slot_id: &str,
        status: SlotLeaseStatus,
    ) -> OrcaResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        let reclaimed_at = if status == SlotLeaseStatus::Reclaimed {
            Some(now)
        } else {
            None
        };
        tx.execute(
            "UPDATE slot_leases SET status = ?1, reclaimed_at_ms = COALESCE(?2, reclaimed_at_ms) WHERE slot_id = ?3",
            params![status.as_str(), reclaimed_at, slot_id],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    /// Lists all durable slot leases in `slot_leases`.
    pub fn list_slot_leases(&self) -> OrcaResult<Vec<SlotLeaseRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT slot_id, run_id, wave_index, status, created_at_ms, lease_expires_at_ms, reclaimed_at_ms
                 FROM slot_leases ORDER BY slot_id ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], parse_slot_lease_row)
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sql_err)?);
        }
        Ok(out)
    }
}
