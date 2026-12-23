use orca_types::{EventRecord, OrcaResult, sha256_parts, sha256_str};
use rusqlite::{OptionalExtension, Transaction, params};

use super::KernelEngine;
use super::rows::map_sql_err;

const GENESIS_HASH: &str = "GENESIS";

impl KernelEngine {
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

pub(super) fn find_idempotency_payload_hash_tx(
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
