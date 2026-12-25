use orca_types::{
    AdaptiveRtoState, BudgetPolicy, CapacityDomainState, FeedbackSignal, OrcaError, OrcaResult,
    SchedulerDomainSnapshot, now_epoch_ms,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::scheduler::{hardware_parallelism, update_rfc6298_rto};

use super::KernelEngine;
use super::events::append_event_tx;
use super::rows::{map_sql_err, parse_capacity_domain_row};

impl KernelEngine {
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

    pub fn get_capacity_domain(&self, domain: &str) -> OrcaResult<CapacityDomainState> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms
             FROM capacity_domains WHERE domain = ?1",
            params![domain],
            parse_capacity_domain_row,
        )
        .optional()
        .map_err(map_sql_err)?
        .ok_or_else(|| OrcaError::NotFound(format!("capacity domain '{domain}' not found")))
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
    // RFC 5681 Slow Start: begin at IW=2 instead of saturating host CPU cores on wave 0;
    // AIMD CleanWave grows `current_cap` additively up to `max_cap`, while Quota429 halves it.
    let initial_cwnd = 2u32.min(default_max);
    tx.execute(
        "INSERT OR IGNORE INTO capacity_domains(domain, max_cap, current_cap, in_flight, consecutive_ok, consecutive_429, cooldown_until_ms)
         VALUES (?1, ?2, ?3, 0, 0, 0, 0)",
        params![domain, i64::from(default_max), i64::from(initial_cwnd)],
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
            parse_capacity_domain_row,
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
