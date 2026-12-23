use std::path::Path;

use orca_types::{
    CapabilityArchetype, DEFAULT_SCHEDULER_DOMAIN, DEFAULT_STATE_DIR, DeliveryMode,
    DeliverySagaRecord, DeliverySagaState, NextActionDirective, NextActionKind, OrcaError,
    OrcaResult, RunFsmRecord, RunFsmState, SlotLeaseRecord, SlotLeaseStatus, WorkspacePolicy,
    now_epoch_ms,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::ledger::{KernelEngine, append_event_tx, map_sql_err};

/// Optional metadata fields updated atomically alongside a `RunFsm` state transition.
#[derive(Debug, Clone, Default)]
pub struct RunFsmUpdate {
    pub current_wave: Option<u32>,
    pub total_waves: Option<u32>,
    pub current_round: Option<u32>,
    pub contract_path: Option<String>,
    pub active_barrier_id: Option<String>,
    pub pending_gate_id: Option<String>,
    pub last_error: Option<String>,
}

/// Validates whether a Mealy transition `from -> to` is legal under the active Shift-Left policy.
pub fn is_legal_transition(
    from: RunFsmState,
    to: RunFsmState,
    require_shift_left_rfc: bool,
) -> bool {
    if to == RunFsmState::Aborted || to == RunFsmState::PausedForHuman {
        return from != RunFsmState::Cleaned && from != RunFsmState::Aborted;
    }
    if from == to {
        return matches!(
            from,
            RunFsmState::ContractCompiled
                | RunFsmState::WaveDispatched
                | RunFsmState::PausedForHuman
        );
    }
    match (from, to) {
        (RunFsmState::Idle, RunFsmState::Bootstrapped) => true,
        (RunFsmState::Bootstrapped, RunFsmState::ContractCompiled) => true,
        (RunFsmState::ContractCompiled, RunFsmState::RfcVerified) => true,
        (RunFsmState::ContractCompiled, RunFsmState::WaveDispatched) => !require_shift_left_rfc,
        (RunFsmState::RfcVerified, RunFsmState::WaveDispatched) => true,
        (RunFsmState::WaveDispatched, RunFsmState::WaveSettled) => true,
        (RunFsmState::WaveSettled, RunFsmState::WaveDispatched) => true,
        (RunFsmState::WaveSettled, RunFsmState::Auditing) => true,
        (RunFsmState::Auditing, RunFsmState::Admitted) => true,
        (RunFsmState::Auditing, RunFsmState::QuotientFix) => true,
        (RunFsmState::QuotientFix, RunFsmState::WaveDispatched) => true,
        (RunFsmState::Admitted, RunFsmState::Delivered) => true,
        (RunFsmState::Delivered, RunFsmState::Cleaned) => true,
        (RunFsmState::PausedForHuman, RunFsmState::Bootstrapped)
        | (RunFsmState::PausedForHuman, RunFsmState::ContractCompiled)
        | (RunFsmState::PausedForHuman, RunFsmState::RfcVerified)
        | (RunFsmState::PausedForHuman, RunFsmState::WaveDispatched)
        | (RunFsmState::PausedForHuman, RunFsmState::QuotientFix)
        | (RunFsmState::PausedForHuman, RunFsmState::Admitted)
        | (RunFsmState::PausedForHuman, RunFsmState::Delivered) => true,
        _ => false,
    }
}

/// Pure deterministic Mealy output function $\lambda(s)$ computing the single next valid action
/// from durable `RunFsmRecord` + active `WorkspacePolicy` (role names resolved declaratively from policy).
pub fn compute_next_action(
    record: &RunFsmRecord,
    repo: &Path,
    ledger: &Path,
    policy: &WorkspacePolicy,
    drift_warning: Option<String>,
) -> NextActionDirective {
    let repo_s = repo.display().to_string();
    let ledger_s = ledger.display().to_string();
    let run_id = &record.run_id;
    let state_dir = DEFAULT_STATE_DIR;
    let default_contract = format!("{state_dir}/contract.ir.json");
    let contract_s = record.contract_path.as_deref().unwrap_or(&default_contract);
    let controller = &policy.workflow.controller_role;
    let verifier = &policy.workflow.verifier_role;
    let reliability = &policy.workflow.reliability_role;
    let domain = DEFAULT_SCHEDULER_DOMAIN;

    let mut context_refs = policy.sources.normative_docs.clone();
    if let Some(cp) = &record.contract_path {
        context_refs.push(cp.clone());
    }

    let make = |action_kind: NextActionKind,
                target_archetype: Option<CapabilityArchetype>,
                target_role: &str,
                suggested_commands: Vec<String>,
                postcondition: String| NextActionDirective {
        run_id: run_id.clone(),
        intent: record.intent.clone(),
        current_state: record.state,
        action_kind,
        target_archetype,
        target_role: target_role.to_string(),
        suggested_commands,
        context_refs: context_refs.clone(),
        postcondition,
        policy_drift_warning: drift_warning.clone(),
    };

    match record.state {
        RunFsmState::Idle => make(
            NextActionKind::RunKernelCommand,
            Some(CapabilityArchetype::Controller),
            controller,
            vec![
                format!("orca-kernel --ledger {ledger_s} --run-id {run_id} dag --repo {repo_s}"),
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} index --repo {repo_s} --db {state_dir}/base.facts.db"
                ),
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state bootstrapped"
                ),
            ],
            "Workspace DAG verified acyclic, symbol index fresh, and RunFsm advanced to `bootstrapped`."
                .to_string(),
        ),
        RunFsmState::Bootstrapped => make(
            NextActionKind::RunKernelCommand,
            Some(CapabilityArchetype::Controller),
            controller,
            vec![
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} compile-contract --repo {repo_s} --slice-id {run_id} --base-sha <SHA_BASE> --targets <CRATES> --goal \"{}\" --out {contract_s}",
                    record.intent.replace('"', "'")
                ),
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state contract_compiled --contract {contract_s} --total-waves <N>"
                ),
            ],
            "DAG-ordered, pairwise-disjoint ContractIR compiled and saved; RunFsm advanced to `contract_compiled`."
                .to_string(),
        ),
        RunFsmState::ContractCompiled => {
            if policy.workflow.require_shift_left_rfc {
                make(
                    NextActionKind::DispatchRole,
                    Some(CapabilityArchetype::AdversarialVerifier),
                    verifier,
                    vec![
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} audit-plan --repo {repo_s} --rfc-contract {contract_s} --out-dir {state_dir}/rfc"
                        ),
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state rfc_verified"
                        ),
                    ],
                    "Shift-Left RFC seam check returns `seam_ready = true` (0 P0/P1 seam findings) and RunFsm advances to `rfc_verified`."
                        .to_string(),
                )
            } else {
                make(
                    NextActionKind::RunKernelCommand,
                    Some(CapabilityArchetype::Controller),
                    controller,
                    vec![
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} dispatch-spec --repo {repo_s} --contract {contract_s} --wave {} --out-dir {state_dir}/dispatch-w{}",
                            record.current_wave, record.current_wave
                        ),
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state wave_dispatched --wave {}",
                            record.current_wave
                        ),
                    ],
                    "Plane-3 wave dispatch bundle emitted and wave barrier opened.".to_string(),
                )
            }
        }
        RunFsmState::RfcVerified => make(
            NextActionKind::RunKernelCommand,
            Some(CapabilityArchetype::Controller),
            controller,
            vec![
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} dispatch-spec --repo {repo_s} --contract {contract_s} --wave {} --out-dir {state_dir}/dispatch-w{}",
                    record.current_wave, record.current_wave
                ),
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} barrier create --repo {repo_s} --barrier-id bar-w{} --wave {} --tasks <STAGE_IDS>",
                    record.current_wave, record.current_wave
                ),
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state wave_dispatched --wave {} --barrier-id bar-w{}",
                    record.current_wave, record.current_wave
                ),
            ],
            "Wave Plane-3 CoW dispatch specs issued to domain bots and atomic barrier opened."
                .to_string(),
        ),
        RunFsmState::WaveDispatched => {
            let bar = record.active_barrier_id.as_deref().unwrap_or("bar-w0");
            make(
                NextActionKind::AwaitBarrier,
                Some(CapabilityArchetype::Controller),
                controller,
                vec![
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {run_id} barrier status --barrier-id {bar}"
                    ),
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {run_id} slot commit --state-dir {state_dir} --repo {repo_s} --manifest {state_dir}/wave-{}-manifest.json",
                        record.current_wave
                    ),
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state wave_settled --wave {}",
                        record.current_wave
                    ),
                ],
                "All wave tasks settled (`barrier_status == fired`) and disjoint CoW slots transactionally committed."
                    .to_string(),
            )
        }
        RunFsmState::WaveSettled => {
            let next_wave = record.current_wave + 1;
            if record.total_waves > 0 && next_wave < record.total_waves {
                make(
                    NextActionKind::RunKernelCommand,
                    Some(CapabilityArchetype::Controller),
                    controller,
                    vec![
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} dispatch-spec --repo {repo_s} --contract {contract_s} --wave {next_wave} --out-dir {state_dir}/dispatch-w{next_wave}"
                        ),
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state wave_dispatched --wave {next_wave}"
                        ),
                    ],
                    format!(
                        "Advance to topological wave {next_wave} of {}.",
                        record.total_waves
                    ),
                )
            } else {
                make(
                    NextActionKind::DispatchRole,
                    Some(CapabilityArchetype::AdversarialVerifier),
                    verifier,
                    vec![
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} audit-plan --repo {repo_s} --base <SHA_BASE> --head HEAD --out-dir {state_dir}/audit-r{}",
                            record.current_round
                        ),
                        format!(
                            "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state auditing"
                        ),
                    ],
                    "Independent adversarial audit shards generated and dispatched to verifier."
                        .to_string(),
                )
            }
        }
        RunFsmState::Auditing => make(
            NextActionKind::DispatchRole,
            Some(CapabilityArchetype::AdversarialVerifier),
            verifier,
            vec![
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} audit-reduce --round {} --verdicts {state_dir}/audit-r{}/verdicts.json --out {state_dir}/audit-r{}/ship.json --findings-out {state_dir}/audit-r{}/findings.json",
                    record.current_round,
                    record.current_round,
                    record.current_round,
                    record.current_round
                ),
                format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state admitted   # or --state quotient_fix if ChangesRequired"
                ),
            ],
            "Deterministic Gate Ship verdict emitted (`Approved` -> `admitted`, `ChangesRequired` -> `quotient_fix`)."
                .to_string(),
        ),
        RunFsmState::QuotientFix => {
            let next_round = record.current_round + 1;
            make(
                NextActionKind::RunKernelCommand,
                Some(CapabilityArchetype::Controller),
                controller,
                vec![
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {run_id} quotient-fix --contract {contract_s} --findings {state_dir}/audit-r{}/findings.json --round {next_round} --out {state_dir}/quotient-r{next_round}.json",
                        record.current_round
                    ),
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state wave_dispatched --round {next_round} --wave 0 --contract {state_dir}/quotient-r{next_round}.json"
                    ),
                ],
                format!(
                    "Narrowed Quotient Fix contract compiled for round {next_round} and dispatched."
                ),
            )
        }
        RunFsmState::Admitted => {
            let needs_remote = policy.delivery.mode != DeliveryMode::LocalBranch;
            let mut cmds = vec![format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} deliver prepare --repo {repo_s} --evidence {state_dir}/delivery-evidence.json"
            )];
            if needs_remote {
                cmds.push(format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} deliver publish --repo {repo_s} --evidence {state_dir}/delivery-evidence.json --gate-id <HUMAN_GATE_ID>"
                ));
            }
            cmds.push(format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state delivered"
            ));
            make(
                NextActionKind::DispatchRole,
                Some(CapabilityArchetype::ReliabilitySteward),
                reliability,
                cmds,
                "Verified local branch commit created with Crypto Trailers (and GitHub PR synced if delivery.mode != local_branch)."
                    .to_string(),
            )
        }
        RunFsmState::Delivered => {
            let mut cmds = vec![format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} gc --repo {repo_s} --state-dir {state_dir} --tier safe"
            )];
            if policy.workflow.auto_calibrate_on_complete {
                cmds.push(format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} calibrate --repo {repo_s} --domain {domain} --apply"
                ));
            }
            cmds.push(format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} run advance --state cleaned"
            ));
            make(
                NextActionKind::DispatchRole,
                Some(CapabilityArchetype::ReliabilitySteward),
                reliability,
                cmds,
                "Safe lease GC reclaimed temporary slots while preserving warm Cargo caches & ledger; AIMD/RTO calibrated."
                    .to_string(),
            )
        }
        RunFsmState::Cleaned => make(
            NextActionKind::Complete,
            Some(CapabilityArchetype::Controller),
            controller,
            vec![format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} scorecard --format markdown"
            )],
            "Run completed cleanly and verified end-to-end.".to_string(),
        ),
        RunFsmState::PausedForHuman => {
            let gate_hint = record.pending_gate_id.as_deref().unwrap_or("<GATE_ID>");
            make(
                NextActionKind::AwaitHumanGate,
                None,
                "human",
                vec![format!(
                    "orca-kernel --ledger {ledger_s} --run-id {run_id} deliver approve-gate --gate-id {gate_hint} --action-name <ACTION> --action-hash <HASH> --decided-by <OWNER>"
                )],
                "Owner resolves pending Human Gate or escalation and resumes RunFsm.".to_string(),
            )
        }
        RunFsmState::Aborted => make(
            NextActionKind::Abort,
            Some(CapabilityArchetype::ReliabilitySteward),
            reliability,
            vec![format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} gc --repo {repo_s} --state-dir {state_dir} --tier safe"
            )],
            "Run aborted; temporary slots safely swept.".to_string(),
        ),
    }
}

impl KernelEngine {
    /// Initializes a `run_fsm` row if absent, or loads the existing durable state.
    pub fn ensure_run_fsm(&self, run_id: &str, intent: &str) -> OrcaResult<RunFsmRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        if let Some(existing) = query_run_fsm_tx(&tx, run_id)? {
            tx.commit().map_err(map_sql_err)?;
            return Ok(existing);
        }
        let now = now_epoch_ms();
        let eff_intent = if intent.trim().is_empty() {
            run_id
        } else {
            intent.trim()
        };
        tx.execute(
            "INSERT OR IGNORE INTO runs(run_id, contract_hash, status, created_at_ms, updated_at_ms)
             VALUES (?1, 'fsm-init', 'running', ?2, ?2)",
            params![run_id, now],
        )
        .map_err(map_sql_err)?;
        tx.execute(
            "INSERT INTO run_fsm(run_id, intent, state, current_wave, total_waves, current_round, contract_path, active_barrier_id, pending_gate_id, last_error, updated_at_ms)
             VALUES (?1, ?2, 'idle', 0, 0, 1, NULL, NULL, NULL, NULL, ?3)",
            params![run_id, eff_intent, now],
        )
        .map_err(map_sql_err)?;
        let payload = serde_json::json!({
            "run_id": run_id,
            "intent": eff_intent,
            "state": "idle",
        });
        append_event_tx(&tx, run_id, "run_fsm_initialized", None, &payload.to_string(), now)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(RunFsmRecord {
            run_id: run_id.to_string(),
            intent: eff_intent.to_string(),
            state: RunFsmState::Idle,
            current_wave: 0,
            total_waves: 0,
            current_round: 1,
            contract_path: None,
            active_barrier_id: None,
            pending_gate_id: None,
            last_error: None,
            updated_at_ms: now,
        })
    }

    /// Loads the durable `RunFsmRecord` for `run_id`, if any.
    pub fn get_run_fsm(&self, run_id: &str) -> OrcaResult<Option<RunFsmRecord>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT run_id, intent, state, current_wave, total_waves, current_round, contract_path, active_barrier_id, pending_gate_id, last_error, updated_at_ms
             FROM run_fsm WHERE run_id = ?1",
            params![run_id],
            parse_run_fsm_row,
        )
        .optional()
        .map_err(map_sql_err)
    }

    /// Advances `run_fsm` atomically after enforcing strict Mealy transition guards.
    pub fn advance_run_fsm(
        &self,
        run_id: &str,
        next_state: RunFsmState,
        require_shift_left_rfc: bool,
        update: RunFsmUpdate,
    ) -> OrcaResult<RunFsmRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let mut rec = query_run_fsm_tx(&tx, run_id)?.ok_or_else(|| {
            OrcaError::NotFound(format!(
                "run_fsm '{run_id}' does not exist; call `orca-kernel run start` first"
            ))
        })?;

        if !is_legal_transition(rec.state, next_state, require_shift_left_rfc) {
            return Err(OrcaError::Validation(format!(
                "illegal RunFsm transition '{}' -> '{}' (require_shift_left_rfc={require_shift_left_rfc})",
                rec.state.as_str(),
                next_state.as_str()
            )));
        }

        let prev_state = rec.state;
        rec.state = next_state;
        if let Some(w) = update.current_wave {
            rec.current_wave = w;
        }
        if let Some(tw) = update.total_waves {
            rec.total_waves = tw;
        }
        if let Some(r) = update.current_round {
            rec.current_round = r;
        }
        if let Some(cp) = update.contract_path {
            rec.contract_path = Some(cp);
        }
        if let Some(bid) = update.active_barrier_id {
            rec.active_barrier_id = Some(bid);
        }
        if let Some(gid) = update.pending_gate_id {
            rec.pending_gate_id = Some(gid);
        }
        if let Some(err) = update.last_error {
            rec.last_error = Some(err);
        }
        let now = now_epoch_ms();
        rec.updated_at_ms = now;

        tx.execute(
            "UPDATE run_fsm
             SET state = ?1, current_wave = ?2, total_waves = ?3, current_round = ?4,
                 contract_path = ?5, active_barrier_id = ?6, pending_gate_id = ?7,
                 last_error = ?8, updated_at_ms = ?9
             WHERE run_id = ?10",
            params![
                rec.state.as_str(),
                i64::from(rec.current_wave),
                i64::from(rec.total_waves),
                i64::from(rec.current_round),
                rec.contract_path,
                rec.active_barrier_id,
                rec.pending_gate_id,
                rec.last_error,
                now,
                run_id,
            ],
        )
        .map_err(map_sql_err)?;

        let payload = serde_json::json!({
            "from": prev_state.as_str(),
            "to": rec.state.as_str(),
            "wave": rec.current_wave,
            "round": rec.current_round,
        });
        append_event_tx(&tx, run_id, "fsm_transition", None, &payload.to_string(), now)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(rec)
    }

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

fn query_run_fsm_tx(
    tx: &rusqlite::Transaction<'_>,
    run_id: &str,
) -> OrcaResult<Option<RunFsmRecord>> {
    tx.query_row(
        "SELECT run_id, intent, state, current_wave, total_waves, current_round, contract_path, active_barrier_id, pending_gate_id, last_error, updated_at_ms
         FROM run_fsm WHERE run_id = ?1",
        params![run_id],
        parse_run_fsm_row,
    )
    .optional()
    .map_err(map_sql_err)
}

fn query_delivery_saga_by_key_tx(
    tx: &rusqlite::Transaction<'_>,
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

fn parse_run_fsm_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunFsmRecord> {
    let state_s: String = r.get(2)?;
    Ok(RunFsmRecord {
        run_id: r.get(0)?,
        intent: r.get(1)?,
        state: RunFsmState::parse_str(&state_s).unwrap_or(RunFsmState::Idle),
        current_wave: u32::try_from(r.get::<_, i64>(3)?.max(0)).unwrap_or(0),
        total_waves: u32::try_from(r.get::<_, i64>(4)?.max(0)).unwrap_or(0),
        current_round: u32::try_from(r.get::<_, i64>(5)?.max(1)).unwrap_or(1),
        contract_path: r.get(6)?,
        active_barrier_id: r.get(7)?,
        pending_gate_id: r.get(8)?,
        last_error: r.get(9)?,
        updated_at_ms: r.get(10)?,
    })
}

fn parse_slot_lease_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SlotLeaseRecord> {
    let status_s: String = r.get(3)?;
    Ok(SlotLeaseRecord {
        slot_id: r.get(0)?,
        run_id: r.get(1)?,
        wave_index: u32::try_from(r.get::<_, i64>(2)?.max(0)).unwrap_or(0),
        status: SlotLeaseStatus::parse_str(&status_s).unwrap_or(SlotLeaseStatus::Active),
        created_at_ms: r.get(4)?,
        lease_expires_at_ms: r.get(5)?,
        reclaimed_at_ms: r.get(6)?,
    })
}

fn parse_delivery_saga_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeliverySagaRecord> {
    let state_s: String = r.get(9)?;
    let pr_num: Option<i64> = r.get(8)?;
    Ok(DeliverySagaRecord {
        saga_id: r.get(0)?,
        run_id: r.get(1)?,
        idempotency_key: r.get(2)?,
        branch_name: r.get(3)?,
        base_branch: r.get(4)?,
        target_remote: r.get(5)?,
        commit_sha: r.get(6)?,
        pr_url: r.get(7)?,
        pr_number: pr_num.and_then(|n| u64::try_from(n).ok()),
        state: DeliverySagaState::parse_str(&state_s).unwrap_or(DeliverySagaState::Pending),
        action_hash: r.get(10)?,
        human_gate_id: r.get(11)?,
        updated_at_ms: r.get(12)?,
    })
}
