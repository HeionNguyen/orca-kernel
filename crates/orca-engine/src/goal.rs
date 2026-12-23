use std::path::Path;

use orca_types::{
    AuditFinding, CircuitBreakerReason, DEFAULT_STATE_DIR, DeliveryPolicy, GoalMilestoneRecord,
    GoalMilestoneStatus, GoalRunRecord, GoalRunStatus, GoalTickAction, GoalTickOutcome,
    LyapunovVector, OrcaError, OrcaResult, WorkspacePolicy, now_epoch_ms, sha256_str,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::ledger::{KernelEngine, append_event_tx, map_sql_err};

/// Observed round metrics fed into `KernelEngine::tick_goal_run`.
#[derive(Debug, Clone, Default)]
pub struct GoalRoundObservation {
    /// True when the active milestone satisfied Done Predicate $G(m)$ (`AllStagesPassed ∧ AuditApproved(P0=0) ∧ VerifyChainOk ∧ DeliveryDone`).
    pub passed: Option<bool>,
    /// Observed Lyapunov progress vector $V(r) = (|P0_r|, |P1_r|, |\text{failed\_oracles}_r|)$ for a non-passing round.
    pub lyapunov: Option<LyapunovVector>,
    /// Canonical signature hash $H(r)$ of unresolved findings (for oscillation / ping-pong detection).
    pub findings_hash: Option<String>,
    /// Incremental token consumption observed since the previous tick.
    pub tokens_delta: u64,
    /// Verified local/delivered commit SHA recorded when a milestone completes (for Stacked Branches).
    pub commit_sha: Option<String>,
}

/// Computes a deterministic, line-jitter-invariant finding signature hash $H(r)$
/// over sorted `(stage_id, rel_path, severity, symbol_hint|description)` tuples to detect ping-pong oscillations.
pub fn compute_findings_signature_hash(findings: &[AuditFinding]) -> String {
    let mut keys: Vec<String> = findings
        .iter()
        .map(|f| {
            let tag = f
                .symbol_hint
                .as_deref()
                .unwrap_or(&f.description)
                .trim()
                .to_ascii_lowercase();
            format!("{}|{}|{:?}|{}", f.stage_id, f.rel_path, f.severity, tag)
        })
        .collect();
    keys.sort();
    keys.dedup();
    sha256_str(&keys.join("\n"))
}

fn slugify(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let collapsed = s
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if collapsed.is_empty() {
        "milestone".to_string()
    } else {
        collapsed
    }
}

impl KernelEngine {
    /// Starts a new Bounded Closed-Loop Goal Supervisor run across 1..N ordered milestones.
    pub fn start_goal_run(
        &self,
        goal_id: &str,
        title: &str,
        milestones: &[String],
        delivery: &DeliveryPolicy,
    ) -> OrcaResult<(GoalRunRecord, Vec<GoalMilestoneRecord>)> {
        if goal_id.trim().is_empty() {
            return Err(OrcaError::Validation("goal_id cannot be empty".to_string()));
        }
        if milestones.is_empty() {
            return Err(OrcaError::Validation(
                "goal must specify at least one milestone".to_string(),
            ));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let now = now_epoch_ms();
        let total = u32::try_from(milestones.len()).unwrap_or(u32::MAX);

        tx.execute(
            "INSERT INTO goal_runs(goal_id, title, status, current_milestone_index, total_milestones, started_at_ms, elapsed_tokens, pause_reason, pause_detail, last_good_commit_sha, updated_at_ms)
             VALUES (?1, ?2, 'active', 0, ?3, ?4, 0, NULL, NULL, NULL, ?4)",
            params![goal_id, title, i64::from(total), now],
        )
        .map_err(map_sql_err)?;

        let mut out_milestones = Vec::with_capacity(milestones.len());
        let mut prev_branch = delivery.base_branch.clone();

        for (idx, raw_m) in milestones.iter().enumerate() {
            let m_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            let m_id = raw_m.trim().to_string();
            let slug = slugify(&m_id);
            let run_id = format!("{goal_id}-m{m_idx}-{slug}");
            let branch_name = delivery.branch_template.replace("{run_id}", &run_id);
            let base_branch = if idx == 0 || !delivery.stacked_branches_for_goal {
                delivery.base_branch.clone()
            } else {
                prev_branch.clone()
            };
            prev_branch = branch_name.clone();
            let status = if idx == 0 {
                GoalMilestoneStatus::Active
            } else {
                GoalMilestoneStatus::Pending
            };

            tx.execute(
                "INSERT INTO goal_milestones(goal_id, milestone_index, milestone_id, run_id, base_branch, branch_name, status, rounds_completed, stagnant_rounds, last_p0, last_p1, last_failed_oracles, seen_hashes_json, convergence_trace_json, completed_commit_sha, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, NULL, NULL, NULL, '[]', '[]', NULL, ?8)",
                params![
                    goal_id,
                    i64::from(m_idx),
                    m_id,
                    run_id,
                    base_branch,
                    branch_name,
                    status.as_str(),
                    now,
                ],
            )
            .map_err(map_sql_err)?;

            out_milestones.push(GoalMilestoneRecord {
                goal_id: goal_id.to_string(),
                milestone_index: m_idx,
                milestone_id: m_id,
                run_id,
                base_branch,
                branch_name,
                status,
                rounds_completed: 0,
                stagnant_rounds: 0,
                last_lyapunov: None,
                seen_finding_hashes: Vec::new(),
                convergence_trace: Vec::new(),
                completed_commit_sha: None,
                updated_at_ms: now,
            });
        }

        let payload = serde_json::json!({
            "goal_id": goal_id,
            "title": title,
            "milestones": milestones,
            "stacked_branches": delivery.stacked_branches_for_goal,
        });
        append_event_tx(&tx, goal_id, "goal_started", None, &payload.to_string(), now)?;
        tx.commit().map_err(map_sql_err)?;
        drop(conn);

        // Bootstrap `run_fsm` for milestone 0 so `run next` works immediately.
        if let Some(m0) = out_milestones.first() {
            let _ = self.ensure_run_fsm(&m0.run_id, &m0.milestone_id);
        }

        let goal = GoalRunRecord {
            goal_id: goal_id.to_string(),
            title: title.to_string(),
            status: GoalRunStatus::Active,
            current_milestone_index: 0,
            total_milestones: total,
            started_at_ms: now,
            elapsed_tokens: 0,
            pause_reason: None,
            pause_detail: None,
            last_good_commit_sha: None,
            updated_at_ms: now,
        };
        Ok((goal, out_milestones))
    }

    /// Reads the durable `GoalRunRecord` and ordered `GoalMilestoneRecord` list.
    pub fn get_goal_status(
        &self,
        goal_id: &str,
    ) -> OrcaResult<(GoalRunRecord, Vec<GoalMilestoneRecord>)> {
        let conn = self.lock_conn()?;
        let goal = conn
            .query_row(
                "SELECT goal_id, title, status, current_milestone_index, total_milestones, started_at_ms, elapsed_tokens, pause_reason, pause_detail, last_good_commit_sha, updated_at_ms
                 FROM goal_runs WHERE goal_id = ?1",
                params![goal_id],
                parse_goal_run_row,
            )
            .optional()
            .map_err(map_sql_err)?
            .ok_or_else(|| OrcaError::NotFound(format!("goal '{goal_id}' not found")))?;

        let mut stmt = conn
            .prepare(
                "SELECT goal_id, milestone_index, milestone_id, run_id, base_branch, branch_name, status, rounds_completed, stagnant_rounds, last_p0, last_p1, last_failed_oracles, seen_hashes_json, convergence_trace_json, completed_commit_sha, updated_at_ms
                 FROM goal_milestones WHERE goal_id = ?1 ORDER BY milestone_index ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![goal_id], parse_goal_milestone_row)
            .map_err(map_sql_err)?;
        let mut milestones = Vec::new();
        for r in rows {
            milestones.push(r.map_err(map_sql_err)?);
        }
        Ok((goal, milestones))
    }

    /// Evaluates one bounded closed-loop supervision tick:
    /// checks Resource Envelope (`wall_clock`, `token_budget`), Done Predicate $G(m)$,
    /// Stacked Branch advancement + Context Compaction, Lyapunov Convergence $V(r)$,
    /// and Oscillation Hash $H(r)$ Circuit Breaker.
    pub fn tick_goal_run(
        &self,
        goal_id: &str,
        repo: &Path,
        ledger: &Path,
        policy: &WorkspacePolicy,
        obs: GoalRoundObservation,
        now_ms: i64,
    ) -> OrcaResult<GoalTickOutcome> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;

        let mut goal = query_goal_run_tx(&tx, goal_id)?;
        let repo_s = repo.display().to_string();
        let ledger_s = ledger.display().to_string();

        if goal.status != GoalRunStatus::Active {
            let active_m = query_goal_milestone_tx(&tx, goal_id, goal.current_milestone_index)?;
            tx.commit().map_err(map_sql_err)?;
            let action = match goal.status {
                GoalRunStatus::Completed => GoalTickAction::GoalCompleted,
                GoalRunStatus::Aborted => GoalTickAction::Aborted,
                GoalRunStatus::PausedForHuman => GoalTickAction::PausedCircuitBreaker,
                GoalRunStatus::Active => GoalTickAction::ContinueMilestone,
            };
            let reason = goal.pause_reason;
            let detail = goal
                .pause_detail
                .clone()
                .unwrap_or_else(|| format!("goal status is {:?}", goal.status));
            return Ok(GoalTickOutcome {
                goal,
                active_milestone: active_m,
                action,
                circuit_breaker: reason,
                compact_handoff_context: None,
                suggested_commands: Vec::new(),
                detail,
            });
        }

        let mut active_m = query_goal_milestone_tx(&tx, goal_id, goal.current_milestone_index)?
            .ok_or_else(|| {
                OrcaError::Internal(format!(
                    "active milestone {} missing for goal '{goal_id}'",
                    goal.current_milestone_index
                ))
            })?;

        goal.elapsed_tokens = goal.elapsed_tokens.saturating_add(obs.tokens_delta);
        goal.updated_at_ms = now_ms;

        // 1. Check Resource Envelope (Wall Clock & Token Budget).
        let elapsed_mins = u64::try_from(now_ms.saturating_sub(goal.started_at_ms).max(0))
            .unwrap_or(0)
            / 60_000;
        if elapsed_mins >= policy.goal.max_wall_clock_mins {
            let detail = format!(
                "wall-clock budget exhausted ({elapsed_mins}m >= {}m limit)",
                policy.goal.max_wall_clock_mins
            );
            trip_breaker_tx(
                &tx,
                &mut goal,
                &mut active_m,
                CircuitBreakerReason::WallClockExceeded,
                &detail,
                now_ms,
            )?;
            tx.commit().map_err(map_sql_err)?;
            return Ok(GoalTickOutcome {
                goal,
                active_milestone: Some(active_m),
                action: GoalTickAction::PausedCircuitBreaker,
                circuit_breaker: Some(CircuitBreakerReason::WallClockExceeded),
                compact_handoff_context: None,
                suggested_commands: vec![format!(
                    "orca-kernel --ledger {ledger_s} goal resume --goal-id {goal_id}"
                )],
                detail,
            });
        }

        if goal.elapsed_tokens >= policy.goal.max_token_budget {
            let detail = format!(
                "token budget exhausted ({} >= {} limit)",
                goal.elapsed_tokens, policy.goal.max_token_budget
            );
            trip_breaker_tx(
                &tx,
                &mut goal,
                &mut active_m,
                CircuitBreakerReason::TokenBudgetExceeded,
                &detail,
                now_ms,
            )?;
            tx.commit().map_err(map_sql_err)?;
            return Ok(GoalTickOutcome {
                goal,
                active_milestone: Some(active_m),
                action: GoalTickAction::PausedCircuitBreaker,
                circuit_breaker: Some(CircuitBreakerReason::TokenBudgetExceeded),
                compact_handoff_context: None,
                suggested_commands: vec![format!(
                    "orca-kernel --ledger {ledger_s} goal resume --goal-id {goal_id}"
                )],
                detail,
            });
        }

        // 2. Done Predicate G(m) satisfied -> complete milestone & advance (with Stacked Branches + Context Compaction).
        if obs.passed == Some(true) {
            active_m.rounds_completed = active_m.rounds_completed.saturating_add(1);
            active_m
                .convergence_trace
                .push(LyapunovVector::new(0, 0, 0).label(active_m.rounds_completed));
            active_m.last_lyapunov = Some(LyapunovVector::new(0, 0, 0));
            active_m.stagnant_rounds = 0;
            active_m.status = GoalMilestoneStatus::Completed;
            active_m.completed_commit_sha = obs.commit_sha.clone();
            active_m.updated_at_ms = now_ms;
            if let Some(sha) = &obs.commit_sha {
                goal.last_good_commit_sha = Some(sha.clone());
            }
            update_goal_milestone_tx(&tx, &active_m)?;

            let next_idx = goal.current_milestone_index + 1;
            if next_idx < goal.total_milestones {
                goal.current_milestone_index = next_idx;
                let mut next_m = query_goal_milestone_tx(&tx, goal_id, next_idx)?.ok_or_else(
                    || OrcaError::Internal(format!("milestone {next_idx} missing")),
                )?;
                next_m.status = GoalMilestoneStatus::Active;
                if policy.delivery.stacked_branches_for_goal {
                    next_m.base_branch = active_m.branch_name.clone();
                }
                next_m.updated_at_ms = now_ms;
                update_goal_milestone_tx(&tx, &next_m)?;
                update_goal_run_tx(&tx, &goal)?;

                let handoff = if policy.goal.compact_context_between_milestones {
                    Some(format!(
                        "GOAL_HANDOFF goal_id={} completed={}/{} prev_milestone={} prev_branch={} last_good_sha={} next_milestone={} next_run_id={} stacked_base={} remaining_tokens={}",
                        goal.goal_id,
                        next_idx,
                        goal.total_milestones,
                        active_m.milestone_id,
                        active_m.branch_name,
                        goal.last_good_commit_sha.as_deref().unwrap_or("none"),
                        next_m.milestone_id,
                        next_m.run_id,
                        next_m.base_branch,
                        policy.goal.max_token_budget.saturating_sub(goal.elapsed_tokens),
                    ))
                } else {
                    None
                };

                let payload = serde_json::json!({
                    "goal_id": goal_id,
                    "completed_milestone": active_m.milestone_id,
                    "next_milestone": next_m.milestone_id,
                    "stacked_base_branch": next_m.base_branch,
                });
                append_event_tx(
                    &tx,
                    goal_id,
                    "goal_milestone_advanced",
                    None,
                    &payload.to_string(),
                    now_ms,
                )?;
                tx.commit().map_err(map_sql_err)?;
                drop(conn);

                let _ = self.ensure_run_fsm(&next_m.run_id, &next_m.milestone_id);
                let suggested = vec![
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {} run next --repo {repo_s}",
                        next_m.run_id
                    ),
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {} deliver prepare --repo {repo_s} --base-branch {} --evidence <EVIDENCE_JSON>",
                        next_m.run_id, next_m.base_branch
                    ),
                ];
                let detail = format!(
                    "milestone '{}' completed; advanced to milestone '{}' (base_branch='{}')",
                    active_m.milestone_id, next_m.milestone_id, next_m.base_branch
                );
                return Ok(GoalTickOutcome {
                    goal,
                    active_milestone: Some(next_m),
                    action: GoalTickAction::AdvanceNextMilestone,
                    circuit_breaker: None,
                    compact_handoff_context: handoff,
                    suggested_commands: suggested,
                    detail,
                });
            }

            // Final milestone completed -> Goal Completed!
            goal.status = GoalRunStatus::Completed;
            goal.pause_reason = None;
            goal.pause_detail = None;
            update_goal_run_tx(&tx, &goal)?;
            let payload = serde_json::json!({
                "goal_id": goal_id,
                "total_milestones": goal.total_milestones,
                "elapsed_tokens": goal.elapsed_tokens,
                "last_good_commit_sha": goal.last_good_commit_sha,
            });
            append_event_tx(&tx, goal_id, "goal_completed", None, &payload.to_string(), now_ms)?;
            tx.commit().map_err(map_sql_err)?;
            return Ok(GoalTickOutcome {
                goal,
                active_milestone: Some(active_m),
                action: GoalTickAction::GoalCompleted,
                circuit_breaker: None,
                compact_handoff_context: None,
                suggested_commands: vec![format!(
                    "orca-kernel --ledger {ledger_s} goal status --goal-id {goal_id}"
                )],
                detail: "all milestones satisfied Done Predicate G(m); goal completed cleanly"
                    .to_string(),
            });
        }

        // 3. Non-passing round observation -> check Oscillation H(r), Lyapunov V(r), and Max Rounds.
        if let Some(v) = obs.lyapunov {
            active_m.rounds_completed = active_m.rounds_completed.saturating_add(1);
            active_m
                .convergence_trace
                .push(v.label(active_m.rounds_completed));
            active_m.updated_at_ms = now_ms;

            // 3a. Oscillation Circuit Breaker: H(r) ∈ {H(1)..H(r-1)}.
            if let Some(ref h) = obs.findings_hash {
                if active_m.seen_finding_hashes.contains(h) {
                    let detail = format!(
                        "oscillation detected on milestone '{}' at round {}: finding signature '{}' repeated from an earlier round",
                        active_m.milestone_id, active_m.rounds_completed, h
                    );
                    trip_breaker_tx(
                        &tx,
                        &mut goal,
                        &mut active_m,
                        CircuitBreakerReason::OscillationDetected,
                        &detail,
                        now_ms,
                    )?;
                    tx.commit().map_err(map_sql_err)?;
                    return Ok(GoalTickOutcome {
                        goal,
                        active_milestone: Some(active_m),
                        action: GoalTickAction::PausedCircuitBreaker,
                        circuit_breaker: Some(CircuitBreakerReason::OscillationDetected),
                        compact_handoff_context: None,
                        suggested_commands: vec![format!(
                            "orca-kernel --ledger {ledger_s} goal resume --goal-id {goal_id} --reset-stagnation"
                        )],
                        detail,
                    });
                }
                active_m.seen_finding_hashes.push(h.clone());
            }

            // 3b. Lyapunov Monotone Progress Check: V(r) <_lex V(r-1).
            if let Some(prev) = active_m.last_lyapunov {
                if v.strictly_improved_over(prev) {
                    active_m.stagnant_rounds = 0;
                } else {
                    active_m.stagnant_rounds = active_m.stagnant_rounds.saturating_add(1);
                }
            }
            active_m.last_lyapunov = Some(v);

            if active_m.stagnant_rounds >= policy.goal.max_stagnant_rounds {
                let detail = format!(
                    "Lyapunov stagnation on milestone '{}': {} consecutive non-improving rounds (latest {})",
                    active_m.milestone_id,
                    active_m.stagnant_rounds,
                    v.label(active_m.rounds_completed)
                );
                trip_breaker_tx(
                    &tx,
                    &mut goal,
                    &mut active_m,
                    CircuitBreakerReason::LyapunovStagnation,
                    &detail,
                    now_ms,
                )?;
                tx.commit().map_err(map_sql_err)?;
                return Ok(GoalTickOutcome {
                    goal,
                    active_milestone: Some(active_m),
                    action: GoalTickAction::PausedCircuitBreaker,
                    circuit_breaker: Some(CircuitBreakerReason::LyapunovStagnation),
                    compact_handoff_context: None,
                    suggested_commands: vec![format!(
                        "orca-kernel --ledger {ledger_s} goal resume --goal-id {goal_id} --reset-stagnation"
                    )],
                    detail,
                });
            }

            // 3c. Max Rounds per Milestone Check.
            if active_m.rounds_completed >= policy.goal.max_rounds_per_milestone {
                let detail = format!(
                    "milestone '{}' reached max_rounds_per_milestone ({} >= {})",
                    active_m.milestone_id,
                    active_m.rounds_completed,
                    policy.goal.max_rounds_per_milestone
                );
                trip_breaker_tx(
                    &tx,
                    &mut goal,
                    &mut active_m,
                    CircuitBreakerReason::MaxRoundsExceeded,
                    &detail,
                    now_ms,
                )?;
                tx.commit().map_err(map_sql_err)?;
                return Ok(GoalTickOutcome {
                    goal,
                    active_milestone: Some(active_m),
                    action: GoalTickAction::PausedCircuitBreaker,
                    circuit_breaker: Some(CircuitBreakerReason::MaxRoundsExceeded),
                    compact_handoff_context: None,
                    suggested_commands: vec![format!(
                        "orca-kernel --ledger {ledger_s} goal resume --goal-id {goal_id} --reset-stagnation"
                    )],
                    detail,
                });
            }

            update_goal_milestone_tx(&tx, &active_m)?;
            update_goal_run_tx(&tx, &goal)?;
            let payload = serde_json::json!({
                "goal_id": goal_id,
                "milestone": active_m.milestone_id,
                "round": active_m.rounds_completed,
                "lyapunov": v,
                "stagnant_rounds": active_m.stagnant_rounds,
            });
            append_event_tx(
                &tx,
                goal_id,
                "goal_round_recorded",
                None,
                &payload.to_string(),
                now_ms,
            )?;
            tx.commit().map_err(map_sql_err)?;

            let next_round = active_m.rounds_completed + 1;
            return Ok(GoalTickOutcome {
                goal,
                active_milestone: Some(active_m.clone()),
                action: GoalTickAction::CompileQuotientFix,
                circuit_breaker: None,
                compact_handoff_context: None,
                suggested_commands: vec![
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {} run advance --repo {repo_s} --state quotient_fix",
                        active_m.run_id
                    ),
                    format!(
                        "orca-kernel --ledger {ledger_s} --run-id {} quotient-fix --contract {DEFAULT_STATE_DIR}/contract.ir.json --findings {DEFAULT_STATE_DIR}/findings.json --round {next_round}",
                        active_m.run_id
                    ),
                ],
                detail: format!(
                    "round {} recorded ({}; stagnant_rounds={}); compile Quotient Fix round {next_round}",
                    active_m.rounds_completed,
                    v.label(active_m.rounds_completed),
                    active_m.stagnant_rounds
                ),
            });
        }

        // 4. Pure supervision poll (no new round result yet) -> continue current milestone via `run next`.
        update_goal_run_tx(&tx, &goal)?;
        tx.commit().map_err(map_sql_err)?;
        let run_id = active_m.run_id.clone();
        let detail = format!(
            "continuing milestone '{}' ({}/{})",
            active_m.milestone_id,
            goal.current_milestone_index + 1,
            goal.total_milestones
        );
        Ok(GoalTickOutcome {
            goal,
            active_milestone: Some(active_m),
            action: GoalTickAction::ContinueMilestone,
            circuit_breaker: None,
            compact_handoff_context: None,
            suggested_commands: vec![format!(
                "orca-kernel --ledger {ledger_s} --run-id {run_id} run next --repo {repo_s}"
            )],
            detail,
        })
    }

    /// Explicitly pauses an active Goal Supervisor run (`PausedForHuman`).
    pub fn pause_goal_run(&self, goal_id: &str, reason_detail: &str) -> OrcaResult<GoalRunRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let mut goal = query_goal_run_tx(&tx, goal_id)?;
        let now = now_epoch_ms();
        let detail = if reason_detail.trim().is_empty() {
            "paused by operator".to_string()
        } else {
            reason_detail.trim().to_string()
        };
        if let Some(mut m) = query_goal_milestone_tx(&tx, goal_id, goal.current_milestone_index)? {
            trip_breaker_tx(
                &tx,
                &mut goal,
                &mut m,
                CircuitBreakerReason::HumanRequestedPause,
                &detail,
                now,
            )?;
        } else {
            goal.status = GoalRunStatus::PausedForHuman;
            goal.pause_reason = Some(CircuitBreakerReason::HumanRequestedPause);
            goal.pause_detail = Some(detail);
            goal.updated_at_ms = now;
            update_goal_run_tx(&tx, &goal)?;
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(goal)
    }

    /// Resumes a `PausedForHuman` Goal Supervisor run, optionally resetting stagnation/oscillation memory.
    pub fn resume_goal_run(
        &self,
        goal_id: &str,
        reset_stagnation: bool,
    ) -> OrcaResult<GoalRunRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let mut goal = query_goal_run_tx(&tx, goal_id)?;
        if goal.status != GoalRunStatus::PausedForHuman {
            return Err(OrcaError::Validation(format!(
                "cannot resume goal '{goal_id}': status is {:?} (expected paused_for_human)",
                goal.status
            )));
        }
        let now = now_epoch_ms();
        goal.status = GoalRunStatus::Active;
        goal.pause_reason = None;
        goal.pause_detail = None;
        goal.updated_at_ms = now;
        update_goal_run_tx(&tx, &goal)?;

        if let Some(mut m) = query_goal_milestone_tx(&tx, goal_id, goal.current_milestone_index)? {
            m.status = GoalMilestoneStatus::Active;
            if reset_stagnation {
                m.stagnant_rounds = 0;
                m.seen_finding_hashes.clear();
            }
            m.updated_at_ms = now;
            update_goal_milestone_tx(&tx, &m)?;
        }

        let payload = serde_json::json!({
            "goal_id": goal_id,
            "milestone_index": goal.current_milestone_index,
            "reset_stagnation": reset_stagnation,
        });
        append_event_tx(&tx, goal_id, "goal_resumed", None, &payload.to_string(), now)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(goal)
    }

    /// Aborts a Goal Supervisor run durably.
    pub fn abort_goal_run(&self, goal_id: &str, reason: &str) -> OrcaResult<GoalRunRecord> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let mut goal = query_goal_run_tx(&tx, goal_id)?;
        let now = now_epoch_ms();
        goal.status = GoalRunStatus::Aborted;
        goal.pause_detail = Some(reason.to_string());
        goal.updated_at_ms = now;
        update_goal_run_tx(&tx, &goal)?;
        if let Some(mut m) = query_goal_milestone_tx(&tx, goal_id, goal.current_milestone_index)? {
            m.status = GoalMilestoneStatus::Aborted;
            m.updated_at_ms = now;
            update_goal_milestone_tx(&tx, &m)?;
        }
        let payload = serde_json::json!({
            "goal_id": goal_id,
            "reason": reason,
        });
        append_event_tx(&tx, goal_id, "goal_aborted", None, &payload.to_string(), now)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(goal)
    }
}

fn trip_breaker_tx(
    tx: &Transaction<'_>,
    goal: &mut GoalRunRecord,
    milestone: &mut GoalMilestoneRecord,
    reason: CircuitBreakerReason,
    detail: &str,
    now_ms: i64,
) -> OrcaResult<()> {
    goal.status = GoalRunStatus::PausedForHuman;
    goal.pause_reason = Some(reason);
    goal.pause_detail = Some(detail.to_string());
    goal.updated_at_ms = now_ms;
    milestone.status = GoalMilestoneStatus::Paused;
    milestone.updated_at_ms = now_ms;
    update_goal_milestone_tx(tx, milestone)?;
    update_goal_run_tx(tx, goal)?;
    let payload = serde_json::json!({
        "goal_id": goal.goal_id,
        "milestone_id": milestone.milestone_id,
        "reason": reason.as_str(),
        "detail": detail,
    });
    append_event_tx(
        tx,
        &goal.goal_id,
        "goal_circuit_breaker_tripped",
        None,
        &payload.to_string(),
        now_ms,
    )?;
    Ok(())
}

fn query_goal_run_tx(tx: &Transaction<'_>, goal_id: &str) -> OrcaResult<GoalRunRecord> {
    tx.query_row(
        "SELECT goal_id, title, status, current_milestone_index, total_milestones, started_at_ms, elapsed_tokens, pause_reason, pause_detail, last_good_commit_sha, updated_at_ms
         FROM goal_runs WHERE goal_id = ?1",
        params![goal_id],
        parse_goal_run_row,
    )
    .optional()
    .map_err(map_sql_err)?
    .ok_or_else(|| OrcaError::NotFound(format!("goal '{goal_id}' not found")))
}

fn query_goal_milestone_tx(
    tx: &Transaction<'_>,
    goal_id: &str,
    idx: u32,
) -> OrcaResult<Option<GoalMilestoneRecord>> {
    tx.query_row(
        "SELECT goal_id, milestone_index, milestone_id, run_id, base_branch, branch_name, status, rounds_completed, stagnant_rounds, last_p0, last_p1, last_failed_oracles, seen_hashes_json, convergence_trace_json, completed_commit_sha, updated_at_ms
         FROM goal_milestones WHERE goal_id = ?1 AND milestone_index = ?2",
        params![goal_id, i64::from(idx)],
        parse_goal_milestone_row,
    )
    .optional()
    .map_err(map_sql_err)
}

fn update_goal_run_tx(tx: &Transaction<'_>, goal: &GoalRunRecord) -> OrcaResult<()> {
    tx.execute(
        "UPDATE goal_runs
         SET status = ?1, current_milestone_index = ?2, elapsed_tokens = ?3,
             pause_reason = ?4, pause_detail = ?5, last_good_commit_sha = ?6, updated_at_ms = ?7
         WHERE goal_id = ?8",
        params![
            goal.status.as_str(),
            i64::from(goal.current_milestone_index),
            i64::try_from(goal.elapsed_tokens).unwrap_or(i64::MAX),
            goal.pause_reason.map(|r| r.as_str().to_string()),
            goal.pause_detail,
            goal.last_good_commit_sha,
            goal.updated_at_ms,
            goal.goal_id,
        ],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

fn update_goal_milestone_tx(tx: &Transaction<'_>, m: &GoalMilestoneRecord) -> OrcaResult<()> {
    let seen_json = serde_json::to_string(&m.seen_finding_hashes)?;
    let trace_json = serde_json::to_string(&m.convergence_trace)?;
    tx.execute(
        "UPDATE goal_milestones
         SET base_branch = ?1, status = ?2, rounds_completed = ?3, stagnant_rounds = ?4,
             last_p0 = ?5, last_p1 = ?6, last_failed_oracles = ?7,
             seen_hashes_json = ?8, convergence_trace_json = ?9,
             completed_commit_sha = ?10, updated_at_ms = ?11
         WHERE goal_id = ?12 AND milestone_index = ?13",
        params![
            m.base_branch,
            m.status.as_str(),
            i64::from(m.rounds_completed),
            i64::from(m.stagnant_rounds),
            m.last_lyapunov.map(|v| i64::from(v.p0_count)),
            m.last_lyapunov.map(|v| i64::from(v.p1_count)),
            m.last_lyapunov.map(|v| i64::from(v.failed_oracles)),
            seen_json,
            trace_json,
            m.completed_commit_sha,
            m.updated_at_ms,
            m.goal_id,
            i64::from(m.milestone_index),
        ],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

fn parse_goal_run_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GoalRunRecord> {
    let status_s: String = r.get(2)?;
    let pause_s: Option<String> = r.get(7)?;
    Ok(GoalRunRecord {
        goal_id: r.get(0)?,
        title: r.get(1)?,
        status: GoalRunStatus::parse_str(&status_s).unwrap_or(GoalRunStatus::Active),
        current_milestone_index: u32::try_from(r.get::<_, i64>(3)?.max(0)).unwrap_or(0),
        total_milestones: u32::try_from(r.get::<_, i64>(4)?.max(0)).unwrap_or(0),
        started_at_ms: r.get(5)?,
        elapsed_tokens: u64::try_from(r.get::<_, i64>(6)?.max(0)).unwrap_or(0),
        pause_reason: pause_s.as_deref().and_then(CircuitBreakerReason::parse_str),
        pause_detail: r.get(8)?,
        last_good_commit_sha: r.get(9)?,
        updated_at_ms: r.get(10)?,
    })
}

fn parse_goal_milestone_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GoalMilestoneRecord> {
    let status_s: String = r.get(6)?;
    let p0: Option<i64> = r.get(9)?;
    let p1: Option<i64> = r.get(10)?;
    let fo: Option<i64> = r.get(11)?;
    let last_lyapunov = match (p0, p1, fo) {
        (Some(a), Some(b), Some(c)) => Some(LyapunovVector::new(
            u32::try_from(a.max(0)).unwrap_or(0),
            u32::try_from(b.max(0)).unwrap_or(0),
            u32::try_from(c.max(0)).unwrap_or(0),
        )),
        _ => None,
    };
    let seen_raw: String = r.get(12)?;
    let trace_raw: String = r.get(13)?;
    Ok(GoalMilestoneRecord {
        goal_id: r.get(0)?,
        milestone_index: u32::try_from(r.get::<_, i64>(1)?.max(0)).unwrap_or(0),
        milestone_id: r.get(2)?,
        run_id: r.get(3)?,
        base_branch: r.get(4)?,
        branch_name: r.get(5)?,
        status: GoalMilestoneStatus::parse_str(&status_s).unwrap_or(GoalMilestoneStatus::Pending),
        rounds_completed: u32::try_from(r.get::<_, i64>(7)?.max(0)).unwrap_or(0),
        stagnant_rounds: u32::try_from(r.get::<_, i64>(8)?.max(0)).unwrap_or(0),
        last_lyapunov,
        seen_finding_hashes: serde_json::from_str(&seen_raw).unwrap_or_default(),
        convergence_trace: serde_json::from_str(&trace_raw).unwrap_or_default(),
        completed_commit_sha: r.get(14)?,
        updated_at_ms: r.get(15)?,
    })
}
