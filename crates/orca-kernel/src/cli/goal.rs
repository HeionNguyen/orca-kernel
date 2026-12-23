use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::{GoalRoundObservation, KernelEngine, compute_findings_signature_hash};
use orca_types::{
    AuditFinding, DEFAULT_LEDGER_PATH, FindingSeverity, LyapunovVector, OrcaResult,
    WorkspacePolicy, now_epoch_ms,
};

#[derive(Debug, Subcommand)]
pub enum GoalCommands {
    /// Start a Bounded Closed-Loop Goal Supervisor run across 1..N ordered milestones (opt-in `/goal` mode).
    Start {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        goal_id: String,
        #[arg(long)]
        title: String,
        /// Ordered comma-separated or repeated milestone titles (e.g. `"milestone-1,milestone-2"`).
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        milestones: Vec<String>,
    },
    /// Evaluate one supervision tick (Resource Envelope + Done Predicate G(m) + Lyapunov V(r) + Oscillation H(r)).
    Tick {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        goal_id: String,
        /// Signal that the active milestone satisfied Done Predicate G(m).
        #[arg(long, default_value_t = false)]
        passed: bool,
        /// Observed P0 count for Lyapunov progress vector $V(r)$.
        #[arg(long)]
        p0: Option<u32>,
        /// Observed P1 count for Lyapunov progress vector $V(r)$.
        #[arg(long)]
        p1: Option<u32>,
        /// Observed failed oracle count for Lyapunov progress vector $V(r)$.
        #[arg(long)]
        failed_oracles: Option<u32>,
        /// Optional `AuditFinding[]` JSON file; automatically computes Oscillation signature hash $H(r)$ and P0/P1 counts.
        #[arg(long)]
        findings: Option<PathBuf>,
        /// Optional explicit finding signature hash $H(r)$ override.
        #[arg(long)]
        findings_hash: Option<String>,
        /// Incremental token count consumed since the previous tick.
        #[arg(long, default_value_t = 0)]
        tokens_delta: u64,
        /// Settled commit SHA when `--passed` is true (propagated to Stacked Branches).
        #[arg(long)]
        commit_sha: Option<String>,
    },
    /// Inspect durable GoalRun + all milestones, convergence traces, and remaining budget.
    Status {
        #[arg(long)]
        goal_id: String,
    },
    /// Explicitly pause an active Goal Supervisor run (`PausedForHuman`).
    Pause {
        #[arg(long)]
        goal_id: String,
        #[arg(long, default_value = "paused by operator")]
        reason: String,
    },
    /// Resume a `PausedForHuman` Goal Supervisor run from its exact milestone checkpoint.
    Resume {
        #[arg(long)]
        goal_id: String,
        /// Clear stagnation counter and oscillation hash memory after human intervention.
        #[arg(long, default_value_t = false)]
        reset_stagnation: bool,
    },
    /// Durably abort a Goal Supervisor run.
    Abort {
        #[arg(long)]
        goal_id: String,
        #[arg(long, default_value = "aborted by operator")]
        reason: String,
    },
}

pub fn handle_goal(
    action: GoalCommands,
    ledger_opt: Option<PathBuf>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let engine = KernelEngine::open(&ledger)?;

    match action {
        GoalCommands::Start {
            repo,
            goal_id,
            title,
            milestones,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let (goal, list) = engine.start_goal_run(&goal_id, &title, &milestones, &pol.delivery)?;
            let out = serde_json::json!({
                "goal": goal,
                "milestones": list,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        GoalCommands::Tick {
            repo,
            goal_id,
            passed,
            p0,
            p1,
            failed_oracles,
            findings,
            findings_hash,
            tokens_delta,
            commit_sha,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let mut derived_hash = findings_hash;
            let mut derived_p0 = p0;
            let mut derived_p1 = p1;

            if let Some(f_path) = findings {
                let parsed: Vec<AuditFinding> =
                    serde_json::from_str(&fs::read_to_string(&f_path)?)?;
                if derived_hash.is_none() {
                    derived_hash = Some(compute_findings_signature_hash(&parsed));
                }
                if derived_p0.is_none() {
                    derived_p0 = Some(
                        u32::try_from(
                            parsed
                                .iter()
                                .filter(|f| f.severity == FindingSeverity::P0)
                                .count(),
                        )
                        .unwrap_or(u32::MAX),
                    );
                }
                if derived_p1.is_none() {
                    derived_p1 = Some(
                        u32::try_from(
                            parsed
                                .iter()
                                .filter(|f| f.severity == FindingSeverity::P1)
                                .count(),
                        )
                        .unwrap_or(u32::MAX),
                    );
                }
            }

            let lyapunov = if passed {
                None
            } else if derived_p0.is_some() || derived_p1.is_some() || failed_oracles.is_some() {
                Some(LyapunovVector::new(
                    derived_p0.unwrap_or(0),
                    derived_p1.unwrap_or(0),
                    failed_oracles.unwrap_or(0),
                ))
            } else {
                None
            };

            let obs = GoalRoundObservation {
                passed: if passed { Some(true) } else { None },
                lyapunov,
                findings_hash: derived_hash,
                tokens_delta,
                commit_sha,
            };

            let outcome =
                engine.tick_goal_run(&goal_id, &repo, &ledger, &pol, obs, now_epoch_ms())?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        GoalCommands::Status { goal_id } => {
            let (goal, milestones) = engine.get_goal_status(&goal_id)?;
            let out = serde_json::json!({
                "goal": goal,
                "milestones": milestones,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        GoalCommands::Pause { goal_id, reason } => {
            let goal = engine.pause_goal_run(&goal_id, &reason)?;
            println!("{}", serde_json::to_string_pretty(&goal)?);
        }
        GoalCommands::Resume {
            goal_id,
            reset_stagnation,
        } => {
            let goal = engine.resume_goal_run(&goal_id, reset_stagnation)?;
            println!("{}", serde_json::to_string_pretty(&goal)?);
        }
        GoalCommands::Abort { goal_id, reason } => {
            let goal = engine.abort_goal_run(&goal_id, &reason)?;
            println!("{}", serde_json::to_string_pretty(&goal)?);
        }
    }
    Ok(())
}
