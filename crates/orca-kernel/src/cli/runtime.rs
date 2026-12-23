use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::{KernelEngine, plan_contract_schedule};
use orca_kernel::botpacks::validate_bot_packs;
use orca_kernel::otel::{OtelTraceWriter, compute_calibration_profile, compute_scorecard};
use orca_types::{
    BarrierPolicy, ContractIR, DEFAULT_LEDGER_PATH, DEFAULT_RUN_ID, DEFAULT_SCHEDULER_DOMAIN,
    FeedbackSignal, OrcaError, OrcaResult, WorkspacePolicy, now_epoch_ms,
};

use crate::cli::telemetry::CliTelemetry;
use crate::cli::{require_ledger, require_run_id, write_json_pretty};

#[derive(Debug, Subcommand)]
pub enum ScheduleCommands {
    /// Inspect current AIMD concurrency window `W(t)` and RFC 6298 Adaptive RTO state for a domain.
    Status {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
        domain: String,
    },
    /// Feed measured execution signals (`clean|quota_429|congestion` + `--observed-ms`) into AIMD + RFC 6298.
    Feedback {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
        domain: String,
        /// Outcome signal: `clean`, `quota_429`, or `congestion`.
        #[arg(long)]
        outcome: String,
        /// Observed task/wave duration in milliseconds to update RFC 6298 `SRTT`/`RTTVAR`/`RTO`.
        #[arg(long)]
        observed_ms: Option<u64>,
    },
    /// Compile an Amdahl Cost-Model wave schedule (`Inline` vs `FanOutPods`) from `ContractIR` + live AIMD/RTO.
    Plan {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
        domain: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum BarrierCommands {
    /// Open an `EXACTLY-ONCE` atomic wave countdown barrier and enqueue its stage tasks.
    Create {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        barrier_id: String,
        #[arg(long, default_value_t = 0)]
        wave: u32,
        /// Comma-separated or repeated task IDs belonging to this wave barrier.
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        tasks: Vec<String>,
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
        domain: String,
        /// Barrier completion policy: `all_must_pass` (default) or `all_settled`.
        #[arg(long, default_value = "all_must_pass")]
        barrier_policy: String,
    },
    /// Settle a barrier task with IETF Draft 08 idempotency (`barrier_fired=true` for EXACTLY ONE winner).
    Settle {
        #[arg(long)]
        task_id: String,
        #[arg(long)]
        idempotency_key: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        passed: bool,
        #[arg(long)]
        receipt_hash: Option<String>,
        #[arg(long)]
        error: Option<String>,
    },
    /// Inspect status of a single `--barrier-id` or all barriers in `--run-id`.
    Status {
        #[arg(long)]
        barrier_id: Option<String>,
    },
}

pub struct RecordEventArgs {
    pub kind: String,
    pub task_id: Option<String>,
    pub wave: u32,
    pub role: String,
    pub tool: Option<String>,
    pub receipt_id: Option<String>,
    pub message: Option<String>,
    pub payload_json: Option<String>,
}

pub struct CalibrateArgs {
    pub repo: PathBuf,
    pub domain: String,
    pub apply: bool,
    pub format: String,
    pub out: Option<PathBuf>,
}

pub fn handle_init(ledger_opt: Option<PathBuf>, run_id_opt: Option<String>) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let engine = KernelEngine::open(&ledger)?;
    if let Some(run_id) = &run_id_opt {
        engine.ensure_run(run_id, "initialized")?;
    }
    let valid = engine.verify_event_hash_chain()?;
    let out = serde_json::json!({
        "status": "initialized",
        "ledger": ledger.display().to_string(),
        "run_id": run_id_opt,
        "hash_chain_valid": valid,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn handle_schedule(
    action: ScheduleCommands,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let run_id = run_id_opt.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
    let engine = KernelEngine::open(&ledger)?;
    let out = match action {
        ScheduleCommands::Status { repo, domain } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            serde_json::to_value(engine.get_scheduler_domain_state(&domain, &pol.budgets)?)?
        }
        ScheduleCommands::Feedback {
            repo,
            domain,
            outcome,
            observed_ms,
        } => {
            let signal = match outcome.as_str() {
                "clean" | "clean_wave" | "ok" => FeedbackSignal::CleanWave,
                "quota_429" | "429" | "rate_limit" => FeedbackSignal::Quota429,
                "congestion" | "queue_congestion" => FeedbackSignal::QueueCongestion,
                other => {
                    return Err(OrcaError::Validation(format!(
                        "unsupported schedule feedback outcome '{other}': expected clean|quota_429|congestion"
                    )));
                }
            };
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            engine.ensure_run(&run_id, "scheduled")?;
            let snap = engine.record_scheduler_feedback(
                &run_id,
                &domain,
                signal,
                observed_ms,
                &pol.budgets,
                now_epoch_ms(),
            )?;
            serde_json::to_value(&snap)?
        }
        ScheduleCommands::Plan {
            repo,
            contract,
            domain,
            out,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let snap = engine.get_scheduler_domain_state(&domain, &pol.budgets)?;
            let plan = plan_contract_schedule(&parsed, &snap, &pol.budgets, None);
            if let Some(p) = &out {
                write_json_pretty(p, &plan)?;
            }
            serde_json::to_value(&plan)?
        }
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn handle_barrier(
    action: BarrierCommands,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = ledger_opt.unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
    let engine = KernelEngine::open(&ledger)?;
    let out = match action {
        BarrierCommands::Create {
            repo,
            barrier_id,
            wave,
            tasks,
            domain,
            barrier_policy,
        } => {
            if tasks.is_empty() {
                return Err(OrcaError::Validation(
                    "barrier create requires at least one task id via `--tasks`".to_string(),
                ));
            }
            let policy = match barrier_policy.as_str() {
                "all_must_pass" | "all-must-pass" => BarrierPolicy::AllMustPass,
                "all_settled" | "all-settled" => BarrierPolicy::AllSettled,
                other => {
                    return Err(OrcaError::Validation(format!(
                        "unsupported barrier policy '{other}': expected all_must_pass|all_settled"
                    )));
                }
            };
            let run_id = run_id_opt.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            engine.ensure_run(&run_id, "barrier")?;
            let _ = engine.get_scheduler_domain_state(&domain, &pol.budgets)?;
            let expected = u32::try_from(tasks.len())
                .map_err(|_| OrcaError::Validation("too many tasks for barrier".to_string()))?;
            engine.open_wave_barrier(&barrier_id, &run_id, wave, expected, policy)?;
            for t in &tasks {
                let tid = t.trim();
                if tid.is_empty() {
                    return Err(OrcaError::Validation("empty task_id in --tasks".to_string()));
                }
                engine.enqueue_task(tid, &run_id, &barrier_id, &domain, 10, 3)?;
            }
            let rec = engine.get_barrier(&barrier_id)?;
            serde_json::json!({
                "barrier": rec,
                "registered_tasks": tasks,
            })
        }
        BarrierCommands::Settle {
            task_id,
            idempotency_key,
            passed,
            receipt_hash,
            error,
        } => {
            let outcome = engine.record_task_settlement(
                &task_id,
                &idempotency_key,
                passed,
                receipt_hash.as_deref(),
                error.as_deref(),
            )?;
            serde_json::to_value(&outcome)?
        }
        BarrierCommands::Status { barrier_id } => {
            if let Some(bid) = barrier_id {
                serde_json::to_value(engine.get_barrier(&bid)?)?
            } else if let Some(rid) = run_id_opt {
                let list = engine.list_barriers_for_run(&rid)?;
                serde_json::json!({
                    "run_id": rid,
                    "barriers": list,
                    "count": list.len(),
                })
            } else {
                return Err(OrcaError::Validation(
                    "barrier status requires either `--barrier-id <id>` or `--run-id <run>`"
                        .to_string(),
                ));
            }
        }
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn handle_calibrate(
    args: CalibrateArgs,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    trace_opt: Option<&Path>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = require_ledger(ledger_opt)?;
    let run_id = require_run_id(run_id_opt)?;
    let (pol, _) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;
    let engine = KernelEngine::open(&ledger)?;
    let profile = compute_calibration_profile(
        &run_id,
        &args.domain,
        &engine,
        trace_opt,
        &pol.budgets,
        args.apply,
    )?;
    if let Some(p) = &args.out {
        write_json_pretty(p, &profile)?;
    }
    if args.format == "markdown" {
        println!("{}", profile.markdown_summary);
    } else {
        println!("{}", serde_json::to_string_pretty(&profile)?);
    }
    Ok(())
}

pub fn handle_record_event(telemetry: &CliTelemetry, args: RecordEventArgs) -> OrcaResult<()> {
    let summary = match args.kind.as_str() {
        "task_passed" | "task_failed" => {
            let ledger_path = telemetry.ledger.as_ref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind task_passed|task_failed requires --ledger <kernel.sqlite>"
                        .to_string(),
                )
            })?;
            let tid = args.task_id.as_deref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind task_passed|task_failed requires --task-id <id>"
                        .to_string(),
                )
            })?;
            let passed = args.kind == "task_passed";
            let engine = KernelEngine::open(ledger_path)?;
            engine.record_cli_task_outcome(
                &telemetry.run_id,
                tid,
                args.wave,
                passed,
                args.receipt_id.as_deref(),
                args.message.as_deref(),
            )?;
            serde_json::json!({
                "recorded": args.kind,
                "run_id": telemetry.run_id,
                "task_id": tid,
                "wave": args.wave,
                "passed": passed,
            })
        }
        "raw_fallback" => {
            let trace_path = telemetry.trace.as_ref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind raw_fallback requires --trace <otel.jsonl>".to_string(),
                )
            })?;
            let raw_tool = args.tool.as_deref().unwrap_or("read_file");
            let tid = args.task_id.as_deref().unwrap_or("cli");
            let writer = OtelTraceWriter::new(trace_path)?;
            writer.record_raw_fallback_span(&telemetry.run_id, tid, &args.role, raw_tool)?;
            serde_json::json!({
                "recorded": "raw_fallback",
                "run_id": telemetry.run_id,
                "task_id": tid,
                "role": args.role,
                "tool": raw_tool,
            })
        }
        "custom" => {
            let ledger_path = telemetry.ledger.as_ref().ok_or_else(|| {
                OrcaError::Validation(
                    "record-event --kind custom requires --ledger <kernel.sqlite>".to_string(),
                )
            })?;
            let engine = KernelEngine::open(ledger_path)?;
            let event_name = args.tool.as_deref().unwrap_or("custom_event");
            let payload = args
                .payload_json
                .unwrap_or_else(|| serde_json::json!({ "message": args.message }).to_string());
            engine.append_custom_event(&telemetry.run_id, event_name, None, &payload)?;
            serde_json::json!({
                "recorded": event_name,
                "run_id": telemetry.run_id,
            })
        }
        other => {
            return Err(OrcaError::Validation(format!(
                "unsupported record-event kind '{other}': expected task_passed|task_failed|raw_fallback|custom"
            )));
        }
    };
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

pub fn handle_validate_packs(
    dir: &Path,
    live_cmds: &BTreeSet<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let pol = match explicit_policy {
        Some(p) => WorkspacePolicy::load_from_path(p)?,
        None => WorkspacePolicy::neutral_default(),
    };
    let report = validate_bot_packs(dir, live_cmds, &pol.pack_axioms)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn handle_verify_ledger(ledger_opt: Option<PathBuf>) -> OrcaResult<()> {
    let ledger = require_ledger(ledger_opt)?;
    let engine = KernelEngine::open(&ledger)?;
    let valid = engine.verify_event_hash_chain()?;
    let out = serde_json::json!({
        "ledger": ledger.display().to_string(),
        "hash_chain_valid": valid,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    if !valid {
        return Err(OrcaError::Ledger(
            "SHA-256 event hash chain verification failed".to_string(),
        ));
    }
    Ok(())
}

pub fn handle_recover(ledger_opt: Option<PathBuf>) -> OrcaResult<()> {
    let ledger = require_ledger(ledger_opt)?;
    let engine = KernelEngine::open(&ledger)?;
    let report = engine.recover_from_ledger()?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn handle_scorecard(
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    trace_opt: Option<&Path>,
    format: &str,
) -> OrcaResult<()> {
    let ledger = require_ledger(ledger_opt)?;
    let run_id = require_run_id(run_id_opt)?;
    let engine = KernelEngine::open(&ledger)?;
    let scorecard = compute_scorecard(&run_id, &engine, trace_opt)?;
    if format == "markdown" {
        println!("{}", scorecard.markdown_summary);
    } else {
        println!("{}", serde_json::to_string_pretty(&scorecard)?);
    }
    Ok(())
}
