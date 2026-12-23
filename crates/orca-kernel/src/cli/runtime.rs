use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use orca_engine::KernelEngine;
use orca_intel::extract_rust_workspace_facts;
use orca_kernel::botpacks::validate_bot_packs;
use orca_kernel::otel::compute_scorecard;
use orca_types::{
    DEFAULT_LEDGER_PATH, DEFAULT_REPO_POLICY_LOCK, DEFAULT_REPO_POLICY_TOML, DEFAULT_RUN_ID,
    DEFAULT_SCHEDULER_DOMAIN, DEFAULT_STATE_DIR, OrcaError, OrcaResult, SlotLeaseStatus,
    WorkspacePolicy,
};
use orca_verify::{
    build_policy_lockfile, check_policy_drift, reconcile_policy_against_rust_facts,
};

use crate::cli::{require_ledger, require_run_id};
use crate::cli_ops::{
    CliTelemetry, barrier_create_cli, barrier_settle_cli, barrier_status_cli, calibrate_cli,
    emit_schema, init_policy_cli, record_event_cli, run_serve_mcp, schedule_feedback_cli,
    schedule_plan_cli, schedule_status_cli, slot_cleanup, slot_commit, slot_exec, slot_list,
    slot_provision,
};

#[derive(Debug, Subcommand)]
pub enum PolicyCommands {
    /// Generate a starter Policy-as-Data manifest (`.orca/policy.toml`) for a repository.
    Init {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Starter template: `neutral` (repo-agnostic default) or `rust-multi-tier`.
        #[arg(long, default_value = "neutral")]
        preset: String,
        #[arg(long)]
        project_name: Option<String>,
        /// Optional output path (defaults to `<repo>/.orca/policy.toml`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print Draft 2020-12 JSON Schema (and optional example) for `.orca/policy.toml`.
    Schema {
        #[arg(long, default_value_t = false)]
        example: bool,
    },
    /// Deterministically extract Rust compiler & workspace ground-truth facts (`cargo metadata`, `[workspace.lints]`, entrypoints, normative docs, git remotes).
    ExtractFacts {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run TCB 4-Quadrant Epistemic Reconciliation (`Q1 Verified`, `Q2a PlannedGuard`, `Q2b LegacyDebt`, `Q3 UncoveredReality`, `Q4 HardConflict`).
    Reconcile {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Reconcile and stamp a cryptographic `.orca/policy.lock` (refuses to lock if any `Q4 HardConflict` exists).
    Lock {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional lockfile output path (defaults to `<repo>/.orca/policy.lock`).
        #[arg(long)]
        lock_out: Option<PathBuf>,
    },
    /// Continuous Drift Gate: verify `.orca/policy.lock` against live `policy.toml`, `Cargo.toml`, workspace members, and `AGENTS.md`/`docs/*`.
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional lockfile path (defaults to `<repo>/.orca/policy.lock`).
        #[arg(long)]
        lock: Option<PathBuf>,
    },
}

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

#[derive(Debug, Subcommand)]
pub enum SlotCommands {
    /// Provision (or cleanly reset) an isolated CoW slot (APFS `clonefile(2)` / Linux `FICLONE` / fallback).
    Provision {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Execute a command inside a CoW slot confined by macOS Seatbelt / Linux `bwrap` / Transactional Airlock.
    Exec {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        write_footprint: Vec<String>,
        #[arg(long, value_delimiter = ',', num_args = 0..)]
        denied_read: Vec<String>,
        #[arg(long, default_value_t = false)]
        strict_kernel: bool,
        #[arg(long, default_value_t = false)]
        allow_network: bool,
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Atomically commit one or more pairwise-disjoint CoW slots back to `--repo` (3-phase transactional wave commit).
    Commit {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Path to JSON array `[{"slot_id":"...","stage_id":"...","write_footprint":["..."]}]`.
        #[arg(long)]
        manifest: PathBuf,
    },
    /// List active provisioned CoW slots in `--state-dir`.
    List {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
    },
    /// Remove a CoW slot workspace (keeping warm `CARGO_TARGET_DIR` unless `--purge-target` is set).
    Cleanup {
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, default_value_t = false)]
        purge_target: bool,
    },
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

pub fn handle_init_policy(
    repo: &Path,
    preset: &str,
    project_name: Option<&str>,
    out: Option<&Path>,
) -> OrcaResult<()> {
    let summary = init_policy_cli(repo, preset, project_name, out)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

pub fn handle_policy(action: PolicyCommands, explicit_policy: Option<&Path>) -> OrcaResult<()> {
    match action {
        PolicyCommands::Init {
            repo,
            preset,
            project_name,
            out,
        } => handle_init_policy(&repo, &preset, project_name.as_deref(), out.as_deref()),
        PolicyCommands::Schema { example } => handle_schema("policy", example),
        PolicyCommands::ExtractFacts { repo, out } => {
            let facts = extract_rust_workspace_facts(&repo)?;
            let rendered = serde_json::to_string_pretty(&facts)?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, &rendered)?;
            }
            println!("{rendered}");
            Ok(())
        }
        PolicyCommands::Reconcile { repo, out } => {
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let facts = extract_rust_workspace_facts(&repo)?;
            let report =
                reconcile_policy_against_rust_facts(&repo, &pol, pol_src.as_deref(), &facts)?;
            let rendered = serde_json::to_string_pretty(&report)?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, &rendered)?;
            }
            println!("{rendered}");
            if !report.ratifiable {
                return Err(OrcaError::Verification(format!(
                    "policy reconciliation failed: {} Q4 HardConflict(s) must be resolved before ratification",
                    report.hard_conflict_count
                )));
            }
            Ok(())
        }
        PolicyCommands::Lock { repo, lock_out } => {
            let (pol, pol_src) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let policy_path = pol_src.ok_or_else(|| {
                OrcaError::NotFound(format!(
                    "no policy manifest found at {} (pass --policy or create .orca/policy.toml first)",
                    repo.join(DEFAULT_REPO_POLICY_TOML).display()
                ))
            })?;
            let facts = extract_rust_workspace_facts(&repo)?;
            let report =
                reconcile_policy_against_rust_facts(&repo, &pol, Some(&policy_path), &facts)?;
            let lockfile = build_policy_lockfile(&repo, &pol, &policy_path, &facts, &report)?;
            let target_lock = lock_out.unwrap_or_else(|| repo.join(DEFAULT_REPO_POLICY_LOCK));
            if let Some(parent) = target_lock.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let rendered = serde_json::to_string_pretty(&lockfile)?;
            fs::write(&target_lock, &rendered)?;
            println!("{rendered}");
            Ok(())
        }
        PolicyCommands::Check { repo, lock } => {
            let (_pol, pol_src) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            let policy_path = pol_src.unwrap_or_else(|| repo.join(DEFAULT_REPO_POLICY_TOML));
            let lock_path = lock.unwrap_or_else(|| repo.join(DEFAULT_REPO_POLICY_LOCK));
            let report = check_policy_drift(&repo, &policy_path, &lock_path)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.fresh {
                return Err(OrcaError::Verification(format!(
                    "policy drift detected: {} finding(s) in {}",
                    report.findings.len(),
                    lock_path.display()
                )));
            }
            Ok(())
        }
    }
}

pub fn handle_schema(kind: &str, example: bool) -> OrcaResult<()> {
    let out = emit_schema(kind, example)?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn handle_slot(
    action: SlotCommands,
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    explicit_policy: Option<&Path>,
) -> OrcaResult<()> {
    let out = match action {
        SlotCommands::Provision {
            state_dir,
            slot_id,
            repo,
        } => {
            let res = slot_provision(&state_dir, &slot_id, &repo)?;
            if let Some(ledger) = ledger_opt.as_deref()
                && let Ok(engine) = KernelEngine::open(ledger)
            {
                let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)
                    .unwrap_or_else(|_| (WorkspacePolicy::neutral_default(), None));
                let rid = run_id_opt.as_deref().unwrap_or(DEFAULT_RUN_ID);
                let _ = engine.register_slot_lease(&slot_id, rid, 0, pol.gc.slot_lease_ttl_mins);
            }
            res
        }
        SlotCommands::Exec {
            state_dir,
            slot_id,
            write_footprint,
            denied_read,
            strict_kernel,
            allow_network,
            timeout_secs,
            command,
        } => slot_exec(
            &state_dir,
            &slot_id,
            &write_footprint,
            &denied_read,
            strict_kernel,
            allow_network,
            timeout_secs,
            &command,
        )?,
        SlotCommands::Commit {
            state_dir,
            repo,
            manifest,
        } => {
            let res = slot_commit(&state_dir, &repo, &manifest)?;
            if let Some(ledger) = ledger_opt.as_deref()
                && let Ok(engine) = KernelEngine::open(ledger)
                && let Ok(raw) = fs::read_to_string(&manifest)
                && let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&raw)
            {
                for item in arr {
                    if let Some(sid) = item["slot_id"].as_str() {
                        let _ = engine.mark_slot_lease_status(sid, SlotLeaseStatus::Committed);
                    }
                }
            }
            res
        }
        SlotCommands::List { state_dir } => slot_list(&state_dir)?,
        SlotCommands::Cleanup {
            state_dir,
            slot_id,
            purge_target,
        } => {
            let res = slot_cleanup(&state_dir, &slot_id, purge_target)?;
            if let Some(ledger) = ledger_opt.as_deref()
                && let Ok(engine) = KernelEngine::open(ledger)
            {
                let _ = engine.mark_slot_lease_status(&slot_id, SlotLeaseStatus::Reclaimed);
            }
            res
        }
    };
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
    let out = match action {
        ScheduleCommands::Status { repo, domain } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            schedule_status_cli(&ledger, &domain, &pol.budgets)?
        }
        ScheduleCommands::Feedback {
            repo,
            domain,
            outcome,
            observed_ms,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            schedule_feedback_cli(&ledger, &run_id, &domain, &outcome, observed_ms, &pol.budgets)?
        }
        ScheduleCommands::Plan {
            repo,
            contract,
            domain,
            out,
        } => {
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            schedule_plan_cli(&ledger, &contract, &domain, &pol.budgets, out.as_deref())?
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
    let out = match action {
        BarrierCommands::Create {
            repo,
            barrier_id,
            wave,
            tasks,
            domain,
            barrier_policy,
        } => {
            let run_id = run_id_opt.unwrap_or_else(|| DEFAULT_RUN_ID.to_string());
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, explicit_policy)?;
            barrier_create_cli(
                &ledger,
                &run_id,
                &barrier_id,
                wave,
                &tasks,
                &domain,
                &barrier_policy,
                &pol.budgets,
            )?
        }
        BarrierCommands::Settle {
            task_id,
            idempotency_key,
            passed,
            receipt_hash,
            error,
        } => barrier_settle_cli(
            &ledger,
            &task_id,
            &idempotency_key,
            passed,
            receipt_hash.as_deref(),
            error.as_deref(),
        )?,
        BarrierCommands::Status { barrier_id } => {
            barrier_status_cli(&ledger, barrier_id.as_deref(), run_id_opt.as_deref())?
        }
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_calibrate(
    ledger_opt: Option<PathBuf>,
    run_id_opt: Option<String>,
    trace_opt: Option<&Path>,
    explicit_policy: Option<&Path>,
    repo: &Path,
    domain: &str,
    apply: bool,
    format: &str,
    out: Option<&Path>,
) -> OrcaResult<()> {
    let ledger = require_ledger(ledger_opt)?;
    let run_id = require_run_id(run_id_opt)?;
    let (pol, _) = WorkspacePolicy::load_for_repo(repo, explicit_policy)?;
    let rendered = calibrate_cli(
        &ledger,
        &run_id,
        trace_opt,
        domain,
        &pol.budgets,
        apply,
        format,
        out,
    )?;
    println!("{rendered}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_record_event(
    telemetry: &CliTelemetry,
    kind: &str,
    task_id: Option<&str>,
    wave: u32,
    role: &str,
    tool: Option<&str>,
    receipt_id: Option<&str>,
    message: Option<&str>,
    payload_json: Option<&str>,
) -> OrcaResult<()> {
    let summary = record_event_cli(
        telemetry,
        kind,
        task_id,
        wave,
        role,
        tool,
        receipt_id,
        message,
        payload_json,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_serve_mcp(
    socket: &Path,
    repo: &Path,
    db: Option<&Path>,
    role: &str,
    stage: &str,
    write_footprint: &[String],
    denied_read: &[String],
    strict_kernel: bool,
    max_seconds: Option<u64>,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    run_serve_mcp(
        socket,
        repo,
        db,
        role,
        stage,
        write_footprint,
        denied_read,
        strict_kernel,
        max_seconds,
        explicit_policy,
        telemetry,
    )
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
