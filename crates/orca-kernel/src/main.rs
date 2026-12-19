mod cli_ops;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use cli_ops::{
    CliTelemetry, audit_plan_cli, barrier_create_cli, barrier_settle_cli, barrier_status_cli,
    calibrate_cli, dispatch_spec_cli, emit_schema, init_policy_cli, mint_receipt_cli,
    parse_range_query, record_event_cli, run_serve_mcp, schedule_feedback_cli, schedule_plan_cli,
    schedule_status_cli, slot_cleanup, slot_commit, slot_exec, slot_list, slot_provision,
    write_audit_shard_dir,
};
use orca_contract::{
    compile_contract_from_dag, compile_quotient_fix_contract, project_push_capsule_with_policy,
    validate_contract_ir,
};
use orca_engine::KernelEngine;
use orca_intel::{
    StackedFactStore, WorkspaceDag, compute_thin_slice, read_inline_snippet, read_line_range,
};
use orca_kernel::botpacks::validate_bot_packs_with_policy;
use orca_kernel::otel::compute_scorecard;
use orca_substrate::{SandboxMode, SlotManager, TreeSnapshot};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, AuditFinding, ContractIR, InTotoLink, OrcaError,
    OrcaResult, ShardVerdict, ShipVerdict, WorkspacePolicy, now_epoch_ms,
};
use orca_verify::{
    FormalTargetSpec, FormalToolKind, FormalVerificationStatus, parse_git_diff_u3_with_policy,
    partition_directed_audit_shards_with_policy, reduce_audit_verdicts, run_selective_tier_c,
    scan_workspace_paths_with_policy, verify_assurance_receipt, verify_in_toto_chain,
};

const DEFAULT_LEDGER_PATH: &str = ".orca-nextgen-state/kernel.sqlite";

/// Orca NextGen (`orca-kernel`): Single static durable orchestration, S-Glean, PC-AGC, S-VAA & OCap-ACI binary.
#[derive(Debug, Parser)]
#[command(name = "orca-kernel", version, about)]
struct Cli {
    /// Durable SQLite WAL ledger path (`kernel.sqlite`). When supplied on any subcommand, records
    /// a SHA-256 hash-chained audit event automatically.
    #[arg(long, global = true, env = "ORCA_KERNEL_LEDGER")]
    ledger: Option<PathBuf>,
    /// Run identifier used by stateful ledger recording, `audit-reduce`, `mint-receipt`, and `scorecard`.
    #[arg(long, global = true, env = "ORCA_KERNEL_RUN_ID")]
    run_id: Option<String>,
    /// OpenTelemetry GenAI JSONL trace path (`otel.jsonl`). When supplied on any subcommand, appends
    /// structured tool/capsule/tier-c spans automatically for `scorecard`.
    #[arg(long, global = true, env = "ORCA_KERNEL_TRACE")]
    trace: Option<PathBuf>,
    /// Declarative Policy-as-Data manifest (`.orca/policy.toml` or `.json`). When omitted,
    /// repo-scoped commands auto-discover `<repo>/.orca/policy.toml` or fall back to neutral defaults.
    #[arg(long, global = true, env = "ORCA_KERNEL_POLICY")]
    policy: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a durable SQLite WAL kernel ledger at `--ledger` (and register `--run-id` if set).
    Init,
    /// Generate a declarative Policy-as-Data manifest (`.orca/policy.toml`) for a repository.
    InitPolicy {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Preset template: `neutral` (repo-agnostic default) or `rust-desktop-audio`.
        #[arg(long, default_value = "neutral")]
        preset: String,
        #[arg(long)]
        project_name: Option<String>,
        /// Optional output path (defaults to `<repo>/.orca/policy.toml`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Inspect a Cargo workspace dependency DAG and topological parallel waves.
    Dag {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Index a Rust Cargo workspace into an S-Glean `base.facts.db` using `ra_ap_syntax`.
    Index {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = ".orca-nextgen-state/base.facts.db")]
        db: PathBuf,
    },
    /// Run a sub-ms Pull Lens query (`symbol`, `callers`, `skeleton`, `thin_slice`, `body`, `range`).
    Lens {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = ".orca-nextgen-state/base.facts.db")]
        db: PathBuf,
        #[arg(long, default_value = "symbol")]
        mode: String,
        #[arg(long)]
        query: String,
        #[arg(long, default_value_t = 3)]
        inline: u32,
        #[arg(long, default_value_t = 1)]
        depth: u32,
        #[arg(long, default_value_t = 250)]
        max_lines: usize,
    },
    /// Automatically compile a valid, DAG-ordered, pairwise-disjoint `ContractIR` JSON from Cargo metadata.
    CompileContract {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        slice_id: String,
        #[arg(long)]
        base_sha: String,
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        targets: Vec<String>,
        #[arg(long)]
        goal: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print Draft 2020-12 JSON Schema (and optional example) for canonical `orca-kernel` DTOs.
    Schema {
        /// DTO schema kind: `contract`, `verdicts`, `findings`, `receipts`, `assurance-receipt`, `role`, or `policy`.
        kind: String,
        /// Include a copy-ready minimal JSON example alongside the schema.
        #[arg(long, default_value_t = false)]
        example: bool,
    },
    /// Validate a ContractIR JSON file against Separation-Logic Frame Disjointness and optional Cargo DAG.
    ValidateContract {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    /// Project a strictly budgeted Two-Tier Push Capsule (defaults to policy `budgets.capsule_soft_lines`).
    ProjectCapsule {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = ".orca-nextgen-state/base.facts.db")]
        db: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        stage: String,
        /// Optional line budget override (defaults to active policy `budgets.capsule_soft_lines`).
        #[arg(long)]
        max_lines: Option<usize>,
        /// Optional Markdown output path; writes the clean Push Capsule directly and prints a compact summary.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Compile a Round-N Quotient Fix Contract (`C_slice ⊘ C_passed`) from AuditFinding JSON.
    QuotientFix {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        findings: PathBuf,
        #[arg(long, default_value_t = 2)]
        round: u32,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run 0-Token Static Radar parameterized by the active `WorkspacePolicy` over paths.
    Radar {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Workspace-relative paths (accepts comma-separated, space-separated, or repeated `--paths`).
        #[arg(long, required = true, value_delimiter = ',', num_args = 1..)]
        paths: Vec<String>,
    },
    /// Run Selective Tier C formal verification (`miri`, `loom`, `kani`, `verus`) for a crate.
    TierC {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        crate_name: String,
        #[arg(long, default_value = ".")]
        crate_root_rel: String,
        #[arg(long, default_value = "kani")]
        tool: String,
        #[arg(long, default_value = "verify_invariants")]
        harness: String,
        #[arg(long, default_value_t = false)]
        p0_kernel: bool,
    },
    /// Partition a real git diff range into Directed Obligation Audit Shards + 1 Global Seam Shard using `WorkspacePolicy`.
    AuditShard {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        /// Optional diff line cap override (defaults to active policy `budgets.audit_shard_diff_lines`).
        #[arg(long)]
        max_lines: Option<usize>,
        /// Optional output directory; writes `<shard_id>.md`, `shards.json`, and `summary.json` directly.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Deterministically reduce ShardVerdicts + optional in-toto chain into a Gate Ship verdict (`review-rN`).
    AuditReduce {
        #[arg(long, default_value_t = 1)]
        round: u32,
        #[arg(long)]
        verdicts: PathBuf,
        #[arg(long)]
        receipts: Option<PathBuf>,
        #[arg(long)]
        base_sha: Option<String>,
        #[arg(long)]
        final_sha: Option<String>,
        /// Optional path to write the full Gate Ship JSON report.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional path to write deduplicated `AuditFinding[]` JSON ready for `quotient-fix`.
        #[arg(long)]
        findings_out: Option<PathBuf>,
    },
    /// Mint a cryptographically linked `in-toto` Link receipt (`materials -> products`) into a JSON chain.
    MintReceipt {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        stage: String,
        #[arg(long, default_value = "stage")]
        step: String,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        materials_sha: String,
        #[arg(long)]
        products_sha: String,
        #[arg(long, default_value_t = true)]
        oracle_passed: bool,
        #[arg(long, default_value_t = 0)]
        radar_blocking: u32,
        #[arg(long)]
        downgrade_label: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Record an explicit task outcome, raw fallback span, or custom audit event into ledger/trace.
    RecordEvent {
        /// Event kind: `task_passed`, `task_failed`, `raw_fallback`, or `custom`.
        #[arg(long)]
        kind: String,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long, default_value_t = 0)]
        wave: u32,
        #[arg(long, default_value = "worker")]
        role: String,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        receipt_id: Option<String>,
        #[arg(long)]
        message: Option<String>,
        #[arg(long)]
        payload_json: Option<String>,
    },
    /// Verify an end-to-end `in-toto` Link JSON array (`materials -> products`) in < 50 ms.
    VerifyChain {
        #[arg(long)]
        receipts: PathBuf,
        #[arg(long)]
        base_sha: String,
        #[arg(long)]
        final_sha: String,
    },
    /// Verify a Candidate-Bound AssuranceReceipt JSON against its ContractIR and live workspace tree.
    VerifyReceipt {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Manage isolated Copy-on-Write (`T-CoW` APFS clonefile / Linux reflink) slots & OS sandbox execution.
    Slot {
        #[command(subcommand)]
        action: SlotCommands,
    },
    /// Serve an authoritative per-task OCap MCP server (`lens`, `edit_in_frame`, `verify`, `checkpoint`) over UDS.
    ServeMcp {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value = "worker")]
        role: String,
        #[arg(long, default_value = "cli-stage")]
        stage: String,
        #[arg(long, value_delimiter = ',', num_args = 0..)]
        write_footprint: Vec<String>,
        #[arg(long, value_delimiter = ',', num_args = 0..)]
        denied_read: Vec<String>,
        #[arg(long, default_value_t = false)]
        strict_kernel: bool,
        /// Optional auto-shutdown timer in seconds (useful for bounded sessions & automated tests).
        #[arg(long)]
        max_seconds: Option<u64>,
    },
    /// Closed-loop AIMD Concurrency Controller, RFC 6298 Adaptive RTO & Amdahl Cost-Model Wave Scheduler.
    Schedule {
        #[command(subcommand)]
        action: ScheduleCommands,
    },
    /// Manage `EXACTLY-ONCE` SQLite WAL wave countdown barriers with IETF Draft 08 idempotency.
    Barrier {
        #[command(subcommand)]
        action: BarrierCommands,
    },
    /// Compile Plane-3 Ephemeral CoW Pod dispatch specs (`Cap_pod ⊑ Cap_domain` + Push Capsule + Adaptive RTO).
    DispatchSpec {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = ".orca-nextgen-state/base.facts.db")]
        db: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        /// Compile a single stage pod dispatch spec.
        #[arg(long)]
        stage: Option<String>,
        /// Compile an entire topological wave's Plane-3 pod dispatch bundle.
        #[arg(long)]
        wave: Option<u32>,
        #[arg(long, default_value = "llm-default")]
        domain: String,
        /// Optional output directory writing `<stage>.dispatch.md`, `<stage>.dispatch.json`, and wave bundle.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Risk-Weighted Audit Batch Planner (`--base --head`) OR Shift-Left RFC Seam Check (`--rfc-contract`).
    AuditPlan {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        /// Shift-Left RFC mode: audit cross-tier seams, wave ordering, guarantees & held-out frames BEFORE coding.
        #[arg(long)]
        rfc_contract: Option<PathBuf>,
        /// Diff mode base commit SHA (when `--rfc-contract` is omitted).
        #[arg(long)]
        base: Option<String>,
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long, default_value = "llm-default")]
        domain: String,
        /// Optional output directory writing shards + `audit-plan.json` (or `rfc-seam-report.{json,md}`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Active SRE closed-loop calibration from `kernel.sqlite` + `otel.jsonl` (optionally `--apply` to AIMD/RTO).
    Calibrate {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "llm-default")]
        domain: String,
        /// Persist recommended AIMD + RFC 6298 feedback directly into `kernel.sqlite`.
        #[arg(long, default_value_t = false)]
        apply: bool,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Dynamically discover and validate bot packs against live CLI subcommands and formal CS/OCap axioms.
    ValidatePacks {
        #[arg(long, default_value = "bot-packs")]
        dir: PathBuf,
    },
    /// Verify the append-only SHA-256 event hash chain in `kernel.sqlite`.
    VerifyLedger,
    /// Perform deterministic crash recovery on `kernel.sqlite`.
    Recover,
    /// Generate a deterministic 1-page OpenTelemetry GenAI RunScorecard (`json` or `markdown`).
    Scorecard {
        #[arg(long, default_value = "json")]
        format: String,
    },
}

#[derive(Debug, Subcommand)]
enum ScheduleCommands {
    /// Inspect current AIMD concurrency window `W(t)` and RFC 6298 Adaptive RTO state for a domain.
    Status {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "llm-default")]
        domain: String,
    },
    /// Feed measured execution signals (`clean|quota_429|congestion` + `--observed-ms`) into AIMD + RFC 6298.
    Feedback {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "llm-default")]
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
        #[arg(long, default_value = "llm-default")]
        domain: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum BarrierCommands {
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
        #[arg(long, default_value = "llm-default")]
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
enum SlotCommands {
    /// Provision (or cleanly reset) an isolated CoW slot (APFS `clonefile(2)` / Linux `FICLONE` / fallback).
    Provision {
        #[arg(long, default_value = ".orca-nextgen-state")]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Execute a command inside a CoW slot confined by macOS Seatbelt / Linux `bwrap` / Transactional Airlock.
    Exec {
        #[arg(long, default_value = ".orca-nextgen-state")]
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
        #[arg(long, default_value = ".orca-nextgen-state")]
        state_dir: PathBuf,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Path to JSON array `[{"slot_id":"...","stage_id":"...","write_footprint":["..."]}]`.
        #[arg(long)]
        manifest: PathBuf,
    },
    /// List active provisioned CoW slots in `--state-dir`.
    List {
        #[arg(long, default_value = ".orca-nextgen-state")]
        state_dir: PathBuf,
    },
    /// Remove a CoW slot workspace (keeping warm `CARGO_TARGET_DIR` unless `--purge-target` is set).
    Cleanup {
        #[arg(long, default_value = ".orca-nextgen-state")]
        state_dir: PathBuf,
        #[arg(long)]
        slot_id: String,
        #[arg(long, default_value_t = false)]
        purge_target: bool,
    },
}

fn live_subcommand_names() -> BTreeSet<String> {
    Cli::command()
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect()
}

fn command_tag(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Init => "init",
        Commands::InitPolicy { .. } => "init-policy",
        Commands::Dag { .. } => "dag",
        Commands::Index { .. } => "index",
        Commands::Lens { .. } => "lens",
        Commands::CompileContract { .. } => "compile-contract",
        Commands::Schema { .. } => "schema",
        Commands::ValidateContract { .. } => "validate-contract",
        Commands::ProjectCapsule { .. } => "project-capsule",
        Commands::QuotientFix { .. } => "quotient-fix",
        Commands::Radar { .. } => "radar",
        Commands::TierC { .. } => "tier-c",
        Commands::AuditShard { .. } => "audit-shard",
        Commands::AuditReduce { .. } => "audit-reduce",
        Commands::MintReceipt { .. } => "mint-receipt",
        Commands::RecordEvent { .. } => "record-event",
        Commands::VerifyChain { .. } => "verify-chain",
        Commands::VerifyReceipt { .. } => "verify-receipt",
        Commands::Slot { .. } => "slot",
        Commands::ServeMcp { .. } => "serve-mcp",
        Commands::Schedule { .. } => "schedule",
        Commands::Barrier { .. } => "barrier",
        Commands::DispatchSpec { .. } => "dispatch-spec",
        Commands::AuditPlan { .. } => "audit-plan",
        Commands::Calibrate { .. } => "calibrate",
        Commands::ValidatePacks { .. } => "validate-packs",
        Commands::VerifyLedger => "verify-ledger",
        Commands::Recover => "recover",
        Commands::Scorecard { .. } => "scorecard",
    }
}

fn should_auto_record(cmd: &Commands) -> bool {
    !matches!(
        cmd,
        Commands::Init
            | Commands::VerifyLedger
            | Commands::Recover
            | Commands::Scorecard { .. }
            | Commands::RecordEvent { .. }
            | Commands::ServeMcp { .. }
            | Commands::Schedule { .. }
            | Commands::Barrier { .. }
            | Commands::Calibrate { .. }
    )
}

fn parse_formal_tool(s: &str) -> OrcaResult<FormalToolKind> {
    match s {
        "miri" => Ok(FormalToolKind::Miri),
        "loom" => Ok(FormalToolKind::Loom),
        "kani" => Ok(FormalToolKind::Kani),
        "verus" => Ok(FormalToolKind::Verus),
        other => Err(OrcaError::Validation(format!(
            "unsupported tier-c tool '{other}': expected miri|loom|kani|verus"
        ))),
    }
}

fn require_ledger(ledger: Option<PathBuf>) -> OrcaResult<PathBuf> {
    ledger.ok_or_else(|| {
        OrcaError::Validation("missing required `--ledger <kernel.sqlite>` flag (or ORCA_KERNEL_LEDGER env)".to_string())
    })
}

fn require_run_id(run_id: Option<String>) -> OrcaResult<String> {
    run_id.ok_or_else(|| {
        OrcaError::Validation("missing required `--run-id <id>` flag (or ORCA_KERNEL_RUN_ID env)".to_string())
    })
}

fn run(cli: Cli) -> OrcaResult<()> {
    let tag = command_tag(&cli.command);
    let auto_record = should_auto_record(&cli.command);
    let telemetry = CliTelemetry::new(cli.ledger.clone(), cli.run_id.clone(), cli.trace.clone());
    let started_ms = now_epoch_ms();

    let res = execute_command(cli, &telemetry);

    if auto_record && (telemetry.ledger.is_some() || telemetry.trace.is_some()) {
        match &res {
            Ok(()) => telemetry.record_cli_call(tag, started_ms, true, None),
            Err(err) => telemetry.record_cli_call(tag, started_ms, false, Some(&err.to_string())),
        }
    }
    res
}

fn execute_command(cli: Cli, telemetry: &CliTelemetry) -> OrcaResult<()> {
    match cli.command {
        Commands::Init => {
            let ledger = cli
                .ledger
                .unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
            let engine = KernelEngine::open(&ledger)?;
            if let Some(run_id) = &cli.run_id {
                engine.ensure_run(run_id, "initialized")?;
            }
            let valid = engine.verify_event_hash_chain()?;
            let out = serde_json::json!({
                "status": "initialized",
                "ledger": ledger.display().to_string(),
                "run_id": cli.run_id,
                "hash_chain_valid": valid,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::InitPolicy {
            repo,
            preset,
            project_name,
            out,
        } => {
            let summary = init_policy_cli(
                &repo,
                &preset,
                project_name.as_deref(),
                out.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::Dag { repo } => {
            let dag = WorkspaceDag::load_from_cargo_metadata(&repo)?;
            println!("{}", serde_json::to_string_pretty(&dag)?);
        }
        Commands::Index { repo, db } => {
            let store = StackedFactStore::open_base(&repo, &db)?;
            let stats = store.index_workspace()?;
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        Commands::Lens {
            repo,
            db,
            mode,
            query,
            inline,
            depth,
            max_lines,
        } => {
            let output = match mode.as_str() {
                "range" => {
                    let (rel_path, start, end) = parse_range_query(&query)?;
                    let (eff_start, eff_end, total_file_lines, truncated, content) =
                        read_line_range(&repo, &rel_path, start, end, max_lines)?;
                    serde_json::json!({
                        "mode": "range",
                        "rel_path": rel_path,
                        "start_line": eff_start,
                        "end_line": eff_end,
                        "total_file_lines": total_file_lines,
                        "truncated": truncated,
                        "content": content,
                    })
                }
                "body" => {
                    let store = StackedFactStore::open_base(&repo, &db)?;
                    let nodes = store.lookup_symbol(&query, 5)?;
                    if nodes.is_empty() {
                        let suggestions = store.suggest_similar_symbols(&query, 8)?;
                        serde_json::json!({
                            "mode": "body",
                            "query": query,
                            "found": false,
                            "matches": [],
                            "suggestions": suggestions,
                        })
                    } else {
                        let mut matches = Vec::with_capacity(nodes.len());
                        for n in nodes {
                            let (eff_start, eff_end, total_file_lines, truncated, body) =
                                read_line_range(&repo, &n.rel_path, n.start_line, n.end_line, max_lines)?;
                            matches.push(serde_json::json!({
                                "symbol": n,
                                "start_line": eff_start,
                                "end_line": eff_end,
                                "total_file_lines": total_file_lines,
                                "truncated": truncated,
                                "body": body,
                            }));
                        }
                        serde_json::json!({
                            "mode": "body",
                            "query": query,
                            "found": true,
                            "matches": matches,
                        })
                    }
                }
                "symbol" => {
                    let store = StackedFactStore::open_base(&repo, &db)?;
                    let nodes = store.lookup_symbol(&query, 10)?;
                    let enriched: Vec<_> = nodes
                        .into_iter()
                        .map(|n| {
                            let snippet =
                                read_inline_snippet(&repo, &n.rel_path, n.start_line, inline);
                            serde_json::json!({
                                "symbol": n,
                                "inline_snippet": snippet,
                            })
                        })
                        .collect();
                    let suggestions = if enriched.is_empty() {
                        store.suggest_similar_symbols(&query, 8)?
                    } else {
                        Vec::new()
                    };
                    serde_json::json!({
                        "mode": "symbol",
                        "matches": enriched,
                        "suggestions": suggestions,
                    })
                }
                "callers" => {
                    let store = StackedFactStore::open_base(&repo, &db)?;
                    let hits = store.find_callers_inline(&query, inline, 25)?;
                    serde_json::json!({ "mode": "callers", "hits": hits })
                }
                "skeleton" => {
                    let store = StackedFactStore::open_base(&repo, &db)?;
                    let lines = store.hierarchical_skeleton(&query)?;
                    serde_json::json!({ "mode": "skeleton", "path": query, "skeleton": lines })
                }
                "thin_slice" => {
                    let store = StackedFactStore::open_base(&repo, &db)?;
                    match store.lookup_symbol(&query, 1)?.into_iter().next() {
                        Some(target) => {
                            let src = fs::read_to_string(repo.join(&target.rel_path))?;
                            let slice = compute_thin_slice(&src, &target, depth);
                            serde_json::json!({
                                "mode": "thin_slice",
                                "found": true,
                                "slice": slice,
                            })
                        }
                        None => {
                            let suggestions = store.suggest_similar_symbols(&query, 8)?;
                            serde_json::json!({
                                "mode": "thin_slice",
                                "query": query,
                                "found": false,
                                "slice": null,
                                "suggestions": suggestions,
                            })
                        }
                    }
                }
                other => {
                    return Err(OrcaError::Validation(format!(
                        "unsupported lens mode '{other}': expected symbol|callers|skeleton|thin_slice|body|range"
                    )));
                }
            };
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        Commands::CompileContract {
            repo,
            slice_id,
            base_sha,
            targets,
            goal,
            out,
        } => {
            let dag = WorkspaceDag::load_from_cargo_metadata(&repo)?;
            let contract = compile_contract_from_dag(&slice_id, &base_sha, &dag, &targets, &goal)?;
            let report = validate_contract_ir(&contract, Some(&dag))?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, serde_json::to_vec_pretty(&contract)?)?;
                let stage_summaries: Vec<_> = contract
                    .stages
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "stage_id": s.stage_id,
                            "wave_index": s.wave_index,
                            "crate_name": s.crate_name,
                        })
                    })
                    .collect();
                let summary = serde_json::json!({
                    "out_path": out_path.display().to_string(),
                    "contract_id": contract.contract_id,
                    "contract_hash": contract.contract_hash(),
                    "stage_count": contract.stages.len(),
                    "stages": stage_summaries,
                    "validation": report,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&contract)?);
            }
        }
        Commands::Schema { kind, example } => {
            let out = emit_schema(&kind, example)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::ValidateContract { contract, repo } => {
            let raw = fs::read_to_string(&contract)?;
            let parsed: ContractIR = serde_json::from_str(&raw)?;
            let dag = match repo {
                Some(r) => Some(WorkspaceDag::load_from_cargo_metadata(&r)?),
                None => None,
            };
            let report = validate_contract_ir(&parsed, dag.as_ref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::ProjectCapsule {
            repo,
            db,
            contract,
            stage,
            max_lines,
            out,
        } => {
            let (pol, _pol_src) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
            let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let dag = WorkspaceDag::load_from_cargo_metadata(&repo)?;
            let store = StackedFactStore::open_base(&repo, &db)?;
            let capsule = project_push_capsule_with_policy(
                &parsed,
                &stage,
                &store,
                Some(&dag),
                &[],
                &pol.budgets,
                max_lines,
            )?;
            telemetry.record_capsule(&stage, capsule.total_lines, capsule.estimated_tokens as u64);
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, &capsule.markdown)?;
                let summary = serde_json::json!({
                    "out_path": out_path.display().to_string(),
                    "stage_id": capsule.stage_id,
                    "total_lines": capsule.total_lines,
                    "envelope_lines": capsule.envelope_lines,
                    "upstream_interface_lines": capsule.upstream_interface_lines,
                    "target_skeleton_slice_lines": capsule.target_skeleton_slice_lines,
                    "oracle_pull_lines": capsule.oracle_pull_lines,
                    "estimated_tokens": capsule.estimated_tokens,
                    "token_budget": capsule.token_budget,
                    "elided_semantic_units": capsule.elided_semantic_units,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&capsule)?);
            }
        }
        Commands::QuotientFix {
            contract,
            findings,
            round,
            out,
        } => {
            let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let finding_list: Vec<AuditFinding> =
                serde_json::from_str(&fs::read_to_string(&findings)?)?;
            let fix = compile_quotient_fix_contract(&parsed, &finding_list, round)?;
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, serde_json::to_vec_pretty(&fix)?)?;
                let summary = serde_json::json!({
                    "out_path": out_path.display().to_string(),
                    "round": round,
                    "contract_hash": fix.contract_hash(),
                    "fix_stage_count": fix.stages.len(),
                    "dropped_passed_stages": parsed.stages.len().saturating_sub(fix.stages.len()),
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&fix)?);
            }
        }
        Commands::Radar { repo, paths } => {
            let (pol, _pol_src) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
            let hits = scan_workspace_paths_with_policy(&repo, &paths, &pol.radar)?;
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        Commands::TierC {
            repo,
            crate_name,
            crate_root_rel,
            tool,
            harness,
            p0_kernel,
        } => {
            let tool_kind = parse_formal_tool(&tool)?;
            let state_dir = repo.join(".orca-nextgen-state/tier-c");
            let slot_mgr = SlotManager::new(&state_dir)?;
            let slot = slot_mgr.provision_slot("tier-c-eval", &repo)?;
            let spec = FormalTargetSpec {
                crate_name: crate_name.clone(),
                crate_root_rel,
                p0_kernel,
                tool: tool_kind,
                harness_or_test: harness,
                timeout_secs: 180,
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;
            let report = rt.block_on(run_selective_tier_c(
                &slot,
                &spec,
                SandboxMode::TransactionalAirlock,
                true,
            ))?;
            let status_str = match report.status {
                FormalVerificationStatus::Verified => "verified",
                FormalVerificationStatus::Failed => "failed",
                FormalVerificationStatus::DowngradedUnavailable => "downgraded_unavailable",
                FormalVerificationStatus::SkippedNonP0 => "skipped_non_p0",
            };
            telemetry.record_tier_c(
                &crate_name,
                &tool,
                status_str,
                report.status != FormalVerificationStatus::Failed,
            );
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.status == FormalVerificationStatus::Failed {
                return Err(OrcaError::Verification(
                    "Tier C formal verification failed".to_string(),
                ));
            }
        }
        Commands::AuditShard {
            repo,
            base,
            head,
            max_lines,
            out_dir,
        } => {
            let (pol, _pol_src) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
            let files = parse_git_diff_u3_with_policy(&repo, &base, &head, &pol.topology)?;
            let rels: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
            let radar = scan_workspace_paths_with_policy(&repo, &rels, &pol.radar)?;
            let shards = partition_directed_audit_shards_with_policy(
                &files, None, None, &radar, None, &pol, max_lines,
            );
            if let Some(dir) = out_dir {
                let summary = write_audit_shard_dir(&dir, &shards)?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&shards)?);
            }
        }
        Commands::AuditReduce {
            round,
            verdicts,
            receipts,
            base_sha,
            final_sha,
            out,
            findings_out,
        } => {
            let run_id = require_run_id(cli.run_id)?;
            let shard_verdicts: Vec<ShardVerdict> =
                serde_json::from_str(&fs::read_to_string(&verdicts)?)?;
            let (links, eff_base, eff_final) = match receipts {
                Some(p) => {
                    let parsed_links: Vec<InTotoLink> =
                        serde_json::from_str(&fs::read_to_string(&p)?)?;
                    (parsed_links, base_sha, final_sha)
                }
                None => (Vec::new(), None, None),
            };
            let report = reduce_audit_verdicts(
                &run_id,
                round,
                &shard_verdicts,
                &[],
                &links,
                eff_base.as_deref(),
                eff_final.as_deref(),
            );
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, serde_json::to_vec_pretty(&report)?)?;
            }
            if let Some(f_path) = findings_out {
                if let Some(parent) = f_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(
                    &f_path,
                    serde_json::to_vec_pretty(&report.deduplicated_findings)?,
                )?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.verdict != ShipVerdict::Approved {
                return Err(OrcaError::Verification(format!(
                    "audit gate ship rejected: {:?} (P0={}, P1={})",
                    report.verdict, report.p0_count, report.p1_count
                )));
            }
        }
        Commands::MintReceipt {
            contract,
            stage,
            step,
            task_id,
            materials_sha,
            products_sha,
            oracle_passed,
            radar_blocking,
            downgrade_label,
            out,
        } => {
            let run_id = cli.run_id.unwrap_or_else(|| "default-run".to_string());
            let tid = task_id.unwrap_or_else(|| stage.clone());
            let summary = mint_receipt_cli(
                &contract,
                &stage,
                &step,
                &run_id,
                &tid,
                &materials_sha,
                &products_sha,
                oracle_passed,
                radar_blocking,
                downgrade_label,
                &out,
                telemetry,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::RecordEvent {
            kind,
            task_id,
            wave,
            role,
            tool,
            receipt_id,
            message,
            payload_json,
        } => {
            let summary = record_event_cli(
                telemetry,
                &kind,
                task_id.as_deref(),
                wave,
                &role,
                tool.as_deref(),
                receipt_id.as_deref(),
                message.as_deref(),
                payload_json.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::VerifyChain {
            receipts,
            base_sha,
            final_sha,
        } => {
            let links: Vec<InTotoLink> = serde_json::from_str(&fs::read_to_string(&receipts)?)?;
            verify_in_toto_chain(&links, &base_sha, &final_sha)?;
            let out = serde_json::json!({
                "chain_valid": true,
                "links_verified": links.len(),
                "base_sha": base_sha,
                "final_sha": final_sha,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::VerifyReceipt {
            receipt,
            contract,
            workspace,
        } => {
            let receipt_parsed: AssuranceReceipt =
                serde_json::from_str(&fs::read_to_string(&receipt)?)?;
            let contract_parsed: ContractIR =
                serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let stage = contract_parsed
                .stages
                .iter()
                .find(|s| s.stage_id == receipt_parsed.stage_id)
                .ok_or_else(|| {
                    OrcaError::NotFound(format!(
                        "stage '{}' not found in contract",
                        receipt_parsed.stage_id
                    ))
                })?;
            let live_hash = TreeSnapshot::capture(&workspace)?.tree_hash();
            let verdict = verify_assurance_receipt(
                &receipt_parsed,
                stage,
                &contract_parsed.contract_hash(),
                &live_hash,
            );
            let out = serde_json::json!({
                "receipt_id": receipt_parsed.receipt_id,
                "stage_id": receipt_parsed.stage_id,
                "verdict": verdict,
                "live_tree_hash": live_hash,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            if verdict != AdmissionVerdict::Admitted {
                return Err(OrcaError::Verification(format!(
                    "receipt admission rejected: {verdict:?}"
                )));
            }
        }
        Commands::Slot { action } => {
            let out = match action {
                SlotCommands::Provision {
                    state_dir,
                    slot_id,
                    repo,
                } => slot_provision(&state_dir, &slot_id, &repo)?,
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
                } => slot_commit(&state_dir, &repo, &manifest)?,
                SlotCommands::List { state_dir } => slot_list(&state_dir)?,
                SlotCommands::Cleanup {
                    state_dir,
                    slot_id,
                    purge_target,
                } => slot_cleanup(&state_dir, &slot_id, purge_target)?,
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::ServeMcp {
            socket,
            repo,
            db,
            role,
            stage,
            write_footprint,
            denied_read,
            strict_kernel,
            max_seconds,
        } => {
            run_serve_mcp(
                &socket,
                &repo,
                db.as_deref(),
                &role,
                &stage,
                &write_footprint,
                &denied_read,
                strict_kernel,
                max_seconds,
                telemetry,
            )?;
        }
        Commands::Schedule { action } => {
            let ledger = cli
                .ledger
                .unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
            let run_id = cli.run_id.unwrap_or_else(|| "default-run".to_string());
            let out = match action {
                ScheduleCommands::Status { repo, domain } => {
                    let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
                    schedule_status_cli(&ledger, &domain, &pol.budgets)?
                }
                ScheduleCommands::Feedback {
                    repo,
                    domain,
                    outcome,
                    observed_ms,
                } => {
                    let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
                    schedule_feedback_cli(
                        &ledger,
                        &run_id,
                        &domain,
                        &outcome,
                        observed_ms,
                        &pol.budgets,
                    )?
                }
                ScheduleCommands::Plan {
                    repo,
                    contract,
                    domain,
                    out,
                } => {
                    let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
                    schedule_plan_cli(&ledger, &contract, &domain, &pol.budgets, out.as_deref())?
                }
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Barrier { action } => {
            let ledger = cli
                .ledger
                .unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
            let out = match action {
                BarrierCommands::Create {
                    repo,
                    barrier_id,
                    wave,
                    tasks,
                    domain,
                    barrier_policy,
                } => {
                    let run_id = cli.run_id.unwrap_or_else(|| "default-run".to_string());
                    let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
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
                    barrier_status_cli(&ledger, barrier_id.as_deref(), cli.run_id.as_deref())?
                }
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::DispatchSpec {
            repo,
            db,
            contract,
            stage,
            wave,
            domain,
            out_dir,
        } => {
            let ledger = cli
                .ledger
                .unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
            let run_id = cli.run_id.unwrap_or_else(|| "default-run".to_string());
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
            let out = dispatch_spec_cli(
                &ledger,
                &run_id,
                &repo,
                &db,
                &contract,
                stage.as_deref(),
                wave,
                &domain,
                &pol,
                out_dir.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::AuditPlan {
            repo,
            db,
            rfc_contract,
            base,
            head,
            domain,
            out_dir,
        } => {
            let ledger = cli
                .ledger
                .unwrap_or_else(|| PathBuf::from(DEFAULT_LEDGER_PATH));
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
            let out = audit_plan_cli(
                &ledger,
                &repo,
                db.as_deref(),
                rfc_contract.as_deref(),
                base.as_deref(),
                &head,
                &domain,
                &pol,
                out_dir.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Calibrate {
            repo,
            domain,
            apply,
            format,
            out,
        } => {
            let ledger = require_ledger(cli.ledger)?;
            let run_id = require_run_id(cli.run_id)?;
            let (pol, _) = WorkspacePolicy::load_for_repo(&repo, cli.policy.as_deref())?;
            let rendered = calibrate_cli(
                &ledger,
                &run_id,
                cli.trace.as_deref(),
                &domain,
                &pol.budgets,
                apply,
                &format,
                out.as_deref(),
            )?;
            println!("{rendered}");
        }
        Commands::ValidatePacks { dir } => {
            let live_cmds = live_subcommand_names();
            let pol = match cli.policy.as_deref() {
                Some(p) => WorkspacePolicy::load_from_path(p)?,
                None => WorkspacePolicy::neutral_default(),
            };
            let report = validate_bot_packs_with_policy(&dir, &live_cmds, &pol.pack_axioms)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::VerifyLedger => {
            let ledger = require_ledger(cli.ledger)?;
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
        }
        Commands::Recover => {
            let ledger = require_ledger(cli.ledger)?;
            let engine = KernelEngine::open(&ledger)?;
            let report = engine.recover_from_ledger()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Scorecard { format } => {
            let ledger = require_ledger(cli.ledger)?;
            let run_id = require_run_id(cli.run_id)?;
            let engine = KernelEngine::open(&ledger)?;
            let scorecard = compute_scorecard(&run_id, &engine, cli.trace.as_deref())?;
            if format == "markdown" {
                println!("{}", scorecard.markdown_summary);
            } else {
                println!("{}", serde_json::to_string_pretty(&scorecard)?);
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
