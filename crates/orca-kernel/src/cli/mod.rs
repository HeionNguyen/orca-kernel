pub mod autonomy;
pub mod contract;
pub mod intel;
pub mod runtime;
pub mod verify;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use orca_types::{OrcaError, OrcaResult, now_epoch_ms};

use crate::cli_ops::CliTelemetry;

pub use autonomy::{DeliverCommands, GoalCommands, RunCommands};
pub use runtime::{BarrierCommands, PolicyCommands, ScheduleCommands, SlotCommands};

pub const DEFAULT_LEDGER_PATH: &str = ".orca-nextgen-state/kernel.sqlite";

/// Orca NextGen (`orca-kernel`): Single static durable orchestration, S-Glean, PC-AGC, S-VAA & OCap-ACI binary.
#[derive(Debug, Parser)]
#[command(name = "orca-kernel", version, about)]
pub struct Cli {
    /// Durable SQLite WAL ledger path (`kernel.sqlite`). When supplied on any subcommand, records
    /// a SHA-256 hash-chained audit event automatically.
    #[arg(long, global = true, env = "ORCA_KERNEL_LEDGER")]
    pub ledger: Option<PathBuf>,
    /// Run identifier used by stateful ledger recording, `audit-reduce`, `mint-receipt`, and `scorecard`.
    #[arg(long, global = true, env = "ORCA_KERNEL_RUN_ID")]
    pub run_id: Option<String>,
    /// OpenTelemetry GenAI JSONL trace path (`otel.jsonl`). When supplied on any subcommand, appends
    /// structured tool/capsule/tier-c spans automatically for `scorecard`.
    #[arg(long, global = true, env = "ORCA_KERNEL_TRACE")]
    pub trace: Option<PathBuf>,
    /// Declarative Policy-as-Data manifest (`.orca/policy.toml` or `.json`). When omitted,
    /// repo-scoped commands auto-discover `<repo>/.orca/policy.toml` or fall back to neutral defaults.
    #[arg(long, global = true, env = "ORCA_KERNEL_POLICY")]
    pub policy: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a durable SQLite WAL kernel ledger at `--ledger` (and register `--run-id` if set).
    Init,
    /// Zero-boilerplate deterministic Mealy Run Controller (`start`, `next`, `advance`, `status`).
    Run {
        #[command(subcommand)]
        action: RunCommands,
    },
    /// Bounded Closed-Loop Goal Supervisor (`start`, `tick`, `status`, `pause`, `resume`, `abort`).
    Goal {
        #[command(subcommand)]
        action: GoalCommands,
    },
    /// Local-first Git & capability-gated GitHub Delivery Saga (`prepare`, `publish`, `approve-gate`, `status`).
    Deliver {
        #[command(subcommand)]
        action: DeliverCommands,
    },
    /// 3-Tier Lease-Based Garbage Collector (`safe` | `retention` | `destructive` with Human Gate).
    Gc {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = ".orca-nextgen-state")]
        state_dir: PathBuf,
        /// GC tier: `safe` (default), `retention`, or `destructive` (requires approved Human Gate).
        #[arg(long, default_value = "safe")]
        tier: String,
        /// Approved Human Gate ID (required only for `--tier destructive`).
        #[arg(long)]
        gate_id: Option<String>,
    },
    /// Manage declarative Policy-as-Data manifests (`init`, `schema`, `extract-facts`, `reconcile`, `lock`, `check`).
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Generate a starter Policy-as-Data manifest (`.orca/policy.toml`) for a repository (alias of `policy init`).
    InitPolicy {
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
    /// Run Compiler-Grade `ra_ap_syntax` CST Static Radar + Cargo DAG Boundary Verification.
    Radar {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Workspace-relative `.rs` paths (accepts comma-separated, space-separated, or repeated `--paths`; optional when only checking Cargo DAG boundaries).
        #[arg(long, value_delimiter = ',', num_args = 0..)]
        paths: Vec<String>,
        /// Also verify `policy.radar.cargo_boundaries` directly against `Cargo.toml` workspace metadata.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        check_cargo_dag: bool,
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

pub fn live_subcommand_names() -> BTreeSet<String> {
    Cli::command()
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect()
}

pub fn require_ledger(ledger: Option<PathBuf>) -> OrcaResult<PathBuf> {
    ledger.ok_or_else(|| {
        OrcaError::Validation(
            "missing required `--ledger <kernel.sqlite>` flag (or ORCA_KERNEL_LEDGER env)"
                .to_string(),
        )
    })
}

pub fn require_run_id(run_id: Option<String>) -> OrcaResult<String> {
    run_id.ok_or_else(|| {
        OrcaError::Validation(
            "missing required `--run-id <id>` flag (or ORCA_KERNEL_RUN_ID env)".to_string(),
        )
    })
}

fn command_tag(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Init => "init",
        Commands::Run { .. } => "run",
        Commands::Goal { .. } => "goal",
        Commands::Deliver { .. } => "deliver",
        Commands::Gc { .. } => "gc",
        Commands::Policy { .. } => "policy",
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
            | Commands::Run { .. }
            | Commands::Goal { .. }
            | Commands::Deliver { .. }
            | Commands::Gc { .. }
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

fn execute_command(cli: Cli, telemetry: &CliTelemetry) -> OrcaResult<()> {
    match cli.command {
        Commands::Init => runtime::handle_init(cli.ledger, cli.run_id),
        Commands::Run { action } => {
            autonomy::handle_run(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::Goal { action } => {
            autonomy::handle_goal(action, cli.ledger, cli.policy.as_deref())
        }
        Commands::Deliver { action } => {
            autonomy::handle_deliver(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::Gc {
            repo,
            state_dir,
            tier,
            gate_id,
        } => autonomy::handle_gc(
            &repo,
            &state_dir,
            &tier,
            gate_id.as_deref(),
            cli.ledger,
            cli.trace.as_deref(),
            cli.policy.as_deref(),
        ),
        Commands::Policy { action } => runtime::handle_policy(action, cli.policy.as_deref()),
        Commands::InitPolicy {
            repo,
            preset,
            project_name,
            out,
        } => runtime::handle_init_policy(&repo, &preset, project_name.as_deref(), out.as_deref()),
        Commands::Dag { repo } => intel::handle_dag(&repo),
        Commands::Index { repo, db } => intel::handle_index(&repo, &db),
        Commands::Lens {
            repo,
            db,
            mode,
            query,
            inline,
            depth,
            max_lines,
        } => intel::handle_lens(&repo, &db, &mode, &query, inline, depth, max_lines),
        Commands::CompileContract {
            repo,
            slice_id,
            base_sha,
            targets,
            goal,
            out,
        } => contract::handle_compile_contract(
            &repo,
            &slice_id,
            &base_sha,
            &targets,
            &goal,
            out.as_deref(),
        ),
        Commands::Schema { kind, example } => runtime::handle_schema(&kind, example),
        Commands::ValidateContract { contract, repo } => {
            contract::handle_validate_contract(&contract, repo.as_deref())
        }
        Commands::ProjectCapsule {
            repo,
            db,
            contract,
            stage,
            max_lines,
            out,
        } => contract::handle_project_capsule(
            &repo,
            &db,
            &contract,
            &stage,
            max_lines,
            out.as_deref(),
            cli.policy.as_deref(),
            telemetry,
        ),
        Commands::QuotientFix {
            contract,
            findings,
            round,
            out,
        } => contract::handle_quotient_fix(&contract, &findings, round, out.as_deref()),
        Commands::Radar {
            repo,
            paths,
            check_cargo_dag,
        } => verify::handle_radar(&repo, &paths, check_cargo_dag, cli.policy.as_deref()),
        Commands::TierC {
            repo,
            crate_name,
            crate_root_rel,
            tool,
            harness,
            p0_kernel,
        } => verify::handle_tier_c(
            &repo,
            &crate_name,
            crate_root_rel,
            &tool,
            harness,
            p0_kernel,
            telemetry,
        ),
        Commands::AuditShard {
            repo,
            base,
            head,
            max_lines,
            out_dir,
        } => verify::handle_audit_shard(
            &repo,
            &base,
            &head,
            max_lines,
            out_dir.as_deref(),
            cli.policy.as_deref(),
        ),
        Commands::AuditReduce {
            round,
            verdicts,
            receipts,
            base_sha,
            final_sha,
            out,
            findings_out,
        } => verify::handle_audit_reduce(
            cli.run_id,
            round,
            &verdicts,
            receipts.as_deref(),
            base_sha,
            final_sha,
            out.as_deref(),
            findings_out.as_deref(),
        ),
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
        } => verify::handle_mint_receipt(
            cli.run_id,
            &contract,
            &stage,
            &step,
            task_id,
            &materials_sha,
            &products_sha,
            oracle_passed,
            radar_blocking,
            downgrade_label,
            &out,
            telemetry,
        ),
        Commands::RecordEvent {
            kind,
            task_id,
            wave,
            role,
            tool,
            receipt_id,
            message,
            payload_json,
        } => runtime::handle_record_event(
            telemetry,
            &kind,
            task_id.as_deref(),
            wave,
            &role,
            tool.as_deref(),
            receipt_id.as_deref(),
            message.as_deref(),
            payload_json.as_deref(),
        ),
        Commands::VerifyChain {
            receipts,
            base_sha,
            final_sha,
        } => verify::handle_verify_chain(&receipts, &base_sha, &final_sha),
        Commands::VerifyReceipt {
            receipt,
            contract,
            workspace,
        } => verify::handle_verify_receipt(&receipt, &contract, &workspace),
        Commands::Slot { action } => {
            runtime::handle_slot(action, cli.ledger, cli.run_id, cli.policy.as_deref())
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
        } => runtime::handle_serve_mcp(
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
        ),
        Commands::Schedule { action } => {
            runtime::handle_schedule(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::Barrier { action } => {
            runtime::handle_barrier(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::DispatchSpec {
            repo,
            db,
            contract,
            stage,
            wave,
            domain,
            out_dir,
        } => contract::handle_dispatch_spec(
            cli.ledger,
            cli.run_id,
            cli.policy.as_deref(),
            &repo,
            &db,
            &contract,
            stage.as_deref(),
            wave,
            &domain,
            out_dir.as_deref(),
        ),
        Commands::AuditPlan {
            repo,
            db,
            rfc_contract,
            base,
            head,
            domain,
            out_dir,
        } => verify::handle_audit_plan(
            cli.ledger,
            cli.policy.as_deref(),
            &repo,
            db.as_deref(),
            rfc_contract.as_deref(),
            base.as_deref(),
            &head,
            &domain,
            out_dir.as_deref(),
        ),
        Commands::Calibrate {
            repo,
            domain,
            apply,
            format,
            out,
        } => runtime::handle_calibrate(
            cli.ledger,
            cli.run_id,
            cli.trace.as_deref(),
            cli.policy.as_deref(),
            &repo,
            &domain,
            apply,
            &format,
            out.as_deref(),
        ),
        Commands::ValidatePacks { dir } => {
            let live_cmds = live_subcommand_names();
            runtime::handle_validate_packs(&dir, &live_cmds, cli.policy.as_deref())
        }
        Commands::VerifyLedger => runtime::handle_verify_ledger(cli.ledger),
        Commands::Recover => runtime::handle_recover(cli.ledger),
        Commands::Scorecard { format } => {
            runtime::handle_scorecard(cli.ledger, cli.run_id, cli.trace.as_deref(), &format)
        }
    }
}

pub fn run(cli: Cli) -> OrcaResult<()> {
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

/// Thin entrypoint invoked by `src/main.rs`.
pub fn entrypoint() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
