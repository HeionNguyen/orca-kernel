use std::collections::BTreeSet;
use std::path::PathBuf;

use clap::{CommandFactory, Parser, Subcommand};
use orca_kernel::adapter::DEFAULT_ORCA_CLI_TIMEOUT_SECS;
use orca_types::{DEFAULT_FACTS_DB_PATH, DEFAULT_SCHEDULER_DOMAIN, DEFAULT_STATE_DIR};

use crate::cli::adapter::AdapterCommands;
use crate::cli::deliver::DeliverCommands;
use crate::cli::goal::GoalCommands;
use crate::cli::policy::PolicyCommands;
use crate::cli::run::RunCommands;
use crate::cli::runtime::{BarrierCommands, ScheduleCommands};
use crate::cli::skills::SkillsCommands;
use crate::cli::slot::SlotCommands;
use crate::cli::stage::StageCommands;
use crate::cli::wave::WaveCommands;

/// `orca-kernel`: Single static durable orchestration, S-Glean, PC-AGC, S-VAA & OCap-ACI binary.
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
    /// Declarative Policy-as-Data TOML manifest (`.orca/policy.toml`). When omitted,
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
        #[arg(long, default_value = DEFAULT_STATE_DIR)]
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
    /// Inspect a Cargo workspace dependency DAG and topological parallel waves.
    Dag {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Index a Rust Cargo workspace into an S-Glean `base.facts.db` using `ra_ap_syntax`.
    Index {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = DEFAULT_FACTS_DB_PATH)]
        db: PathBuf,
    },
    /// Run a sub-ms Pull Lens query (`symbol`, `callers`, `skeleton`, `thin_slice`, `body`, `range`).
    Lens {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = DEFAULT_FACTS_DB_PATH)]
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
        /// DTO schema kind: `contract`, `verdicts`, `findings`, `receipts`, `assurance-receipt`, `role`, `policy`, `spec-ir`, `delivery-evidence`, `facts`, `reconcile`, or `goal`.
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
        #[arg(long, default_value = DEFAULT_FACTS_DB_PATH)]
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
        #[arg(long, default_value = ".")]
        repo: PathBuf,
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
    /// Unbypassable TCB Airlock: verify an external worktree diff, run sandboxed oracles, and mint TCB receipts.
    VerifyWorktree {
        /// Main repository root holding `.orca/policy.toml` and `.orca/state/`.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Target StablyAI Orca Git worktree directory to verify.
        #[arg(long)]
        worktree: PathBuf,
        /// Stage identifier inside `ContractIR`.
        #[arg(long)]
        stage: String,
        /// `ContractIR` JSON file.
        #[arg(long)]
        contract: PathBuf,
        /// Base Git commit SHA the worktree branched from.
        #[arg(long)]
        base_sha: String,
        /// Enable Tier B+ diff-scoped mutation testing inside the isolated TCB CoW slot.
        #[arg(long, default_value_t = false)]
        run_mutation: bool,
        /// Maximum mutants evaluated per touched Rust file when `--run-mutation` is set.
        #[arg(long, default_value_t = 5)]
        max_mutants: usize,
        /// Enforce strict OS kernel confinement (`Seatbelt`/`bwrap`).
        #[arg(long, default_value_t = false)]
        strict_kernel: bool,
        /// Optional ledger `task_id` to atomically settle its `EXACTLY-ONCE` wave barrier.
        #[arg(long)]
        task_id: Option<String>,
        /// Optional output path for the TCB-minted `AssuranceReceipt` JSON.
        #[arg(long)]
        receipt_out: Option<PathBuf>,
        /// Optional output path for the TCB-minted `InTotoLink` JSON.
        #[arg(long)]
        link_out: Option<PathBuf>,
        /// Optional output path to write a narrowed `QuotientFix` contract if rejected.
        #[arg(long)]
        quotient_out: Option<PathBuf>,
        /// Round number for emitted `QuotientFix` contracts (default 2).
        #[arg(long, default_value_t = 2)]
        quotient_round: u32,
    },
    /// Atomic 3-phase wave integration of TCB-verified disjoint external worktrees (`integrate`).
    Wave {
        #[command(subcommand)]
        action: WaveCommands,
    },
    /// Manage isolated Copy-on-Write (`T-CoW` APFS clonefile / Linux reflink) slots & OS sandbox execution.
    Slot {
        #[command(subcommand)]
        action: SlotCommands,
    },
    /// Manage HMAC-signed per-worktree Ephemeral Worker stage leases (`bind`, `unbind`).
    Stage {
        #[command(subcommand)]
        action: StageCommands,
    },
    /// Serve the single Host OCap MCP gateway over `stdio` with 3-context `cwd` auto-discovery.
    ServeMcp {
        /// Enable 3-context `cwd` auto-discovery (default `true`; kept as an explicit flag for Orca config clarity).
        #[arg(long, default_value_t = true, action = clap::ArgAction::SetTrue)]
        auto_discover: bool,
        /// Optional working directory override (defaults to current process `cwd` inherited from `orca mcp exec`).
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Governance packs directory for Control Bot auto-discovery (defaults to `~/.orca/kernel/packs`).
        #[arg(long)]
        packs_dir: Option<PathBuf>,
        /// Enforce strict OS kernel confinement (`Seatbelt`/`bwrap`) for MCP `verify` calls.
        #[arg(long, default_value_t = false)]
        strict_kernel: bool,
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
        #[arg(long, default_value = DEFAULT_FACTS_DB_PATH)]
        db: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        /// Compile a single stage pod dispatch spec.
        #[arg(long)]
        stage: Option<String>,
        /// Compile an entire topological wave's Plane-3 pod dispatch bundle.
        #[arg(long)]
        wave: Option<u32>,
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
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
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
        domain: String,
        /// Optional output directory writing shards + `audit-plan.json` (or `rfc-seam-report.{json,md}`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Active SRE closed-loop calibration from `kernel.sqlite` + `otel.jsonl` (optionally `--apply` to AIMD/RTO).
    Calibrate {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = DEFAULT_SCHEDULER_DOMAIN)]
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
    /// Serve version-locked embedded skill guides (`list`, `get`, `install-worker-stub`).
    Skills {
        #[command(subcommand)]
        action: SkillsCommands,
    },
    /// Surgically sync `SOUL.md` (Mode S1) and `skills/orca-kernel-<role>/` into UI-created StablyAI Orca bots.
    SyncBots {
        /// Source governance packs directory (defaults to `~/.orca/kernel/packs`).
        #[arg(long)]
        packs_dir: Option<PathBuf>,
        /// Target native StablyAI Orca bots directory (defaults to `~/.orca/bots`).
        #[arg(long)]
        orca_bots_dir: Option<PathBuf>,
        /// Explicit `<role>=<bot-name-or-id-or-folder>` mapping overrides (repeatable).
        #[arg(long = "map")]
        mappings: Vec<String>,
        /// Optional override for the Universal Worker Skill stub directory (defaults to `~/.agents/skills/orca-kernel-worker`).
        #[arg(long)]
        worker_skill_dir: Option<PathBuf>,
        /// Skip writing `~/.agents/skills/orca-kernel-worker/SKILL.md`.
        #[arg(long, default_value_t = false)]
        skip_worker_skill: bool,
        /// Validate bot discovery & print the exact sync plan without writing any files.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Isolated external execution runtime adapters (e.g. `orca-kernel adapter orca ...`).
    Adapter {
        #[command(subcommand)]
        action: AdapterCommands,
    },
    /// Run 6-point runtime integration diagnostics (`~/.orca/kernel`, worker skill, Orca CLI, Host MCP, 6 Control Bots, repo hygiene).
    Doctor {
        /// Optional override for `~/.orca/kernel` home directory.
        #[arg(long)]
        kernel_home: Option<PathBuf>,
        /// Optional override for `~/.orca/bots` directory.
        #[arg(long)]
        orca_bots_dir: Option<PathBuf>,
        /// Optional override for `~/.agents/skills/orca-kernel-worker` directory.
        #[arg(long)]
        worker_skill_dir: Option<PathBuf>,
        /// Optional repository root to validate `.orca/policy.toml`, `.orca/policy.lock`, and `.gitignore`.
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Optional explicit path to the `orca` CLI binary.
        #[arg(long)]
        orca_bin: Option<PathBuf>,
        /// Optional override for StablyAI Orca Electron `userData` directory (read-only host MCP inspection).
        #[arg(long)]
        orca_user_data_dir: Option<PathBuf>,
        /// Hard timeout in seconds for each `orca` CLI probe.
        #[arg(long, default_value_t = DEFAULT_ORCA_CLI_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Output format: `json` (default) or `text`.
        #[arg(long, default_value = "json")]
        format: String,
        /// Treat warnings as failures (non-zero exit code).
        #[arg(long, default_value_t = false)]
        strict: bool,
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
