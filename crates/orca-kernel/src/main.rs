use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use orca_contract::{
    compile_quotient_fix_contract, project_push_capsule, validate_contract_ir,
};
use orca_engine::KernelEngine;
use orca_intel::{StackedFactStore, WorkspaceDag, compute_thin_slice, read_inline_snippet};
use orca_kernel::botpacks::validate_bot_packs;
use orca_kernel::otel::compute_scorecard;
use orca_substrate::{SandboxMode, SlotManager, TreeSnapshot};
use orca_types::{
    AdmissionVerdict, AssuranceReceipt, AuditFinding, ContractIR, InTotoLink,
    MAX_AUDIT_SHARD_DIFF_LINES, MAX_PUSH_CAPSULE_LINES, OrcaError, OrcaResult, ShardVerdict,
    ShipVerdict,
};
use orca_verify::{
    FormalTargetSpec, FormalToolKind, FormalVerificationStatus, parse_git_diff_u3,
    partition_directed_audit_shards, reduce_audit_verdicts, run_selective_tier_c,
    scan_workspace_paths_for_radar, verify_assurance_receipt, verify_in_toto_chain,
};

/// Orca NextGen (`orca-kernel`): Single static durable orchestration, S-Glean, PC-AGC, S-VAA & OCap-ACI binary.
#[derive(Debug, Parser)]
#[command(name = "orca-kernel", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a durable SQLite WAL kernel ledger at the given path.
    Init {
        #[arg(long, default_value = ".orca-nextgen-state/kernel.sqlite")]
        ledger: PathBuf,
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
    /// Run a sub-ms inline-enriched Pull Lens query (`symbol`, `callers`, `skeleton`, `thin_slice`).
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
    },
    /// Validate a ContractIR JSON file against Separation-Logic Frame Disjointness and optional Cargo DAG.
    ValidateContract {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    /// Project a strictly budgeted Two-Tier Push Capsule (<= 400L) for a stage.
    ProjectCapsule {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = ".orca-nextgen-state/base.facts.db")]
        db: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        stage: String,
        #[arg(long, default_value_t = MAX_PUSH_CAPSULE_LINES)]
        max_lines: usize,
    },
    /// Compile a Round-N Quotient Fix Contract (`C_slice ⊘ C_passed`) from AuditFinding JSON.
    QuotientFix {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        findings: PathBuf,
        #[arg(long, default_value_t = 2)]
        round: u32,
    },
    /// Run 6-Class 0-Token Static Radar (panic, unsafe SHM, RT blocking, secret, wildcard, boundary) over paths.
    Radar {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, required = true)]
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
    /// Partition a real git diff range into Directed Obligation Audit Shards (<= 1,800L diff) + 1 Global Seam Shard.
    AuditShard {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long, default_value_t = MAX_AUDIT_SHARD_DIFF_LINES)]
        max_lines: usize,
    },
    /// Deterministically reduce ShardVerdicts + optional in-toto chain into a Gate Ship verdict (`review-rN`).
    AuditReduce {
        #[arg(long)]
        run_id: String,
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
    /// Exhaustively validate all 6 minimalist next-gen bot packs against live CLI subcommands and OCap rules.
    ValidatePacks {
        #[arg(long, default_value = "bot-packs")]
        dir: PathBuf,
    },
    /// Verify the append-only SHA-256 event hash chain in `kernel.sqlite`.
    VerifyLedger {
        #[arg(long)]
        ledger: PathBuf,
    },
    /// Perform deterministic crash recovery on `kernel.sqlite`.
    Recover {
        #[arg(long)]
        ledger: PathBuf,
    },
    /// Generate a deterministic 1-page OpenTelemetry GenAI RunScorecard (`json` or `markdown`).
    Scorecard {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        run_id: String,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long, default_value = "json")]
        format: String,
    },
}

fn live_subcommand_names() -> BTreeSet<String> {
    Cli::command()
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect()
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

fn run(cli: Cli) -> OrcaResult<()> {
    match cli.command {
        Commands::Init { ledger } => {
            let engine = KernelEngine::open(&ledger)?;
            let valid = engine.verify_event_hash_chain()?;
            let out = serde_json::json!({
                "status": "initialized",
                "ledger": ledger.display().to_string(),
                "hash_chain_valid": valid,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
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
        } => {
            let store = StackedFactStore::open_base(&repo, &db)?;
            let output = match mode.as_str() {
                "symbol" => {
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
                    serde_json::json!({ "mode": "symbol", "matches": enriched })
                }
                "callers" => {
                    let hits = store.find_callers_inline(&query, inline, 25)?;
                    serde_json::json!({ "mode": "callers", "hits": hits })
                }
                "skeleton" => {
                    let lines = store.hierarchical_skeleton(&query)?;
                    serde_json::json!({ "mode": "skeleton", "path": query, "skeleton": lines })
                }
                "thin_slice" => {
                    let target = store
                        .lookup_symbol(&query, 1)?
                        .into_iter()
                        .next()
                        .ok_or_else(|| OrcaError::NotFound(format!("symbol '{query}' not found")))?;
                    let src = fs::read_to_string(repo.join(&target.rel_path))?;
                    let slice = compute_thin_slice(&src, &target, depth);
                    serde_json::json!({ "mode": "thin_slice", "slice": slice })
                }
                other => {
                    return Err(OrcaError::Validation(format!(
                        "unsupported lens mode '{other}'"
                    )));
                }
            };
            println!("{}", serde_json::to_string_pretty(&output)?);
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
        } => {
            let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let dag = WorkspaceDag::load_from_cargo_metadata(&repo)?;
            let store = StackedFactStore::open_base(&repo, &db)?;
            let capsule =
                project_push_capsule(&parsed, &stage, &store, Some(&dag), &[], max_lines)?;
            println!("{}", serde_json::to_string_pretty(&capsule)?);
        }
        Commands::QuotientFix {
            contract,
            findings,
            round,
        } => {
            let parsed: ContractIR = serde_json::from_str(&fs::read_to_string(&contract)?)?;
            let finding_list: Vec<AuditFinding> =
                serde_json::from_str(&fs::read_to_string(&findings)?)?;
            let fix = compile_quotient_fix_contract(&parsed, &finding_list, round)?;
            println!("{}", serde_json::to_string_pretty(&fix)?);
        }
        Commands::Radar { repo, paths } => {
            let hits = scan_workspace_paths_for_radar(&repo, &paths)?;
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
                crate_name,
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
        } => {
            let files = parse_git_diff_u3(&repo, &base, &head)?;
            let rels: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
            let radar = scan_workspace_paths_for_radar(&repo, &rels)?;
            let shards =
                partition_directed_audit_shards(&files, None, None, &radar, None, max_lines);
            println!("{}", serde_json::to_string_pretty(&shards)?);
        }
        Commands::AuditReduce {
            run_id,
            round,
            verdicts,
            receipts,
            base_sha,
            final_sha,
        } => {
            let shard_verdicts: Vec<ShardVerdict> =
                serde_json::from_str(&fs::read_to_string(&verdicts)?)?;
            let links: Vec<InTotoLink> = match receipts {
                Some(p) => serde_json::from_str(&fs::read_to_string(&p)?)?,
                None => Vec::new(),
            };
            let report = reduce_audit_verdicts(
                &run_id,
                round,
                &shard_verdicts,
                &[],
                &links,
                base_sha.as_deref(),
                final_sha.as_deref(),
            );
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.verdict != ShipVerdict::Approved {
                return Err(OrcaError::Verification(format!(
                    "audit gate ship rejected: {:?} (P0={}, P1={})",
                    report.verdict, report.p0_count, report.p1_count
                )));
            }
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
        Commands::ValidatePacks { dir } => {
            let live_cmds = live_subcommand_names();
            let report = validate_bot_packs(&dir, &live_cmds)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::VerifyLedger { ledger } => {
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
        Commands::Recover { ledger } => {
            let engine = KernelEngine::open(&ledger)?;
            let report = engine.recover_from_ledger()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Scorecard {
            ledger,
            run_id,
            trace,
            format,
        } => {
            let engine = KernelEngine::open(&ledger)?;
            let scorecard = compute_scorecard(&run_id, &engine, trace.as_deref())?;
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
