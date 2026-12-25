pub mod adapter;
pub mod args;
pub mod contract;
pub mod deliver;
pub mod doctor;
pub mod gc;
pub mod goal;
pub mod intel;
pub mod mcp_cmd;
pub mod policy;
pub mod run;
pub mod runtime;
pub mod schema;
pub mod skills;
pub mod slot;
pub mod stage;
pub mod sync_bots;
pub mod telemetry;
pub mod verify;
pub mod verify_worktree;
pub mod wave;

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use orca_types::{OrcaError, OrcaResult, now_epoch_ms};
use serde::Serialize;

use args::{Cli, Commands, live_subcommand_names};
use contract::{DispatchSpecArgs, ProjectCapsuleArgs};
use mcp_cmd::ServeMcpArgs;
use runtime::{CalibrateArgs, RecordEventArgs};
use sync_bots::SyncBotsArgs;
use telemetry::CliTelemetry;
use verify::{AuditPlanArgs, AuditReduceArgs, MintReceiptArgs, TierCArgs};
use verify_worktree::VerifyWorktreeArgs;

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

pub(crate) fn write_file_creating_parents(
    path: &Path,
    bytes: impl AsRef<[u8]>,
) -> OrcaResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

pub(crate) fn write_json_pretty<T: Serialize + ?Sized>(path: &Path, value: &T) -> OrcaResult<()> {
    write_file_creating_parents(path, serde_json::to_vec_pretty(value)?)
}

pub(crate) fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn run_async_current_thread<F, T>(fut: F) -> OrcaResult<T>
where
    F: Future<Output = OrcaResult<T>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;
    rt.block_on(fut)
}

fn command_tag(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Init => "init",
        Commands::Run { .. } => "run",
        Commands::Goal { .. } => "goal",
        Commands::Deliver { .. } => "deliver",
        Commands::Gc { .. } => "gc",
        Commands::Policy { .. } => "policy",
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
        Commands::VerifyWorktree { .. } => "verify-worktree",
        Commands::Wave { .. } => "wave",
        Commands::Slot { .. } => "slot",
        Commands::Stage { .. } => "stage",
        Commands::ServeMcp { .. } => "serve-mcp",
        Commands::Schedule { .. } => "schedule",
        Commands::Barrier { .. } => "barrier",
        Commands::DispatchSpec { .. } => "dispatch-spec",
        Commands::AuditPlan { .. } => "audit-plan",
        Commands::Calibrate { .. } => "calibrate",
        Commands::ValidatePacks { .. } => "validate-packs",
        Commands::Skills { .. } => "skills",
        Commands::SyncBots { .. } => "sync-bots",
        Commands::Adapter { .. } => "adapter",
        Commands::Doctor { .. } => "doctor",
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
            | Commands::Skills { .. }
            | Commands::SyncBots { .. }
            | Commands::Adapter { .. }
            | Commands::Doctor { .. }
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
            run::handle_run(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::Goal { action } => goal::handle_goal(action, cli.ledger, cli.policy.as_deref()),
        Commands::Deliver { action } => {
            deliver::handle_deliver(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::Gc {
            repo,
            state_dir,
            tier,
            gate_id,
        } => gc::handle_gc(
            &repo,
            &state_dir,
            &tier,
            gate_id.as_deref(),
            cli.ledger,
            cli.trace.as_deref(),
            cli.policy.as_deref(),
        ),
        Commands::Policy { action } => policy::handle_policy(action, cli.policy.as_deref()),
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
        Commands::Schema { kind, example } => schema::handle_schema(&kind, example),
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
            ProjectCapsuleArgs {
                repo,
                db,
                contract,
                stage,
                max_lines,
                out,
            },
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
            TierCArgs {
                repo,
                crate_name,
                crate_root_rel,
                tool,
                harness,
                p0_kernel,
            },
            cli.policy.as_deref(),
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
            repo,
            round,
            verdicts,
            receipts,
            base_sha,
            final_sha,
            out,
            findings_out,
        } => verify::handle_audit_reduce(
            AuditReduceArgs {
                repo,
                round,
                verdicts,
                receipts,
                base_sha,
                final_sha,
                out,
                findings_out,
            },
            cli.policy.as_deref(),
            cli.run_id,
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
            MintReceiptArgs {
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
            },
            cli.run_id,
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
            RecordEventArgs {
                kind,
                task_id,
                wave,
                role,
                tool,
                receipt_id,
                message,
                payload_json,
            },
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
        Commands::VerifyWorktree {
            repo,
            worktree,
            stage,
            contract,
            base_sha,
            run_mutation,
            max_mutants,
            strict_kernel,
            task_id,
            receipt_out,
            link_out,
            quotient_out,
            quotient_round,
        } => verify_worktree::handle_verify_worktree(
            VerifyWorktreeArgs {
                repo,
                worktree,
                stage,
                contract,
                base_sha,
                run_mutation,
                max_mutants,
                strict_kernel,
                task_id,
                receipt_out,
                link_out,
                quotient_out,
                quotient_round,
            },
            cli.ledger,
            cli.run_id,
            cli.policy.as_deref(),
        ),
        Commands::Wave { action } => wave::handle_wave(action, cli.run_id, cli.policy.as_deref()),
        Commands::Slot { action } => {
            slot::handle_slot(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::Stage { action } => {
            stage::handle_stage(action, cli.ledger, cli.run_id, cli.policy.as_deref())
        }
        Commands::ServeMcp {
            auto_discover: _,
            cwd,
            packs_dir,
            strict_kernel,
        } => mcp_cmd::handle_serve_mcp(
            ServeMcpArgs {
                cwd,
                packs_dir,
                strict_kernel,
            },
            cli.policy.as_deref(),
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
            DispatchSpecArgs {
                repo,
                db,
                contract,
                stage,
                wave,
                domain,
                out_dir,
            },
            cli.ledger,
            cli.run_id,
            cli.policy.as_deref(),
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
            AuditPlanArgs {
                repo,
                db,
                rfc_contract,
                base,
                head,
                domain,
                out_dir,
            },
            cli.ledger,
            cli.policy.as_deref(),
        ),
        Commands::Calibrate {
            repo,
            domain,
            apply,
            format,
            out,
        } => runtime::handle_calibrate(
            CalibrateArgs {
                repo,
                domain,
                apply,
                format,
                out,
            },
            cli.ledger,
            cli.run_id,
            cli.trace.as_deref(),
            cli.policy.as_deref(),
        ),
        Commands::ValidatePacks { dir } => {
            let live_cmds = live_subcommand_names();
            runtime::handle_validate_packs(&dir, &live_cmds, cli.policy.as_deref())
        }
        Commands::Skills { action } => skills::handle_skills(action),
        Commands::SyncBots {
            packs_dir,
            orca_bots_dir,
            mappings,
            worker_skill_dir,
            skip_worker_skill,
            dry_run,
        } => sync_bots::handle_sync_bots(SyncBotsArgs {
            packs_dir,
            orca_bots_dir,
            mappings,
            worker_skill_dir,
            skip_worker_skill,
            dry_run,
        }),
        Commands::Adapter { action } => adapter::handle_adapter(action, cli.ledger, cli.run_id),
        Commands::Doctor {
            kernel_home,
            orca_bots_dir,
            worker_skill_dir,
            repo,
            orca_bin,
            orca_user_data_dir,
            timeout_secs,
            format,
            strict,
        } => doctor::handle_doctor(
            kernel_home,
            orca_bots_dir,
            worker_skill_dir,
            repo,
            orca_bin,
            orca_user_data_dir,
            timeout_secs,
            format,
            strict,
        ),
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
