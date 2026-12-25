use std::path::PathBuf;

use clap::Subcommand;
use orca_engine::KernelEngine;
use orca_kernel::adapter::{
    DEFAULT_ORCA_CLI_TIMEOUT_SECS, ExecutionRuntimeAdapter, HumanGateCardRequest, OrcaCliAdapter,
};
use orca_types::{OrcaResult, now_epoch_ms};

#[derive(Debug, Subcommand)]
pub enum AdapterCommands {
    /// Interact with the StablyAI Orca execution runtime via isolated `OrcaCliAdapter`.
    Orca {
        /// Optional explicit path to the `orca` CLI binary (defaults to `ORCA_CLI_BIN` / `PATH` / `~/.orca/cli/bin/orca`).
        #[arg(long)]
        orca_bin: Option<PathBuf>,
        /// Optional override for StablyAI Orca Electron `userData` directory (read-only host MCP inspection).
        #[arg(long)]
        orca_user_data_dir: Option<PathBuf>,
        /// Hard timeout in seconds for each `orca` subprocess invocation.
        #[arg(long, default_value_t = DEFAULT_ORCA_CLI_TIMEOUT_SECS)]
        timeout_secs: u64,
        #[command(subcommand)]
        action: OrcaAdapterCommands,
    },
}

#[derive(Debug, Subcommand)]
pub enum OrcaAdapterCommands {
    /// Probe StablyAI Orca CLI availability (`orca status --json`).
    Health,
    /// List UI-created StablyAI Orca bots (`orca bot list --json`).
    Bots,
    /// List registered Host MCP servers (`orca mcp list --json`).
    McpList,
    /// Publish an Axiom 3 Human Gate review card onto a Bot Item (`needs-you`).
    PublishGate {
        /// Target Bot Item identifier (`--id`, e.g. `42` or `item_1`) in StablyAI Orca UI.
        #[arg(long = "item", alias = "id")]
        item: String,
        /// Path to the Verification Dossier markdown file attached via `--comment-file`.
        #[arg(long)]
        dossier: PathBuf,
        /// Concise owner decision prompt passed via `--ask`.
        #[arg(long)]
        question: String,
        /// Decision options (defaults to `Approve`, `Reject`).
        #[arg(long = "option")]
        options: Vec<String>,
        /// 1-based recommended option index (defaults to `1`).
        #[arg(long, default_value_t = 1)]
        recommended: u32,
    },
}

pub fn handle_adapter(
    action: AdapterCommands,
    ledger: Option<PathBuf>,
    run_id: Option<String>,
) -> OrcaResult<()> {
    match action {
        AdapterCommands::Orca {
            orca_bin,
            orca_user_data_dir,
            timeout_secs,
            action,
        } => {
            let adapter = OrcaCliAdapter::new(orca_bin, timeout_secs)
                .with_user_data_path(orca_user_data_dir);
            match action {
                OrcaAdapterCommands::Health => {
                    let report = adapter.probe_health()?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OrcaAdapterCommands::Bots => {
                    let bots = adapter.list_bots()?;
                    println!("{}", serde_json::to_string_pretty(&bots)?);
                }
                OrcaAdapterCommands::McpList => {
                    let servers = adapter.list_host_mcp_servers()?;
                    println!("{}", serde_json::to_string_pretty(&servers)?);
                }
                OrcaAdapterCommands::PublishGate {
                    item,
                    dossier,
                    question,
                    options,
                    recommended,
                } => {
                    let receipt = adapter.publish_human_gate(&HumanGateCardRequest {
                        item_id: item,
                        dossier_path: dossier.clone(),
                        question: question.clone(),
                        options,
                        recommended: Some(recommended),
                    })?;
                    if let Some(ledger_path) = ledger {
                        let engine = KernelEngine::open(&ledger_path)?;
                        let rid = run_id.unwrap_or_else(|| "default-run".to_string());
                        let payload = serde_json::json!({
                            "runtime_kind": receipt.runtime_kind,
                            "item_id": receipt.item_id,
                            "status": receipt.status,
                            "question": receipt.question,
                            "dossier": dossier.display().to_string(),
                        });
                        engine.append_custom_event(
                            &rid,
                            "human_gate_card_published",
                            Some(&format!(
                                "human_gate_card:{rid}:{}:{}",
                                receipt.item_id,
                                now_epoch_ms()
                            )),
                            &payload.to_string(),
                        )?;
                    }
                    println!("{}", serde_json::to_string_pretty(&receipt)?);
                }
            }
            Ok(())
        }
    }
}
