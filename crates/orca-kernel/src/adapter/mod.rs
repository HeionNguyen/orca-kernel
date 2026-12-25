pub mod orca;

use std::path::PathBuf;

use orca_types::OrcaResult;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use orca::{
    DEFAULT_ORCA_CLI_TIMEOUT_SECS, OrcaCliAdapter, default_orca_user_data_path,
    resolve_orca_binary,
};

/// Health probe report returned by an external execution runtime adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuntimeHealthReport {
    pub runtime_kind: String,
    pub binary_path: Option<String>,
    pub available: bool,
    pub version: Option<String>,
    pub detail: String,
}

/// Read-only metadata for a bot discovered from an external execution runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalBotInfo {
    pub id: String,
    pub name: String,
    pub agent: Option<String>,
    pub paused: Option<bool>,
    pub folder: Option<String>,
    pub model: Option<String>,
}

/// Host-level MCP server registration discovered from an external execution runtime
/// (and optionally enriched read-only from `<userData>/mcp-servers/.orca/bot-tools.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalMcpInfo {
    pub id: Option<String>,
    pub name: String,
    pub transport: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub enabled: Option<bool>,
    pub shared_process: Option<bool>,
    pub enabled_for_new_workspaces: Option<bool>,
    pub agents_off: Vec<String>,
}

/// Request to publish an Axiom 3 Human Gate review card onto an external UI bot item (`needs-you`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HumanGateCardRequest {
    pub item_id: String,
    pub dossier_path: PathBuf,
    pub question: String,
    pub options: Vec<String>,
    pub recommended: Option<u32>,
}

/// Receipt emitted after publishing a native Human Gate card via an external runtime adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HumanGateCardReceipt {
    pub runtime_kind: String,
    pub item_id: String,
    pub status: String,
    pub question: String,
    pub options: Vec<String>,
    pub stdout: String,
}

/// Strict boundary isolating `orca-kernel` from external execution runtime CLIs (e.g. StablyAI Orca).
///
/// Only the top-level binary crate (`orca-kernel`) depends on this trait; the 6 core library crates
/// remain 100% runtime-agnostic.
pub trait ExecutionRuntimeAdapter {
    fn runtime_kind(&self) -> &'static str;
    fn probe_health(&self) -> OrcaResult<RuntimeHealthReport>;
    fn list_bots(&self) -> OrcaResult<Vec<ExternalBotInfo>>;
    fn list_host_mcp_servers(&self) -> OrcaResult<Vec<ExternalMcpInfo>>;
    fn publish_human_gate(&self, req: &HumanGateCardRequest) -> OrcaResult<HumanGateCardReceipt>;
}
