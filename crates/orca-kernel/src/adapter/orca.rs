use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use orca_types::{OrcaError, OrcaResult};
use serde::Deserialize;

use super::{
    ExecutionRuntimeAdapter, ExternalBotInfo, ExternalMcpInfo, HumanGateCardReceipt,
    HumanGateCardRequest, RuntimeHealthReport,
};

/// Default hard timeout for StablyAI Orca CLI subprocess invocations.
pub const DEFAULT_ORCA_CLI_TIMEOUT_SECS: u64 = 15;

/// Subprocess adapter wrapping the StablyAI Orca `orca` CLI with hard timeouts and strict JSON parsing.
#[derive(Debug, Clone)]
pub struct OrcaCliAdapter {
    binary_override: Option<PathBuf>,
    timeout_secs: u64,
}

impl Default for OrcaCliAdapter {
    fn default() -> Self {
        Self::new(None, DEFAULT_ORCA_CLI_TIMEOUT_SECS)
    }
}

impl OrcaCliAdapter {
    pub fn new(binary_override: Option<PathBuf>, timeout_secs: u64) -> Self {
        Self {
            binary_override,
            timeout_secs: timeout_secs.max(1),
        }
    }

    pub fn resolve_binary(&self) -> Option<PathBuf> {
        resolve_orca_binary(self.binary_override.as_deref())
    }

    fn run_cli(&self, args: &[String]) -> OrcaResult<String> {
        let bin = self.resolve_binary().ok_or_else(|| {
            OrcaError::NotFound(
                "StablyAI Orca CLI (`orca`) not found in --orca-bin, ORCA_CLI_BIN, PATH, or ~/.orca/cli/bin/orca"
                    .to_string(),
            )
        })?;
        run_command_with_timeout(&bin, args, Duration::from_secs(self.timeout_secs))
    }
}

/// Resolves the `orca` binary via explicit override -> `ORCA_CLI_BIN` -> `PATH` -> `~/.orca/cli/bin/orca`.
pub fn resolve_orca_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return is_executable_file(p).then(|| p.to_path_buf());
    }
    if let Some(env_bin) = std::env::var_os("ORCA_CLI_BIN")
        && !env_bin.is_empty()
    {
        let p = PathBuf::from(env_bin);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("orca");
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    if let Some(orca_home) = std::env::var_os("ORCA_HOME")
        && !orca_home.is_empty()
    {
        let candidate = PathBuf::from(orca_home).join("cli/bin/orca");
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let candidate = PathBuf::from(home).join(".orca/cli/bin/orca");
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn run_command_with_timeout(bin: &Path, args: &[String], timeout: Duration) -> OrcaResult<String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OrcaError::Io(format!("failed to spawn {}: {e}", bin.display())))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| OrcaError::Io("failed to capture stdout from orca CLI".to_string()))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| OrcaError::Io("failed to capture stderr from orca CLI".to_string()))?;

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(OrcaError::Io(format!(
                        "orca CLI timed out after {}s: {} {:?}",
                        timeout.as_secs(),
                        bin.display(),
                        args
                    )));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(OrcaError::Io(format!("failed waiting on orca CLI: {e}")));
            }
        }
    };

    let stdout_bytes = stdout_thread.join().unwrap_or_default();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();

    if !status.success() {
        return Err(OrcaError::Io(format!(
            "orca {:?} exited with {:?}: {}",
            args,
            status.code(),
            stderr.trim()
        )));
    }
    Ok(stdout)
}

#[derive(Debug, Deserialize)]
struct RawStatusPayload {
    #[serde(default)]
    version: Option<String>,
    #[serde(default, alias = "ok", alias = "running", alias = "healthy")]
    ready: Option<bool>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawBotList {
    Array(Vec<RawBotEntry>),
    Wrapped { bots: Vec<RawBotEntry> },
    Items { items: Vec<RawBotEntry> },
}

#[derive(Debug, Deserialize)]
struct RawBotEntry {
    id: String,
    name: String,
    #[serde(default, alias = "dir", alias = "slug")]
    folder: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawMcpList {
    Array(Vec<RawMcpEntry>),
    WrappedServers { servers: Vec<RawMcpEntry> },
    WrappedCamel { #[serde(rename = "mcpServers")] mcp_servers: Vec<RawMcpEntry> },
    WrappedMap { #[serde(rename = "mcpServers")] mcp_servers: BTreeMap<String, RawMcpMapValue> },
}

#[derive(Debug, Deserialize)]
struct RawMcpEntry {
    name: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default, alias = "sharedProcess")]
    shared_process: Option<bool>,
    #[serde(default, alias = "enabledForNewWorkspaces")]
    enabled_for_new_workspaces: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RawMcpMapValue {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default, alias = "sharedProcess")]
    shared_process: Option<bool>,
    #[serde(default, alias = "enabledForNewWorkspaces")]
    enabled_for_new_workspaces: Option<bool>,
}

impl ExecutionRuntimeAdapter for OrcaCliAdapter {
    fn runtime_kind(&self) -> &'static str {
        "stablyai-orca"
    }

    fn probe_health(&self) -> OrcaResult<RuntimeHealthReport> {
        let Some(bin) = self.resolve_binary() else {
            return Ok(RuntimeHealthReport {
                runtime_kind: self.runtime_kind().to_string(),
                binary_path: None,
                available: false,
                version: None,
                detail: "orca CLI binary not found in PATH or ~/.orca/cli/bin/orca".to_string(),
            });
        };
        let args = vec!["status".to_string(), "--json".to_string()];
        match run_command_with_timeout(&bin, &args, Duration::from_secs(self.timeout_secs)) {
            Ok(stdout) => {
                let parsed: RawStatusPayload = serde_json::from_str(&stdout).map_err(|e| {
                    OrcaError::Validation(format!(
                        "failed to parse `orca status --json` output: {e}"
                    ))
                })?;
                let status_str = parsed.status.clone().unwrap_or_else(|| "ok".to_string());
                let available = parsed
                    .ready
                    .unwrap_or_else(|| !status_str.eq_ignore_ascii_case("error"));
                Ok(RuntimeHealthReport {
                    runtime_kind: self.runtime_kind().to_string(),
                    binary_path: Some(bin.display().to_string()),
                    available,
                    version: parsed.version,
                    detail: status_str,
                })
            }
            Err(err) => Ok(RuntimeHealthReport {
                runtime_kind: self.runtime_kind().to_string(),
                binary_path: Some(bin.display().to_string()),
                available: false,
                version: None,
                detail: err.to_string(),
            }),
        }
    }

    fn list_bots(&self) -> OrcaResult<Vec<ExternalBotInfo>> {
        let stdout = self.run_cli(&[
            "bot".to_string(),
            "list".to_string(),
            "--json".to_string(),
        ])?;
        let parsed: RawBotList = serde_json::from_str(&stdout).map_err(|e| {
            OrcaError::Validation(format!("failed to parse `orca bot list --json`: {e}"))
        })?;
        let entries = match parsed {
            RawBotList::Array(v) | RawBotList::Wrapped { bots: v } | RawBotList::Items { items: v } => v,
        };
        Ok(entries
            .into_iter()
            .map(|b| ExternalBotInfo {
                id: b.id,
                name: b.name,
                folder: b.folder,
                model: b.model,
            })
            .collect())
    }

    fn list_host_mcp_servers(&self) -> OrcaResult<Vec<ExternalMcpInfo>> {
        let stdout = self.run_cli(&[
            "mcp".to_string(),
            "list".to_string(),
            "--json".to_string(),
        ])?;
        let parsed: RawMcpList = serde_json::from_str(&stdout).map_err(|e| {
            OrcaError::Validation(format!("failed to parse `orca mcp list --json`: {e}"))
        })?;
        let servers = match parsed {
            RawMcpList::Array(v)
            | RawMcpList::WrappedServers { servers: v }
            | RawMcpList::WrappedCamel { mcp_servers: v } => v
                .into_iter()
                .map(|m| ExternalMcpInfo {
                    name: m.name,
                    command: m.command,
                    args: m.args,
                    enabled: m.enabled,
                    shared_process: m.shared_process,
                    enabled_for_new_workspaces: m.enabled_for_new_workspaces,
                })
                .collect(),
            RawMcpList::WrappedMap { mcp_servers } => mcp_servers
                .into_iter()
                .map(|(name, m)| ExternalMcpInfo {
                    name,
                    command: m.command,
                    args: m.args,
                    enabled: m.enabled,
                    shared_process: m.shared_process,
                    enabled_for_new_workspaces: m.enabled_for_new_workspaces,
                })
                .collect(),
        };
        Ok(servers)
    }

    fn publish_human_gate(&self, req: &HumanGateCardRequest) -> OrcaResult<HumanGateCardReceipt> {
        if req.item_number == 0 {
            return Err(OrcaError::Validation(
                "human gate card requires bot item_number >= 1".to_string(),
            ));
        }
        if !req.dossier_path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "human gate dossier file does not exist: {}",
                req.dossier_path.display()
            )));
        }
        if req.question.trim().is_empty() {
            return Err(OrcaError::Validation(
                "human gate card requires a non-empty question".to_string(),
            ));
        }

        let options = if req.options.is_empty() {
            vec!["Approve".to_string(), "Reject".to_string()]
        } else {
            req.options.clone()
        };
        let recommended = req.recommended.unwrap_or(1);

        let mut args = vec![
            "bot".to_string(),
            "item".to_string(),
            "set".to_string(),
            req.item_number.to_string(),
            "--status".to_string(),
            "needs-you".to_string(),
            "--comment-file".to_string(),
            req.dossier_path.display().to_string(),
            "--ask".to_string(),
            req.question.clone(),
        ];
        if let Some(bot_id) = &req.bot_id
            && !bot_id.trim().is_empty()
        {
            args.push("--bot".to_string());
            args.push(bot_id.clone());
        }
        for opt in &options {
            args.push("--option".to_string());
            args.push(opt.clone());
        }
        args.push("--recommended".to_string());
        args.push(recommended.to_string());

        let stdout = self.run_cli(&args)?;
        Ok(HumanGateCardReceipt {
            runtime_kind: self.runtime_kind().to_string(),
            item_number: req.item_number,
            status: "needs-you".to_string(),
            question: req.question.clone(),
            options,
            stdout: stdout.trim().to_string(),
        })
    }
}
