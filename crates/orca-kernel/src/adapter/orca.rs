use std::collections::BTreeMap;
use std::fs;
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
    user_data_override: Option<PathBuf>,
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
            user_data_override: None,
            timeout_secs: timeout_secs.max(1),
        }
    }

    pub fn with_user_data_path(mut self, user_data_dir: Option<PathBuf>) -> Self {
        self.user_data_override = user_data_dir;
        self
    }

    pub fn resolve_binary(&self) -> Option<PathBuf> {
        resolve_orca_binary(self.binary_override.as_deref())
    }

    fn resolve_user_data_path(&self) -> Option<PathBuf> {
        self.user_data_override
            .clone()
            .or_else(default_orca_user_data_path)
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

/// Resolves StablyAI Orca's packaged Electron `userData` directory matching
/// `src/cli/runtime/profile/metadata.ts` (`ORCA_USER_DATA_PATH` -> platform default).
pub fn default_orca_user_data_path() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os("ORCA_USER_DATA_PATH")
        && !custom.is_empty()
    {
        return Some(PathBuf::from(custom));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    {
        Some(home.join("Library/Application Support/orca"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        Some(base.join("orca"))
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
    match fs::metadata(path) {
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
struct RpcErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Unwraps StablyAI Orca's `RuntimeRpcSuccess<T>` envelope (`{ ok: true, result: ... }`)
/// while surfacing `{ ok: false, error: ... }` as a typed error.
fn unwrap_rpc_result(raw_stdout: &str, command_label: &str) -> OrcaResult<serde_json::Value> {
    let root: serde_json::Value = serde_json::from_str(raw_stdout).map_err(|e| {
        OrcaError::Validation(format!("failed to parse `{command_label}` JSON output: {e}"))
    })?;
    if let Some(obj) = root.as_object()
        && let Some(ok_val) = obj.get("ok").and_then(serde_json::Value::as_bool)
    {
        if !ok_val {
            let err_msg = obj
                .get("error")
                .and_then(|v| serde_json::from_value::<RpcErrorBody>(v.clone()).ok())
                .map(|e| match (e.code, e.message) {
                    (Some(c), Some(m)) => format!("{c}: {m}"),
                    (None, Some(m)) => m,
                    (Some(c), None) => c,
                    (None, None) => "unknown RPC failure".to_string(),
                })
                .unwrap_or_else(|| "RPC returned ok=false".to_string());
            return Err(OrcaError::Io(format!("`{command_label}` RPC failed: {err_msg}")));
        }
        if let Some(result_val) = obj.get("result") {
            return Ok(result_val.clone());
        }
    }
    Ok(root)
}

#[derive(Debug, Deserialize)]
struct RawCliStatusResult {
    #[serde(default)]
    app: Option<RawAppStatus>,
    #[serde(default)]
    runtime: Option<RawRuntimeStatus>,
    #[serde(default)]
    graph: Option<RawGraphStatus>,
    // Fallback flat fields if a non-envelope status payload is returned.
    #[serde(default)]
    version: Option<String>,
    #[serde(default, alias = "ok", alias = "running", alias = "healthy")]
    ready: Option<bool>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawAppStatus {
    #[serde(default)]
    running: Option<bool>,
    #[serde(default)]
    pid: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawRuntimeStatus {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    reachable: Option<bool>,
    #[serde(default, alias = "appVersion")]
    app_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawGraphStatus {
    #[serde(default)]
    state: Option<String>,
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
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    paused: Option<bool>,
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
    WrappedCamel {
        #[serde(rename = "mcpServers")]
        mcp_servers: Vec<RawMcpEntry>,
    },
    WrappedMap {
        #[serde(rename = "mcpServers")]
        mcp_servers: BTreeMap<String, RawMcpMapValue>,
    },
}

#[derive(Debug, Deserialize)]
struct RawMcpEntry {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    transport: Option<String>,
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
    #[serde(default, alias = "agentsOff")]
    agents_off: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawMcpMapValue {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    transport: Option<String>,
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
    #[serde(default, alias = "agentsOff")]
    agents_off: Vec<String>,
}

/// Read-only view of `<userData>/mcp-servers/.orca/bot-tools.json`.
#[derive(Debug, Deserialize)]
struct RawHostBotToolsFile {
    #[serde(default)]
    servers: Vec<RawHostBotToolEntry>,
}

#[derive(Debug, Deserialize)]
struct RawHostBotToolEntry {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default, alias = "sharedProcess")]
    shared_process: Option<bool>,
    #[serde(default, alias = "agentsOff")]
    agents_off: Vec<String>,
    #[serde(default)]
    workspaces: Option<RawHostWorkspaces>,
}

#[derive(Debug, Deserialize)]
struct RawHostWorkspaces {
    #[serde(default)]
    later: Option<bool>,
}

fn enrich_from_host_bot_tools(user_data: &Path, servers: &mut [ExternalMcpInfo]) {
    let tools_path = user_data.join("mcp-servers/.orca/bot-tools.json");
    let Ok(raw) = fs::read_to_string(&tools_path) else {
        return;
    };
    let Ok(parsed) = serde_json::from_str::<RawHostBotToolsFile>(&raw) else {
        return;
    };

    for srv in servers.iter_mut() {
        let matched = parsed.servers.iter().find(|entry| {
            let id_match = srv
                .id
                .as_deref()
                .zip(entry.id.as_deref())
                .is_some_and(|(a, b)| a == b);
            id_match || entry.name.eq_ignore_ascii_case(&srv.name)
        });
        let Some(entry) = matched else {
            continue;
        };
        if srv.command.is_none() && entry.command.is_some() {
            srv.command = entry.command.clone();
        }
        if srv.args.is_empty() && !entry.args.is_empty() {
            srv.args = entry.args.clone();
        }
        if srv.shared_process.is_none() {
            // In StablyAI Orca (`mcpServerSettingsOf`), `sharedProcess` defaults to `false` when omitted.
            srv.shared_process = Some(entry.shared_process.unwrap_or(false));
        }
        if srv.enabled_for_new_workspaces.is_none()
            && let Some(ws) = &entry.workspaces
        {
            srv.enabled_for_new_workspaces = ws.later;
        }
        if srv.agents_off.is_empty() && !entry.agents_off.is_empty() {
            srv.agents_off = entry.agents_off.clone();
        }
    }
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
                let result_val = unwrap_rpc_result(&stdout, "orca status --json")?;
                let parsed: RawCliStatusResult =
                    serde_json::from_value(result_val).map_err(|e| {
                        OrcaError::Validation(format!(
                            "failed to decode `orca status --json` payload: {e}"
                        ))
                    })?;

                if let Some(rt) = parsed.runtime {
                    let reachable = rt.reachable.unwrap_or(false);
                    let app_running = parsed.app.as_ref().and_then(|a| a.running).unwrap_or(reachable);
                    let rt_state = rt.state.unwrap_or_else(|| {
                        if reachable { "ready" } else { "not_running" }.to_string()
                    });
                    let graph_state = parsed
                        .graph
                        .and_then(|g| g.state)
                        .unwrap_or_else(|| "unknown".to_string());
                    let pid_suffix = parsed
                        .app
                        .and_then(|a| a.pid)
                        .map(|p| format!(", pid={p}"))
                        .unwrap_or_default();
                    let detail = format!(
                        "runtime={rt_state}, graph={graph_state}, app_running={app_running}{pid_suffix}"
                    );
                    Ok(RuntimeHealthReport {
                        runtime_kind: self.runtime_kind().to_string(),
                        binary_path: Some(bin.display().to_string()),
                        available: reachable && app_running,
                        version: rt.app_version,
                        detail,
                    })
                } else {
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
        let result_val = unwrap_rpc_result(&stdout, "orca bot list --json")?;
        let parsed: RawBotList = serde_json::from_value(result_val).map_err(|e| {
            OrcaError::Validation(format!("failed to decode `orca bot list --json`: {e}"))
        })?;
        let entries = match parsed {
            RawBotList::Array(v)
            | RawBotList::Wrapped { bots: v }
            | RawBotList::Items { items: v } => v,
        };
        Ok(entries
            .into_iter()
            .map(|b| ExternalBotInfo {
                id: b.id,
                name: b.name,
                agent: b.agent,
                paused: b.paused,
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
        let result_val = unwrap_rpc_result(&stdout, "orca mcp list --json")?;
        let parsed: RawMcpList = serde_json::from_value(result_val).map_err(|e| {
            OrcaError::Validation(format!("failed to decode `orca mcp list --json`: {e}"))
        })?;
        let mut servers: Vec<ExternalMcpInfo> = match parsed {
            RawMcpList::Array(v)
            | RawMcpList::WrappedServers { servers: v }
            | RawMcpList::WrappedCamel { mcp_servers: v } => v
                .into_iter()
                .map(|m| ExternalMcpInfo {
                    id: m.id,
                    name: m.name,
                    transport: m.transport,
                    command: m.command,
                    args: m.args,
                    enabled: m.enabled,
                    shared_process: m.shared_process,
                    enabled_for_new_workspaces: m.enabled_for_new_workspaces,
                    agents_off: m.agents_off,
                })
                .collect(),
            RawMcpList::WrappedMap { mcp_servers } => mcp_servers
                .into_iter()
                .map(|(name, m)| ExternalMcpInfo {
                    id: m.id,
                    name,
                    transport: m.transport,
                    command: m.command,
                    args: m.args,
                    enabled: m.enabled,
                    shared_process: m.shared_process,
                    enabled_for_new_workspaces: m.enabled_for_new_workspaces,
                    agents_off: m.agents_off,
                })
                .collect(),
        };

        // Enrich read-only from `<userData>/mcp-servers/.orca/bot-tools.json` when available locally
        // because `orca mcp list --json` intentionally redacts `command`, `args`, and `sharedProcess`.
        if let Some(user_data) = self.resolve_user_data_path() {
            enrich_from_host_bot_tools(&user_data, &mut servers);
        }
        Ok(servers)
    }

    fn publish_human_gate(&self, req: &HumanGateCardRequest) -> OrcaResult<HumanGateCardReceipt> {
        let item_id = req.item_id.trim();
        if item_id.is_empty() {
            return Err(OrcaError::Validation(
                "human gate card requires a non-empty --item / --id".to_string(),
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
            "--id".to_string(),
            item_id.to_string(),
            "--status".to_string(),
            "needs-you".to_string(),
            "--comment-file".to_string(),
            req.dossier_path.display().to_string(),
            "--ask".to_string(),
            req.question.clone(),
        ];
        for opt in &options {
            args.push("--option".to_string());
            args.push(opt.clone());
        }
        args.push("--recommended".to_string());
        args.push(recommended.to_string());

        let stdout = self.run_cli(&args)?;
        Ok(HumanGateCardReceipt {
            runtime_kind: self.runtime_kind().to_string(),
            item_id: item_id.to_string(),
            status: "needs-you".to_string(),
            question: req.question.clone(),
            options,
            stdout: stdout.trim().to_string(),
        })
    }
}
