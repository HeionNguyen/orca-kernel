use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use orca_engine::KernelEngine;
use orca_intel::StackedFactStore;
use orca_substrate::{SandboxMode, SlotHandle, TreeSnapshot};
use orca_types::{
    CapToken, DEFAULT_FACTS_DB_PATH, DEFAULT_HELD_OUT_PREFIX, DEFAULT_STAGE_LEASE_KEY_PATH,
    OrcaError, OrcaResult, ProvisionMethod, RoleKind, ToolName, WorkspacePolicy, now_epoch_ms,
    resolve_main_repo_root,
};
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ErrorData, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer};
use serde::Deserialize;

use crate::botpacks::{BotPackManifest, parse_role_marker_from_soul};
use crate::mcp::OcapMcpHandler;
use crate::otel::OtelTraceWriter;
use crate::stage_lease::{find_stage_lease_upward, load_and_verify_stage_lease};

/// Configuration for the Single Host `orca-kernel serve-mcp --auto-discover` server (`stdio`, non-shared).
#[derive(Debug, Clone)]
pub struct AutoDiscoverConfig {
    /// Working directory inherited from StablyAI Orca (`orca mcp exec` preserves session `cwd`).
    pub cwd: PathBuf,
    /// Governance packs directory (`~/.orca/kernel/packs`).
    pub packs_dir: PathBuf,
    /// Optional strict OS kernel sandbox mode for `verify` tool calls.
    pub strict_kernel: bool,
    /// Optional explicit `.orca/policy.toml` override.
    pub explicit_policy: Option<PathBuf>,
}

/// Resolved execution context inferred automatically from `cwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedMcpContextKind {
    /// Ephemeral Worker inside a Git worktree containing a verified `.orca/stage-lease.json`.
    WorkerLease {
        worktree_root: PathBuf,
        lease_path: PathBuf,
        role: RoleKind,
        pack_id: String,
        stage_id: String,
    },
    /// Control Bot running inside its StablyAI Orca home folder (`bot.json` + `SOUL.md` role marker).
    ControlBot {
        bot_home: PathBuf,
        role_pack_id: String,
        role: RoleKind,
    },
    /// Unbound / exploratory repository chat (default-deny all mutations; Read-Only `lens` only).
    UnboundReadOnly { root: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ContextFingerprint {
    WorkerLease {
        worktree_root: PathBuf,
        lease_path: PathBuf,
        lease_stamp: FileStamp,
        key_stamp: Option<FileStamp>,
        facts_db_stamp: Option<FileStamp>,
    },
    ControlBot {
        bot_home: PathBuf,
        soul_stamp: FileStamp,
        pack_role_stamp: Option<FileStamp>,
    },
    UnboundReadOnly {
        root: PathBuf,
        facts_db_stamp: Option<FileStamp>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime_nanos: u128,
}

fn stat_file(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(FileStamp {
        len: meta.len(),
        mtime_nanos,
    })
}

struct CachedContext {
    fingerprint: ContextFingerprint,
    kind: ResolvedMcpContextKind,
    handler: OcapMcpHandler,
    tmp_dir: PathBuf,
}

impl Drop for CachedContext {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}

/// Single Host `stdio` MCP handler performing `<10µs` lazy `stat`-based 3-context auto-discovery.
///
/// 1. **Worker Lease:** Upward scan finds `<worktree>/.orca/stage-lease.json` → fail-closed HMAC-SHA256
///    + expiry + worktree verification → grants exact stage `CapToken` + `base.facts.db`.
/// 2. **Control Bot:** `cwd` has valid `bot.json` + `SOUL.md` `<!-- orca-kernel:role=<id> -->` → loads
///    `<packs_dir>/<id>/role.json` with `EditInFrame`/`Verify` stripped and cross-repo `lens(repo=...)` enabled.
/// 3. **Unbound Read-Only:** Default-deny mutation; grants Read-Only `lens` with automatic main-repo `base.facts.db` discovery.
#[derive(Clone)]
pub struct AutoDiscoverMcpHandler {
    config: Arc<AutoDiscoverConfig>,
    cache: Arc<Mutex<Option<CachedContext>>>,
}

impl AutoDiscoverMcpHandler {
    pub fn new(config: AutoDiscoverConfig) -> Self {
        Self {
            config: Arc::new(config),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Resolves (or lazily reloads) the active context and returns `(context_kind, handler)`.
    pub fn resolve_handler(&self) -> OrcaResult<(ResolvedMcpContextKind, OcapMcpHandler)> {
        let cwd = fs::canonicalize(&self.config.cwd).unwrap_or_else(|_| self.config.cwd.clone());

        // Context 1: Ephemeral Worker lease discovered upward from `cwd`.
        if let Some((wt_root, lease_path)) = find_stage_lease_upward(&cwd) {
            let lease_stamp = stat_file(&lease_path).ok_or_else(|| {
                OrcaError::CapabilityViolation(format!(
                    "stage lease disappeared during stat: {}",
                    lease_path.display()
                ))
            })?;
            let peek = peek_lease_paths(&lease_path);
            let key_stamp = peek
                .as_ref()
                .and_then(|(repo_root, _)| stat_file(&repo_root.join(DEFAULT_STAGE_LEASE_KEY_PATH)));
            let facts_db_stamp = peek.as_ref().and_then(|(repo_root, explicit_db)| {
                let db_path = explicit_db
                    .clone()
                    .unwrap_or_else(|| repo_root.join(DEFAULT_FACTS_DB_PATH));
                stat_file(&db_path)
            });
            let fp = ContextFingerprint::WorkerLease {
                worktree_root: wt_root.clone(),
                lease_path: lease_path.clone(),
                lease_stamp,
                key_stamp,
                facts_db_stamp,
            };
            if let Some((kind, handler)) = self.check_cache(&fp)? {
                return Ok((kind, handler));
            }
            // Fail-closed: if `.orca/stage-lease.json` exists but fails HMAC/expiry/worktree check,
            // evict any stale cache and return error immediately!
            let lease = match load_and_verify_stage_lease(&wt_root, &lease_path) {
                Ok(verified) => verified,
                Err(err) => {
                    self.clear_cache();
                    return Err(err);
                }
            };
            let (handler, tmp_dir) = self.build_worker_handler(&wt_root, &lease)?;
            let kind = ResolvedMcpContextKind::WorkerLease {
                worktree_root: wt_root,
                lease_path,
                role: lease.role,
                pack_id: lease.pack_id,
                stage_id: lease.stage_id,
            };
            self.store_cache(fp, kind.clone(), handler.clone(), tmp_dir)?;
            return Ok((kind, handler));
        }

        // Context 2: StablyAI Orca Control Bot home (`bot.json` + `SOUL.md` role marker).
        if let Some((bot_home, soul_path, role_id)) = detect_control_bot_home(&cwd) {
            let soul_stamp = stat_file(&soul_path).unwrap_or(FileStamp {
                len: 0,
                mtime_nanos: 0,
            });
            let pack_role_path = self.config.packs_dir.join(&role_id).join("role.json");
            let pack_role_stamp = stat_file(&pack_role_path);
            let fp = ContextFingerprint::ControlBot {
                bot_home: bot_home.clone(),
                soul_stamp,
                pack_role_stamp,
            };
            if let Some((kind, handler)) = self.check_cache(&fp)? {
                return Ok((kind, handler));
            }
            let (role, handler, tmp_dir) = self.build_control_bot_handler(&bot_home, &role_id)?;
            let kind = ResolvedMcpContextKind::ControlBot {
                bot_home,
                role_pack_id: role_id,
                role,
            };
            self.store_cache(fp, kind.clone(), handler.clone(), tmp_dir)?;
            return Ok((kind, handler));
        }

        // Context 3: Unbound / exploratory repo or worktree chat -> Default-Deny mutation (Read-Only `lens`).
        let root = find_enclosing_repo_root(&cwd).unwrap_or(cwd);
        let main_repo = resolve_main_repo_root(&root);
        let facts_db_stamp = stat_file(&main_repo.join(DEFAULT_FACTS_DB_PATH));
        let fp = ContextFingerprint::UnboundReadOnly {
            root: root.clone(),
            facts_db_stamp,
        };
        if let Some((kind, handler)) = self.check_cache(&fp)? {
            return Ok((kind, handler));
        }
        let (handler, tmp_dir) = self.build_unbound_readonly_handler(&root, &main_repo)?;
        let kind = ResolvedMcpContextKind::UnboundReadOnly { root };
        self.store_cache(fp, kind.clone(), handler.clone(), tmp_dir)?;
        Ok((kind, handler))
    }

    fn check_cache(
        &self,
        fp: &ContextFingerprint,
    ) -> OrcaResult<Option<(ResolvedMcpContextKind, OcapMcpHandler)>> {
        let guard = self
            .cache
            .lock()
            .map_err(|_| OrcaError::Internal("auto-discover cache mutex poisoned".to_string()))?;
        if let Some(cached) = guard.as_ref()
            && &cached.fingerprint == fp
        {
            return Ok(Some((cached.kind.clone(), cached.handler.clone())));
        }
        Ok(None)
    }

    fn store_cache(
        &self,
        fingerprint: ContextFingerprint,
        kind: ResolvedMcpContextKind,
        handler: OcapMcpHandler,
        tmp_dir: PathBuf,
    ) -> OrcaResult<()> {
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| OrcaError::Internal("auto-discover cache mutex poisoned".to_string()))?;
        *guard = Some(CachedContext {
            fingerprint,
            kind,
            handler,
            tmp_dir,
        });
        Ok(())
    }

    fn clear_cache(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }

    fn build_worker_handler(
        &self,
        wt_root: &Path,
        lease: &orca_types::StageLease,
    ) -> OrcaResult<(OcapMcpHandler, PathBuf)> {
        let repo_root = PathBuf::from(&lease.repo_root);
        let (pol, _) =
            WorkspacePolicy::load_for_repo(&repo_root, self.config.explicit_policy.as_deref())?;
        let cap_token = lease.to_cap_token(
            pol.budgets.pod_max_tool_calls,
            pol.budgets.pod_max_bytes_written,
            300,
        )?;
        let (slot, tmp_dir) = make_ephemeral_slot(&format!("worker-{}", lease.stage_id), wt_root)?;
        let ledger_path = PathBuf::from(&lease.ledger_path);
        let engine = if ledger_path.is_file() {
            Some(KernelEngine::open(&ledger_path)?)
        } else {
            None
        };
        let otel = OtelTraceWriter::new(tmp_dir.join("otel.jsonl"))?;
        let sandbox_mode = if self.config.strict_kernel {
            SandboxMode::StrictKernel
        } else {
            SandboxMode::TransactionalAirlock
        };
        let mut handler =
            OcapMcpHandler::new(cap_token, slot, engine, otel, sandbox_mode, false)
                .with_radar_policy(pol.radar);
        let db_path = lease
            .facts_db_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_root.join(DEFAULT_FACTS_DB_PATH));
        if db_path.is_file() {
            let store = StackedFactStore::open_base(wt_root, &db_path)?;
            handler = handler.with_fact_store(store);
        }
        Ok((handler, tmp_dir))
    }

    fn build_control_bot_handler(
        &self,
        bot_home: &Path,
        role_id: &str,
    ) -> OrcaResult<(RoleKind, OcapMcpHandler, PathBuf)> {
        let role_json_path = self.config.packs_dir.join(role_id).join("role.json");
        if !role_json_path.is_file() {
            return Err(OrcaError::NotFound(format!(
                "control bot role pack '{role_id}' missing manifest at {}",
                role_json_path.display()
            )));
        }
        let manifest: BotPackManifest = serde_json::from_str(&fs::read_to_string(&role_json_path)?)?;
        // Control Bots running in `~/.orca/bots/<folder>` NEVER hold direct EditInFrame or
        // repo-unbound Verify; code mutations and TCB verification execute strictly against
        // Ephemeral Worker worktrees via signed StageLeases and `orca-kernel verify-worktree`.
        let mut allowed_tools = manifest.allowed_mcp_tools.clone();
        allowed_tools.remove(&ToolName::EditInFrame);
        allowed_tools.remove(&ToolName::Verify);
        if allowed_tools.is_empty() {
            allowed_tools.insert(ToolName::Lens);
        }
        let denied = if manifest.can_read_held_out {
            Vec::new()
        } else {
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
        };
        let now = now_epoch_ms();
        let cap_token = CapToken::new(
            format!("control-bot-{role_id}-{now}"),
            "control-plane".to_string(),
            format!("bot-{role_id}"),
            manifest.role_kind,
            allowed_tools,
            vec![".".to_string()],
            Vec::new(),
            denied,
            200,
            0,
            300,
            now.saturating_add(24 * 3600 * 1000),
            None,
        )?;
        let (slot, tmp_dir) = make_ephemeral_slot(&format!("bot-{role_id}"), bot_home)?;
        let otel = OtelTraceWriter::new(tmp_dir.join("otel.jsonl"))?;
        let handler = OcapMcpHandler::new(
            cap_token,
            slot,
            None,
            otel,
            SandboxMode::TransactionalAirlock,
            false,
        )
        .with_cross_repo_lens(true);
        Ok((manifest.role_kind, handler, tmp_dir))
    }

    fn build_unbound_readonly_handler(
        &self,
        root: &Path,
        main_repo: &Path,
    ) -> OrcaResult<(OcapMcpHandler, PathBuf)> {
        let (pol, _) =
            WorkspacePolicy::load_for_repo(main_repo, self.config.explicit_policy.as_deref())?;
        let mut allowed_tools = BTreeSet::new();
        allowed_tools.insert(ToolName::Lens);
        let now = now_epoch_ms();
        let cap_token = CapToken::new(
            format!("unbound-ro-{now}"),
            "unbound".to_string(),
            "readonly".to_string(),
            RoleKind::Planner,
            allowed_tools,
            vec![".".to_string()],
            Vec::new(),
            pol.topology.held_out_prefixes.clone(),
            200,
            0,
            300,
            now.saturating_add(24 * 3600 * 1000),
            None,
        )?;
        let (slot, tmp_dir) = make_ephemeral_slot("unbound-ro", root)?;
        let otel = OtelTraceWriter::new(tmp_dir.join("otel.jsonl"))?;
        let mut handler = OcapMcpHandler::new(
            cap_token,
            slot,
            None,
            otel,
            SandboxMode::TransactionalAirlock,
            false,
        )
        .with_radar_policy(pol.radar);
        let default_db = main_repo.join(DEFAULT_FACTS_DB_PATH);
        if default_db.is_file() {
            let store = StackedFactStore::open_base(root, &default_db)?;
            handler = handler.with_fact_store(store);
        }
        Ok((handler, tmp_dir))
    }
}

impl ServerHandler for AutoDiscoverMcpHandler {
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder().enable_tools().build();
        ServerConfig::new(caps)
            .with_server_info(Implementation::new(
                "orca-kernel-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Single Host orca-kernel OCap MCP Gateway (stdio, --auto-discover). \
                 Control Bots inspect any target repo via `lens(repo=<path>, mode=symbol|body|range|callers|skeleton|thin_slice)`. \
                 Ephemeral Workers inherit their worktree and `base.facts.db` automatically via `cwd` \
                 (full `edit_in_frame` surgical hunks + `<5ms` CST/Radar feedback activate when `.orca/stage-lease.json` is bound).",
            )
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let (_kind, handler) = self
            .resolve_handler()
            .map_err(|e| ErrorData::invalid_params(format!("fail-closed MCP context error: {e}"), None))?;
        handler.list_tools(request, context).await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let (_kind, handler) = self
            .resolve_handler()
            .map_err(|e| ErrorData::invalid_params(format!("fail-closed MCP context error: {e}"), None))?;
        handler.call_tool(request, context).await
    }
}

#[derive(Deserialize)]
struct MinimalBotJson {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct LeaseRepoPeek {
    repo_root: String,
    #[serde(default)]
    facts_db_path: Option<String>,
}

fn peek_lease_paths(lease_path: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let raw = fs::read_to_string(lease_path).ok()?;
    let peek: LeaseRepoPeek = serde_json::from_str(&raw).ok()?;
    Some((
        PathBuf::from(peek.repo_root),
        peek.facts_db_path.map(PathBuf::from),
    ))
}

/// Detects a StablyAI Orca Control Bot home (`<dir>/bot.json` + `<dir>/SOUL.md` with canonical role marker).
fn detect_control_bot_home(cwd: &Path) -> Option<(PathBuf, PathBuf, String)> {
    let bot_json = cwd.join("bot.json");
    let soul_path = cwd.join("SOUL.md");
    if !bot_json.is_file() || !soul_path.is_file() {
        return None;
    }
    let parsed: MinimalBotJson = serde_json::from_str(&fs::read_to_string(&bot_json).ok()?).ok()?;
    if parsed.id.trim().is_empty() || parsed.name.trim().is_empty() {
        return None;
    }
    let soul = fs::read_to_string(&soul_path).ok()?;
    let role_id = parse_role_marker_from_soul(&soul)?;
    Some((cwd.to_path_buf(), soul_path, role_id))
}

fn find_enclosing_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join(".git").exists() || cur.join("Cargo.toml").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn make_ephemeral_slot(label: &str, root: &Path) -> OrcaResult<(SlotHandle, PathBuf)> {
    let now = now_epoch_ms();
    let pid = std::process::id();
    let safe_label: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let tmp_dir = std::env::temp_dir().join(format!("orca-mcp-{safe_label}-{pid}-{now}"));
    let target_dir = tmp_dir.join("target");
    fs::create_dir_all(&target_dir)?;
    let slot = SlotHandle {
        slot_id: format!("mcp-{safe_label}"),
        slot_root: root.to_path_buf(),
        target_dir,
        tmp_dir: tmp_dir.clone(),
        provision_method: ProvisionMethod::TreeCopyFallback,
        provision_ms: 0,
        base_snapshot: TreeSnapshot::capture(root)?,
    };
    Ok((slot, tmp_dir))
}
