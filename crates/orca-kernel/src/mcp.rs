use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use orca_engine::KernelEngine;
use orca_intel::{StackedFactStore, compute_thin_slice, read_inline_snippet, read_line_range};
use orca_substrate::{
    HermeticBuildEnv, SandboxMode, SandboxPolicy, SlotHandle, run_sandboxed_command,
};
use orca_types::{
    CapToken, OrcaError, OrcaResult, RadarPolicy, ToolName, normalize_rel_path, now_epoch_ms,
    sha256_str,
};
use rmcp::handler::server::common::schema_for_input;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ClientCapabilities, ClientConfig,
    ContentBlock, ErrorData, Implementation, ListToolsResult, PaginatedRequestParams,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleClient, RoleServer, RunningService};
use rmcp::{ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

use crate::guards::{ContextualGuard, HumanGateGuard, QualitativeGuard, QuantitativeGuard};
use crate::otel::OtelTraceWriter;

/// macOS `sockaddr_un.sun_path` limit is 104 bytes; keep socket paths safely <= 96 bytes.
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;
const DEFAULT_LENS_MAX_BYTES: usize = 32 * 1024;
const DEFAULT_LENS_MAX_LINES: usize = 250;
const DEFAULT_INLINE_CONTEXT_LINES: u32 = 3;

/// Parses a `path.rs:START-END`, `path.rs:START..END`, `path.rs:START..=END`, or `path.rs:LINE` range query shared by CLI and MCP `lens`.
pub fn parse_range_query(query: &str) -> OrcaResult<(String, u32, u32)> {
    let Some((rel, span)) = query.rsplit_once(':') else {
        return Err(OrcaError::Validation(format!(
            "invalid range query '{query}': expected '<rel_path>:<start>-<end>' (e.g. crates/foo/src/lib.rs:10-80)"
        )));
    };
    let rel = rel.trim();
    if rel.is_empty() {
        return Err(OrcaError::Validation(
            "range query path must be non-empty".to_string(),
        ));
    }
    let span = span.trim();
    let (start, end) = if let Some((a, b)) = span
        .split_once("..=")
        .or_else(|| span.split_once(".."))
        .or_else(|| span.split_once('-'))
    {
        let s: u32 = a.trim().parse().map_err(|_| {
            OrcaError::Validation(format!(
                "invalid start line '{}' in range query '{query}'",
                a.trim()
            ))
        })?;
        let e: u32 = b.trim().parse().map_err(|_| {
            OrcaError::Validation(format!(
                "invalid end line '{}' in range query '{query}'",
                b.trim()
            ))
        })?;
        (s, e)
    } else {
        let s: u32 = span.parse().map_err(|_| {
            OrcaError::Validation(format!(
                "invalid line number '{span}' in range query '{query}'"
            ))
        })?;
        (s, s.saturating_add(40))
    };
    if start == 0 || end < start {
        return Err(OrcaError::Validation(format!(
            "invalid line range {start}-{end}: start must be >= 1 and end >= start"
        )));
    }
    Ok((rel.to_string(), start, end))
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LensInput {
    /// Query mode: `"file"` (default), `"symbol"`, `"body"`, `"range"`, `"callers"`, `"skeleton"`, `"thin_slice"`, or `"diff_sketch"`.
    pub mode: Option<String>,
    /// Workspace-relative file path (used by `mode="file"` and `mode="skeleton"`).
    pub rel_path: Option<String>,
    /// Symbol name, `Type::method`, or `path.rs:START-END` query (used by `symbol`, `body`, `range`, `callers`, `thin_slice`).
    pub query: Option<String>,
    /// Number of inline source lines `±N` to attach to semantic hits (defaults to 3).
    pub context_lines: Option<u32>,
    /// Producer def-use hop depth for `thin_slice` (defaults to 1, expandable up to 4).
    pub depth: Option<u32>,
    /// Maximum lines returned by `mode="body"` or `mode="range"` (defaults to 250).
    pub max_lines: Option<usize>,
    /// Optional maximum byte slice for `mode="file"` (defaults to 32 KiB).
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EditInFrameInput {
    /// Workspace-relative file path inside the task's contracted `write_footprint`.
    pub rel_path: String,
    /// Full UTF-8 replacement content for the file.
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifyInput {
    /// Command and arguments to execute inside the confined CoW slot.
    pub command: Vec<String>,
    /// Optional timeout in seconds (clamped to the capability's `max_duration_secs`).
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AdmitInput {
    /// Stage identifier being admitted.
    pub stage_id: String,
    /// Candidate tree hash bound to the admission decision.
    pub candidate_tree_hash: String,
    /// Optional approved Human Gate ID when required by policy.
    pub human_gate_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CheckpointInput {
    /// Structured summary of task progress.
    pub summary: String,
    /// Idempotency key for checkpoint recording.
    pub idempotency_key: String,
}

/// Authoritative per-task Object-Capability MCP server handler (`OCap-ACI` Block 6).
///
/// Tool visibility (`list_tools`) and execution authorization (`call_tool`) derive EXCLUSIVELY
/// from the bound socket's `cap_token` — never from caller-supplied role hints.
#[derive(Clone)]
pub struct OcapMcpHandler {
    cap_token: Arc<CapToken>,
    slot: Arc<SlotHandle>,
    engine: Option<KernelEngine>,
    fact_store: Option<StackedFactStore>,
    radar_policy: RadarPolicy,
    otel: OtelTraceWriter,
    quant_guard: Arc<QuantitativeGuard>,
    sandbox_mode: SandboxMode,
    require_human_gate_for_admit: bool,
}

impl OcapMcpHandler {
    pub fn new(
        cap_token: CapToken,
        slot: SlotHandle,
        engine: Option<KernelEngine>,
        otel: OtelTraceWriter,
        sandbox_mode: SandboxMode,
        require_human_gate_for_admit: bool,
    ) -> Self {
        let quant_guard = Arc::new(QuantitativeGuard::from_token(&cap_token));
        Self {
            cap_token: Arc::new(cap_token),
            slot: Arc::new(slot),
            engine,
            fact_store: None,
            radar_policy: RadarPolicy::default(),
            otel,
            quant_guard,
            sandbox_mode,
            require_human_gate_for_admit,
        }
    }

    /// Attaches an `S-Glean` `StackedFactStore` enabling sub-ms semantic Pull Lens queries
    /// (`symbol`, `body`, `range`, `callers ±3L`, `skeleton`, `thin_slice`, `diff_sketch`).
    pub fn with_fact_store(mut self, fact_store: StackedFactStore) -> Self {
        self.fact_store = Some(fact_store);
        self
    }

    /// Attaches the repository's declarative `RadarPolicy` for instant `edit_in_frame` feedback.
    pub fn with_radar_policy(mut self, radar_policy: RadarPolicy) -> Self {
        self.radar_policy = radar_policy;
        self
    }

    pub fn cap_token(&self) -> &CapToken {
        &self.cap_token
    }

    fn build_allowed_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        let mut tools = Vec::new();
        for tool in &self.cap_token.allowed_tools {
            let spec = match tool {
                ToolName::Lens => Tool::new(
                    ToolName::Lens.as_str(),
                    "Unified Pull Lens (file | symbol | body | range | callers +-3L | skeleton | thin_slice | diff_sketch) confined to authorized read_roots and denying held-out oracles.",
                    schema_for_input::<LensInput>()
                        .map_err(|e| ErrorData::internal_error(e, None))?,
                ),
                ToolName::EditInFrame => Tool::new(
                    ToolName::EditInFrame.as_str(),
                    "Write a file strictly inside the task's contracted Separation-Logic write_footprint.",
                    schema_for_input::<EditInFrameInput>()
                        .map_err(|e| ErrorData::internal_error(e, None))?,
                ),
                ToolName::Verify => Tool::new(
                    ToolName::Verify.as_str(),
                    "Run a confined verification command inside the task's CoW slot.",
                    schema_for_input::<VerifyInput>()
                        .map_err(|e| ErrorData::internal_error(e, None))?,
                ),
                ToolName::Admit => Tool::new(
                    ToolName::Admit.as_str(),
                    "Record an admission decision for a verified candidate tree hash (Verifier/Coordinator only).",
                    schema_for_input::<AdmitInput>()
                        .map_err(|e| ErrorData::internal_error(e, None))?,
                ),
                ToolName::Checkpoint => Tool::new(
                    ToolName::Checkpoint.as_str(),
                    "Emit a structured progress checkpoint into the run telemetry stream.",
                    schema_for_input::<CheckpointInput>()
                        .map_err(|e| ErrorData::internal_error(e, None))?,
                ),
            };
            tools.push(spec);
        }
        Ok(tools)
    }

    fn handle_lens(&self, input: LensInput) -> OrcaResult<serde_json::Value> {
        let mode = input.mode.as_deref().unwrap_or("file");
        let ctx_lines = input.context_lines.unwrap_or(DEFAULT_INLINE_CONTEXT_LINES);

        match mode {
            "file" => {
                let raw_path = input.rel_path.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='file' requires 'rel_path'".to_string())
                })?;
                ContextualGuard::check_read(&self.cap_token, raw_path)?;
                let norm = normalize_rel_path(raw_path)?;
                let full_path = self.slot.slot_root.join(&norm);
                let bytes = fs::read(&full_path)
                    .map_err(|e| OrcaError::NotFound(format!("cannot read '{norm}': {e}")))?;
                let limit = input.max_bytes.unwrap_or(DEFAULT_LENS_MAX_BYTES);
                let truncated = bytes.len() > limit;
                let slice = if truncated { &bytes[..limit] } else { &bytes };
                let content = String::from_utf8_lossy(slice).into_owned();
                Ok(serde_json::json!({
                    "mode": "file",
                    "path": norm,
                    "bytes": bytes.len(),
                    "truncated": truncated,
                    "content": content,
                }))
            }
            "skeleton" => {
                let raw_path = input.rel_path.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='skeleton' requires 'rel_path'".to_string())
                })?;
                ContextualGuard::check_read(&self.cap_token, raw_path)?;
                let norm = normalize_rel_path(raw_path)?;
                let store = self.require_fact_store()?;
                let skeleton = store.hierarchical_skeleton(&norm)?;
                Ok(serde_json::json!({
                    "mode": "skeleton",
                    "path": norm,
                    "line_count": skeleton.len(),
                    "skeleton": skeleton,
                }))
            }
            "symbol" => {
                let q = input.query.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='symbol' requires 'query'".to_string())
                })?;
                let store = self.require_fact_store()?;
                let raw_matches = store.lookup_symbol(q, 10)?;
                let mut authorized = Vec::new();
                for node in raw_matches {
                    if self.cap_token.can_read(&node.rel_path).unwrap_or(false) {
                        let snippet = read_inline_snippet(
                            store.active_source_root(),
                            &node.rel_path,
                            node.start_line,
                            ctx_lines,
                        );
                        authorized.push(serde_json::json!({
                            "symbol_id": node.symbol_id,
                            "qualified_name": node.qualified_name,
                            "rel_path": node.rel_path,
                            "node_class": node.node_class,
                            "node_subkind": node.node_subkind,
                            "signature": node.signature,
                            "start_line": node.start_line,
                            "end_line": node.end_line,
                            "provenance": node.provenance,
                            "inline_snippet": snippet,
                        }));
                    }
                }
                if authorized.is_empty() {
                    return Ok(serde_json::json!({
                        "mode": "symbol",
                        "status": "no_confident_match",
                        "query": q,
                        "matches": [],
                    }));
                }
                Ok(serde_json::json!({
                    "mode": "symbol",
                    "status": "ok",
                    "query": q,
                    "matches": authorized,
                }))
            }
            "body" => {
                let q = input.query.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='body' requires 'query'".to_string())
                })?;
                let max_lines = input.max_lines.unwrap_or(DEFAULT_LENS_MAX_LINES);
                let store = self.require_fact_store()?;
                let raw_matches = store.lookup_symbol(q, 5)?;
                let mut authorized = Vec::new();
                for node in raw_matches {
                    if self.cap_token.can_read(&node.rel_path).unwrap_or(false) {
                        let (eff_start, eff_end, total_file_lines, truncated, body) =
                            read_line_range(
                                store.active_source_root(),
                                &node.rel_path,
                                node.start_line,
                                node.end_line,
                                max_lines,
                            )?;
                        authorized.push(serde_json::json!({
                            "symbol_id": node.symbol_id,
                            "qualified_name": node.qualified_name,
                            "rel_path": node.rel_path,
                            "start_line": eff_start,
                            "end_line": eff_end,
                            "total_file_lines": total_file_lines,
                            "truncated": truncated,
                            "body": body,
                        }));
                    }
                }
                if authorized.is_empty() {
                    return Ok(serde_json::json!({
                        "mode": "body",
                        "status": "no_confident_match",
                        "query": q,
                        "matches": [],
                    }));
                }
                Ok(serde_json::json!({
                    "mode": "body",
                    "status": "ok",
                    "query": q,
                    "matches": authorized,
                }))
            }
            "range" => {
                let q = input.query.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='range' requires 'query'".to_string())
                })?;
                let max_lines = input.max_lines.unwrap_or(DEFAULT_LENS_MAX_LINES);
                let (rel_path, start, end) = parse_range_query(q)?;
                ContextualGuard::check_read(&self.cap_token, &rel_path)?;
                let norm = normalize_rel_path(&rel_path)?;
                let source_root = self
                    .fact_store
                    .as_ref()
                    .map(|s| s.active_source_root())
                    .unwrap_or(self.slot.slot_root.as_path());
                let (eff_start, eff_end, total_file_lines, truncated, content) =
                    read_line_range(source_root, &norm, start, end, max_lines)?;
                Ok(serde_json::json!({
                    "mode": "range",
                    "status": "ok",
                    "rel_path": norm,
                    "start_line": eff_start,
                    "end_line": eff_end,
                    "total_file_lines": total_file_lines,
                    "truncated": truncated,
                    "content": content,
                }))
            }
            "callers" => {
                let q = input.query.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='callers' requires 'query'".to_string())
                })?;
                let store = self.require_fact_store()?;
                let raw_hits = store.find_callers_inline(q, ctx_lines, 25)?;
                let authorized: Vec<_> = raw_hits
                    .into_iter()
                    .filter(|h| self.cap_token.can_read(&h.rel_path).unwrap_or(false))
                    .collect();
                if authorized.is_empty() {
                    return Ok(serde_json::json!({
                        "mode": "callers",
                        "status": "no_confident_match",
                        "query": q,
                        "context_lines": ctx_lines,
                        "hits": [],
                    }));
                }
                Ok(serde_json::json!({
                    "mode": "callers",
                    "status": "ok",
                    "query": q,
                    "context_lines": ctx_lines,
                    "hits": authorized,
                }))
            }
            "thin_slice" => {
                let q = input.query.as_deref().ok_or_else(|| {
                    OrcaError::Validation("lens mode='thin_slice' requires 'query'".to_string())
                })?;
                let depth = input.depth.unwrap_or(1);
                let store = self.require_fact_store()?;
                let node = store
                    .lookup_symbol(q, 10)?
                    .into_iter()
                    .find(|n| self.cap_token.can_read(&n.rel_path).unwrap_or(false));
                let Some(target) = node else {
                    return Ok(serde_json::json!({
                        "mode": "thin_slice",
                        "status": "no_confident_match",
                        "query": q,
                    }));
                };
                let src = fs::read_to_string(store.active_source_root().join(&target.rel_path))?;
                let slice = compute_thin_slice(&src, &target, depth);
                Ok(serde_json::json!({
                    "mode": "thin_slice",
                    "status": "ok",
                    "slice": slice,
                }))
            }
            "diff_sketch" => {
                let store = self.require_fact_store()?;
                let sketch = store.compute_semantic_diff_sketch("base", "overlay")?;
                // Filter touched_files & public_api_changes strictly to readable paths.
                let readable_changes: Vec<_> = sketch
                    .public_api_changes
                    .into_iter()
                    .filter(|c| self.cap_token.can_read(&c.rel_path).unwrap_or(false))
                    .collect();
                Ok(serde_json::json!({
                    "mode": "diff_sketch",
                    "schema": sketch.schema,
                    "early_cutoff_crates": sketch.early_cutoff_crates,
                    "invalidated_crates": sketch.invalidated_crates,
                    "public_api_changes": readable_changes,
                    "coverage_gaps": sketch.coverage_gaps,
                }))
            }
            other => Err(OrcaError::Validation(format!(
                "unsupported lens mode '{other}': expected file|symbol|body|range|callers|skeleton|thin_slice|diff_sketch"
            ))),
        }
    }

    fn require_fact_store(&self) -> OrcaResult<&StackedFactStore> {
        self.fact_store.as_ref().ok_or_else(|| {
            OrcaError::Validation(
                "semantic lens query requested, but no S-Glean StackedFactStore is attached to this socket".to_string(),
            )
        })
    }

    async fn dispatch_tool(
        &self,
        tool_name_str: &str,
        args_val: serde_json::Value,
    ) -> OrcaResult<serde_json::Value> {
        let tool = parse_tool_name(tool_name_str).ok_or_else(|| OrcaError::GuardBlocked {
            guard: "contextual".to_string(),
            reason: format!("unknown tool '{tool_name_str}'"),
        })?;

        // Class 2 Guard: Authoritative role & tool capability check.
        ContextualGuard::check_tool(&self.cap_token, tool)?;

        match tool {
            ToolName::Lens => {
                let input: LensInput = serde_json::from_value(args_val)?;
                // Class 1 Guard: Quantitative call & TTL check.
                self.quant_guard.check_and_consume(0, now_epoch_ms())?;
                self.handle_lens(input)
            }
            ToolName::EditInFrame => {
                let input: EditInFrameInput = serde_json::from_value(args_val)?;
                let byte_len = input.content.len() as u64;
                // Class 1 Guard: Quantitative call + write byte budget check.
                self.quant_guard
                    .check_and_consume(byte_len, now_epoch_ms())?;
                // Class 2 Guard: Write footprint containment check.
                ContextualGuard::check_write(&self.cap_token, &input.rel_path)?;
                // Class 3 Guard: Qualitative destructive/secret content check.
                QualitativeGuard::inspect_text("edit_in_frame.content", &input.content)?;

                let norm = normalize_rel_path(&input.rel_path)?;
                let full_path = self.slot.slot_root.join(&norm);
                if let Some(parent) = full_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&full_path, input.content.as_bytes())?;

                // SWE-agent ACI Rule #2 (Edit-with-Instant-Feedback):
                // Immediate lossless `ra_ap_syntax` parse + policy-configured static radar check (< 5 ms).
                let (syntax_ok, parse_error_count, radar_blocking_count, radar_messages) =
                    if norm.ends_with(".rs") {
                        let parsed = orca_intel::parse_rust_file("slot", &norm, &input.content);
                        let radar =
                            orca_verify::scan_source(&norm, &input.content, &self.radar_policy);
                        let blocking: Vec<String> = radar
                            .iter()
                            .filter(|r| {
                                matches!(
                                    r.severity,
                                    orca_types::FindingSeverity::P0 | orca_types::FindingSeverity::P1
                                )
                            })
                            .map(|r| format!("[{:?}] L{}: {}", r.severity, r.line, r.message))
                            .collect();
                        (
                            parsed.parse_error_count == 0,
                            parsed.parse_error_count,
                            blocking.len(),
                            blocking,
                        )
                    } else {
                        (true, 0, 0, Vec::new())
                    };

                Ok(serde_json::json!({
                    "path": norm,
                    "bytes_written": byte_len,
                    "sha256": sha256_str(&input.content),
                    "syntax_ok": syntax_ok,
                    "parse_error_count": parse_error_count,
                    "radar_blocking_count": radar_blocking_count,
                    "radar_feedback": radar_messages,
                }))
            }
            ToolName::Verify => {
                let input: VerifyInput = serde_json::from_value(args_val)?;
                self.quant_guard.check_and_consume(0, now_epoch_ms())?;
                QualitativeGuard::inspect_command(&input.command)?;

                let Some((program, args)) = input.command.split_first() else {
                    return Err(OrcaError::Validation("command cannot be empty".to_string()));
                };
                let timeout_secs = input
                    .timeout_secs
                    .unwrap_or(30)
                    .min(self.cap_token.max_duration_secs);
                let env = HermeticBuildEnv::for_slot(&self.slot, true);
                let policy = SandboxPolicy {
                    slot_root: self.slot.slot_root.clone(),
                    tmp_dir: self.slot.tmp_dir.clone(),
                    write_footprint: self.cap_token.write_roots.clone(),
                    denied_read_prefixes: self.cap_token.denied_read_prefixes.clone(),
                    allow_network: false,
                    timeout_secs,
                    mode: self.sandbox_mode,
                };
                let out = run_sandboxed_command(&policy, program, args, &env.env_vars).await?;
                Ok(serde_json::json!({
                    "exit_code": out.exit_code,
                    "passed": out.exit_code == 0,
                    "confinement_tier": out.confinement_tier,
                    "duration_ms": out.duration_ms,
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                }))
            }
            ToolName::Admit => {
                let input: AdmitInput = serde_json::from_value(args_val)?;
                self.quant_guard.check_and_consume(0, now_epoch_ms())?;

                if self.require_human_gate_for_admit {
                    let engine = self.engine.as_ref().ok_or_else(|| {
                        OrcaError::HumanGateError(
                            "human gate required for admit, but no KernelEngine attached"
                                .to_string(),
                        )
                    })?;
                    let gate_id = input.human_gate_id.as_deref().ok_or_else(|| {
                        OrcaError::HumanGateError(
                            "human_gate_id is required to invoke admit under active policy"
                                .to_string(),
                        )
                    })?;
                    let action_hash = sha256_str(&format!(
                        "admit:{}:{}",
                        input.stage_id, input.candidate_tree_hash
                    ));
                    // Class 4 Guard: Action-hash & expiry-bound Human Gate check.
                    HumanGateGuard::verify_approved(engine, gate_id, &action_hash)?;
                }

                Ok(serde_json::json!({
                    "admitted": true,
                    "stage_id": input.stage_id,
                    "candidate_tree_hash": input.candidate_tree_hash,
                }))
            }
            ToolName::Checkpoint => {
                let input: CheckpointInput = serde_json::from_value(args_val)?;
                self.quant_guard.check_and_consume(0, now_epoch_ms())?;
                QualitativeGuard::inspect_text("checkpoint.summary", &input.summary)?;

                Ok(serde_json::json!({
                    "checkpointed": true,
                    "idempotency_key": input.idempotency_key,
                    "summary": input.summary,
                }))
            }
        }
    }
}

impl ServerHandler for OcapMcpHandler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("orca-kernel-ocap-mcp", "0.1.0"))
            .with_instructions(format!(
                "Authoritative OCap MCP socket for role {:?}, task '{}'.",
                self.cap_token.role, self.cap_token.task_id
            ))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let tools = self.build_allowed_tools()?;
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let start_ms = now_epoch_ms();
        let tool_name = request.name.to_string();
        let role_str = format!("{:?}", self.cap_token.role);
        let args_val = match request.arguments {
            Some(map) => serde_json::Value::Object(map),
            None => serde_json::Value::Object(serde_json::Map::new()),
        };

        match self.dispatch_tool(&tool_name, args_val).await {
            Ok(result_json) => {
                let _ = self.otel.record_tool_span(
                    &self.cap_token.run_id,
                    &self.cap_token.task_id,
                    &role_str,
                    &tool_name,
                    start_ms,
                    true,
                    None,
                    None,
                );
                let text = serde_json::to_string(&result_json).unwrap_or_else(|_| "{}".to_string());
                Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into())
            }
            Err(err) => {
                let guard_tag = match &err {
                    OrcaError::GuardBlocked { guard, .. } => Some(guard.as_str()),
                    OrcaError::HumanGateError(_) => Some("human_gate"),
                    OrcaError::CapabilityViolation(_) => Some("contextual"),
                    OrcaError::SandboxViolation(_) => Some("sandbox"),
                    _ => None,
                };
                let _ = self.otel.record_tool_span(
                    &self.cap_token.run_id,
                    &self.cap_token.task_id,
                    &role_str,
                    &tool_name,
                    start_ms,
                    false,
                    guard_tag,
                    Some(err.to_string()),
                );
                Err(ErrorData::invalid_params(err.to_string(), None))
            }
        }
    }
}

/// Running per-task Unix Domain Socket MCP server with RAII socket file cleanup.
pub struct OcapSocketServer {
    socket_path: PathBuf,
    accept_task: JoinHandle<()>,
}

impl OcapSocketServer {
    /// Binds a dedicated Unix Domain Socket for `handler`, checking macOS `sun_path` bounds.
    pub fn bind(socket_path: impl AsRef<Path>, handler: OcapMcpHandler) -> OrcaResult<Self> {
        let path = socket_path.as_ref().to_path_buf();
        let path_len = path.as_os_str().len();
        if path_len > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(OrcaError::Validation(format!(
                "unix socket path length ({path_len} bytes) exceeds safe limit ({MAX_UNIX_SOCKET_PATH_BYTES}): {}",
                path.display()
            )));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = fs::remove_file(&path);
        }

        let listener = UnixListener::bind(&path).map_err(|e| {
            OrcaError::Io(format!("failed to bind Unix socket {}: {e}", path.display()))
        })?;

        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _addr)) = listener.accept().await {
                let conn_handler = handler.clone();
                tokio::spawn(async move {
                    if let Ok(running) = conn_handler.serve(stream).await {
                        let _ = running.waiting().await;
                    }
                });
            }
        });

        Ok(Self {
            socket_path: path,
            accept_task,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Cleanly aborts the accept loop and unlinks the Unix socket file.
    pub fn shutdown(self) {
        self.accept_task.abort();
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for OcapSocketServer {
    fn drop(&mut self) {
        self.accept_task.abort();
        let _ = fs::remove_file(&self.socket_path);
    }
}

/// Connects a real `rmcp` client over a Unix Domain Socket to an `OcapSocketServer`.
pub async fn connect_ocap_client(
    socket_path: &Path,
    client_name: &str,
) -> OrcaResult<RunningService<RoleClient, ClientConfig>> {
    let stream = UnixStream::connect(socket_path).await.map_err(|e| {
        OrcaError::Io(format!(
            "failed to connect to OCap Unix socket {}: {e}",
            socket_path.display()
        ))
    })?;
    let client_cfg = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new(client_name, env!("CARGO_PKG_VERSION")),
    );
    client_cfg
        .serve(stream)
        .await
        .map_err(|e| OrcaError::Internal(format!("MCP handshake failed: {e}")))
}

fn parse_tool_name(name: &str) -> Option<ToolName> {
    match name {
        "lens" => Some(ToolName::Lens),
        "edit_in_frame" => Some(ToolName::EditInFrame),
        "verify" => Some(ToolName::Verify),
        "admit" => Some(ToolName::Admit),
        "checkpoint" => Some(ToolName::Checkpoint),
        _ => None,
    }
}
