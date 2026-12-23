use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use orca_engine::KernelEngine;
use orca_intel::StackedFactStore;
use orca_kernel::mcp::{OcapMcpHandler, OcapSocketServer};
use orca_kernel::otel::OtelTraceWriter;
use orca_substrate::{SandboxMode, SlotHandle, TreeSnapshot};
use orca_types::{
    CapToken, DEFAULT_HELD_OUT_PREFIX, OrcaError, OrcaResult, ProvisionMethod, RoleKind, ToolName,
    WorkspacePolicy, now_epoch_ms,
};

use crate::cli::telemetry::CliTelemetry;

pub struct ServeMcpArgs {
    pub socket: PathBuf,
    pub repo: PathBuf,
    pub db: Option<PathBuf>,
    pub role: String,
    pub stage: String,
    pub write_footprint: Vec<String>,
    pub denied_read: Vec<String>,
    pub strict_kernel: bool,
    pub max_seconds: Option<u64>,
}

/// Runs `orca-kernel serve-mcp` binding an authoritative per-task OCap Unix Domain Socket MCP server.
pub fn handle_serve_mcp(
    args: ServeMcpArgs,
    explicit_policy: Option<&Path>,
    telemetry: &CliTelemetry,
) -> OrcaResult<()> {
    let (pol, _) = WorkspacePolicy::load_for_repo(&args.repo, explicit_policy)?;
    let role = parse_role_kind(&args.role)?;
    let allowed_tools = ToolName::default_tools_for_role(role);
    let write_roots = if matches!(role, RoleKind::Auditor | RoleKind::Planner) {
        Vec::new()
    } else {
        args.write_footprint
    };
    let denied = if args.denied_read.is_empty() {
        vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
    } else {
        args.denied_read
    };
    let now = now_epoch_ms();
    let cap_token = CapToken::new(
        format!("cli-cap-{}-{now}", args.stage),
        telemetry.run_id.clone(),
        args.stage.clone(),
        role,
        allowed_tools.clone(),
        vec![".".to_string()],
        write_roots,
        denied,
        pol.budgets.pod_max_tool_calls,
        pol.budgets.pod_max_bytes_written,
        300,
        now + 24 * 3600 * 1000,
        None,
    )?;

    let tmp_dir = std::env::temp_dir().join(format!("orca-mcp-{}-{now}", args.stage));
    let target_dir = tmp_dir.join("target");
    fs::create_dir_all(&tmp_dir)?;
    fs::create_dir_all(&target_dir)?;
    let slot = SlotHandle {
        slot_id: format!("mcp-{}", args.stage),
        slot_root: args.repo.clone(),
        target_dir,
        tmp_dir: tmp_dir.clone(),
        provision_method: ProvisionMethod::TreeCopyFallback,
        provision_ms: 0,
        base_snapshot: TreeSnapshot::capture(&args.repo)?,
    };

    let engine = match &telemetry.ledger {
        Some(p) => Some(KernelEngine::open(p)?),
        None => None,
    };
    let trace_path = telemetry
        .trace
        .clone()
        .unwrap_or_else(|| tmp_dir.join("otel.jsonl"));
    let otel = OtelTraceWriter::new(trace_path)?;
    let sandbox_mode = if args.strict_kernel {
        SandboxMode::StrictKernel
    } else {
        SandboxMode::TransactionalAirlock
    };

    let mut handler = OcapMcpHandler::new(cap_token, slot, engine, otel, sandbox_mode, false)
        .with_radar_policy(pol.radar);
    if let Some(db_path) = &args.db {
        let store = StackedFactStore::open_base(&args.repo, db_path)?;
        handler = handler.with_fact_store(store);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| OrcaError::Internal(format!("tokio runtime init failed: {e}")))?;

    let stage_id = args.stage;
    let socket = args.socket;
    let max_seconds = args.max_seconds;
    rt.block_on(async move {
        let server = OcapSocketServer::bind(&socket, handler)?;
        let tools: Vec<&'static str> = allowed_tools.iter().map(|t| t.as_str()).collect();
        let banner = serde_json::json!({
            "status": "listening",
            "socket": server.socket_path().display().to_string(),
            "role": role,
            "stage_id": stage_id,
            "tools": tools,
        });
        println!("{}", serde_json::to_string(&banner)?);
        let _ = std::io::stdout().flush();

        if let Some(secs) = max_seconds {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
        server.shutdown();
        Ok::<(), OrcaError>(())
    })?;

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}

fn parse_role_kind(s: &str) -> OrcaResult<RoleKind> {
    match s {
        "coordinator" | "lead" => Ok(RoleKind::Coordinator),
        "planner" | "ops" => Ok(RoleKind::Planner),
        "worker" | "core" | "backend" | "frontend" => Ok(RoleKind::Worker),
        "verifier" => Ok(RoleKind::Verifier),
        "auditor" | "audit" => Ok(RoleKind::Auditor),
        other => Err(OrcaError::Validation(format!(
            "unsupported role '{other}': expected coordinator|planner|worker|verifier|auditor"
        ))),
    }
}
