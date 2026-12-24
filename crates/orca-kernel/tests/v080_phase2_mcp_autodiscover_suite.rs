use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_kernel::{
    AutoDiscoverConfig, AutoDiscoverMcpHandler, BindStageLeaseRequest, ResolvedMcpContextKind,
    bind_stage_lease, connect_ocap_duplex_client, connect_ocap_stdio_process, format_role_marker,
    unbind_stage_lease,
};
use orca_types::{
    DEFAULT_STAGE_LEASE_PATH, OrcaError, OrcaResult, RoleKind, StageLease,
};
use rmcp::model::CallToolRequestParams;
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn workspace_root() -> OrcaResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| OrcaError::Internal("cannot resolve workspace root".into()))
}

fn tool_req(name: &'static str, val: serde_json::Value) -> CallToolRequestParams {
    let req = CallToolRequestParams::new(name);
    match val {
        serde_json::Value::Object(map) => req.with_arguments(map),
        _ => req,
    }
}

#[tokio::test]
async fn phase2_worker_lease_enforces_frame_held_out_and_fail_closed_on_tamper() -> OrcaResult<()> {
    let root = workspace_root()?;
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let worktree = tmp.path().join("wt-backend");
    let nested_cwd = worktree.join("crates/backend/src");

    fs::create_dir_all(main_repo.join(".orca/state"))?;
    fs::create_dir_all(&nested_cwd)?;
    fs::create_dir_all(worktree.join("crates/other/src"))?;
    fs::create_dir_all(worktree.join("held_out_tests"))?;
    fs::write(nested_cwd.join("lib.rs"), "pub fn init() -> u32 { 1 }\n")?;
    fs::write(
        worktree.join("crates/other/src/lib.rs"),
        "pub fn untouched() -> u32 { 2 }\n",
    )?;
    fs::write(
        worktree.join("held_out_tests/secret.rs"),
        "pub const SECRET: u32 = 42;\n",
    )?;

    // 1. Bind a signed StageLease via library API.
    let (lease_path, lease) = bind_stage_lease(&BindStageLeaseRequest {
        repo_root: main_repo.clone(),
        worktree_root: worktree.clone(),
        run_id: "run-p2".to_string(),
        stage_id: "stage-be".to_string(),
        pack_id: "backend".to_string(),
        base_sha: "abc1234".to_string(),
        write_footprint: vec!["crates/backend".to_string()],
        ttl_secs: 3600,
        ledger_path: None,
        facts_db_path: None,
        explicit_policy: None,
    })?;
    assert!(lease_path.is_file());
    assert_eq!(lease.role, RoleKind::Worker);

    // 2. Connect MCP client from a NESTED subdirectory inside worktree (upward auto-discovery!).
    let handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: nested_cwd.clone(),
        packs_dir: root.join("bot-packs"),
        strict_kernel: false,
        explicit_policy: None,
    });
    let (kind, _) = handler.resolve_handler()?;
    assert!(matches!(
        kind,
        ResolvedMcpContextKind::WorkerLease {
            role: RoleKind::Worker,
            ..
        }
    ));

    let client = connect_ocap_duplex_client(handler, "p2-worker").await?;
    let tools = client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert!(names.contains(&"lens".to_string()));
    assert!(names.contains(&"edit_in_frame".to_string()));
    assert!(!names.contains(&"admit".to_string()));

    // In-frame edit succeeds!
    let ok_edit = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/backend/src/lib.rs",
                "content": "pub fn init() -> u32 { 77 }\n",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    assert!(ok_edit.is_error != Some(true));
    assert_eq!(
        fs::read_to_string(nested_cwd.join("lib.rs"))?,
        "pub fn init() -> u32 { 77 }\n"
    );

    // Out-of-frame edit MUST be rejected!
    let bad_edit = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/other/src/lib.rs",
                "content": "pub fn hacked() {}\n",
            }),
        ))
        .await;
    assert!(bad_edit.is_err());

    // Reading held_out_tests MUST be rejected!
    let bad_read = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "file",
                "rel_path": "held_out_tests/secret.rs",
            }),
        ))
        .await;
    assert!(bad_read.is_err());

    // 3. Tamper 1 byte in `.orca/stage-lease.json` -> MUST FAIL CLOSED immediately on next call!
    let mut tampered: StageLease = serde_json::from_str(&fs::read_to_string(&lease_path)?)?;
    tampered.write_footprint.push("crates/other".to_string());
    fs::write(&lease_path, serde_json::to_vec_pretty(&tampered)?)?;
    let after_tamper_list = client.peer().list_all_tools().await;
    assert!(
        after_tamper_list.is_err(),
        "tampered stage-lease.json MUST fail closed on list_tools"
    );
    let after_tamper_edit = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/backend/src/lib.rs",
                "content": "pub fn init() -> u32 { 999 }\n",
            }),
        ))
        .await;
    assert!(
        after_tamper_edit.is_err(),
        "tampered stage-lease.json MUST fail closed on call_tool"
    );

    let _ = client.cancel().await;
    Ok(())
}

#[tokio::test]
async fn phase2_lazy_reload_detects_stage_bind_and_unbind_without_mcp_restart() -> OrcaResult<()> {
    let root = workspace_root()?;
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let worktree = tmp.path().join("wt-lazy");
    fs::create_dir_all(main_repo.join(".orca/state"))?;
    fs::create_dir_all(worktree.join("crates/ui/src"))?;
    fs::write(
        worktree.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = []\n",
    )?;
    fs::write(worktree.join("crates/ui/src/lib.rs"), "pub fn ui() {}\n")?;

    // Start MCP server BEFORE `.orca/stage-lease.json` exists (simulates `--worktree new-child` race!).
    let handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: worktree.clone(),
        packs_dir: root.join("bot-packs"),
        strict_kernel: false,
        explicit_policy: None,
    });
    let client = connect_ocap_duplex_client(handler, "p2-lazy").await?;

    // Initially unbound -> Read-Only (`lens` only, NO `edit_in_frame`).
    let tools_before = client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let names_before: Vec<String> = tools_before.iter().map(|t| t.name.to_string()).collect();
    assert_eq!(names_before, vec!["lens".to_string()]);

    // Now bind a signed lease while the MCP server is STILL running!
    let _ = bind_stage_lease(&BindStageLeaseRequest {
        repo_root: main_repo,
        worktree_root: worktree.clone(),
        run_id: "run-lazy".to_string(),
        stage_id: "stage-ui".to_string(),
        pack_id: "frontend".to_string(),
        base_sha: "cafebabe".to_string(),
        write_footprint: vec!["crates/ui".to_string()],
        ttl_secs: 3600,
        ledger_path: None,
        facts_db_path: None,
        explicit_policy: None,
    })?;

    // Next MCP call lazily detects the new lease with ZERO restart!
    let tools_bound = client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let names_bound: Vec<String> = tools_bound.iter().map(|t| t.name.to_string()).collect();
    assert!(names_bound.contains(&"edit_in_frame".to_string()));
    assert!(names_bound.contains(&"lens".to_string()));

    let edit_res = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/ui/src/lib.rs",
                "content": "pub fn ui() -> u32 { 1 }\n",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    assert!(edit_res.is_error != Some(true));

    // Unbind lease -> immediately drops `edit_in_frame` back to Read-Only `lens`!
    assert!(unbind_stage_lease(&worktree)?);
    assert!(!worktree.join(DEFAULT_STAGE_LEASE_PATH).exists());
    let tools_after = client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let names_after: Vec<String> = tools_after.iter().map(|t| t.name.to_string()).collect();
    assert_eq!(names_after, vec!["lens".to_string()]);

    let _ = client.cancel().await;
    Ok(())
}

#[tokio::test]
async fn phase2_control_bot_and_unbound_contexts_enforce_zero_direct_mutations() -> OrcaResult<()> {
    let root = workspace_root()?;
    let packs_dir = root.join("bot-packs");
    let tmp = TempDir::new()?;

    // Context 2: Control Bot home folder (`bot.json` + `SOUL.md` with role marker for `backend`).
    // Even though `backend` is a DomainExecutor pack, inside its Control Bot home folder
    // it MUST NOT receive `edit_in_frame` (code edits run strictly in Ephemeral Worker worktrees!).
    let bot_home = tmp.path().join("bots/backend");
    fs::create_dir_all(&bot_home)?;
    fs::write(
        bot_home.join("bot.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "id": "bot-be-1",
            "name": "Backend",
            "hostMcpServers": true
        }))?,
    )?;
    fs::write(
        bot_home.join("SOUL.md"),
        format!("# Backend\n{}\n", format_role_marker("backend")),
    )?;

    let bot_handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: bot_home.clone(),
        packs_dir: packs_dir.clone(),
        strict_kernel: false,
        explicit_policy: None,
    });
    let (bot_kind, _) = bot_handler.resolve_handler()?;
    assert!(matches!(
        bot_kind,
        ResolvedMcpContextKind::ControlBot {
            ref role_pack_id,
            ..
        } if role_pack_id == "backend"
    ));

    let bot_client = connect_ocap_duplex_client(bot_handler, "p2-bot-backend").await?;
    let bot_tools = bot_client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let bot_names: Vec<String> = bot_tools.iter().map(|t| t.name.to_string()).collect();
    assert!(bot_names.contains(&"lens".to_string()));
    assert!(bot_names.contains(&"checkpoint".to_string()));
    assert!(
        !bot_names.contains(&"edit_in_frame".to_string()),
        "Control Bot home MUST NOT expose edit_in_frame"
    );
    let _ = bot_client.cancel().await;

    // Context 2B: Real compiled binary `orca-kernel serve-mcp --auto-discover` spawned over stdio
    // inside `@lead` Control Bot home folder.
    let lead_home = tmp.path().join("bots/lead");
    fs::create_dir_all(&lead_home)?;
    fs::write(
        lead_home.join("bot.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "id": "bot-lead-1",
            "name": "Lead"
        }))?,
    )?;
    fs::write(
        lead_home.join("SOUL.md"),
        format!("# Lead\n{}\n", format_role_marker("lead")),
    )?;

    let mut child = tokio::process::Command::new(orca_bin())
        .args([
            "serve-mcp",
            "--auto-discover",
            "--packs-dir",
            &packs_dir.to_string_lossy(),
        ])
        .current_dir(&lead_home)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| OrcaError::Internal("missing child stdout".into()))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| OrcaError::Internal("missing child stdin".into()))?;
    let lead_client = connect_ocap_stdio_process(stdout, stdin, "p2-stdio-lead").await?;
    let lead_tools = lead_client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let lead_names: Vec<String> = lead_tools.iter().map(|t| t.name.to_string()).collect();
    assert!(lead_names.contains(&"lens".to_string()));
    assert!(lead_names.contains(&"admit".to_string()));
    assert!(!lead_names.contains(&"edit_in_frame".to_string()));
    let _ = lead_client.cancel().await;
    let _ = child.kill().await;
    let _ = child.wait().await;

    // Context 3: CLI `stage bind` rejects `audit` with non-empty `--write-footprint` (Clark-Wilson / Axiom 1).
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let bad_audit_bind = Command::new(orca_bin())
        .args([
            "--run-id",
            "run-bad-audit",
            "stage",
            "bind",
            "--repo",
            &repo.to_string_lossy(),
            "--worktree",
            &repo.to_string_lossy(),
            "--stage",
            "audit-1",
            "--pack",
            "audit",
            "--base-sha",
            "deadbeef",
            "--write-footprint",
            "crates/a",
        ])
        .output()?;
    assert!(
        !bad_audit_bind.status.success(),
        "audit stage bind with write_footprint MUST fail"
    );

    Ok(())
}
