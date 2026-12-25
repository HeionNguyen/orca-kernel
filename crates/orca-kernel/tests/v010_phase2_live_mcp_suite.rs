use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_intel::StackedFactStore;
use orca_kernel::{
    AutoDiscoverConfig, AutoDiscoverMcpHandler, BindStageLeaseRequest, bind_stage_lease,
    connect_ocap_duplex_client, format_role_marker,
};
use orca_types::{DEFAULT_FACTS_DB_PATH, DEFAULT_REPO_POLICY_TOML, OrcaError, OrcaResult, WorkspacePolicy};
use rmcp::model::CallToolRequestParams;
use tempfile::TempDir;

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

fn parse_tool_json(res: &rmcp::model::CallToolResult) -> OrcaResult<serde_json::Value> {
    let text = res
        .content
        .first()
        .and_then(|b| b.as_text())
        .map(|t| t.text.as_str())
        .ok_or_else(|| OrcaError::Internal("expected text block in MCP CallToolResult".into()))?;
    Ok(serde_json::from_str(text)?)
}

fn run_git(dir: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git").current_dir(dir).args(args).output()?;
    if !out.status.success() {
        return Err(OrcaError::Io(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn init_sample_git_repo(repo: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/demo-core/src"))?;
    fs::create_dir_all(repo.join("crates/demo-app/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;
    fs::create_dir_all(repo.join("secret_suite"))?;
    fs::create_dir_all(repo.join(".orca/state"))?;

    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/demo-core\", \"crates/demo-app\"]\n",
    )?;
    fs::write(
        repo.join("crates/demo-core/Cargo.toml"),
        "[package]\nname = \"demo-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/demo-core/src/lib.rs"),
        "pub fn compute_rate(x: u32) -> u32 {\n    let doubled = x * 2;\n    doubled + 1\n}\n\npub fn helper_dup() -> u32 {\n    let tag = 1;\n    let tag = 1;\n    tag\n}\n",
    )?;
    fs::write(
        repo.join("crates/demo-app/Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndemo-core = { path = \"../demo-core\" }\n",
    )?;
    fs::write(
        repo.join("crates/demo-app/src/lib.rs"),
        "pub fn run_app(v: u32) -> u32 {\n    demo_core::compute_rate(v)\n}\n",
    )?;
    fs::write(
        repo.join("held_out_tests/oracle.rs"),
        "pub const SECRET_ORACLE: &str = \"DO_NOT_LEAK\";\n",
    )?;
    fs::write(
        repo.join("secret_suite/hidden.rs"),
        "pub const CUSTOM_SECRET: &str = \"CUSTOM_HELD_OUT\";\n",
    )?;

    let mut pol = WorkspacePolicy::neutral_default();
    pol.project_name = "demo-mcp".to_string();
    pol.topology.held_out_prefixes = vec!["held_out_tests".to_string(), "secret_suite".to_string()];
    fs::write(repo.join(DEFAULT_REPO_POLICY_TOML), pol.to_toml_string()?)?;

    run_git(repo, &["init", "-b", "main"])?;
    run_git(repo, &["config", "user.email", "test@example.com"])?;
    run_git(repo, &["config", "user.name", "Test Bot"])?;
    run_git(repo, &["add", "Cargo.toml", "crates", "held_out_tests", "secret_suite"])?;
    run_git(repo, &["commit", "-m", "init sample repo"])?;
    run_git(repo, &["rev-parse", "HEAD"])
}

fn write_bot_home(dir: &Path, id: &str, name: &str, role_id: &str) -> OrcaResult<()> {
    fs::create_dir_all(dir)?;
    fs::write(
        dir.join("bot.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "id": id,
            "name": name,
            "hostMcpServers": true
        }))?,
    )?;
    fs::write(
        dir.join("SOUL.md"),
        format!("# {name}\n{}\n", format_role_marker(role_id)),
    )?;
    Ok(())
}

#[tokio::test]
async fn phase2_control_bot_cross_repo_lens_and_oracle_secrecy() -> OrcaResult<()> {
    let root = workspace_root()?;
    let packs_dir = root.join("bot-packs");
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let _sha = init_sample_git_repo(&main_repo)?;

    let db_path = main_repo.join(DEFAULT_FACTS_DB_PATH);
    let store = StackedFactStore::open_base(&main_repo, &db_path)?;
    let stats = store.index_workspace()?;
    assert!(stats.files_indexed > 0);

    // 1. `@lead` Control Bot running inside `~/.orca/bots/lead` (NOT repo cwd!):
    //    - Must NOT expose `edit_in_frame` or repo-unbound `verify`.
    //    - CAN query `lens(repo=<main_repo>, mode="symbol"|"callers"|"range")`.
    //    - MUST be blocked from reading both default `held_out_tests` and custom policy `secret_suite`.
    let lead_home = tmp.path().join("bots/lead");
    write_bot_home(&lead_home, "bot-lead", "Lead", "lead")?;
    let lead_handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: lead_home,
        packs_dir: packs_dir.clone(),
        strict_kernel: false,
        explicit_policy: None,
    });
    let lead_client = connect_ocap_duplex_client(lead_handler, "v010-p2-lead").await?;
    let lead_tools: Vec<String> = lead_client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    assert!(lead_tools.contains(&"lens".to_string()));
    assert!(lead_tools.contains(&"admit".to_string()));
    assert!(lead_tools.contains(&"checkpoint".to_string()));
    assert!(!lead_tools.contains(&"edit_in_frame".to_string()));
    assert!(
        !lead_tools.contains(&"verify".to_string()),
        "Control Bot home MUST NOT expose repo-unbound `verify`"
    );

    let sym_res = lead_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "symbol",
                "query": "compute_rate",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let sym_json = parse_tool_json(&sym_res)?;
    assert_eq!(sym_json["status"], "ok");
    assert_eq!(sym_json["matches"][0]["rel_path"], "crates/demo-core/src/lib.rs");

    let callers_res = lead_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "callers",
                "query": "compute_rate",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let callers_json = parse_tool_json(&callers_res)?;
    assert_eq!(callers_json["status"], "ok");
    assert!(
        callers_json["hits"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|h| h["rel_path"] == "crates/demo-app/src/lib.rs")),
        "expected caller in demo-app, got: {callers_json}"
    );

    let denied_default = lead_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "file",
                "rel_path": "held_out_tests/oracle.rs",
            }),
        ))
        .await;
    assert!(denied_default.is_err(), "lead must not read held_out_tests");

    let denied_custom = lead_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "file",
                "rel_path": "secret_suite/hidden.rs",
            }),
        ))
        .await;
    assert!(
        denied_custom.is_err(),
        "lead must not read custom policy held_out_prefixes (`secret_suite`)"
    );
    let _ = lead_client.cancel().await;

    // 2. `@audit` Control Bot (`can_read_held_out = true`) CAN inspect held-out oracles across repos.
    let audit_home = tmp.path().join("bots/audit");
    write_bot_home(&audit_home, "bot-audit", "Audit", "audit")?;
    let audit_handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: audit_home,
        packs_dir,
        strict_kernel: false,
        explicit_policy: None,
    });
    let audit_client = connect_ocap_duplex_client(audit_handler, "v010-p2-audit").await?;
    let audit_secret = audit_client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "file",
                "rel_path": "held_out_tests/oracle.rs",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let audit_json = parse_tool_json(&audit_secret)?;
    assert!(
        audit_json["content"]
            .as_str()
            .is_some_and(|s| s.contains("DO_NOT_LEAK"))
    );
    let _ = audit_client.cancel().await;

    Ok(())
}

#[tokio::test]
async fn phase2_unbound_worktree_resolves_main_repo_facts_db_and_blocks_escape() -> OrcaResult<()> {
    let root = workspace_root()?;
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let _sha = init_sample_git_repo(&main_repo)?;

    // Create a real Git worktree (no `.orca/stage-lease.json` and no `base.facts.db` yet!).
    let worktree = tmp.path().join("wt-worker");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/p2-wt",
            &worktree.to_string_lossy(),
        ],
    )?;

    let outside_dir = tmp.path().join("outside-secret");
    fs::create_dir_all(&outside_dir)?;
    fs::write(outside_dir.join("leak.txt"), "SHOULD_NOT_ESCAPE\n")?;

    let handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: worktree.clone(),
        packs_dir: root.join("bot-packs"),
        strict_kernel: false,
        explicit_policy: None,
    });
    let client = connect_ocap_duplex_client(handler, "v010-p2-wt-unbound").await?;

    // Before indexing, `lens(mode="symbol")` fails cleanly mentioning `orca-kernel index`.
    let before_idx = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "symbol",
                "query": "compute_rate",
            }),
        ))
        .await;
    assert!(before_idx.is_err());

    // Now index `main_repo` into `<main_repo>/.orca/state/base.facts.db` WITHOUT restarting MCP!
    let db_path = main_repo.join(DEFAULT_FACTS_DB_PATH);
    let store = StackedFactStore::open_base(&main_repo, &db_path)?;
    let _ = store.index_workspace()?;

    // Lazy stat reload immediately picks up `main_repo`'s `base.facts.db` inside the child worktree!
    let skel_res = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "skeleton",
                "rel_path": "crates/demo-core/src/lib.rs",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let skel_json = parse_tool_json(&skel_res)?;
    assert_eq!(skel_json["mode"], "skeleton");
    assert!(skel_json["line_count"].as_u64().unwrap_or(0) >= 2);

    let body_res = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "body",
                "query": "compute_rate",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let body_json = parse_tool_json(&body_res)?;
    assert_eq!(body_json["status"], "ok");
    assert!(
        body_json["matches"][0]["body"]
            .as_str()
            .is_some_and(|b| b.contains("let doubled = x * 2;"))
    );

    // Cross-repo escape via `lens(repo=<outside_dir>)` MUST be rejected in confined worktrees!
    let escape_attempt = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": outside_dir.to_string_lossy(),
                "mode": "file",
                "rel_path": "leak.txt",
            }),
        ))
        .await;
    assert!(
        escape_attempt.is_err(),
        "confined worktree MUST reject cross-repo `lens(repo=...)` escape"
    );

    let _ = client.cancel().await;
    Ok(())
}

#[tokio::test]
async fn phase2_worker_lease_surgical_edit_in_frame_with_instant_cst_feedback() -> OrcaResult<()> {
    let root = workspace_root()?;
    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let base_sha = init_sample_git_repo(&main_repo)?;

    let db_path = main_repo.join(DEFAULT_FACTS_DB_PATH);
    let store = StackedFactStore::open_base(&main_repo, &db_path)?;
    let _ = store.index_workspace()?;

    let worktree = tmp.path().join("wt-surgical");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/p2-surgical",
            &worktree.to_string_lossy(),
        ],
    )?;

    let _ = bind_stage_lease(&BindStageLeaseRequest {
        repo_root: main_repo.clone(),
        worktree_root: worktree.clone(),
        run_id: "run-p2-surgical".to_string(),
        stage_id: "stage-core".to_string(),
        pack_id: "core".to_string(),
        base_sha,
        write_footprint: vec!["crates/demo-core".to_string()],
        ttl_secs: 3600,
        ledger_path: None,
        facts_db_path: None, // Intentionally None to verify fallback to main_repo base.facts.db!
        explicit_policy: None,
    })?;

    let handler = AutoDiscoverMcpHandler::new(AutoDiscoverConfig {
        cwd: worktree.clone(),
        packs_dir: root.join("bot-packs"),
        strict_kernel: false,
        explicit_policy: None,
    });
    let client = connect_ocap_duplex_client(handler, "v010-p2-surgical").await?;

    // 1. Surgical hunk edit succeeds, preserves surrounding code, and returns clean CST/Radar feedback!
    let edit_ok = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/demo-core/src/lib.rs",
                "edits": [
                    {
                        "old_text": "let doubled = x * 2;",
                        "new_text": "let doubled = x * 3;"
                    }
                ]
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let edit_ok_json = parse_tool_json(&edit_ok)?;
    assert_eq!(edit_ok_json["mode"], "surgical_edits");
    assert_eq!(edit_ok_json["edits_applied"], 1);
    assert_eq!(edit_ok_json["syntax_ok"], true);
    assert_eq!(edit_ok_json["radar_blocking_count"], 0);
    let updated_src = fs::read_to_string(worktree.join("crates/demo-core/src/lib.rs"))?;
    assert!(updated_src.contains("let doubled = x * 3;"));
    assert!(updated_src.contains("pub fn helper_dup()"));

    // 2. Surgical edit introducing `.unwrap()` immediately surfaces P0 CST Radar feedback (<5ms)!
    let edit_panic = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/demo-core/src/lib.rs",
                "edits": [
                    {
                        "old_text": "doubled + 1",
                        "new_text": "Some(doubled + 1).unwrap()"
                    }
                ]
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let edit_panic_json = parse_tool_json(&edit_panic)?;
    assert_eq!(edit_panic_json["syntax_ok"], true);
    assert_eq!(edit_panic_json["radar_blocking_count"], 1);
    assert!(
        edit_panic_json["radar_feedback"][0]
            .as_str()
            .is_some_and(|s| s.contains("unwrap"))
    );

    // 3. Fail-closed on ambiguous `old_text` (matches twice in `helper_dup`).
    let snapshot_before = fs::read_to_string(worktree.join("crates/demo-core/src/lib.rs"))?;
    let ambiguous = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/demo-core/src/lib.rs",
                "edits": [
                    {
                        "old_text": "let tag = 1;",
                        "new_text": "let tag = 2;"
                    }
                ]
            }),
        ))
        .await;
    assert!(ambiguous.is_err(), "ambiguous old_text MUST fail closed");
    assert_eq!(
        fs::read_to_string(worktree.join("crates/demo-core/src/lib.rs"))?,
        snapshot_before
    );

    // 4. Fail-closed on missing `old_text` and mutually-exclusive `content` + `edits`.
    let missing = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/demo-core/src/lib.rs",
                "edits": [{ "old_text": "NONEXISTENT_SNIPPET", "new_text": "x" }]
            }),
        ))
        .await;
    assert!(missing.is_err());

    let both = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/demo-core/src/lib.rs",
                "content": "pub fn x() {}\n",
                "edits": [{ "old_text": "a", "new_text": "b" }]
            }),
        ))
        .await;
    assert!(both.is_err());

    // 5. Out-of-frame surgical edit MUST be rejected before touching disk!
    let out_of_frame = client
        .call_tool(tool_req(
            "edit_in_frame",
            serde_json::json!({
                "rel_path": "crates/demo-app/src/lib.rs",
                "edits": [{ "old_text": "demo_core::compute_rate(v)", "new_text": "0" }]
            }),
        ))
        .await;
    assert!(out_of_frame.is_err());

    // 6. Confined worker STILL has automatic `base.facts.db` fallback and cannot escape via `repo`.
    let sym_in_wt = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "mode": "symbol",
                "query": "compute_rate",
            }),
        ))
        .await
        .map_err(|e| OrcaError::Internal(e.to_string()))?;
    let sym_in_wt_json = parse_tool_json(&sym_in_wt)?;
    assert_eq!(sym_in_wt_json["status"], "ok");

    let wt_escape = client
        .call_tool(tool_req(
            "lens",
            serde_json::json!({
                "repo": main_repo.to_string_lossy(),
                "mode": "file",
                "rel_path": "Cargo.toml",
            }),
        ))
        .await;
    assert!(
        wt_escape.is_err(),
        "bound worker MUST NOT escape worktree via `lens(repo=...)`"
    );

    let _ = client.cancel().await;
    Ok(())
}
