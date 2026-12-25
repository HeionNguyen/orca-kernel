use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use orca_engine::KernelEngine;
use orca_kernel::mcp::connect_ocap_stdio_process;
use orca_types::{
    AssumeGuarantee, AssuranceTier, BarrierPolicy, BarrierStatus, ContractIR,
    DEFAULT_HELD_OUT_PREFIX, DeliveryEvidence, ExternalDispatchRecord, ExternalDispatchStatus,
    FrameSpec, ObligationIR, OracleSpec, OrcaError, OrcaResult, StageContract, now_epoch_ms,
};
use rmcp::model::CallToolRequestParams;
use serde_json::json;
use tempfile::TempDir;

fn orca_kernel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn workspace_packs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../bot-packs")
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> OrcaResult<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn git_cmd(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(OrcaError::Io(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) -> OrcaResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn write_mock_orca_cli(
    dir: &Path,
    log_path: &Path,
    reachable: bool,
    enabled_for_new: bool,
) -> OrcaResult<PathBuf> {
    let script_path = dir.join("orca");
    let script = format!(
        r#"#!/bin/sh
set -eu
echo "$*" >> "{log}"
case "${{1:-}}" in
  status)
    printf '{{"id":"local-status","ok":true,"result":{{"target":{{"kind":"local"}},"app":{{"running":{reach},"pid":4242}},"runtime":{{"state":"{rt_state}","reachable":{reach},"runtimeId":"rt-mock-1","appVersion":"0.14.2-mock"}},"graph":{{"state":"{graph_state}"}}}},"_meta":{{"runtimeId":"rt-mock-1"}}}}\n'
    ;;
  bot)
    if [ "${{2:-}}" = "list" ]; then
      printf '{{"id":"req-bots","ok":true,"result":{{"bots":[{{"id":"b1","name":"lead","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b2","name":"core","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b3","name":"backend","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b4","name":"frontend","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b5","name":"audit","agent":"claude","paused":false,"specialty":null,"linked":[]}},{{"id":"b6","name":"ops","agent":"claude","paused":false,"specialty":null,"linked":[]}}]}},"_meta":{{"runtimeId":"rt-mock-1"}}}}\n'
    elif [ "${{2:-}}" = "item" ] && [ "${{3:-}}" = "set" ]; then
      printf '{{"id":"req-item-set","ok":true,"result":{{"status":"needs-you"}},"_meta":{{"runtimeId":"rt-mock-1"}}}}\n'
    else
      echo "unsupported bot subcommand: $*" >&2
      exit 2
    fi
    ;;
  mcp)
    if [ "${{2:-}}" = "list" ]; then
      # Authentic StablyAI Orca `mcp list --json` output: wrapped in RuntimeRpcSuccess, redacting command/args/sharedProcess.
      printf '{{"id":"req-mcp","ok":true,"result":{{"servers":[{{"id":"srv-orca-kernel","name":"orca-kernel","transport":"command","agentsOff":[],"enabledForNewWorkspaces":{enabled_new},"enabledWorkspaceCount":1,"disabledWorkspaceCount":0,"pluginKey":null}}]}},"_meta":{{"runtimeId":"rt-mock-1"}}}}\n'
    else
      echo "unsupported mcp subcommand: $*" >&2
      exit 2
    fi
    ;;
  *)
    echo "unknown mock orca command: $*" >&2
    exit 2
    ;;
esac
"#,
        log = log_path.display(),
        reach = if reachable { "true" } else { "false" },
        rt_state = if reachable { "ready" } else { "not_running" },
        graph_state = if reachable { "ready" } else { "not_running" },
        enabled_new = if enabled_for_new { "true" } else { "false" },
    );
    write_executable_script(&script_path, &script)?;
    Ok(script_path)
}

fn write_fake_orca_user_data_mcp_config(
    user_data_dir: &Path,
    shared_process: bool,
    enabled_for_new: bool,
) -> OrcaResult<()> {
    let tools_dir = user_data_dir.join("mcp-servers/.orca");
    fs::create_dir_all(&tools_dir)?;
    let body = json!({
        "servers": [
            {
                "id": "srv-orca-kernel",
                "name": "orca-kernel",
                "command": "/Users/test/.orca/kernel/bin/orca-kernel",
                "args": ["serve-mcp", "--auto-discover"],
                "sharedProcess": shared_process,
                "agentsOff": [],
                "workspaces": {
                    "later": enabled_for_new,
                    "on": [],
                    "off": []
                }
            }
        ]
    });
    fs::write(
        tools_dir.join("bot-tools.json"),
        serde_json::to_vec_pretty(&body)?,
    )?;
    Ok(())
}

fn setup_fake_orca_bots(bots_dir: &Path) -> OrcaResult<()> {
    for (idx, role) in ["lead", "core", "backend", "frontend", "audit", "ops"]
        .iter()
        .enumerate()
    {
        let bot_dir = bots_dir.join(format!("ui-bot-{role}"));
        fs::create_dir_all(&bot_dir)?;
        let bot_json = json!({
            "id": format!("bot-uuid-{}", idx + 1),
            "name": role,
            "model": "claude-opus-ui-selected"
        });
        fs::write(
            bot_dir.join("bot.json"),
            serde_json::to_vec_pretty(&bot_json)?,
        )?;
        fs::write(bot_dir.join("AGENTS.md"), "# Sacred UI AGENTS.md\n")?;
        fs::write(bot_dir.join("MEMORY.md"), "# Sacred UI MEMORY.md\n")?;
    }
    Ok(())
}

fn setup_fake_kernel_home(kernel_home: &Path) -> OrcaResult<()> {
    let bin_dir = kernel_home.join("bin");
    fs::create_dir_all(&bin_dir)?;
    fs::copy(orca_kernel_bin(), bin_dir.join("orca-kernel"))?;
    copy_dir_recursive(&workspace_packs_dir(), &kernel_home.join("packs"))?;
    Ok(())
}

fn init_phase4_git_repo(repo: &Path, kernel_home: &Path) -> OrcaResult<String> {
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::create_dir_all(repo.join("crates/b/src"))?;
    fs::create_dir_all(repo.join("held_out_tests"))?;

    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    )?;
    fs::write(
        repo.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(
        repo.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 1 }\n")?;
    fs::write(repo.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n")?;
    fs::write(
        repo.join("held_out_tests/check_a.sh"),
        "#!/bin/sh\ngrep -q '42' crates/a/src/lib.rs\n",
    )?;
    // Pure repo `.gitignore` without any `.orca/` noise (`.git/info/exclude` handles `.orca/`).
    fs::write(repo.join(".gitignore"), "target/\n")?;

    git_cmd(repo, &["init", "-b", "main"])?;
    git_cmd(repo, &["config", "user.email", "test@orca-kernel.local"])?;
    git_cmd(repo, &["config", "user.name", "Orca Phase4 Test"])?;

    // Initialize declarative multi-tier policy + lockfile (writes `.orca/` to `.git/info/exclude`).
    let init_pol = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", kernel_home)
        .args([
            "policy",
            "init",
            "--repo",
            &repo.to_string_lossy(),
            "--preset",
            "rust-multi-tier",
        ])
        .output()?;
    assert!(
        init_pol.status.success(),
        "policy init failed: {}",
        String::from_utf8_lossy(&init_pol.stderr)
    );
    let lock_pol = Command::new(orca_kernel_bin())
        .env("ORCA_KERNEL_HOME", kernel_home)
        .args(["policy", "lock", "--repo", &repo.to_string_lossy()])
        .output()?;
    assert!(
        lock_pol.status.success(),
        "policy lock failed: {}",
        String::from_utf8_lossy(&lock_pol.stderr)
    );

    git_cmd(repo, &["add", "."])?;
    git_cmd(repo, &["commit", "-m", "initial phase4 workspace"])?;
    git_cmd(repo, &["rev-parse", "HEAD"])
}

#[tokio::test]
async fn phase4_full_lifecycle_e2e_with_mock_orca_cli_shim() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let orca_bots_dir = tmp.path().join("orca-bots");
    let orca_user_data = tmp.path().join("orca-user-data");
    let worker_skill_dir = tmp.path().join("agents-skills/orca-kernel-worker");
    let mock_bin_dir = tmp.path().join("mock-bin");
    let mock_log = tmp.path().join("mock-orca.log");
    let main_repo = tmp.path().join("repo");
    let wt_a = tmp.path().join("wt-a");
    let unbound_dir = tmp.path().join("unbound");
    fs::create_dir_all(&mock_bin_dir)?;
    fs::create_dir_all(&unbound_dir)?;

    setup_fake_kernel_home(&kernel_home)?;
    setup_fake_orca_bots(&orca_bots_dir)?;
    write_fake_orca_user_data_mcp_config(&orca_user_data, false, true)?;
    let mock_orca = write_mock_orca_cli(&mock_bin_dir, &mock_log, true, true)?;
    let base_sha = init_phase4_git_repo(&main_repo, &kernel_home)?;

    // 1. Sync 6 UI bots (Mode S1) + install worker skill stub.
    let sync_out = Command::new(orca_kernel_bin())
        .args([
            "sync-bots",
            "--packs-dir",
            &kernel_home.join("packs").to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
        ])
        .output()?;
    assert!(
        sync_out.status.success(),
        "sync-bots failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    // Sacred UI files preserved untouched.
    assert_eq!(
        fs::read_to_string(orca_bots_dir.join("ui-bot-lead/AGENTS.md"))?,
        "# Sacred UI AGENTS.md\n"
    );

    // 2. Run `orca-kernel doctor --strict` (with userData enrichment + JSON + text + CLI-only fallback) -> ALL 6 checks PASS!
    let doc_out = Command::new(orca_kernel_bin())
        .args([
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &main_repo.to_string_lossy(),
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
            "--strict",
        ])
        .output()?;
    assert!(
        doc_out.status.success(),
        "doctor --strict failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout)?;
    assert_eq!(doc_json["overall_ok"], true);
    assert_eq!(doc_json["pass_count"], 6);
    assert_eq!(doc_json["warn_count"], 0);
    assert_eq!(doc_json["fail_count"], 0);
    assert_eq!(doc_json["kernel_version"], env!("CARGO_PKG_VERSION"));

    // Verify `orca_cli` extracted real `result.runtime.appVersion` (not "unknown") and `host_mcp` deep enrichment worked.
    let doc_text = Command::new(orca_kernel_bin())
        .args([
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &main_repo.to_string_lossy(),
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
            "--format",
            "text",
        ])
        .output()?;
    assert!(doc_text.status.success());
    let doc_text_str = String::from_utf8_lossy(&doc_text.stdout);
    assert!(doc_text_str.contains("version=0.14.2-mock"));
    assert!(doc_text_str.contains("serve-mcp --auto-discover, sharedProcess=false"));

    // Also verify CLI-only mode (absent userData bot-tools.json) passes cleanly using `orca mcp list --json`.
    let empty_ud = tmp.path().join("empty-user-data");
    fs::create_dir_all(&empty_ud)?;
    let doc_cli_only = Command::new(orca_kernel_bin())
        .args([
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &main_repo.to_string_lossy(),
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &empty_ud.to_string_lossy(),
            "--strict",
        ])
        .output()?;
    assert!(
        doc_cli_only.status.success(),
        "doctor CLI-only mode failed: {}",
        String::from_utf8_lossy(&doc_cli_only.stdout)
    );

    // Verify `adapter orca bots` decodes real `RuntimeRpcSuccess<{ bots: BotRosterEntry[] }>`.
    let bots_out = Command::new(orca_kernel_bin())
        .args([
            "adapter",
            "orca",
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "bots",
        ])
        .output()?;
    assert!(
        bots_out.status.success(),
        "adapter orca bots failed: {}",
        String::from_utf8_lossy(&bots_out.stderr)
    );
    let bots_json: serde_json::Value = serde_json::from_slice(&bots_out.stdout)?;
    assert_eq!(bots_json.as_array().map(Vec::len), Some(6));
    assert!(String::from_utf8_lossy(&doc_text.stdout).contains("[PASS] Host MCP server"));

    // 3. Build ContractIR + open ledger/barrier + create real git worktree + `stage bind` (records external_dispatches).
    let stage_a = StageContract {
        stage_id: "stage-a".to_string(),
        wave_index: 0,
        crate_name: "a".to_string(),
        objective: "Update crate a to return 42".to_string(),
        frame: FrameSpec::new(
            vec!["crates/a".to_string()],
            vec!["crates/a".to_string()],
            vec!["crates/b".to_string()],
            vec![DEFAULT_HELD_OUT_PREFIX.to_string()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec!["clean base".to_string()],
            guarantees: vec!["a() returns 42".to_string()],
        },
        obligations: vec![ObligationIR {
            obligation_id: "obl-a-ho".to_string(),
            description: "held-out check a".to_string(),
            oracle_id: "orc-a-ho".to_string(),
            required: true,
        }],
        oracles: vec![OracleSpec {
            oracle_id: "orc-a-ho".to_string(),
            command: vec![
                "sh".to_string(),
                "held_out_tests/check_a.sh".to_string(),
            ],
            timeout_secs: 15,
            is_held_out: true,
        }],
        tier: AssuranceTier::Tier2Standard,
    };
    let contract = ContractIR::new(
        "slice-p4-e2e".to_string(),
        1,
        base_sha.clone(),
        vec![stage_a],
    )?;
    let contract_path = tmp.path().join("contract.ir.json");
    fs::write(&contract_path, serde_json::to_vec_pretty(&contract)?)?;

    git_cmd(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "worker-p4-a",
            &wt_a.to_string_lossy(),
            &base_sha,
        ],
    )?;

    let ledger_path = main_repo.join(".orca/state/kernel.sqlite");
    let engine = KernelEngine::open(&ledger_path)?;
    engine.create_run("run-p4", &contract.contract_hash())?;
    engine.open_wave_barrier("bar-w0", "run-p4", 0, 1, BarrierPolicy::AllMustPass)?;
    engine.enqueue_task("task-a", "run-p4", "bar-w0", "worker", 10, 3)?;
    assert!(engine.dispatch_next_ready("worker", now_epoch_ms())?.is_some());

    let bind_out = Command::new(orca_kernel_bin())
        .args([
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-p4",
            "stage",
            "bind",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_a.to_string_lossy(),
            "--stage",
            "stage-a",
            "--pack",
            "backend",
            "--base-sha",
            &base_sha,
            "--write-footprint",
            "crates/a",
            "--attempt",
            "1",
            "--external-run-id",
            "orca-run-7",
            "--external-task-id",
            "orca-task-1",
            "--external-dispatch",
            "disp-7",
            "--bot-item",
            "42",
        ])
        .output()?;
    assert!(
        bind_out.status.success(),
        "stage bind failed: {}",
        String::from_utf8_lossy(&bind_out.stderr)
    );
    let dispatches = engine.list_external_dispatches(Some("run-p4"))?;
    assert_eq!(dispatches.len(), 1);
    assert_eq!(dispatches[0].dispatch_key, "run-p4:stage-a:1");
    assert_eq!(dispatches[0].bot_item_number, Some(42));
    assert_eq!(dispatches[0].status, ExternalDispatchStatus::Bound);

    // 4. Live `serve-mcp --auto-discover` over stdio across 3 contexts (WorkerLease, ControlBot, UnboundReadOnly).
    let packs_dir = kernel_home.join("packs");

    // 4a. WorkerLease context -> edit_in_frame inside W_i succeeds, out-of-frame fails.
    let mut worker_child = tokio::process::Command::new(orca_kernel_bin())
        .args([
            "serve-mcp",
            "--auto-discover",
            "--packs-dir",
            &packs_dir.to_string_lossy(),
        ])
        .current_dir(&wt_a)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let w_stdout = worker_child
        .stdout
        .take()
        .ok_or_else(|| OrcaError::Internal("missing worker stdout".into()))?;
    let w_stdin = worker_child
        .stdin
        .take()
        .ok_or_else(|| OrcaError::Internal("missing worker stdin".into()))?;
    let worker_client = connect_ocap_stdio_process(w_stdout, w_stdin, "p4-worker").await?;
    let edit_ok = worker_client
        .peer()
        .call_tool(CallToolRequestParams::new("edit_in_frame").with_arguments(
            json!({
                "rel_path": "crates/a/src/lib.rs",
                "content": "pub fn a() -> u32 { 42 }\n"
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        ))
        .await;
    assert!(edit_ok.is_ok(), "in-frame edit failed: {edit_ok:?}");
    let edit_oof = worker_client
        .peer()
        .call_tool(CallToolRequestParams::new("edit_in_frame").with_arguments(
            json!({
                "rel_path": "crates/b/src/lib.rs",
                "content": "pub fn b() -> u32 { 666 }\n"
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        ))
        .await;
    assert!(edit_oof.is_err(), "out-of-frame edit MUST fail");
    let _ = worker_client.cancel().await;
    let _ = worker_child.kill().await;
    let _ = worker_child.wait().await;

    // 4b. ControlBot context -> zero edit_in_frame exposed.
    let mut bot_child = tokio::process::Command::new(orca_kernel_bin())
        .args([
            "serve-mcp",
            "--auto-discover",
            "--packs-dir",
            &packs_dir.to_string_lossy(),
        ])
        .current_dir(orca_bots_dir.join("ui-bot-lead"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let b_stdout = bot_child
        .stdout
        .take()
        .ok_or_else(|| OrcaError::Internal("missing bot stdout".into()))?;
    let b_stdin = bot_child
        .stdin
        .take()
        .ok_or_else(|| OrcaError::Internal("missing bot stdin".into()))?;
    let bot_client = connect_ocap_stdio_process(b_stdout, b_stdin, "p4-lead").await?;
    let bot_tools = bot_client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Io(e.to_string()))?;
    assert!(
        !bot_tools.iter().any(|t| t.name.as_ref() == "edit_in_frame"),
        "ControlBot MUST NOT expose edit_in_frame"
    );
    let _ = bot_client.cancel().await;
    let _ = bot_child.kill().await;
    let _ = bot_child.wait().await;

    // 4c. UnboundReadOnly context -> only read-only lens exposed.
    let mut unbound_child = tokio::process::Command::new(orca_kernel_bin())
        .args([
            "serve-mcp",
            "--auto-discover",
            "--packs-dir",
            &packs_dir.to_string_lossy(),
        ])
        .current_dir(&unbound_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let u_stdout = unbound_child
        .stdout
        .take()
        .ok_or_else(|| OrcaError::Internal("missing unbound stdout".into()))?;
    let u_stdin = unbound_child
        .stdin
        .take()
        .ok_or_else(|| OrcaError::Internal("missing unbound stdin".into()))?;
    let unbound_client = connect_ocap_stdio_process(u_stdout, u_stdin, "p4-unbound").await?;
    let unbound_tools = unbound_client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Io(e.to_string()))?;
    assert_eq!(unbound_tools.len(), 1);
    assert_eq!(unbound_tools[0].name.as_ref(), "lens");
    let _ = unbound_client.cancel().await;
    let _ = unbound_child.kill().await;
    let _ = unbound_child.wait().await;

    // 5. TCB Airlock `verify-worktree` + barrier settle + `wave integrate`.
    let rc_a = tmp.path().join("receipt-a.json");
    let verify_out = Command::new(orca_kernel_bin())
        .args([
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-p4",
            "verify-worktree",
            "--repo",
            &main_repo.to_string_lossy(),
            "--worktree",
            &wt_a.to_string_lossy(),
            "--stage",
            "stage-a",
            "--contract",
            &contract_path.to_string_lossy(),
            "--base-sha",
            &base_sha,
            "--task-id",
            "task-a",
            "--receipt-out",
            &rc_a.to_string_lossy(),
        ])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-worktree failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert_eq!(engine.get_barrier("bar-w0")?.status, BarrierStatus::Fired);

    let wave_out = Command::new(orca_kernel_bin())
        .args([
            "--run-id",
            "run-p4",
            "wave",
            "integrate",
            "--repo",
            &main_repo.to_string_lossy(),
            "--wave",
            "0",
            "--contract",
            &contract_path.to_string_lossy(),
            "--worktree",
            &format!("stage-a={}", wt_a.display()),
            "--receipt",
            &format!("stage-a={}", rc_a.display()),
        ])
        .output()?;
    assert!(
        wave_out.status.success(),
        "wave integrate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&wave_out.stdout),
        String::from_utf8_lossy(&wave_out.stderr)
    );

    // 6. `deliver prepare` + `adapter orca publish-gate` (`needs-you` card with Verification Dossier).
    let evidence = DeliveryEvidence {
        run_id: "run-p4".to_string(),
        title: "feat(a): update crate a to return 42".to_string(),
        summary: "Update crate a to return 42 via TCB Airlock".to_string(),
        contract_hash: contract.contract_hash(),
        policy_hash: "policy-locked".to_string(),
        in_toto_chain_hash: "tcb-chain-a".to_string(),
        audit_verdict: "approved".to_string(),
        p0_count: 0,
        p1_count: 0,
        touched_crates: vec!["a".to_string()],
        convergence_trace: vec!["round1: V=(0,0,0)".to_string()],
        otel_summary: Some("pass_rate=100%".to_string()),
    };
    let evidence_path = tmp.path().join("delivery-evidence.json");
    let dossier_path = tmp.path().join("dossier.md");
    fs::write(&evidence_path, serde_json::to_vec_pretty(&evidence)?)?;

    let prep_out = Command::new(orca_kernel_bin())
        .args([
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-p4",
            "deliver",
            "prepare",
            "--repo",
            &main_repo.to_string_lossy(),
            "--evidence",
            &evidence_path.to_string_lossy(),
            "--out-dossier",
            &dossier_path.to_string_lossy(),
        ])
        .output()?;
    assert!(
        prep_out.status.success(),
        "deliver prepare failed: {}",
        String::from_utf8_lossy(&prep_out.stderr)
    );
    assert!(dossier_path.is_file());

    let gate_out = Command::new(orca_kernel_bin())
        .args([
            "--ledger",
            &ledger_path.to_string_lossy(),
            "--run-id",
            "run-p4",
            "adapter",
            "orca",
            "--orca-bin",
            &mock_orca.to_string_lossy(),
            "publish-gate",
            "--item",
            "42",
            "--dossier",
            &dossier_path.to_string_lossy(),
            "--question",
            "Approve delivery for run-p4?",
        ])
        .output()?;
    assert!(
        gate_out.status.success(),
        "adapter orca publish-gate failed: {}",
        String::from_utf8_lossy(&gate_out.stderr)
    );
    let mock_invocations = fs::read_to_string(&mock_log)?;
    assert!(
        mock_invocations.contains("bot item set --id 42 --status needs-you --comment-file"),
        "expected needs-you card invocation with --id in mock log: {mock_invocations}"
    );
    assert!(mock_invocations.contains("--option Approve --option Reject --recommended 1"));

    // 7. Crash Recovery: `orca-kernel recover` MUST surface open `active_external_dispatches`!
    let rec_out = Command::new(orca_kernel_bin())
        .args([
            "--ledger",
            &ledger_path.to_string_lossy(),
            "recover",
        ])
        .output()?;
    assert!(rec_out.status.success());
    let rec_json: serde_json::Value = serde_json::from_slice(&rec_out.stdout)?;
    assert_eq!(rec_json["hash_chain_valid"], true);
    let active = rec_json["active_external_dispatches"]
        .as_array()
        .ok_or_else(|| OrcaError::Validation("missing active_external_dispatches".to_string()))?;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["dispatch_key"], "run-p4:stage-a:1");
    assert_eq!(active[0]["bot_item_number"], 42);

    // Release dispatch via `stage unbind --dispatch-key` -> recovery reports 0 active dispatches!
    let unbind_out = Command::new(orca_kernel_bin())
        .args([
            "--ledger",
            &ledger_path.to_string_lossy(),
            "stage",
            "unbind",
            "--worktree",
            &wt_a.to_string_lossy(),
            "--dispatch-key",
            "run-p4:stage-a:1",
        ])
        .output()?;
    assert!(unbind_out.status.success());
    let rec_after = engine.recover_from_ledger()?;
    assert!(rec_after.hash_chain_valid);
    assert!(rec_after.active_external_dispatches.is_empty());

    Ok(())
}

#[test]
fn phase4_doctor_catches_shared_process_warning_and_repo_hygiene_failures() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let kernel_home = tmp.path().join("kernel-home");
    let orca_bots_dir = tmp.path().join("orca-bots");
    let orca_user_data = tmp.path().join("orca-user-data");
    let worker_skill_dir = tmp.path().join("agents-skills/orca-kernel-worker");
    let mock_bin_dir = tmp.path().join("mock-bin");
    let mock_log = tmp.path().join("mock-orca.log");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&mock_bin_dir)?;

    setup_fake_kernel_home(&kernel_home)?;
    setup_fake_orca_bots(&orca_bots_dir)?;
    let _ = init_phase4_git_repo(&repo, &kernel_home)?;

    // Sync bots first so only host_mcp, orca_cli, and repo_hygiene are tested below.
    let sync_out = Command::new(orca_kernel_bin())
        .args([
            "sync-bots",
            "--packs-dir",
            &kernel_home.join("packs").to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
        ])
        .output()?;
    assert!(sync_out.status.success());

    // Case 1: Host bot-tools.json has sharedProcess=true + CLI reports enabledForNewWorkspaces=false -> WARN (fails under --strict).
    write_fake_orca_user_data_mcp_config(&orca_user_data, true, false)?;
    let bad_mcp_orca = write_mock_orca_cli(&mock_bin_dir, &mock_log, true, false)?;
    let warn_out = Command::new(orca_kernel_bin())
        .args([
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &repo.to_string_lossy(),
            "--orca-bin",
            &bad_mcp_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
            "--strict",
        ])
        .output()?;
    assert!(
        !warn_out.status.success(),
        "doctor --strict MUST fail on sharedProcess=true warning"
    );
    let warn_json: serde_json::Value = serde_json::from_slice(&warn_out.stdout)?;
    assert_eq!(warn_json["overall_ok"], true);
    assert_eq!(warn_json["warn_count"], 1);
    assert!(
        String::from_utf8_lossy(&warn_out.stdout).contains("sharedProcess=true"),
        "expected sharedProcess=true warning from host bot-tools.json enrichment"
    );

    // Case 2: Orca Desktop stopped (`ok: true` envelope, `result.runtime.reachable: false`) -> FAIL `orca_cli`!
    let offline_orca = write_mock_orca_cli(&mock_bin_dir, &mock_log, false, true)?;
    let offline_out = Command::new(orca_kernel_bin())
        .args([
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &repo.to_string_lossy(),
            "--orca-bin",
            &offline_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
        ])
        .output()?;
    assert!(!offline_out.status.success(), "offline Orca MUST fail doctor");
    let offline_json: serde_json::Value = serde_json::from_slice(&offline_out.stdout)?;
    assert_eq!(offline_json["overall_ok"], false);
    assert_eq!(offline_json["fail_count"], 1);
    assert_eq!(offline_json["skip_count"], 1);

    // Case 3: Mutating `.orca/policy.toml` without re-locking causes policy drift -> FAIL `repo_hygiene`!
    let pol_path = repo.join(".orca/policy.toml");
    let drifted = fs::read_to_string(&pol_path)?.replace("project_name = ", "# drifted\nproject_name = ");
    fs::write(&pol_path, drifted)?;
    let fail_out = Command::new(orca_kernel_bin())
        .args([
            "doctor",
            "--kernel-home",
            &kernel_home.to_string_lossy(),
            "--orca-bots-dir",
            &orca_bots_dir.to_string_lossy(),
            "--worker-skill-dir",
            &worker_skill_dir.to_string_lossy(),
            "--repo",
            &repo.to_string_lossy(),
            "--orca-bin",
            &bad_mcp_orca.to_string_lossy(),
            "--orca-user-data-dir",
            &orca_user_data.to_string_lossy(),
        ])
        .output()?;
    assert!(!fail_out.status.success());
    let fail_json: serde_json::Value = serde_json::from_slice(&fail_out.stdout)?;
    assert_eq!(fail_json["overall_ok"], false);
    assert!(fail_json["fail_count"].as_u64().unwrap_or(0) >= 1);

    Ok(())
}

#[test]
fn phase4_external_dispatches_lifecycle_and_hash_chain_integrity() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let engine = KernelEngine::open(tmp.path().join("kernel.sqlite"))?;
    let now = now_epoch_ms();
    let rec = ExternalDispatchRecord {
        dispatch_key: ExternalDispatchRecord::make_key("run-x", "stage-1", 1),
        run_id: "run-x".to_string(),
        stage_id: "stage-1".to_string(),
        attempt: 1,
        runtime_kind: "stablyai-orca".to_string(),
        external_run_id: Some("orun-99".to_string()),
        external_task_id: Some("otask-1".to_string()),
        external_dispatch: None,
        bot_item_number: Some(17),
        owner_bot_role: "core".to_string(),
        worktree_path: "/tmp/wt-stage-1".to_string(),
        base_sha: "abc123".to_string(),
        status: ExternalDispatchStatus::Bound,
        created_at_ms: now,
        updated_at_ms: now,
    };

    let stored = engine.record_external_dispatch(&rec)?;
    assert_eq!(stored.status, ExternalDispatchStatus::Bound);
    assert_eq!(engine.list_active_external_dispatches()?.len(), 1);

    let running = engine.update_external_dispatch_status(
        &rec.dispatch_key,
        ExternalDispatchStatus::Running,
        Some("disp-99"),
    )?;
    assert_eq!(running.status, ExternalDispatchStatus::Running);
    assert_eq!(running.external_dispatch.as_deref(), Some("disp-99"));

    let admitted = engine.update_external_dispatch_status(
        &rec.dispatch_key,
        ExternalDispatchStatus::Admitted,
        None,
    )?;
    assert_eq!(admitted.status, ExternalDispatchStatus::Admitted);
    assert_eq!(admitted.external_dispatch.as_deref(), Some("disp-99"));
    assert!(engine.list_active_external_dispatches()?.is_empty());

    let all = engine.list_external_dispatches(Some("run-x"))?;
    assert_eq!(all.len(), 1);
    assert!(engine.verify_event_hash_chain()?);

    Ok(())
}
