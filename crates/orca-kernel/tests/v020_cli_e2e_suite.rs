use std::fs;
use std::path::Path;
use std::process::Command;

use orca_kernel::connect_ocap_stdio_process;
use orca_types::{OrcaError, OrcaResult};
use rmcp::model::CallToolRequestParams;
use tempfile::TempDir;

fn orca_bin() -> &'static str {
    env!("CARGO_BIN_EXE_orca-kernel")
}

fn run_ok(cmd: &mut Command) -> OrcaResult<String> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(OrcaError::Verification(format!(
            "command failed ({}):\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn create_two_crate_git_repo(repo: &Path) -> OrcaResult<(String, String)> {
    fs::create_dir_all(repo.join("crates/proto/src"))?;
    fs::create_dir_all(repo.join("crates/app/src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/proto\", \"crates/app\"]\n",
    )?;
    fs::write(
        repo.join("crates/proto/Cargo.toml"),
        "[package]\nname = \"proto\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    fs::write(
        repo.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nproto = { path = \"../proto\" }\n",
    )?;
    fs::write(
        repo.join("crates/proto/src/lib.rs"),
        "pub struct Signal {\n    pub gain: f32,\n}\n\npub fn scale(s: &Signal, x: f32) -> f32 {\n    s.gain * x\n}\n",
    )?;
    fs::write(
        repo.join("crates/app/src/lib.rs"),
        "use proto::{Signal, scale};\n\npub struct Engine;\n\nimpl Engine {\n    pub fn process(&self, s: &Signal, x: f32) -> f32 {\n        scale(s, x)\n    }\n}\n",
    )?;

    let git = |args: &[&str]| -> OrcaResult<String> {
        let mut c = Command::new("git");
        c.args(args)
            .current_dir(repo)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@orca.dev")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@orca.dev");
        run_ok(&mut c)
    };

    let _ = git(&["init", "-b", "main"])?;
    let _ = git(&["add", "."])?;
    let _ = git(&["commit", "-m", "base"])?;
    let base_sha = git(&["rev-parse", "HEAD"])?.trim().to_string();

    // Feature edit touching both crates for real git diff audit-shard verification.
    fs::write(
        repo.join("crates/proto/src/lib.rs"),
        "pub struct Signal {\n    pub gain: f32,\n    pub muted: bool,\n}\n\npub fn scale(s: &Signal, x: f32) -> f32 {\n    if s.muted { 0.0 } else { s.gain * x }\n}\n",
    )?;
    fs::write(
        repo.join("crates/app/src/lib.rs"),
        "use proto::{Signal, scale};\n\npub struct Engine;\n\nimpl Engine {\n    pub fn process(&self, s: &Signal, x: f32) -> f32 {\n        scale(s, x)\n    }\n\n    pub fn process_twice(&self, s: &Signal, x: f32) -> f32 {\n        let y = self.process(s, x);\n        self.process(s, y)\n    }\n}\n",
    )?;
    let _ = git(&["add", "."])?;
    let _ = git(&["commit", "-m", "feature"])?;
    let head_sha = git(&["rev-parse", "HEAD"])?.trim().to_string();

    Ok((base_sha, head_sha))
}

#[test]
fn v020_item_1_2_3_4_5_stateful_cli_schema_exporters_lens_radar_and_receipts() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    fs::create_dir_all(&state)?;
    let (base_sha, head_sha) = create_two_crate_git_repo(&repo)?;

    let ledger = state.join("kernel.sqlite");
    let trace = state.join("otel.jsonl");
    let db = state.join("base.facts.db");
    let contract_path = state.join("contract.ir.json");
    let receipts_path = state.join("receipts.json");
    let run_id = "v020-e2e-run";

    let base_cmd = |args: &[&str]| -> OrcaResult<String> {
        let mut c = Command::new(orca_bin());
        c.env("ORCA_KERNEL_LEDGER", &ledger)
            .env("ORCA_KERNEL_RUN_ID", run_id)
            .env("ORCA_KERNEL_TRACE", &trace)
            .args(args);
        run_ok(&mut c)
    };

    // 1. Init ledger + verify schema emitter (Item 2)
    let _ = base_cmd(&["init"])?;
    let schema_out = base_cmd(&["schema", "contract", "--example"])?;
    let schema_json: serde_json::Value = serde_json::from_str(&schema_out)?;
    assert_eq!(schema_json["kind"], "contract");
    assert!(schema_json["schema"].is_object());
    assert!(schema_json["example"]["stages"].is_array());

    for kind in ["verdicts", "findings", "receipts", "assurance-receipt", "role"] {
        let out = base_cmd(&["schema", kind])?;
        let v: serde_json::Value = serde_json::from_str(&out)?;
        assert!(v.is_object(), "schema for {kind} must be JSON object");
    }

    // 2. Compile ContractIR directly from Cargo DAG (Item 2) — zero python schema probing!
    let compile_out = base_cmd(&[
        "compile-contract",
        "--repo",
        &repo.to_string_lossy(),
        "--slice-id",
        "slice-v020",
        "--base-sha",
        &base_sha,
        "--targets",
        "proto,app",
        "--goal",
        "Verify v0.2.0 compile-contract",
        "--out",
        &contract_path.to_string_lossy(),
    ])?;
    let compile_json: serde_json::Value = serde_json::from_str(&compile_out)?;
    assert_eq!(compile_json["stage_count"], 2);
    assert!(contract_path.is_file());
    let stages_arr = compile_json["stages"].as_array().ok_or_else(|| {
        OrcaError::Verification("compile-contract summary missing stages array".to_string())
    })?;
    let proto_stage_id = stages_arr
        .iter()
        .find(|s| s["crate_name"] == "proto")
        .and_then(|s| s["stage_id"].as_str())
        .ok_or_else(|| OrcaError::Verification("missing proto stage_id".to_string()))?
        .to_string();
    let app_stage_id = stages_arr
        .iter()
        .find(|s| s["crate_name"] == "app")
        .and_then(|s| s["stage_id"].as_str())
        .ok_or_else(|| OrcaError::Verification("missing app stage_id".to_string()))?
        .to_string();

    // 3. Index workspace & project Push Capsule directly to Markdown file (Item 3)
    let _ = base_cmd(&[
        "index",
        "--repo",
        &repo.to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
    ])?;
    let capsule_md = state.join("capsule-app.md");
    let cap_out = base_cmd(&[
        "project-capsule",
        "--repo",
        &repo.to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
        "--contract",
        &contract_path.to_string_lossy(),
        "--stage",
        &app_stage_id,
        "--out",
        &capsule_md.to_string_lossy(),
    ])?;
    let cap_json: serde_json::Value = serde_json::from_str(&cap_out)?;
    assert!(capsule_md.is_file());
    let cap_lines = cap_json["total_lines"].as_u64().unwrap_or(999);
    assert!(cap_lines > 0 && cap_lines <= 400);

    // 4. Lens body, range, and graceful fuzzy suggestions on thin_slice miss (Item 4)
    let body_out = base_cmd(&[
        "lens",
        "--repo",
        &repo.to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
        "--mode",
        "body",
        "--query",
        "Engine::process_twice",
    ])?;
    let body_json: serde_json::Value = serde_json::from_str(&body_out)?;
    assert_eq!(body_json["found"], true);
    let body_text = body_json["matches"][0]["body"].as_str().unwrap_or("");
    assert!(body_text.contains("self.process(s, x)"));

    let range_out = base_cmd(&[
        "lens",
        "--repo",
        &repo.to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
        "--mode",
        "range",
        "--query",
        "crates/app/src/lib.rs:5-13",
    ])?;
    let range_json: serde_json::Value = serde_json::from_str(&range_out)?;
    assert_eq!(range_json["start_line"], 5);
    assert!(range_json["content"].as_str().unwrap_or("").contains("impl Engine"));

    let miss_out = base_cmd(&[
        "lens",
        "--repo",
        &repo.to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
        "--mode",
        "thin_slice",
        "--query",
        "NonExistent::process",
    ])?;
    let miss_json: serde_json::Value = serde_json::from_str(&miss_out)?;
    assert_eq!(miss_json["found"], false);
    assert!(
        miss_json["suggestions"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected fuzzy suggestions on thin_slice miss"
    );

    // 5. Radar accepts comma-separated, space-separated, AND repeated --paths (Item 5)
    let _ = base_cmd(&[
        "radar",
        "--repo",
        &repo.to_string_lossy(),
        "--paths",
        "crates/proto/src/lib.rs,crates/app/src/lib.rs",
    ])?;
    let _ = base_cmd(&[
        "radar",
        "--repo",
        &repo.to_string_lossy(),
        "--paths",
        "crates/proto/src/lib.rs",
        "crates/app/src/lib.rs",
    ])?;
    let _ = base_cmd(&[
        "radar",
        "--repo",
        &repo.to_string_lossy(),
        "--paths",
        "crates/proto/src/lib.rs",
        "--paths",
        "crates/app/src/lib.rs",
    ])?;

    // 6. AuditShard --out-dir exports Markdown files + shards.json + summary.json (Item 3)
    let shards_dir = state.join("shards-r1");
    let shard_out = base_cmd(&[
        "audit-shard",
        "--repo",
        &repo.to_string_lossy(),
        "--base",
        &base_sha,
        "--head",
        &head_sha,
        "--out-dir",
        &shards_dir.to_string_lossy(),
    ])?;
    let shard_summary: serde_json::Value = serde_json::from_str(&shard_out)?;
    assert!(shards_dir.join("shards.json").is_file());
    assert!(shards_dir.join("summary.json").is_file());
    assert_eq!(shard_summary["global_seam_shards"], 1);
    assert_eq!(shard_summary["duplicate_3b_count"], 0);
    let shard_entries = shard_summary["shards"].as_array().ok_or_else(|| {
        OrcaError::Verification("missing shards array in summary.json".to_string())
    })?;
    assert!(!shard_entries.is_empty());
    for entry in shard_entries {
        let md_path = entry["markdown_path"].as_str().unwrap_or("");
        assert!(Path::new(md_path).is_file(), "missing shard markdown file {md_path}");
    }

    // 7. Mint 2-link in-toto receipt chain & verify-chain + audit-reduce (Item 1 & Item 5)
    let mid_sha = "mid-tree-sha-0001";
    let _ = base_cmd(&[
        "mint-receipt",
        "--contract",
        &contract_path.to_string_lossy(),
        "--stage",
        &proto_stage_id,
        "--step",
        "stage1-proto",
        "--materials-sha",
        &base_sha,
        "--products-sha",
        mid_sha,
        "--out",
        &receipts_path.to_string_lossy(),
    ])?;
    let _ = base_cmd(&[
        "mint-receipt",
        "--contract",
        &contract_path.to_string_lossy(),
        "--stage",
        &app_stage_id,
        "--step",
        "stage2-app",
        "--materials-sha",
        mid_sha,
        "--products-sha",
        &head_sha,
        "--out",
        &receipts_path.to_string_lossy(),
    ])?;

    let verify_chain_out = base_cmd(&[
        "verify-chain",
        "--receipts",
        &receipts_path.to_string_lossy(),
        "--base-sha",
        &base_sha,
        "--final-sha",
        &head_sha,
    ])?;
    let chain_json: serde_json::Value = serde_json::from_str(&verify_chain_out)?;
    assert_eq!(chain_json["chain_valid"], true);
    assert_eq!(chain_json["links_verified"], 2);

    // AuditReduce WITHOUT --receipts even when --base-sha/--final-sha are passed MUST NOT emit blocked_receipt_chain!
    let verdicts_path = state.join("verdicts.json");
    let review_out = state.join("review-r1.json");
    let findings_out = state.join("findings-r1.json");
    fs::write(
        &verdicts_path,
        r#"[{"shard_id":"seam:global","owner_role":"seam","findings":[]}]"#,
    )?;
    let reduce_no_rcpt = base_cmd(&[
        "audit-reduce",
        "--round",
        "1",
        "--verdicts",
        &verdicts_path.to_string_lossy(),
        "--base-sha",
        &base_sha,
        "--final-sha",
        &head_sha,
        "--out",
        &review_out.to_string_lossy(),
        "--findings-out",
        &findings_out.to_string_lossy(),
    ])?;
    let reduce_json: serde_json::Value = serde_json::from_str(&reduce_no_rcpt)?;
    assert_eq!(reduce_json["verdict"], "approved");
    assert!(review_out.is_file());
    assert!(findings_out.is_file());

    // AuditReduce WITH --receipts verifies the real in-toto chain!
    let reduce_with_rcpt = base_cmd(&[
        "audit-reduce",
        "--round",
        "1",
        "--verdicts",
        &verdicts_path.to_string_lossy(),
        "--receipts",
        &receipts_path.to_string_lossy(),
        "--base-sha",
        &base_sha,
        "--final-sha",
        &head_sha,
    ])?;
    let reduce_rcpt_json: serde_json::Value = serde_json::from_str(&reduce_with_rcpt)?;
    assert_eq!(reduce_rcpt_json["verdict"], "approved");

    // 8. Record task outcomes + raw fallback span -> verify REAL non-zero Scorecard! (Item 1)
    let _ = base_cmd(&[
        "record-event",
        "--kind",
        "task_passed",
        "--task-id",
        "stage-proto",
        "--wave",
        "0",
    ])?;
    let _ = base_cmd(&[
        "record-event",
        "--kind",
        "task_passed",
        "--task-id",
        "stage-app",
        "--wave",
        "1",
    ])?;
    let _ = base_cmd(&[
        "record-event",
        "--kind",
        "raw_fallback",
        "--task-id",
        "stage-app",
        "--role",
        "backend",
        "--tool",
        "read_file",
    ])?;

    let _ = base_cmd(&["verify-ledger"])?;
    let scorecard_out = base_cmd(&["scorecard", "--format", "json"])?;
    let sc: serde_json::Value = serde_json::from_str(&scorecard_out)?;
    assert_eq!(sc["event_chain_valid"], true);
    assert!(sc["total_events"].as_u64().unwrap_or(0) >= 10);
    assert_eq!(sc["passed_tasks"], 2);
    assert_eq!(sc["fired_barriers"], 2);
    assert!(sc["standard_mcp_calls"].as_u64().unwrap_or(0) >= 8);
    assert_eq!(sc["raw_fallback_calls"], 1);
    assert!(sc["tokens_estimated_total"].as_u64().unwrap_or(0) > 0);

    Ok(())
}

#[test]
fn v020_item_6_cli_slot_cow_sandbox_exec_and_transactional_commit() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("slot-state");
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::create_dir_all(repo.join("crates/b/src"))?;
    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() -> u32 { 1 }\n")?;
    fs::write(repo.join("crates/b/src/lib.rs"), "pub fn b() -> u32 { 2 }\n")?;

    // Provision two disjoint CoW slots (on macOS CI this uses REAL APFS clonefile(2)!)
    let p1 = run_ok(Command::new(orca_bin()).args([
        "slot",
        "provision",
        "--state-dir",
        &state.to_string_lossy(),
        "--slot-id",
        "s1",
        "--repo",
        &repo.to_string_lossy(),
    ]))?;
    let p1_json: serde_json::Value = serde_json::from_str(&p1)?;
    #[cfg(target_os = "macos")]
    assert_eq!(p1_json["provision_method"], "apfs_clonefile");
    let _ = p1_json;

    let _ = run_ok(Command::new(orca_bin()).args([
        "slot",
        "provision",
        "--state-dir",
        &state.to_string_lossy(),
        "--slot-id",
        "s2",
        "--repo",
        &repo.to_string_lossy(),
    ]))?;

    let list_out = run_ok(Command::new(orca_bin()).args([
        "slot",
        "list",
        "--state-dir",
        &state.to_string_lossy(),
    ]))?;
    let list_json: serde_json::Value = serde_json::from_str(&list_out)?;
    assert_eq!(list_json["count"], 2);

    // Authorized write in s1 (`crates/a`) & s2 (`crates/b`)
    let _ = run_ok(Command::new(orca_bin()).args([
        "slot",
        "exec",
        "--state-dir",
        &state.to_string_lossy(),
        "--slot-id",
        "s1",
        "--write-footprint",
        "crates/a",
        "--",
        "sh",
        "-c",
        "printf 'pub fn a() -> u32 { 11 }\\n' > crates/a/src/lib.rs",
    ]))?;
    let _ = run_ok(Command::new(orca_bin()).args([
        "slot",
        "exec",
        "--state-dir",
        &state.to_string_lossy(),
        "--slot-id",
        "s2",
        "--write-footprint",
        "crates/b",
        "--",
        "sh",
        "-c",
        "printf 'pub fn b() -> u32 { 22 }\\n' > crates/b/src/lib.rs",
    ]))?;

    // Out-of-frame write in s1 to `crates/b` MUST fail (macOS Seatbelt / Linux bwrap / Airlock)!
    let rogue = Command::new(orca_bin())
        .args([
            "slot",
            "exec",
            "--state-dir",
            &state.to_string_lossy(),
            "--slot-id",
            "s1",
            "--write-footprint",
            "crates/a",
            "--",
            "sh",
            "-c",
            "echo rogue > crates/b/src/lib.rs",
        ])
        .output()?;
    assert!(!rogue.status.success(), "out-of-frame write MUST be rejected");

    // 3-Phase atomic wave commit of both slots back into `repo`
    let manifest_path = tmp.path().join("wave-commit.json");
    fs::write(
        &manifest_path,
        r#"[
            {"slot_id":"s1","stage_id":"stage-a","write_footprint":["crates/a"]},
            {"slot_id":"s2","stage_id":"stage-b","write_footprint":["crates/b"]}
        ]"#,
    )?;
    let commit_out = run_ok(Command::new(orca_bin()).args([
        "slot",
        "commit",
        "--state-dir",
        &state.to_string_lossy(),
        "--repo",
        &repo.to_string_lossy(),
        "--manifest",
        &manifest_path.to_string_lossy(),
    ]))?;
    let commit_json: serde_json::Value = serde_json::from_str(&commit_out)?;
    assert_eq!(commit_json["stage_count"], 2);
    assert_eq!(
        fs::read_to_string(repo.join("crates/a/src/lib.rs"))?,
        "pub fn a() -> u32 { 11 }\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("crates/b/src/lib.rs"))?,
        "pub fn b() -> u32 { 22 }\n"
    );

    // Cleanup both slots
    let _ = run_ok(Command::new(orca_bin()).args([
        "slot",
        "cleanup",
        "--state-dir",
        &state.to_string_lossy(),
        "--slot-id",
        "s1",
        "--purge-target",
    ]))?;
    let _ = run_ok(Command::new(orca_bin()).args([
        "slot",
        "cleanup",
        "--state-dir",
        &state.to_string_lossy(),
        "--slot-id",
        "s2",
        "--purge-target",
    ]))?;
    Ok(())
}

#[tokio::test]
async fn v020_item_4_cli_serve_mcp_auto_discovers_stage_lease_over_stdio() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("crates/a/src"))?;
    fs::write(repo.join("crates/a/src/lib.rs"), "pub fn ping() -> u32 { 7 }\n")?;

    // Bind a signed StageLease via CLI `orca-kernel stage bind`.
    let bind_out = Command::new(orca_bin())
        .args([
            "--run-id",
            "v020-run",
            "stage",
            "bind",
            "--repo",
            &repo.to_string_lossy(),
            "--worktree",
            &repo.to_string_lossy(),
            "--stage",
            "stage-a",
            "--pack",
            "backend",
            "--base-sha",
            "deadbeef",
            "--write-footprint",
            "crates/a",
        ])
        .output()?;
    assert!(
        bind_out.status.success(),
        "stage bind failed: {}",
        String::from_utf8_lossy(&bind_out.stderr)
    );

    let mut child = tokio::process::Command::new(orca_bin())
        .args(["serve-mcp", "--auto-discover"])
        .current_dir(&repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| OrcaError::Internal("missing child stdout".into()))?;
    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| OrcaError::Internal("missing child stdin".into()))?;

    let client = connect_ocap_stdio_process(child_stdout, child_stdin, "v020-test-client").await?;
    let tools = client
        .peer()
        .list_all_tools()
        .await
        .map_err(|e| OrcaError::Internal(format!("list_tools failed: {e}")))?;
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert!(names.contains(&"lens".to_string()));
    assert!(names.contains(&"edit_in_frame".to_string()));
    assert!(names.contains(&"verify".to_string()));
    assert!(names.contains(&"checkpoint".to_string()));
    assert!(!names.contains(&"admit".to_string()));

    let mut args = serde_json::Map::new();
    args.insert("mode".to_string(), serde_json::json!("file"));
    args.insert(
        "rel_path".to_string(),
        serde_json::json!("crates/a/src/lib.rs"),
    );
    let call_res = client
        .peer()
        .call_tool(CallToolRequestParams::new("lens").with_arguments(args))
        .await
        .map_err(|e| OrcaError::Internal(format!("lens call failed: {e}")))?;
    assert!(call_res.is_error != Some(true));

    let _ = client.cancel().await;
    let _ = child.kill().await;
    let _ = child.wait().await;
    Ok(())
}
